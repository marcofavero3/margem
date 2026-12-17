package br.com.devdogstudio.erp.compartilhado.tenant;

import br.com.devdogstudio.erp.TestcontainersConfiguration;
import br.com.devdogstudio.erp.teste.ComoErpApp;
import jakarta.persistence.EntityManager;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.data.jpa.test.autoconfigure.DataJpaTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionOperations;

import javax.sql.DataSource;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * FND-01: a segunda barreira do isolamento entre empresas (docs/seguranca.md, seção 7). O CLAUDE.md manda a
 * consulta nativa filtrar o tenant_id à mão; aqui ela esquece, de propósito, e mesmo assim, rodando como
 * erp_app com a sessão da empresa A, só alcança as linhas da A. A primeira barreira (o @TenantId) não cobre
 * consulta nativa, então o que segura é a Row Level Security.
 */
@DataJpaTest
@Import(TestcontainersConfiguration.class)
@Transactional(propagation = Propagation.NOT_SUPPORTED)
class SegundaBarreiraTest {

    private static final UUID EMPRESA_A = UUID.fromString("0199c1a0-0000-7000-8000-00000000000a");
    private static final UUID EMPRESA_B = UUID.fromString("0199c1a0-0000-7000-8000-00000000000b");

    @Autowired
    private EntityManager entityManager;

    @Autowired
    private TransactionOperations transacao;

    @Autowired
    private DataSource dataSource;

    @Autowired
    private JdbcTemplate jdbcDoDono;

    @BeforeEach
    void criaProdutosDasDuasEmpresas() {
        String empresa = """
                insert into empresa (id, razao_social, cnpj, regime_tributario, criado_em, atualizado_em)
                values (?, ?, ?, 'SIMPLES_NACIONAL', now(), now())
                """;
        jdbcDoDono.update(empresa, EMPRESA_A, "Loja A Ltda", "11222333000181");
        jdbcDoDono.update(empresa, EMPRESA_B, "Loja B Ltda", "12ABC34501DE35");
        String produto = """
                insert into produto (id, tenant_id, descricao, unidade, preco_venda, criado_em, atualizado_em)
                values (gen_random_uuid(), ?, ?, 'UN', 10, now(), now())
                """;
        jdbcDoDono.update(produto, EMPRESA_A, "Da A 1");
        jdbcDoDono.update(produto, EMPRESA_A, "Da A 2");
        jdbcDoDono.update(produto, EMPRESA_B, "Da B 1");
        jdbcDoDono.update(produto, EMPRESA_B, "Da B 2");
        jdbcDoDono.update(produto, EMPRESA_B, "Da B 3");
    }

    @AfterEach
    void limpa() {
        TenantContext.limpar();
        jdbcDoDono.update("delete from produto");
        jdbcDoDono.update("delete from empresa");
    }

    private static final String SEM_WHERE = "select descricao from produto order by descricao";

    @Test
    void nativaSemWherePeloEntityManagerSoDevolveAEmpresaDaSessao() {
        TenantContext.definir(EMPRESA_A);

        List<String> descricoes = transacao.execute(status ->
                entityManager.createNativeQuery(SEM_WHERE, String.class).getResultList());

        assertThat(descricoes).containsExactly("Da A 1", "Da A 2");
        assertThat(jdbcDoDono.queryForObject("select count(*) from produto", Long.class))
                .as("o banco tem as das duas empresas").isEqualTo(5);
    }

    // JDBC puro na mesma transação, como faria um código que fugisse do Hibernate.
    @Test
    void nativaSemWherePeloJdbcSoDevolveAEmpresaDaSessao() {
        List<String> daA = ComoErpApp.naEmpresa(EMPRESA_A, transacao, dataSource,
                jdbc -> jdbc.queryForList(SEM_WHERE, String.class));
        List<String> daB = ComoErpApp.naEmpresa(EMPRESA_B, transacao, dataSource,
                jdbc -> jdbc.queryForList(SEM_WHERE, String.class));

        assertThat(daA).containsExactly("Da A 1", "Da A 2");
        assertThat(daB).containsExactly("Da B 1", "Da B 2", "Da B 3");
    }

    @Test
    void semTenantNaoEnxergaNada() {
        List<String> semTenant = ComoErpApp.naEmpresa(null, transacao, dataSource,
                jdbc -> jdbc.queryForList(SEM_WHERE, String.class));

        assertThat(semTenant).isEmpty();
    }

    @Test
    void updateSemWhereSoMudaAEmpresaDaSessao() {
        Integer alterados = ComoErpApp.naEmpresa(EMPRESA_A, transacao, dataSource,
                jdbc -> jdbc.update("update produto set preco_venda = 99"));

        assertThat(alterados).isEqualTo(2);
        assertThat(jdbcDoDono.queryForList("select tenant_id from produto where preco_venda = 99", UUID.class))
                .containsOnly(EMPRESA_A);
    }

    @Test
    void inserirComOTenantDeOutraEmpresaERecusado() {
        assertThatThrownBy(() -> ComoErpApp.naEmpresa(EMPRESA_A, transacao, dataSource, jdbc -> jdbc.update("""
                insert into produto (id, tenant_id, descricao, unidade, preco_venda, criado_em, atualizado_em)
                values (gen_random_uuid(), ?, 'Intruso', 'UN', 10, now(), now())
                """, EMPRESA_B)))
                .rootCause().hasMessageContaining("row-level security");

        assertThat(jdbcDoDono.queryForObject("select count(*) from produto where descricao = 'Intruso'", Long.class))
                .isZero();
    }

    // Mudar uma linha da A para a B também é barrado: o "with check" vale para o valor novo.
    @Test
    void passarALinhaParaOutraEmpresaERecusado() {
        assertThatThrownBy(() -> ComoErpApp.naEmpresa(EMPRESA_A, transacao, dataSource,
                jdbc -> jdbc.update("update produto set tenant_id = ? where descricao = 'Da A 1'", EMPRESA_B)))
                .rootCause().hasMessageContaining("row-level security");

        assertThat(jdbcDoDono.queryForObject("select tenant_id from produto where descricao = 'Da A 1'", UUID.class))
                .isEqualTo(EMPRESA_A);
    }
}
