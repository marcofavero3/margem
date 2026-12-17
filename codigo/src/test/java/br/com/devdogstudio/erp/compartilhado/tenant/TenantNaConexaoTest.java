package br.com.devdogstudio.erp.compartilhado.tenant;

import br.com.devdogstudio.erp.TestcontainersConfiguration;
import br.com.devdogstudio.erp.acesso.login.TetoDeLogins;
import br.com.devdogstudio.erp.acesso.sessao.SessaoService;
import br.com.devdogstudio.erp.acesso.usuario.Perfil;
import br.com.devdogstudio.erp.teste.UsuariosDeTeste;
import jakarta.persistence.EntityManager;
import jakarta.servlet.http.Cookie;
import org.hibernate.Session;
import org.hibernate.cfg.JdbcSettings;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.assertj.MockMvcTester;
import org.springframework.transaction.support.TransactionOperations;

import javax.sql.DataSource;
import java.sql.Connection;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * FND-01: o app.tenant_id da conexão é o tenant da sessão do Hibernate, e a conexão volta ao pool sem ele
 * (docs/seguranca.md, seção 7).
 * <p>
 * Pool de uma conexão só: toda requisição usa a mesma conexão física, então o que uma deixasse nela a
 * seguinte encontraria. O TetoDeLogins vira mock porque ele exige teto menor que o pool, e com pool 1 não
 * há teto possível; nenhum login passa por ele aqui.
 */
@SpringBootTest(properties = "spring.datasource.hikari.maximum-pool-size=1")
@AutoConfigureMockMvc
@Import(TestcontainersConfiguration.class)
class TenantNaConexaoTest {

    private static final UUID EMPRESA_A = UUID.fromString("0199c1a0-0000-7000-8000-00000000000a");
    private static final UUID EMPRESA_B = UUID.fromString("0199c1a0-0000-7000-8000-00000000000b");

    private static final String NA_CONEXAO = """
            select pg_backend_pid() as pid, coalesce(current_setting('app.tenant_id', true), '') as tenant,
                   (select count(*) from produto) as produtos_visiveis
            """;

    @MockitoBean
    private TetoDeLogins teto;

    @Autowired
    private MockMvcTester mvc;

    @Autowired
    private DataSource dataSource;

    @Autowired
    private EntityManager entityManager;

    @Autowired
    private TransactionOperations transacao;

    @Autowired
    private JdbcTemplate jdbc;

    @Autowired
    private SessaoService sessoes;

    private UsuariosDeTeste usuarios;

    @BeforeEach
    void criaEmpresasEProdutos() {
        String empresa = """
                insert into empresa (id, razao_social, cnpj, regime_tributario, criado_em, atualizado_em)
                values (?, ?, ?, 'SIMPLES_NACIONAL', now(), now())
                """;
        jdbc.update(empresa, EMPRESA_A, "Loja A Ltda", "11222333000181");
        jdbc.update(empresa, EMPRESA_B, "Loja B Ltda", "12ABC34501DE35");
        String produto = """
                insert into produto (id, tenant_id, descricao, unidade, preco_venda, criado_em, atualizado_em)
                values (gen_random_uuid(), ?, ?, 'UN', 10, now(), now())
                """;
        jdbc.update(produto, EMPRESA_A, "Produto da A");
        jdbc.update(produto, EMPRESA_B, "Produto da B");
        usuarios = new UsuariosDeTeste(jdbc, sessoes);
    }

    @AfterEach
    void limpa() {
        TenantContext.limpar();
        jdbc.update("delete from produto");
        usuarios.limpar();
        jdbc.update("delete from empresa");
    }

    /** A conexão do pool como está agora, fora de qualquer sessão do Hibernate. */
    private Map<String, Object> conexaoDoPool() {
        return new JdbcTemplate(dataSource).queryForMap(NA_CONEXAO);
    }

    @Test
    void naTransacaoOAppTenantIdEhOTenantDaSessaoDoHibernate() {
        TenantContext.definir(EMPRESA_A);

        var lido = transacao.execute(status -> {
            Object daSessao = entityManager.unwrap(Session.class).getTenantIdentifierValue();
            Object noBanco = entityManager.createNativeQuery(
                    "select current_setting('app.tenant_id', true)").getSingleResult();
            return Map.of("sessao", daSessao, "banco", noBanco);
        });

        assertThat(lido).containsEntry("sessao", EMPRESA_A).containsEntry("banco", EMPRESA_A.toString());
    }

    // O Hibernate fixa o tenant ao abrir a sessão; a conexão segue o Hibernate, não o TenantContext.
    @Test
    void trocarOTenantContextNoMeioDaTransacaoNaoMudaAConexao() {
        TenantContext.definir(EMPRESA_A);

        Object noBanco = transacao.execute(status -> {
            entityManager.createNativeQuery("select 1").getSingleResult();
            TenantContext.definir(EMPRESA_B);
            return entityManager.createNativeQuery("select current_setting('app.tenant_id', true)").getSingleResult();
        });

        assertThat(noBanco).isEqualTo(EMPRESA_A.toString());
    }

    @Test
    void semTenantAConexaoFicaComOValorVazio() {
        Object noBanco = transacao.execute(status ->
                entityManager.createNativeQuery("select current_setting('app.tenant_id', true)").getSingleResult());

        assertThat(noBanco).isEqualTo("");
    }

    // Devolvida com trabalho pendente: o commit que confirma o tenant vazio não pode confirmar o insert.
    @Test
    void conexaoDevolvidaComInsertPendenteNaoGravaEVoltaSemTenant() throws Exception {
        var provider = new TenantNaConexao();
        provider.configure(Map.of(JdbcSettings.DATASOURCE, dataSource));
        Object pid = conexaoDoPool().get("pid");

        Connection conexao = provider.getConnection(EMPRESA_A);
        conexao.setAutoCommit(false);
        try (var insert = conexao.prepareStatement("""
                insert into produto (id, tenant_id, descricao, unidade, preco_venda, criado_em, atualizado_em)
                values (gen_random_uuid(), ?, 'Pendente', 'UN', 10, now(), now())
                """)) {
            insert.setObject(1, EMPRESA_A);
            insert.executeUpdate();
        }
        provider.releaseConnection(EMPRESA_A, conexao);

        assertThat(jdbc.queryForObject("select count(*) from produto where descricao = 'Pendente'", Long.class))
                .isZero();
        assertThat(conexaoDoPool()).containsEntry("pid", pid).containsEntry("tenant", "")
                .containsEntry("produtos_visiveis", 0L);
    }

    // Requisição da A, depois da B, depois uma sem sessão, todas na mesma conexão física.
    @Test
    void cadaRequisicaoUsaOProprioTenantEAConexaoVoltaLimpa() {
        Cookie donoDeA = usuarios.entrar(EMPRESA_A, Perfil.DONO);
        Cookie donoDeB = usuarios.entrar(EMPRESA_B, Perfil.DONO);
        Object pid = conexaoDoPool().get("pid");

        assertThat(mvc.get().uri("/api/produtos").cookie(donoDeA)).hasStatusOk()
                .bodyJson().extractingPath("$.itens[*].descricao").asArray().containsExactly("Produto da A");
        assertThat(conexaoDoPool()).containsEntry("pid", pid).containsEntry("tenant", "")
                .containsEntry("produtos_visiveis", 0L);

        assertThat(mvc.get().uri("/api/produtos").cookie(donoDeB)).hasStatusOk()
                .bodyJson().extractingPath("$.itens[*].descricao").asArray().containsExactly("Produto da B");
        assertThat(conexaoDoPool()).containsEntry("pid", pid).containsEntry("tenant", "")
                .containsEntry("produtos_visiveis", 0L);

        assertThat(mvc.get().uri("/api/produtos")).hasStatus(HttpStatus.UNAUTHORIZED);
        assertThat(conexaoDoPool()).containsEntry("pid", pid).containsEntry("tenant", "")
                .containsEntry("produtos_visiveis", 0L);
    }
}
