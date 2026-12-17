package br.com.devdogstudio.erp.compartilhado.tenant;

import br.com.devdogstudio.erp.TestcontainersConfiguration;
import jakarta.persistence.EntityManager;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.transaction.support.TransactionOperations;
import org.testcontainers.postgresql.PostgreSQLContainer;

import javax.sql.DataSource;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * FND-01: com a aplicação rodando, a conexão dela é do erp_app, que passa pela Row Level Security
 * (docs/seguranca.md, seção 7). Sem isso, todo teste de RLS passaria sem provar nada.
 */
@SpringBootTest
@Import(TestcontainersConfiguration.class)
class PapelDoBancoTest {

    private static final String PAPEL_DA_CONEXAO = """
            select current_user as papel, r.rolsuper as superusuario, r.rolbypassrls as ignora_rls,
                   (select count(*) from pg_tables t
                     where t.schemaname = 'public'
                       and pg_has_role(current_user, t.tableowner, 'USAGE')) as tabelas_como_dono
              from pg_roles r
             where r.rolname = current_user
            """;

    @Autowired
    private DataSource dataSource;

    @Autowired
    private EntityManager entityManager;

    @Autowired
    private TransactionOperations transacao;

    @Autowired
    private JdbcTemplate jdbcDoDono;

    @Autowired
    private PostgreSQLContainer postgres;

    @Test
    void oPoolDaAplicacaoConectaComoErpAppSemPassarPorCimaDaRls() {
        Map<String, Object> papel = new JdbcTemplate(dataSource).queryForMap(PAPEL_DA_CONEXAO);

        assertThat(papel).containsEntry("papel", "erp_app")
                .containsEntry("superusuario", false)
                .containsEntry("ignora_rls", false)
                .containsEntry("tabelas_como_dono", 0L);
    }

    // O mesmo pelo caminho do Hibernate, que é por onde passam as consultas de negócio.
    @Test
    void oHibernateConectaComoErpApp() {
        Object papel = transacao.execute(status ->
                entityManager.createNativeQuery("select current_user").getSingleResult());

        assertThat(papel).isEqualTo("erp_app");
    }

    // ---- A conferência da subida recusa quem ignoraria a RLS ----

    @Test
    void aSubidaAceitaOErpApp() throws Exception {
        new PapelDoBanco(dataSource).afterPropertiesSet();
    }

    @Test
    void aSubidaRecusaODonoDasTabelas() {
        assertThatThrownBy(() -> new PapelDoBanco(jdbcDoDono.getDataSource()).afterPropertiesSet())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("como erp_dono")
                .hasMessageContaining("direitos de dono")
                .hasMessageContaining("Conecte como erp_app");
    }

    @Test
    void aSubidaRecusaSuperusuario() {
        var superusuario = new DriverManagerDataSource(postgres.getJdbcUrl(), postgres.getUsername(),
                postgres.getPassword());

        assertThatThrownBy(() -> new PapelDoBanco(superusuario).afterPropertiesSet())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("é superusuário");
    }

    @Test
    void aSubidaRecusaPapelComBypassRls() {
        var superusuario = new JdbcTemplate(new DriverManagerDataSource(postgres.getJdbcUrl(),
                postgres.getUsername(), postgres.getPassword()));
        superusuario.execute("create role papel_bypass login password 'bypass' bypassrls");
        try {
            var bypass = new DriverManagerDataSource(postgres.getJdbcUrl(), "papel_bypass", "bypass");

            assertThatThrownBy(() -> new PapelDoBanco(bypass).afterPropertiesSet())
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("tem BYPASSRLS");
        } finally {
            superusuario.execute("drop role papel_bypass");
        }
    }
}
