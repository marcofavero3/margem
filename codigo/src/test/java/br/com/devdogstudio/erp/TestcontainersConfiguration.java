package br.com.devdogstudio.erp;

import br.com.devdogstudio.erp.compartilhado.consulta.FonteDeCep;
import br.com.devdogstudio.erp.compartilhado.consulta.FonteDeCnpj;
import br.com.devdogstudio.erp.teste.ConsultasFalsas;
import com.zaxxer.hikari.HikariDataSource;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistrar;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.DockerImageName;
import org.testcontainers.utility.MountableFile;

import javax.sql.DataSource;

/**
 * O Postgres dos testes, com os dois papéis do banco (docs/seguranca.md, seção 7).
 * <p>
 * Sem {@code @ServiceConnection}: ele daria à aplicação o usuário do container, que é superusuário e
 * ignora a Row Level Security. Aqui a aplicação conecta como {@code erp_app} e o Flyway como
 * {@code erp_dono}, como em produção.
 * <p>
 * O {@link JdbcTemplate} dos testes é do {@code erp_dono}: prepara e limpa os dados sem passar pela RLS.
 * Ele toma o lugar do JdbcTemplate da autoconfiguração, então todo teste que injeta um JdbcTemplate recebe
 * este. Quem precisa provar a RLS usa o DataSource da aplicação.
 */
@TestConfiguration(proxyBeanMethods = false)
public class TestcontainersConfiguration {

    public static final String DONO = "erp_dono";
    public static final String SENHA_DONO = "erp_dono_teste";
    public static final String APP = "erp_app";
    public static final String SENHA_APP = "erp_app_teste";

    /** O container com o script que cria os papéis, o mesmo do compose.yaml. */
    public static PostgreSQLContainer novoPostgres() {
        return new PostgreSQLContainer(DockerImageName.parse("postgres:18"))
                .withEnv("ERP_DONO_SENHA", SENHA_DONO)
                .withEnv("ERP_APP_SENHA", SENHA_APP)
                .withCopyFileToContainer(MountableFile.forHostPath("docker/postgres/01-papeis.sh", 0755),
                        "/docker-entrypoint-initdb.d/01-papeis.sh");
    }

    @Bean
    PostgreSQLContainer postgresContainer() {
        return novoPostgres();
    }

    @Bean
    DynamicPropertyRegistrar bancoComOsPapeis(PostgreSQLContainer postgres) {
        return registro -> {
            registro.add("spring.datasource.url", postgres::getJdbcUrl);
            registro.add("spring.datasource.username", () -> APP);
            registro.add("spring.datasource.password", () -> SENHA_APP);
            registro.add("spring.flyway.user", () -> DONO);
            registro.add("spring.flyway.password", () -> SENHA_DONO);
        };
    }

    /**
     * Pool do dono para o JdbcTemplate dos testes. Não é um bean DataSource: com dois, a autoconfiguração do
     * DataSource da aplicação não rodaria. Fechado com o contexto (AutoCloseable).
     */
    public static final class PoolDoDono implements AutoCloseable {

        private final HikariDataSource pool = new HikariDataSource();

        PoolDoDono(String url) {
            pool.setJdbcUrl(url);
            pool.setUsername(DONO);
            pool.setPassword(SENHA_DONO);
            pool.setMaximumPoolSize(4);
            pool.setPoolName("dono-dos-testes");
        }

        public DataSource dataSource() {
            return pool;
        }

        @Override
        public void close() {
            pool.close();
        }
    }

    @Bean
    PoolDoDono poolDoDono(PostgreSQLContainer postgres) {
        return new PoolDoDono(postgres.getJdbcUrl());
    }

    @Bean
    JdbcTemplate jdbcTemplate(PoolDoDono dono) {
        return new JdbcTemplate(dono.dataSource());
    }

    /** As consultas por CNPJ e CEP sem internet (passo 12e): nenhum teste de integração chama serviço de fora. */
    @Bean
    @Primary
    FonteDeCnpj receitaFalsa() {
        return ConsultasFalsas.receita();
    }

    @Bean
    @Primary
    FonteDeCep correiosFalsos() {
        return ConsultasFalsas.correios();
    }
}

