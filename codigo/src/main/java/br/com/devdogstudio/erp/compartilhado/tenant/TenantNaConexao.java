package br.com.devdogstudio.erp.compartilhado.tenant;

import com.zaxxer.hikari.HikariDataSource;
import org.hibernate.cfg.JdbcSettings;
import org.hibernate.engine.jdbc.connections.spi.MultiTenantConnectionProvider;
import org.hibernate.service.UnknownUnwrapTypeException;
import org.hibernate.service.spi.Configurable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.util.Map;
import java.util.UUID;

/**
 * Leva o tenant da sessão do Hibernate para a conexão, no {@code app.tenant_id} que a política de Row Level
 * Security lê (FND-01, docs/seguranca.md, seção 7).
 * <p>
 * O Hibernate pede a conexão aqui passando o tenant que fixou ao abrir a sessão (o do
 * {@link TenantIdentifierResolver}). Por isso o {@code app.tenant_id} é sempre o tenant da sessão do
 * Hibernate, também nas leituras fora de transação, e trocar o TenantContext no meio da transação não muda
 * nenhum dos dois. {@link TenantIdentifierResolver#SEM_TENANT} vira o valor vazio, que não enxerga nada.
 * <p>
 * Ao receber a conexão de volta, zera o valor antes de devolvê-la ao pool. Se zerar falhar, a conexão é
 * descartada do pool em vez de reaproveitada.
 * <p>
 * Registrado pela propriedade hibernate.multi_tenant_connection_provider (application.properties), como o
 * resolver, para valer também nos testes @DataJpaTest. Com ele o Hibernate não cria o próprio
 * ConnectionProvider: o DataSource do Spring vem das configurações ({@link #configure}).
 */
public class TenantNaConexao implements MultiTenantConnectionProvider<UUID>, Configurable {

    private static final Logger log = LoggerFactory.getLogger(TenantNaConexao.class);

    /** Sessão do banco (false), e não transação: a conexão é pedida antes de a transação começar. */
    private static final String DEFINIR = "select set_config('app.tenant_id', ?, false)";
    private static final String SEM_TENANT = "";

    private DataSource dataSource;

    @Override
    public void configure(Map<String, Object> configuracoes) {
        if (!(configuracoes.get(JdbcSettings.DATASOURCE) instanceof DataSource recebido)) {
            throw new IllegalStateException("TenantNaConexao precisa do DataSource em " + JdbcSettings.DATASOURCE);
        }
        this.dataSource = recebido;
    }

    @Override
    public Connection getConnection(UUID tenant) throws SQLException {
        return conexaoCom(TenantIdentifierResolver.SEM_TENANT.equals(tenant) ? SEM_TENANT : tenant.toString());
    }

    @Override
    public void releaseConnection(UUID tenant, Connection conexao) {
        devolver(conexao);
    }

    /** Para o que o Hibernate faz sem sessão (metadados na subida): sem tenant. */
    @Override
    public Connection getAnyConnection() throws SQLException {
        return conexaoCom(SEM_TENANT);
    }

    @Override
    public void releaseAnyConnection(Connection conexao) {
        devolver(conexao);
    }

    private Connection conexaoCom(String tenant) throws SQLException {
        Connection conexao = dataSource.getConnection();
        try {
            definir(conexao, tenant);
            return conexao;
        } catch (SQLException e) {
            conexao.close();
            throw e;
        }
    }

    /**
     * Zera o tenant e devolve ao pool. Não relança erro: a transação já terminou, e uma exceção aqui
     * esconderia o resultado dela. A conexão que não pôde ser zerada sai do pool.
     * <p>
     * Com autocommit desligado, desfaz antes o que ficou pendente: o commit que confirma o tenant vazio
     * ({@link #definir}) confirmaria também esse trabalho, que ninguém mandou gravar.
     */
    private void devolver(Connection conexao) {
        try {
            if (!conexao.getAutoCommit()) {
                conexao.rollback();
            }
            definir(conexao, SEM_TENANT);
        } catch (SQLException e) {
            log.warn("Não foi possível zerar o app.tenant_id; a conexão será descartada do pool", e);
            descartar(conexao);
            return;
        }
        try {
            conexao.close();
        } catch (SQLException e) {
            log.warn("Erro ao devolver a conexão ao pool", e);
        }
    }

    /**
     * Com autocommit desligado, o set_config abriria uma transação que o pool desfaria ao receber a conexão
     * (o Hikari faz rollback do que ficou pendente), e o valor anterior voltaria. Por isso confirma.
     */
    private static void definir(Connection conexao, String tenant) throws SQLException {
        try (PreparedStatement comando = conexao.prepareStatement(DEFINIR)) {
            comando.setString(1, tenant);
            comando.execute();
        }
        if (!conexao.getAutoCommit()) {
            conexao.commit();
        }
    }

    private void descartar(Connection conexao) {
        try {
            if (dataSource.isWrapperFor(HikariDataSource.class)) {
                dataSource.unwrap(HikariDataSource.class).evictConnection(conexao);
            } else {
                conexao.close();
            }
        } catch (SQLException e) {
            log.warn("Erro ao descartar a conexão", e);
        }
    }

    @Override
    public boolean supportsAggressiveRelease() {
        return false;
    }

    @Override
    public boolean isUnwrappableAs(Class<?> tipo) {
        return tipo.isInstance(this) || tipo.isInstance(dataSource);
    }

    @Override
    public <T> T unwrap(Class<T> tipo) {
        if (tipo.isInstance(this)) {
            return tipo.cast(this);
        }
        if (tipo.isInstance(dataSource)) {
            return tipo.cast(dataSource);
        }
        throw new UnknownUnwrapTypeException(tipo);
    }
}
