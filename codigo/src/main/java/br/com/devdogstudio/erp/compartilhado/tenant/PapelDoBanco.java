package br.com.devdogstudio.erp.compartilhado.tenant;

import org.springframework.beans.factory.InitializingBean;
import org.springframework.stereotype.Component;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

/**
 * Na subida, recusa um usuário de banco que ignoraria a Row Level Security (FND-01, docs/seguranca.md,
 * seção 7): superusuário, papel com BYPASSRLS ou com os direitos do dono de alguma tabela (o dono não passa
 * pela RLS, porque as tabelas não usam FORCE). Com qualquer um deles, a segunda barreira do isolamento
 * entre empresas some sem aviso; aqui a aplicação não sobe.
 * <p>
 * Usa o DataSource direto, e não o Hibernate nem um JdbcTemplate: confere a conexão que o pool entrega.
 */
@Component
public class PapelDoBanco implements InitializingBean {

    private static final String CONSULTA = """
            select r.rolname, r.rolsuper, r.rolbypassrls,
                   (select count(*)
                      from pg_class c
                      join pg_namespace n on n.oid = c.relnamespace
                     where c.relkind in ('r', 'p')
                       and n.nspname not in ('pg_catalog', 'information_schema')
                       and n.nspname not like 'pg\\_toast%'
                       and pg_has_role(current_user, c.relowner, 'USAGE')) as tabelas_como_dono
              from pg_roles r
             where r.rolname = current_user
            """;

    private final DataSource dataSource;

    public PapelDoBanco(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    @Override
    public void afterPropertiesSet() throws SQLException {
        try (Connection conexao = dataSource.getConnection();
             Statement comando = conexao.createStatement();
             ResultSet linha = comando.executeQuery(CONSULTA)) {
            linha.next();
            String papel = linha.getString("rolname");
            if (linha.getBoolean("rolsuper")) {
                throw recusa(papel, "é superusuário");
            }
            if (linha.getBoolean("rolbypassrls")) {
                throw recusa(papel, "tem BYPASSRLS");
            }
            long tabelas = linha.getLong("tabelas_como_dono");
            if (tabelas > 0) {
                throw recusa(papel, "tem os direitos de dono de " + tabelas + " tabela(s)");
            }
        }
    }

    private static IllegalStateException recusa(String papel, String motivo) {
        return new IllegalStateException("A aplicação conecta ao banco como " + papel + ", que " + motivo
                + " e por isso ignora a Row Level Security. Conecte como erp_app (docs/seguranca.md, seção 7).");
    }
}
