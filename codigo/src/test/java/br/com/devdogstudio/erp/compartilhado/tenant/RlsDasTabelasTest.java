package br.com.devdogstudio.erp.compartilhado.tenant;

import br.com.devdogstudio.erp.TestcontainersConfiguration;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.data.jpa.test.autoconfigure.DataJpaTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Guarda da Row Level Security (FND-01, docs/seguranca.md, seção 7), como o PermissoesDosEndpointsTest é a
 * das permissões: lê o catálogo do Postgres depois de todas as migrations. <b>Tabela nova com tenant_id sem
 * RLS e a política, permissão a mais para o erp_app ou uma terceira função security definer quebram o
 * build.</b>
 */
@DataJpaTest
@Import(TestcontainersConfiguration.class)
@Transactional(propagation = Propagation.NOT_SUPPORTED)
class RlsDasTabelasTest {

    /** As que existem hoje: se a varredura deixar de achá-las, ela ficou cega. */
    private static final Set<String> CONHECIDAS = Set.of("produto", "produto_codigo_barras", "produto_foto",
            "cliente", "saldo_estoque", "movimentacao_estoque", "usuario", "sessao", "registro_teste");

    private static final String POLITICA = "(tenant_id = tenant_atual())";

    /**
     * As tabelas sem tenant_id, cada uma decidida (docs/seguranca.md, seção 7): a empresa (é o próprio tenant), a
     * tentativa de login (antes do tenant), os municípios do IBGE (dado público) e o histórico do Flyway. Tabela nova
     * sem tenant_id quebra o build até entrar aqui, com o motivo no documento.
     */
    private static final Set<String> SEM_TENANT = Set.of("empresa", "tentativa_login", "municipio",
            "flyway_schema_history");

    /**
     * As únicas tabelas em que o código apaga linha (remover um código de barras do produto, remover o logo, remover a
     * foto do produto).
     */
    private static final Set<String> PODEM_APAGAR = Set.of("produto_codigo_barras", "empresa_logo", "produto_foto");

    /** As duas consultas sem tenant da seção 2. Não crie uma terceira sem registrar no documento. */
    private static final Set<String> SECURITY_DEFINER = Set.of("usuario_para_login", "sessao_por_token");

    @Autowired
    private JdbcTemplate jdbc;

    private List<String> tabelasComTenant() {
        return jdbc.queryForList("""
                select c.relname
                  from pg_class c
                  join pg_namespace n on n.oid = c.relnamespace
                 where n.nspname = 'public'
                   and c.relkind in ('r', 'p')
                   and exists (select 1 from pg_attribute a
                                where a.attrelid = c.oid and a.attname = 'tenant_id' and not a.attisdropped)
                 order by 1
                """, String.class);
    }

    @Test
    void aVarreduraAchaAsTabelasConhecidas() {
        assertThat(tabelasComTenant()).containsAll(CONHECIDAS);
    }

    @Test
    void todaTabelaComTenantTemRlsLigado() {
        List<String> semRls = jdbc.queryForList("""
                select c.relname
                  from pg_class c
                  join pg_namespace n on n.oid = c.relnamespace
                 where n.nspname = 'public' and c.relname = any (?) and not c.relrowsecurity
                """, String.class, (Object) tabelasComTenant().toArray(String[]::new));

        assertThat(semRls).as("tabelas com tenant_id sem row level security").isEmpty();
    }

    /**
     * Exatamente uma política, a de isolamento, para ler e gravar e para todos os papéis. Uma segunda
     * política permissiva somaria (OR) com esta e abriria a tabela.
     */
    @Test
    void todaTabelaComTenantTemSoAPoliticaDeIsolamento() {
        for (String tabela : tabelasComTenant()) {
            List<Map<String, Object>> politicas = jdbc.queryForList("""
                    select policyname, permissive, cmd, roles::text as roles, qual, with_check
                      from pg_policies
                     where schemaname = 'public' and tablename = ?
                    """, tabela);

            assertThat(politicas).as("políticas de " + tabela).hasSize(1);
            assertThat(politicas.getFirst()).as("política de " + tabela)
                    .containsEntry("policyname", "isolamento_tenant")
                    .containsEntry("permissive", "PERMISSIVE")
                    .containsEntry("cmd", "ALL")
                    .containsEntry("roles", "{public}")
                    .containsEntry("qual", POLITICA)
                    .containsEntry("with_check", POLITICA);
        }
    }

    // Volátil, o Postgres a rodaria linha a linha e não usaria índice (docs/seguranca.md, seção 7).
    @Test
    void tenantAtualEhStable() {
        assertThat(jdbc.queryForObject("select provolatile from pg_proc where proname = 'tenant_atual'",
                String.class)).isEqualTo("s");
    }

    // O dono não passa pela RLS: o erp_app não pode ser dono nem ter os direitos de dono de tabela nenhuma.
    @Test
    void erpAppNaoTemDireitosDeDonoDeTabelaNenhuma() {
        List<String> comoDono = jdbc.queryForList("""
                select tablename from pg_tables
                 where schemaname = 'public' and pg_has_role('erp_app', tableowner, 'USAGE')
                """, String.class);

        assertThat(comoDono).isEmpty();
    }

    @Test
    void tabelaSemTenantSoAsDecididas() {
        List<String> semTenant = jdbc.queryForList("""
                select c.relname
                  from pg_class c
                  join pg_namespace n on n.oid = c.relnamespace
                 where n.nspname = 'public' and c.relkind in ('r', 'p')
                   and c.relname <> all (?)
                """, String.class, (Object) tabelasComTenant().toArray(String[]::new));

        assertThat(semTenant).containsExactlyInAnyOrderElementsOf(SEM_TENANT);
    }

    /**
     * A empresa não tem tenant_id (é o próprio tenant), e a RLS dela é outra (V25, docs/seguranca.md, seção 11): ler a
     * própria, ou todas sem tenant (só o provisionamento roda assim); inserir e alterar só a própria.
     */
    @Test
    void aEmpresaTemAsPoliticasDaPropriaEmpresa() {
        assertThat(jdbc.queryForObject("select relrowsecurity from pg_class where relname = 'empresa'",
                Boolean.class)).isTrue();
        List<Map<String, Object>> politicas = jdbc.queryForList("""
                select policyname, permissive, cmd, roles::text as roles, qual, with_check
                  from pg_policies
                 where schemaname = 'public' and tablename = 'empresa'
                 order by policyname
                """);

        assertThat(politicas).extracting(p -> p.get("policyname") + "|" + p.get("permissive") + "|" + p.get("cmd")
                        + "|" + p.get("roles") + "|" + p.get("qual") + "|" + p.get("with_check"))
                .containsExactly(
                        "empresa_alteracao|PERMISSIVE|UPDATE|{public}|(id = tenant_atual())|(id = tenant_atual())",
                        "empresa_insercao|PERMISSIVE|INSERT|{public}|null|(id = tenant_atual())",
                        "empresa_leitura|PERMISSIVE|SELECT|{public}|((id = tenant_atual()) OR (tenant_atual() IS NULL))|null");
        assertThat(tabelasOndeErpAppPode("UPDATE")).contains("empresa");
    }

    // Dado público, igual para todas as empresas: a aplicação só lê (V23).
    @Test
    void erpAppSoLeOsMunicipios() {
        assertThat(tabelasOndeErpAppPode("SELECT")).contains("municipio");
        assertThat(tabelasOndeErpAppPode("INSERT")).doesNotContain("municipio");
        assertThat(tabelasOndeErpAppPode("UPDATE")).doesNotContain("municipio");
    }

    @Test
    void erpAppNaoTemTruncateEmNada() {
        assertThat(tabelasOndeErpAppPode("TRUNCATE")).isEmpty();
    }

    @Test
    void erpAppSoApagaOndeOCodigoApaga() {
        assertThat(tabelasOndeErpAppPode("DELETE")).containsExactlyInAnyOrderElementsOf(PODEM_APAGAR);
    }

    @Test
    void erpAppNaoMexeNoHistoricoDoFlyway() {
        assertThat(jdbc.queryForObject("""
                select has_table_privilege('erp_app', 'flyway_schema_history', 'SELECT, INSERT, UPDATE, DELETE')
                """, Boolean.class)).isFalse();
    }

    @Test
    void asFuncoesSecurityDefinerSaoSoAsDuasConsultasSemTenant() {
        List<String> funcoes = jdbc.queryForList("""
                select p.proname
                  from pg_proc p
                  join pg_namespace n on n.oid = p.pronamespace
                 where n.nspname = 'public' and p.prosecdef
                """, String.class);

        assertThat(funcoes).containsExactlyInAnyOrderElementsOf(SECURITY_DEFINER);
    }

    private List<String> tabelasOndeErpAppPode(String privilegio) {
        return jdbc.queryForList("""
                select c.relname
                  from pg_class c
                  join pg_namespace n on n.oid = c.relnamespace
                 where n.nspname = 'public' and c.relkind in ('r', 'p')
                   and has_table_privilege('erp_app', c.oid, ?)
                """, String.class, privilegio);
    }
}
