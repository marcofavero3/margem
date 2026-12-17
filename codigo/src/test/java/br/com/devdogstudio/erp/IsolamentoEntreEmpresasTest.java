package br.com.devdogstudio.erp;

import br.com.devdogstudio.erp.acesso.sessao.SessaoService;
import br.com.devdogstudio.erp.acesso.usuario.Perfil;
import br.com.devdogstudio.erp.teste.UsuariosDeTeste;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.assertj.MockMvcTester;
import org.springframework.test.web.servlet.assertj.MvcTestResult;
import tools.jackson.databind.json.JsonMapper;

import java.util.UUID;

import static br.com.devdogstudio.erp.teste.UsuariosDeTeste.comCookie;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * RNF-02: um usuário logado numa empresa tenta ler e mexer em dado de outra empresa, e não consegue.
 * A empresa vem só da sessão: não há nada na requisição com que o usuário escolha a empresa.
 */
@SpringBootTest
@AutoConfigureMockMvc
@Import(TestcontainersConfiguration.class)
class IsolamentoEntreEmpresasTest {

    private static final UUID EMPRESA_A = UUID.fromString("0199c1a0-0000-7000-8000-00000000000a");
    private static final UUID EMPRESA_B = UUID.fromString("0199c1a0-0000-7000-8000-00000000000b");

    @Autowired
    private MockMvcTester mvc;

    @Autowired
    private JdbcTemplate jdbc;

    @Autowired
    private SessaoService sessoes;

    private final JsonMapper json = JsonMapper.builder().build();
    private UsuariosDeTeste usuarios;
    private Cookie donoDeA;
    private Cookie donoDeB;

    @BeforeEach
    void criaEmpresasEUsuarios() {
        String sql = """
                insert into empresa (id, razao_social, cnpj, regime_tributario, criado_em, atualizado_em)
                values (?, ?, ?, 'SIMPLES_NACIONAL', now(), now())
                """;
        jdbc.update(sql, EMPRESA_A, "Loja A Ltda", "11222333000181");
        jdbc.update(sql, EMPRESA_B, "Loja B Ltda", "12ABC34501DE35");
        usuarios = new UsuariosDeTeste(jdbc, sessoes);
        donoDeA = usuarios.entrar(EMPRESA_A, Perfil.DONO);
        donoDeB = usuarios.entrar(EMPRESA_B, Perfil.DONO);
    }

    @AfterEach
    void limpa() {
        jdbc.execute("truncate reserva_estoque, movimentacao_estoque, saldo_estoque");
        jdbc.update("delete from entrada_item");
        jdbc.update("delete from entrada");
        jdbc.update("delete from numeracao");
        jdbc.update("delete from produto_codigo_barras");
        jdbc.update("delete from produto");
        jdbc.update("delete from cliente");
        jdbc.update("delete from fornecedor");
        usuarios.limpar();
        jdbc.update("delete from empresa");
    }

    private MvcTestResult post(Cookie sessao, String caminho, String corpo) {
        return mvc.post().uri(caminho).with(comCookie(sessao))
                .contentType(MediaType.APPLICATION_JSON).content(corpo).exchange();
    }

    private MvcTestResult get(Cookie sessao, String caminho) {
        return mvc.get().uri(caminho).cookie(sessao).exchange();
    }

    private String id(MvcTestResult criado) throws Exception {
        assertThat(criado).hasStatus(HttpStatus.CREATED);
        return json.readTree(criado.getResponse().getContentAsString()).get("id").asString();
    }

    @Test
    void usuarioDaEmpresaANaoLeNemMexeNoQueEhDaEmpresaB() throws Exception {
        // A empresa B cadastra produto, cliente, fornecedor e estoque, pela API, com o usuário dela.
        String produtoDeB = id(post(donoDeB, "/api/produtos", """
                { "descricao": "Mouse da loja B", "codigoInterno": "MOU-B", "unidade": "UN", "precoVenda": 10 }
                """));
        String clienteDeB = id(post(donoDeB, "/api/clientes", """
                { "tipo": "PF", "nome": "Cliente da loja B" }
                """));
        String fornecedorDeB = id(post(donoDeB, "/api/fornecedores", """
                { "nome": "Fornecedor da loja B", "documento": "11.222.333/0001-81" }
                """));
        assertThat(post(donoDeB, "/api/estoque/produtos/" + produtoDeB + "/lancamentos", """
                { "tipo": "AJUSTE_POSITIVO", "quantidade": 5, "custoUnitario": 3, "motivo": "Saldo inicial" }
                """)).hasStatus(HttpStatus.CREATED);
        String entradaDeB = id(post(donoDeB, "/api/estoque/entradas", """
                { "fornecedorId": "%s", "comNota": true, "numeroNota": 1234,
                  "itens": [{ "produtoId": "%s", "quantidade": 2, "custoUnitario": 3 }] }
                """.formatted(fornecedorDeB, produtoDeB)));

        // O usuário da empresa A não acha nada disso: para ele, não existe (404).
        assertThat(get(donoDeA, "/api/produtos/" + produtoDeB)).hasStatus(HttpStatus.NOT_FOUND);
        assertThat(get(donoDeA, "/api/clientes/" + clienteDeB)).hasStatus(HttpStatus.NOT_FOUND);
        assertThat(get(donoDeA, "/api/estoque/produtos/" + produtoDeB + "/saldo")).hasStatus(HttpStatus.NOT_FOUND);
        assertThat(get(donoDeA, "/api/estoque/produtos/" + produtoDeB + "/kardex")).hasStatus(HttpStatus.NOT_FOUND);
        assertThat(get(donoDeA, "/api/produtos?termo=MOU-B")).bodyJson()
                .extractingPath("$.itens").asArray().isEmpty();
        assertThat(get(donoDeA, "/api/clientes?termo=loja")).bodyJson()
                .extractingPath("$.itens").asArray().isEmpty();
        assertThat(get(donoDeA, "/api/fornecedores/" + fornecedorDeB)).hasStatus(HttpStatus.NOT_FOUND);
        assertThat(get(donoDeA, "/api/estoque/entradas/" + entradaDeB)).hasStatus(HttpStatus.NOT_FOUND);
        assertThat(get(donoDeA, "/api/estoque/entradas")).bodyJson()
                .extractingPath("$.itens").asArray().isEmpty();
        assertThat(get(donoDeA, "/api/fornecedores?termo=loja")).bodyJson()
                .extractingPath("$.itens").asArray().isEmpty();
        // Pelo documento exato também não: a busca por CNPJ passa pelo mesmo filtro de tenant.
        assertThat(get(donoDeA, "/api/fornecedores?termo=11222333000181")).bodyJson()
                .extractingPath("$.itens").asArray().isEmpty();

        // Nem mexe.
        assertThat(post(donoDeA, "/api/estoque/produtos/" + produtoDeB + "/lancamentos", """
                { "tipo": "AJUSTE_NEGATIVO", "quantidade": 5, "motivo": "Tentativa" }
                """)).hasStatus(HttpStatus.NOT_FOUND);
        assertThat(post(donoDeA, "/api/produtos/" + produtoDeB + "/inativar", "")).hasStatus(HttpStatus.NOT_FOUND);
        assertThat(post(donoDeA, "/api/clientes/" + clienteDeB + "/inativar", "")).hasStatus(HttpStatus.NOT_FOUND);
        assertThat(post(donoDeA, "/api/fornecedores/" + fornecedorDeB + "/inativar", "")).hasStatus(HttpStatus.NOT_FOUND);
        assertThat(post(donoDeA, "/api/estoque/entradas/" + entradaDeB + "/cancelar", """
                { "motivo": "Tentativa" }
                """)).hasStatus(HttpStatus.NOT_FOUND);
        // Nem lança entrada com o fornecedor ou o produto de B: para A, eles não existem.
        assertThat(post(donoDeA, "/api/estoque/entradas", """
                { "fornecedorId": "%s", "comNota": false,
                  "itens": [{ "produtoId": "%s", "quantidade": 1, "custoUnitario": 1 }] }
                """.formatted(fornecedorDeB, produtoDeB))).hasStatus(HttpStatus.UNPROCESSABLE_CONTENT);

        // Para a empresa B, tudo continua lá, intacto.
        assertThat(get(donoDeB, "/api/produtos/" + produtoDeB)).bodyJson().extractingPath("$.ativo").isEqualTo(true);
        assertThat(get(donoDeB, "/api/clientes/" + clienteDeB)).bodyJson().extractingPath("$.ativo").isEqualTo(true);
        assertThat(get(donoDeB, "/api/fornecedores/" + fornecedorDeB)).bodyJson().extractingPath("$.ativo").isEqualTo(true);
        assertThat(get(donoDeB, "/api/estoque/produtos/" + produtoDeB + "/saldo")).bodyJson()
                .extractingPath("$.quantidade").isEqualTo("7.000");
        assertThat(get(donoDeB, "/api/estoque/entradas/" + entradaDeB)).bodyJson()
                .extractingPath("$.situacao").isEqualTo("LANCADA");
    }

    // A gestão de usuários do Dono só enxerga a própria empresa: usuário de outra é 404 em toda ação.
    @Test
    void donoDaEmpresaANaoVeNemMexeNosUsuariosDaEmpresaB() throws Exception {
        UUID vendedorDeB = usuarios.criar(EMPRESA_B, Perfil.VENDEDOR_CAIXA, "vendedor@lojab.com.br");
        Cookie sessaoDoVendedorDeB = usuarios.sessao(EMPRESA_B, vendedorDeB);
        var antes = jdbc.queryForMap("select versao, senha_hash, nome, perfil from usuario where id = ?", vendedorDeB);
        String deB = "/api/usuarios/" + vendedorDeB;

        // Na lista, nem com os inativos; nas sessões, nem a sessão aberta de B.
        assertThat(get(donoDeA, "/api/usuarios?incluirInativos=true")).bodyJson().extractingPath("$[*].email")
                .asArray().noneMatch(email -> email.toString().endsWith("@lojab.com.br")).hasSize(1);
        assertThat(get(donoDeA, "/api/usuarios/sessoes")).bodyJson().extractingPath("$[*].usuarioId")
                .asArray().doesNotContain(vendedorDeB.toString()).hasSize(1);

        // Ver, editar, inativar, ativar, redefinir a senha e encerrar a sessão: para A, o usuário de B não existe.
        assertThat(get(donoDeA, deB)).hasStatus(HttpStatus.NOT_FOUND);
        assertThat(mvc.put().uri(deB).with(comCookie(donoDeA)).contentType(MediaType.APPLICATION_JSON).content("""
                { "nome": "Invadido", "perfil": "DONO", "versao": 0 }
                """).exchange()).hasStatus(HttpStatus.NOT_FOUND);
        assertThat(post(donoDeA, deB + "/inativar", "")).hasStatus(HttpStatus.NOT_FOUND);
        assertThat(post(donoDeA, deB + "/ativar", "")).hasStatus(HttpStatus.NOT_FOUND);
        var redefinir = post(donoDeA, deB + "/redefinir-senha", "");
        assertThat(redefinir).hasStatus(HttpStatus.NOT_FOUND);
        assertThat(redefinir.getResponse().getContentAsString()).doesNotContain("senhaGerada");
        assertThat(post(donoDeA, deB + "/encerrar-sessao", "")).hasStatus(HttpStatus.NOT_FOUND);

        // Para a empresa B, nada mudou: a sessão do vendedor continua valendo, e o cadastro e a senha são os mesmos.
        assertThat(get(sessaoDoVendedorDeB, "/api/auth/sessao")).hasStatus(HttpStatus.OK);
        assertThat(jdbc.queryForMap("select versao, senha_hash, nome, perfil from usuario where id = ?", vendedorDeB))
                .isEqualTo(antes);
        assertThat(jdbc.queryForObject("select ativo and not senha_provisoria from usuario where id = ?",
                Boolean.class, vendedorDeB)).isTrue();
        assertThat(get(donoDeB, deB)).bodyJson().extractingPath("$.ativo").isEqualTo(true);
    }

    // Um header com o id de outra empresa (como o X-Tenant-Id provisório) não muda nada: a empresa é a da sessão.
    @Test
    void headerAntigoComOutraEmpresaEhIgnorado() throws Exception {
        String produtoDeB = id(post(donoDeB, "/api/produtos", """
                { "descricao": "Mouse da loja B", "unidade": "UN", "precoVenda": 10 }
                """));

        var resposta = mvc.get().uri("/api/produtos/" + produtoDeB).cookie(donoDeA)
                .header("X-Tenant-Id", EMPRESA_B.toString()).exchange();

        assertThat(resposta).hasStatus(HttpStatus.NOT_FOUND);
    }
}
