package br.com.devdogstudio.erp.acesso.login;

import br.com.devdogstudio.erp.TestcontainersConfiguration;
import br.com.devdogstudio.erp.acesso.sessao.CookieSessao;
import br.com.devdogstudio.erp.acesso.sessao.SessaoService;
import br.com.devdogstudio.erp.acesso.usuario.Perfil;
import br.com.devdogstudio.erp.acesso.usuario.Permissao;
import br.com.devdogstudio.erp.compartilhado.seguranca.UsuarioContext;
import br.com.devdogstudio.erp.compartilhado.tenant.TenantContext;
import br.com.devdogstudio.erp.teste.UsuariosDeTeste;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.assertj.MockMvcTester;
import org.springframework.test.web.servlet.assertj.MvcTestResult;

import java.util.Arrays;
import java.util.List;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static br.com.devdogstudio.erp.teste.UsuariosDeTeste.comCookie;
import static org.assertj.core.api.Assertions.assertThat;
import static br.com.devdogstudio.erp.teste.UsuariosDeTeste.comCsrf;

/**
 * Login, sessão, CSRF e logout pela API, contra o Postgres do Testcontainers (docs/seguranca.md, seções 1,
 * 3 e 6).
 */
@SpringBootTest
@AutoConfigureMockMvc
@Import(TestcontainersConfiguration.class)
class AutenticacaoControllerTest {

    private static final UUID EMPRESA = UUID.fromString("0199c1a0-0000-7000-8000-00000000000a");
    private static final String EMAIL = "dono@lojaa.com.br";
    private static final String SENHA = UsuariosDeTeste.SENHA;

    @Autowired
    private MockMvcTester mvc;

    @Autowired
    private JdbcTemplate jdbc;

    @Autowired
    private SessaoService sessoes;

    private UsuariosDeTeste usuarios;
    private UUID dono;

    @BeforeEach
    void criaEmpresaEUsuario() {
        jdbc.update("""
                insert into empresa (id, razao_social, cnpj, regime_tributario, criado_em, atualizado_em)
                values (?, 'Loja A Ltda', '11222333000181', 'SIMPLES_NACIONAL', now(), now())
                """, EMPRESA);
        usuarios = new UsuariosDeTeste(jdbc, sessoes);
        dono = usuarios.criar(EMPRESA, Perfil.DONO, EMAIL);
    }

    @AfterEach
    void limpa() {
        usuarios.limpar();
        jdbc.update("delete from empresa");
    }

    private MvcTestResult login(String email, String senha) {
        return mvc.post().uri("/api/auth/login")
                .with(comCsrf())
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                        { "email": "%s", "senha": "%s" }
                        """.formatted(email, senha))
                .exchange();
    }

    /** O Set-Cookie do nome pedido, como o navegador recebe. */
    private static String setCookie(MvcTestResult resposta, String nome) {
        List<String> cabecalhos = resposta.getResponse().getHeaders(HttpHeaders.SET_COOKIE);
        return cabecalhos.stream().filter(c -> c.startsWith(nome + "=")).findFirst()
                .orElseThrow(() -> new AssertionError("Sem Set-Cookie " + nome + " em " + cabecalhos));
    }

    private static String valorDoCookie(String setCookie) {
        Matcher valor = Pattern.compile("^[^=]+=([^;]*)").matcher(setCookie);
        assertThat(valor.find()).isTrue();
        return valor.group(1);
    }

    private Cookie entrarPelaApi() {
        var resposta = login(EMAIL, SENHA);
        assertThat(resposta).hasStatus(HttpStatus.OK);
        return new Cookie(CookieSessao.NOME, valorDoCookie(setCookie(resposta, CookieSessao.NOME)));
    }

    // ---- CSRF: o fluxo do Angular (docs/seguranca.md, seção 1) ----

    // O HttpClient do Angular lê o cookie XSRF-TOKEN e devolve o valor puro no header X-XSRF-TOKEN.
    @Test
    void fluxoDoAngularGetDaSessaoEntregaOCookieEOLoginComOValorPuroPassa() {
        var sessao = mvc.get().uri("/api/auth/sessao").exchange();
        assertThat(sessao).hasStatus(HttpStatus.UNAUTHORIZED);
        String xsrf = valorDoCookie(setCookie(sessao, "XSRF-TOKEN"));
        assertThat(xsrf).isNotBlank();
        // O JS precisa ler este cookie: ele não pode ser HttpOnly, e o Path é "/" para a página enxergá-lo.
        // Conferido no objeto Cookie: o repositório do Spring grava o SameSite como atributo do Cookie, que
        // o Tomcat escreve no Set-Cookie e o MockHttpServletResponse não.
        Cookie cookieXsrf = sessao.getResponse().getCookie("XSRF-TOKEN");
        assertThat(cookieXsrf.isHttpOnly()).isFalse();
        assertThat(cookieXsrf.getPath()).isEqualTo("/");
        assertThat(cookieXsrf.getSecure()).isTrue();
        assertThat(cookieXsrf.getAttribute("SameSite")).isEqualTo("Strict");

        var comHeader = mvc.post().uri("/api/auth/login")
                .cookie(new Cookie("XSRF-TOKEN", xsrf))
                .header("X-XSRF-TOKEN", xsrf)
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                        { "email": "%s", "senha": "%s" }
                        """.formatted(EMAIL, SENHA))
                .exchange();
        assertThat(comHeader).hasStatus(HttpStatus.OK);

        var semHeader = mvc.post().uri("/api/auth/login")
                .cookie(new Cookie("XSRF-TOKEN", xsrf))
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                        { "email": "%s", "senha": "%s" }
                        """.formatted(EMAIL, SENHA))
                .exchange();
        assertThat(semHeader).hasStatus(HttpStatus.FORBIDDEN);
        assertThat(semHeader).bodyJson().extractingPath("$.detail")
                .isEqualTo("Requisição recusada por segurança. Recarregue a página e tente de novo.");
    }

    @Test
    void headerComValorDiferenteDoCookieDa403() {
        var sessao = mvc.get().uri("/api/auth/sessao").exchange();
        String xsrf = valorDoCookie(setCookie(sessao, "XSRF-TOKEN"));

        var resposta = mvc.post().uri("/api/auth/login")
                .cookie(new Cookie("XSRF-TOKEN", xsrf))
                .header("X-XSRF-TOKEN", "outro-valor")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{}")
                .exchange();

        assertThat(resposta).hasStatus(HttpStatus.FORBIDDEN);
    }

    @Test
    void postComSessaoESemCsrfDa403() {
        Cookie sessao = entrarPelaApi();

        var resposta = mvc.post().uri("/api/clientes").cookie(sessao)
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                        { "tipo": "PF", "nome": "Maria" }
                        """)
                .exchange();

        assertThat(resposta).hasStatus(HttpStatus.FORBIDDEN);
    }

    // ---- Login ----

    // O token só sai no cookie, nunca no corpo; o cookie vai com todos os atributos (seção 1).
    @Test
    void loginCertoMandaOTokenSoNoCookieComOsAtributos() throws Exception {
        var resposta = login(" Dono@LojaA.com.br ", SENHA);

        assertThat(resposta).hasStatus(HttpStatus.OK);
        assertThat(resposta).bodyJson().extractingPath("$.usuarioId").isEqualTo(dono.toString());
        assertThat(resposta).bodyJson().extractingPath("$.email").isEqualTo(EMAIL);
        assertThat(resposta).bodyJson().extractingPath("$.perfil").isEqualTo("DONO");
        assertThat(resposta).bodyJson().extractingPath("$.senhaProvisoria").isEqualTo(false);
        assertThat(resposta).bodyJson().extractingPath("$.empresaId").isEqualTo(EMPRESA.toString());
        // As permissões do perfil, para a tela esconder o que ele não pode (o Dono tem todas, na ordem do enum).
        assertThat(resposta).bodyJson().extractingPath("$.permissoes").asArray()
                .containsExactly(Arrays.stream(Permissao.values()).map(Enum::name).toArray());
        assertThat(resposta).bodyJson().doesNotHavePath("$.token");

        String cookie = setCookie(resposta, CookieSessao.NOME);
        String token = valorDoCookie(cookie);
        assertThat(token).hasSize(43);
        assertThat(resposta.getResponse().getContentAsString()).doesNotContain(token);
        assertThat(cookie).contains("; HttpOnly").contains("; Secure").contains("; SameSite=Strict")
                .contains("; Path=/api");
        // Vive até a duração máxima da sessão (12 h).
        assertThat(cookie).containsPattern("; Max-Age=4319[0-9]|; Max-Age=43200");
    }

    @Test
    void senhaErradaDa401() {
        var resposta = login(EMAIL, "senha-errada");

        assertThat(resposta).hasStatus(HttpStatus.UNAUTHORIZED);
        assertThat(resposta).bodyJson().extractingPath("$.detail").isEqualTo("E-mail ou senha incorretos");
        assertThat(resposta.getResponse().getHeaders(HttpHeaders.SET_COOKIE))
                .noneMatch(c -> c.startsWith(CookieSessao.NOME + "="));
    }

    @Test
    void emailComFormatoInvalidoDaOMesmo401() {
        var resposta = login("sem arroba", SENHA);

        assertThat(resposta).hasStatus(HttpStatus.UNAUTHORIZED);
        assertThat(resposta).bodyJson().extractingPath("$.detail").isEqualTo("E-mail ou senha incorretos");
    }

    @Test
    void usuarioInativoDa401ComAMensagemPropria() {
        jdbc.update("update usuario set ativo = false where id = ?", dono);

        var resposta = login(EMAIL, SENHA);

        assertThat(resposta).hasStatus(HttpStatus.UNAUTHORIZED);
        assertThat(resposta).bodyJson().extractingPath("$.detail")
                .isEqualTo("Seu acesso foi desativado. Fale com o responsável pela loja.");
    }

    @Test
    void sextaTentativaDa429ComRetryAfter() {
        for (int i = 0; i < 5; i++) {
            assertThat(login(EMAIL, "senha-errada")).hasStatus(HttpStatus.UNAUTHORIZED);
        }

        var resposta = login(EMAIL, SENHA);

        assertThat(resposta).hasStatus(HttpStatus.TOO_MANY_REQUESTS);
        assertThat(resposta).bodyJson().extractingPath("$.detail")
                .isEqualTo("Muitas tentativas. Aguarde alguns minutos.");
        assertThat(Long.parseLong(resposta.getResponse().getHeader(HttpHeaders.RETRY_AFTER))).isBetween(1L, 900L);
    }

    // ---- Requisição sem sessão ou com sessão que acabou (401) ----

    @Test
    void semLoginDa401() {
        var resposta = mvc.get().uri("/api/produtos").exchange();

        assertThat(resposta).hasStatus(HttpStatus.UNAUTHORIZED);
        assertThat(resposta).bodyJson().extractingPath("$.detail").isEqualTo("Faça login para continuar.");
        assertThat(resposta).bodyJson().doesNotHavePath("$.motivo");
    }

    @Test
    void cookieComTokenDesconhecidoDa401EApagaOCookie() {
        var resposta = mvc.get().uri("/api/produtos")
                .cookie(new Cookie(CookieSessao.NOME, "token-que-nao-existe")).exchange();

        assertThat(resposta).hasStatus(HttpStatus.UNAUTHORIZED);
        assertThat(setCookie(resposta, CookieSessao.NOME)).contains("Max-Age=0");
    }

    @Test
    void sessaoExpiradaDa401ComOMotivo() {
        Cookie sessao = entrarPelaApi();
        jdbc.update("update sessao set ultimo_uso_em = now() - interval '3 hours'");

        var resposta = mvc.get().uri("/api/produtos").cookie(sessao).exchange();

        assertThat(resposta).hasStatus(HttpStatus.UNAUTHORIZED);
        assertThat(resposta).bodyJson().extractingPath("$.motivo").isEqualTo("EXPIRADA");
        assertThat(resposta).bodyJson().extractingPath("$.detail")
                .isEqualTo("Sua sessão expirou. Entre de novo para continuar.");
        assertThat(setCookie(resposta, CookieSessao.NOME)).contains("Max-Age=0");
    }

    @Test
    void loginEmOutroLugarDerrubaAPrimeiraSessaoComOMotivo() {
        Cookie primeira = entrarPelaApi();
        Cookie segunda = entrarPelaApi();

        var resposta = mvc.get().uri("/api/produtos").cookie(primeira).exchange();

        assertThat(resposta).hasStatus(HttpStatus.UNAUTHORIZED);
        assertThat(resposta).bodyJson().extractingPath("$.motivo").isEqualTo("NOVO_LOGIN");
        assertThat(mvc.get().uri("/api/produtos").cookie(segunda).exchange()).hasStatus(HttpStatus.OK);
    }

    // ---- Sessão atual ----

    @Test
    void sessaoDevolveQuemEstaLogado() {
        Cookie sessao = entrarPelaApi();

        var resposta = mvc.get().uri("/api/auth/sessao").cookie(sessao).exchange();

        assertThat(resposta).hasStatus(HttpStatus.OK);
        assertThat(resposta).bodyJson().extractingPath("$.usuarioId").isEqualTo(dono.toString());
        assertThat(resposta).bodyJson().extractingPath("$.nome").isEqualTo("Usuário DONO");
        assertThat(resposta).bodyJson().doesNotHavePath("$.token");
    }

    // A sessão de um Gerente traz só as permissões dele: sem USUARIO_GERENCIAR, a tela não oferece os usuários.
    @Test
    void sessaoDoGerenteTrazAsPermissoesDoPerfil() {
        UUID gerente = usuarios.criar(EMPRESA, Perfil.GERENTE, "gerente@lojaa.com.br");

        var resposta = mvc.get().uri("/api/auth/sessao").cookie(usuarios.sessao(EMPRESA, gerente)).exchange();

        assertThat(resposta).hasStatus(HttpStatus.OK);
        assertThat(resposta).bodyJson().extractingPath("$.permissoes").asArray()
                .containsExactly(Perfil.GERENTE.permissoes().stream().map(Enum::name).toArray())
                .doesNotContain("USUARIO_GERENCIAR");
    }

    // O SessaoFilter limpa os contextos no fim: a thread volta ao pool sem tenant nem usuário.
    @Test
    void depoisDaRequisicaoAutenticadaAThreadNaoGuardaTenantNemUsuario() {
        Cookie sessao = entrarPelaApi();

        assertThat(mvc.get().uri("/api/produtos").cookie(sessao).exchange()).hasStatus(HttpStatus.OK);

        // O MockMvc atende na thread do teste: é a mesma thread que a próxima requisição usaria.
        assertThat(TenantContext.atual()).isEmpty();
        assertThat(UsuarioContext.atual()).isEmpty();
        assertThat(mvc.get().uri("/api/produtos").exchange()).hasStatus(HttpStatus.UNAUTHORIZED);
    }

    // ---- Senha provisória (seção 3) ----

    @Test
    void senhaProvisoriaSoDeixaVerASessaoETrocarASenha() {
        jdbc.update("update usuario set senha_provisoria = true where id = ?", dono);
        Cookie sessao = entrarPelaApi();

        var produtos = mvc.get().uri("/api/produtos").cookie(sessao).exchange();
        assertThat(produtos).hasStatus(HttpStatus.FORBIDDEN);
        assertThat(produtos).bodyJson().extractingPath("$.detail").isEqualTo("Troque a senha provisória para continuar.");
        // A tela decide pelo código, não pela frase (o interceptor do front).
        assertThat(produtos).bodyJson().extractingPath("$.codigo").isEqualTo("SENHA_PROVISORIA");
        var atual = mvc.get().uri("/api/auth/sessao").cookie(sessao).exchange();
        assertThat(atual).hasStatus(HttpStatus.OK);
        assertThat(atual).bodyJson().extractingPath("$.senhaProvisoria").isEqualTo(true);
        // Como no SessaoFilter: até trocar a senha, nenhuma permissão.
        assertThat(atual).bodyJson().extractingPath("$.permissoes").asArray().isEmpty();

        var troca = mvc.put().uri("/api/auth/senha").with(comCookie(sessao))
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                        { "senhaAtual": "%s", "novaSenha": "senha-nova-da-loja" }
                        """.formatted(SENHA))
                .exchange();
        assertThat(troca).hasStatus(HttpStatus.NO_CONTENT);

        // A mesma sessão continua, agora completa, e a sessão passa a trazer as permissões.
        assertThat(mvc.get().uri("/api/produtos").cookie(sessao).exchange()).hasStatus(HttpStatus.OK);
        assertThat(mvc.get().uri("/api/auth/sessao").cookie(sessao).exchange()).bodyJson()
                .extractingPath("$.permissoes").asArray().contains("USUARIO_GERENCIAR");
        assertThat(login(EMAIL, "senha-nova-da-loja")).hasStatus(HttpStatus.OK);
    }

    @Test
    void trocaDeSenhaRecusaAtualErradaNovaCurtaEIgual() {
        Cookie sessao = entrarPelaApi();

        assertCampo422(trocar(sessao, "senha-errada", "senha-nova-da-loja"), "senhaAtual", "A senha atual não confere");
        assertCampo422(trocar(sessao, SENHA, "curta"), "novaSenha", "A senha precisa ter pelo menos 8 caracteres");
        assertCampo422(trocar(sessao, SENHA, SENHA), "novaSenha", "A nova senha precisa ser diferente da atual");
        assertThat(trocar(sessao, "", "")).hasStatus(HttpStatus.BAD_REQUEST);
    }

    private MvcTestResult trocar(Cookie sessao, String atual, String nova) {
        return mvc.put().uri("/api/auth/senha").with(comCookie(sessao))
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                        { "senhaAtual": "%s", "novaSenha": "%s" }
                        """.formatted(atual, nova))
                .exchange();
    }

    private static void assertCampo422(MvcTestResult resposta, String campo, String mensagem) {
        assertThat(resposta).hasStatus(HttpStatus.UNPROCESSABLE_CONTENT);
        assertThat(resposta).bodyJson().extractingPath("$.erros[0].campo").isEqualTo(campo);
        assertThat(resposta).bodyJson().extractingPath("$.erros[0].mensagem").isEqualTo(mensagem);
    }

    // ---- Logout ----

    @Test
    void logoutEncerraASessaoEApagaOCookie() {
        Cookie sessao = entrarPelaApi();

        var resposta = mvc.post().uri("/api/auth/logout").with(comCookie(sessao)).exchange();

        assertThat(resposta).hasStatus(HttpStatus.NO_CONTENT);
        // Mesmos atributos e Max-Age=0: o navegador apaga o cookie.
        assertThat(setCookie(resposta, CookieSessao.NOME)).startsWith(CookieSessao.NOME + "=;")
                .contains("; Max-Age=0").contains("; Path=/api").contains("; HttpOnly").contains("; Secure")
                .contains("; SameSite=Strict");
        var depois = mvc.get().uri("/api/produtos").cookie(sessao).exchange();
        assertThat(depois).hasStatus(HttpStatus.UNAUTHORIZED);
        assertThat(depois).bodyJson().extractingPath("$.motivo").isEqualTo("LOGOUT");
    }

    @Test
    void logoutSemSessaoSoApagaOCookie() {
        var resposta = mvc.post().uri("/api/auth/logout").with(comCsrf()).exchange();

        assertThat(resposta).hasStatus(HttpStatus.NO_CONTENT);
        assertThat(setCookie(resposta, CookieSessao.NOME)).contains("Max-Age=0");
    }

    // Fora de /api, só o GET do front (index.html e arquivos, sem login: SpaConfig, passo 11m). Qualquer outro
    // método continua recusado: sem login dá 401, e com login, 403.
    @Test
    void foraDaApiSoOGetDoFront() {
        assertThat(mvc.get().uri("/qualquer-coisa").exchange()).hasStatusOk();
        assertThat(mvc.post().uri("/qualquer-coisa").with(comCsrf()).exchange())
                .hasStatus(HttpStatus.UNAUTHORIZED);
        assertThat(mvc.post().uri("/qualquer-coisa").with(comCookie(entrarPelaApi())).exchange())
                .hasStatus(HttpStatus.FORBIDDEN);
    }
}
