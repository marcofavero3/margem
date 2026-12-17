package br.com.devdogstudio.erp.acesso.sessao;

import br.com.devdogstudio.erp.acesso.sessao.dto.ValidacaoSessao;
import br.com.devdogstudio.erp.acesso.usuario.Perfil;
import br.com.devdogstudio.erp.compartilhado.seguranca.UsuarioContext;
import br.com.devdogstudio.erp.compartilhado.tenant.TenantContext;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * O SessaoFilter define e limpa o contexto da requisição. Tudo roda na thread do teste, como uma thread
 * do pool que atende uma requisição depois da outra.
 */
class SessaoFilterTest {

    private static final UUID EMPRESA = UUID.fromString("0199c1a0-0000-7000-8000-00000000000a");
    private static final UUID USUARIO = UUID.fromString("0199c1a0-0000-7000-8000-0000000000c1");
    private static final UUID SESSAO = UUID.fromString("0199c1a0-0000-7000-8000-0000000000d1");

    private SessaoService sessoes;
    private SessaoFilter filtro;

    /** O que a requisição enxergou lá dentro, onde ficam o controller e o service. */
    private final AtomicReference<Optional<UUID>> tenantVisto = new AtomicReference<>();
    private final AtomicReference<Optional<UUID>> usuarioVisto = new AtomicReference<>();
    private final AtomicReference<Authentication> autenticacaoVista = new AtomicReference<>();

    private final FilterChain registraOQueViu = (request, response) -> {
        tenantVisto.set(TenantContext.atual());
        usuarioVisto.set(UsuarioContext.atual());
        autenticacaoVista.set(SecurityContextHolder.getContext().getAuthentication());
    };

    @BeforeEach
    void prepara() {
        sessoes = mock(SessaoService.class);
        filtro = new SessaoFilter(sessoes);
        when(sessoes.validar("token-valido")).thenReturn(
                ValidacaoSessao.valida(SESSAO, EMPRESA, USUARIO, Perfil.GERENTE, false));
    }

    @AfterEach
    void limpa() {
        TenantContext.limpar();
        UsuarioContext.limpar();
        SecurityContextHolder.clearContext();
    }

    private static MockHttpServletRequest requisicao(String token) {
        var request = new MockHttpServletRequest("GET", "/api/produtos");
        if (token != null) {
            request.setCookies(new Cookie(CookieSessao.NOME, token));
        }
        return request;
    }

    private void atender(MockHttpServletRequest request, FilterChain chain) throws Exception {
        filtro.doFilter(request, new MockHttpServletResponse(), chain);
    }

    @Test
    void sessaoValidaDefineTenantUsuarioEPermissao() throws Exception {
        atender(requisicao("token-valido"), registraOQueViu);

        assertThat(tenantVisto.get()).contains(EMPRESA);
        assertThat(usuarioVisto.get()).contains(USUARIO);
        var usuario = (UsuarioAutenticado) autenticacaoVista.get().getPrincipal();
        assertThat(usuario.sessaoId()).isEqualTo(SESSAO);
        assertThat(usuario.perfil()).isEqualTo(Perfil.GERENTE);
        // Sessão completa e as permissões do perfil (Gerente).
        assertThat(autenticacaoVista.get().getAuthorities()).extracting(GrantedAuthority::getAuthority)
                .containsExactlyInAnyOrder(SessaoFilter.SESSAO_COMPLETA, "PRODUTO_EDITAR", "ESTOQUE_AJUSTAR",
                        "ESTOQUE_VER_CUSTO", "IMPORTAR_PLANILHA", "FORNECEDOR_EDITAR", "ENTRADA_LANCAR",
                        "CAIXA_OPERAR", "VENDA_DESCONTO_LIVRE", "VENDA_CANCELAR", "CAIXA_SANGRIA", "CAIXA_GERENCIAR",
                        "OS_ABRIR", "OS_EXECUTAR", "OS_CANCELAR", "FINANCEIRO_RECEBER", "FINANCEIRO_GERENCIAR");
    }

    // A requisição seguinte na mesma thread, sem cookie, não enxerga nada da anterior.
    @Test
    void depoisDeUmaRequisicaoAutenticadaASemCookieNaoEnxergaTenantNemUsuario() throws Exception {
        atender(requisicao("token-valido"), (request, response) -> {
        });

        assertThat(TenantContext.atual()).isEmpty();
        assertThat(UsuarioContext.atual()).isEmpty();
        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();

        atender(requisicao(null), registraOQueViu);

        assertThat(tenantVisto.get()).isEmpty();
        assertThat(usuarioVisto.get()).isEmpty();
        assertThat(autenticacaoVista.get()).isNull();
        verify(sessoes, never()).validar(null);
    }

    // Exceção lá dentro (erro do controller, do banco) não deixa o contexto preso na thread.
    @Test
    void limpaOContextoMesmoQuandoARequisicaoFalha() {
        assertThatThrownBy(() -> atender(requisicao("token-valido"), (request, response) -> {
            throw new ServletException("falhou no meio");
        })).isInstanceOf(ServletException.class);

        assertThat(TenantContext.atual()).isEmpty();
        assertThat(UsuarioContext.atual()).isEmpty();
        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
    }

    @Test
    void sessaoRecusadaSegueSemUsuarioEGuardaOMotivoParaO401() throws Exception {
        when(sessoes.validar("token-velho")).thenReturn(ValidacaoSessao.recusada(MotivoEncerramento.EXPIRADA));
        var request = requisicao("token-velho");

        atender(request, registraOQueViu);

        assertThat(tenantVisto.get()).isEmpty();
        assertThat(usuarioVisto.get()).isEmpty();
        assertThat(autenticacaoVista.get()).isNull();
        assertThat(request.getAttribute(SessaoFilter.ATRIBUTO_MOTIVO)).isEqualTo(MotivoEncerramento.EXPIRADA);
    }

    // Dono com senha provisória: nenhuma permissão do perfil até trocar a senha.
    @Test
    void senhaProvisoriaRecebeSoAPermissaoDeTrocarASenha() throws Exception {
        when(sessoes.validar("token-provisorio")).thenReturn(
                ValidacaoSessao.valida(SESSAO, EMPRESA, USUARIO, Perfil.DONO, true));

        atender(requisicao("token-provisorio"), registraOQueViu);

        assertThat(autenticacaoVista.get().getAuthorities()).extracting(GrantedAuthority::getAuthority)
                .containsExactly(SessaoFilter.SENHA_PROVISORIA);
    }

    @Test
    void semCookieNemConsultaASessao() throws Exception {
        atender(requisicao(null), registraOQueViu);

        verify(sessoes, never()).validar(any());
    }
}
