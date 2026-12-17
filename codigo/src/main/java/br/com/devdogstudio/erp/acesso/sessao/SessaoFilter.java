package br.com.devdogstudio.erp.acesso.sessao;

import br.com.devdogstudio.erp.acesso.sessao.dto.ValidacaoSessao;
import br.com.devdogstudio.erp.compartilhado.seguranca.UsuarioContext;
import br.com.devdogstudio.erp.compartilhado.tenant.TenantContext;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

/**
 * Lê o cookie da sessão, valida e define quem é o usuário e qual é a empresa da requisição: o
 * SecurityContext (permissões), o TenantContext e o UsuarioContext (docs/seguranca.md, seções 1 e 2).
 * <p>
 * Sem cookie, ou com sessão que não vale mais, a requisição segue sem usuário, e quem barra é a regra de
 * acesso do SegurancaConfig, que responde 401. O motivo da recusa fica num atributo da requisição para o
 * 401 dizer por que a sessão acabou.
 * <p>
 * Não é @Component: o Spring Boot o registraria também como filtro do servlet, fora da cadeia do Spring
 * Security. Quem cria é o SegurancaConfig.
 */
public class SessaoFilter extends OncePerRequestFilter {

    /** Sessão que pode usar a API. Sem ela (senha provisória), só as rotas de /api/auth. */
    public static final String SESSAO_COMPLETA = "SESSAO_COMPLETA";
    public static final String SENHA_PROVISORIA = "SENHA_PROVISORIA";

    /** Atributo da requisição com o MotivoEncerramento da sessão recusada, para o 401. */
    public static final String ATRIBUTO_MOTIVO = SessaoFilter.class.getName() + ".motivo";

    private final SessaoService sessoes;

    public SessaoFilter(SessaoService sessoes) {
        this.sessoes = sessoes;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                    FilterChain chain) throws ServletException, IOException {
        try {
            String token = CookieSessao.ler(request);
            if (token != null) {
                ValidacaoSessao validacao = sessoes.validar(token);
                if (validacao.valida()) {
                    autenticar(validacao);
                } else if (validacao.motivoRecusa() != null) {
                    request.setAttribute(ATRIBUTO_MOTIVO, validacao.motivoRecusa());
                }
            }
            chain.doFilter(request, response);
        } finally {
            // A thread volta ao pool: nada desta requisição pode vazar para a próxima.
            SecurityContextHolder.clearContext();
            TenantContext.limpar();
            UsuarioContext.limpar();
        }
    }

    private static void autenticar(ValidacaoSessao validacao) {
        var usuario = new UsuarioAutenticado(validacao.usuarioId(), validacao.tenantId(), validacao.sessaoId(),
                validacao.perfil(), validacao.senhaProvisoria());
        List<GrantedAuthority> permissoes = new ArrayList<>();
        if (validacao.senhaProvisoria()) {
            // Sem as permissões do perfil: até trocar a senha, só as rotas de /api/auth.
            permissoes.add(new SimpleGrantedAuthority(SENHA_PROVISORIA));
        } else {
            permissoes.add(new SimpleGrantedAuthority(SESSAO_COMPLETA));
            validacao.perfil().permissoes()
                    .forEach(permissao -> permissoes.add(new SimpleGrantedAuthority(permissao.name())));
        }

        SecurityContext contexto = SecurityContextHolder.createEmptyContext();
        contexto.setAuthentication(UsernamePasswordAuthenticationToken.authenticated(usuario, null, permissoes));
        SecurityContextHolder.setContext(contexto);
        TenantContext.definir(validacao.tenantId());
        UsuarioContext.definir(validacao.usuarioId());
    }
}
