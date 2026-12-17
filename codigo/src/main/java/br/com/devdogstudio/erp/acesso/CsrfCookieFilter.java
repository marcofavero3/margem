package br.com.devdogstudio.erp.acesso;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * Faz o cookie XSRF-TOKEN sair em toda resposta (docs/seguranca.md, seção 1).
 * <p>
 * O Spring Security só grava o cookie quando alguém lê o token, e numa API JSON ninguém lê: sem este
 * filtro, o Angular nunca receberia o cookie, e o primeiro POST (o login) daria 403. Ler o token aqui,
 * logo depois do CsrfFilter, gera e grava o cookie quando ele ainda não existe. Também sai no 401 do
 * GET /api/auth/sessao, que é como a tela pega o cookie antes de logar.
 * <p>
 * Não é @Component, pelo mesmo motivo do SessaoFilter.
 */
public class CsrfCookieFilter extends OncePerRequestFilter {

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                    FilterChain chain) throws ServletException, IOException {
        if (request.getAttribute(CsrfToken.class.getName()) instanceof CsrfToken token) {
            token.getToken();
        }
        chain.doFilter(request, response);
    }
}
