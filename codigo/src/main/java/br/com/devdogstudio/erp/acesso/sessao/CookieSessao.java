package br.com.devdogstudio.erp.acesso.sessao;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.ResponseCookie;
import org.springframework.web.util.WebUtils;

import java.time.Duration;

/**
 * O cookie que leva o token da sessão (docs/seguranca.md, seção 1). O token só sai aqui, nunca no corpo
 * de uma resposta.
 * <ul>
 *   <li>HttpOnly: script nenhum da página lê o token, nem um XSS.</li>
 *   <li>Secure: só vai por HTTPS (localhost conta como seguro no Chrome e no Edge).</li>
 *   <li>SameSite=Strict: não vai em requisição que outro site dispara.</li>
 *   <li>Path=/api: só vai para a API, não para os arquivos do Angular.</li>
 * </ul>
 */
public final class CookieSessao {

    public static final String NOME = "ERP_SESSAO";
    private static final String CAMINHO = "/api";

    private CookieSessao() {
    }

    /** Vive até a duração máxima da sessão; a inatividade quem confere é o servidor. */
    public static ResponseCookie criar(String token, Duration validade) {
        return base(token).maxAge(validade).build();
    }

    /** Max-Age=0 com os mesmos atributos: o navegador apaga o cookie. */
    public static ResponseCookie apagar() {
        return base("").maxAge(Duration.ZERO).build();
    }

    /** O token que veio na requisição, ou nulo. */
    public static String ler(HttpServletRequest request) {
        Cookie cookie = WebUtils.getCookie(request, NOME);
        return cookie == null || cookie.getValue() == null || cookie.getValue().isBlank() ? null : cookie.getValue();
    }

    private static ResponseCookie.ResponseCookieBuilder base(String valor) {
        return ResponseCookie.from(NOME, valor)
                .httpOnly(true)
                .secure(true)
                .sameSite("Strict")
                .path(CAMINHO);
    }
}
