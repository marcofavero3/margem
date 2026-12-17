package br.com.devdogstudio.erp.acesso.login;

import br.com.devdogstudio.erp.acesso.login.dto.LoginRealizado;
import br.com.devdogstudio.erp.acesso.login.dto.LoginRequest;
import br.com.devdogstudio.erp.acesso.login.dto.TrocaSenhaRequest;
import br.com.devdogstudio.erp.acesso.sessao.CookieSessao;
import br.com.devdogstudio.erp.acesso.sessao.MotivoEncerramento;
import br.com.devdogstudio.erp.acesso.sessao.SessaoService;
import br.com.devdogstudio.erp.acesso.sessao.UsuarioAutenticado;
import br.com.devdogstudio.erp.acesso.usuario.UsuarioService;
import br.com.devdogstudio.erp.acesso.usuario.dto.UsuarioDaSessao;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Clock;
import java.time.Duration;

/**
 * Login, logout, sessão atual e troca de senha (FND-03). Desenho em docs/seguranca.md.
 * <p>
 * O token da sessão só sai no cookie (Set-Cookie), nunca no corpo de uma resposta.
 */
@RestController
@RequestMapping("/api/auth")
public class AutenticacaoController {

    private final LoginService login;
    private final SessaoService sessoes;
    private final UsuarioService usuarios;
    private final Clock relogio;

    public AutenticacaoController(LoginService login, SessaoService sessoes, UsuarioService usuarios, Clock relogio) {
        this.login = login;
        this.sessoes = sessoes;
        this.usuarios = usuarios;
        this.relogio = relogio;
    }

    /**
     * 200 com os dados do usuário no corpo e o token só no cookie. Com senha provisória, a tela leva o
     * usuário direto para a troca de senha.
     */
    @PostMapping("/login")
    public ResponseEntity<UsuarioDaSessao> entrar(@RequestBody LoginRequest dados, HttpServletRequest request) {
        LoginRealizado realizado = login.entrar(dados.email(), dados.senha(), request.getRemoteAddr(),
                request.getHeader(HttpHeaders.USER_AGENT));
        var cookie = CookieSessao.criar(realizado.token(), Duration.between(relogio.instant(), realizado.expiraEm()));
        var usuario = UsuarioDaSessao.de(realizado.usuarioId(), realizado.nome(), realizado.email(),
                realizado.perfil(), realizado.senhaProvisoria(), realizado.tenantId(), realizado.marca());
        return ResponseEntity.ok().header(HttpHeaders.SET_COOKIE, cookie.toString()).body(usuario);
    }

    /** Encerra a sessão, se houver, e apaga o cookie. Sem sessão, só apaga o cookie: sair duas vezes não é erro. */
    @PostMapping("/logout")
    public ResponseEntity<Void> sair(@AuthenticationPrincipal UsuarioAutenticado usuario) {
        if (usuario != null) {
            sessoes.encerrar(usuario.sessaoId(), MotivoEncerramento.LOGOUT);
        }
        return ResponseEntity.noContent().header(HttpHeaders.SET_COOKIE, CookieSessao.apagar().toString()).build();
    }

    /** Quem está logado. Sem sessão, 401 (com o motivo, se a sessão acabou). Também entrega o cookie do CSRF. */
    @GetMapping("/sessao")
    public UsuarioDaSessao sessao(@AuthenticationPrincipal UsuarioAutenticado usuario) {
        return usuarios.daSessao(usuario.usuarioId());
    }

    @PutMapping("/senha")
    public ResponseEntity<Void> trocarSenha(@AuthenticationPrincipal UsuarioAutenticado usuario,
                                            @Valid @RequestBody TrocaSenhaRequest dados) {
        usuarios.trocarPropriaSenha(usuario.usuarioId(), dados.senhaAtual(), dados.novaSenha());
        return ResponseEntity.noContent().build();
    }

    @ExceptionHandler(LoginRecusadoException.class)
    ProblemDetail loginRecusado(LoginRecusadoException e) {
        ProblemDetail problema = ProblemDetail.forStatusAndDetail(HttpStatus.UNAUTHORIZED, e.getMessage());
        problema.setTitle("Não foi possível entrar");
        return problema;
    }

    @ExceptionHandler(MuitasTentativasException.class)
    ResponseEntity<ProblemDetail> muitasTentativas(MuitasTentativasException e) {
        ProblemDetail problema = ProblemDetail.forStatusAndDetail(HttpStatus.TOO_MANY_REQUESTS, e.getMessage());
        problema.setTitle("Muitas tentativas");
        return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                .header(HttpHeaders.RETRY_AFTER, Long.toString(e.getSegundosParaLiberar()))
                .body(problema);
    }
}
