package br.com.devdogstudio.erp.acesso.login;

import br.com.devdogstudio.erp.acesso.login.dto.LoginRealizado;
import br.com.devdogstudio.erp.acesso.sessao.SessaoService;
import br.com.devdogstudio.erp.acesso.sessao.dto.SessaoAberta;
import br.com.devdogstudio.erp.acesso.usuario.PoliticaSenha;
import br.com.devdogstudio.erp.acesso.usuario.Usuario;
import br.com.devdogstudio.erp.acesso.usuario.UsuarioRepository;
import br.com.devdogstudio.erp.acesso.usuario.UsuarioRepository.UsuarioParaLogin;
import br.com.devdogstudio.erp.compartilhado.erro.RegraNegocioException;
import br.com.devdogstudio.erp.compartilhado.tenant.TenantContext;
import br.com.devdogstudio.erp.empresa.EmpresaService;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.domain.Limit;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionOperations;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;

/**
 * Login com e-mail e senha (FND-03) e limite de tentativas (RNF-04). Desenho em docs/seguranca.md,
 * seções 2, 3 e 6.
 */
@Service
public class LoginService {

    static final String EMAIL_OU_SENHA_INCORRETOS = "E-mail ou senha incorretos";
    static final String USUARIO_INATIVO = "Seu acesso foi desativado. Fale com o responsável pela loja.";
    static final String EMPRESA_INATIVA = "O acesso desta loja está suspenso. Fale com o suporte.";

    static final Duration JANELA = JanelaDeTentativas.JANELA;
    static final int LIMITE_POR_EMAIL = JanelaDeTentativas.LIMITE;
    static final int LIMITE_POR_IP = 20;

    private static final int TAMANHO_EMAIL = 254;
    private static final int TAMANHO_IP = 45;

    private final UsuarioRepository usuarios;
    private final TentativaLoginRepository tentativas;
    private final SessaoService sessoes;
    private final PasswordEncoder codificador;
    private final TransactionOperations transacao;
    private final TetoDeLogins teto;
    private final Clock relogio;
    private final boolean limitePorIpAtivo;
    private final EmpresaService empresas;

    /**
     * Hash de uma senha qualquer, com o mesmo custo dos hashes reais. Quando o e-mail não existe, a senha
     * é conferida contra ele: o tempo de resposta não denuncia quem tem cadastro.
     */
    private final String hashFixo;

    public LoginService(UsuarioRepository usuarios, TentativaLoginRepository tentativas, SessaoService sessoes,
                        PasswordEncoder codificador, TransactionOperations transacao, TetoDeLogins teto,
                        Clock relogio, @Value("${erp.login.limite-por-ip.ativo}") boolean limitePorIpAtivo,
                        EmpresaService empresas) {
        this.usuarios = usuarios;
        this.empresas = empresas;
        this.tentativas = tentativas;
        this.sessoes = sessoes;
        this.codificador = codificador;
        this.transacao = transacao;
        this.teto = teto;
        this.relogio = relogio;
        this.limitePorIpAtivo = limitePorIpAtivo;
        this.hashFixo = codificador.encode(UUID.randomUUID().toString());
    }

    /** Como terminou a transação do login. As recusas viram exceção só depois do commit. */
    private sealed interface Desfecho {
    }

    private record Aceito(LoginRealizado login) implements Desfecho {
    }

    private record Recusado(String mensagem) implements Desfecho {
    }

    private record Bloqueado(long segundosParaLiberar) implements Desfecho {
    }

    /**
     * Confere e-mail e senha e abre a sessão (docs/seguranca.md, seção 2, "Login numa transação só").
     * <ol>
     *   <li>Lê o tenant do usuário, sem trava, e define o TenantContext. O tenant de um usuário nunca muda,
     *       então ler antes é seguro. Assim a transação do passo 2 já abre a sessão do Hibernate com o
     *       tenant certo, e a Sessao é gravada como entidade nela mesma.</li>
     *   <li>Numa transação só, numa conexão só: trava o e-mail (advisory lock), confere o bloqueio, relê o
     *       usuário, confere a senha, abre a sessão e grava a tentativa. Dois logins do mesmo e-mail não
     *       intercalam a contagem das falhas com a gravação da tentativa.</li>
     * </ol>
     * A recusa grava a tentativa e confirma a transação; a exceção sai depois do commit. Tudo isso roda
     * dentro do teto de logins em andamento ({@link TetoDeLogins}).
     *
     * @throws MuitasTentativasException bloqueado pelo limite (429), mesmo com a senha certa, ou sem vaga
     *                                   no teto de logins
     * @throws LoginRecusadoException    e-mail ou senha incorretos, usuário ou empresa inativos (401)
     */
    public LoginRealizado entrar(String emailDigitado, String senha, String ip, String userAgent) {
        // O teto vem antes de tudo: sem vaga, o login nem toca no banco.
        return teto.executar(() -> entrarComVaga(emailDigitado, senha, ip, userAgent));
    }

    private LoginRealizado entrarComVaga(String emailDigitado, String senha, String ip, String userAgent) {
        String email = paraRegistro(emailDigitado);
        String ipRegistro = cortar(ip, TAMANHO_IP);
        Optional<String> emailNormalizado = emailValido(emailDigitado);
        Optional<UUID> tenant = emailNormalizado.flatMap(usuarios::buscarParaLogin).map(UsuarioParaLogin::getTenantId);

        Optional<UUID> anterior = TenantContext.atual();
        tenant.ifPresentOrElse(TenantContext::definir, TenantContext::limpar);
        Desfecho desfecho;
        try {
            desfecho = transacao.execute(status ->
                    tentar(email, emailNormalizado, tenant, senha, ipRegistro, userAgent));
        } finally {
            anterior.ifPresentOrElse(TenantContext::definir, TenantContext::limpar);
        }

        return switch (desfecho) {
            case Aceito aceito -> aceito.login();
            case Recusado recusado -> throw new LoginRecusadoException(recusado.mensagem());
            case Bloqueado bloqueado -> throw new MuitasTentativasException(bloqueado.segundosParaLiberar());
        };
    }

    private Desfecho tentar(String email, Optional<String> emailNormalizado, Optional<UUID> tenantLido,
                            String senha, String ip, String userAgent) {
        tentativas.travarEmail(email);
        Instant agora = relogio.instant();

        Optional<Instant> liberaEm = bloqueioAte(email, ip, agora);
        if (liberaEm.isPresent()) {
            tentativas.save(new TentativaLogin(email, ip, ResultadoTentativa.BLOQUEADA, agora));
            return new Bloqueado(segundosAte(agora, liberaEm.get()));
        }

        // Relido sob a trava: o usuário pode ter sido inativado depois da leitura do tenant.
        Optional<UsuarioParaLogin> usuario = emailNormalizado.flatMap(usuarios::buscarParaLogin);
        if (!senhaConfere(senha, usuario.map(UsuarioParaLogin::getSenhaHash).orElse(null))) {
            return recusar(email, ip, agora, EMAIL_OU_SENHA_INCORRETOS);
        }
        // A partir daqui a senha está certa: só agora dá para dizer o que mais impede o acesso.
        UsuarioParaLogin credencial = usuario.orElseThrow();
        if (!credencial.isAtivo()) {
            return recusar(email, ip, agora, USUARIO_INATIVO);
        }
        if (!credencial.isEmpresaAtiva()) {
            return recusar(email, ip, agora, EMPRESA_INATIVA);
        }
        // Usuário criado entre a leitura do tenant e a trava: a transação abriu sem o tenant dele. Raro o
        // bastante para pedir só que tente de novo, sem contar como falha.
        if (!tenantLido.equals(Optional.of(credencial.getTenantId()))) {
            return new Recusado("Não foi possível entrar agora. Tente de novo.");
        }

        SessaoAberta sessao = sessoes.abrir(credencial.getId(), ip, userAgent);
        tentativas.save(new TentativaLogin(email, ip, ResultadoTentativa.SUCESSO, agora));
        // O nome e o logo da loja para a barra, aqui dentro: a transação tem o tenant do usuário, e a RLS da empresa
        // só mostra a própria (docs/seguranca.md, seção 11). Lá fora, no controller, já não há tenant.
        return new Aceito(new LoginRealizado(sessao.token(), sessao.sessaoId(), credencial.getId(),
                credencial.getTenantId(), credencial.getNome(), credencial.getEmail(), credencial.getPerfil(),
                credencial.isSenhaProvisoria(), sessao.expiraEm(), empresas.marca()));
    }

    /**
     * Bloqueado quando as falhas da janela chegam ao limite. A mais antiga das que formam o bloqueio diz
     * quando ele acaba. O limite por IP só vale ligado (seção 6).
     */
    private Optional<Instant> bloqueioAte(String email, String ip, Instant agora) {
        Instant desde = agora.minus(JANELA);
        Optional<Instant> liberaEm = liberacao(
                tentativas.falhasRecentesDoEmail(email, desde, Limit.of(LIMITE_POR_EMAIL)), LIMITE_POR_EMAIL);
        if (liberaEm.isEmpty() && limitePorIpAtivo && ip != null) {
            liberaEm = liberacao(tentativas.falhasRecentesDoIp(ip, desde, Limit.of(LIMITE_POR_IP)), LIMITE_POR_IP);
        }
        return liberaEm;
    }

    private static Optional<Instant> liberacao(List<Instant> falhasDaMaisRecente, int limite) {
        return JanelaDeTentativas.liberacao(falhasDaMaisRecente, limite);
    }

    /** Arredonda para cima e nunca menos de 1: "Retry-After: 0" mandaria tentar de novo na hora. */
    static long segundosAte(Instant agora, Instant liberaEm) {
        return JanelaDeTentativas.segundosAte(agora, liberaEm);
    }

    /**
     * Confere a senha sempre com um bcrypt, exista o usuário ou não. Senha nula, vazia ou maior que o
     * bcrypt aceita não confere, mas o bcrypt roda do mesmo jeito.
     */
    private boolean senhaConfere(String senha, String hash) {
        boolean senhaUsavel = senha != null && !senha.isEmpty() && PoliticaSenha.cabeNoBcrypt(senha);
        // Texto de preenchimento, e não "": o encoder devolve false para senha vazia sem rodar o bcrypt.
        boolean confere = codificador.matches(senhaUsavel ? senha : "senha-fora-da-regra",
                hash != null ? hash : hashFixo);
        return senhaUsavel && hash != null && confere;
    }

    private Recusado recusar(String email, String ip, Instant agora, String mensagem) {
        tentativas.save(new TentativaLogin(email, ip, ResultadoTentativa.FALHA, agora));
        return new Recusado(mensagem);
    }

    /**
     * E-mail no formato do cadastro, ou vazio se o digitado não é um e-mail válido. No login, e-mail
     * inválido é só mais um e-mail que não existe: mesmo 401, nunca o 422 do cadastro (seção 6).
     */
    private static Optional<String> emailValido(String digitado) {
        try {
            return Optional.of(Usuario.normalizarEmail(digitado));
        } catch (RegraNegocioException e) {
            return Optional.empty();
        }
    }

    /** Como o e-mail entra na tentativa e na trava: minúsculas, sem espaços nas pontas, até 254. */
    static String paraRegistro(String digitado) {
        String email = digitado == null ? "" : digitado.strip().toLowerCase(Locale.ROOT);
        return email.length() <= TAMANHO_EMAIL ? email : email.substring(0, TAMANHO_EMAIL);
    }

    private static String cortar(String texto, int tamanho) {
        if (texto == null || texto.isBlank()) {
            return null;
        }
        return texto.length() <= tamanho ? texto : texto.substring(0, tamanho);
    }
}
