package br.com.devdogstudio.erp.acesso.sessao;

import br.com.devdogstudio.erp.acesso.sessao.SessaoRepository.SessaoParaValidar;
import br.com.devdogstudio.erp.acesso.sessao.dto.SessaoAberta;
import br.com.devdogstudio.erp.acesso.sessao.dto.SessaoValida;
import br.com.devdogstudio.erp.acesso.sessao.dto.ValidacaoSessao;
import br.com.devdogstudio.erp.compartilhado.tenant.TenantContext;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.function.IntSupplier;

/**
 * Abre, valida e encerra sessões de login (FND-03). Desenho em docs/seguranca.md, seções 1 e 2.
 */
@Service
public class SessaoService {

    /** O último uso só é regravado depois deste intervalo, para não escrever a cada requisição. */
    static final Duration INTERVALO_REGISTRO_USO = Duration.ofMinutes(1);

    private static final int TAMANHO_IP = 45;
    private static final int TAMANHO_USER_AGENT = 300;

    private final SessaoRepository sessoes;
    private final Clock relogio;
    private final Duration inatividade;
    private final Duration duracaoMaxima;

    public SessaoService(SessaoRepository sessoes, Clock relogio,
                         @Value("${erp.sessao.inatividade}") Duration inatividade,
                         @Value("${erp.sessao.duracao-maxima}") Duration duracaoMaxima) {
        this.sessoes = sessoes;
        this.relogio = relogio;
        this.inatividade = inatividade;
        this.duracaoMaxima = duracaoMaxima;
    }

    /**
     * Abre a sessão do usuário e encerra a anterior, se houver: uma sessão por usuário. A anterior que
     * ainda valia sai como NOVO_LOGIN; a que já tinha passado da inatividade ou da duração máxima sai
     * como EXPIRADA.
     * <p>
     * Exige o tenant do usuário no TenantContext <b>antes de a transação abrir</b>: o Hibernate fixa o
     * tenant ao abrir a sessão dele. O LoginService define o tenant e só então abre a transação em que
     * isto roda (docs/seguranca.md, seção 2). Ele também serializa os logins do mesmo usuário (trava do
     * e-mail), então duas aberturas simultâneas não disputam a mesma sessão anterior.
     */
    @Transactional
    public SessaoAberta abrir(UUID usuarioId, String ip, String userAgent) {
        TenantContext.exigir();
        Instant agora = relogio.instant();

        sessoes.findByUsuarioIdAndEncerradaEmIsNull(usuarioId).ifPresent(anterior -> {
            anterior.encerrar(expirada(anterior.getUltimoUsoEm(), anterior.getExpiraEm(), agora)
                    ? MotivoEncerramento.EXPIRADA : MotivoEncerramento.NOVO_LOGIN, agora);
            // O Hibernate grava os inserts antes dos updates no mesmo flush: sem este flush, a sessão nova
            // entraria com a anterior ainda aberta, e o ux_sessao_usuario_aberta a recusaria.
            sessoes.flush();
        });

        String token = TokenSessao.gerar();
        Sessao nova = sessoes.save(new Sessao(usuarioId, TokenSessao.hash(token), agora,
                agora.plus(duracaoMaxima), cortar(ip, TAMANHO_IP), cortar(userAgent, TAMANHO_USER_AGENT)));
        return new SessaoAberta(nova.getId(), token, nova.getExpiraEm());
    }

    /**
     * Valida o token de uma requisição. Roda sem tenant (é o filtro que descobre a empresa) e por isso não
     * usa a entidade: lê pela projeção do buscarPorToken e grava pelos UPDATE nativos com o tenant lido
     * (docs/seguranca.md, seção 2). Sem transação própria: cada chamada ao repository tem a sua.
     * <p>
     * As duas gravações rodam com o tenant lido no TenantContext ({@link #comOTenantDaSessao}): a
     * transação de cada uma abre a sessão do Hibernate com ele, e ele vai para o app.tenant_id da conexão.
     * Sem isso, a Row Level Security esconderia a linha e nada seria gravado (seção 7).
     */
    public ValidacaoSessao validar(String token) {
        // Numa transação aberta, a sessão do Hibernate já teria o tenant fixado: as gravações com o tenant da
        // sessão não aconteceriam, sem erro nenhum. Mesma recusa do ProvisionamentoService.
        if (TransactionSynchronizationManager.isActualTransactionActive()) {
            throw new IllegalStateException("O validar grava com o tenant da sessão em transações próprias: "
                    + "não pode rodar dentro de outra transação");
        }
        if (token == null || token.isBlank()) {
            return ValidacaoSessao.recusada(null);
        }
        SessaoParaValidar sessao = sessoes.buscarPorToken(TokenSessao.hash(token)).orElse(null);
        if (sessao == null) {
            return ValidacaoSessao.recusada(null);
        }
        if (sessao.getEncerradaEm() != null) {
            return ValidacaoSessao.recusada(sessao.getMotivoEncerramento());
        }

        Instant agora = relogio.instant();
        if (expirada(sessao.getUltimoUsoEm(), sessao.getExpiraEm(), agora)) {
            return encerrarNoFiltro(sessao, MotivoEncerramento.EXPIRADA, agora);
        }
        // Inativar o usuário já encerra a sessão dele (7h); isto cobre a sessão que escapou daquele caminho.
        if (!sessao.isUsuarioAtivo()) {
            return encerrarNoFiltro(sessao, MotivoEncerramento.USUARIO_INATIVADO, agora);
        }
        // Empresa inativa não encerra a sessão: não há motivo próprio, e reativar a empresa a devolve.
        if (!sessao.isEmpresaAtiva()) {
            return ValidacaoSessao.recusada(null);
        }

        comOTenantDaSessao(sessao, () -> sessoes.registrarUso(sessao.getId(), sessao.getTenantId(), agora,
                agora.minus(INTERVALO_REGISTRO_USO)));
        return ValidacaoSessao.valida(sessao.getId(), sessao.getTenantId(), sessao.getUsuarioId(),
                sessao.getPerfil(), sessao.isSenhaProvisoria());
    }

    private ValidacaoSessao encerrarNoFiltro(SessaoParaValidar sessao, MotivoEncerramento motivo, Instant agora) {
        comOTenantDaSessao(sessao, () -> sessoes.encerrar(sessao.getId(), sessao.getTenantId(), motivo, agora));
        return ValidacaoSessao.recusada(motivo);
    }

    /**
     * Roda a gravação com o tenant da sessão no TenantContext e devolve o anterior (vazio, no filtro). A
     * gravação abre a própria transação, então a sessão do Hibernate dela nasce com esse tenant. Dentro de
     * uma transação já aberta isso não valeria (o tenant dela já estaria fixado): o validar recusa rodar assim.
     */
    private static int comOTenantDaSessao(SessaoParaValidar sessao, IntSupplier gravacao) {
        Optional<UUID> anterior = TenantContext.atual();
        TenantContext.definir(sessao.getTenantId());
        try {
            return gravacao.getAsInt();
        } finally {
            anterior.ifPresentOrElse(TenantContext::definir, TenantContext::limpar);
        }
    }

    /** Encerra uma sessão da empresa atual (logout, Dono). Sessão já encerrada não muda. */
    @Transactional
    public void encerrar(UUID sessaoId, MotivoEncerramento motivo) {
        sessoes.findById(sessaoId).ifPresent(sessao -> sessao.encerrar(motivo, relogio.instant()));
    }

    /**
     * Sessões da empresa atual que ainda valem: abertas e dentro da inatividade e da duração máxima. A
     * aberta que já passou de um dos limites não aparece, mesmo sem o filtro tê-la encerrado ainda (ele só
     * encerra quando chega uma requisição com ela).
     */
    @Transactional(readOnly = true)
    public List<SessaoValida> validasDaEmpresa() {
        TenantContext.exigir();
        Instant agora = relogio.instant();
        return sessoes.validas(agora, agora.minus(inatividade)).stream().map(SessaoValida::de).toList();
    }

    /**
     * Encerra a sessão aberta do usuário da empresa atual, se houver (Dono inativou, redefiniu a senha ou
     * derrubou a sessão). Sem sessão aberta, não faz nada.
     */
    @Transactional
    public void encerrarDoUsuario(UUID usuarioId, MotivoEncerramento motivo) {
        sessoes.findByUsuarioIdAndEncerradaEmIsNull(usuarioId)
                .ifPresent(sessao -> sessao.encerrar(motivo, relogio.instant()));
    }

    /** Passou da duração máxima, ou ficou sem uso pelo tempo de inatividade. */
    boolean expirada(Instant ultimoUso, Instant expiraEm, Instant agora) {
        return !agora.isBefore(expiraEm) || !agora.isBefore(ultimoUso.plus(inatividade));
    }

    private static String cortar(String texto, int tamanho) {
        if (texto == null || texto.isBlank()) {
            return null;
        }
        return texto.length() <= tamanho ? texto : texto.substring(0, tamanho);
    }
}
