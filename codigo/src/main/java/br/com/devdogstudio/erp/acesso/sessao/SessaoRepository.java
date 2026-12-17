package br.com.devdogstudio.erp.acesso.sessao;

import br.com.devdogstudio.erp.acesso.usuario.Perfil;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * As consultas derivadas e JPQL recebem o filtro de tenant do @TenantId. Os três métodos nativos
 * são o caminho do filtro de cada requisição (docs/seguranca.md, seção 2): a busca roda sem tenant; as
 * duas gravações, com o tenant lido nela no TenantContext (SessaoService.validar), por causa da Row Level
 * Security (seção 7).
 */
public interface SessaoRepository extends JpaRepository<Sessao, UUID> {

    /** A sessão aberta do usuário, se houver (o índice ux_sessao_usuario_aberta garante no máximo uma). */
    Optional<Sessao> findByUsuarioIdAndEncerradaEmIsNull(UUID usuarioId);

    /**
     * Sessões da empresa que ainda valem: abertas, antes da duração máxima e usadas depois do limite da
     * inatividade. O mesmo critério do SessaoService.expirada, no banco: no instante do limite já não vale.
     * A mais usada recentemente primeiro.
     *
     * @param usadaDepoisDe agora menos o tempo de inatividade
     */
    @Query("""
            select s from Sessao s
             where s.encerradaEm is null
               and s.expiraEm > :agora
               and s.ultimoUsoEm > :usadaDepoisDe
             order by s.ultimoUsoEm desc, s.id
            """)
    List<Sessao> validas(Instant agora, Instant usadaDepoisDe);

    /** O que o filtro precisa saber da sessão e do usuário dela, lido antes de existir tenant. */
    interface SessaoParaValidar {
        UUID getId();

        UUID getTenantId();

        UUID getUsuarioId();

        Instant getExpiraEm();

        Instant getUltimoUsoEm();

        Instant getEncerradaEm();

        MotivoEncerramento getMotivoEncerramento();

        Perfil getPerfil();

        boolean isSenhaProvisoria();

        boolean isUsuarioAtivo();

        boolean isEmpresaAtiva();
    }

    /**
     * <b>Consulta sem filtro de tenant</b>, uma das duas exceções de docs/seguranca.md, seção 2: o
     * filtro só tem o token, e a empresa sai daqui. Devolve projeção, nunca a entidade (a sessão do
     * Hibernate desta hora tem o tenant vazio). Traz também a sessão encerrada, para o 401 dizer o
     * motivo. Lê da função security definer sessao_por_token (V16), que roda como dono e não passa pela
     * Row Level Security (seção 7). Não use fora do filtro de sessão.
     */
    @Query(value = """
            select id                  as "id",
                   tenant_id           as "tenantId",
                   usuario_id          as "usuarioId",
                   expira_em           as "expiraEm",
                   ultimo_uso_em       as "ultimoUsoEm",
                   encerrada_em        as "encerradaEm",
                   motivo_encerramento as "motivoEncerramento",
                   perfil              as "perfil",
                   senha_provisoria    as "senhaProvisoria",
                   usuario_ativo       as "usuarioAtivo",
                   empresa_ativa       as "empresaAtiva"
              from sessao_por_token(:tokenHash)
            """, nativeQuery = true)
    Optional<SessaoParaValidar> buscarPorToken(byte[] tokenHash);

    /**
     * Regrava o último uso, se a última gravação tem mais de 1 min (o limite vem de quem chama) e a
     * sessão está aberta. Nativo, com o tenant explícito lido no {@link #buscarPorToken}. Quem chama põe
     * esse mesmo tenant no TenantContext antes (a Row Level Security só deixa ver as linhas dele). Duas
     * requisições simultâneas: a segunda não muda nada.
     *
     * @return 1 se gravou, 0 se não precisou
     */
    @Transactional
    @Modifying
    @Query(value = """
            update sessao
               set ultimo_uso_em = :agora, atualizado_em = :agora
             where id = :id
               and tenant_id = :tenantId
               and encerrada_em is null
               and ultimo_uso_em < :gravadoAntesDe
            """, nativeQuery = true)
    int registrarUso(UUID id, UUID tenantId, Instant agora, Instant gravadoAntesDe);

    /**
     * Encerra a sessão aberta (por expiração, no filtro). Nativo pelo mesmo motivo do
     * {@link #registrarUso}. Se já estava encerrada, não muda nada: vale o primeiro motivo.
     *
     * @return 1 se encerrou, 0 se já estava encerrada
     */
    @Transactional
    @Modifying
    @Query(value = """
            update sessao
               set encerrada_em = :agora, motivo_encerramento = :#{#motivo.name()}, atualizado_em = :agora
             where id = :id
               and tenant_id = :tenantId
               and encerrada_em is null
            """, nativeQuery = true)
    int encerrar(UUID id, UUID tenantId, MotivoEncerramento motivo, Instant agora);
}
