package br.com.devdogstudio.erp.acesso.login;

import org.springframework.data.domain.Limit;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * Consultas da janela do limite de tentativas (docs/seguranca.md, seção 6). A tabela não tem tenant,
 * então JPQL aqui não recebe filtro nenhum, e nem precisa.
 * <p>
 * As duas devolvem as horas das falhas, da mais recente para a mais antiga, até o limite pedido. Quem
 * chama pede o tamanho do limite: se vierem todas, está bloqueado, e a última da lista (a mais antiga
 * das que formam o bloqueio) diz quando ele acaba.
 */
public interface TentativaLoginRepository extends JpaRepository<TentativaLogin, UUID> {

    /**
     * Serializa os logins do mesmo e-mail até o fim da transação (advisory lock do Postgres): a contagem
     * das falhas e a gravação da tentativa não intercalam com as de outro login do mesmo e-mail.
     * Advisory lock, e não trava na linha do usuário, porque o e-mail pode não existir e precisa do mesmo
     * limite. Dois e-mails com o mesmo hash só esperam um pelo outro, sem erro.
     * MANDATORY: fora de transação a trava cairia na hora e não serviria para nada.
     */
    @Transactional(propagation = Propagation.MANDATORY)
    @Query(value = "select count(*) from (select pg_advisory_xact_lock(hashtextextended(:email, 0))) trava",
            nativeQuery = true)
    long travarEmail(String email);

    /** Falhas do e-mail na janela, só as posteriores ao último sucesso dele. */
    @Query("""
            select t.criadoEm from TentativaLogin t
             where t.email = :email
               and t.resultado = br.com.devdogstudio.erp.acesso.login.ResultadoTentativa.FALHA
               and t.criadoEm > :desde
               and not exists (
                   select 1 from TentativaLogin s
                    where s.email = t.email
                      and s.resultado = br.com.devdogstudio.erp.acesso.login.ResultadoTentativa.SUCESSO
                      and s.criadoEm > t.criadoEm)
             order by t.criadoEm desc
            """)
    List<Instant> falhasRecentesDoEmail(String email, Instant desde, Limit limite);

    /** Falhas do IP na janela. O sucesso não zera: numa loja atrás de um IP só, não pode. */
    @Query("""
            select t.criadoEm from TentativaLogin t
             where t.ip = :ip
               and t.resultado = br.com.devdogstudio.erp.acesso.login.ResultadoTentativa.FALHA
               and t.criadoEm > :desde
             order by t.criadoEm desc
            """)
    List<Instant> falhasRecentesDoIp(String ip, Instant desde, Limit limite);
}
