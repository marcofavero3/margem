package br.com.devdogstudio.erp.acesso.login;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

/**
 * A regra do limite de tentativas (RNF-04, docs/seguranca.md, seção 6), usada pelo login e pela senha de quem pode
 * (docs/venda.md, seção 3): 5 falhas em 15 minutos bloqueiam por 15 minutos, contados da mais antiga das falhas que
 * formam o bloqueio. Cada um conta as suas falhas na sua tabela; a regra é a mesma.
 */
public final class JanelaDeTentativas {

    public static final Duration JANELA = Duration.ofMinutes(15);
    public static final int LIMITE = 5;

    private JanelaDeTentativas() {
    }

    /**
     * Até quando está bloqueado, ou vazio se não está.
     *
     * @param falhasDaMaisRecente as horas das falhas da janela, da mais recente para a mais antiga, até o limite
     */
    public static Optional<Instant> liberacao(List<Instant> falhasDaMaisRecente, int limite) {
        if (falhasDaMaisRecente.size() < limite) {
            return Optional.empty();
        }
        return Optional.of(falhasDaMaisRecente.getLast().plus(JANELA));
    }

    /** Para o Retry-After: arredonda para cima e nunca menos de 1 ("Retry-After: 0" mandaria tentar de novo na hora). */
    public static long segundosAte(Instant agora, Instant liberaEm) {
        long milis = Duration.between(agora, liberaEm).toMillis();
        return Math.max(1, (milis + 999) / 1000);
    }
}
