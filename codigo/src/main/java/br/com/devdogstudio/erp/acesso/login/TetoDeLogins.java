package br.com.devdogstudio.erp.acesso.login;

import com.zaxxer.hikari.HikariDataSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.sql.DataSource;
import java.time.Duration;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;

/**
 * Teto de logins em andamento (docs/seguranca.md, seção 6). O login segura uma conexão do pool durante o
 * bcrypt e a trava do e-mail. Sem teto, uma rajada de logins com e-mails diferentes ocuparia o pool
 * inteiro e pararia o resto do sistema. Com ele, no máximo N conexões ficam com o login, e as outras
 * continuam livres para as telas.
 * <p>
 * A fila de espera por vaga também tem limite: cada login esperando prende uma thread do servidor, e uma
 * rajada grande prenderia todas. Com a fila cheia, o próximo recebe 429 na hora, sem esperar.
 * <p>
 * Quem não consegue vaga recebe 429, sem gravar tentativa: a recusa é por lotação, não pelo e-mail.
 */
@Component
public class TetoDeLogins {

    static final String MENSAGEM = "Muitos acessos ao mesmo tempo. Tente de novo em alguns segundos.";

    private final Semaphore vagas;
    private final Duration espera;
    private final int filaMaxima;
    private final AtomicInteger naFila = new AtomicInteger();

    @Autowired
    public TetoDeLogins(@Value("${erp.login.simultaneos.maximo}") int maximo,
                        @Value("${erp.login.simultaneos.espera}") Duration espera,
                        @Value("${erp.login.simultaneos.fila-maxima}") int filaMaxima,
                        DataSource dataSource) {
        this(maximo, espera, filaMaxima);
        // Teto do tamanho do pool não protege nada: o login ainda poderia ocupar todas as conexões.
        if (dataSource instanceof HikariDataSource pool && maximo >= pool.getMaximumPoolSize()) {
            throw new IllegalStateException("erp.login.simultaneos.maximo (" + maximo
                    + ") precisa ser menor que o pool de conexões (" + pool.getMaximumPoolSize() + ")");
        }
    }

    /** Teste e construção sem pool. */
    TetoDeLogins(int maximo, Duration espera, int filaMaxima) {
        if (maximo < 1) {
            throw new IllegalStateException("erp.login.simultaneos.maximo precisa ser pelo menos 1");
        }
        if (filaMaxima < 0) {
            throw new IllegalStateException("erp.login.simultaneos.fila-maxima não pode ser negativa");
        }
        // Justo: quem chegou antes entra antes, e ninguém fica esperando para sempre numa rajada.
        this.vagas = new Semaphore(maximo, true);
        this.espera = espera;
        this.filaMaxima = filaMaxima;
    }

    /**
     * Roda o login ocupando uma vaga, e a devolve no fim, dê certo ou não.
     *
     * @throws MuitasTentativasException sem vaga dentro da espera, ou com a fila de espera cheia (429)
     */
    public <T> T executar(Supplier<T> login) {
        if (!conseguirVaga()) {
            throw new MuitasTentativasException(MENSAGEM, Math.max(1, espera.toSeconds()));
        }
        try {
            return login.get();
        } finally {
            vagas.release();
        }
    }

    private boolean conseguirVaga() {
        try {
            // Com vaga livre, entra na hora. O tryAcquire com tempo zero respeita a ordem da fila; o sem
            // argumentos passaria na frente de quem já espera.
            if (vagas.tryAcquire(0, TimeUnit.MILLISECONDS)) {
                return true;
            }
            if (naFila.incrementAndGet() > filaMaxima) {
                naFila.decrementAndGet();
                return false;
            }
            try {
                return vagas.tryAcquire(espera.toMillis(), TimeUnit.MILLISECONDS);
            } finally {
                naFila.decrementAndGet();
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
    }

    /** Para os testes acompanharem a lotação (o do login e o da autorização, que fica em outro pacote). */
    public int vagasLivres() {
        return vagas.availablePermits();
    }

    /** Para os testes acompanharem a fila. */
    int esperando() {
        return naFila.get();
    }
}
