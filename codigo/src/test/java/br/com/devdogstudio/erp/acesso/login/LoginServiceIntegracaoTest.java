package br.com.devdogstudio.erp.acesso.login;

import br.com.devdogstudio.erp.TestcontainersConfiguration;
import br.com.devdogstudio.erp.acesso.sessao.MotivoEncerramento;
import br.com.devdogstudio.erp.acesso.sessao.SessaoService;
import br.com.devdogstudio.erp.compartilhado.tenant.TenantContext;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * LoginService contra o Postgres do Testcontainers: tentativas gravadas mesmo na recusa, limite sob
 * concorrência (trava do e-mail) e troca de sessão (docs/seguranca.md, seções 1, 2 e 6).
 * <p>
 * Sem transação de teste: cada login abre e confirma a sua, e as threads concorrentes precisam enxergar
 * o que as outras confirmaram.
 * <p>
 * O teto de logins (TetoDeLogins) fica folgado aqui: estes testes provam a trava do e-mail com rajadas de
 * 15 e 20 logins, e o teto padrão (4 vagas, fila de 8) recusaria parte deles antes de chegarem à trava.
 * O teto tem os testes dele (TetoDeLoginsTest, TetoDeLoginsIntegracaoTest).
 */
@SpringBootTest(properties = {
        "erp.login.simultaneos.maximo=8",
        "erp.login.simultaneos.fila-maxima=20",
        "erp.login.simultaneos.espera=30s"})
@Import(TestcontainersConfiguration.class)
class LoginServiceIntegracaoTest {

    private static final UUID EMPRESA_A = UUID.fromString("0199c1a0-0000-7000-8000-00000000000a");
    private static final UUID EMPRESA_B = UUID.fromString("0199c1a0-0000-7000-8000-00000000000b");
    private static final UUID DONO_A = UUID.fromString("0199c1a0-0000-7000-8000-0000000000c1");
    private static final UUID DONO_B = UUID.fromString("0199c1a0-0000-7000-8000-0000000000c2");
    private static final String EMAIL = "dono@lojaa.com.br";
    private static final String SENHA = "senha-certa-123";
    private static final String IP = "203.0.113.7";
    // Custo baixo só nos testes: o login confere qualquer custo gravado no hash.
    private static final String HASH = new BCryptPasswordEncoder(4).encode(SENHA);

    @Autowired
    private LoginService login;

    @Autowired
    private SessaoService sessoes;

    @Autowired
    private JdbcTemplate jdbc;

    @BeforeEach
    void criaEmpresasEUsuarios() {
        String empresa = """
                insert into empresa (id, razao_social, cnpj, regime_tributario, criado_em, atualizado_em)
                values (?, ?, ?, 'SIMPLES_NACIONAL', now(), now())
                """;
        jdbc.update(empresa, EMPRESA_A, "Loja A Ltda", "11222333000181");
        jdbc.update(empresa, EMPRESA_B, "Loja B Ltda", "12ABC34501DE35");
        String usuario = """
                insert into usuario (id, tenant_id, nome, email, senha_hash, senha_provisoria, perfil,
                                     criado_em, atualizado_em)
                values (?, ?, 'Fulano', ?, ?, false, 'DONO', now(), now())
                """;
        jdbc.update(usuario, DONO_A, EMPRESA_A, EMAIL, HASH);
        jdbc.update(usuario, DONO_B, EMPRESA_B, "dono@lojab.com.br", HASH);
    }

    @AfterEach
    void limpa() {
        TenantContext.limpar();
        jdbc.update("delete from tentativa_login");
        jdbc.update("delete from sessao");
        jdbc.update("delete from usuario");
        jdbc.update("delete from empresa");
    }

    private long tentativas(String email, String resultado) {
        return jdbc.queryForObject("select count(*) from tentativa_login where email = ? and resultado = ?",
                Long.class, email, resultado);
    }

    private long sessoesAbertas(UUID usuario) {
        return jdbc.queryForObject("select count(*) from sessao where usuario_id = ? and encerrada_em is null",
                Long.class, usuario);
    }

    private String motivo(UUID sessao) {
        return jdbc.queryForObject("select motivo_encerramento from sessao where id = ?", String.class, sessao);
    }

    private void falhasAntigas(String email, int quantidade, String haQuantoTempo) {
        for (int i = 0; i < quantidade; i++) {
            jdbc.update("""
                    insert into tentativa_login (id, email, ip, resultado, criado_em)
                    values (gen_random_uuid(), ?, ?, 'FALHA', now() - cast(? as interval))
                    """, email, IP, haQuantoTempo);
        }
    }

    // ---- Login aceito ----

    @Test
    void loginCertoAbreSessaoNaEmpresaDoUsuarioQueOFiltroValida() {
        var realizado = login.entrar(" Dono@LojaA.com.br ", SENHA, IP, "Chrome");

        assertThat(realizado.tenantId()).isEqualTo(EMPRESA_A);
        assertThat(TenantContext.atual()).isEmpty();
        assertThat(jdbc.queryForObject("select tenant_id from sessao where id = ?", UUID.class,
                realizado.sessaoId())).isEqualTo(EMPRESA_A);
        assertThat(tentativas(EMAIL, "SUCESSO")).isEqualTo(1);

        var validacao = sessoes.validar(realizado.token());
        assertThat(validacao.valida()).isTrue();
        assertThat(validacao.tenantId()).isEqualTo(EMPRESA_A);
        assertThat(validacao.usuarioId()).isEqualTo(DONO_A);
    }

    // ---- Recusas: a tentativa fica gravada mesmo com a exceção ----

    @Test
    void senhaErradaGravaFalha() {
        assertThatThrownBy(() -> login.entrar(EMAIL, "senha-errada", IP, null))
                .isInstanceOf(LoginRecusadoException.class)
                .hasMessage("E-mail ou senha incorretos");

        assertThat(tentativas(EMAIL, "FALHA")).isEqualTo(1);
        assertThat(sessoesAbertas(DONO_A)).isZero();
    }

    @Test
    void usuarioInativoGravaFalha() {
        jdbc.update("update usuario set ativo = false where id = ?", DONO_A);

        assertThatThrownBy(() -> login.entrar(EMAIL, SENHA, IP, null))
                .isInstanceOf(LoginRecusadoException.class)
                .hasMessage("Seu acesso foi desativado. Fale com o responsável pela loja.");

        assertThat(tentativas(EMAIL, "FALHA")).isEqualTo(1);
        assertThat(sessoesAbertas(DONO_A)).isZero();
    }

    @Test
    void empresaInativaGravaFalha() {
        jdbc.update("update empresa set ativo = false where id = ?", EMPRESA_A);

        assertThatThrownBy(() -> login.entrar(EMAIL, SENHA, IP, null))
                .isInstanceOf(LoginRecusadoException.class)
                .hasMessage("O acesso desta loja está suspenso. Fale com o suporte.");

        assertThat(tentativas(EMAIL, "FALHA")).isEqualTo(1);
    }

    @Test
    void emailComFormatoInvalidoDa401EGravaFalha() {
        assertThatThrownBy(() -> login.entrar("Sem Arroba", SENHA, IP, null))
                .isInstanceOf(LoginRecusadoException.class)
                .hasMessage("E-mail ou senha incorretos");

        assertThat(tentativas("sem arroba", "FALHA")).isEqualTo(1);
    }

    // ---- Limite por e-mail ----

    @Test
    void sextaTentativaEhBloqueadaMesmoComASenhaCerta() {
        for (int i = 0; i < 5; i++) {
            assertThatThrownBy(() -> login.entrar(EMAIL, "senha-errada", IP, null))
                    .isInstanceOf(LoginRecusadoException.class);
        }

        assertThatThrownBy(() -> login.entrar(EMAIL, SENHA, IP, null))
                .isInstanceOf(MuitasTentativasException.class)
                .satisfies(e -> assertThat(((MuitasTentativasException) e).getSegundosParaLiberar())
                        .isBetween(890L, 900L));

        assertThat(tentativas(EMAIL, "FALHA")).isEqualTo(5);
        assertThat(tentativas(EMAIL, "BLOQUEADA")).isEqualTo(1);
        assertThat(sessoesAbertas(DONO_A)).isZero();
    }

    @Test
    void falhasForaDaJanelaNaoBloqueiam() {
        falhasAntigas(EMAIL, 5, "16 minutes");

        assertThat(login.entrar(EMAIL, SENHA, IP, null).usuarioId()).isEqualTo(DONO_A);
    }

    @Test
    void sucessoZeraAsFalhasAnterioresDoEmail() {
        falhasAntigas(EMAIL, 4, "10 minutes");
        login.entrar(EMAIL, SENHA, IP, null);
        for (int i = 0; i < 4; i++) {
            assertThatThrownBy(() -> login.entrar(EMAIL, "senha-errada", IP, null))
                    .isInstanceOf(LoginRecusadoException.class);
        }

        // Oito falhas na janela, mas só quatro depois do último sucesso.
        assertThat(login.entrar(EMAIL, SENHA, IP, null).usuarioId()).isEqualTo(DONO_A);
    }

    // Desligado por padrão: atrás de proxy, todo mundo chega com o mesmo IP (docs/seguranca.md, seção 6).
    @Test
    void limitePorIpDesligadoNaoBloqueiaOIpComMuitasFalhas() {
        for (int i = 0; i < 25; i++) {
            falhasAntigas("outro" + i + "@lojaa.com.br", 1, "1 minute");
        }

        assertThat(login.entrar(EMAIL, SENHA, IP, null).usuarioId()).isEqualTo(DONO_A);
    }

    // ---- Concorrência: a trava do e-mail serializa contagem e gravação ----

    @Test
    void vinteLoginsErradosAoMesmoTempoGravamNoMaximoCincoFalhas() {
        var resultados = emParalelo(20, () -> login.entrar(EMAIL, "senha-errada", IP, null));

        assertThat(tentativas(EMAIL, "FALHA")).isEqualTo(5);
        assertThat(tentativas(EMAIL, "BLOQUEADA")).isEqualTo(15);
        assertThat(resultados).containsEntry(LoginRecusadoException.class, 5L)
                .containsEntry(MuitasTentativasException.class, 15L);
    }

    // E-mail que não existe não tem linha de usuário para travar: por isso a trava é pelo e-mail.
    @Test
    void vinteLoginsDeEmailInexistenteAoMesmoTempoGravamNoMaximoCincoFalhas() {
        emParalelo(20, () -> login.entrar("ninguem@lojaa.com.br", SENHA, IP, null));

        assertThat(tentativas("ninguem@lojaa.com.br", "FALHA")).isEqualTo(5);
        assertThat(tentativas("ninguem@lojaa.com.br", "BLOQUEADA")).isEqualTo(15);
    }

    // Mais logins certos simultâneos que conexões no pool (10): cada login usa uma conexão só, e a trava do
    // e-mail serializa a troca de sessão. Todos entram, e sobra uma sessão aberta.
    @Test
    void loginsCertosSimultaneosDoMesmoUsuarioDeixamUmaSessaoAberta() {
        var resultados = emParalelo(15, () -> login.entrar(EMAIL, SENHA, IP, null));

        assertThat(resultados).containsOnlyKeys(SemErro.class).containsEntry(SemErro.class, 15L);
        assertThat(sessoesAbertas(DONO_A)).isEqualTo(1);
        assertThat(jdbc.queryForObject(
                "select count(*) from sessao where usuario_id = ? and motivo_encerramento = 'NOVO_LOGIN'",
                Long.class, DONO_A)).isEqualTo(14);
    }

    // ---- Troca de sessão: uma por usuário ----

    // O Hibernate grava insert antes de update no mesmo flush: sem o flush do encerramento antes da sessão
    // nova, o segundo login esbarraria no ux_sessao_usuario_aberta.
    @Test
    void doisLoginsSeguidosEncerramAPrimeiraComoNovoLogin() {
        var primeiro = login.entrar(EMAIL, SENHA, IP, null);
        var segundo = login.entrar(EMAIL, SENHA, IP, null);

        assertThat(segundo.sessaoId()).isNotEqualTo(primeiro.sessaoId());
        assertThat(motivo(primeiro.sessaoId())).isEqualTo("NOVO_LOGIN");
        assertThat(sessoesAbertas(DONO_A)).isEqualTo(1);
        assertThat(sessoes.validar(primeiro.token()).motivoRecusa()).isEqualTo(MotivoEncerramento.NOVO_LOGIN);
        assertThat(sessoes.validar(segundo.token()).valida()).isTrue();
    }

    @Test
    void anteriorParadaPelaInatividadeEhEncerradaComoExpirada() {
        var primeiro = login.entrar(EMAIL, SENHA, IP, null);
        jdbc.update("update sessao set ultimo_uso_em = now() - interval '3 hours' where id = ?", primeiro.sessaoId());

        login.entrar(EMAIL, SENHA, IP, null);

        assertThat(motivo(primeiro.sessaoId())).isEqualTo("EXPIRADA");
        assertThat(sessoesAbertas(DONO_A)).isEqualTo(1);
    }

    @Test
    void anteriorAlemDaDuracaoMaximaEhEncerradaComoExpirada() {
        var primeiro = login.entrar(EMAIL, SENHA, IP, null);
        jdbc.update("update sessao set expira_em = now() - interval '1 minute' where id = ?", primeiro.sessaoId());

        login.entrar(EMAIL, SENHA, IP, null);

        assertThat(motivo(primeiro.sessaoId())).isEqualTo("EXPIRADA");
    }

    @Test
    void loginDeUmUsuarioNaoMexeNaSessaoDeOutro() {
        var deB = login.entrar("dono@lojab.com.br", SENHA, IP, null);

        login.entrar(EMAIL, SENHA, IP, null);
        login.entrar(EMAIL, SENHA, IP, null);

        assertThat(sessoes.validar(deB.token()).valida()).isTrue();
        assertThat(sessoes.validar(deB.token()).tenantId()).isEqualTo(EMPRESA_B);
    }

    // O caminho do filtro, de ponta a ponta: a sessão parada é encerrada como expirada no banco.
    @Test
    void filtroEncerraNoBancoASessaoParadaPelaInatividade() {
        var realizado = login.entrar(EMAIL, SENHA, IP, null);
        jdbc.update("update sessao set ultimo_uso_em = now() - interval '3 hours' where id = ?", realizado.sessaoId());

        assertThat(sessoes.validar(realizado.token()).motivoRecusa()).isEqualTo(MotivoEncerramento.EXPIRADA);
        assertThat(motivo(realizado.sessaoId())).isEqualTo("EXPIRADA");
    }

    // ---- Apoio ----

    /** Marca, na contagem por desfecho, o login que terminou sem exceção. */
    private static final class SemErro {
    }

    /**
     * Roda a tarefa n vezes ao mesmo tempo e conta os desfechos pela classe da exceção (SemErro quando
     * não houve). Exceção fora das duas do login é falha do teste.
     */
    private static Map<Class<?>, Long> emParalelo(int vezes, Callable<?> tarefa) {
        var largada = new CountDownLatch(1);
        Map<Class<?>, Long> desfechos = new java.util.HashMap<>();
        try (ExecutorService threads = Executors.newFixedThreadPool(vezes)) {
            List<Future<Class<?>>> futuros = new ArrayList<>();
            for (int i = 0; i < vezes; i++) {
                futuros.add(threads.submit(() -> {
                    largada.await();
                    try {
                        tarefa.call();
                        return SemErro.class;
                    } catch (LoginRecusadoException | MuitasTentativasException e) {
                        return e.getClass();
                    }
                }));
            }
            largada.countDown();
            for (Future<Class<?>> futuro : futuros) {
                desfechos.merge(futuro.get(60, TimeUnit.SECONDS), 1L, Long::sum);
            }
        } catch (Exception e) {
            throw new AssertionError("Um dos logins simultâneos falhou de um jeito inesperado", e);
        }
        return desfechos;
    }
}
