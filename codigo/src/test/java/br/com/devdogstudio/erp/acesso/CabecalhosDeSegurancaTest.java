package br.com.devdogstudio.erp.acesso;

import br.com.devdogstudio.erp.TestcontainersConfiguration;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.test.web.servlet.assertj.MockMvcTester;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Os cabeçalhos de segurança de toda resposta (docs/seguranca.md, seção 9): o front (index.html e arquivos), a API e
 * os erros. O CSP vale para a página; nas respostas da API ele não atrapalha e protege quem abrir o JSON direto.
 */
@SpringBootTest
@AutoConfigureMockMvc
@Import(TestcontainersConfiguration.class)
class CabecalhosDeSegurancaTest {

    @Autowired
    private MockMvcTester mvc;

    @ParameterizedTest
    @ValueSource(strings = {"/produtos", "/main-TESTE123.js", "/nada.js", "/api/auth/sessao", "/api/inexistente"})
    void todaRespostaLevaOsCabecalhos(String caminho) {
        var resposta = mvc.get().uri(caminho).exchange();

        assertThat(resposta).headers()
                .hasValue("Content-Security-Policy", SegurancaConfig.POLITICA_DE_CONTEUDO)
                .hasValue("Referrer-Policy", "same-origin")
                .hasValue("Permissions-Policy", SegurancaConfig.POLITICA_DE_PERMISSOES)
                .hasValue("X-Content-Type-Options", "nosniff")
                .hasValue("X-Frame-Options", "DENY");
    }

    /** O script só de arquivo do próprio sistema, sem exceção: nada de inline, eval ou origem de fora. */
    @Test
    void scriptSoDaMesmaOrigem() {
        assertThat(SegurancaConfig.POLITICA_DE_CONTEUDO)
                .contains("script-src 'self';")
                .contains("default-src 'self';")
                .contains("object-src 'none'")
                .contains("frame-ancestors 'none'")
                .doesNotContain("unsafe-eval")
                .doesNotContain("http:")
                .doesNotContain("https:")
                .doesNotContain("*");
        assertThat(SegurancaConfig.POLITICA_DE_CONTEUDO.split("; "))
                .filteredOn(diretiva -> diretiva.contains("'unsafe-inline'"))
                .containsExactly("style-src 'self' 'unsafe-inline'");
    }
}
