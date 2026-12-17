package br.com.devdogstudio.erp.acesso;

import br.com.devdogstudio.erp.TestcontainersConfiguration;
import br.com.devdogstudio.erp.acesso.usuario.Permissao;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.mvc.method.RequestMappingInfo;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Guarda das permissões (docs/seguranca.md, seção 5): todo endpoint de /api registrado no Spring tem uma
 * decisão de permissão. Ou tem @PreAuthorize com uma permissão que existe, ou está numa das listas
 * abaixo. Endpoint novo sem decisão quebra o build.
 * <p>
 * Ao criar um endpoint: se ele exige permissão, ponha o @PreAuthorize; se basta estar logado, ponha-o em
 * {@link #SO_LOGIN}. E acrescente-o à matriz do MatrizDePermissoesTest.
 */
@SpringBootTest
@Import(TestcontainersConfiguration.class)
class PermissoesDosEndpointsTest {

    /** Sem sessão: o permitAll do SegurancaConfig. */
    static final Set<String> PUBLICOS = Set.of(
            "POST /api/auth/login",
            "POST /api/auth/logout",
            "GET /api/saude");

    /** Basta estar logado com a sessão completa (ou, em /api/auth, até com senha provisória). */
    static final Set<String> SO_LOGIN = Set.of(
            "GET /api/auth/sessao",
            "PUT /api/auth/senha"
            // Lista resumida neste recorte: os outros endpoints "só login" estão no repositório completo.
    );

    /** Uma permissão, ou mais de uma juntas com "and" (o "Cliente aprovou na loja" do 14v pede duas). */
    private static final Pattern HAS_AUTHORITY = Pattern.compile("^hasAuthority\\('([A-Z_]+)'\\)"
            + "(?: and hasAuthority\\('[A-Z_]+'\\))*$");
    private static final Pattern PERMISSAO = Pattern.compile("hasAuthority\\('([A-Z_]+)'\\)");

    @Autowired
    @Qualifier("requestMappingHandlerMapping")
    private RequestMappingHandlerMapping mapeamentos;

    /** "MÉTODO /caminho" de cada endpoint de /api, com o método Java que o atende. */
    static Map<String, HandlerMethod> endpointsDaApi(RequestMappingHandlerMapping mapeamentos) {
        Map<String, HandlerMethod> endpoints = new TreeMap<>();
        for (Map.Entry<RequestMappingInfo, HandlerMethod> entrada : mapeamentos.getHandlerMethods().entrySet()) {
            RequestMappingInfo info = entrada.getKey();
            Set<String> caminhos = info.getPathPatternsCondition() != null
                    ? info.getPathPatternsCondition().getPatternValues()
                    : info.getPatternValues();
            for (String caminho : caminhos) {
                if (!caminho.startsWith("/api/")) {
                    continue;
                }
                var metodos = info.getMethodsCondition().getMethods();
                // Endpoint sem método HTTP declarado atende todos: decisão de permissão fica impossível.
                assertThat(metodos).as("Endpoint sem método HTTP declarado: " + caminho).isNotEmpty();
                metodos.forEach(metodo -> endpoints.put(metodo + " " + caminho, entrada.getValue()));
            }
        }
        return endpoints;
    }

    @Test
    void todoEndpointDaApiTemDecisaoDePermissao() {
        List<String> semDecisao = new ArrayList<>();
        List<String> comDuasDecisoes = new ArrayList<>();
        List<String> permissaoInexistente = new ArrayList<>();
        Set<String> permissoes = Set.copyOf(Arrays.stream(Permissao.values()).map(Enum::name).toList());

        endpointsDaApi(mapeamentos).forEach((endpoint, metodo) -> {
            PreAuthorize regra = AnnotatedElementUtils.findMergedAnnotation(metodo.getMethod(), PreAuthorize.class);
            if (regra == null) {
                regra = AnnotatedElementUtils.findMergedAnnotation(metodo.getBeanType(), PreAuthorize.class);
            }
            boolean naLista = PUBLICOS.contains(endpoint) || SO_LOGIN.contains(endpoint);
            if (regra == null && !naLista) {
                semDecisao.add(endpoint);
            } else if (regra != null && naLista) {
                comDuasDecisoes.add(endpoint);
            } else if (regra != null) {
                boolean todasExistem = PERMISSAO.matcher(regra.value()).results()
                        .allMatch(permissao -> permissoes.contains(permissao.group(1)));
                if (!HAS_AUTHORITY.matcher(regra.value()).matches() || !todasExistem) {
                    permissaoInexistente.add(endpoint + " -> " + regra.value());
                }
            }
        });

        assertThat(semDecisao).as("Endpoints sem @PreAuthorize e fora das listas PUBLICOS e SO_LOGIN").isEmpty();
        assertThat(comDuasDecisoes).as("Endpoints com @PreAuthorize e também numa lista").isEmpty();
        assertThat(permissaoInexistente)
                .as("@PreAuthorize precisa ser hasAuthority('X') (ou várias com \"and\") com X do enum Permissao")
                .isEmpty();
    }

    // Lista com endpoint que não existe mais esconde erro: a lista tem que ser exatamente o que há.
    @Test
    void asListasSoTemEndpointsQueExistem() {
        Set<String> registrados = endpointsDaApi(mapeamentos).keySet();

        assertThat(registrados).containsAll(PUBLICOS).containsAll(SO_LOGIN);
    }
}
