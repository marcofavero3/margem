package br.com.devdogstudio.erp.acesso;

import br.com.devdogstudio.erp.acesso.sessao.SessaoFilter;
import br.com.devdogstudio.erp.acesso.sessao.SessaoService;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.csrf.CsrfFilter;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter.ReferrerPolicy;
import tools.jackson.databind.json.JsonMapper;

import java.time.Clock;

/**
 * Configuração do Spring Security. Desenho em docs/seguranca.md.
 * <ul>
 *   <li>A sessão é a da tabela sessao, lida do cookie pelo {@link SessaoFilter}: nada de HttpSession.</li>
 *   <li>CSRF no modo SPA: cookie XSRF-TOKEN legível pelo JS, que o HttpClient do Angular devolve no
 *       header X-XSRF-TOKEN. Vale também para o login. O {@link CsrfCookieFilter} faz o cookie sair.</li>
 *   <li>Sem login, sem formulário, sem Basic, sem o /logout do Spring: o login e o logout são os
 *       endpoints de /api/auth.</li>
 *   <li>Fora de /api, só GET e HEAD, e sem sessão: é o front Angular servido pelo próprio Spring (SpaConfig).</li>
 *   <li>A permissão de cada endpoint fica nele, com @PreAuthorize (seção 5). Endpoint sem @PreAuthorize
 *       precisa estar na lista "só login" do PermissoesDosEndpointsTest, senão o build quebra.</li>
 * </ul>
 */
@Configuration
@EnableMethodSecurity
public class SegurancaConfig {

    /**
     * Content-Security-Policy (docs/seguranca.md, seção 9): tudo da mesma origem, nada de CDN nem fonte externa
     * (frontend/CLAUDE.md). Script só de arquivo do próprio sistema, sem exceção. O 'unsafe-inline' do style-src é
     * pelos estilos de componente que o Angular põe em &lt;style&gt; na página; o nonce por requisição fica pendente.
     */
    static final String POLITICA_DE_CONTEUDO = String.join("; ",
            "default-src 'self'",
            "script-src 'self'",
            "style-src 'self' 'unsafe-inline'",
            "img-src 'self'",
            "font-src 'self'",
            "connect-src 'self'",
            "object-src 'none'",
            "base-uri 'self'",
            "form-action 'self'",
            "frame-ancestors 'none'");

    /** Câmera, microfone e localização desligados: a tela não usa (a câmera volta com as fotos da OS, passo 14). */
    static final String POLITICA_DE_PERMISSOES = "camera=(), microphone=(), geolocation=()";

    /**
     * Só com servidor web: o comando de provisionamento sobe sem ele (docs/seguranca.md, seção 4), e aí não
     * há HttpSecurity. O codificador de senha e o relógio, abaixo, valem nos dois modos.
     */
    @Bean
    @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
    SecurityFilterChain filtros(HttpSecurity http, SessaoService sessoes, JsonMapper jsonMapper) throws Exception {
        var respostas = new RespostasDeSeguranca(jsonMapper);
        http.authorizeHttpRequests(regras -> regras
                        // Login e logout não exigem sessão (o logout sem sessão só apaga o cookie).
                        .requestMatchers(HttpMethod.POST, "/api/auth/login", "/api/auth/logout").permitAll()
                        // O healthcheck do compose (SaudeController): sem sessão e sem dado na resposta.
                        .requestMatchers(HttpMethod.GET, "/api/saude").permitAll()
                        // Com senha provisória, só dá para ver a sessão e trocar a senha.
                        .requestMatchers("/api/auth/**").authenticated()
                        .requestMatchers("/api/**").hasAuthority(SessaoFilter.SESSAO_COMPLETA)
                        // O front (index.html, scripts, estilos, fontes) é público: os dados estão na API. Só
                        // leitura (GET e o HEAD, que proxies e monitores usam); qualquer outro método fora de /api
                        // cai no denyAll (SpaConfig, passo 11m).
                        .requestMatchers(HttpMethod.GET, "/**").permitAll()
                        .requestMatchers(HttpMethod.HEAD, "/**").permitAll()
                        // O Spring encaminha os erros não tratados para /error.
                        .requestMatchers("/error").permitAll()
                        .anyRequest().denyAll())
                .csrf(csrf -> csrf.spa().csrfTokenRepository(repositorioCsrf()))
                .sessionManagement(sessao -> sessao.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .exceptionHandling(erros -> erros.authenticationEntryPoint(respostas).accessDeniedHandler(respostas))
                .addFilterAfter(new CsrfCookieFilter(), CsrfFilter.class)
                .addFilterAfter(new SessaoFilter(sessoes), CsrfCookieFilter.class)
                .httpBasic(AbstractHttpConfigurer::disable)
                .formLogin(AbstractHttpConfigurer::disable)
                .logout(AbstractHttpConfigurer::disable)
                .requestCache(AbstractHttpConfigurer::disable)
                // Além dos padrões do Spring Security (nosniff, X-Frame-Options DENY, no-cache na API), em toda
                // resposta: o CSP, o Referrer só para a mesma origem e as permissões do navegador desligadas.
                .headers(cabecalhos -> cabecalhos
                        .contentSecurityPolicy(csp -> csp.policyDirectives(POLITICA_DE_CONTEUDO))
                        .referrerPolicy(referrer -> referrer.policy(ReferrerPolicy.SAME_ORIGIN))
                        .permissionsPolicyHeader(permissoes -> permissoes.policy(POLITICA_DE_PERMISSOES)));
        return http.build();
    }

    /**
     * Cookie XSRF-TOKEN legível pelo JS (é assim que o Angular o lê), mas com Secure e SameSite=Strict,
     * como o da sessão. Sem isso o Secure dependeria de a requisição chegar como HTTPS, o que atrás de
     * proxy nem sempre é verdade. O Path fica "/" (o padrão): a página do Angular precisa enxergar o cookie.
     */
    private static CookieCsrfTokenRepository repositorioCsrf() {
        var repositorio = CookieCsrfTokenRepository.withHttpOnlyFalse();
        repositorio.setCookieCustomizer(cookie -> cookie.secure(true).sameSite("Strict"));
        return repositorio;
    }

    /** bcrypt com custo 12 (docs/seguranca.md, seção 3). */
    @Bean
    PasswordEncoder codificadorDeSenha() {
        return new BCryptPasswordEncoder(12);
    }

    /** Hora do sistema; os testes de expiração e de janela de tentativas trocam por um relógio fixo. */
    @Bean
    Clock relogio() {
        return Clock.systemUTC();
    }
}
