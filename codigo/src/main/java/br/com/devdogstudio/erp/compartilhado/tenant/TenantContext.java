package br.com.devdogstudio.erp.compartilhado.tenant;

import java.util.Optional;
import java.util.UUID;

/**
 * Guarda o tenant (id da empresa) da requisição atual.
 * <p>
 * Usa ThreadLocal porque o Spring MVC atende cada requisição numa thread do pool.
 * Por isso quem define precisa sempre limpar no fim (o SessaoFilter, do módulo acesso, limpa no
 * finally), senão a thread volta ao pool carregando o tenant de outra empresa.
 * <p>
 * Na requisição, o tenant vem da sessão do usuário logado (docs/seguranca.md).
 */
public final class TenantContext {

    private static final ThreadLocal<UUID> TENANT_ATUAL = new ThreadLocal<>();

    private TenantContext() {
    }

    public static void definir(UUID tenantId) {
        if (tenantId == null) {
            throw new IllegalArgumentException("tenantId não pode ser nulo");
        }
        TENANT_ATUAL.set(tenantId);
    }

    public static Optional<UUID> atual() {
        return Optional.ofNullable(TENANT_ATUAL.get());
    }

    /** Para código de negócio, que nunca deveria rodar sem tenant. */
    public static UUID exigir() {
        return atual().orElseThrow(() ->
                new IllegalStateException("Nenhum tenant definido para a operação atual"));
    }

    public static void limpar() {
        TENANT_ATUAL.remove();
    }
}
