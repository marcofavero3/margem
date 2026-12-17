package br.com.devdogstudio.erp.compartilhado.tenant;

import org.hibernate.context.spi.CurrentTenantIdentifierResolver;

import java.util.UUID;

/**
 * Diz ao Hibernate qual é o tenant da sessão que está abrindo, lendo o {@link TenantContext}.
 * <p>
 * O Hibernate chama isto UMA vez, ao abrir a sessão: trocar o TenantContext no meio de uma
 * transação não muda o tenant dela.
 * <p>
 * Registrado pela propriedade hibernate.tenant_identifier_resolver (application.properties),
 * não como bean, para valer também nos testes @DataJpaTest. Por isso precisa de um
 * construtor público sem argumentos.
 */
public class TenantIdentifierResolver implements CurrentTenantIdentifierResolver<UUID> {

    /**
     * Usado quando não há tenant no contexto (ex.: operações só com Empresa).
     * O Hibernate não aceita sessão sem tenant; com este valor a leitura de entidade de negócio
     * volta vazia e a gravação é barrada pela FK tenant_id -> empresa. Não é "root".
     */
    public static final UUID SEM_TENANT = new UUID(0L, 0L);

    @Override
    public UUID resolveCurrentTenantIdentifier() {
        return TenantContext.atual().orElse(SEM_TENANT);
    }

    @Override
    public boolean validateExistingCurrentSessions() {
        return true;
    }
}
