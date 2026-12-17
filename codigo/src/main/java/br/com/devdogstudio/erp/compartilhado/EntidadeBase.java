package br.com.devdogstudio.erp.compartilhado;

import jakarta.persistence.Column;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.Id;
import jakarta.persistence.MappedSuperclass;
import jakarta.persistence.PrePersist;
import jakarta.persistence.PreUpdate;
import org.hibernate.annotations.TenantId;
import org.hibernate.annotations.UuidGenerator;

import java.time.Instant;
import java.util.UUID;

/**
 * Base de toda entidade de negócio: id, tenant e datas de criação e atualização.
 * <p>
 * O tenant_id é preenchido pelo Hibernate na gravação, a partir do tenant da sessão
 * (ver {@link br.com.devdogstudio.erp.compartilhado.tenant.TenantIdentifierResolver}),
 * e toda consulta JPQL/Criteria recebe o filtro de tenant automaticamente.
 * Consulta nativa NÃO recebe esse filtro: nela o tenant_id tem que ser filtrado à mão.
 */
@MappedSuperclass
public abstract class EntidadeBase {

    // UUID v7 é ordenado no tempo: inserções caem no fim do índice, como uma sequência.
    @Id
    @GeneratedValue
    @UuidGenerator(style = UuidGenerator.Style.VERSION_7)
    private UUID id;

    // Sem setter: o código de negócio nunca escolhe o tenant, só o Hibernate.
    @TenantId
    @Column(name = "tenant_id", nullable = false, updatable = false)
    private UUID tenantId;

    @Column(name = "criado_em", nullable = false, updatable = false)
    private Instant criadoEm;

    @Column(name = "atualizado_em", nullable = false)
    private Instant atualizadoEm;

    @PrePersist
    void antesDeInserir() {
        Instant agora = Instant.now();
        this.criadoEm = agora;
        this.atualizadoEm = agora;
    }

    @PreUpdate
    void antesDeAtualizar() {
        this.atualizadoEm = Instant.now();
    }

    /**
     * Para quando só uma lista filha mudou (lado mappedBy, como os códigos de barras do
     * produto). O Hibernate não considera a entidade alterada nesse caso: não grava, não soma
     * a @Version e não chama o @PreUpdate. Mudar o atualizadoEm deixa a entidade suja, e a
     * gravação segue o caminho normal.
     */
    protected void marcarAlterado() {
        this.atualizadoEm = Instant.now();
    }

    public UUID getId() {
        return id;
    }

    public UUID getTenantId() {
        return tenantId;
    }

    public Instant getCriadoEm() {
        return criadoEm;
    }

    public Instant getAtualizadoEm() {
        return atualizadoEm;
    }
}
