-- FND-01 (passo 8): Row Level Security, a segunda barreira do isolamento entre empresas
-- (docs/seguranca.md, seção 7). Mesmo uma consulta nativa que esqueça o "where tenant_id" só enxerga as
-- linhas da empresa da sessão. A primeira barreira continua sendo o @TenantId do Hibernate.
--
-- O app.tenant_id é definido em cada conexão pelo TenantNaConexao, com o tenant da sessão do Hibernate.
-- Sem FORCE: o dono (erp_dono, que roda as migrations e as funções security definer da V16) continua
-- enxergando todas as linhas. A aplicação conecta como erp_app, que não é dono (conferido na subida).

-- O tenant da conexão. current_setting(..., true) devolve nulo ou vazio quando nada foi definido, e
-- ''::uuid dá erro: o nullif vira nulo, e "tenant_id = nulo" não é verdadeiro para linha nenhuma. Sem
-- tenant, não enxerga nem grava nada.
-- STABLE, e não o padrão (VOLATILE): volátil, o Postgres a rodaria linha a linha e não usaria índice em
-- consulta nenhuma.
create function tenant_atual() returns uuid
    language sql
    stable
    parallel safe
    return nullif(current_setting('app.tenant_id', true), '')::uuid;

-- Toda tabela com tenant_id: RLS ligado e a mesma política para ler e gravar (o RlsDasTabelasTest cobra).
alter table produto enable row level security;
create policy isolamento_tenant on produto
    using (tenant_id = tenant_atual()) with check (tenant_id = tenant_atual());

alter table produto_codigo_barras enable row level security;
create policy isolamento_tenant on produto_codigo_barras
    using (tenant_id = tenant_atual()) with check (tenant_id = tenant_atual());

alter table cliente enable row level security;
create policy isolamento_tenant on cliente
    using (tenant_id = tenant_atual()) with check (tenant_id = tenant_atual());

alter table saldo_estoque enable row level security;
create policy isolamento_tenant on saldo_estoque
    using (tenant_id = tenant_atual()) with check (tenant_id = tenant_atual());

alter table movimentacao_estoque enable row level security;
create policy isolamento_tenant on movimentacao_estoque
    using (tenant_id = tenant_atual()) with check (tenant_id = tenant_atual());

alter table usuario enable row level security;
create policy isolamento_tenant on usuario
    using (tenant_id = tenant_atual()) with check (tenant_id = tenant_atual());

alter table sessao enable row level security;
create policy isolamento_tenant on sessao
    using (tenant_id = tenant_atual()) with check (tenant_id = tenant_atual());
