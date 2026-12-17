#!/bin/bash
# FND-01 (docs/seguranca.md, seção 7): os dois papéis do banco, criados no primeiro start do Postgres
# (/docker-entrypoint-initdb.d, só com o diretório de dados vazio). Usado pelo compose.yaml e pelo
# TestcontainersConfiguration.
#
# - erp_dono: dono do banco e do schema public; o Flyway roda com ele.
# - erp_app: a aplicação. Sem superusuário, sem BYPASSRLS, dono de nada: passa pela Row Level Security.
#
# As senhas vêm do ambiente (ERP_DONO_SENHA, ERP_APP_SENHA) e entram como variáveis do psql
# (:'dono_senha'), que as escapa: nenhuma senha fica escrita aqui. Na produção (compose.producao.yaml), vêm de
# arquivos: ERP_DONO_SENHA_FILE e ERP_APP_SENHA_FILE apontam para os segredos em /run/secrets.

if [ -n "${ERP_DONO_SENHA_FILE:-}" ]; then
    ERP_DONO_SENHA="$(cat "$ERP_DONO_SENHA_FILE")"
fi
if [ -n "${ERP_APP_SENHA_FILE:-}" ]; then
    ERP_APP_SENHA="$(cat "$ERP_APP_SENHA_FILE")"
fi

if [ -z "${ERP_DONO_SENHA:-}" ] || [ -z "${ERP_APP_SENHA:-}" ]; then
    echo "01-papeis.sh: defina ERP_DONO_SENHA e ERP_APP_SENHA (ou os _FILE)" >&2
    exit 1
fi

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
     -v dono_senha="$ERP_DONO_SENHA" -v app_senha="$ERP_APP_SENHA" <<'SQL'
create role erp_dono login nosuperuser nocreatedb nocreaterole nobypassrls password :'dono_senha';
create role erp_app login nosuperuser nocreatedb nocreaterole nobypassrls password :'app_senha';
select format('alter database %I owner to erp_dono', current_database()) \gexec
SQL
