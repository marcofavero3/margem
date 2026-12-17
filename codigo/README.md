# Recorte de segurança

Estes arquivos são do backend do Margem. Copiei só a parte de login, sessão, permissão e isolamento entre empresas.

O recorte serve para leitura: ele não compila sozinho, porque depende do resto do projeto. Os comentários citam documentos e passos internos que não estão aqui.

Mudei um arquivo em relação ao original: em `PermissoesDosEndpointsTest`, encurtei a lista dos endpoints que só pedem login.

Por onde começar:

1. `SegurancaConfig`: a configuração do Spring Security.
2. `SessaoFilter` e `SessaoService`: o que acontece com o cookie em cada requisição.
3. `LoginService`: o login e o bloqueio por tentativas.
4. `TenantNaConexao` e `V17__row_level_security.sql`: como a empresa da sessão chega à política do Postgres.
5. `SegundaBarreiraTest` e `RlsDasTabelasTest`: os testes do isolamento.

Todos os direitos reservados.
