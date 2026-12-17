# Margem

ERP web para lojas: estoque, vendas, ordem de serviço e financeiro.
Várias lojas usam o mesmo sistema, e cada uma só enxerga os próprios dados.

## Prints

As telas são do sistema. A loja, as pessoas e os valores são fictícios.

**Início do dono**

![Início do dono, com o resumo do dia e o gráfico do mês](docs/prints/inicio.png)

| Início do vendedor: o menu e os cartões seguem as permissões | Sessões abertas: o dono encerra a sessão de qualquer pessoa da loja |
|---|---|
| ![Início do vendedor, com menos itens no menu](docs/prints/inicio-vendedor.png) | ![Lista de sessões abertas, com o botão de encerrar](docs/prints/sessoes.png) |

| Venda | Ordens de serviço |
|---|---|
| ![Tela de venda com três itens](docs/prints/venda.png) | ![Quadro de ordens de serviço](docs/prints/os.png) |

## Arquitetura

```mermaid
flowchart TD
    A["Angular no navegador"] -->|"HTTPS, cookie de sessão e token CSRF"| API
    subgraph API["Spring Boot"]
        B["Filtro de CSRF"] --> C["Filtro de sessão: define usuário e empresa"]
        C --> D["Controller com @PreAuthorize"]
        D --> E["Service"]
        E --> F["JPA com filtro de empresa"]
    end
    F -->|"usuário do banco sem privilégio de dono"| G[("PostgreSQL com Row Level Security")]
```

É um monólito dividido por módulo de negócio, não por camada. Um módulo só usa outro pelo Service dele.

Em produção, o Spring serve o Angular compilado. Front e API ficam na mesma origem, então não abri CORS.

## Decisões de segurança

O código desta parte está em [`codigo/`](codigo/). O resto do projeto fica num repositório privado.

### Sessão no banco, e não JWT

O login gera um token aleatório de 32 bytes. Ele vai para o navegador num cookie `HttpOnly`, `Secure` e `SameSite=Strict`. No banco fica só o SHA-256 dele.

**Por que não JWT:** preciso encerrar uma sessão na hora, e com JWT eu teria que consultar uma lista de tokens revogados a cada requisição.

**Por que cookie `HttpOnly`:** se um script malicioso rodar na página, ele não consegue ler o token.

Código: [`SessaoService`](codigo/src/main/java/br/com/devdogstudio/erp/acesso/sessao/SessaoService.java), [`SessaoFilter`](codigo/src/main/java/br/com/devdogstudio/erp/acesso/sessao/SessaoFilter.java) e [`SegurancaConfig`](codigo/src/main/java/br/com/devdogstudio/erp/acesso/SegurancaConfig.java).

### CSRF, CSP, bcrypt e bloqueio de login

| Medida | Como está | Por quê |
|---|---|---|
| CSRF | Token em cookie, devolvido pelo Angular no header. Vale também para o login. | O navegador envia o cookie de sessão sozinho, e o token prova que o pedido saiu da minha tela. |
| CSP | `script-src 'self'`, sem script inline e sem CDN. | Se alguém injetar um script na página, o navegador não executa. |
| bcrypt | Custo 12. Senha acima de 72 bytes é recusada. | Se o banco vazar, testar cada senha sai caro. |
| Bloqueio | 5 falhas em 15 minutos bloqueiam o e-mail por até 15 minutos, com resposta 429. | Limita a tentativa de adivinhar senha sem travar a conta para sempre. |

Dois detalhes do login:

- E-mail que não existe também passa pelo bcrypt, contra um hash fixo. Assim o tempo de resposta não revela quem tem cadastro.
- A contagem de falhas usa uma trava por e-mail no Postgres. Um teste dispara 20 logins errados ao mesmo tempo e confere que 5 contam como falha e 15 são bloqueados.

Código: [`LoginService`](codigo/src/main/java/br/com/devdogstudio/erp/acesso/login/LoginService.java) e [`LoginServiceIntegracaoTest`](codigo/src/test/java/br/com/devdogstudio/erp/acesso/login/LoginServiceIntegracaoTest.java).

### Permissões por perfil

São quatro perfis. O endpoint confere a permissão, não o perfil, com `@PreAuthorize`.

**Por quê:** se eu mudar o que um perfil pode fazer, altero um mapa e não mexo nos controllers.

Dois testes cuidam disso:

- [`PermissoesDosEndpointsTest`](codigo/src/test/java/br/com/devdogstudio/erp/acesso/PermissoesDosEndpointsTest.java) lê todos os endpoints registrados no Spring. Se um deles não tem `@PreAuthorize` nem está na lista explícita de exceções, o build quebra. **Por quê:** esquecer uma anotação é fácil, e a falha não aparece na tela.
- `MatrizDePermissoesTest` chama cada endpoint com cada perfil e confere se a resposta é a esperada. São 173 endpoints e 4 perfis, 692 casos.

### Isolamento entre empresas

Todas as empresas usam o mesmo banco. O isolamento tem duas barreiras:

1. O Hibernate filtra pela empresa da sessão com `@TenantId`.
2. O Postgres filtra de novo com Row Level Security.

**Por que duas:** o filtro do Hibernate não cobre SQL nativo, e um `where` esquecido mostraria dados de outra empresa.

A RLS não vale para superusuário nem para o dono das tabelas. Por isso a aplicação conecta com um usuário sem esses privilégios, e ela não sobe se a conexão usar outro tipo de usuário ([`PapelDoBanco`](codigo/src/main/java/br/com/devdogstudio/erp/compartilhado/tenant/PapelDoBanco.java)).

Os testes:

- [`IsolamentoEntreEmpresasTest`](codigo/src/test/java/br/com/devdogstudio/erp/IsolamentoEntreEmpresasTest.java) entra como uma empresa e tenta ler e alterar dados de outra pela API.
- [`SegundaBarreiraTest`](codigo/src/test/java/br/com/devdogstudio/erp/compartilhado/tenant/SegundaBarreiraTest.java) roda SQL sem `where` de propósito e confere que só voltam linhas da empresa da sessão.
- [`RlsDasTabelasTest`](codigo/src/test/java/br/com/devdogstudio/erp/compartilhado/tenant/RlsDasTabelasTest.java) lê o catálogo do Postgres e quebra o build se uma tabela com `tenant_id` estiver sem a política.

### Testes com Postgres de verdade

A suíte do backend roda cerca de 2.600 testes. Mais de 1.500 estão em classes que sobem um PostgreSQL 18 com Testcontainers. O front tem cerca de 700 testes com Vitest.

**Por quê:** RLS, travas e privilégios de usuário são do Postgres, e um banco em memória não testaria nada disso.

## Como rodar com Docker

O repositório completo é privado, porque o Margem é um produto. Se você está avaliando meu trabalho, me chame no [LinkedIn](https://www.linkedin.com/in/marco-favero) e eu libero o acesso.

Com o acesso, o Docker sobe o banco. A API e o front rodam direto na máquina. Você precisa de Docker, JDK 21 e Node 22.22.3 ou mais novo da linha 22.

1. Suba o banco:

   ```bash
   docker compose up -d --wait
   ```

2. Crie uma loja de teste. O comando aplica as migrations e mostra uma senha provisória no terminal, uma única vez:

   ```bash
   ./mvnw spring-boot:run -Dspring-boot.run.arguments="provisionar --cnpj=11.444.777/0001-61 --razao-social='Loja Dev Ltda' --regime=SIMPLES_NACIONAL --nome='Dono da Loja' --email=dono@lojadev.com.br"
   ```

3. Suba a API:

   ```bash
   ./mvnw spring-boot:run
   ```

4. Em outro terminal, suba o front:

   ```bash
   cd frontend
   npm ci
   npm start
   ```

5. Abra `http://localhost:4200` no Chrome ou no Edge. Entre com `dono@lojadev.com.br` e a senha provisória. O sistema pede a troca no primeiro acesso.

No Windows, use `.\mvnw.cmd` no lugar de `./mvnw`.

Para rodar os testes, com o Docker ligado:

```bash
./mvnw test
cd frontend && npm test -- --watch=false
```

## Stack

| Parte | Tecnologias |
|---|---|
| Backend | Java 21, Spring Boot 4.1, Spring Security, Spring Data JPA, Flyway |
| Banco | PostgreSQL 18 |
| Front | Angular 22, Angular Material, TypeScript 6 |
| Testes | JUnit 5, AssertJ, Testcontainers, Vitest |
| Execução | Docker, Maven |

## O que vem a seguir

- Emissão de NFC-e e NF-e.
- Segundo fator de autenticação, opcional.
- Nonce no `style-src` do CSP. Hoje ele aceita `'unsafe-inline'` por causa dos estilos que o Angular insere na página.

## Autor

Marco Favero · [LinkedIn](https://www.linkedin.com/in/marco-favero) · [GitHub](https://github.com/marcofavero3)

Todos os direitos reservados.
