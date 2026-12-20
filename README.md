# POSTECH Authorization

Serviço de autenticação da API POSTECH, executado como AWS Lambda com Function URL.
Ele mantém compatibilidade com os endpoints SimpleJWT existentes:

- `POST /api/token/`
- `POST /api/token/refresh/`
- `GET /api/health/`

O serviço valida a senha no usuário `accounts_usermodel` do PostgreSQL/RDS e assina
tokens com a mesma `SECRET_KEY` Django já usada pela API. A API Django continua
responsável por usuários, perfis, autorização por papel e pelos demais endpoints.

## Requisitos para deploy

O deploy espera que o ambiente AWS atual já tenha:

- cluster EKS `postech-dev`, RDS `postech-dev-postgres` e a API implantada;
- namespace `postech` e Secret Kubernetes `postech-secrets` com `SECRET_KEY`;
- sub-redes privadas marcadas com `Type=Private`;
- Security Group do RDS permitindo PostgreSQL a partir do Security Group do cluster EKS;
- bucket de Terraform usado pelo repositório `POSTECH-INFRA-API`.

Configure no GitHub deste repositório os mesmos secrets temporários AWS do ambiente
existente:

| Secret | Uso |
|---|---|
| `AWS_ACCESS_KEY_ID` | Access key ativa |
| `AWS_SECRET_ACCESS_KEY` | Secret key da mesma sessão |
| `AWS_SESSION_TOKEN` | Token da sessão temporária |
| `AWS_ACCOUNT_ID` | ID de 12 dígitos da conta esperada |
| `AWS_REGION` | Região AWS, por exemplo `us-east-1` |
| `EKS_ADMIN_CIDR_JSON` | CIDRs administrativos, por exemplo `["203.0.113.10/32"]` |

O workflow também precisa das permissões AWS para ler o Secret do cluster, ler e
atualizar Secrets Manager, consultar EKS/RDS, criar o endpoint VPC e a Lambda,
passar a role `LabRole` para a Lambda (`iam:PassRole`) e acessar o bucket de state.
O Terraform consulta essa role pelo nome e não a cria nem altera. Ela é compartilhada
com o EKS e tem permissões mais amplas que uma role dedicada; confirme que suas
políticas permitem à Lambda gravar logs, acessar a VPC e ler os secrets necessários.
Não cadastre credenciais em arquivos do repositório. As credenciais temporárias do
AWS Academy devem ser atualizadas quando expirarem.

## CI/CD

Pull requests executam os testes da Lambda. Pushes nas branches `main` ou `master`
executam os testes e, se aprovados, empacotam Python 3.12 e aplicam o Terraform automaticamente.
Também é possível iniciar `Deploy authorization Lambda` manualmente em **Actions**.
Não execute esse deploy ao mesmo tempo que o workflow AWS do repositório
`POSTECH-INFRA-API`: ambos alteram temporariamente os CIDRs públicos do endpoint EKS.

O workflow recupera a chave Django existente do Secret Kubernetes e grava seu valor
no Secrets Manager como `postech/dev/auth-jwt-signing-key`, preservando a compatibilidade
dos tokens. O Terraform consulta o endpoint do RDS separadamente; o secret master
fornece as credenciais do banco. Depois aplica a Lambda e
faz smoke tests de login, refresh e uso do access token em `/api/profile/`.
O workflow também instala a permissão pública de invocação restrita à Function URL,
exigida pela AWS para URLs com autenticação `NONE`.
Se a Function URL for removida manualmente sem remover a Lambda, remova também a
declaração gerenciada pelo workflow:

```bash
aws lambda remove-permission --region "$AWS_REGION" \
  --function-name postech-auth-dev \
  --statement-id FunctionURLAllowPublicInvoke
```

O endpoint da Function URL é público para permitir login; use somente tráfego HTTPS.
O CORS aceita qualquer origem, portanto restrinja-o se o cliente web tiver uma origem
estável. O endpoint Secrets Manager é um recurso de interface VPC e pode gerar cobrança.
Lambda, Secrets Manager, EKS, RDS, armazenamento e tráfego também podem gerar custos.
Confira os planos e os preços AWS antes do deploy.

Após o primeiro deploy, o resumo do job apresenta a Function URL. No Postman, use-a
como `auth_base_url` para login e refresh; mantenha `base_url` apontando para a API
Django para `/api/profile/` e os demais endpoints.
