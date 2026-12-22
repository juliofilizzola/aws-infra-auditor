# aws-infra-auditor

CLI em Go que audita uma conta AWS **somente com leitura** (EC2, Security Groups, EBS e S3), classifica os problemas por severidade e gera relatórios JSON/HTML comparáveis entre execuções.

## Instalação

```bash
go install ./cmd/auditor      # ou: go build -o auditor ./cmd/auditor
```

Requer Go 1.27+ e credenciais AWS no formato padrão (`~/.aws`, variáveis de ambiente etc.).

## Uso

### scan

```bash
auditor scan --profile MEU_PERFIL --regions us-east-1,sa-east-1 --format json,html --out ./reports
```

| Flag | Descrição | Padrão |
|------|-----------|--------|
| `--profile` | perfil do shared config da AWS (global) | perfil padrão do SDK |
| `--regions` | regiões separadas por vírgula, ou `all` | região configurada |
| `--format` | formatos do relatório: `json`, `html` | `json` |
| `--out` | diretório de saída | `./reports` |
| `--required-tags` | tags obrigatórias em todo recurso | `Owner,Environment` |
| `--concurrency` | jobs de scan em paralelo | `4` |

Região sem acesso ou desabilitada não derruba o scan: vira um erro no relatório e as demais seguem.

### diff

Compara dois relatórios JSON (novas, resolvidas e persistentes):

```bash
auditor diff antigo.json novo.json --format text   # ou json
```

### serve

Sobe a API HTTP consumida pelo front (`aws-infra-auditor-front`):

```bash
auditor serve --profile MEU_PERFIL --addr 127.0.0.1:8080 --reports-dir ./reports
```

Rotas: `GET /api/health`, `GET /api/reports`, `GET /api/reports/{id}`, `GET /api/diff?old=&new=`, `POST /api/scans` e `GET /api/scans/{id}`. Só um scan roda por vez; cada scan gera `json` e `html` em `--reports-dir`. A API não tem CORS: o front chama `/api` pelo proxy do Vite (dev) ou do nginx (Docker).

> **Aviso:** a API não tem autenticação e dispara scans com as credenciais de quem a iniciou. Por isso escuta só em `127.0.0.1` por padrão; não exponha a porta em rede aberta. Como defesa contra DNS rebinding e CSRF vindos de páginas web, a API só aceita o cabeçalho `Host` `localhost`, `127.0.0.1` e `[::1]` (qualquer porta), exige `Content-Type: application/json` em `POST /api/scans` e recusa requisições cross-origin. Isso não substitui autenticação.
>
> Hosts extras entram com `--allowed-hosts h1,h2` (só o nome, sem porta). Dentro do Docker, o `serve` precisa de `--addr 0.0.0.0:8080 --allowed-hosts <nome-do-serviço>` (por exemplo `auditor`), senão o proxy do front recebe 403.

## Regras

| ID | Serviço | Condição | Severidade |
|----|---------|----------|------------|
| `SG-001` | ec2/sg | Entrada de `0.0.0.0/0` ou `::/0` cobrindo porta 22 ou 3389 | HIGH |
| `SG-001` | ec2/sg | Idem, cobrindo 3306, 5432, 1433, 1521, 6379, 27017, 9200, 11211 | CRITICAL |
| `SG-002` | ec2/sg | Entrada com `IpProtocol == "-1"` (todo tráfego) aberta à internet | CRITICAL |
| `EBS-001` | ebs | Volume `available` (sem instância) | MEDIUM |
| `S3-001` | s3 | Public Access Block ausente ou com algum dos 4 flags `false`, somando bucket e conta | HIGH |
| `S3-002` | s3 | Versionamento diferente de `Enabled` | LOW |
| `TAG-001` | todos | Recurso sem uma ou mais tags de `--required-tags` | LOW |

## Política IAM

A política mínima (somente leitura) está em [`docs/iam-policy.json`](docs/iam-policy.json): `ec2:DescribeInstances`, `ec2:DescribeSecurityGroups`, `ec2:DescribeVolumes`, `ec2:DescribeRegions`, `s3:ListAllMyBuckets`, `s3:GetBucketLocation`, `s3:GetBucketPublicAccessBlock`, `s3:GetAccountPublicAccessBlock`, `s3:GetBucketVersioning`, `s3:GetBucketTagging` e `sts:GetCallerIdentity`.

Sem `s3:GetAccountPublicAccessBlock`, o scan registra um erro no S3 e a `S3-001` considera só a configuração de cada bucket.

## Docker

```bash
docker build -t auditor .
docker run --rm auditor --help

mkdir -p reports
docker run --rm \
  -v ~/.aws:/home/nonroot/.aws:ro \
  -v $PWD/reports:/reports \
  auditor scan --profile MEU_PERFIL --out /reports
```

O diretório `reports` precisa permitir escrita pelo usuário `nonroot` (uid 65532) do container.
