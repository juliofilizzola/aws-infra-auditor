# AWS Infrastructure Auditor — Plano de implementação

> **Para agentes:** SUB-SKILL OBRIGATÓRIA: use superpowers:subagent-driven-development ou superpowers:executing-plans para implementar tarefa a tarefa. Os passos usam checkbox (`- [ ]`).

**Objetivo:** CLI em Go que audita, só com leitura, EC2, Security Groups, EBS e S3 em várias regiões, classifica problemas por severidade e gera relatórios JSON/HTML comparáveis entre execuções.

**Arquitetura:** cada scanner implementa uma interface `Scanner` e recebe uma *factory* de clientes AWS por região, declarada como interface só com métodos `Describe*/List*/Get*`. Um engine roda os scanners por região em paralelo, junta findings, inventário e erros num `Report`. Geradores de relatório e o `diff` trabalham só sobre `Report`, sem tocar na AWS.

**Tech stack:** Go 1.23+, `github.com/spf13/cobra`, `github.com/aws/aws-sdk-go-v2` (`config`, `service/ec2`, `service/s3`, `service/sts`), `html/template` + `embed`, `testing` da stdlib com fakes escritos à mão (sem lib de mock).

**Spec:** [`docs/spec.md`](../../spec.md)

## Restrições globais

- Módulo Go: `aws-infra-auditor`. Binário: `auditor`. Pasta: `/home/juliofilizzola/Documentos/dev/aws-infra-auditor`.
- **Nenhuma chamada de escrita na AWS.** Interfaces de cliente só podem ter métodos com prefixo `Describe`, `List` ou `Get` (verificado por teste na Task 2).
- Suportar várias regiões (`--regions a,b` ou `--regions all`).
- Toda finding tem severidade: `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`.
- Relatório exportável em JSON e HTML.
- Testes: `go test ./...` verde em toda tarefa; nenhum teste chama a AWS de verdade.
- Commits: só quando o Julio pedir; um commit por arquivo alterado; formato `tipo: descrição` + `details:` com até 3 bullets, em inglês, sem referência a IA. Nada de `git worktree`.
- Rodar contra uma conta AWS real (Task 10, passo de verificação) exige perguntar antes qual perfil usar.

## Regras de auditoria (valores fixos)

| ID | Serviço | Condição | Severidade |
|----|---------|----------|------------|
| `SG-001` | ec2/sg | Regra de entrada de `0.0.0.0/0` ou `::/0` cobrindo porta 22 ou 3389 | HIGH |
| `SG-001` | ec2/sg | Idem, cobrindo 3306, 5432, 1433, 1521, 6379, 27017, 9200, 11211 | CRITICAL |
| `SG-002` | ec2/sg | Regra de entrada com `IpProtocol == "-1"` (todo tráfego) aberta à internet | CRITICAL |
| `EBS-001` | ebs | Volume com `State == available` (sem instância) | MEDIUM |
| `S3-001` | s3 | Public Access Block ausente ou com algum dos 4 flags `false` | HIGH |
| `S3-002` | s3 | Versionamento diferente de `Enabled` | LOW |
| `TAG-001` | todos | Recurso sem uma ou mais tags de `--required-tags` (padrão `Owner,Environment`) | LOW |

Uma finding `SG-001` por (SG, porta sensível). Uma `TAG-001` por recurso, listando as tags faltantes na mensagem. Criptografia de S3 não entra: desde jan/2023 todo bucket novo tem SSE-S3 por padrão.

## Review Focus

1. **Paginação:** contas com mais de uma página (ex.: >1000 instâncias, >1000 buckets) devem ser auditadas por completo. Teste com fake que devolve `NextToken` (Tasks 3–6).
2. **Região sem acesso:** `UnauthorizedOperation`/`AccessDenied` ou região desabilitada não derruba o scan; vira `ScanError` no relatório e as demais regiões seguem (Task 7).
3. **Bucket em outra região:** `GetBucketLocation` devolve `""` para `us-east-1` e `"EU"` para `eu-west-1`; as chamadas por bucket usam o cliente da região certa (Task 6).
4. **Faixas de porta e IPv6:** regra `FromPort=0, ToPort=65535` cobre 22; `::/0` conta como internet; `IpProtocol "-1"` vira `SG-002`, não `SG-001` (Task 3).
5. **HTML com dados hostis:** valores de tag/nome com `<script>` aparecem escapados no HTML (Task 8).

---

## Estrutura de arquivos

```
cmd/auditor/main.go              # chama cli.Execute()
internal/finding/finding.go      # Severity, Finding, Resource, ScanError, Report
internal/scanner/scanner.go      # interface Scanner, Result, interfaces EC2API/S3API
internal/scanner/tags.go         # regra TAG-001 compartilhada
internal/scanner/sg.go           # SG-001, SG-002
internal/scanner/ebs.go          # EBS-001 + inventário de volumes
internal/scanner/ec2.go          # inventário de instâncias + TAG-001
internal/scanner/s3.go           # S3-001, S3-002 + TAG-001
internal/scanner/fakes_test.go   # fakes de EC2API/S3API para os testes
internal/engine/engine.go        # Run: multi-região, concorrência, erros
internal/report/json.go          # WriteJSON, ReadJSON
internal/report/html.go          # WriteHTML
internal/report/template.html    # template embutido
internal/report/diff.go          # Diff entre dois Reports
internal/cli/root.go             # cobra root, flags globais (--profile)
internal/cli/scan.go             # comando scan
internal/cli/diff.go             # comando diff
internal/cli/serve.go            # comando serve
internal/app/scan.go             # orquestração do scan (CLI e API)
internal/server/server.go        # API HTTP para o front
internal/server/scans.go         # estado do scan em background
Dockerfile
docs/iam-policy.json             # política mínima só leitura
README.md
```

---

### Task 1: Scaffold e modelo de domínio

**Arquivos:**
- Criar: `go.mod`, `cmd/auditor/main.go` (vazio por ora: `func main() {}`), `internal/finding/finding.go`
- Teste: `internal/finding/finding_test.go`

**Interfaces:**
- Produz:
  ```go
  type Severity int // Low=1, Medium=2, High=3, Critical=4
  func (s Severity) String() string            // "LOW".."CRITICAL"
  func ParseSeverity(s string) (Severity, error) // case-insensitive
  // MarshalJSON/UnmarshalJSON como string ("HIGH")

  type Finding struct {
      RuleID     string   `json:"rule_id"`
      Severity   Severity `json:"severity"`
      Service    string   `json:"service"`     // "ec2", "sg", "ebs", "s3"
      Region     string   `json:"region"`
      ResourceID string   `json:"resource_id"`
      Message    string   `json:"message"`
  }
  func (f Finding) Key() string // RuleID + "|" + Region + "|" + ResourceID + "|" + Message

  type Resource struct {
      Service string            `json:"service"`
      Type    string            `json:"type"`    // "instance", "volume", "security-group", "bucket"
      ID      string            `json:"id"`
      Region  string            `json:"region"`
      State   string            `json:"state,omitempty"`
      Tags    map[string]string `json:"tags,omitempty"`
  }
  type ScanError struct{ Scanner, Region, Message string } // tags json snake_case
  type Report struct {
      GeneratedAt time.Time      `json:"generated_at"`
      AccountID   string         `json:"account_id"`
      Regions     []string       `json:"regions"`
      Summary     map[string]int `json:"summary"` // contagem por severidade
      Findings    []Finding      `json:"findings"`
      Resources   []Resource     `json:"resources"`
      Errors      []ScanError    `json:"errors"`
  }
  ```
  `Key` inclui `Message` porque `SG-001` gera uma finding por porta no mesmo SG.

- [ ] **Passo 1:** `go mod init aws-infra-auditor` e criar `cmd/auditor/main.go`.
- [ ] **Passo 2: Testes que falham** — `TestSeverityJSONRoundTrip` (marshal de `High` dá `"HIGH"`, unmarshal volta a `High`), `TestParseSeverity` (`"critical"` → `Critical`; `"x"` → erro), `TestSeverityOrder` (`Critical > High > Medium > Low`).
- [ ] **Passo 3:** `go test ./internal/finding/...` → FAIL (símbolos indefinidos).
- [ ] **Passo 4:** Implementar `finding.go`.
- [ ] **Passo 5:** `go test ./internal/finding/...` → PASS.

---

### Task 2: Interface Scanner, clientes só leitura e regra de tags

**Arquivos:**
- Criar: `internal/scanner/scanner.go`, `internal/scanner/tags.go`, `internal/scanner/fakes_test.go`
- Teste: `internal/scanner/scanner_test.go`, `internal/scanner/tags_test.go`

**Interfaces:**
- Consome: `finding.Finding`, `finding.Resource`, `finding.Low`.
- Produz:
  ```go
  type Result struct {
      Findings  []finding.Finding
      Resources []finding.Resource
  }
  type Scanner interface {
      Name() string                                        // "sg", "ebs", "ec2", "s3"
      Global() bool                                        // true só para s3
      Scan(ctx context.Context, region string) (Result, error)
  }
  type EC2API interface {
      DescribeInstances(context.Context, *ec2.DescribeInstancesInput, ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error)
      DescribeSecurityGroups(context.Context, *ec2.DescribeSecurityGroupsInput, ...func(*ec2.Options)) (*ec2.DescribeSecurityGroupsOutput, error)
      DescribeVolumes(context.Context, *ec2.DescribeVolumesInput, ...func(*ec2.Options)) (*ec2.DescribeVolumesOutput, error)
      DescribeRegions(context.Context, *ec2.DescribeRegionsInput, ...func(*ec2.Options)) (*ec2.DescribeRegionsOutput, error)
  }
  type S3API interface {
      ListBuckets(context.Context, *s3.ListBucketsInput, ...func(*s3.Options)) (*s3.ListBucketsOutput, error)
      GetBucketLocation(context.Context, *s3.GetBucketLocationInput, ...func(*s3.Options)) (*s3.GetBucketLocationOutput, error)
      GetPublicAccessBlock(context.Context, *s3.GetPublicAccessBlockInput, ...func(*s3.Options)) (*s3.GetPublicAccessBlockOutput, error)
      GetBucketVersioning(context.Context, *s3.GetBucketVersioningInput, ...func(*s3.Options)) (*s3.GetBucketVersioningOutput, error)
      GetBucketTagging(context.Context, *s3.GetBucketTaggingInput, ...func(*s3.Options)) (*s3.GetBucketTaggingOutput, error)
  }
  type EC2Factory func(region string) EC2API
  type S3Factory  func(region string) S3API

  func ec2Tags(tags []ec2types.Tag) map[string]string
  func MissingTags(r finding.Resource, required []string) *finding.Finding // nil se nada falta
  ```
  `*ec2.Client` e `*s3.Client` satisfazem essas interfaces; os paginators do SDK (`ec2.NewDescribeInstancesPaginator` etc.) aceitam elas.

- [ ] **Passo 1: Testes que falham**
  - `TestClientInterfacesAreReadOnly`: via `reflect.TypeOf((*EC2API)(nil)).Elem()` e o mesmo para `S3API`, todo método começa com `Describe`, `List` ou `Get`. Este teste é a garantia do critério "não alterar recursos".
  - `TestMissingTags`: recurso com `{"Owner":"x"}` e required `[Owner Environment]` → finding `TAG-001`, `Low`, mensagem contém `Environment`; recurso com as duas → `nil`; tag com valor vazio conta como faltante.
- [ ] **Passo 2:** `go test ./internal/scanner/...` → FAIL.
- [ ] **Passo 3:** Implementar `scanner.go` e `tags.go`; `go get` de `aws-sdk-go-v2/service/ec2` e `service/s3`. Em `fakes_test.go`, `fakeEC2` e `fakeS3` com campos de páginas (`[]*ec2.DescribeInstancesOutput` etc.) devolvidas em sequência e um campo `err` por método.
- [ ] **Passo 4:** `go test ./internal/scanner/...` → PASS.

---

### Task 3: Scanner de Security Groups

**Arquivos:** criar `internal/scanner/sg.go`; teste `internal/scanner/sg_test.go`

**Interfaces:**
- Consome: `EC2Factory`, `MissingTags`, `ec2Tags`.
- Produz: `func NewSGScanner(f EC2Factory, requiredTags []string) Scanner` (Name `"sg"`, Global `false`).

- [ ] **Passo 1: Testes que falham** (valores da tabela de regras)
  - `TestSG_SSHOpenToWorld`: ingress tcp 22–22 de `0.0.0.0/0` → 1 finding `SG-001`, `High`, ResourceID = GroupId.
  - `TestSG_DatabaseOpenIPv6`: tcp 5432 de `::/0` → `SG-001`, `Critical`.
  - `TestSG_PortRangeCoversSensitive`: tcp 0–65535 de `0.0.0.0/0` → uma `SG-001` por porta sensível (10 findings).
  - `TestSG_AllTraffic`: `IpProtocol "-1"` de `0.0.0.0/0` → exatamente 1 `SG-002` `Critical`, nenhuma `SG-001`.
  - `TestSG_PrivateCIDRIgnored`: tcp 22 de `10.0.0.0/8` → nenhuma finding.
  - `TestSG_Pagination`: 2 páginas com 1 SG cada → 2 resources do tipo `security-group`.
- [ ] **Passo 2:** rodar → FAIL.
- [ ] **Passo 3:** Implementar com `ec2.NewDescribeSecurityGroupsPaginator`. Porta coberta quando `FromPort <= p <= ToPort` e protocolo `tcp` ou `-1`. Cada SG vira um `Resource` e passa por `MissingTags`.
- [ ] **Passo 4:** rodar → PASS.

---

### Task 4: Scanner de EBS

**Arquivos:** criar `internal/scanner/ebs.go`; teste `internal/scanner/ebs_test.go`

**Interfaces:** produz `func NewEBSScanner(f EC2Factory, requiredTags []string) Scanner` (Name `"ebs"`).

- [ ] **Passo 1: Testes que falham** — `TestEBS_UnattachedVolume` (`State: available`, 100 GiB → `EBS-001`, `Medium`, mensagem contém `100 GiB`); `TestEBS_AttachedIgnored` (`in-use` → nenhuma `EBS-001`); `TestEBS_Pagination` (2 páginas → 2 resources).
- [ ] **Passo 2:** rodar → FAIL.
- [ ] **Passo 3:** Implementar com `ec2.NewDescribeVolumesPaginator`; resource tipo `volume`, `State` do volume, tags via `MissingTags`.
- [ ] **Passo 4:** rodar → PASS.

---

### Task 5: Scanner de EC2 (inventário)

**Arquivos:** criar `internal/scanner/ec2.go`; teste `internal/scanner/ec2_test.go`

**Interfaces:** produz `func NewEC2Scanner(f EC2Factory, requiredTags []string) Scanner` (Name `"ec2"`).

- [ ] **Passo 1: Testes que falham** — `TestEC2_ListsInstances` (2 reservas com 1 e 2 instâncias → 3 resources tipo `instance`, `State` = `running`/`stopped`, tags copiadas); `TestEC2_MissingTags` (instância sem `Owner` → `TAG-001`); `TestEC2_Pagination`.
- [ ] **Passo 2:** rodar → FAIL.
- [ ] **Passo 3:** Implementar com `ec2.NewDescribeInstancesPaginator`, percorrendo `Reservations[].Instances[]`. Instâncias `terminated` ficam fora.
- [ ] **Passo 4:** rodar → PASS.

---

### Task 6: Scanner de S3

**Arquivos:** criar `internal/scanner/s3.go`; teste `internal/scanner/s3_test.go`

**Interfaces:** produz `func NewS3Scanner(f S3Factory, requiredTags []string) Scanner` (Name `"s3"`, Global `true`). O `region` recebido em `Scan` é a região "home" para `ListBuckets`.

- [ ] **Passo 1: Testes que falham**
  - `TestS3_NoPublicAccessBlock`: `GetPublicAccessBlock` devolve erro com código `NoSuchPublicAccessBlockConfiguration` → `S3-001` `High`.
  - `TestS3_PartialPublicAccessBlock`: `RestrictPublicBuckets=false` → `S3-001`.
  - `TestS3_VersioningOff`: status vazio ou `Suspended` → `S3-002` `Low`.
  - `TestS3_NoTagSet`: `GetBucketTagging` com erro `NoSuchTagSet` → `TAG-001`, sem `ScanError`.
  - `TestS3_BucketRegionResolution`: `LocationConstraint ""` → factory chamada com `us-east-1`; `"EU"` → `eu-west-1`; `"sa-east-1"` → `sa-east-1`. Finding.Region usa a região resolvida.
  - `TestS3_Pagination`: `ListBuckets` com `ContinuationToken` em 2 páginas → todos os buckets auditados.
  - `TestS3_BucketAccessDenied`: 2 buckets, `AccessDenied` em `GetPublicAccessBlock` do primeiro → `Result` traz as findings do segundo **e** `Scan` devolve erro não nulo citando o nome do primeiro bucket.
  - `TestS3_ListBucketsFails`: erro em `ListBuckets` → `Result` vazio e erro.
- [ ] **Passo 2:** rodar → FAIL.
- [ ] **Passo 3:** Implementar com `s3.NewListBucketsPaginator`. Códigos de erro via `errors.As(err, &smithy.APIError)` e `ErrorCode()`. Erros por bucket juntados com `errors.Join` e devolvidos com o `Result` parcial.
- [ ] **Passo 4:** rodar → PASS.

---

### Task 7: Engine multi-região

**Arquivos:** criar `internal/engine/engine.go`; teste `internal/engine/engine_test.go`

**Interfaces:**
- Consome: `scanner.Scanner`, `finding.Report`.
- Produz:
  ```go
  type Options struct {
      AccountID   string
      Regions     []string
      HomeRegion  string            // usado pelos scanners Global
      Scanners    []scanner.Scanner
      Concurrency int               // padrão 4 quando <= 0
      Now         func() time.Time  // padrão time.Now
  }
  func Run(ctx context.Context, opts Options) finding.Report
  ```
  Contrato: um `Scan` que devolve `(Result, err)` tem o `Result` aproveitado **e** o erro registrado em `Report.Errors`.

- [ ] **Passo 1: Testes que falham** (com `fakeScanner` local)
  - `TestRun_RegionalScannerRunsPerRegion`: 2 regiões, 1 scanner regional → `Scan` chamado 2 vezes.
  - `TestRun_GlobalScannerRunsOnce`: scanner Global roda 1 vez com `HomeRegion`.
  - `TestRun_ErrorDoesNotStopOthers`: scanner falha em `sa-east-1` → findings de `us-east-1` presentes e 1 `ScanError{Scanner, Region:"sa-east-1"}`.
  - `TestRun_SummaryAndOrder`: findings saem ordenadas por severidade desc e depois `Key()`; `Summary["HIGH"]` correto.
  - `TestRun_ConcurrencyLimit`: fake conta execuções simultâneas; com `Concurrency: 2` o pico é <= 2.
- [ ] **Passo 2:** rodar → FAIL.
- [ ] **Passo 3:** Implementar com `errgroup.Group` + `SetLimit` (`golang.org/x/sync/errgroup`) ou semáforo de canal; mutex para juntar resultados. Nunca cancelar outros jobs por erro de um.
- [ ] **Passo 4:** `go test -race ./internal/engine/...` → PASS.

---

### Task 8: Relatórios JSON e HTML

**Arquivos:** criar `internal/report/json.go`, `internal/report/html.go`, `internal/report/template.html`; teste `internal/report/report_test.go`

**Interfaces:**
- Produz:
  ```go
  func WriteJSON(w io.Writer, r finding.Report) error  // indentado, 2 espaços
  func ReadJSON(path string) (finding.Report, error)
  func WriteHTML(w io.Writer, r finding.Report) error
  ```

- [ ] **Passo 1: Testes que falham** — `TestJSONRoundTrip` (Write → Read devolve Report igual, `reflect.DeepEqual`); `TestHTMLContainsFindings` (saída contém RuleID, ResourceID e contagem por severidade); `TestHTMLEscapesInput` (ResourceID `<script>alert(1)</script>` aparece como `&lt;script&gt;`, nunca cru).
- [ ] **Passo 2:** rodar → FAIL.
- [ ] **Passo 3:** Implementar. Template via `//go:embed template.html` e `html/template`; página única, CSS inline, sem JS e sem assets externos (abre offline). Seções: cabeçalho (conta, regiões, data), resumo por severidade, tabela de findings, tabela de inventário, erros de scan.
- [ ] **Passo 4:** rodar → PASS.

---

### Task 9: Comparação entre execuções

**Arquivos:** criar `internal/report/diff.go`; teste `internal/report/diff_test.go`

**Interfaces:**
- Produz:
  ```go
  type DiffResult struct {
      New       []finding.Finding `json:"new"`
      Resolved  []finding.Finding `json:"resolved"`
      Unchanged int               `json:"unchanged"`
  }
  func Diff(old, new finding.Report) DiffResult
  ```

- [ ] **Passo 1: Testes que falham** — `TestDiff`: old `{A,B}`, new `{B,C}` (por `Key()`) → `New=[C]`, `Resolved=[A]`, `Unchanged=1`; `TestDiff_SameKeyDifferentSeverity`: mesma `Key()` com severidade diferente conta como `Unchanged` (a Key ignora severidade).
- [ ] **Passo 2:** rodar → FAIL.
- [ ] **Passo 3:** Implementar com `map[string]finding.Finding` por `Key()`; saída ordenada como no engine.
- [ ] **Passo 4:** rodar → PASS.

---

### Task 10: CLI Cobra e autenticação AWS

**Arquivos:** criar `internal/app/scan.go`, `internal/cli/root.go`, `internal/cli/scan.go`, `internal/cli/diff.go`; modificar `cmd/auditor/main.go`; teste `internal/cli/cli_test.go`, `internal/app/scan_test.go`

**Interfaces:**
- Consome: todos os construtores `New*Scanner`, `engine.Run`, `report.WriteJSON/WriteHTML/ReadJSON/Diff`.
- Produz (o `internal/app` é reutilizado pelo `serve` da Task 12, por isso a orquestração não fica no pacote `cli`):
  ```go
  // internal/app
  type ScanParams struct {
      Regions      string   // "", "r1,r2" ou "all"
      RequiredTags []string
      Formats      []string // "json", "html"
      OutDir       string
      Concurrency  int
  }
  func Scan(ctx context.Context, cfg aws.Config, p ScanParams) (rep finding.Report, jsonPath string, err error)
  func ResolveRegions(ctx context.Context, flag string, home string, c scanner.EC2API) ([]string, error)
  func ReportID(t time.Time) string // "report-20261222-153000"

  // internal/cli
  func Execute() int // código de saída
  ```
  Comandos:
  - `auditor scan [--profile P] [--regions r1,r2|all] [--required-tags Owner,Environment] [--format json,html] [--out ./reports] [--concurrency 4]`
    - grava `report-<YYYYMMDD-HHMMSS>.json` / `.html` em `--out` e imprime resumo por severidade no stdout.
  - `auditor diff <antigo.json> <novo.json> [--format text|json]`

  Códigos de saída: `0` ok (mesmo com findings), `1` erro de uso/credencial ou todos os scans falharam.

- [ ] **Passo 1: Testes que falham**
  - `TestResolveRegions` (em `internal/app/scan_test.go`): `""` → `[home]`; `"us-east-1, sa-east-1"` → 2 regiões sem espaços; `"all"` → regiões do fake `DescribeRegions` (só `opt-in-not-required`/`opted-in`).
  - `TestDiffCommand`: dois JSON em `t.TempDir()` → stdout lista 1 nova e 1 resolvida; `--format json` gera JSON válido de `DiffResult`.
  - `TestScanFlagsValidation`: `--format xml` → erro de uso, saída 1.
- [ ] **Passo 2:** rodar → FAIL.
- [ ] **Passo 3:** Implementar. Credenciais via `config.LoadDefaultConfig(ctx, config.WithSharedConfigProfile(p))` (respeita env vars, SSO e IAM role). Antes de escanear, `sts.GetCallerIdentity` para obter `AccountID`; se falhar, mensagem clara ("credenciais ausentes ou expiradas: …") e saída 1. Factories criam clientes com `cfg.Copy()` + `Region` trocada.
- [ ] **Passo 4:** `go test ./...` → PASS; `go vet ./...` limpo.
- [ ] **Passo 5: Verificação manual (pedir o perfil AWS ao Julio antes):** `go run ./cmd/auditor scan --profile <perfil> --regions us-east-1,sa-east-1 --format json,html --out ./reports` → gera os dois arquivos; rodar duas vezes e `auditor diff` entre eles → `New=0, Resolved=0`.

---

### Task 11: Docker, política IAM e README

**Arquivos:** criar `Dockerfile`, `.dockerignore`, `docs/iam-policy.json`, `README.md`

- [ ] **Passo 1:** `Dockerfile` multi-stage: `golang:1.23` com `CGO_ENABLED=0 go build -o /auditor ./cmd/auditor`; final `gcr.io/distroless/static:nonroot`, `ENTRYPOINT ["/auditor"]`.
- [ ] **Passo 2:** `docs/iam-policy.json` com só: `ec2:DescribeInstances`, `ec2:DescribeSecurityGroups`, `ec2:DescribeVolumes`, `ec2:DescribeRegions`, `s3:ListAllMyBuckets`, `s3:GetBucketLocation`, `s3:GetBucketPublicAccessBlock`, `s3:GetBucketVersioning`, `s3:GetBucketTagging`, `sts:GetCallerIdentity`.
- [ ] **Passo 3:** README: instalação, uso de `scan`/`diff`, tabela de regras, política IAM, uso no Docker:
  `docker run --rm -v ~/.aws:/home/nonroot/.aws:ro -v $PWD/reports:/reports auditor scan --profile P --out /reports`
- [ ] **Passo 4:** `docker build -t auditor .` → sucesso; `docker run --rm auditor --help` → mostra `scan` e `diff`.

---

### Task 12: API HTTP (`auditor serve`) para o front

O front fica em `/home/juliofilizzola/Documentos/dev/aws-infra-auditor-front` e tem plano próprio. Esta task é o contrato que ele consome.

**Arquivos:** criar `internal/server/server.go`, `internal/server/scans.go`, `internal/cli/serve.go`; teste `internal/server/server_test.go`

**Interfaces:**
- Consome: `app.Scan`, `app.ReportID`, `report.ReadJSON`, `report.Diff`.
- Produz:
  ```go
  type ScanFunc func(ctx context.Context, p app.ScanParams) (finding.Report, string, error)
  func New(reportsDir string, scan ScanFunc) http.Handler
  ```
  Comando: `auditor serve [--profile P] [--addr 127.0.0.1:8080] [--reports-dir ./reports]`. Sem CORS: o front chama `/api` pelo proxy do Vite (dev) ou do nginx (Docker).

  Rotas (roteamento do `net/http` do Go 1.22, `mux.HandleFunc("GET /api/reports/{id}", …)`), sempre JSON; erro = `{"error": "mensagem"}`:

  | Método e rota | Resposta |
  |---|---|
  | `GET /api/health` | `200 {"status":"ok"}` |
  | `GET /api/reports` | `200 [{"id","generated_at","account_id","regions","summary"}]`, mais recente primeiro; `[]` se a pasta estiver vazia |
  | `GET /api/reports/{id}` | `200` Report completo; `400` id inválido; `404` não existe |
  | `GET /api/diff?old={id}&new={id}` | `200` `DiffResult`; `400` faltando parâmetro ou id inválido; `404` |
  | `POST /api/scans` body `{"regions":"us-east-1,sa-east-1","required_tags":["Owner","Environment"]}` | `202 {"id":"scan-…","status":"running"}`; `409` já existe scan rodando; `400` JSON inválido |
  | `GET /api/scans/{id}` | `200 {"id","status":"running"\|"done"\|"failed","report_id","error"}`; `404` |

  `id` de relatório só é aceito se casar com `^report-\d{8}-\d{6}$` (bloqueia path traversal). Scan roda em goroutine com `context.WithTimeout` de 30 min, sempre gerando `json` e `html`. Um scan por vez (mutex).

- [ ] **Passo 1: Testes que falham** (`httptest`, `t.TempDir()` com JSON prontos, `ScanFunc` fake)
  - `TestListReports_SortedDesc` e `TestListReports_Empty` (`[]`, não `null`).
  - `TestGetReport_InvalidID`: `/api/reports/..%2Fetc%2Fpasswd` → 400.
  - `TestGetReport_NotFound` → 404 com corpo `{"error":…}`.
  - `TestDiffEndpoint`: dois relatórios → `new`/`resolved` corretos.
  - `TestScanLifecycle`: POST → 202; GET enquanto o fake bloqueia → `running`; libera o fake → `done` com `report_id`.
  - `TestScanConflict`: segundo POST durante scan → 409.
  - `TestScanFailed`: fake devolve erro → `failed` com `error` preenchido.
- [ ] **Passo 2:** rodar → FAIL.
- [ ] **Passo 3:** Implementar. `serve.go` carrega `aws.Config` e valida credenciais como o `scan`, então monta `ScanFunc` fechando sobre `cfg` e `--reports-dir`.
- [ ] **Passo 4:** `go test -race ./internal/server/...` → PASS.
- [ ] **Passo 5:** README ganha seção `serve`, com aviso: a API não tem autenticação e dispara scans com as credenciais de quem a iniciou; por isso escuta só em `127.0.0.1` por padrão.

---

## Cobertura da spec

| Requisito | Task |
|-----------|------|
| Listar instâncias EC2 | 5 |
| SG com portas sensíveis | 3 |
| EBS sem instância | 4 |
| S3 sem segurança básica | 6 |
| Recursos sem tags obrigatórias | 2 (regra) + 3–6 |
| Relatório JSON/HTML | 8 |
| Comparar execuções | 9, 10 |
| CLI Cobra / auth SDK v2 | 10 |
| Testes com mocks | todas (fakes à mão) |
| Docker | 11 |
| ≥ 4 serviços (EC2, SG, EBS, S3) | 3–6 |
| Sem alterações nos recursos | 2 (teste de interface) + 11 (política IAM) |
| Severidade | 1 + tabela de regras |
| Multi-região | 7, 10 |
| API para o front (pedido extra) | 12 |

## Fora do escopo (de propósito)

- `--fail-on <severidade>` para CI, regras configuráveis via arquivo, checagens extras (IAM, RDS, CloudTrail), envio de relatório para S3/Slack. Fáceis de adicionar depois sobre o `Report`.
