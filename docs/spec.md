# Projeto 01 — AWS Infrastructure Auditor

Nível: intermediário. Stack: AWS SDK + Go.

**Objetivo:** desenvolver uma ferramenta CLI que audita recursos de uma conta AWS e identifica configurações inadequadas.

**Problema real:** infraestruturas crescem e acabam acumulando recursos esquecidos, configurações inseguras e inconsistências.

## Escopo funcional

- Listar instâncias EC2.
- Identificar Security Groups com portas sensíveis abertas.
- Identificar volumes EBS sem instância associada.
- Verificar buckets S3 sem configurações básicas de segurança.
- Identificar recursos sem tags obrigatórias.
- Gerar relatórios JSON e HTML.
- Comparar resultados entre execuções.

## Arquitetura

```mermaid
flowchart LR
  CLI[CLI Go] --> Engine[Audit Engine]
  Engine --> EC2[EC2 Scanner]
  Engine --> S3[S3 Scanner]
  Engine --> SG[Security Group Scanner]
  Engine --> EBS[EBS Scanner]
  EC2 & S3 & SG & EBS --> SDK[AWS SDK] --> ACC[AWS Account]
  Engine --> RG[Report Generator] --> OUT[JSON / HTML]
```

## Etapas de desenvolvimento

1. Criar CLI usando Cobra.
2. Configurar autenticação com AWS SDK for Go v2.
3. Implementar módulos de auditoria independentes.
4. Criar regras de validação.
5. Implementar relatório consolidado.
6. Criar testes unitários com mocks.
7. Empacotar a aplicação em Docker.

## Critérios de conclusão

- Auditar pelo menos quatro serviços AWS.
- Não realizar alterações nos recursos.
- Identificar e classificar problemas por severidade.
- Gerar relatório exportável.
- Suportar múltiplas regiões.
- Ter testes automatizados.
