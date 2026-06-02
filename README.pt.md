# Crie um assistente de segurança com IA generativa do Amazon Bedrock e AWS

[Read in English](./README.md) | [Leer en español](./README.es.md)

As aprovações de permissões atrasam a entrega. As equipes de projeto solicitam acesso ao [AWS Identity and Access Management (IAM)](https://aws.amazon.com/iam/), a equipe de segurança o valida, e as solicitações que não atendem ao menor privilégio geram rodadas de idas e vindas. Esta solução é um portal web de autoatendimento que verifica se uma política IAM atende ao princípio do menor privilégio e gera novas políticas a partir de descrições em linguagem natural. Usa o [Amazon Bedrock](https://aws.amazon.com/bedrock/) (Claude Haiku 4.5) e o [IAM Access Analyzer](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-policy-validation.html) para definir as permissões corretas na primeira tentativa, sem comprometer a segurança.

As organizações desenvolvem novos projetos e aplicativos que precisam de permissões para atuar sobre serviços e recursos da AWS. Essas permissões são definidas em [políticas do IAM](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies.html), escritas em formato JSON.

As equipes de projeto solicitam permissões para seus aplicativos, e a equipe de segurança valida, aprova ou rejeita cada solicitação. O problema surge quando uma solicitação não atende ao menor privilégio. O problema cresce quando a equipe de segurança não tem detalhe do escopo do aplicativo e só pode fazer cumprir as boas práticas. Esses ciclos de aprovação se tornam gargalos que atrasam novos projetos e funcionalidades.

![security-flow](./images/security_flow.png)

As equipes que possuem aplicativos fazem uma ou mais interações com a área de segurança, a fim de obter os acessos que seus aplicativos exigem.

Fazer com que as solicitações de permissão estejam em conformidade com o princípio do menor privilégio desde a primeira solicitação acelera o processo de aprovação, reduz os gargalos e reduz a frustração do usuário.

## Sumário

- [Portal de Autoatendimento Web](#portal-de-autoatendimento-web)
  - [Analisar Política](#analisar-política)
  - [Gerar Política](#gerar-política)
- [Arquitetura](#arquitetura)
- [Segurança](#segurança)
  - [Região](#região)
- [Guia de Implementação](#guia-de-implementação)
  - [Pré-requisitos](#pré-requisitos)
  - [Configuração inicial (apenas uma vez)](#configuração-inicial-apenas-uma-vez)
  - [Compilar e implantar](#compilar-e-implantar)
  - [Reimplantar após alterações](#reimplantar-após-alterações)
  - [Desenvolvimento local do frontend](#desenvolvimento-local-do-frontend)
- [Executar Testes](#executar-testes)
- [Estimativa de Custos](#estimativa-de-custos)
  - [Custo mensal fixo](#custo-mensal-fixo-independente-do-tráfego)
  - [Custo variável por nível de uso](#custo-variável-por-nível-de-uso)
  - [Total](#total)
- [Limpeza](#limpeza)
- [Integração com MCP](#integração-com-mcp)
- [Conclusão](#conclusão)
- [Observação](#observação)

## Portal de Autoatendimento Web

O aplicativo é um portal web de autoatendimento com duas funcionalidades principais:

### Analisar Política

Os usuários podem colar uma política IAM em formato JSON e receber uma análise detalhada. O Amazon Bedrock (Claude Haiku 4.5) valida a sintaxe da política, avalia sua conformidade com o princípio do menor privilégio com base na especificidade das ações, restrição de recursos, efeitos e condições, destaca pontos de melhoria potenciais e fornece uma pontuação de conformidade em uma escala de 1 a 10. Além disso, o [IAM Access Analyzer](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-policy-validation.html) valida a política para detectar erros de sintaxe, avisos de segurança e sugestões de boas práticas.

Após a análise inicial, os usuários podem continuar a conversa — pedindo ao assistente que corrija problemas específicos, adicione condições, restrinja recursos ou gere uma versão melhorada da política.

### Gerar Política

Os usuários podem descrever as permissões que precisam em linguagem natural, e o assistente gera uma política IAM seguindo o princípio do menor privilégio. Se a solicitação for muito ampla (ex., "acesso total ao EC2"), o assistente solicita detalhes mais específicos em vez de gerar uma política insegura. Os usuários podem refinar a política através da conversa — por exemplo, pedindo para restringir a uma região específica, adicionar condições baseadas em tags ou incluir permissões adicionais.

As políticas geradas são validadas automaticamente pelo IAM Access Analyzer antes de serem entregues ao usuário.

![website](./images/security-assistant.gif)

## Arquitetura

O diagrama de arquitetura a seguir descreve como o portal de autoatendimento funciona.

![architecture_diagram](./images/architecture_diagram.png)

O portal de autoatendimento utiliza o [Amazon CloudFront](https://aws.amazon.com/cloudfront/) (1) como ponto de entrada único, servindo tanto o frontend React de um bucket do [Amazon S3](https://aws.amazon.com/s3/) (2) quanto atuando como proxy para as chamadas API ao [Amazon API Gateway](https://aws.amazon.com/api-gateway/) (3). O CloudFront adiciona um header secreto de origem às solicitações API, garantindo que apenas solicitações através do CloudFront cheguem ao backend.

O API Gateway invoca adaptadores leves do [AWS Lambda](https://aws.amazon.com/lambda/) (4) que encaminham cada solicitação para um de dois [Amazon Bedrock AgentCore Runtimes](https://docs.aws.amazon.com/bedrock-agentcore/) (5). Cada runtime hospeda um agente construído com o [Strands Agents SDK](https://strandsagents.com/) que chama o [Amazon Bedrock](https://aws.amazon.com/bedrock/) (6) com Claude Haiku 4.5, e o [IAM Access Analyzer](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-policy-validation.html) (7) para validação verificada da política. Todas as solicitações são registradas no [Amazon DynamoDB](https://aws.amazon.com/dynamodb/) (8) para fins de auditoria.

Tanto o CloudFront quanto o API Gateway são protegidos pelo [AWS WAFv2](https://aws.amazon.com/waf/) com grupos de regras gerenciadas para reputação de IP, exploits comuns e inputs maliciosos conhecidos, além de uma regra de limitação de taxa por IP.

## Segurança

- O API Gateway não está exposto diretamente à internet — todo o tráfego flui através do CloudFront, que adiciona um header secreto de verificação de origem. As funções Lambda rejeitam solicitações sem este header. As Lambdas leem o secret do [AWS Secrets Manager](https://aws.amazon.com/secrets-manager/) em tempo de execução; o valor nunca é armazenado na configuração de ambiente da Lambda.
- [AWS WAFv2](https://aws.amazon.com/waf/) protege tanto o CloudFront quanto o API Gateway com três grupos de regras gerenciadas da AWS (lista de reputação de IP, conjunto de regras comuns e inputs maliciosos conhecidos) e uma regra de taxa por IP que bloqueia qualquer IP de origem que ultrapasse 600 solicitações em uma janela de 5 minutos. A regra de taxa é por cliente e mitiga ataques de denial-of-wallet contra o endpoint respaldado pelo Bedrock, complementando o throttling a nível de stage do API Gateway (que se aplica a toda a conta). A regra `SizeRestrictions_BODY` do conjunto de regras comuns (que por padrão bloqueia corpos acima de 8 KB) é configurada como `Count` para que políticas de até o limite de aplicação de 50 KB sejam aceitas; o adaptador Lambda continua sendo a verificação de tamanho autoritativa.
- O CloudFront retorna headers de segurança na aplicação web: HSTS (1 ano, `includeSubDomains`, `preload`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, um `Referrer-Policy` e um Content-Security-Policy. Esses headers aplicam-se apenas à SPA, não às respostas de `/api/*`.
- O roteamento da single-page-app é tratado por uma CloudFront Function limitada ao comportamento da aplicação web. Os códigos de erro de `/api/*` (incluindo bloqueios do WAF e respostas de limite de taxa) são repassados sem modificação, de modo que o frontend e o cliente MCP veem erros reais em vez de um `200` mascarado.
- Todo o tráfego é criptografado em trânsito (HTTPS obrigatório, TLS 1.2 mínimo).
- Os buckets S3 têm o acesso público completamente bloqueado; o acesso é apenas através do CloudFront Origin Access Control (OAC).
- Os roles de execução do Lambda estão limitados a `bedrock-agentcore:InvokeAgentRuntime` contra o ARN específico do runtime, mais `secretsmanager:GetSecretValue` sobre o único secret de verificação de origem. As Lambdas não têm permissões diretas sobre Bedrock nem IAM Access Analyzer.
- Cada AgentCore Runtime tem seu próprio role de execução limitado ao ARN específico do modelo Bedrock, ao inference profile, a `access-analyzer:ValidatePolicy`, ao CloudWatch Logs restrito e às permissões de observabilidade documentadas pela AWS (ingestão de traces do X-Ray e `cloudwatch:PutMetricData` restrito ao namespace `bedrock-agentcore`). A trust policy do runtime usa proteção contra confused-deputy (condições `aws:SourceAccount` + `aws:SourceArn`).
- O API Gateway impõe um limite global de taxa de solicitações via throttling a nível de stage (10 req/s sustentado, burst 20), que se aplica a todo o tráfego porque a API não emite API keys. (O throttle/cota de um plano de uso não se aplicaria aqui — esses são impostos por API key.) Os timeouts das solicitações estão alinhados de ponta a ponta em 29 segundos (o teto de integração da API REST): o timeout de integração do API Gateway e os timeouts de ambos os adaptadores Lambda estão em 29s, de modo que uma solicitação lenta falha de forma coerente em vez de deixar uma Lambda faturando depois que o cliente já recebeu um 504. Elevar esse teto requer um aumento de cota a nível de conta do API Gateway.
- Todas as solicitações são registradas no DynamoDB para auditoria e no CloudWatch para observabilidade.
- O rastreamento X-Ray está habilitado no Lambda e API Gateway. O role de execução de cada AgentCore Runtime inclui as permissões documentadas pela AWS para emitir seus próprios traces e métricas; visualizar os spans gerados pelo serviço no console do CloudWatch GenAI Observability também exige uma habilitação única, a nível de conta, do CloudWatch Transaction Search (não realizada por este stack).

### Região

Este stack deve ser implantado em **us-east-1**. Duas restrições da AWS exigem isso:

- Ele cria uma Web ACL do WAFv2 com escopo CloudFront (`scope=CLOUDFRONT`), que é um recurso global e só pode ser criado em us-east-1.
- Ele usa o inference profile entre regiões `us.anthropic.claude-haiku-4-5-20251001-v1:0`, que só é resolvido a partir de regiões dos EUA.

O app do CDK fixa o ambiente do stack em us-east-1 e falha imediatamente com uma mensagem clara se o seu perfil apontar para outra região, de modo que uma implantação mal configurada produz um erro explícito em vez de uma falha confusa do CloudFormation. Confirme que o Claude Haiku 4.5 está habilitado na sua conta antes de implantar.

## Guia de Implementação

A solução é implantada usando [AWS CDK](https://aws.amazon.com/cdk/). Os modelos do Amazon Bedrock são [acessíveis automaticamente](https://aws.amazon.com/blogs/security/simplified-amazon-bedrock-model-access/) — nenhuma habilitação manual é necessária.

### Pré-requisitos

- Python 3.13+
- Node.js 18+
- AWS CDK CLI (`npm install -g aws-cdk@latest`)
- [`uv`](https://docs.astral.sh/uv/) — usado pelo CDK durante synth para empacotar os agentes do AgentCore Runtime (wheels arm64). Instale com `brew install uv` no macOS ou siga o guia oficial.
- AWS CLI configurado com as credenciais apropriadas

### Configuração inicial (apenas uma vez)

```bash
git clone https://github.com/aws-samples/policy-security-assistant.git
cd policy-security-assistant
npm install --prefix frontend
python -m venv cdk/.venv
source cdk/.venv/bin/activate
pip install -r cdk/requirements.txt
```

### Compilar e implantar

Execute isto a partir da raiz do repositório (o flag `--app "python3 cdk/app.py"` aponta o CLI do CDK para a app a partir dali). Se você fizer `cd cdk` primeiro, omita o flag e o CLI usará o `cdk.json`.

```bash
npm run build --prefix frontend
cdk bootstrap --app "python3 cdk/app.py" [--profile profilename]  # necessário apenas na primeira implantação
cdk deploy --app "python3 cdk/app.py" [--profile profilename]
```

A stack do CDK criará os recursos definidos na arquitetura. Quando a implantação estiver concluída, a URL do site CloudFront será exibida nos outputs. Abra o link para acessar o assistente de segurança.

Nenhuma configuração adicional é necessária — o CloudFront serve tanto o frontend quanto a API, então não há URLs de API nem chaves para configurar manualmente.

### Reimplantar após alterações

- Alterações apenas no Lambda: `cdk deploy --app "python3 cdk/app.py" [--profile profilename]`
- Alterações no frontend: `npm run build --prefix frontend` e depois `cdk deploy --app "python3 cdk/app.py" [--profile profilename]`
- Alterações na infraestrutura: `cdk diff --app "python3 cdk/app.py" [--profile profilename]` para visualizar, depois `cdk deploy --app "python3 cdk/app.py" [--profile profilename]`

### Desenvolvimento local do frontend

O servidor de desenvolvimento do Vite não tem proxy configurado por padrão. Para trabalhar no frontend contra um backend já implantado, aponte `/api` para sua distribuição do CloudFront por meio da variável de ambiente `DEV_API_PROXY` — sem precisar editar `vite.config.ts`:

```bash
DEV_API_PROXY=https://dXXXXXXXX.cloudfront.net npm run dev --prefix frontend
```

## Executar Testes

```bash
pip install -r backend/requirements-test.txt
python -m pytest backend/tests/ -v
```

## Estimativa de Custos

Os valores a seguir são estimativas para `us-east-1`, preço de tabela, sem impostos, em junho de 2026. Verifique-os nas páginas de preços vinculadas antes de confiar neles. Dois níveis de uso são modelados: uma ferramenta interna de baixo tráfego (1.000 solicitações/mês) e uma moderada (10.000 solicitações/mês). Assume-se que cada solicitação usa cerca de 2.000 tokens de entrada e 1.500 de saída — um system prompt mais uma política ou descrição, e uma resposta em markdown.

### Custo mensal fixo (independente do tráfego)

Esses recursos custam o mesmo servindo 10 ou 10.000 solicitações.

| Serviço | Driver | Custo mensal estimado |
|---|---|---|
| [AWS WAFv2](https://aws.amazon.com/waf/pricing/) | 2 web ACLs (CloudFront + API Gateway) × ($5 ACL + 3 grupos de regras gerenciadas + 1 regra de taxa) | ~$18 |
| [AWS Secrets Manager](https://aws.amazon.com/secrets-manager/pricing/) | 1 secret de verificação de origem | ~$0,40 |
| [Amazon CloudWatch](https://aws.amazon.com/cloudwatch/pricing/) | 1 dashboard + 3 alarmes | ~$3 |
| **Subtotal fixo** | | **~$21** |

O WAF é o custo fixo dominante. Remover a segunda web ACL (REGIONAL) sobre o API Gateway reduz essa linha aproximadamente à metade se você aceitar proteção apenas no CloudFront.

### Custo variável por nível de uso

| Serviço | 1.000 sol/mês | 10.000 sol/mês |
|---|---|---|
| [Amazon Bedrock](https://aws.amazon.com/bedrock/pricing/) — Claude Haiku 4.5 ($1,00/M entrada, $5,00/M saída) | ~$9 | ~$95 |
| [Amazon Bedrock AgentCore Runtime](https://aws.amazon.com/bedrock/agentcore/pricing/) — CPU/memória ativa, faturado por segundo (sem custo durante a espera de I/O do LLM) | poucos dólares | poucos dólares |
| [Amazon API Gateway](https://aws.amazon.com/api-gateway/pricing/) — REST, $3,50/M solicitações | <$0,01 | ~$0,04 |
| [AWS Lambda](https://aws.amazon.com/lambda/pricing/) — adaptadores leves, dentro do nível gratuito de 1M solicitações | $0 | $0 |
| [Amazon DynamoDB](https://aws.amazon.com/dynamodb/pricing/) — escritas de auditoria sob demanda | <$0,01 | ~$0,02 |
| [Amazon CloudFront](https://aws.amazon.com/cloudfront/pricing/) — dentro do nível gratuito de 1 TB/mês | $0 | $0 |
| [IAM Access Analyzer](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-policy-validation.html) — `ValidatePolicy` | $0 | $0 |
| **Subtotal variável** | **~$11** | **~$100** |

### Total

| Nível | Total mensal estimado |
|---|---|
| Baixo tráfego (1.000 sol/mês) | **~$32** |
| Tráfego moderado (10.000 sol/mês) | **~$121** |

O uso de tokens do Bedrock domina a conta em todos os níveis. Para controlá-lo: encurte os system prompts dos agentes, limite o histórico de conversa (já restrito a 20 mensagens) e roteie turnos de baixo impacto para um modelo menor se você adicionar um. A linha do AgentCore Runtime permanece baixa porque o faturamento pausa durante a espera de I/O do LLM, que é a maior parte de cada solicitação.

Duas notas sobre a precisão:
- As tarifas por segundo de CPU e memória do AgentCore Runtime são por consumo e não são expressas aqui como um preço unitário único — confirme a tarifa atual na [página de preços do AgentCore](https://aws.amazon.com/bedrock/agentcore/pricing/). Para esta carga de baixa concorrência o custo é menor frente ao Bedrock.
- Contas novas da AWS recebem até $200 em créditos do nível gratuito da AWS (aplicáveis ao AgentCore e a outros serviços elegíveis), que podem compensar os primeiros meses.

## Limpeza

Para remover todos os recursos e parar de incorrer em custos:

```bash
cdk destroy --app "python3 cdk/app.py" [--profile profilename]
```

Isso excluirá todos os recursos criados pela stack. Observe que a tabela de auditoria do DynamoDB e o bucket de logs do S3 têm `RemovalPolicy.RETAIN` e não serão excluídos automaticamente — remova-os manualmente do console da AWS se não forem mais necessários.

## Integração com MCP

O repositório inclui um servidor [MCP (Model Context Protocol)](https://modelcontextprotocol.io/) em `mcp-server/` para que agentes como Claude Desktop, Kiro ou Cursor possam usar o assistente implantado diretamente. Duas ferramentas são expostas:

- `analyze_iam_policy(policy, lang)` — retorna a análise em markdown junto com os achados do IAM Access Analyzer.
- `generate_iam_policy(description, lang)` — retorna uma política gerada com sua explicação, ou uma resposta pedindo mais detalhes quando a solicitação é muito ampla.

O servidor é um cliente leve que chama a URL do CloudFront implantada — nenhuma credencial adicional é necessária.

```bash
pip install -e ./mcp-server
export POLICY_ASSISTANT_URL=https://dXXXXXXXX.cloudfront.net
```

Exemplo de configuração para Claude Desktop:

```json
{
  "mcpServers": {
    "policy-security-assistant": {
      "command": "policy-security-assistant-mcp",
      "env": { "POLICY_ASSISTANT_URL": "https://dXXXXXXXX.cloudfront.net" }
    }
  }
}
```

Por enquanto, o servidor MCP é executado localmente via stdio. Uma versão futura adicionará um transporte remoto streamable-HTTP na mesma distribuição CloudFront, com autenticação por API key respaldada por um usage plan do API Gateway (introduzido junto com essa mudança). Mais detalhes em [`mcp-server/README.md`](./mcp-server/README.md).

## Conclusão

Usando o Amazon Bedrock e o IAM Access Analyzer, é possível criar um portal de autoatendimento para avaliar se uma política do Amazon IAM está em conformidade com o princípio do menor privilégio, e para gerar novas políticas a partir de descrições em linguagem natural. A interface conversacional permite que os usuários refinem as políticas iterativamente até que atendam aos requisitos de segurança, agilizando a interação entre a área de segurança e o desenvolvimento de aplicativos.

Além disso, é possível modificar essa solução para integrá-la ao fluxo de solicitações de permissão da sua organização, por exemplo, para rejeitar automaticamente solicitações que não atendam a uma pontuação mínima de conformidade. Isso reduzirá a lista de tarefas na área de segurança, deixando a interação humana apenas para solicitações que atendam às boas práticas.

## Observação

Esta solução é uma demonstração: A análise e geração automatizada de políticas deve ser considerada uma sugestão. Antes de implementar qualquer política em sua organização, certifique-se de validá-la com um especialista em segurança.


---

Autor: Hernan Fernandez Retamal
