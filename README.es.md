# Cómo construir un asistente de seguridad con IA Generativa usando Amazon Bedrock y AWS

[Read in English](./README.md) | [Leia em português](./README.pt.md)

Las aprobaciones de permisos ralentizan la entrega. Los equipos de proyecto solicitan acceso a [AWS Identity and Access Management (IAM)](https://aws.amazon.com/iam/), el equipo de seguridad lo valida, y las solicitudes que no cumplen el mínimo privilegio generan rondas de idas y vueltas. Esta solución es un portal de autoservicio web que verifica si una política IAM cumple el principio de mínimo privilegio y genera nuevas políticas a partir de descripciones en lenguaje natural. Usa [Amazon Bedrock](https://aws.amazon.com/bedrock/) (Claude Haiku 4.5) e [IAM Access Analyzer](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-policy-validation.html) para definir los permisos correctos desde el primer intento, sin comprometer la seguridad.

Las organizaciones desarrollan nuevos proyectos y aplicaciones que necesitan permisos para actuar sobre servicios y recursos de AWS. Estos permisos se definen en [políticas IAM](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies.html), escritas en formato JSON.

Los equipos de proyecto solicitan permisos para sus aplicaciones, y el equipo de seguridad valida, aprueba o rechaza cada solicitud. El problema surge cuando una solicitud no cumple el mínimo privilegio. El problema crece cuando el equipo de seguridad no tiene detalle del alcance de la aplicación y solo puede hacer cumplir las buenas prácticas. Estos ciclos de aprobación se convierten en cuellos de botella que retrasan nuevos proyectos y funcionalidades.

![security-flow](./images/security_flow.png)

Los equipos dueños de aplicaciones realizan una o varias interacciones con el área de seguridad, con el objetivo de obtener los accesos que requieren sus aplicaciones.

Que las solicitudes de permisos cumplan con el principio de mínimo privilegio desde su primera solicitud acelera el proceso de aprobación, disminuye los cuellos de botella y reduce la frustración de los usuarios.

## Tabla de Contenidos

- [Portal de Autoservicio Web](#portal-de-autoservicio-web)
  - [Analizar Política](#analizar-política)
  - [Generar Política](#generar-política)
- [Arquitectura](#arquitectura)
- [Seguridad](#seguridad)
  - [Región](#región)
- [Guía de Implementación](#guía-de-implementación)
  - [Prerrequisitos](#prerrequisitos)
  - [Configuración inicial (una sola vez)](#configuración-inicial-una-sola-vez)
  - [Compilar y desplegar](#compilar-y-desplegar)
  - [Redesplegar después de cambios](#redesplegar-después-de-cambios)
  - [Desarrollo local del frontend](#desarrollo-local-del-frontend)
- [Ejecutar Tests](#ejecutar-tests)
- [Estimación de Costos](#estimación-de-costos)
  - [Costo mensual fijo](#costo-mensual-fijo-independiente-del-tráfico)
  - [Costo variable por nivel de uso](#costo-variable-por-nivel-de-uso)
  - [Total](#total)
- [Limpieza](#limpieza)
- [Integración con MCP](#integración-con-mcp)
- [Conclusión](#conclusión)
- [Nota](#nota)

## Portal de Autoservicio Web

La aplicación es un portal de autoservicio web con dos funcionalidades principales:

### Analizar Política

Los usuarios pueden pegar una política IAM en formato JSON y recibir un análisis detallado. Amazon Bedrock (Claude Haiku 4.5) valida la sintaxis de la política, evalúa su cumplimiento con el principio de mínimo privilegio basándose en la especificidad de acciones, restricción de recursos, efectos y condiciones, destaca los puntos de mejora potenciales y entrega un puntaje de cumplimiento en una escala de 1 a 10. Adicionalmente, [IAM Access Analyzer](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-policy-validation.html) valida la política para detectar errores de sintaxis, advertencias de seguridad y sugerencias de buenas prácticas.

Después del análisis inicial, los usuarios pueden continuar la conversación — pidiendo al asistente que corrija problemas específicos, agregue condiciones, restrinja recursos o genere una versión mejorada de la política.

### Generar Política

Los usuarios pueden describir los permisos que necesitan en lenguaje natural, y el asistente genera una política IAM siguiendo el principio de mínimo privilegio. Si la solicitud es demasiado amplia (ej., "acceso completo a EC2"), el asistente solicita detalles más específicos en lugar de generar una política insegura. Los usuarios pueden refinar la política a través de la conversación — por ejemplo, pidiendo restringir a una región específica, agregar condiciones basadas en tags o incluir permisos adicionales.

Las políticas generadas son validadas automáticamente por IAM Access Analyzer antes de ser entregadas al usuario.

![website](./images/security-assistant.gif)

## Arquitectura

El siguiente diagrama de arquitectura describe el funcionamiento del portal de autoservicio.

![architecture_diagram](./images/architecture_diagram.png)

El portal de autoservicio utiliza [Amazon CloudFront](https://aws.amazon.com/cloudfront/) (1) como punto de entrada único, sirviendo tanto el frontend React desde un bucket de [Amazon S3](https://aws.amazon.com/s3/) (2) como actuando de proxy para las llamadas API hacia [Amazon API Gateway](https://aws.amazon.com/api-gateway/) (3). CloudFront agrega un header secreto de origen a las solicitudes API, asegurando que solo las solicitudes a través de CloudFront lleguen al backend.

API Gateway invoca adaptadores delgados de [AWS Lambda](https://aws.amazon.com/lambda/) (4) que reenvían cada solicitud a uno de dos [Amazon Bedrock AgentCore Runtimes](https://docs.aws.amazon.com/bedrock-agentcore/) (5). Cada runtime aloja un agente construido con [Strands Agents SDK](https://strandsagents.com/) que llama a [Amazon Bedrock](https://aws.amazon.com/bedrock/) (6) con Claude Haiku 4.5, y a [IAM Access Analyzer](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-policy-validation.html) (7) para validación verificada de la política. Todas las solicitudes se registran en [Amazon DynamoDB](https://aws.amazon.com/dynamodb/) (8) para fines de auditoría.

Tanto CloudFront como API Gateway están protegidos por [AWS WAFv2](https://aws.amazon.com/waf/) con grupos de reglas administradas para reputación de IP, exploits comunes e inputs maliciosos conocidos, más una regla de limitación de tasa por IP.

## Seguridad

- El API Gateway no está expuesto directamente a internet — todo el tráfico fluye a través de CloudFront, que agrega un header secreto de verificación de origen. Las funciones Lambda rechazan solicitudes sin este header. Las Lambdas leen el secreto desde [AWS Secrets Manager](https://aws.amazon.com/secrets-manager/) en tiempo de ejecución; el valor nunca se almacena en la configuración de entorno de la Lambda.
- [AWS WAFv2](https://aws.amazon.com/waf/) protege tanto CloudFront como API Gateway con tres grupos de reglas administradas de AWS (lista de reputación de IP, conjunto de reglas comunes e inputs maliciosos conocidos) y una regla de tasa por IP que bloquea cualquier IP de origen que supere 600 solicitudes en una ventana de 5 minutos. La regla de tasa es por cliente y mitiga ataques de denial-of-wallet contra el endpoint respaldado por Bedrock, complementando el throttling a nivel de stage de API Gateway (que aplica a toda la cuenta). La regla `SizeRestrictions_BODY` del conjunto de reglas comunes (que por defecto bloquea cuerpos de más de 8 KB) se configura en `Count` para que se acepten políticas de hasta el límite de aplicación de 50 KB; el adaptador Lambda sigue siendo la verificación de tamaño autoritativa.
- CloudFront devuelve headers de seguridad en la aplicación web: HSTS (1 año, `includeSubDomains`, `preload`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, un `Referrer-Policy` y un Content-Security-Policy. Estos headers aplican solo a la SPA, no a las respuestas de `/api/*`.
- El enrutamiento de la single-page-app lo maneja una CloudFront Function limitada al comportamiento de la aplicación web. Los códigos de error de `/api/*` (incluyendo bloqueos de WAF y respuestas de límite de tasa) se pasan sin modificar, de modo que el frontend y el cliente MCP ven errores reales en lugar de un `200` enmascarado.
- Todo el tráfico está cifrado en tránsito (HTTPS obligatorio, TLS 1.2 mínimo).
- Los buckets S3 tienen el acceso público completamente bloqueado; el acceso es solo a través de CloudFront Origin Access Control (OAC).
- Los roles de ejecución de Lambda están limitados a `bedrock-agentcore:InvokeAgentRuntime` contra el ARN específico del runtime, más `secretsmanager:GetSecretValue` sobre el único secreto de verificación de origen. Las Lambdas no tienen permisos directos sobre Bedrock ni IAM Access Analyzer.
- Cada AgentCore Runtime tiene su propio rol de ejecución limitado al ARN específico del modelo Bedrock, el inference profile, `access-analyzer:ValidatePolicy`, CloudWatch Logs acotados y los permisos de observabilidad documentados por AWS (ingesta de trazas de X-Ray y `cloudwatch:PutMetricData` restringido al namespace `bedrock-agentcore`). La trust policy del runtime usa protección contra confused-deputy (condiciones `aws:SourceAccount` + `aws:SourceArn`).
- API Gateway aplica un límite global de tasa de solicitudes mediante throttling a nivel de stage (10 req/s sostenido, ráfaga 20), que aplica a todo el tráfico porque la API no emite API keys. (El throttle/cuota de un plan de uso no aplicaría aquí — esos se aplican por API key.) Los timeouts de las solicitudes están alineados de extremo a extremo en 29 segundos (el techo de integración de la API REST): el timeout de integración de API Gateway y los timeouts de ambos adaptadores Lambda están en 29s, de modo que una solicitud lenta falla de forma coherente en lugar de dejar una Lambda facturando después de que el cliente ya recibió un 504. Elevar este techo requiere un aumento de cuota a nivel de cuenta de API Gateway.
- Todas las solicitudes se registran en DynamoDB para auditoría y en CloudWatch para observabilidad.
- El rastreo X-Ray está habilitado en Lambda y API Gateway. El rol de ejecución de cada AgentCore Runtime incluye los permisos documentados por AWS para emitir sus propias trazas y métricas; ver los spans generados por el servicio en la consola de CloudWatch GenAI Observability requiere además una habilitación única, a nivel de cuenta, de CloudWatch Transaction Search (que este stack no realiza).

### Región

Este stack debe desplegarse en **us-east-1**. Dos restricciones de AWS lo exigen:

- Crea una Web ACL de WAFv2 con alcance CloudFront (`scope=CLOUDFRONT`), que es un recurso global y solo puede crearse en us-east-1.
- Usa el inference profile entre regiones `us.anthropic.claude-haiku-4-5-20251001-v1:0`, que solo se resuelve desde regiones de EE. UU.

La app de CDK fija el entorno del stack en us-east-1 y falla de inmediato con un mensaje claro si tu perfil apunta a otra región, de modo que un despliegue mal configurado produce un error explícito en lugar de un fallo confuso de CloudFormation. Confirma que Claude Haiku 4.5 esté habilitado en tu cuenta antes de desplegar.

## Guía de Implementación

La solución se despliega usando [AWS CDK](https://aws.amazon.com/cdk/). Los modelos de Amazon Bedrock son [accesibles automáticamente](https://aws.amazon.com/blogs/security/simplified-amazon-bedrock-model-access/) — no se requiere habilitación manual.

### Prerrequisitos

- Python 3.13+
- Node.js 18+
- AWS CDK CLI (`npm install -g aws-cdk@latest`)
- [`uv`](https://docs.astral.sh/uv/) — usado por CDK durante synth para empaquetar los agentes de AgentCore Runtime (wheels arm64). Instálelo con `brew install uv` en macOS o siga la guía oficial.
- AWS CLI configurado con las credenciales apropiadas

### Configuración inicial (una sola vez)

```bash
git clone https://github.com/aws-samples/policy-security-assistant.git
cd policy-security-assistant
npm install --prefix frontend
python -m venv cdk/.venv
source cdk/.venv/bin/activate
pip install -r cdk/requirements.txt
```

### Compilar y desplegar

Ejecuta esto desde la raíz del repositorio (el flag `--app "python3 cdk/app.py"` apunta el CLI de CDK a la app desde ahí). Si haces `cd cdk` primero, omite el flag y el CLI usará `cdk.json` en su lugar.

```bash
npm run build --prefix frontend
cdk bootstrap --app "python3 cdk/app.py" [--profile profilename]  # solo necesario en el primer despliegue
cdk deploy --app "python3 cdk/app.py" [--profile profilename]
```

El stack de CDK creará los recursos definidos en la arquitectura. Una vez finalizado el despliegue, la URL del sitio web de CloudFront se mostrará en los outputs. Abra el enlace para acceder al asistente de seguridad.

No se necesita configuración adicional — CloudFront sirve tanto el frontend como la API, por lo que no hay URLs de API ni claves que configurar manualmente.

### Redesplegar después de cambios

- Cambios solo en Lambda: `cdk deploy --app "python3 cdk/app.py" [--profile profilename]`
- Cambios en el frontend: `npm run build --prefix frontend` y luego `cdk deploy --app "python3 cdk/app.py" [--profile profilename]`
- Cambios en infraestructura: `cdk diff --app "python3 cdk/app.py" [--profile profilename]` para previsualizar, luego `cdk deploy --app "python3 cdk/app.py" [--profile profilename]`

### Desarrollo local del frontend

El servidor de desarrollo de Vite no tiene proxy configurado por defecto. Para trabajar en el frontend contra un backend ya desplegado, apunta `/api` a tu distribución de CloudFront mediante la variable de entorno `DEV_API_PROXY` — sin necesidad de editar `vite.config.ts`:

```bash
DEV_API_PROXY=https://dXXXXXXXX.cloudfront.net npm run dev --prefix frontend
```

## Ejecutar Tests

```bash
pip install -r backend/requirements-test.txt
python -m pytest backend/tests/ -v
```

## Estimación de Costos

Las cifras siguientes son estimaciones para `us-east-1`, precio de lista, sin impuestos, a junio de 2026. Verifícalas contra las páginas de precios enlazadas antes de confiar en ellas. Se modelan dos niveles de uso: una herramienta interna de bajo tráfico (1.000 solicitudes/mes) y una moderada (10.000 solicitudes/mes). Se asume que cada solicitud usa unos 2.000 tokens de entrada y 1.500 de salida — un system prompt más una política o descripción, y una respuesta en markdown.

### Costo mensual fijo (independiente del tráfico)

Estos recursos cuestan lo mismo sirvan 10 o 10.000 solicitudes.

| Servicio | Driver | Costo mensual estimado |
|---|---|---|
| [AWS WAFv2](https://aws.amazon.com/waf/pricing/) | 2 web ACLs (CloudFront + API Gateway) × ($5 ACL + 3 grupos de reglas administradas + 1 regla de tasa) | ~$18 |
| [AWS Secrets Manager](https://aws.amazon.com/secrets-manager/pricing/) | 1 secreto de verificación de origen | ~$0,40 |
| [Amazon CloudWatch](https://aws.amazon.com/cloudwatch/pricing/) | 1 dashboard + 3 alarmas | ~$3 |
| **Subtotal fijo** | | **~$21** |

WAF es el costo fijo dominante. Eliminar la segunda web ACL (REGIONAL) sobre API Gateway reduce esa línea aproximadamente a la mitad si aceptas protección solo en CloudFront.

### Costo variable por nivel de uso

| Servicio | 1.000 sol/mes | 10.000 sol/mes |
|---|---|---|
| [Amazon Bedrock](https://aws.amazon.com/bedrock/pricing/) — Claude Haiku 4.5 ($1,00/M entrada, $5,00/M salida) | ~$9 | ~$95 |
| [Amazon Bedrock AgentCore Runtime](https://aws.amazon.com/bedrock/agentcore/pricing/) — CPU/memoria activa, facturado por segundo (sin cargo durante la espera de I/O del LLM) | unos pocos dólares | unos pocos dólares |
| [Amazon API Gateway](https://aws.amazon.com/api-gateway/pricing/) — REST, $3,50/M solicitudes | <$0,01 | ~$0,04 |
| [AWS Lambda](https://aws.amazon.com/lambda/pricing/) — adaptadores delgados, dentro de la capa gratuita de 1M solicitudes | $0 | $0 |
| [Amazon DynamoDB](https://aws.amazon.com/dynamodb/pricing/) — escrituras de auditoría bajo demanda | <$0,01 | ~$0,02 |
| [Amazon CloudFront](https://aws.amazon.com/cloudfront/pricing/) — dentro de la capa gratuita de 1 TB/mes | $0 | $0 |
| [IAM Access Analyzer](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-policy-validation.html) — `ValidatePolicy` | $0 | $0 |
| **Subtotal variable** | **~$11** | **~$100** |

### Total

| Nivel | Total mensual estimado |
|---|---|
| Bajo tráfico (1.000 sol/mes) | **~$32** |
| Tráfico moderado (10.000 sol/mes) | **~$121** |

El uso de tokens de Bedrock domina la factura en todos los niveles. Para controlarlo: acorta los system prompts de los agentes, limita el historial de conversación (ya restringido a 20 mensajes) y enruta los turnos de bajo impacto a un modelo más pequeño si agregas uno. La línea de AgentCore Runtime se mantiene baja porque la facturación se pausa durante la espera de I/O del LLM, que es la mayor parte de cada solicitud.

Dos notas sobre la precisión:
- Las tarifas por segundo de CPU y memoria de AgentCore Runtime son por consumo y no se expresan aquí como un precio unitario único — confirma la tarifa actual en la [página de precios de AgentCore](https://aws.amazon.com/bedrock/agentcore/pricing/). Para esta carga de baja concurrencia el costo es menor frente a Bedrock.
- Las cuentas nuevas de AWS reciben hasta $200 en créditos de la capa gratuita de AWS (aplicables a AgentCore y otros servicios elegibles), que pueden compensar los primeros meses.

## Limpieza

Para eliminar todos los recursos y dejar de incurrir en costos:

```bash
cdk destroy --app "python3 cdk/app.py" [--profile profilename]
```

Esto eliminará todos los recursos creados por el stack. Tenga en cuenta que la tabla de auditoría de DynamoDB y el bucket de logs de S3 tienen `RemovalPolicy.RETAIN` y no se eliminarán automáticamente — elimínelos manualmente desde la consola de AWS si ya no los necesita.

## Integración con MCP

El repositorio incluye un servidor [MCP (Model Context Protocol)](https://modelcontextprotocol.io/) en `mcp-server/` para que agentes como Claude Desktop, Kiro o Cursor puedan usar el asistente desplegado directamente. Se exponen dos herramientas:

- `analyze_iam_policy(policy, lang)` — devuelve el análisis en markdown junto con los hallazgos de IAM Access Analyzer.
- `generate_iam_policy(description, lang)` — devuelve una política generada con su explicación, o una respuesta solicitando más detalles cuando la solicitud es demasiado amplia.

El servidor es un cliente delgado que llama a la URL de CloudFront desplegada — no se requieren credenciales adicionales.

```bash
pip install -e ./mcp-server
export POLICY_ASSISTANT_URL=https://dXXXXXXXX.cloudfront.net
```

Ejemplo de configuración para Claude Desktop:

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

Por ahora el servidor MCP se ejecuta localmente sobre stdio. Una próxima versión agregará un transporte remoto streamable-HTTP en la misma distribución de CloudFront, con autenticación por API key respaldada por un usage plan de API Gateway (introducido junto con ese cambio). Más detalles en [`mcp-server/README.md`](./mcp-server/README.md).

## Conclusión

Utilizando Amazon Bedrock e IAM Access Analyzer, es posible construir un portal de autoservicio para evaluar si una política de Amazon IAM cumple con el principio de mínimo privilegio, y para generar nuevas políticas a partir de descripciones en lenguaje natural. La interfaz conversacional permite a los usuarios refinar las políticas iterativamente hasta que cumplan con los requisitos de seguridad, agilizando la interacción entre el área de seguridad y de desarrollo de aplicaciones.

Adicionalmente, es posible modificar esta solución para integrarla en el flujo de solicitud de permisos de su organización, por ejemplo, para rechazar de manera automática las solicitudes que no cumplan con un puntaje mínimo de cumplimiento. Esto permitirá disminuir la lista de tareas pendientes del área de seguridad dejando la interacción humana solo para solicitudes que cumplan con las buenas prácticas.

## Nota

Esta solución es una demostración: El análisis y generación automatizada de políticas debe ser considerado una sugerencia. Antes de implementar cualquier política en su organización, asegúrese de validarla con un especialista en seguridad.


---

Autor: Hernan Fernandez Retamal
