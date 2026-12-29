# FleetSec · Seguridad de una plataforma de telemetría

[![security](https://github.com/PublicAlex/fleetsec-devsecops/actions/workflows/security.yml/badge.svg)](https://github.com/PublicAlex/fleetsec-devsecops/actions/workflows/security.yml)

Prueba técnica de Ingeniero de Ciberseguridad. FleetSec S.A.S. es un escenario ficticio: telemetría de más de 60.000 vehículos con datos personales bajo la Ley 1581.

**Video:** _pendiente de publicar_

**Demo en vivo:** [laboratorio de ataques](https://ulegpkt3y1.execute-api.us-east-1.amazonaws.com/demo/lab), que lanza 9 ataques contra la API y muestra qué capa los frena, y [documentación de la API](https://ulegpkt3y1.execute-api.us-east-1.amazonaws.com/demo/docs) · disponible hasta el 12 de enero de 2027, solo desde Colombia, Perú y Estados Unidos. Usa datos ficticios: la base se borra en cada despliegue.

| Entregable | Dónde | Estado |
|---|---|---|
| 01 · Pipeline DevSecOps | [docs/pipeline.md](docs/pipeline.md) | Funciona en GitHub. Break-glass probado con un [simulacro](docs/evidence/pipeline/break-glass.txt) |
| 02 · VAPT y remediación | [app/](app), [tests/test_security.py](tests/test_security.py) | 10 de 10 remediaciones con pruebas. Informe con PoC en curso |
| 03 · Hardening AWS | [terraform/](terraform), [cumplimiento](docs/cumplimiento.md), [WAF](docs/waf.md) | `plan` de 248 recursos sin errores. Demo reducida desplegada |
| 04 · Detección y respuesta | [incident-response/](incident-response/README.md) | Completo |
| 05 · Documentación | Este archivo y [docs/](docs) | Falta el video |

## Puesta en marcha

Requisitos: Docker con Compose v2.

```sh
git clone https://github.com/PublicAlex/fleetsec-devsecops.git && cd fleetsec-devsecops
docker compose up --build
```

- Laboratorio de ataques: http://127.0.0.1:8010/lab
- API segura: http://127.0.0.1:8010/docs
- OWASP Juice Shop, objetivo del VAPT: http://127.0.0.1:3010

Juice Shop es vulnerable a propósito. Escucha solo en `127.0.0.1` y en una red separada de la API. **No la expongas a internet.**

Flujo básico de la API:

```sh
API=http://127.0.0.1:8010; PASS=$(openssl rand -hex 12)
curl -s $API/auth/register -H 'Content-Type: application/json' -d "{\"email\":\"demo@fleetsec.example\",\"name\":\"Demo\",\"document\":\"1000000000\",\"password\":\"$PASS\"}"
TOKEN=$(curl -s $API/auth/login -H 'Content-Type: application/json' -d "{\"email\":\"demo@fleetsec.example\",\"password\":\"$PASS\"}" | jq -r .access_token)
curl -s $API/vehicles -H "Authorization: Bearer $TOKEN"
```

### Pruebas (Python 3.13)

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install --require-hashes -r requirements-dev.txt
pytest -q
pip install pre-commit && pre-commit install   # Gitleaks antes de cada commit
```

### Terraform (1.17 o superior)

```sh
terraform -chdir=terraform init
terraform -chdir=terraform validate
terraform -chdir=terraform plan -lock=false -out=tfplan      # credenciales ficticias: no necesita cuenta AWS
terraform -chdir=terraform show -json tfplan | python3 scripts/check_plan.py
checkov -d terraform --framework terraform --compact --quiet
```

`terraform/demo` sí crea recursos con costo en una cuenta real. Requiere copiar `terraform.tfvars.example`.

## Arquitectura

### Estado actual del escenario

Reconstruido a partir de la línea de tiempo del incidente.

```mermaid
flowchart LR
  T((Atacante<br/>vía Tor)) -->|contraseña sin MFA| C[Consola AWS]
  C --> U[svc-monitoring<br/>AdministratorAccess]
  U --> S[(fleetpay-prod-drivers)]
  U --> K[CMK única<br/>prod-data-key]
  U --> E[EC2 10.0.2.45]
  E -->|49 GB sin bloqueo| T
  U -.->|bloqueado por SCP| L[CloudTrail]
  L --> X[Alerta 2 horas después]
```

### Estado objetivo

```mermaid
flowchart LR
  U((Usuarios<br/>CO · PE · US)) -->|HTTPS| CF[CloudFront + WAF<br/>geo · tasa · SQLi · CRS]
  CF -->|TLS| ALB[ALB + WAF<br/>solo acepta CloudFront]
  subgraph VPC
    ALB --> APP[ECS en subredes<br/>sin salida a internet]
    APP -->|TLS| DB[(RDS Multi-AZ<br/>cifrado)]
    APP --> EP[VPC endpoints]
  end
  EP --> S3[(S3 datos<br/>CMK propia)]
  subgraph Detección
    CT[CloudTrail] --> LOG[(Logs inmutables<br/>Object Lock 30 días)]
    CT --> AL[Alarmas]
    GD[GuardDuty<br/>17 regiones + IOCs] --> AL
    CFG[Config · Security Hub<br/>Access Analyzer]
    AL --> SNS[Aviso a Seguridad]
  end
  VPC -.->|Flow Logs| LOG
  S3 -.->|eventos de datos| CT
```

La demo desplegada es más pequeña: una instancia EC2 privada en lugar de ECS, sin ALB ni RDS. La entrada es API Gateway, porque AWS no habilitó CloudFront ni balanceadores en esta cuenta ([ADR-09](docs/adr/README.md)).

```mermaid
flowchart LR
  U((Usuarios<br/>CO · PE · US)) -->|HTTPS| G[API Gateway + WAF<br/>geo · tasa · SQLi · CRS]
  G --> L[Lambda en la VPC]
  subgraph VPC sin salida a internet
    L --> E[EC2 privada<br/>API en Docker]
    E --> V[VPC endpoints]
  end
  V --> S[(S3 · Secrets Manager<br/>CloudWatch)]
```

### Del commit a AWS

```mermaid
flowchart LR
  D[dev<br/>revisión rápida] -->|PR| S[staging<br/>revisión completa]
  D -.->|errores| I[Issue al autor]
  S -->|gate en verde<br/>permiso OIDC| B[(S3<br/>versión nueva)]
  E[EC2 de la demo] -->|consulta cada minuto<br/>verifica el hash| B
  S -->|PR y unión manual| M[main<br/>versión estable]
```

GitHub no guarda claves de AWS. Su permiso temporal solo publica versiones y lee los logs de la API. Detalle en [docs/pipeline.md](docs/pipeline.md#ramas-y-despliegue).

## Remediaciones

Cada una tiene una prueba del ataque rechazado y otra del uso legítimo en [`tests/test_security.py`](tests/test_security.py).

| ID | Vulnerabilidad | Remediación |
|---|---|---|
| V-01 | Inyección SQL | Consultas parametrizadas |
| V-02 | JWT `alg:none` | Algoritmo fijo HS256 y secreto de 32 caracteres o más |
| V-03 | SSRF | Lista de hosts, solo HTTPS, rechazo de IP privadas y sin redirecciones |
| V-04 | XXE | `defusedxml` |
| V-05 | Mass assignment | Modelos estrictos que rechazan campos no declarados |
| V-06 | Path traversal | Ruta resuelta y confinada al directorio de reportes |
| V-07 | Sin límite de intentos | 5 fallos por cuenta e IP y 30 por IP, cada 5 minutos |
| V-08 | Datos personales en logs | Redacción en el formateador, para todos los niveles |
| V-09 | IDOR | Consulta filtrada por propietario; responde 404 |
| V-10 | Credenciales en el código | Variables de entorno. Sin secreto válido, la app no arranca |

## Decisiones de arquitectura

Nueve ADR en [docs/adr](docs/adr/README.md): bloqueo de logs a 30 días, subredes sin salida, bucket aparte para Config, WAF en el borde, SQLite temporal, producción en `plan`, avisos de GuardDuty por tipo, despliegue por OIDC y API Gateway en la demo.

## Reporte de IA

### Herramientas y tareas

Usé **Claude Code** como asistente durante toda la prueba:

- Escribir la API, sus pruebas y las remediaciones.
- Redactar el módulo de Terraform y desplegar la demo.
- Construir el pipeline, las reglas de Semgrep y las de Sigma.
- Consultar fuentes públicas sobre la IP atacante y redactar el playbook, que después ejecutó contra un AWS simulado.
- Redactar la documentación.

Las decisiones de alcance, la cuenta y los permisos de AWS, los plazos de los bloqueos irreversibles y la publicación del repositorio fueron mías.

### Un error de la IA y cómo se corrigió

La IA configuró AWS Config para entregar en el bucket de auditoría con Object Lock. El código **parecía correcto**: `validate`, `plan` y los más de 400 controles de Checkov pasaban en verde.

Decidí no quedarme en el `plan` y desplegar una demo real. AWS rechazó la entrega con `InsufficientDeliveryPolicyException`. El mensaje apuntaba a los permisos, pero la causa era otra: Config no admite buckets con retención por defecto de Object Lock, según la documentación de AWS.

**Impacto si hubiera llegado a producción:** AWS Config sin entregar registros y una falsa sensación de cumplimiento.

**Corrección:** un bucket separado ([`1e7e5e8`](https://github.com/PublicAlex/fleetsec-devsecops/commit/1e7e5e8)) y un control en `check_plan.py` que impide repetirlo.

### Qué no delegaría a la IA sin supervisión

- **Contener un incidente en producción.** Aislar un servidor equivocado puede detener la operación, y alguien debe responder por ello.
- **Acciones irreversibles**, como un bloqueo COMPLIANCE o borrar una clave KMS. La IA no asume el costo del error.
- **Aceptar riesgos y suprimir hallazgos.** Depende del negocio y necesita un responsable con nombre.
- **Decidir qué se reporta a la SIC.** Es una obligación legal.
- **Conceder permisos o manejar credenciales.** Un permiso de más no produce ningún error visible.
- **Dar por bueno su propio trabajo.** Como muestra el caso anterior, puede equivocarse con todas las comprobaciones en verde.

La uso para proponer, redactar y comprobar. La decisión y la responsabilidad son de una persona.

## Desafíos y próximos pasos

**Desafíos**

- `plan` y Checkov no prueban el comportamiento real de AWS: el fallo de Config solo apareció al desplegar.
- El enunciado pide avisar desde severidad HIGH, pero la primera señal del breach es *Medium*. Se amplió la regla ([ADR-07](docs/adr/README.md)).
- El ASN de la alerta no coincide con el que anuncia la IP. Se documentó la diferencia en [iocs.md](incident-response/iocs.md).
- La cuenta de AWS es nueva y no permite usar CloudFront, GuardDuty ni Security Hub. La demo se publicó con API Gateway ([ADR-09](docs/adr/README.md)).

**Limitaciones conocidas**

- El módulo de producción no se ha aplicado. El puntaje de Security Hub no está medido.
- Las dos cuentas aprobadoras del break-glass son de la misma persona: demuestran el mecanismo, no una separación de funciones.
- La imagen no tiene vulnerabilidades CRITICAL, pero sí HIGH del sistema base sin parche disponible.

**Próximos pasos**

1. MFA obligatorio y SCP, los dos controles que habrían frenado el breach.
2. Route 53 DNS Firewall y AWS Config en todas las regiones.
3. Extender el despliegue por OIDC a producción, con aprobación de otra persona.
4. Firma de imágenes y verificación antes de desplegar.
5. Réplica de los logs en una cuenta de AWS separada.
