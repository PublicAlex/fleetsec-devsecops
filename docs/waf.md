# WAF: COUNT o BLOCK, geo-restricción y excepciones

Código: `terraform/modules/security-baseline/waf.tf`. Hay dos ACL, una para CloudFront y otra para el ALB.

## Reglas

| Prioridad | Regla | Acción | Dónde |
|---|---|---|---|
| 1 | Geo-restricción: solo CO, PE y US | BLOCK | CloudFront |
| 2 | Más de 1.000 peticiones en 5 minutos por IP a `/auth/*` | BLOCK, responde 429 | CloudFront |
| 10 | `AWSManagedRulesSQLiRuleSet` | BLOCK | Ambas |
| 20 | `AWSManagedRulesKnownBadInputsRuleSet` | BLOCK | Ambas |
| 30 | `AWSManagedRulesCommonRuleSet` | Ver la tabla siguiente | Ambas |

La geo-restricción y el límite de tasa van solo en CloudFront. Ahí la IP de origen es la real; el ALB solo ve las de CloudFront, y `X-Forwarded-For` se puede falsificar.

## CommonRuleSet, regla por regla

| Regla | Acción | Justificación |
|---|---|---|
| `SizeRestrictions_BODY` | **COUNT** | Bloquea cuerpos de más de 8 KB y los lotes de telemetría los superan. La app ya limita a 1 MB |
| `SizeRestrictions_QUERYSTRING`, `_Cookie_HEADER`, `_URIPATH` | BLOCK | La API usa rutas y parámetros cortos |
| `NoUserAgent_HEADER` | BLOCK | Los clientes propios envían `User-Agent`. **Riesgo:** un dispositivo GPS antiguo podría no hacerlo. Hay que revisarlo antes de producción |
| `UserAgent_BadBots_HEADER` | BLOCK | Escáneres conocidos sin uso legítimo |
| `EC2MetaDataSSRF_*` (4) | BLOCK | Nadie debe enviar la dirección de metadatos. Refuerza V-03 |
| `GenericLFI_*` (3) y `GenericRFI_*` (3) | BLOCK | Ningún endpoint espera rutas de archivos. RFI busca URL con una IP en lugar de un nombre, y `/integrations/fetch` solo acepta nombres autorizados. Refuerza V-03 y V-06 |
| `RestrictedExtensions_*` (2) | BLOCK | La API no sirve `.log`, `.ini` ni `.bak` |
| `CrossSiteScripting_*` (4) | BLOCK | La API solo recibe JSON y XML de telemetría, sin HTML |

**Cómo pasar `SizeRestrictions_BODY` a BLOCK:** medir dos semanas las peticiones contadas. Si solo aparecen las de `/telemetry/import`, bloquear en el resto de rutas y exceptuar esa.

**Límite conocido:** el WAF solo inspecciona el inicio de los cuerpos grandes. Un ataque escondido después de ese tramo no lo ve. Por eso la defensa principal está en la app y el WAF es una segunda capa.

## Impacto de la geo-restricción en usuarios con VPN

| Caso | Qué ocurre |
|---|---|
| Usuario en Colombia con VPN que sale por otro país | **Bloqueado**, aunque sea legítimo |
| Empleado de viaje fuera de CO, PE o US | **Bloqueado** |
| Atacante con VPN o proxy en Colombia o EE. UU. | **Pasa.** El filtro reduce ruido, no detiene a un atacante decidido |
| IP mal ubicada en la base de datos geográfica | Puede bloquearse por error |

### Excepciones

1. El usuario reporta el bloqueo con su IP pública y la hora. El equipo lo confirma en los logs del WAF.
2. Si la salida es **fija** (VPN corporativa u oficina), se agrega a `geo_exception_cidrs` por *pull request*, con motivo, responsable y fecha de vencimiento. Máximo 90 días.
3. Si es una VPN **comercial**, no se exceptúa: su IP la comparten miles de personas. Se le pide desactivarla o usar la VPN corporativa.
4. La excepción **solo evita el bloqueo por país**. SQLi, límite de tasa y las demás reglas siguen activas.
5. Cada mes se eliminan las excepciones vencidas.
