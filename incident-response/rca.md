# Análisis de causa raíz (RCA)

## Conclusión

Una identidad IAM con permisos para administrar usuarios pudo entrar a la consola desde Tor **sin un segundo factor que lo impidiera**, y convertir en 22 minutos una cuenta de servicio en administradora. La alerta que lo delataba existió desde el primer minuto, pero su severidad era *Medium* y nadie la recibió. El equipo se enteró 2 horas después.

## Vector inicial (hipótesis)

**Credenciales de consola robadas de una persona con permisos de IAM, sin MFA.** Confianza media‑alta.

| Evidencia | Qué indica |
|---|---|
| `ConsoleLoginSuccess.B` significa varios accesos **exitosos** del mismo usuario desde lugares distintos | La contraseña era correcta. El dueño legítimo probablemente seguía usando su cuenta |
| No hay alertas de intentos fallidos | No parece fuerza bruta |
| A T+00:15 crea una contraseña para otro usuario | La primera identidad ya tenía `iam:CreateLoginProfile`. No era `svc-monitoring` |
| El acceso es a la consola | No fue una clave de acceso filtrada en un repositorio ni el robo del rol de una EC2 |

Alternativas por descartar:

- **Sesión robada** (cookie del navegador por *infostealer* o phishing con proxy). Explicaría el acceso aunque hubiera MFA. Se descarta si `ConsoleLogin` muestra `MFAUsed: No`.
- **Contraseña reutilizada** de otra filtración. Mismo resultado, distinta remediación.
- **Empleado interno.** Poco probable por Tor y varias ubicaciones, pero no se descarta hasta entrevistar al titular.

## Camino del ataque

```mermaid
flowchart TD
  A["T+00:00 · Login desde Tor<br/>identidad sin identificar"] --> B["T+00:15 · Contraseña nueva<br/>para svc-monitoring"]
  B --> C["T+00:22 · AdministratorAccess"]
  C --> D["T+00:35 · Lectura de 45,7 GB<br/>de fleetpay-prod-drivers"]
  C --> E["T+00:58 · 12 kms:Decrypt<br/>¿otro dato cifrado?"]
  D -. "hipótesis: copia a la EC2" .-> F["T+01:10 · ~49 GB desde 10.0.2.45<br/>hacia el nodo Tor"]
  C --> G["T+01:40 · Imagen maliciosa<br/>registrada en ECS"]
  C --> H["T+01:45 · DeleteTrail<br/>BLOQUEADO por SCP"]
  F --> I["T+01:50 · Exfiltración por DNS"]
  I --> J["T+02:00 · Alerta recibida"]
```

Queda un hueco: la línea de tiempo no muestra **cómo** el atacante llegó a controlar la EC2. Con permisos de administrador lo más probable es SSM (`SendCommand` o `StartSession`) o una instancia creada por él. Se comprueba en CloudTrail.

## Por qué fallaron los controles

La última columna describe el código de este repositorio (`terraform/modules/security-baseline`), que no estaba aplicado en el escenario.

| Control | Qué falló | ¿Lo cubre el módulo? |
|---|---|---|
| Autenticación | La contraseña bastó para entrar | **No.** Vigila el MFA de la cuenta raíz, no lo exige a los usuarios. Va en P1 |
| Mínimo privilegio | Una identidad de uso diario podía crear credenciales y adjuntar políticas | **En parte.** Los servicios usan roles acotados, pero no hay SCP ni *permissions boundary*. Va en P1 |
| Alertas de GuardDuty | Avisar solo desde HIGH deja fuera a `ConsoleLoginSuccess.B`, que es *Medium* | **Sí.** Corregido a raíz de este análisis: ahora avisa de cualquier `UnauthorizedAccess:IAMUser/*` |
| Alertas de cambios IAM | `CreateLoginProfile` y `AttachUserPolicy` no avisaron a nadie | **Sí.** Alarma `iam-changes`, en ventanas de 5 minutos |
| Acceso a los datos | Un administrador pudo leer todo el bucket desde cualquier red | **No.** La política del bucket exige TLS, pero no limita quién lee. Va en P2 |
| Salida a internet | La instancia envió 49 GB sin bloqueo | **Sí.** Subredes de app sin ruta a internet: no hay NAT, solo VPC endpoints |
| Exfiltración por DNS | Los SG no filtran el DNS de Amazon | **No.** Falta DNS Firewall. Va en P2 |
| Origen de imágenes | ECS aceptó una imagen de Docker Hub | **En parte.** Sin salida a internet no se puede descargar, pero sí registrar. Va en P2 |
| Protección de logs | **Funcionó:** la SCP impidió borrar CloudTrail | **Sí** como respaldo: Object Lock de 30 días y alarma `trail-tampering` |

## Por qué se tardó 2 horas

Primera señal a T+00:00, alerta recibida a T+02:00. Entre ambas hubo **siete eventos** más que podían avisar: contraseña nueva, administrador, lectura masiva, descifrado, salida de 49 GB, imagen externa y borrado de logs. El fallo no fue de visibilidad, porque todo quedó registrado. Fue de **reglas que convirtieran esos registros en avisos**.

Con las alarmas del módulo, la escalación a administrador (T+00:22) habría avisado hacia T+00:30, **antes** de que empezara la lectura de datos a T+00:35. Es una estimación a partir del periodo de las alarmas y la demora habitual de CloudTrail, que puede llegar a unos 15 minutos; en ese peor caso la descarga ya habría empezado.
