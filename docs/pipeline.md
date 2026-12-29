# Pipeline DevSecOps

[`.github/workflows/security.yml`](../.github/workflows/security.yml). Primera ejecución en GitHub: [172 segundos](https://github.com/PublicAlex/fleetsec-devsecops/actions/runs/52318014218), frente a un máximo de 15 minutos.

```mermaid
flowchart LR
  P[push o PR] --> S[secrets<br/>Gitleaks]
  P --> A[sast<br/>Semgrep]
  P --> T[tests<br/>pytest]
  P --> C[container<br/>Trivy · SBOM]
  P --> I[iac<br/>plan · Checkov]
  C -->|misma imagen| D[dast<br/>ZAP con JWT]
  S & A & T & C & I & D --> G{gate}
  G -->|todo en verde| M[se puede fusionar]
  G -->|push a staging| Y[deploy<br/>OIDC a AWS]
  G -->|algo falla| B[break-glass<br/>2 aprobaciones]
```

| Etapa | Qué bloquea | Duración |
|---|---|---|
| secrets | Cualquier secreto en el historial. Verifica que detecta claves AWS, JWT y contraseñas de BD | 8 s |
| sast | Un hallazgo HIGH o CRITICAL. Exige razón, fecha y responsable en cada supresión | 31 s |
| tests | Pruebas de la app, de los controles y de las reglas Sigma | 37 s |
| container | CVSS ≥ 8,0 en dependencias directas o ≥ 9,0 en indirectas; CRITICAL en la imagen; base sin digest | 43 s |
| iac | `plan` con errores, un control ausente, Checkov, o SSH/RDP abiertos a internet | 56 s |
| dast | HIGH o CRITICAL de ZAP, o cobertura menor al 80 % del OpenAPI. Un MEDIUM crea un Issue `security/medium` | 114 s |

## Ramas y despliegue

| Rama | Qué corre | Si falla | Despliega |
|---|---|---|---|
| `dev` y `demo/**` | Todo menos ZAP | Avisa al autor en un Issue `ci/errores`, que se cierra al corregirlo | No |
| `staging` | Todo | Bloquea el PR y el despliegue | Sí, a la demo de AWS |
| `main` | Todo | Bloquea el PR | No. La unión es manual |

A `staging` y `main` solo se entra por PR con `gate` en verde. `main` exige además la aprobación de un responsable.

El despliegue ([`scripts/deploy.sh`](../scripts/deploy.sh), [`deploy.tf`](../terraform/demo/deploy.tf)):

1. `deploy` obtiene por OIDC un permiso de 15 minutos, válido solo para el entorno `staging` de este repositorio.
2. Sube a S3 la misma imagen que analizaron Trivy y ZAP, y cambia el puntero `releases/current`.
3. El servidor consulta el puntero cada minuto, descarga la versión y verifica su SHA-256.
4. Si la versión nueva no responde en `/health` en un minuto, vuelve a la anterior.
5. El pipeline termina en verde solo cuando ve en los logs que la versión nueva respondió y `/health` contesta en la URL pública.

El rol no puede tocar el servidor, la red, IAM ni los logs. El servidor no acepta conexiones de GitHub: es él quien consulta.

## Optimizaciones de tiempo

- **Paralelización:** cinco etapas independientes a la vez. Solo `dast` espera, porque necesita la imagen.
- **Una sola construcción:** ZAP prueba exactamente la imagen que analizó Trivy.
- **Caché:** paquetes de pip, proveedores de Terraform y base de Trivy, que se renueva cada día.
- **Cancelación:** un push nuevo cancela la ejecución anterior del mismo PR.
- **Escaneo incremental:** el hook de Gitleaks analiza solo lo que se va a confirmar. En CI se escanea todo a propósito: el código completo tarda 31 s y un análisis parcial puede omitir fallos entre archivos.

## Reglas propias de Semgrep

`semgrep/fleetsec.yml`: SQL construido con texto dinámico, JWT sin algoritmo fijo y datos personales en logs. Cada una tiene casos que deben y que no deben activarla.

## Break-glass

Para una emergencia en la que hay que desplegar aunque falle un control:

1. Se lanza el workflow `break-glass` con la rama y el motivo.
2. Crea un Issue CRITICAL, un registro en `docs/break-glass/` y un PR.
3. `gate` solo lo acepta con **dos aprobaciones de CODEOWNERS** sobre el último commit, distintas del autor.

**Simulacro del 29 de diciembre de 2026** ([PR #7](https://github.com/PublicAlex/fleetsec-devsecops/pull/7), [evidencia](evidence/pipeline/break-glass.txt)): con un fallo de Terraform a propósito, `gate` bloqueó con 0 y con 1 aprobación, y autorizó con las 2.

Las reglas de aprobación tienen pruebas automáticas. `gate` ejecuta la versión de `main`, así que un PR no puede relajar el control que lo evalúa.

## Limitaciones

- Hay un solo ambiente en AWS. Producción se queda en `plan` ([ADR-06](adr/README.md)).
- El puntero de versión no está firmado: quien obtenga el rol de despliegue podría publicar otra imagen.
- **Las dos cuentas aprobadoras son de la misma persona.** Demuestran el mecanismo, no una separación de funciones real. En producción deben ser dos personas.
- El workflow `break-glass` necesita la opción de GitHub "Allow GitHub Actions to create and approve pull requests". Está apagada: un administrador la activa en la emergencia y la apaga al terminar.
- El simulacro llegó hasta la autorización de `gate`. No se unió a `main`, porque llevaba un fallo a propósito.
- No se ha creado un Issue MEDIUM real: ZAP no encontró ninguno.
