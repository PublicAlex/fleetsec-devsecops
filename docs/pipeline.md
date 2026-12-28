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

Las reglas de aprobación tienen pruebas automáticas. `gate` ejecuta la versión de `main`, así que un PR no puede relajar el control que lo evalúa.

## Limitaciones

- **Las dos cuentas aprobadoras son de la misma persona.** Demuestran el mecanismo, no una separación de funciones real. En producción deben ser dos personas.
- El break-glass no se ha ejecutado aún en GitHub de principio a fin.
- No se ha creado un Issue MEDIUM real: ZAP no encontró ninguno.
