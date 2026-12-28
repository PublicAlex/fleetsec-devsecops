# Plan de remediación post-incidente

Plazos contados desde el cierre de la contención. El esfuerzo es una estimación en días-persona, por validar con cada área.

## P1 · Primeras 72 horas

| # | Acción | Esfuerzo | Responsable | Cómo se comprueba |
|---|---|---|---|---|
| 1 | Identificar a la primera víctima y repetir la contención con su cuenta | 0,5 | Seguridad | Sin actividad nueva de las identidades del caso en 24 h |
| 2 | MFA obligatorio, con política que niegue todo sin `aws:MultiFactorAuthPresent` | 2 | Seguridad e IT | Login de prueba sin MFA rechazado |
| 3 | Rotar claves de acceso y secretos leídos por `svc-monitoring` o cifrados con `prod-data-key` | 3 | Plataforma | Ninguna credencial anterior al incidente activa |
| 4 | Buscar persistencia: usuarios, roles, funciones, *grants* y snapshots compartidos | 2 | Seguridad | Consulta del paso 6 del playbook sin hallazgos |
| 5 | Determinar titulares y datos afectados, y preparar el reporte a la SIC | 3 | Jurídica y Datos | Reporte radicado antes de 15 días hábiles |
| 6 | Avisar por los hallazgos `UnauthorizedAccess:IAMUser/*`, sin importar su severidad | 0,5 | Seguridad | Evento de prueba recibido. **Hecho en Terraform** |

## P2 · Primeros 30 días

| # | Acción | Esfuerzo | Responsable | Cómo se comprueba |
|---|---|---|---|---|
| 7 | Reemplazar usuarios IAM por IAM Identity Center y roles temporales. Eliminar los `svc-*` | 8 | Plataforma | Cero usuarios IAM con contraseña |
| 8 | SCP: prohibir políticas de administrador en usuarios y `CreateLoginProfile` fuera del rol de administración | 3 | Seguridad | Intento de prueba denegado |
| 9 | Política del bucket de conductores limitada al VPC endpoint y a los roles que lo usan | 2 | Plataforma | Lectura desde fuera denegada, incluso a un administrador |
| 10 | Route 53 Resolver DNS Firewall en todas las VPC | 2 | Redes | Dominio de prueba bloqueado |
| 11 | Desplegar el módulo `security-baseline` en producción: subredes sin salida, logs inmutables, alarmas | 10 | Plataforma | `check_plan.py` y Security Hub ≥ 80 % |
| 12 | Cargar las 4 reglas Sigma en el SIEM y ajustar umbrales | 4 | Seguridad | Los eventos del incidente generan alerta |
| 13 | ECS solo con imágenes del ECR propio, por digest | 3 | Desarrollo | Registro con `docker.io` rechazado en CI y por política |

## P3 · Primeros 90 días

| # | Acción | Esfuerzo | Responsable | Cómo se comprueba |
|---|---|---|---|---|
| 14 | Automatizar los pasos 1 a 3 del playbook con aprobación humana | 8 | Seguridad | Contención en menos de 5 minutos en simulacro |
| 15 | Simulacro de este mismo escenario, dos veces al año | 3 | Seguridad y Dirección | Detección en menos de 15 minutos |
| 16 | Clasificar y reducir los datos de conductores: guardar solo lo necesario y borrar lo vencido | 10 | Datos y Jurídica | Inventario aprobado y retención aplicada |
| 17 | Cuenta AWS separada para logs y evidencia | 5 | Plataforma | Un administrador de producción no puede escribir en ella |
| 18 | Formación contra phishing y robo de sesiones | 2 | Talento Humano | Tasa de clic medida antes y después |

**Metas:** pasar de 2 horas a **menos de 15 minutos** en detectar y a **menos de 30 minutos** en contener.
