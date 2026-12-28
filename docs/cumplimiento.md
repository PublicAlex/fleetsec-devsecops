# Tabla de cumplimiento

Evalúa el **código** de `terraform/modules/security-baseline` sobre su `terraform plan`. El módulo de producción no se ha aplicado a ninguna cuenta.

- **PASS:** el plan contiene el control. Lo comprueban [`check_plan.py`](evidence/terraform/check_plan.txt) o [Checkov](evidence/terraform/checkov.txt).
- **FAIL:** falta y es una brecha real.
- **N/A:** no se puede resolver con Terraform o no aplica al alcance.

| # | Control | CIS AWS v1.4 | ISO 27001:2022 | Ley 1581 | Estado | Dónde |
|---|---|---|---|---|---|---|
| 1 | CloudTrail en todas las regiones, con validación de integridad | 3.1, 3.2 | A.8.15 | Art. 4 g | PASS | `monitoring.tf` |
| 2 | Logs de auditoría cifrados con CMK e inmutables 30 días | 3.7 | A.8.15, A.5.28 | Art. 17 d | PASS | `s3.tf`, `kms.tf` |
| 3 | CloudTrail integrado con CloudWatch y alarmas de root, IAM, KMS, SG y CloudTrail | 3.4, 4.3, 4.4, 4.5, 4.7, 4.10 | A.8.16 | Art. 17 n | PASS | `monitoring.tf` |
| 4 | Registro de accesos al bucket de CloudTrail | 3.6 | A.8.15 | Art. 4 g | PASS | `s3.tf` |
| 5 | Registro de lectura y escritura de objetos en el bucket de datos | 3.10, 3.11 | A.8.15 | Art. 4 f | PASS | `monitoring.tf` |
| 6 | Rotación anual de las CMK | 3.8 | A.8.24 | Art. 4 g | PASS | `kms.tf` |
| 7 | VPC Flow Logs | 3.9 | A.8.16, A.8.20 | Art. 4 g | PASS | `network.tf` |
| 8 | S3: cifrado, solo HTTPS y sin acceso público | 2.1.1, 2.1.2, 2.1.5 | A.8.24, A.5.15 | Art. 4 f, g | PASS | `s3.tf` |
| 9 | EBS cifrado por defecto (en la región principal) | 2.2.1 | A.8.24 | Art. 4 g | PASS | `monitoring.tf` |
| 10 | RDS cifrado, privado, Multi-AZ, TLS obligatorio y backups | 2.3.1 | A.8.13, A.8.14, A.8.24 | Art. 17 d | PASS | `rds.tf` |
| 11 | Ningún SG con SSH o RDP abierto y SG por defecto cerrado | 5.2, 5.3 | A.8.20, A.8.22 | Art. 4 g | PASS | `network.tf` |
| 12 | Contraseñas: 14 caracteres y sin reutilizar las últimas 24 | 1.8, 1.9 | A.5.17 | Art. 4 g | PASS | `iam.tf` |
| 13 | IAM Access Analyzer en las regiones habilitadas | 1.20 | A.5.18, A.8.2 | Art. 4 f | PASS | `iam.tf` |
| 14 | Roles de servicio de mínimo privilegio, sin `*:*` | 1.16 | A.8.2 | Art. 4 f, h | PASS | `iam.tf` |
| 15 | GuardDuty con protección de S3 y malware, e IOCs propios | — | A.5.7, A.8.16 | Art. 17 n | PASS | `monitoring.tf` |
| 16 | WAF con SQLi, CRS, límite de tasa y geo-restricción | — | A.8.20, A.8.26 | Art. 4 g | PASS | `waf.tf` |
| 17 | AWS Config en todas las regiones | 3.5 | A.8.9 | Art. 4 g | **FAIL** | Solo graba en la región principal |
| 18 | MFA para todo usuario con consola | 1.10 | A.8.5 | Art. 4 g | **FAIL** | Requiere SCP o Identity Center. Es P1 en el [plan post-incidente](../incident-response/plan-remediacion.md) |
| 19 | MFA y ausencia de claves de root | 1.4, 1.5 | A.8.5 | Art. 4 g | N/A | Se configura a mano. AWS Config lo vigila |
| 20 | Prevención de fuga por DNS | — | A.8.12 | Art. 4 g | **FAIL** | Falta Route 53 DNS Firewall |

**Ley 1581 de 2012:** art. 4 f, acceso y circulación restringida; art. 4 g, seguridad; art. 4 h, confidencialidad; art. 17 d, conservar la información en condiciones de seguridad; art. 17 n, informar a la autoridad las violaciones de seguridad.

## Security Hub ≥ 80 %

El módulo activa los dos estándares pedidos, FSBP y CIS v1.4. **El puntaje no se ha medido:** solo existe tras aplicar el módulo, y AWS aún no habilita Security Hub ni GuardDuty en la cuenta de demostración (`SubscriptionRequiredException`). El 80 % es un objetivo, no un resultado. Los controles 17 y 18 son los primeros candidatos a restar puntos.
