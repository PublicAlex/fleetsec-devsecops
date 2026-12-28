# Mapeo MITRE ATT&CK v14

IDs, nombres, tácticas y mitigaciones contrastados con el [STIX oficial 14.1](https://github.com/mitre-attack/attack-stix-data).

| Hora | Técnica | Táctica | Manifestación en el incidente | Mitigación |
|---|---|---|---|---|
| T+00:00 | **T1078.004** Valid Accounts: Cloud Accounts | Initial Access | Login de consola exitoso, sin fuerza bruta previa en la línea de tiempo | M1032 MFA obligatorio con llave FIDO2 · M1036 rechazar accesos desde Tor |
| T+00:00 | **T1090.003** Proxy: Multi-hop Proxy | Command and Control | Acceso desde un nodo de salida Tor | M1037 filtrar IPs anónimas |
| T+00:15 | **T1098.001** Account Manipulation: Additional Cloud Credentials | Persistence | `CreateLoginProfile` agrega contraseña a `svc-monitoring` | M1026 y M1018: solo un rol de administración con MFA puede crear credenciales; SCP para `svc-*` |
| T+00:22 | **T1098.003** Account Manipulation: Additional Cloud Roles | Privilege Escalation | `AttachUserPolicy` con `AdministratorAccess` | M1026 *permissions boundary* y SCP que prohíba adjuntar políticas de administrador a usuarios |
| T+00:35 | **T1530** Data from Cloud Storage | Collection | 387 `GetObject`, 45,7 GB de `fleetpay-prod-drivers` | M1022 política de bucket limitada al VPC endpoint y a roles concretos · M1047 Sigma regla 4 |
| T+00:35 – T+01:10 | **T1074.002** Data Staged: Remote Data Staging (*hipótesis*) | Collection | El volumen que sale de `10.0.2.45` casi iguala al leído de S3 | ATT&CK no asigna mitigación. Se detecta comparando S3 con VPC Flow Logs |
| T+01:10 | **T1048.002** Exfiltration Over Asymmetric Encrypted Non-C2 Protocol (*supone que el puerto 443 era TLS*) | Exfiltration | ~49 GB a `185.220.101.22:443` en 38 min | M1037 y M1030: subredes sin salida a internet |
| T+01:40 | **T1204.003** User Execution: Malicious Image | Execution | Definición de tarea ECS con `docker.io/attacker/exfil:latest`. Solo consta el registro, no que se ejecutara | M1045 firma de imágenes · M1047 admitir únicamente ECR propio |
| T+01:45 | **T1562.008** Impair Defenses: Disable or Modify Cloud Logs | Defense Evasion | `DeleteTrail`, **bloqueado** por la SCP | M1018. El control funcionó; falta que avise (Sigma regla 2) |
| T+01:50 | **T1048.003** Exfiltration Over Unencrypted Non-C2 Protocol | Exfiltration | `Trojan:EC2/DNSDataExfiltration` | M1037 Route 53 Resolver DNS Firewall |

`kms:Decrypt` ×12 a T+00:58 no se mapea a una técnica propia. S3 ya descifra por sí solo al leer, así que 12 llamadas posteriores apuntan a **otro** dato cifrado con la misma clave: una copia de RDS, un secreto o un archivo cifrado por la app. El campo `encryptionContext` del evento dice cuál, y puede ampliar el alcance del incidente.
