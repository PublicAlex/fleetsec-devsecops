# Entregable 04 · Detección y respuesta al incidente IR-2026-001

| Documento | Contenido |
|---|---|
| [resumen-ceo.md](resumen-ceo.md) · [PDF](resumen-ceo.pdf) | Una página sin tecnicismos |
| [iocs.md](iocs.md) · [iocs.csv](iocs.csv) | Indicadores, enriquecimiento de la IP y carga en GuardDuty |
| [threat-intel/](threat-intel/fleetsec-threat-intel.txt) | Threat Intel Set, una IP por línea |
| [sigma/](sigma/) | Cuatro reglas de detección |
| [playbook.md](playbook.md) | Contención con AWS CLI y rollback por paso |
| [mitre-attack.md](mitre-attack.md) | Mapeo a ATT&CK v14 |
| [rca.md](rca.md) | Causa raíz, camino del ataque y controles que fallaron |
| [plan-remediacion.md](plan-remediacion.md) | Acciones P1, P2 y P3 |

## Cómo se comprobó

| Qué | Cómo | Resultado |
|---|---|---|
| Reglas Sigma | `pytest tests/test_sigma.py`: se convierten a SQL y se ejecutan sobre eventos que imitan el incidente y sobre casos legítimos | 32 pruebas correctas |
| Playbook y rollback | `scripts/simulate_playbook.py`: ejecuta los bloques del documento contra un AWS simulado (moto) | [19 de 19](../docs/evidence/incident-response/playbook.txt) |
| Técnicas ATT&CK | ID, nombre, táctica y mitigaciones contrastados con el STIX oficial de la versión 14.1 | Todos existen en v14 |

El simulador no prueba los tiempos ni los permisos de una cuenta real. Los comandos de Route 53 DNS Firewall, bloqueo de snapshots y consultas de CloudWatch Logs solo tienen validada su sintaxis.

## Supuestos

La línea de tiempo no confirma estos puntos. Cada documento los trata como hipótesis:

1. `10.0.2.45` es la IP de `i-0abc1234def56789`. Se confirma con el paso 0 del playbook.
2. La identidad que entró a T+00:00 **no es** `svc-monitoring`: ese usuario no tenía contraseña de consola hasta T+00:15.
3. Los ~49 GB que salieron a T+01:10 son los 45,7 GB leídos de S3 más la sobrecarga.
