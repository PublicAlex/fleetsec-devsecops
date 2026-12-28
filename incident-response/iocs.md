# IOCs y Threat Intelligence

## 1. Indicadores

| Tipo | Indicador | Hora | Confianza | Uso |
|---|---|---|---|---|
| IP externa | `185.220.101.22` | T+00:00, T+01:10 | Alta en el incidente. Es un nodo Tor compartido, así que no identifica al atacante | Bloquear y alertar |
| IP interna | `10.0.2.45:39201` | T+01:10 | Alta | Aislar. No va al Threat Intel Set: es privada |
| Instancia EC2 | `i-0abc1234def56789` | T+01:50 | Alta | Aislar y preservar |
| Usuario IAM | `svc-monitoring` | T+00:15 en adelante | Alta | Desactivar |
| Usuario IAM | Identidad del login inicial, **sin identificar** | T+00:00 | Alta en que existe | Buscar en CloudTrail (playbook, paso 0) |
| Política | `AdministratorAccess` sobre `svc-monitoring` | T+00:22 | Alta | Retirar |
| Imagen Docker | `docker.io/attacker/exfil:latest` | T+01:40 | Alta. `latest` es mutable: hay que obtener el digest | Bloquear registros ajenos a ECR |
| Bucket | `fleetpay-prod-drivers` | T+00:35 | Activo afectado | Evaluar los datos expuestos |
| Clave KMS | `prod-data-key` | T+00:58 | Activo afectado | Revisar *grants* y contexto de cifrado |
| Dominio DNS | Sin dato en la línea de tiempo | T+01:50 | — | Extraer del hallazgo de GuardDuty |

### Patrones de comportamiento

| Patrón | Medida | Por qué es anómalo |
|---|---|---|
| Descarga masiva | 387 `GetObject` en 8 min: 48 por minuto, unos 118 MB por objeto | 45,7 GB en 8 min son ~760 Mbps. Una cifra así **no es creíble a través de Tor** |
| Salida sostenida | ~49 GB en 38 min hacia un solo destino: ~172 Mbps | Un servidor de aplicación no envía ese volumen a una sola IP |
| Usuario de servicio con consola | `CreateLoginProfile` sobre `svc-*` | Las cuentas de servicio no usan consola |
| Velocidad de escalación | 22 min desde el acceso hasta administrador | El atacante conocía el entorno o usó herramientas automáticas |
| Borrado de rastros | `DeleteTrail` a T+01:45 | Sin uso legítimo en producción |
| Horario | Las horas son relativas (T+): no hay hora absoluta | La regla Sigma 1 solo dispara entre 00:00 y 05:59 UTC. Hay que confirmarlo con CloudTrail |

**Lectura conjunta:** la velocidad de la descarga y el volumen casi igual que salió después apuntan a que los datos pasaron primero por la instancia EC2, dentro de AWS, y de ahí salieron a internet. Se confirma mirando `sourceIPAddress` en los 387 eventos `GetObject`.

## 2. Enriquecimiento de `185.220.101.22`

Consultado el 2026-12-28.

| Dato | Resultado | Fuente |
|---|---|---|
| Geolocalización | Alemania, Brandenburg an der Havel. Es la ubicación del nodo, no la del atacante | RIPEstat / MaxMind GeoLite |
| ASN | **AS60729**, TORSERVERS-NET, Stiftung Erneuerbare Freiheit. Prefijo `185.220.101.0/24` | RIPEstat (BGP) |
| Asignación | `185.220.101.0/27`, ARTIKEL10. Abuso: `abuse@artikel10.org` | RIPE whois |
| Nodo de salida Tor | **Sí**, en la lista oficial | check.torproject.org |
| Shodan | Puertos 80, 443, 9001 y 9002. Host `berlin01.tor-exit.artikel10.org`. Etiquetas `tor`, `self-signed`. Sin CVE | Shodan InternetDB |
| GreyNoise | `malicious`, escanea internet, visto el 2026-12-27 | API Community |
| AlienVault OTX | Presente en 50 *pulses*, varios del mismo día | API pública de OTX |
| Feeds por defecto de MISP | Presente en la lista de salidas Tor de dan.me.uk y en IPsum (2 listas). **Ausente** en Emerging Threats, blocklist.de, CINS y GreenSnow | Archivos de cada feed |
| VirusTotal y AbuseIPDB | **Pendiente**: su API exige una clave personal | Comandos abajo |

```sh
curl -s -H "x-apikey: $VT_API_KEY" https://www.virustotal.com/api/v3/ip_addresses/185.220.101.22 | jq '.data.attributes | {last_analysis_stats, reputation, as_owner, country}'
curl -sG -H "Key: $ABUSEIPDB_API_KEY" -H "Accept: application/json" https://api.abuseipdb.com/api/v2/check --data-urlencode ipAddress=185.220.101.22 -d maxAgeInDays=90 | jq '.data | {abuseConfidenceScore, totalReports, isTor, usageType}'
```

### El ASN del enunciado no coincide

La alerta atribuye la IP a **AS 213151**. El enrutamiento BGP consultado la anuncia desde **AS60729**, y AS213151 pertenece a otro titular (`CHRISELSEN`). OTX muestra un tercero, AS208294. Bloquear por el ASN de la alerta habría afectado a una red ajena y dejado pasar al atacante. Por eso el indicador que se usa es la IP, no el ASN.

### Límites del bloqueo por IP

Cambiar de nodo Tor toma segundos. Bloquear esta IP sirve para contener este caso y buscar en el histórico. La medida duradera es tratar **cualquier** salida Tor como sospechosa: el hallazgo de GuardDuty `UnauthorizedAccess:IAMUser/TorIPCaller` y, en el WAF, `AWSManagedRulesAnonymousIpList`.

## 3. Threat Intel Set de GuardDuty

Archivo: [`threat-intel/fleetsec-threat-intel.txt`](threat-intel/fleetsec-threat-intel.txt), una IP por línea.

**Con Terraform (recomendado).** El módulo `security-baseline` ya lo incluye en `monitoring.tf`: sube el archivo y crea `aws_guardduty_threatintelset`. Para agregar una IP basta con editar el TXT y aplicar.

**Con AWS CLI:**

```sh
DETECTOR_ID=$(aws guardduty list-detectors --region us-east-1 --query 'DetectorIds[0]' --output text)
aws s3 cp threat-intel/fleetsec-threat-intel.txt "s3://$TI_BUCKET/threat-intel/fleetsec-threat-intel.txt"
aws guardduty create-threat-intel-set --region us-east-1 --detector-id "$DETECTOR_ID" --name fleetsec-iocs \
  --format TXT --location "https://s3.amazonaws.com/$TI_BUCKET/threat-intel/fleetsec-threat-intel.txt" --activate
aws guardduty get-threat-intel-set --region us-east-1 --detector-id "$DETECTOR_ID" --threat-intel-set-id "$SET_ID" --query Status
```

El estado esperado es `ACTIVE`. Tras cambiar el archivo hay que volver a cargarlo con `update-threat-intel-set --activate`.

- La lista es **regional**: se carga en cada región que se quiera cubrir.
- GuardDuty solo genera hallazgos con ella. No bloquea tráfico.
- No se probó en la cuenta de demostración: AWS todavía no habilita GuardDuty en ella (`SubscriptionRequiredException`).
