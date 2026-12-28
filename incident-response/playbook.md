# Playbook de contención: credenciales IAM comprometidas y exfiltración

Caso `IR-2026-001`. Los comandos se ejecutan en orden, en una misma terminal bash con AWS CLI v2.

- **Quién lo ejecuta:** el rol de respuesta a incidentes, con MFA y desde una identidad que no aparezca en la línea de tiempo.
- **Los pasos 1 a 3 van seguidos, en menos de 2 minutos.** El paso 4 lo ejecuta otra persona en paralelo: a T+01:50 todavía salían datos por DNS.
- **No apagar ni terminar la instancia** antes del paso 5. Al apagarla se pierde la memoria RAM.
- **Nunca restaurar** `AdministratorAccess` ni la contraseña de consola de `svc-monitoring`: las creó el atacante. Los rollback devuelven el estado anterior *al incidente*.
- `scripts/simulate_playbook.py` ejecuta este archivo, contención y rollback, contra un AWS simulado. Resultado en `docs/evidence/incident-response/playbook.txt`.

## Paso 0. Preparar variables y guardar el estado actual

```bash
export AWS_PAGER="" AWS_REGION="${AWS_REGION:-us-east-1}"
export CASE="IR-2026-001"
export COMPROMISED_USER="${COMPROMISED_USER:-svc-monitoring}"
export INSTANCE_ID="${INSTANCE_ID:-i-0abc1234def56789}"
export BAD_IP="185.220.101.22"
export MALICIOUS_IMAGE="docker.io/attacker/exfil:latest"
export CMK_ALIAS="alias/prod-data-key"
export INCIDENT_DATE="${INCIDENT_DATE:-$(date -u +%Y/%m/%d)}"   # día del incidente, UTC
export ACCOUNT_ID="$(aws sts get-caller-identity --query Account --output text)"
export EVIDENCE_BUCKET="fleetsec-evidence-$ACCOUNT_ID-ir-2026-001"
export DIR="$PWD/$CASE"; mkdir -p "$DIR"

aws sts get-caller-identity > "$DIR/responder.json"
aws iam get-user --user-name "$COMPROMISED_USER" > "$DIR/user.json"
aws iam list-access-keys --user-name "$COMPROMISED_USER" > "$DIR/access-keys.json"
aws iam list-attached-user-policies --user-name "$COMPROMISED_USER" > "$DIR/attached-policies.json"
aws iam list-user-policies --user-name "$COMPROMISED_USER" > "$DIR/inline-policies.json"
aws iam list-groups-for-user --user-name "$COMPROMISED_USER" > "$DIR/groups.json"
aws iam get-login-profile --user-name "$COMPROMISED_USER" > "$DIR/login-profile.json" || echo "sin contraseña de consola"
aws ec2 describe-instances --instance-ids "$INSTANCE_ID" > "$DIR/instance.json"
```

Solo lee. No necesita rollback.

### Identificar a la primera víctima

La línea de tiempo no dice **quién** inició sesión a T+00:00. Alguien con permisos de IAM creó la contraseña de `svc-monitoring`, así que hay una segunda identidad comprometida. Si no se contiene, el atacante vuelve a entrar.

```sh
aws cloudtrail lookup-events --lookup-attributes AttributeKey=EventName,AttributeValue=CreateLoginProfile --max-results 10 --query 'Events[].[EventTime,Username]' --output table
aws cloudtrail lookup-events --lookup-attributes AttributeKey=EventName,AttributeValue=ConsoleLogin --max-results 50 --query 'Events[].[EventTime,Username]' --output table
```

Repetir los pasos 1 a 3 con `export COMPROMISED_USER=<esa identidad>`.

## Paso 1. Revocar credenciales

```bash
for key in $(aws iam list-access-keys --user-name "$COMPROMISED_USER" --query 'AccessKeyMetadata[?Status==`Active`].AccessKeyId' --output text); do
  aws iam update-access-key --user-name "$COMPROMISED_USER" --access-key-id "$key" --status Inactive
  echo "$key" >> "$DIR/disabled-keys.txt"
done
if aws iam get-login-profile --user-name "$COMPROMISED_USER" > /dev/null 2>&1; then
  aws iam delete-login-profile --user-name "$COMPROMISED_USER"
fi
```

Las claves se desactivan en vez de borrarse: siguen siendo evidencia y el cambio es reversible.

### Rollback 1

Solo si la investigación demuestra que las claves no se filtraron. Lo recomendado es emitir claves nuevas.

```bash
while read -r key; do
  aws iam update-access-key --user-name "$COMPROMISED_USER" --access-key-id "$key" --status Active
done < "$DIR/disabled-keys.txt"
```

La contraseña de consola no se restaura. Si la identidad fuera una persona:

```sh
aws iam create-login-profile --user-name "$COMPROMISED_USER" --password "$NEW_PASSWORD" --password-reset-required
```

## Paso 2. Desactivar el usuario IAM

IAM no tiene un interruptor de "desactivar usuario". El equivalente es una denegación explícita, que gana sobre cualquier permiso.

```bash
aws iam attach-user-policy --user-name "$COMPROMISED_USER" --policy-arn arn:aws:iam::aws:policy/AWSDenyAll
aws iam detach-user-policy --user-name "$COMPROMISED_USER" --policy-arn arn:aws:iam::aws:policy/AdministratorAccess
```

### Rollback 2

```bash
aws iam detach-user-policy --user-name "$COMPROMISED_USER" --policy-arn arn:aws:iam::aws:policy/AWSDenyAll
```

## Paso 3. Revocar sesiones activas

- **Sesiones del usuario** (consola y `GetSessionToken`): heredan los permisos del usuario, así que `AWSDenyAll` ya las bloquea.
- **Sesiones de roles:** son independientes. Hay que invalidar los tokens emitidos hasta ahora, empezando por el rol de la instancia comprometida.

```bash
export INSTANCE_PROFILE="$(aws ec2 describe-instances --instance-ids "$INSTANCE_ID" --query 'Reservations[0].Instances[0].IamInstanceProfile.Arn' --output text | awk -F/ '{print $NF}')"
export INSTANCE_ROLE="$(aws iam get-instance-profile --instance-profile-name "$INSTANCE_PROFILE" --query 'InstanceProfile.Roles[0].RoleName' --output text)"
printf '{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*","Resource":"*","Condition":{"DateLessThan":{"aws:TokenIssueTime":"%s"}}}]}' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$DIR/revoke-sessions.json"
aws iam put-role-policy --role-name "$INSTANCE_ROLE" --policy-name AWSRevokeOlderSessions --policy-document "file://$DIR/revoke-sessions.json"

export PROFILE_ASSOCIATION="$(aws ec2 describe-iam-instance-profile-associations --filters "Name=instance-id,Values=$INSTANCE_ID" --query 'IamInstanceProfileAssociations[0].AssociationId' --output text)"
aws ec2 disassociate-iam-instance-profile --association-id "$PROFILE_ASSOCIATION"
```

**Efecto secundario:** otras instancias que usen el mismo rol pierden acceso hasta que renueven sus credenciales. Repetir `put-role-policy` con cada rol que el usuario haya asumido (evento `AssumeRole`).

Los permisos delegados de KMS sobreviven a todo lo anterior. Hay que revisarlos y revocar los que no se reconozcan:

```bash
export CMK_ID="$(aws kms describe-key --key-id "$CMK_ALIAS" --query KeyMetadata.KeyId --output text)"
aws kms list-grants --key-id "$CMK_ID" > "$DIR/kms-grants.json"
```

```sh
aws kms revoke-grant --key-id "$CMK_ID" --grant-id "$GRANT_ID"
```

No desactivar ni programar el borrado de la CMK: dejaría la producción sin acceso a sus datos.

### Rollback 3

```bash
aws iam delete-role-policy --role-name "$INSTANCE_ROLE" --policy-name AWSRevokeOlderSessions
aws ec2 associate-iam-instance-profile --instance-id "$INSTANCE_ID" --iam-instance-profile "Name=$INSTANCE_PROFILE"
```

`associate-iam-instance-profile` solo se ejecuta si la instancia fue reconstruida o declarada limpia.

## Paso 4. Aislar la instancia EC2

Un SG de cuarentena por sí solo **no basta**, por dos motivos:

1. Cambiar el SG no corta las conexiones que ya están abiertas. La NACL sí, porque no guarda estado.
2. Ni los SG ni las NACL filtran las consultas al DNS de Amazon, justo el canal que detectó GuardDuty a T+01:50. Eso lo bloquea Route 53 Resolver DNS Firewall.

**4.1 Proteger la instancia y cortar la conexión activa**

```bash
aws ec2 create-tags --resources "$INSTANCE_ID" --tags "Key=Quarantine,Value=$CASE"
aws ec2 modify-instance-attribute --instance-id "$INSTANCE_ID" --disable-api-termination

read -r VPC_ID SUBNET_ID <<< "$(aws ec2 describe-instances --instance-ids "$INSTANCE_ID" --query 'Reservations[0].Instances[0].[VpcId,SubnetId]' --output text)"
export VPC_ID SUBNET_ID
export NACL_ID="$(aws ec2 describe-network-acls --filters "Name=association.subnet-id,Values=$SUBNET_ID" --query 'NetworkAcls[0].NetworkAclId' --output text)"
aws ec2 create-network-acl-entry --network-acl-id "$NACL_ID" --egress --rule-number 1 --protocol=-1 --rule-action deny --cidr-block "$BAD_IP/32"
aws ec2 create-network-acl-entry --network-acl-id "$NACL_ID" --ingress --rule-number 1 --protocol=-1 --rule-action deny --cidr-block "$BAD_IP/32"
```

Si la regla número 1 ya existe, el comando falla sin cambiar nada: usar otro número menor que la primera regla `allow`.

**4.2 Mover todas sus interfaces al SG de cuarentena**

```bash
aws ec2 describe-instances --instance-ids "$INSTANCE_ID" --query 'Reservations[0].Instances[0].NetworkInterfaces[].[NetworkInterfaceId,join(`,`,Groups[].GroupId)]' --output text > "$DIR/original-groups.txt"
export QUARANTINE_SG="$(aws ec2 create-security-group --group-name "quarantine-$CASE" --description "Cuarentena $CASE" --vpc-id "$VPC_ID" --query GroupId --output text)"
aws ec2 revoke-security-group-egress --group-id "$QUARANTINE_SG" --ip-permissions 'IpProtocol=-1,IpRanges=[{CidrIp=0.0.0.0/0}]'
while read -r eni groups; do
  aws ec2 modify-network-interface-attribute --network-interface-id "$eni" --groups "$QUARANTINE_SG"
done < "$DIR/original-groups.txt"
```

Si pertenece a un Auto Scaling Group, sacarla antes de que el grupo la reemplace y la borre:

```sh
aws autoscaling detach-instances --instance-ids "$INSTANCE_ID" --auto-scaling-group-name "$ASG_NAME" --no-should-decrement-desired-capacity
```

**4.3 Bloquear la exfiltración por DNS**

El dominio sale del propio hallazgo de GuardDuty. La regla afecta a toda la VPC, pero solo a ese dominio.

```sh
export DETECTOR_ID="$(aws guardduty list-detectors --query 'DetectorIds[0]' --output text)"
export FINDING_ID="$(aws guardduty list-findings --detector-id "$DETECTOR_ID" --finding-criteria '{"Criterion":{"type":{"Eq":["Trojan:EC2/DNSDataExfiltration"]}}}' --query 'FindingIds[0]' --output text)"
export BAD_DOMAIN="$(aws guardduty get-findings --detector-id "$DETECTOR_ID" --finding-ids "$FINDING_ID" --query 'Findings[0].Service.Action.DnsRequestAction.Domain' --output text)"

export DOMAIN_LIST="$(aws route53resolver create-firewall-domain-list --name "$CASE" --query FirewallDomainList.Id --output text)"
aws route53resolver update-firewall-domains --firewall-domain-list-id "$DOMAIN_LIST" --operation ADD --domains "$BAD_DOMAIN" "*.$BAD_DOMAIN"
export RULE_GROUP="$(aws route53resolver create-firewall-rule-group --name "$CASE" --query FirewallRuleGroup.Id --output text)"
aws route53resolver create-firewall-rule --firewall-rule-group-id "$RULE_GROUP" --firewall-domain-list-id "$DOMAIN_LIST" --priority 1 --action BLOCK --block-response NXDOMAIN --name "$CASE"
export RULE_ASSOCIATION="$(aws route53resolver associate-firewall-rule-group --firewall-rule-group-id "$RULE_GROUP" --vpc-id "$VPC_ID" --priority 101 --name "$CASE" --query FirewallRuleGroupAssociation.Id --output text)"
```

**4.4 Retirar la imagen maliciosa de ECS**

```bash
for arn in $(aws ecs list-task-definitions --status ACTIVE --query 'taskDefinitionArns[]' --output text); do
  if aws ecs describe-task-definition --task-definition "$arn" --query 'taskDefinition.containerDefinitions[].image' --output text | grep -qF "$MALICIOUS_IMAGE"; then
    aws ecs describe-task-definition --task-definition "$arn" > "$DIR/taskdef-$(basename "$arn" | tr ':' '-').json"
    aws ecs deregister-task-definition --task-definition "$arn" > /dev/null
    echo "$arn" >> "$DIR/malicious-taskdefs.txt"
  fi
done
```

Registrar una definición no la ejecuta. Hay que comprobar si llegó a correr y, si es así, volver a la revisión anterior y detener la tarea:

```sh
aws ecs list-tasks --cluster "$CLUSTER" --family "$FAMILY"
aws ecs update-service --cluster "$CLUSTER" --service "$SERVICE" --task-definition "$PREVIOUS_TASKDEF" --force-new-deployment
aws ecs stop-task --cluster "$CLUSTER" --task "$TASK_ARN" --reason "$CASE"
```

### Rollback 4

```bash
while read -r eni groups; do
  aws ec2 modify-network-interface-attribute --network-interface-id "$eni" --groups ${groups//,/ }
done < "$DIR/original-groups.txt"
aws ec2 delete-security-group --group-id "$QUARANTINE_SG"
aws ec2 delete-network-acl-entry --network-acl-id "$NACL_ID" --egress --rule-number 1
aws ec2 delete-network-acl-entry --network-acl-id "$NACL_ID" --ingress --rule-number 1
aws ec2 modify-instance-attribute --instance-id "$INSTANCE_ID" --no-disable-api-termination
aws ec2 delete-tags --resources "$INSTANCE_ID" --tags Key=Quarantine
```

```sh
aws route53resolver disassociate-firewall-rule-group --firewall-rule-group-association-id "$RULE_ASSOCIATION"
aws route53resolver delete-firewall-rule --firewall-rule-group-id "$RULE_GROUP" --firewall-domain-list-id "$DOMAIN_LIST"
aws route53resolver delete-firewall-rule-group --firewall-rule-group-id "$RULE_GROUP"
aws route53resolver delete-firewall-domain-list --firewall-domain-list-id "$DOMAIN_LIST"
```

La definición de tarea maliciosa no se restaura. Queda `INACTIVE` y su copia está en `$DIR`.

## Paso 5. Preservar la evidencia

**5.1 Bucket de solo escritura (Object Lock en modo COMPLIANCE)**

```bash
aws s3api create-bucket --bucket "$EVIDENCE_BUCKET" --object-lock-enabled-for-bucket > /dev/null
aws s3api put-public-access-block --bucket "$EVIDENCE_BUCKET" --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
aws s3api put-bucket-encryption --bucket "$EVIDENCE_BUCKET" --server-side-encryption-configuration '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"aws:kms"},"BucketKeyEnabled":true}]}'
aws s3api put-object-lock-configuration --bucket "$EVIDENCE_BUCKET" --object-lock-configuration '{"ObjectLockEnabled":"Enabled","Rule":{"DefaultRetention":{"Mode":"COMPLIANCE","Days":30}}}'
```

Fuera de `us-east-1`, agregar `--create-bucket-configuration LocationConstraint=$AWS_REGION`.

**5.2 Snapshots de todos los discos**

```bash
export SNAPSHOTS="$(aws ec2 create-snapshots --instance-specification "InstanceId=$INSTANCE_ID" --description "$CASE $INSTANCE_ID" --tag-specifications "ResourceType=snapshot,Tags=[{Key=Case,Value=$CASE}]" --query 'Snapshots[].SnapshotId' --output text)"
aws ec2 wait snapshot-completed --snapshot-ids $SNAPSHOTS
aws ec2 describe-snapshots --snapshot-ids $SNAPSHOTS > "$DIR/snapshots.json"
```

```sh
aws ec2 lock-snapshot --snapshot-id "$SNAPSHOT_ID" --lock-mode compliance --cool-off-period 24 --lock-duration 30
```

El último comando se repite por cada snapshot. Las 24 horas de gracia permiten corregir un error; después, nadie puede borrarlo hasta que venza.

**5.3 Copiar los logs y sellar la carpeta del caso**

```bash
export TRAIL_NAME="$(aws cloudtrail describe-trails --query 'trailList[0].Name' --output text)"
export TRAIL_BUCKET="$(aws cloudtrail describe-trails --query 'trailList[0].S3BucketName' --output text)"
aws cloudtrail get-trail-status --name "$TRAIL_NAME" > "$DIR/trail-status.json"
export TRAIL_PREFIX="$(aws cloudtrail describe-trails --query 'trailList[0].S3KeyPrefix' --output text)"
if [ "$TRAIL_PREFIX" = "None" ]; then TRAIL_PREFIX=""; else TRAIL_PREFIX="$TRAIL_PREFIX/"; fi
aws s3 cp "s3://$TRAIL_BUCKET/${TRAIL_PREFIX}AWSLogs/$ACCOUNT_ID/" "$DIR/cloudtrail/" --recursive --exclude '*' --include "*/$INCIDENT_DATE/*" --only-show-errors

( cd "$DIR" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS )
( cd "$DIR" && find . -type f -printf '%P\0' ) | while IFS= read -r -d '' file; do
  aws s3api put-object --bucket "$EVIDENCE_BUCKET" --key "case/$file" --body "$DIR/$file" --checksum-algorithm SHA256 > /dev/null
done
sha256sum "$DIR/SHA256SUMS"   # anotar este hash en el acta de cadena de custodia
```

```sh
aws cloudtrail validate-logs --trail-arn "$TRAIL_ARN" --start-time "$START_TIME" --end-time "$END_TIME"
aws guardduty get-findings --detector-id "$DETECTOR_ID" --finding-ids "$FINDING_ID"
aws logs create-export-task --log-group-name "$FLOW_LOG_GROUP" --from "$FROM_MS" --to "$TO_MS" --destination "$EXPORT_BUCKET" --destination-prefix "flow-logs"
```

Un bucket con Object Lock exige una suma de verificación en cada subida, por eso se usa `put-object` con `--checksum-algorithm` (límite: 5 GB por archivo).

Los logs se descargan antes de subirlos para que el manifiesto SHA-256 también los cubra. `validate-logs` prueba con firmas digitales que nadie alteró los registros. `EXPORT_BUCKET` es un bucket intermedio que admita la exportación de CloudWatch Logs; de ahí se copia al de evidencia.

Los 30 días pueden quedarse cortos si la SIC abre una investigación. Para extenderlos sin plazo fijo se usa una retención legal, que sí es reversible:

```sh
aws s3api put-object-legal-hold --bucket "$EVIDENCE_BUCKET" --key "$KEY" --legal-hold Status=ON
```

### Rollback 5

Por diseño, los objetos sellados **no se pueden borrar** hasta que pasen los 30 días, ni con la cuenta raíz. Lo único que se puede deshacer son los snapshots, durante las 24 horas de gracia, y la retención legal:

```sh
aws ec2 unlock-snapshot --snapshot-id "$SNAPSHOT_ID"
aws ec2 delete-snapshot --snapshot-id "$SNAPSHOT_ID"
aws s3api put-object-legal-hold --bucket "$EVIDENCE_BUCKET" --key "$KEY" --legal-hold Status=OFF
```

## Paso 6. Comprobar que la contención funcionó

```bash
aws iam list-access-keys --user-name "$COMPROMISED_USER" --query 'AccessKeyMetadata[].Status' --output text
aws iam list-attached-user-policies --user-name "$COMPROMISED_USER" --query 'AttachedPolicies[].PolicyName' --output text
aws ec2 describe-instances --instance-ids "$INSTANCE_ID" --query 'Reservations[0].Instances[0].NetworkInterfaces[].Groups[].GroupId' --output text
aws s3api get-object-lock-configuration --bucket "$EVIDENCE_BUCKET" --query 'ObjectLockConfiguration.Rule.DefaultRetention' --output text
```

| Comprobación | Resultado esperado |
|---|---|
| Claves de acceso | Solo `Inactive` |
| Políticas | `AWSDenyAll`, sin `AdministratorAccess` |
| SG de la instancia | Solo el de cuarentena |
| Bucket de evidencia | `COMPLIANCE 30` |

Buscar qué más hizo el atacante, desde cualquier identidad. Un resultado nuevo obliga a volver al paso 1:

```sh
aws logs start-query --log-group-name "$TRAIL_LOG_GROUP" --start-time "$FROM_S" --end-time "$TO_S" --query-string 'filter sourceIPAddress = "185.220.101.22" or userIdentity.userName = "svc-monitoring" | stats count(*) by userIdentity.arn, eventSource, eventName, errorCode'
aws logs get-query-results --query-id "$QUERY_ID"
```

Revisar sobre todo `CreateUser`, `CreateAccessKey`, `CreateRole`, `UpdateAssumeRolePolicy`, `PutBucketPolicy`, `ModifySnapshotAttribute`, `CreateFunction20150331` y `StopLogging`.
