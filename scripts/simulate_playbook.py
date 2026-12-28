"""Ejecuta incident-response/playbook.md contra un AWS simulado y comprueba contencion y rollback.

Bloques ```bash: se ejecutan en orden; los de "Rollback N", despues y en orden inverso.
Bloques ```sh (dependen de datos del caso o no los simula moto): se valida la sintaxis de cada comando.

Requisitos: AWS CLI v2 y `pip install "moto[server,all]==5.2.7"`. Solo usa credenciales ficticias y 127.0.0.1.
Uso: python scripts/simulate_playbook.py
"""
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

os.environ["MOTO_IAM_LOAD_MANAGED_POLICIES"] = "true"  # antes de importar moto

import boto3
from moto.backends import get_backend
from moto.server import ThreadedMotoServer

USER = "svc-monitoring"
ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
PLAYBOOK = Path(__file__).parent.parent / "incident-response" / "playbook.md"


def parse(text):
    steps, rollbacks, syntax, rollback = [], {}, [], None
    for heading, lang, body in re.findall(r"^(#+ [^\n]*)$|^```(bash|sh)\n(.*?)^```$", text, re.M | re.S):
        if heading:
            match = re.match(r"### Rollback (\d)", heading)
            rollback = int(match[1]) if match else None
        elif lang == "sh":
            syntax.append(body)
        elif rollback:
            rollbacks[rollback] = body
        else:
            steps.append(body)
    return steps, rollbacks, syntax


def attached(iam):
    return {p["PolicyName"] for p in iam.list_attached_user_policies(UserName=USER)["AttachedPolicies"]}


def main():
    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    server = ThreadedMotoServer(ip_address="127.0.0.1", port=0, verbose=False)
    server.start()
    url = "http://%s:%s" % server.get_host_and_port()
    work = Path(tempfile.mkdtemp(prefix="playbook-"))
    env = {
        "PATH": os.environ["PATH"], "HOME": str(work), "AWS_ENDPOINT_URL": url, "AWS_REGION": "us-east-1",
        "AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing", "AWS_EC2_METADATA_DISABLED": "true",
    }
    session = boto3.Session("testing", "testing", region_name="us-east-1")
    aws = {name: session.client(name, endpoint_url=url)
           for name in ("iam", "ec2", "ecs", "kms", "s3", "cloudtrail", "sts")}
    iam, ec2, ecs, s3 = aws["iam"], aws["ec2"], aws["ecs"], aws["s3"]
    results = []

    def check(name, ok):
        results.append(ok)
        print("PASS" if ok else "FAIL", name)

    def run(script):
        done = subprocess.run(["bash", "-euo", "pipefail", "-c", script], cwd=work, env=env, text=True, capture_output=True)
        if done.returncode:
            print(done.stdout, done.stderr, sep="\n")
        return done.returncode == 0

    try:
        # Estado tal como lo dejo el atacante.
        iam.create_user(UserName=USER)
        iam.create_access_key(UserName=USER)
        iam.create_login_profile(UserName=USER, Password="Simulada-123456!")
        iam.attach_user_policy(UserName=USER, PolicyArn=ADMIN)
        iam.create_role(RoleName="app-role", AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": []}))
        iam.create_instance_profile(InstanceProfileName="app-profile")
        iam.add_role_to_instance_profile(InstanceProfileName="app-profile", RoleName="app-role")
        subnet = ec2.describe_subnets()["Subnets"][0]
        app_sgs = [ec2.create_security_group(GroupName=n, Description=n, VpcId=subnet["VpcId"])["GroupId"] for n in ("app", "monitoring")]
        image = ec2.describe_images()["Images"][0]["ImageId"]
        instance = ec2.run_instances(ImageId=image, MinCount=1, MaxCount=1, SubnetId=subnet["SubnetId"], SecurityGroupIds=app_sgs,
                                     IamInstanceProfile={"Name": "app-profile"})["Instances"][0]["InstanceId"]
        for family, img in (("api", "111122223333.dkr.ecr.us-east-1.amazonaws.com/api:1"), ("api", "docker.io/attacker/exfil:latest")):
            ecs.register_task_definition(family=family, containerDefinitions=[{"name": "c", "image": img, "memory": 128}])
        key = aws["kms"].create_key()["KeyMetadata"]["KeyId"]
        aws["kms"].create_alias(AliasName="alias/prod-data-key", TargetKeyId=key)
        account = aws["sts"].get_caller_identity()["Account"]
        s3.create_bucket(Bucket="trail-logs")
        aws["cloudtrail"].create_trail(Name="prod", S3BucketName="trail-logs", S3KeyPrefix="cloudtrail")
        for day in ("27", "28"):
            s3.put_object(Bucket="trail-logs", Key=f"cloudtrail/AWSLogs/{account}/CloudTrail/us-east-1/2026/12/{day}/log.json.gz", Body=b"x")
        env |= {"INSTANCE_ID": instance, "INCIDENT_DATE": "2026/12/28"}

        def groups():
            # moto devuelve en la API la union de los SG de la instancia y de la interfaz; AWS solo los de la interfaz.
            enis = get_backend("ec2")[account]["us-east-1"].enis.values()
            return sorted(g.id for eni in enis if eni.instance and eni.instance.id == instance for g in eni._group_set)

        def denies():
            acl = ec2.describe_network_acls(Filters=[{"Name": "association.subnet-id", "Values": [subnet["SubnetId"]]}])["NetworkAcls"][0]
            return [e for e in acl["Entries"] if e.get("CidrBlock") == "185.220.101.22/32" and e["RuleAction"] == "deny"]

        def profiles():
            found = ec2.describe_iam_instance_profile_associations(Filters=[{"Name": "instance-id", "Values": [instance]}])
            return [a for a in found["IamInstanceProfileAssociations"] if a["State"] in ("associated", "associating")]

        before = groups()
        steps, rollbacks, syntax = parse(PLAYBOOK.read_text())

        # Las variables exportadas pasan de la contencion al rollback, igual que en una sola terminal.
        check(f"contencion: {len(steps)} bloques ejecutados sin errores", run("\n".join(steps) + "\nexport -p > state.sh"))
        check("claves de acceso inactivas", {k["Status"] for k in iam.list_access_keys(UserName=USER)["AccessKeyMetadata"]} == {"Inactive"})
        try:
            iam.get_login_profile(UserName=USER)
            check("contrasena de consola eliminada", False)
        except iam.exceptions.NoSuchEntityException:
            check("contrasena de consola eliminada", True)
        check("usuario con AWSDenyAll y sin AdministratorAccess", attached(iam) == {"AWSDenyAll"})
        check("sesiones del rol revocadas", iam.list_role_policies(RoleName="app-role")["PolicyNames"] == ["AWSRevokeOlderSessions"])
        check("instancia sin rol", not profiles())
        quarantine = ec2.describe_security_groups(GroupIds=groups())["SecurityGroups"]
        check("instancia solo en el SG de cuarentena, sin reglas", len(quarantine) == 1 and quarantine[0]["GroupName"] == "quarantine-IR-2026-001"
              and not quarantine[0]["IpPermissions"] and not quarantine[0]["IpPermissionsEgress"])
        check("NACL bloquea la IP en ambos sentidos", {e["Egress"] for e in denies()} == {True, False})
        images = [ecs.describe_task_definition(taskDefinition=a)["taskDefinition"]["containerDefinitions"][0]["image"]
                  for a in ecs.list_task_definitions(status="ACTIVE")["taskDefinitionArns"]]
        check("solo se retiro la definicion maliciosa", len(images) == 1 and "attacker" not in images[0])
        bucket = f"fleetsec-evidence-{account}-ir-2026-001"
        lock = s3.get_object_lock_configuration(Bucket=bucket)["ObjectLockConfiguration"]["Rule"]["DefaultRetention"]
        check("bucket de evidencia COMPLIANCE 30 dias", (lock["Mode"], lock["Days"]) == ("COMPLIANCE", 30))
        keys = [o["Key"] for o in s3.list_objects_v2(Bucket=bucket)["Contents"]]
        logs = [k for k in keys if k.startswith("case/cloudtrail/")]
        check("logs del dia y manifiesto SHA-256 guardados", len(logs) == 1 and "/2026/12/28/" in logs[0] and "case/SHA256SUMS" in keys)
        check("snapshot etiquetado con el caso", bool(ec2.describe_snapshots(Filters=[{"Name": "tag:Case", "Values": ["IR-2026-001"]}])["Snapshots"]))

        ordered = [rollbacks[n] for n in sorted(rollbacks, reverse=True)]
        check(f"rollback: {len(ordered)} bloques ejecutados sin errores", run("source state.sh\n" + "\n".join(ordered)))
        check("SG originales restaurados", groups() == before)
        check("NACL sin reglas del caso", not denies())
        check("rol de instancia restaurado y sin denegacion", len(profiles()) == 1 and not iam.list_role_policies(RoleName="app-role")["PolicyNames"])
        check("claves activas de nuevo", {k["Status"] for k in iam.list_access_keys(UserName=USER)["AccessKeyMetadata"]} == {"Active"})
        check("el rollback no devuelve los privilegios del atacante", attached(iam) == set())

        # Cada comando de estos bloques se valida contra el modelo del CLI: el codigo 252 indica
        # un comando o parametro invalido; cualquier otro, que se llego a enviar al simulador.
        # validate-logs es propio del CLI, que comprueba el ARN contra un trail real: no se incluye.
        commands = [re.sub(r'^export \w+="\$\((.*)\)"$', r"\1", line) for block in syntax for line in block.splitlines()
                    if line and not line.startswith("aws cloudtrail validate-logs")]
        dummies = {name: "xxx" for name in re.findall(r"\$(\w+)", "\n".join(commands))} | {
            "START_TIME": "2026-12-28T00:00:00Z", "END_TIME": "2026-12-28T03:00:00Z",
            "FROM_MS": "1", "TO_MS": "2", "FROM_S": "1", "TO_S": "2"}

        def valid(command):
            done = subprocess.run(["bash", "-euo", "pipefail", "-c", command],
                                  cwd=work, env=env | dummies | {"AWS_MAX_ATTEMPTS": "1"}, text=True, capture_output=True)
            if done.returncode == 252:
                print("invalido:", command, done.stderr)
            return done.returncode != 252

        with ThreadPoolExecutor(4) as pool:
            check(f"sintaxis valida en {len(commands)} comandos no simulados", bool(commands) and all(list(pool.map(valid, commands))))
    finally:
        server.stop()
        shutil.rmtree(work)
    print(f"{sum(results)}/{len(results)} comprobaciones correctas")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
