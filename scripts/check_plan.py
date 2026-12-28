"""Verifica controles de seguridad sobre `terraform show -json` (stdin).

Cubre lo que Checkov no resuelve por usar for_each/dynamic y respalda sus supresiones.
"""
import json
import sys


def resources(module):
    yield from module.get("resources", [])
    for child in module.get("child_modules", []):
        yield from resources(child)


def evaluate(plan):
    by_type = {}
    for r in resources(plan["planned_values"]["root_module"]):
        by_type.setdefault(r["type"], {})[r.get("index", r["name"])] = r["values"]

    def get(kind):
        return by_type.get(kind, {})

    checks = {}

    acls = get("aws_wafv2_web_acl")
    for scope in ("cloudfront", "alb"):
        blocking = {
            r["name"] for r in acls.get(scope, {}).get("rule", [])
            if r["override_action"] and r["override_action"][0]["none"]
        }
        checks[f"WAF {scope}: SQLi y KnownBadInputs en BLOCK"] = {
            "AWSManagedRulesSQLiRuleSet", "AWSManagedRulesKnownBadInputsRuleSet"} <= blocking

    params = {p["name"]: p["value"] for g in get("aws_db_parameter_group").values() for p in g["parameter"]}
    checks["RDS: TLS obligatorio y log_connections"] = (
        params.get("rds.force_ssl") == "1" and params.get("log_connections") == "1")
    checks["RDS: Multi-AZ, cifrado, privado, backup >= 7 dias"] = bool(get("aws_db_instance")) and all(
        d["multi_az"] and d["storage_encrypted"] and not d["publicly_accessible"] and d["backup_retention_period"] >= 7
        for d in get("aws_db_instance").values())

    sse = {k: v["rule"][0]["apply_server_side_encryption_by_default"][0]["sse_algorithm"]
           for k, v in get("aws_s3_bucket_server_side_encryption_configuration").items()}
    checks["S3: SSE-KMS en data y logs; SSE-S3 en access"] = sse == {"data": "aws:kms", "logs": "aws:kms", "access": "AES256"}
    checks["S3: Object Lock COMPLIANCE en logs, maximo 30 dias"] = any(
        r["default_retention"][0]["mode"] == "COMPLIANCE" and r["default_retention"][0]["days"] <= 30
        for o in get("aws_s3_bucket_object_lock_configuration").values() for r in o["rule"])

    locked = {o["bucket"] for o in get("aws_s3_bucket_object_lock_configuration").values()}
    delivery = {c["s3_bucket_name"] for c in get("aws_config_delivery_channel").values()}
    checks["Config: entrega en un bucket sin Object Lock"] = bool(delivery) and not delivery & locked

    detectors = get("aws_guardduty_detector")
    features = {(f["region"], f["name"]) for f in get("aws_guardduty_detector_feature").values() if f["status"] == "ENABLED"}
    checks[f"GuardDuty: activo con S3 y Malware Protection en {len(detectors)} regiones"] = len(detectors) >= 17 and all(
        d["enable"] and {(r, "S3_DATA_EVENTS"), (r, "EBS_MALWARE_PROTECTION")} <= features for r, d in detectors.items())

    patterns = [json.loads(r["event_pattern"])["detail"] for r in get("aws_cloudwatch_event_rule").values()]
    checks["GuardDuty: avisa HIGH y accesos con credenciales IAM en cada region"] = len(patterns) == len(detectors) and all(
        {"severity": [{"numeric": [">=", 7]}]} in d.get("$or", []) and
        {"type": [{"prefix": "UnauthorizedAccess:IAMUser/"}]} in d.get("$or", []) for d in patterns)

    checks["CloudFront: politica de cabeceras de seguridad"] = bool(get("aws_cloudfront_distribution")) and all(
        d["default_cache_behavior"][0]["response_headers_policy_id"] for d in get("aws_cloudfront_distribution").values())

    ingress = list(get("aws_vpc_security_group_ingress_rule").values())
    checks["SG: ninguna entrada abierta a internet"] = bool(ingress) and all(
        r.get("cidr_ipv4") != "0.0.0.0/0" and r.get("cidr_ipv6") != "::/0" for r in ingress)
    checks["KMS: rotacion anual en todas las CMK"] = len(get("aws_kms_key")) >= 3 and all(
        k["enable_key_rotation"] and k["rotation_period_in_days"] == 365 for k in get("aws_kms_key").values())
    return checks


if __name__ == "__main__":
    results = evaluate(json.load(sys.stdin))
    for name, ok in results.items():
        print("PASS" if ok else "FAIL", name)
    sys.exit(0 if all(results.values()) else 1)
