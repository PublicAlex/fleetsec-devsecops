"""Convierte las reglas Sigma a SQL y las ejecuta sobre eventos que reproducen el incidente."""
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection

RULES = Path(__file__).parent.parent / "incident-response" / "sigma"
START = datetime(2026, 12, 28, 2, 0, tzinfo=timezone.utc)
USER = "arn:aws:iam::111122223333:user/svc-monitoring"
ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"


def hits(rule, events):
    columns = sorted({key for event in events for key in event} | {
        "timestamp", "eventSource", "eventName", "eventTime", "userIdentity.type", "userIdentity.arn",
        "requestParameters.bucketName", "requestParameters.policyArn"})
    db = sqlite3.connect(":memory:")
    db.create_function("REGEXP", 2, lambda pattern, value: value is not None and bool(re.search(pattern, value)))
    names = ",".join(f'"{c}"' for c in columns)
    db.execute(f"CREATE TABLE logs ({names})")
    db.executemany(f"INSERT INTO logs ({names}) VALUES ({','.join('?' * len(columns))})",
                   [[event.get(c) for c in columns] for event in events])
    collection = SigmaCollection.from_yaml((RULES / rule).read_text())
    return [row for query in sqliteBackend().convert(collection) for row in db.execute(query)]


def cloudtrail(source, name, when=START, **extra):
    stamp = when.strftime("%Y-%m-%dT%H:%M:%SZ")
    return {"eventSource": f"{source}.amazonaws.com", "eventName": name, "eventTime": stamp, "timestamp": stamp,
            "userIdentity.type": "IAMUser", "userIdentity.arn": USER, **extra}


def attach(hour, minute=0, policy=ADMIN):
    return [cloudtrail("iam", "AttachUserPolicy", START.replace(hour=hour, minute=minute),
                       **{"requestParameters.policyArn": policy})]


@pytest.mark.parametrize("path", sorted(RULES.glob("*.yml")), ids=lambda p: p.stem)
def test_required_fields(path):
    collection = SigmaCollection.from_yaml(path.read_text())
    assert not collection.errors
    for rule in collection.rules:
        assert rule.title and rule.status and rule.level and rule.falsepositives


@pytest.mark.parametrize("hour,minute", [(0, 0), (2, 22), (5, 59)])
def test_admin_policy_off_hours(hour, minute):
    assert len(hits("01-admin-policy-fuera-de-horario.yml", attach(hour, minute))) == 1


@pytest.mark.parametrize("events", [
    attach(6), attach(14), attach(23, 59),
    attach(2, policy="arn:aws:iam::aws:policy/ReadOnlyAccess"),
], ids=["06:00", "14:00", "23:59", "solo-lectura"])
def test_admin_policy_no_alert(events):
    assert not hits("01-admin-policy-fuera-de-horario.yml", events)


def test_delete_trail_even_when_blocked():
    events = [cloudtrail("cloudtrail", "DeleteTrail", errorCode="AccessDenied"), cloudtrail("cloudtrail", "DescribeTrails")]
    assert len(hits("02-cloudtrail-delete-trail.yml", events)) == 1


@pytest.mark.parametrize("query", [
    "q=x'+UNION+SELECT+1,2--", "q=x%27%20union%20all%20select%201", "id=1'+OR+'1'='1", "id=1%27%20or%201%3D1",
    "q=admin'--", "id=1;SELECT+pg_sleep(5)", "q=1+UNION/**/SELECT+1",
])
def test_sqli(query):
    assert len(hits("03-sqli-en-parametros.yml", [{"cs-uri-query": query}])) == 1


@pytest.mark.parametrize("query", [
    "file=resumen-semanal.txt", "q=O'Brien", "q=O%27Connor+and+sons", "q=union+sindical", "q=select+committee",
    "placa=ABC-123&desde=2026-01-01", "q=sleep+mode", "-",
])
def test_sqli_no_alert(query):
    assert not hits("03-sqli-en-parametros.yml", [{"cs-uri-query": query}])


def reads(count, seconds, bucket="fleetpay-prod-drivers", users=1):
    return [cloudtrail("s3", "GetObject", START + timedelta(seconds=i * seconds / count),
                       **{"requestParameters.bucketName": bucket, "userIdentity.arn": f"{USER}{i % users}"})
            for i in range(count)]


def test_bulk_download_from_timeline():
    assert hits("04-s3-descarga-masiva.yml", reads(387, 480))


@pytest.mark.parametrize("events", [
    reads(100, 200), reads(387, 3600), reads(200, 200, users=2), reads(60, 200) + reads(60, 200, bucket="otro"),
], ids=["100-exactos", "lento", "repartido-en-dos-usuarios", "dos-buckets"])
def test_bulk_download_no_alert(events):
    assert not hits("04-s3-descarga-masiva.yml", events)
