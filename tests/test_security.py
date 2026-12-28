"""Por cada tipo del enunciado: (1) entrada maliciosa rechazada y (2) flujo legitimo correcto."""
import io
import logging
import socket
import time

import httpx
import jwt
import pytest

from app.config import Settings
from app.redaction import RedactingFormatter
from app.security import RateLimiter

from .conftest import PASSWORD, SECRET


def add_vehicle(client, auth, plate="ABC123"):
    r = client.post("/vehicles", headers=auth, json={"plate": plate, "model": "NPR"})
    assert r.status_code == 201, r.text
    return r.json()["id"]


# V-01 SQL Injection
def test_v01_injection_returns_nothing(client, ana, beto):
    add_vehicle(client, ana)
    r = client.get("/vehicles", headers=beto, params={"plate": "' OR '1'='1"})
    assert (r.status_code, r.json()) == (200, [])


def test_v01_legitimate_search(client, ana):
    add_vehicle(client, ana)
    assert [v["plate"] for v in client.get("/vehicles", headers=ana, params={"plate": "ABC123"}).json()] == ["ABC123"]


# V-02 JWT
def claims(**extra):
    now = int(time.time())
    return {"sub": "1", "iss": "fleetsec", "aud": "fleetsec", "iat": now, "exp": now + 600, **extra}


@pytest.mark.parametrize("token", [
    jwt.encode(claims(), None, algorithm="none"),
    jwt.encode(claims(), "otra-clave-" + "y" * 32, algorithm="HS256"),
    jwt.encode(claims(exp=1), SECRET, algorithm="HS256"),
    jwt.encode({k: v for k, v in claims().items() if k != "exp"}, SECRET, algorithm="HS256"),
], ids=["alg-none", "otra-clave", "expirado", "sin-exp"])
def test_v02_invalid_tokens(client, token):
    assert client.get("/users/me", headers={"Authorization": f"Bearer {token}"}).status_code == 401


def test_v02_legitimate_token(client, ana):
    assert client.get("/users/me", headers=ana).json()["email"] == "ana@fleetsec.example"


# V-03 SSRF
def resolve_to(monkeypatch, address):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", (address, 443))])


@pytest.mark.parametrize("url", [
    "http://169.254.169.254/latest/meta-data/", "https://169.254.169.254/", "https://localhost/", "file:///etc/hostname",
    "https://api.proveedor.example@127.0.0.1/", "https://api.proveedor.example:8443/", "http://api.proveedor.example/",
])
def test_v03_blocked_urls(client, ana, url):
    assert client.post("/integrations/fetch", headers=ana, json={"url": url}).status_code == 400


def test_v03_allowed_host_resolving_to_private_ip(client, ana, monkeypatch):
    resolve_to(monkeypatch, "10.0.0.5")
    assert client.post("/integrations/fetch", headers=ana, json={"url": "https://api.proveedor.example/"}).status_code == 400


def test_v03_legitimate_fetch(client, ana, monkeypatch):
    resolve_to(monkeypatch, "8.8.8.8")
    real = httpx.Client

    def fake_stream(method, url, follow_redirects, timeout, trust_env):
        assert follow_redirects is False
        return real(transport=httpx.MockTransport(lambda _: httpx.Response(200, text="ok"))).stream(method, url)
    monkeypatch.setattr("app.main.httpx.stream", fake_stream)
    r = client.post("/integrations/fetch", headers=ana, json={"url": "https://api.proveedor.example/v1"})
    assert r.json() == {"status": 200, "bytes": 2}


# V-04 XXE
def test_v04_entities_rejected(client, ana):
    xml = '<!DOCTYPE p [<!ENTITY x SYSTEM "file:///etc/hostname">]><positions>&x;</positions>'
    assert client.post("/telemetry/import", headers=ana, content=xml).status_code == 400


def test_v04_legitimate_import(client, ana):
    add_vehicle(client, ana)
    xml = '<positions><position plate="ABC123" lat="4.65" lon="-74.05"/></positions>'
    assert client.post("/telemetry/import", headers=ana, content=xml).json() == {"imported": 1}


def test_v04_cannot_write_to_foreign_vehicle(client, ana, beto):
    add_vehicle(client, ana)
    xml = '<positions><position plate="ABC123" lat="4.65" lon="-74.05"/></positions>'
    assert client.post("/telemetry/import", headers=beto, content=xml).json() == {"imported": 0}


# V-05 Mass assignment
def test_v05_role_in_body_rejected(client):
    body = {"email": "eva@fleetsec.example", "name": "Eva", "document": "1023456789", "password": PASSWORD}
    assert client.post("/auth/register", json={**body, "role": "admin"}).status_code == 422
    assert client.post("/auth/register", json=body).json()["role"] == "driver"


def test_v05_admin_route_by_role(client, ana, login):
    assert client.get("/admin/users", headers=ana).status_code == 403
    assert client.get("/admin/users", headers=login("admin@fleetsec.example", register=False)).status_code == 200


# V-06 Path traversal
@pytest.mark.parametrize("name", ["../privado.txt", "/etc/hostname", "..%2fprivado.txt", "a\x00b", "."])
def test_v06_outside_directory(client, ana, name):
    assert client.get("/reports", headers=ana, params={"file": name}).status_code == 404


def test_v06_symlink_outside_directory(client, ana):
    base = client.app.state.settings.reports_dir
    (base / "enlace.txt").symlink_to(base.parent / "privado.txt")
    assert client.get("/reports", headers=ana, params={"file": "enlace.txt"}).status_code == 404


def test_v06_legitimate_report(client, ana):
    assert client.get("/reports", headers=ana, params={"file": "semana.txt"}).text == "reporte legitimo"


# V-07 Rate limiting
def test_v07_login_throttled_after_failures(client, ana):
    bad = {"email": "ana@fleetsec.example", "password": "incorrecta"}
    assert [client.post("/auth/login", json=bad).status_code for _ in range(6)] == [401] * 5 + [429]
    good = {"email": "ana@fleetsec.example", "password": PASSWORD}
    assert client.post("/auth/login", json=good).status_code == 429


def test_v07_success_clears_the_counter(client, ana):
    bad, good = ({"email": "ana@fleetsec.example", "password": p} for p in ("incorrecta", PASSWORD))
    for body, expected in [(bad, 401)] * 4 + [(good, 200)] + [(bad, 401)] * 4 + [(good, 200)]:
        assert client.post("/auth/login", json=body).status_code == expected


def test_v07_window_expires(monkeypatch):
    limiter, now = RateLimiter(limit=1, window=60), [0.0]
    monkeypatch.setattr("app.security.time.monotonic", lambda: now[0])
    assert (limiter.allow("k"), limiter.allow("k")) == (True, False)
    now[0] = 61
    assert limiter.allow("k")


# V-08 PII en logs
PII = ["ana@fleetsec.example", "1023456789", "1.023.456.789", "3101234567", "+57 310 123 4567", "S3creta-larga"]


@pytest.fixture
def log_output():
    stream, handler = io.StringIO(), None
    handler = logging.StreamHandler(stream)
    handler.setFormatter(RedactingFormatter())
    logger = logging.getLogger("fleetsec")
    old = logger.level
    logger.addHandler(handler)
    logger.setLevel(logging.DEBUG)
    yield stream
    logger.removeHandler(handler)
    logger.setLevel(old)


@pytest.mark.parametrize("level", [logging.DEBUG, logging.INFO, logging.WARNING, logging.ERROR, logging.CRITICAL])
def test_v08_pii_redacted_at_every_level(log_output, level):
    token = jwt.encode(claims(), SECRET, algorithm="HS256")
    try:
        raise ValueError("fallo con ana@fleetsec.example")
    except ValueError:
        logging.getLogger("fleetsec").log(
            level, "conductor %s %s %s %s %s password=%s %s", *PII, token, exc_info=True)
    out = log_output.getvalue()
    assert out and not [p for p in [*PII, token] if p in out]


def test_v08_requests_leave_useful_logs_without_pii(client, ana, log_output):
    client.get("/vehicles", headers=ana, params={"plate": "ABC123"})
    client.post("/auth/login", json={"email": "ana@fleetsec.example", "password": "incorrecta"})
    out = log_output.getvalue()
    assert "GET /vehicles 200" in out and "login fallido" in out
    assert "ana@" not in out and "ABC123" not in out and "incorrecta" not in out


def test_v08_validation_errors_do_not_echo_input(client):
    r = client.post("/auth/register", json={"email": "x", "name": "Ana", "document": "1", "password": "corta"})
    assert r.status_code == 422 and "corta" not in r.text


# V-09 IDOR
def test_v09_foreign_vehicle_looks_missing(client, ana, beto):
    vehicle = add_vehicle(client, ana)
    assert client.get(f"/vehicles/{vehicle}", headers=beto).json() == client.get("/vehicles/999", headers=beto).json()
    assert client.get(f"/vehicles/{vehicle}", headers=beto).status_code == 404
    assert client.get(f"/vehicles/{vehicle}", headers=ana).status_code == 200


# V-10 Credenciales
@pytest.mark.parametrize("value", [None, "", "corta"])
def test_v10_refuses_to_start_without_secret(monkeypatch, value):
    monkeypatch.delenv("JWT_SECRET", raising=False)
    if value is not None:
        monkeypatch.setenv("JWT_SECRET", value)
    with pytest.raises(RuntimeError):
        Settings.from_env()


def test_v10_secret_from_environment(monkeypatch):
    monkeypatch.setenv("JWT_SECRET", SECRET)
    settings = Settings.from_env()
    assert settings.jwt_secret == SECRET and SECRET not in repr(settings)


# Generales
def test_every_route_except_public_requires_auth(client):
    public = {"/health", "/auth/register", "/auth/login"}
    for path, methods in client.app.openapi()["paths"].items():
        for method in methods:
            if path not in public:
                assert client.request(method, path.replace("{vehicle_id}", "1")).status_code == 401, path


def test_body_size_limit(client, ana):
    assert client.post("/telemetry/import", headers=ana, content=b"x" * (1024 * 1024 + 1)).status_code == 413
