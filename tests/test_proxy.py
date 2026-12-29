import importlib.util
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location("proxy", Path(__file__).parents[1] / "terraform/demo/proxy.py")
proxy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(proxy)


@pytest.fixture
def server(monkeypatch):
    class Echo(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
            out = json.dumps({"path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()}, "body": body}).encode()
            self.send_response(201)
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)
        do_GET = do_POST

        def log_message(self, *_):
            pass

    httpd = HTTPServer(("127.0.0.1", 0), Echo)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    monkeypatch.setenv("TARGET_HOST", "127.0.0.1")
    monkeypatch.setenv("TARGET_PORT", str(httpd.server_port))
    yield httpd
    httpd.shutdown()
    httpd.server_close()


def event(**extra):
    return {"httpMethod": "POST", "path": "/auth/login", "multiValueHeaders": {}, "body": None,
            "requestContext": {"identity": {"sourceIp": "203.0.113.7"}}, **extra}


def test_reenvia_ruta_consulta_cuerpo_y_estado(server):
    r = proxy.handler(event(path="/reports/a b", body='{"a":"ñ"}', multiValueQueryStringParameters={"file": ["x&y=1", "z"]}), None)
    seen = json.loads(r["body"])
    assert r["statusCode"] == 201
    assert seen["path"] == "/reports/a%20b?file=x%26y%3D1&file=z"
    assert seen["body"] == '{"a":"ñ"}'


def test_el_cliente_no_puede_falsificar_su_ip_ni_el_destino(server):
    r = proxy.handler(event(multiValueHeaders={"x-forwarded-for": ["1.1.1.1"], "Host": ["otro.example"],
                                               "Transfer-Encoding": ["chunked"], "Authorization": ["Bearer t"]}), None)
    headers = json.loads(r["body"])["headers"]
    assert headers["x-forwarded-for"] == "203.0.113.7"
    assert headers["host"].startswith("127.0.0.1")
    assert "transfer-encoding" not in headers and headers["authorization"] == "Bearer t"


def test_servidor_caido_responde_502_sin_detalles(monkeypatch):
    monkeypatch.setenv("TARGET_HOST", "127.0.0.1")
    monkeypatch.setenv("TARGET_PORT", "1")
    assert proxy.handler(event(), None) == {"statusCode": 502, "headers": {"Content-Type": "application/json"},
                                            "body": '{"detail":"Servicio no disponible"}'}


def test_salto_de_linea_en_cabecera_no_se_reenvia(server):
    assert proxy.handler(event(multiValueHeaders={"X-A": ["1\r\nX-B: 2"]}), None)["statusCode"] == 502
