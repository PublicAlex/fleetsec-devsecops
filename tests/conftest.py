import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app

SECRET = "solo-para-pruebas-" + "x" * 32
PASSWORD = "clave-de-prueba-123"


@pytest.fixture
def client(tmp_path):
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "semana.txt").write_text("reporte legitimo")
    (tmp_path / "privado.txt").write_text("fuera del directorio")
    settings = Settings(jwt_secret=SECRET, db_path=str(tmp_path / "test.db"), reports_dir=reports,
                        fetch_allowed_hosts=frozenset({"api.proveedor.example"}),
                        admin_email="admin@fleetsec.example", admin_password=PASSWORD)
    with TestClient(create_app(settings)) as c:
        yield c


@pytest.fixture
def login(client):
    def _login(email, register=True):
        if register:
            r = client.post("/auth/register", json={"email": email, "name": "Ana", "document": "1023456789", "password": PASSWORD})
            assert r.status_code == 201, r.text
        r = client.post("/auth/login", json={"email": email, "password": PASSWORD})
        assert r.status_code == 200, r.text
        return {"Authorization": f"Bearer {r.json()['access_token']}"}
    return _login


@pytest.fixture
def ana(login):
    return login("ana@fleetsec.example")


@pytest.fixture
def beto(login):
    return login("beto@fleetsec.example")
