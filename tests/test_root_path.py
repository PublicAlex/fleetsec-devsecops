from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app


def test_docs_detras_de_un_proxy_con_prefijo(tmp_path, caplog):
    settings = Settings(jwt_secret="x" * 40, db_path=str(tmp_path / "t.db"), root_path="/demo")
    with TestClient(create_app(settings), follow_redirects=False) as c:
        assert c.get("/").headers["location"] == "/demo/docs"
        assert "'/demo/openapi.json'" in c.get("/docs").text
        assert c.get("/openapi.json").json()["servers"] == [{"url": "/demo"}]
        assert c.get("/vehicles").status_code == 401
        with caplog.at_level("INFO", logger="fleetsec"):
            c.get("/health")
        assert "GET /health 200" in caplog.text  # deploy.sh busca este texto
