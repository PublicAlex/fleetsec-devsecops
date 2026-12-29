"""Configuracion por variables de entorno. La app no arranca sin un secreto valido."""
import os
from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    jwt_secret: str = field(repr=False)
    db_path: str = "/tmp/fleetsec.db"  # tmpfs del contenedor
    reports_dir: Path = Path(__file__).parent / "reports"
    fetch_allowed_hosts: frozenset[str] = frozenset()
    trust_proxy: bool = False
    root_path: str = ""  # prefijo publico que agrega el proxy, por ejemplo /demo
    token_minutes: int = 30
    admin_email: str | None = None
    admin_password: str | None = field(default=None, repr=False)

    def __post_init__(self):
        if len(self.jwt_secret) < 32:
            raise RuntimeError("JWT_SECRET es obligatorio y debe tener al menos 32 caracteres")

    @classmethod
    def from_env(cls):
        hosts = os.getenv("FETCH_ALLOWED_HOSTS", "")
        return cls(
            jwt_secret=os.getenv("JWT_SECRET", ""),
            db_path=os.getenv("DB_PATH", cls.db_path),
            fetch_allowed_hosts=frozenset(h.strip().lower() for h in hosts.split(",") if h.strip()),
            trust_proxy=os.getenv("TRUST_PROXY") == "1",
            root_path=os.getenv("ROOT_PATH", ""),
            admin_email=os.getenv("ADMIN_EMAIL"),
            admin_password=os.getenv("ADMIN_PASSWORD"),
        )
