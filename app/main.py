import logging
import sqlite3
import time
from pathlib import Path
from typing import Annotated
from xml.etree.ElementTree import ParseError  # solo la excepcion; el parser es defusedxml

import httpx
import jwt
from defusedxml import DefusedXmlException
from defusedxml import ElementTree as SafeET
from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, RedirectResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field

from .config import Settings
from .db import SCHEMA, connect
from .redaction import configure_logging
from .security import RateLimiter, check_outbound_url, create_token, hash_password, read_token, verify_password

log = logging.getLogger("fleetsec")
MAX_BODY = 1024 * 1024
MAX_FETCH = 1024 * 1024
WEB = Path(__file__).parent / "web"
WEB_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src data:; "
                               "base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    "Referrer-Policy": "no-referrer",
}
router = APIRouter()
bearer = HTTPBearer(auto_error=False)
DUMMY_HASH = hash_password("usuario-inexistente")
Email = Annotated[str, Field(max_length=254, pattern=r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$",
                             examples=["conductor@fleetsec.example"])]
Plate = Annotated[str, Field(pattern=r"^[A-Z]{3}[0-9]{2}[0-9A-Z]$", examples=["ABC123"])]


class StrictModel(BaseModel):
    """V-05: cualquier campo no declarado (role, id...) provoca un 422."""
    model_config = ConfigDict(extra="forbid")


class Register(StrictModel):
    email: Email
    name: str = Field(min_length=1, max_length=100)
    document: str = Field(pattern=r"^[0-9]{6,10}$", examples=["1000000000"])
    password: str = Field(min_length=12, max_length=128, examples=["frase larga de ejemplo"])


class Login(StrictModel):
    email: Email
    password: str = Field(min_length=1, max_length=128)


class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"


class User(BaseModel):
    id: int
    email: str
    name: str
    role: str


class VehicleIn(StrictModel):
    plate: Plate
    model: str = Field(min_length=1, max_length=60)


class Vehicle(BaseModel):
    id: int
    plate: str
    model: str


class FetchIn(StrictModel):
    url: str = Field(max_length=2000, examples=["https://api.proveedor.example/"])


def client_ip(request: Request) -> str:
    # El ultimo valor lo pone el proxy (CloudFront o API Gateway); los anteriores los controla el cliente.
    if request.app.state.settings.trust_proxy and (forwarded := request.headers.get("x-forwarded-for")):
        return forwarded.split(",")[-1].strip()
    return request.client.host if request.client else "desconocida"


def get_db(request: Request):
    with connect(request.app.state.settings.db_path) as conn:
        yield conn


Db = Annotated[sqlite3.Connection, Depends(get_db, scope="function")]


def current_user(request: Request, db: Db, credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]):
    denied = HTTPException(401, "No autenticado", {"WWW-Authenticate": "Bearer"})
    if credentials is None:
        raise denied
    try:
        user_id = read_token(credentials.credentials, request.app.state.settings.jwt_secret)
    except (jwt.PyJWTError, ValueError):
        raise denied from None
    # El rol sale de la base en cada peticion, no del token.
    user = db.execute("SELECT id, email, name, role FROM users WHERE id = ?", (user_id,)).fetchone()
    if user is None:
        raise denied
    return user


CurrentUser = Annotated[dict, Depends(current_user)]


@router.get("/", include_in_schema=False)
def index(request: Request):
    return RedirectResponse(f"{request.app.state.settings.root_path}/lab", 307)


# Nombres fijos: ninguna parte de la ruta del archivo viene del cliente.
@router.get("/lab", include_in_schema=False)
def lab():
    return FileResponse(WEB / "lab.html", headers=WEB_HEADERS)


@router.get("/lab.css", include_in_schema=False)
def lab_css():
    return FileResponse(WEB / "lab.css", headers=WEB_HEADERS)


@router.get("/lab.js", include_in_schema=False)
def lab_js():
    return FileResponse(WEB / "lab.js", media_type="text/javascript", headers=WEB_HEADERS)


@router.get("/health")
def health():
    return {"status": "ok"}


@router.post("/auth/register", status_code=201, response_model=User)
def register(body: Register, request: Request, db: Db):
    if not request.app.state.register_limiter.allow(client_ip(request)):
        raise HTTPException(429, "Demasiados intentos", {"Retry-After": "300"})
    try:
        cursor = db.execute(
            "INSERT INTO users (email, name, document, password_hash) VALUES (?, ?, ?, ?)",
            (body.email.lower(), body.name, body.document, hash_password(body.password)))
    except sqlite3.IntegrityError:
        raise HTTPException(409, "No se pudo completar el registro") from None
    log.info("usuario registrado id=%s", cursor.lastrowid)
    return db.execute("SELECT id, email, name, role FROM users WHERE id = ?", (cursor.lastrowid,)).fetchone()


@router.post("/auth/login", response_model=Token)
def login(body: Login, request: Request, db: Db):
    state, ip, email = request.app.state, client_ip(request), body.email.lower()
    # Por IP y cuenta frena la fuerza bruta; solo por IP, el credential stuffing con muchas cuentas.
    if not state.ip_limiter.allow(ip) or not state.login_limiter.allow(f"{ip}|{email}"):
        log.warning("login bloqueado por limite de intentos ip=%s", ip)
        raise HTTPException(429, "Demasiados intentos", {"Retry-After": "300"})
    user = db.execute("SELECT id, password_hash FROM users WHERE email = ?", (email,)).fetchone()
    # Se verifica siempre un hash para no revelar por tiempo si la cuenta existe.
    valid = verify_password(body.password, user["password_hash"] if user else DUMMY_HASH)
    if not user or not valid:
        log.warning("login fallido ip=%s", ip)
        raise HTTPException(401, "Credenciales invalidas")
    state.login_limiter.reset(f"{ip}|{email}")
    return Token(access_token=create_token(user["id"], state.settings.jwt_secret, state.settings.token_minutes))


@router.get("/users/me", response_model=User)
def me(user: CurrentUser):
    return user


@router.get("/admin/users", response_model=list[User])
def list_users(user: CurrentUser, db: Db):
    if user["role"] != "admin":
        raise HTTPException(403, "Requiere rol administrador")
    return db.execute("SELECT id, email, name, role FROM users ORDER BY id LIMIT 100").fetchall()


@router.post("/vehicles", status_code=201, response_model=Vehicle)
def create_vehicle(body: VehicleIn, user: CurrentUser, db: Db):
    try:
        cursor = db.execute("INSERT INTO vehicles (owner_id, plate, model) VALUES (?, ?, ?)",
                            (user["id"], body.plate, body.model))
    except sqlite3.IntegrityError:
        raise HTTPException(409, "No se pudo registrar el vehiculo") from None
    return {"id": cursor.lastrowid, **body.model_dump()}


@router.get("/vehicles", response_model=list[Vehicle])
def search_vehicles(user: CurrentUser, db: Db, plate: Annotated[str, Query(max_length=60)] = ""):
    """V-01: la placa viaja como parametro, nunca concatenada en la consulta."""
    return db.execute(
        "SELECT id, plate, model FROM vehicles WHERE owner_id = ? AND (? = '' OR plate = ?) ORDER BY id LIMIT 100",
        (user["id"], plate, plate)).fetchall()


@router.get("/vehicles/{vehicle_id}", response_model=Vehicle)
def get_vehicle(vehicle_id: int, user: CurrentUser, db: Db):
    """V-09: el propietario forma parte de la consulta; ajeno e inexistente responden igual."""
    row = db.execute("SELECT id, plate, model FROM vehicles WHERE id = ? AND owner_id = ?",
                     (vehicle_id, user["id"])).fetchone()
    if row is None:
        raise HTTPException(404, "Vehiculo no encontrado")
    return row


async def xml_body(request: Request) -> bytes:
    return await request.body()


@router.post("/telemetry/import", openapi_extra={"requestBody": {"required": True, "content": {"application/xml": {
    "schema": {"type": "string"},
    "example": '<positions><position plate="ABC123" lat="4.65" lon="-74.05"/></positions>'}}}})
def import_telemetry(user: CurrentUser, db: Db, body: Annotated[bytes, Depends(xml_body)]):
    """V-04: defusedxml rechaza DTD y entidades."""
    try:
        root = SafeET.fromstring(body, forbid_dtd=True)
        rows = [(p.attrib["plate"], float(p.attrib["lat"]), float(p.attrib["lon"])) for p in root.iter("position")]
    except (DefusedXmlException, ParseError, KeyError, ValueError):
        raise HTTPException(400, "XML invalido") from None
    if not all(-90 <= lat <= 90 and -180 <= lon <= 180 for _, lat, lon in rows):
        raise HTTPException(400, "Coordenadas invalidas")
    imported = 0
    for plate, lat, lon in rows:
        imported += db.execute(
            "INSERT INTO positions (vehicle_id, lat, lon) SELECT id, ?, ? FROM vehicles WHERE plate = ? AND owner_id = ?",
            (lat, lon, plate, user["id"])).rowcount
    return {"imported": imported}


@router.get("/reports", response_class=PlainTextResponse)
def read_report(request: Request, user: CurrentUser, file: Annotated[str, Query(max_length=100, examples=["resumen-semanal.txt"])]):
    """V-06: se resuelve la ruta real y debe quedar dentro del directorio de reportes."""
    base = request.app.state.settings.reports_dir.resolve()
    try:
        target = (base / file).resolve()
        if not target.is_relative_to(base) or not target.is_file():
            raise ValueError
    except (ValueError, OSError):
        raise HTTPException(404, "Reporte no encontrado") from None
    return target.read_text(encoding="utf-8")


@router.post("/integrations/fetch")
def fetch(body: FetchIn, request: Request, user: CurrentUser):
    try:
        url = check_outbound_url(body.url, request.app.state.settings.fetch_allowed_hosts)
    except ValueError:
        raise HTTPException(400, "URL no permitida") from None
    size = 0
    try:
        # Sin redirecciones: un host autorizado no puede reenviar hacia uno interno.
        with httpx.stream("GET", url, follow_redirects=False, timeout=5, trust_env=False) as response:
            for chunk in response.iter_bytes():
                size += len(chunk)
                if size > MAX_FETCH:
                    raise HTTPException(502, "Respuesta demasiado grande")
            return {"status": response.status_code, "bytes": size}
    except httpx.HTTPError:
        raise HTTPException(502, "El servicio externo no respondio") from None


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    configure_logging()
    app = FastAPI(title="FleetSec API", version="1.0.0", root_path=settings.root_path)
    app.state.settings = settings
    app.state.login_limiter = RateLimiter(limit=5, window=300)
    app.state.ip_limiter = RateLimiter(limit=30, window=300)
    app.state.register_limiter = RateLimiter(limit=20, window=300)

    with connect(settings.db_path) as conn:
        conn.executescript(SCHEMA)
        if settings.admin_email and settings.admin_password:
            conn.execute("INSERT OR IGNORE INTO users (email, name, document, password_hash, role) "
                         "VALUES (?, 'Administrador', '000000', ?, 'admin')",
                         (settings.admin_email.lower(), hash_password(settings.admin_password)))

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError):
        # Por defecto FastAPI devuelve el valor recibido, que puede ser una contrasena.
        return JSONResponse({"detail": [{"loc": e["loc"], "msg": e["msg"], "type": e["type"]} for e in exc.errors()]}, 422)

    @app.middleware("http")
    async def guard(request: Request, call_next):
        start = time.perf_counter()
        length = request.headers.get("content-length")
        if "transfer-encoding" in request.headers:
            response = JSONResponse({"detail": "Se requiere Content-Length"}, 411)
        elif length and (not length.isdigit() or int(length) > MAX_BODY):
            response = JSONResponse({"detail": "Cuerpo demasiado grande"}, 413)
        else:
            response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-store"
        # Se registra la plantilla de la ruta: ni query string ni identificadores.
        route = getattr(request.scope.get("route"), "path", "(sin ruta)")
        log.info("%s %s %s %.0fms", request.method, route, response.status_code, (time.perf_counter() - start) * 1000)
        return response

    app.include_router(router)
    return app
