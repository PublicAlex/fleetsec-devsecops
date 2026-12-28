"""Contrasenas, tokens, limite de intentos y validacion de URL salientes."""
import hashlib
import hmac
import ipaddress
import os
import socket
import threading
import time
from collections import OrderedDict
from urllib.parse import urlsplit

import jwt

ALGORITHM = "HS256"
ISSUER = "fleetsec"
_SCRYPT = {"n": 2**15, "r": 8, "p": 3, "maxmem": 64 * 1024 * 1024}


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    return f"{salt.hex()}${hashlib.scrypt(password.encode(), salt=salt, **_SCRYPT).hex()}"


def verify_password(password: str, stored: str) -> bool:
    salt, digest = stored.split("$")
    candidate = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), **_SCRYPT)
    return hmac.compare_digest(candidate.hex(), digest)


def create_token(user_id: int, secret: str, minutes: int) -> str:
    now = int(time.time())
    claims = {"sub": str(user_id), "iss": ISSUER, "aud": ISSUER, "iat": now, "exp": now + minutes * 60}
    return jwt.encode(claims, secret, algorithm=ALGORITHM)


def read_token(token: str, secret: str) -> int:
    """V-02: el algoritmo lo fija el servidor; nunca se toma de la cabecera del token."""
    claims = jwt.decode(token, secret, algorithms=[ALGORITHM], issuer=ISSUER, audience=ISSUER,
                        options={"require": ["exp", "iat", "sub", "iss", "aud"]})
    return int(claims["sub"])


class RateLimiter:
    """V-07: ventana deslizante en memoria. Vale para un solo proceso; con replicas hace falta Redis."""

    def __init__(self, limit: int, window: int, max_keys: int = 10_000):
        self.limit, self.window, self.max_keys = limit, window, max_keys
        self._hits: OrderedDict[str, list[float]] = OrderedDict()
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            hits = [t for t in self._hits.pop(key, []) if now - t < self.window]
            allowed = len(hits) < self.limit
            if allowed:
                hits.append(now)
            self._hits[key] = hits
            while len(self._hits) > self.max_keys:
                self._hits.popitem(last=False)
            return allowed

    def reset(self, key: str):
        with self._lock:
            self._hits.pop(key, None)


def check_outbound_url(url: str, allowed_hosts: frozenset[str]) -> str:
    """V-03: solo HTTPS a hosts autorizados que resuelvan a direcciones publicas."""
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.username or parts.password or parts.port not in (None, 443):
        raise ValueError("URL no permitida")
    host = (parts.hostname or "").lower()
    if host not in allowed_hosts:
        raise ValueError("URL no permitida")
    try:
        addresses = {info[4][0] for info in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)}
    except OSError as exc:
        raise ValueError("URL no permitida") from exc
    if not addresses or not all(ipaddress.ip_address(a).is_global for a in addresses):
        raise ValueError("URL no permitida")
    return url
