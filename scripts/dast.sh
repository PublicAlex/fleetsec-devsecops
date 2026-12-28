#!/usr/bin/env bash
# Levanta un staging efimero, inicia sesion y ejecuta ZAP autenticado. Uso: scripts/dast.sh <imagen> <salida>
set -euo pipefail
IMAGE=$1; mkdir -p "$2"; OUT=$(cd "$2" && pwd); ROOT=$(cd "$(dirname "$0")/.." && pwd)
ZAP=zaproxy/zap-stable@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c
NET=fleetsec-dast-$$; APP=fleetsec-staging-$$
cleanup() { docker logs "$APP" > "$OUT/app.log" 2>&1 || true; docker rm -f "$APP" >/dev/null 2>&1 || true; docker network rm "$NET" >/dev/null 2>&1 || true; }
trap cleanup EXIT
chmod 777 "$OUT"

# Credenciales de un solo uso: nacen y mueren con el staging.
export JWT_SECRET ADMIN_PASSWORD ADMIN_EMAIL=dast@fleetsec.example
JWT_SECRET=$(openssl rand -hex 32); ADMIN_PASSWORD=$(openssl rand -hex 16)
# Red interna: el escaneo no puede salir a internet.
docker network create --internal "$NET" >/dev/null
docker run -d --name "$APP" --network "$NET" --network-alias staging -e JWT_SECRET -e ADMIN_EMAIL -e ADMIN_PASSWORD \
  --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges "$IMAGE" >/dev/null
for _ in $(seq 1 30); do [ "$(docker inspect -f '{{.State.Running}}' "$APP")" = true ] && docker exec "$APP" python -c \
  "import urllib.request as u; u.urlopen('http://127.0.0.1:8000/health', timeout=1)" 2>/dev/null && break; sleep 1; done

TOKEN=$(docker exec -e ADMIN_EMAIL -e ADMIN_PASSWORD "$APP" python -c "
import json, os, urllib.request as u
body = json.dumps({'email': os.environ['ADMIN_EMAIL'], 'password': os.environ['ADMIN_PASSWORD']}).encode()
print(json.load(u.urlopen(u.Request('http://127.0.0.1:8000/auth/login', body, {'Content-Type': 'application/json'})))['access_token'])")
[ "${GITHUB_ACTIONS:-}" = true ] && echo "::add-mask::$TOKEN"
docker exec "$APP" python -c "import urllib.request as u; print(u.urlopen('http://127.0.0.1:8000/openapi.json').read().decode())" > "$OUT/openapi.json"

export ZAP_AUTH_HEADER_VALUE="Bearer $TOKEN"
docker run --rm --network "$NET" -e ZAP_AUTH_HEADER_VALUE -v "$ROOT/zap/plan.yaml:/zap/wrk/plan.yaml:ro" -v "$OUT:/zap/wrk/out" \
  "$ZAP" zap.sh -cmd -silent -autorun /zap/wrk/plan.yaml 2>&1 | tee "$OUT/zap.log" || true
# ZAP termina con error porque su importador no genera cuerpos XML (los envia requestor). Solo se tolera ese aviso.
if grep -E "^Job .* error: " "$OUT/zap.log" | grep -qv "content type application/xml is not supported"; then echo "ZAP reporto errores"; exit 1; fi
grep -q "Job activeScan finished" "$OUT/zap.log" && [ -s "$OUT/zap.json" ] || { echo "El escaneo activo no termino"; exit 1; }
