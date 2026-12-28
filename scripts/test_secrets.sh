#!/usr/bin/env bash
# Comprueba que Gitleaks detecta los tres tipos exigidos. Los valores se generan al vuelo y son ficticios.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd); DIR=$(mktemp -d); trap 'rm -rf "$DIR"' EXIT
ROOT="$ROOT" DIR="$DIR" python3 - <<'PY'
import base64, hashlib, hmac, json, os, pathlib, secrets
d = pathlib.Path(os.environ["DIR"])
b = lambda x: base64.urlsafe_b64encode(x).rstrip(b"=").decode()
head = b(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()) + "." + b(json.dumps({"sub": "1", "name": secrets.token_hex(8)}).encode())
(d / "aws.py").write_text('key = "AKIA' + "".join(secrets.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") for _ in range(16)) + '"\n')
(d / "jwt.py").write_text(f'token = "{head}.{b(hmac.new(secrets.token_bytes(32), head.encode(), hashlib.sha256).digest())}"\n')
(d / "db.py").write_text(f'url = "postgresql://app:{secrets.token_hex(10)}@db.example/fleetsec"\n')
PY
for f in aws jwt db; do
  mkdir "$DIR/$f"; mv "$DIR/$f.py" "$DIR/$f/"
  if docker run --rm -v "$DIR/$f:/scan:ro" -v "$ROOT/.gitleaks.toml:/c.toml:ro" ghcr.io/gitleaks/gitleaks@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f dir /scan -c /c.toml --redact --no-banner >/dev/null 2>&1
  then echo "FALLO: no detecta $f"; exit 1; else echo "detecta $f"; fi
done
