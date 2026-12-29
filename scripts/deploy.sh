#!/usr/bin/env bash
# Publica una imagen ya analizada. El servidor la descarga, verifica su hash y vuelve a la anterior si no responde.
set -euo pipefail

gzip -nc "$1" > release.tar.gz
hash=$(sha256sum release.tar.gz | cut -d' ' -f1)
start=$(($(date +%s) * 1000))

aws s3api put-object --bucket "$BUCKET" --key "releases/$hash.tar.gz" --body release.tar.gz > /dev/null
printf %s "$hash" > current
aws s3api put-object --bucket "$BUCKET" --key releases/current --body current > /dev/null
echo "publicada ${hash:0:12}; esperando a que el servidor la ejecute"

for _ in $(seq 40); do
  ok=$(aws logs filter-log-events --log-group-name "$LOG_GROUP" --log-stream-name-prefix "app-${hash:0:12}" \
    --start-time "$start" --filter-pattern '"GET /health 200"' --query 'length(events)' --output text 2>/dev/null || echo 0)
  if [[ "$ok" =~ ^[1-9] ]]; then
    echo "OK ${hash:0:12} responde en /health"
    curl -fsS --retry 6 --retry-delay 10 --retry-all-errors --max-time 15 "$APP_URL/health" && echo " desde internet"
    exit
  fi
  sleep 10
done
echo "FALLO: la version ${hash:0:12} no respondio; el servidor conserva la anterior"
exit 1
