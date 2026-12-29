"""Puente entre API Gateway y el servidor privado. El destino es fijo: el cliente no puede elegirlo."""
import base64
import http.client
import os
from urllib.parse import quote, urlencode

# Cabeceras de conexion y de origen: las pone este puente, nunca el cliente.
DROP = {"connection", "keep-alive", "te", "trailer", "upgrade", "transfer-encoding", "content-length", "host",
        "accept-encoding", "forwarded", "x-real-ip"}


def forwardable(name):
    return name.lower() not in DROP and not name.lower().startswith(("x-forwarded-", "x-amz"))


def handler(event, _context):
    path = quote(event["path"], safe="/:@!$&'()*+,;=~")
    if query := event.get("multiValueQueryStringParameters"):
        path += "?" + urlencode(query, doseq=True)
    body = event.get("body")
    if body is not None:
        body = base64.b64decode(body) if event.get("isBase64Encoded") else body.encode()
    headers = {k: ", ".join(v) for k, v in (event.get("multiValueHeaders") or {}).items() if forwardable(k)}
    headers["X-Forwarded-For"] = event["requestContext"]["identity"]["sourceIp"]

    conn = http.client.HTTPConnection(os.environ["TARGET_HOST"], int(os.environ["TARGET_PORT"]), timeout=12)
    try:
        conn.request(event["httpMethod"], path, body=body, headers=headers)
        response = conn.getresponse()
        text = response.read().decode("utf-8", "replace")
    except (OSError, http.client.HTTPException, ValueError) as error:
        print(f"servidor no disponible: {type(error).__name__}")
        return {"statusCode": 502, "headers": {"Content-Type": "application/json"}, "body": '{"detail":"Servicio no disponible"}'}
    finally:
        conn.close()
    kept = {}
    for name, value in response.getheaders():
        if name.lower() not in DROP:
            kept.setdefault(name, []).append(value)
    return {"statusCode": response.status, "multiValueHeaders": kept, "body": text}
