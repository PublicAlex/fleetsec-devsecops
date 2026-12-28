# Casos de prueba de las reglas propias: semgrep scan --test semgrep
import jwt


def sql(db, value):
    # ruleid: fleetsec-sql-dinamico
    db.execute(f"SELECT id FROM vehicles WHERE plate = '{value}'")
    # ruleid: fleetsec-sql-dinamico
    db.execute("SELECT id FROM vehicles WHERE plate = " + value)
    # ok: fleetsec-sql-dinamico
    db.execute("SELECT id FROM vehicles WHERE plate = ?", (value,))


def token(value, key):
    # ruleid: fleetsec-jwt-algoritmo-no-fijado
    jwt.decode(value, key)
    # ruleid: fleetsec-jwt-algoritmo-no-fijado
    jwt.decode(value, key, algorithms=["HS256", "none"])
    # ok: fleetsec-jwt-algoritmo-no-fijado
    jwt.decode(value, key, algorithms=["HS256"])


def logs(log, user):
    # ruleid: fleetsec-pii-en-log
    log.info("login %s", user.email)
    # ruleid: fleetsec-pii-en-log
    log.warning("login %s", user["document"])
    # ok: fleetsec-pii-en-log
    log.info("login id=%s", user.id)
