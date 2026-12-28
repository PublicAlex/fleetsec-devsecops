from scripts.notify import body, findings


def test_extrae_solo_hallazgos_sin_repetir():
    log = "\n".join(["2026-12-28T00:00:00Z instalando", "2026-12-28T00:00:01Z BLOQUEA HIGH sql app/x.py:3",
                     "2026-12-28T00:00:02Z BLOQUEA HIGH sql app/x.py:3", 'Check: CKV_AWS_24: "Ensure no 0.0.0.0/0"'])
    assert findings(log) == ["BLOQUEA HIGH sql app/x.py:3", 'Check: CKV_AWS_24: "Ensure no 0.0.0.0/0"']


def test_un_log_no_puede_salir_del_bloque_de_codigo():
    assert "`" not in findings("BLOQUEA ``` texto inyectado")[0]


def test_aviso_incluye_etapa_y_enlace():
    text = body("dev", "abc1234", "alguien", "https://example.test/run", {"sast": ["BLOQUEA x"], "tests": []})
    assert "### sast" in text and "BLOQUEA x" in text and "ver el log" in text and "https://example.test/run" in text
