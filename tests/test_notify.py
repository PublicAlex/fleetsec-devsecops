import subprocess

from scripts import notify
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


def test_espera_el_log_y_avisa_aunque_no_llegue(monkeypatch):
    answers = [subprocess.CalledProcessError(1, "gh", stderr="404"), "BLOQUEA x"]

    def gh(*_):
        answer = answers.pop(0) if answers else subprocess.CalledProcessError(1, "gh", stderr="404")
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(notify, "gh", gh)
    assert notify.job_log("r", 1, wait=0) == "BLOQUEA x"
    assert notify.job_log("r", 1, attempts=2, wait=0) == ""


def test_quita_codigos_de_color_y_de_control():
    assert findings("\x1b[31mBLOQUEA \x1b[1mx\x1b[0m\x07") == ["BLOQUEA x"]
