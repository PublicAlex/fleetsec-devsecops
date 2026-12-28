import importlib.util
import json
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location("gates", Path(__file__).parent.parent / "scripts" / "gates.py")
gates = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gates)


@pytest.fixture
def write(tmp_path):
    def _write(name, content):
        path = tmp_path / name
        path.write_text(content if isinstance(content, str) else json.dumps(content))
        return str(path)
    return _write


@pytest.mark.parametrize("package,score,blocked", [
    ("PyJWT", 8.0, True), ("PyJWT", 7.9, False), ("starlette", 8.9, False), ("starlette", 9.0, True)])
def test_sca_thresholds(write, package, score, blocked):
    vuln = {"VulnerabilityID": "CVE-X", "PkgName": package, "Severity": "HIGH", "CVSS": {"nvd": {"V3Score": score}}}
    report = write("r.json", {"Results": [{"Vulnerabilities": [vuln]}]})
    assert bool(gates.sca(report, write("requirements.in", "pyjwt\nfastapi\n"))) is blocked


def test_sca_empty_report_blocks(write):
    assert gates.sca(write("r.json", {}), write("requirements.in", "pyjwt\n"))


@pytest.mark.parametrize("severity,blocked", [("ERROR", True), ("CRITICAL", True), ("HIGH", True), ("WARNING", False)])
def test_semgrep_severity(write, severity, blocked):
    result = {"check_id": "x", "path": "a.py", "start": {"line": 1}, "extra": {"severity": severity}}
    report = write("r.json", {"errors": [], "results": [result], "paths": {"scanned": ["a.py"]}})
    assert bool(gates.semgrep(report)) is blocked


@pytest.mark.parametrize("line,ok", [
    ("x()  # nosemgrep", False), ("x()  # nosemgrep: regla", False), ("#checkov:skip=CKV_AWS_1:porque si", False),
    ("x()  # nosemgrep: regla - Falso positivo revisado (2026-12-28, PublicAlex)", True),
    ("#checkov:skip=CKV_AWS_1:Demo temporal sin datos (2026-12-28, PublicAlex)", True)])
def test_suppressions_need_reason_date_and_owner(line, ok):
    assert (gates.undocumented("a", line) == []) is ok


@pytest.mark.parametrize("image,ok", [
    ("python", False), ("python:latest", False), ("python:3.13.1-slim", False),
    ("python:latest@sha256:" + "a" * 64, False), ("python:3.13.1-slim@sha256:" + "a" * 64, True)])
def test_base_image_is_pinned(write, image, ok):
    assert (gates.base_image(write("Dockerfile", f"FROM {image}\n")) == []) is ok


@pytest.mark.parametrize("risk,blocked", [("3", True), ("2", False)])
def test_zap_blocks_high_only(write, risk, blocked):
    alert = {"alert": "x", "cweid": "89", "count": "1", "riskcode": risk}
    assert bool(gates.zap(write("z.json", {"site": [{"alerts": [alert]}]}))) is blocked


def test_coverage_ignores_unauthenticated_hits(write):
    api = write("o.json", {"paths": {"/a": {"get": {"security": [{}]}}, "/b": {"get": {"security": [{}]}}}})
    entry = '{{"message": "GET {} {} 1ms"}}\n'.format
    assert gates.coverage(api, write("l1", entry("/a", 200) + entry("/b", 401)))
    assert not gates.coverage(api, write("l2", entry("/a", 200) + entry("/b", 404)))


def test_jobs_blocks_failed_skipped_and_cancelled():
    raw = {n: {"result": n} for n in ("success", "failure", "skipped", "cancelled")}
    assert len(gates.jobs(json.dumps(raw))) == 3
