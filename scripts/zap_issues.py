"""Crea un Issue con label security/medium por cada hallazgo MEDIUM de ZAP, sin duplicar los abiertos."""
import json
import subprocess
import sys
from pathlib import Path

LABEL = "security/medium"


def gh(*args):
    return subprocess.run(["gh", *args], capture_output=True, text=True, check=True).stdout


def main(report):
    found = {a["alert"]: a for s in json.loads(Path(report).read_text(encoding="utf-8"))["site"]
             for a in s["alerts"] if a["riskcode"] == "2"}
    print(f"hallazgos MEDIUM: {len(found)}")
    if not found:
        return
    gh("label", "create", LABEL, "--color", "FBCA04", "--force")
    existing = {i["title"] for i in json.loads(gh("issue", "list", "--label", LABEL, "--state", "open", "--limit", "200", "--json", "title"))}
    for name, alert in found.items():
        title = f"[ZAP] {name}"
        if title in existing:
            continue
        urls = "\n".join(f"- `{i['method']} {i['uri']}`" for i in alert["instances"][:10])
        print(gh("issue", "create", "--title", title, "--label", LABEL, "--body",
                 f"CWE-{alert['cweid']}, {alert['count']} casos.\n\n{urls}\n\nDetalle en el artefacto `dast` del pipeline.").strip())


if __name__ == "__main__":
    main(sys.argv[1])
