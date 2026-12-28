import importlib.util
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location("break_glass", Path(__file__).parent.parent / "scripts" / "break_glass.py")
bg = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bg)
OWNERS = bg.owners("# @comentario\n* @Uno @Dos\n")


def review(user, state="APPROVED", sha="abc"):
    return {"user": {"login": user}, "state": state, "commit_id": sha}


def check(author="bot", labels=("break-glass",), reviews=(), files=("docs/break-glass/7.md",), issues=("[CRITICAL] Break-glass 7",)):
    pr = {"state": "open", "base": {"ref": "main"}, "head": {"sha": "abc"}, "user": {"login": author},
          "labels": [{"name": n} for n in labels]}
    return bg.evaluate(pr, reviews, [{"filename": f, "status": "added"} for f in files], [{"title": t} for t in issues], OWNERS, "abc")[0]


BOTH = (review("Uno"), review("Dos"))


def test_two_owners_authorize():
    assert check(reviews=BOTH) == []


@pytest.mark.parametrize("case", [
    {"reviews": (review("Uno"),)},
    {"reviews": (review("Uno"), review("Uno"))},
    {"reviews": (review("Uno"), review("externo"))},
    {"reviews": (review("Uno"), review("Dos", sha="viejo"))},
    {"reviews": (*BOTH, review("Dos", "CHANGES_REQUESTED"))},
    {"reviews": BOTH, "author": "Dos"},
    {"reviews": BOTH, "labels": ()},
    {"reviews": BOTH, "files": ("app/main.py",)},
    {"reviews": BOTH, "issues": ()},
    {"reviews": BOTH, "issues": ("[CRITICAL] Break-glass 8",)},
], ids=["una", "repetida", "externo", "commit-viejo", "retirada", "autor", "sin-label", "sin-registro", "sin-issue", "otro-issue"])
def test_rejected(case):
    assert check(**case)
