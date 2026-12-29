import re

import pytest


@pytest.mark.parametrize("path, kind", [("/lab", "text/html"), ("/lab.css", "text/css"), ("/lab.js", "text/javascript")])
def test_pagina_con_csp_estricta(client, path, kind):
    r = client.get(path)
    assert r.status_code == 200 and r.headers["content-type"].startswith(kind)
    csp = r.headers["content-security-policy"]
    assert "default-src 'none'" in csp and "frame-ancestors 'none'" in csp and "unsafe" not in csp


def test_pagina_compatible_con_su_csp_y_con_el_prefijo(client):
    html = client.get("/lab").text
    assert not re.search(r"<script(?![^>]*\bsrc=)|<style|\son\w+=|\sstyle=", html)
    # Rutas relativas: con una barra inicial se perderia el prefijo /demo.
    assert not re.search(r'(?:src|href)="(?:/|http)', html)


def test_no_interpreta_respuestas_como_html(client):
    assert not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(", client.get("/lab.js").text)


def test_no_aparece_en_la_api(client):
    assert not [p for p in client.get("/openapi.json").json()["paths"] if p.startswith("/lab")]
