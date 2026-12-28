"""Convierte un Markdown del repositorio en PDF. Requiere `pip install weasyprint markdown`.

Uso: python scripts/render_pdf.py entrada.md salida.pdf
"""
import sys
from pathlib import Path

import markdown
from weasyprint import CSS, HTML

source, target = map(Path, sys.argv[1:3])
body = markdown.markdown(source.read_text(), extensions=["tables", "fenced_code", "sane_lists", "attr_list", "md_in_html"])
title = source.read_text().splitlines()[0].lstrip("# ")
html = f'<html lang="es"><head><title>{title}</title></head><body>{body}</body></html>'
document = HTML(string=html, base_url=str(source.parent)).render(stylesheets=[CSS(Path(__file__).parent.parent / "docs" / "informe.css")])
document.write_pdf(target)
print(f"{target}: {len(document.pages)} paginas")
