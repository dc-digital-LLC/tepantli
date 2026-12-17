"""Los mismos nombres en todas partes: el glosario es la fuente de verdad (datos/terminos.json)."""
from __future__ import annotations

import ast
import json
import pathlib
import re
import subprocess
import sys
from html.parser import HTMLParser

import pytest

from _entorno import entorno_minimo

ESCANER = pathlib.Path(__file__).resolve().parents[1]
RAIZ = ESCANER.parent
PAGINA = RAIZ / "pagina"
DATOS = json.loads((RAIZ / "datos" / "terminos.json").read_text(encoding="utf-8"))
EQ = DATOS["equivalencias"]
EXENTOS_PY = {"asistente/entender.py"}


class _Texto(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.partes, self.saltar = [], 0

    def handle_starttag(self, tag, attrs):
        if tag in ("code", "pre", "kbd", "style", "script", "title"):
            self.saltar += 1

    def handle_endtag(self, tag):
        if tag in ("code", "pre", "kbd", "style", "script", "title") and self.saltar:
            self.saltar -= 1

    def handle_data(self, d):
        if not self.saltar:
            self.partes.append(d)


def texto_visible(ruta: pathlib.Path) -> str:
    t = ruta.read_text(encoding="utf-8")
    if ruta.suffix == ".html":
        p = _Texto()
        p.feed(t)
        return " ".join(p.partes)
    return re.sub(r"```.*?```|`[^`\n]*`", " ", t, flags=re.S)


def _palabra(w: str) -> re.Pattern:
    return re.compile(r"(?<![\w-])" + re.escape(w) + r"(?![\w-])", re.I)


def _quita_citas(t: str) -> str:
    for f in DATOS["citas_permitidas"]["frases"]:
        t = t.replace(f, " ")
    return t


def evitar(t: str, lang: str | None) -> list[str]:
    """Variantes prohibidas (y, si se sabe el idioma, nombres del idioma contrario)."""
    t = _quita_citas(t)
    mal = []
    for e in EQ:
        prohibidas = e["es_evitar"] + e["en_evitar"]
        for w in prohibidas:
            if lang is None and w in e["es_evitar"] and w in {x["en"] for x in EQ}:
                continue   # palabra inglesa válida en un documento con los dos idiomas
            if lang == "es" and w in e["en_evitar"] and w not in e["es_evitar"]:
                continue
            if lang == "en" and w in e["es_evitar"] and w not in e["en_evitar"]:
                continue
            if _palabra(w).search(t):
                mal.append(f"'{w}' en lugar de '{e['es'] if w in e['es_evitar'] else e['en']}'")
        if lang == "es" and e["en"] != e["es"] and e["en"] not in DATOS["solo_con_otro_idioma"]["excepciones_es"] and _palabra(e["en"]).search(t):
            mal.append(f"'{e['en']}' (inglés) en texto en español; usar '{e['es']}'")
        if lang == "en" and e["es"] != e["en"] and e["es"] not in DATOS["solo_con_otro_idioma"]["excepciones_en"] and _palabra(e["es"]).search(t):
            mal.append(f"'{e['es']}' (español) en texto en inglés; usar '{e['en']}'")
    return mal


# ------------------------------------------------------------------ los datos
def test_datos_bien_formados_y_nombres_canonicos_en_el_glosario():
    es = texto_visible(PAGINA / "glosario.html").lower()
    en = texto_visible(PAGINA / "en" / "glossary.html").lower()
    assert len(EQ) >= 6
    for e in EQ:
        assert {"concepto", "es", "en", "es_evitar", "en_evitar"} <= set(e)
        assert e["es"] not in e["es_evitar"] and e["en"] not in e["en_evitar"]
    # el glosario usa los nombres canónicos del concepto (fuente de verdad)
    for clave_es, clave_en in (("semáforo", "traffic light"), ("hallazgo", "finding"), ("llave", "key"), ("escáner", "scanner")):
        assert any(e["es"] == clave_es and e["en"] == clave_en for e in EQ)
        assert clave_es in es and clave_en in en


def test_el_glosario_cumple_sus_propias_reglas():
    assert evitar(texto_visible(PAGINA / "glosario.html"), "es") == []
    assert evitar(texto_visible(PAGINA / "en" / "glossary.html"), "en") == []


# ------------------------------------------------------------------ páginas, README y documentos
PAGINAS = sorted(PAGINA.rglob("*.html"))


@pytest.mark.parametrize("ruta", PAGINAS, ids=lambda r: str(r.relative_to(PAGINA)))
def test_paginas_usan_los_mismos_nombres(ruta):
    lang = "en" if ruta.parent.name == "en" else "es"
    assert evitar(texto_visible(ruta), lang) == []


@pytest.mark.parametrize("ruta", [RAIZ / "README.md", RAIZ / "PRIVACIDAD.md", RAIZ / "CHANGELOG.md", ESCANER / "COMANDOS.md",
                                  PAGINA / "notas-0.1.md", PAGINA / "en" / "release-notes-0.1.md", PAGINA / "LEEME.md"],
                         ids=lambda r: r.name)
def test_documentos_usan_los_mismos_nombres(ruta):
    if not ruta.is_file():
        pytest.skip("no existe")
    lang = "en" if ruta.parent.name == "en" else None   # README y CHANGELOG mezclan los dos idiomas
    assert evitar(texto_visible(ruta), lang) == []


# ------------------------------------------------------------------ mensajes del CLI (literales del código)
def _literales(ruta: pathlib.Path):
    arbol = ast.parse(ruta.read_text(encoding="utf-8"))
    docs = set()
    for n in ast.walk(arbol):
        if isinstance(n, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and n.body \
                and isinstance(n.body[0], ast.Expr) and isinstance(n.body[0].value, ast.Constant):
            docs.add(id(n.body[0].value))
    for n in ast.walk(arbol):
        if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docs and " " in n.value.strip():
            yield n.lineno, n.value


def test_mensajes_del_cli_usan_los_mismos_nombres():
    fallas = []
    for ruta in sorted((ESCANER / "tepantli").rglob("*.py")):
        rel = ruta.relative_to(ESCANER / "tepantli").as_posix()
        if rel in EXENTOS_PY:
            continue
        for linea, valor in _literales(ruta):
            if "<style" in valor or "{" in valor and ";" in valor and ":" in valor and "var(" in valor:
                continue   # CSS incrustado
            texto = re.sub(r"<[^>]*>", " ", re.sub(r"`[^`\n]*`", " ", valor))
            for m in evitar(texto, None):
                fallas.append(f"{rel}:{linea}: {m}")
    assert fallas == []


# ------------------------------------------------------------------ reportes del dueño ES/EN
def _pqc(*args, cwd):
    return subprocess.run([sys.executable, "-m", "tepantli", *map(str, args)], capture_output=True, text=True, encoding="utf-8", cwd=ESCANER,
                          env=entorno_minimo(PYTHONPATH=str(ESCANER), PATH="/usr/bin:/bin", HOME=str(cwd)))


@pytest.fixture(scope="module")
def reportes(tmp_path_factory):
    d = tmp_path_factory.mktemp("terminos")
    proy = d / "proy"
    proy.mkdir()
    (proy / "a.py").write_text("from Crypto.PublicKey import RSA\nk = RSA.generate(2048)\nimport hashlib\nhashlib.md5(b'x')\n")
    (proy / "nginx.conf").write_text("ssl_protocols TLSv1 TLSv1.1;\n")
    out = d / "out"
    out.mkdir()
    _pqc("codigo", proy, "--json", out / "r.json", cwd=d)
    r = out / "r.json"
    assert r.is_file()
    for i in ("es", "en"):
        _pqc("panel", "--carpeta", proy, "--salida", out / f"panel-{i}.html", "--idioma", i, cwd=d)
        _pqc("junta", "--resultados", r, "--salida", out / f"junta-{i}.html", "--idioma", i, cwd=d)
        _pqc("guia-proveedores", "--resultados", r, "--idioma", i, "--html", out / f"guia-{i}.html", "--md", out / f"guia-{i}.md", cwd=d)
        _pqc("resumen", r, "--html", out / f"resumen-{i}.html", "--md", out / f"resumen-{i}.md", "--idioma", i, cwd=d)
        _pqc("avance", "--idioma", i, "--salida", out / f"avance-{i}.html", cwd=d)
        _pqc("app", "--resultados", r, "--salida", out / f"app-{i}", "--idioma", i, cwd=d)
    lista = []
    for f in sorted(out.rglob("*")):
        rel = f.relative_to(out).as_posix()
        if f.suffix not in (".html", ".md") or "/eua/" in rel or "reporte-tecnico" in rel:
            continue   # reporte técnico y EUA citan fuentes oficiales con sus palabras
        lista.append((rel, f, "en" if rel.endswith("-en.html") or rel.endswith("-en.md") or rel.startswith("app-en/") else "es"))
    return lista


def test_reportes_del_dueno_usan_los_mismos_nombres(reportes):
    nombres = {r[0] for r in reportes}
    for esperado in ("panel-es.html", "panel-en.html", "junta-es.html", "resumen-en.html", "guia-es.html", "app-es/index.html", "app-en/index.html"):
        assert esperado in nombres, nombres
    fallas = {}
    for rel, f, lang in reportes:
        m = evitar(texto_visible(f), lang)
        if m:
            fallas[rel] = m
    assert fallas == {}


# ------------------------------------------------------------------ la prueba detecta lo que debe
def test_evitar_detecta_variantes_y_respeta_citas_tecnicas():
    assert evitar("La clave privada del servidor", "es")
    assert evitar("El semaforo está en rojo", "es")
    assert evitar("Hay tres detecciones nuevas", "es")
    assert evitar("The stoplight is red", "en")
    assert evitar("Un finding nuevo", "es") and evitar("A new hallazgo", "en")
    assert evitar(re.sub(r"`[^`]*`", " ", "Usa el campo `clave` del JSON"), "es") == []
    assert evitar("La llave privada y el semáforo", "es") == []
    assert evitar("The private key and the traffic light", "en") == []
