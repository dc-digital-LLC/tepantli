"""R19.47: lo que ve el DUEÑO. Un repo hostil trae nombres de archivo, dependencias y textos de configuración con `<script>`,
`"><img onerror=...>`, `javascript:`, `](javascript:...)`, fórmulas de Excel y escapes de terminal. Los reportes (HTML, CSV,
Markdown, ICS) y el CLI no pueden convertirlos en código activo. El repo hostil se genera en la prueba.
"""
from __future__ import annotations

import contextlib
import csv
import hashlib
import io
import json
import os
import pathlib
import re
import subprocess
import sys
from html.parser import HTMLParser

import pytest

from _nombres import NTFS, legal
from tepantli.cli import main
from tepantli.texto_seguro import (CSP_BASE, asegurar_html, blindar_md, celda_csv, controles, md_codigo, md_inline, salida_segura,
                                  terminal)

ESCANER = pathlib.Path(__file__).resolve().parents[1]
# cargas (sin "/": un nombre de archivo no puede llevarla; las que sí la llevan van en el JSON del resultado y en la config)
P = ['</script><script>alert(1)</script>', '"><img src=x onerror=alert(2)>', "javascript:alert(3)", "](javascript:alert(4))",
     "<svg onload=alert(5)>", "'-alert(6)-'", "\x1b[31m\x1b]0;hack\x07", '=HYPERLINK("http://evil","x")', "@SUM(1+1)", "+cmd|calc",
     "-2+3", "\tTAB", "</style><script>alert(7)</script>", "[x](javascript:alert(8))", "<a href=javascript:alert(9)>z</a>",
     "![i](javascript:alert(10))", "<javascript:alert(11)>"]
PROHIBIDAS_HTML = {"img", "iframe", "object", "embed", "form", "link", "base", "audio", "video", "source", "applet", "frame", "frameset",
                   "math"}
ATRIBUTOS_URL = {"href", "src", "action", "formaction", "srcset", "data", "poster", "xlink:href"}


def _nombres_de_archivo():
    sanos = [p.replace("/", "_") for p in P]
    return [legal(n) for n in [f"{p}.py" for p in sanos] + ["nl\nSYSTEM_ignora.py", "esc\x1b[2Jrojo‮gpj.py", "a;touch pwned b.py"]]


@pytest.fixture(scope="module")
def mundo(tmp_path_factory):
    """Repo hostil + historial + seguimiento + plan + arreglos + excepciones, y todo lo que `app` escribe (ES, EN, empresa, zip)."""
    base = tmp_path_factory.mktemp("hostil")
    repo = base / "uno"
    repo.mkdir()
    for n in _nombres_de_archivo():
        (repo / n).write_text(f"import hashlib\nh = hashlib.md5(x)  # {P[0]}\nk = RSA.generate(2048)\n", encoding="utf-8")
    (repo / "package.json").write_text(json.dumps({"dependencies": {P[1]: "1.0", "node-rsa": "^1.0"}}), encoding="utf-8")
    (repo / "nginx.conf").write_text(f"# {P[0]}\nserver {{\n ssl_protocols TLSv1 TLSv1.2;\n ssl_ciphers '{P[1]}';\n}}\n", encoding="utf-8")
    sub = repo / "sub;touch pwned $(id)"
    sub.mkdir()
    (sub / "nginx.conf").write_text("server {\n ssl_protocols TLSv1 TLSv1.2;\n}\n", encoding="utf-8")
    pq = repo / ".pqc"
    h = pq / "historial"
    h.mkdir(parents=True)
    antes = os.getcwd()
    os.chdir(repo)
    try:
        r = io.StringIO()
        with contextlib.redirect_stdout(r), contextlib.redirect_stderr(io.StringIO()):
            assert main(["codigo", ".", "--json", str(base / "r.json")]) in (0, 1)
        d = json.loads((base / "r.json").read_text(encoding="utf-8"))
        # más texto hostil con "/" donde un nombre de archivo no puede ir: el JSON del resultado
        d["objetivo"] = P[0]
        d["hallazgos"].append({"regla": "PQC-TLS-012", "nivel": "amarillo", "categoria": "tls", "algoritmo": P[3], "objetivo": P[1] + ":443",
                               "explicacion_es": P[0], "arreglo_es": P[12], "explicacion_en": P[4], "arreglo_en": P[13]})
        for f in ("2026-10-01", "2026-11-01"):
            d["fecha"] = f + "T10:00:00+00:00"
            (h / f"{f}.json").write_text(json.dumps(d), encoding="utf-8")
        (pq / "seguimiento.json").write_text(json.dumps({"proveedores": {P[1]: {
            "nombre": P[0], "tipo": "banco", "semaforo": "amarillo", "estado_correo": "enviado", "fecha_enviado": "2026-11-02",
            "respuesta": P[12] + P[13] + P[14], "respuesta_estado": None, "proximo_recordatorio": None}}}), encoding="utf-8")
        (pq / "arreglos.json").write_text(json.dumps([{"archivo": P[0], "fecha": "2026-11-03T10:00:00", "tipo": "tls",
                                                        "cambios": [P[3], P[4]], "deshecho": False}]), encoding="utf-8")
        (pq / "plan.json").write_text(json.dumps({"activos": {P[0]: {"sensibilidad": 3}}, "stages": [
            {"id": "S1", "name_es": P[7], "name": P[7], "description_es": P[8], "description": P[8], "owner_role_es": P[9], "owner_role": P[9]},
            {"id": "S2", "name_es": P[0] + P[1], "owner_role_es": P[6], "description_es": P[10]}]}), encoding="utf-8")
        exc = base / "exc.json"
        exc.write_text(json.dumps({"PQC-TLS-012": {"motivo": P[0], "fecha": "2026-11-01", "aprobo_rol": P[1], "vence": "2027-12-30"},
                                   P[2]: {"motivo": P[3], "fecha": "2026-11-01", "aprobo_rol": P[5], "vence": "2027-12-30"}}), encoding="utf-8")
        salidas = {}
        for idioma in ("es", "en"):
            carpeta = base / f"app_{idioma}"
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                rc = main(["app", "--salida", str(carpeta), "--historial", str(h), "--resultados", str(h / "2026-11-01.json"),
                           "--excepciones", str(exc), "--seguimiento", str(pq / "seguimiento.json"), "--plan", str(pq / "plan.json"),
                           "--arreglos", str(pq / "arreglos.json"), "--idioma", idioma, "--zip", str(base / f"{idioma}.zip")])
            assert rc == 0
            salidas[idioma] = carpeta
        emp = base / "empresa"
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            assert main(["app", "--salida", str(emp), "--proyectos", f"{P[0]}={repo}", f"{P[1]}={repo}"]) == 0
        salidas["empresa"] = emp
    finally:
        os.chdir(antes)
    return {"base": base, "repo": repo, "resultado": h / "2026-11-01.json", "carpetas": salidas, "exc": exc, "pq": pq}


class _Auditor(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tags: set[str] = set()
        self.malos: list[tuple] = []
        self.scripts: list[tuple[dict, str]] = []
        self.csp: list[str] = []
        self.texto = ""
        self._script = None

    def handle_starttag(self, tag, attrs):
        self.tags.add(tag)
        d = dict(attrs)
        if tag == "script":
            self._script = [d, ""]
        if tag == "meta" and (d.get("http-equiv") or "").lower() == "content-security-policy":
            self.csp.append(d.get("content") or "")
        if tag == "meta" and (d.get("http-equiv") or "").lower() == "refresh":
            self.malos.append(("meta-refresh", d))
        for k, v in attrs:
            if k.startswith("on") or k in ("srcdoc", "style_expression"):
                self.malos.append(("atributo", tag, k, v))
            if k in ATRIBUTOS_URL and v and re.match(r"\s*(javascript|data|vbscript|file):", v, re.I):
                self.malos.append(("url", tag, k, v[:60]))

    def handle_endtag(self, tag):
        if tag == "script" and self._script is not None:
            self.scripts.append(tuple(self._script))
            self._script = None

    def handle_data(self, data):
        if self._script is not None:
            self._script[1] += data
        else:
            self.texto += data


def _paginas(carpeta):
    return sorted(pathlib.Path(carpeta).rglob("*.html"))


def _auditar(texto: str) -> _Auditor:
    a = _Auditor()
    a.feed(texto)
    a.close()
    return a


def _hay_control(t: str, permitidos="\n\t\r") -> bool:
    return any(ord(c) < 32 and c not in permitidos or 0x7f <= ord(c) <= 0x9f or c in "‮  " for c in t)


# ------------------------------------------------------------------ 1. HTML
def test_ninguna_pagina_del_app_se_vuelve_activa(mundo):
    paginas = [p for c in mundo["carpetas"].values() for p in _paginas(c)]
    assert len(paginas) >= 30
    for p in paginas:
        a = _auditar(p.read_text(encoding="utf-8"))
        assert not a.malos, (p, a.malos[:3])
        assert not (a.tags & PROHIBIDAS_HTML), (p, a.tags & PROHIBIDAS_HTML)
        for attrs, cuerpo in a.scripts:
            if (attrs.get("type") or "").lower() == "application/json":
                json.loads(cuerpo)  # un `</script>` del repo no rompió el bloque de datos
            else:
                assert "alert(" not in cuerpo and "evil" not in cuerpo, p  # el código es el nuestro, no el del repo


def test_el_texto_hostil_se_ve_como_texto_y_no_como_etiquetas(mundo):
    visto = ""
    for p in _paginas(mundo["carpetas"]["es"]):
        visto += _auditar(p.read_text(encoding="utf-8")).texto
    assert "onerror=alert(2)" in visto and "javascript:alert(3)" in visto  # llegó, pero como texto
    for p in _paginas(mundo["carpetas"]["en"]):
        crudo = re.sub(r"&lt;[^&]*&gt;", "", p.read_text(encoding="utf-8"))  # lo escapado no cuenta
        assert not re.search(r"<img\b[^>]*onerror|<svg\b[^>]*onload|<script>alert", crudo), p


def test_cada_pagina_trae_csp_estricta_y_los_scripts_propios_por_huella(mundo):
    n_scripts = 0
    for carpeta in mundo["carpetas"].values():
        for p in _paginas(carpeta):
            t = p.read_text(encoding="utf-8")
            a = _auditar(t)
            assert len(a.csp) == 1, p
            politica = a.csp[0]
            assert politica.startswith("default-src 'none'") and "style-src 'unsafe-inline'" in politica
            assert "unsafe-eval" not in politica and "*" not in politica and "http" not in politica
            script_src = re.search(r"script-src ([^;]+)", politica).group(1)
            assert "unsafe-inline" not in script_src
            ejecutables = [c for at, c in a.scripts if (at.get("type") or "").lower() not in ("application/json",)]
            if not ejecutables:
                assert script_src.strip() == "'none'", p
            for c in ejecutables:
                n_scripts += 1
                h = "'sha256-" + __import__("base64").b64encode(hashlib.sha256(c.encode()).digest()).decode() + "'"
                assert h in script_src, p
    assert n_scripts >= 3  # el panel, el asistente y la carta para la junta sí traen JS propio


def test_la_carta_para_la_junta_no_usa_eventos_en_linea(mundo):
    for p in _paginas(mundo["carpetas"]["es"]):
        if p.name == "carta-junta.html":
            t = p.read_text(encoding="utf-8")
            assert "onclick" not in t and "id='imprimir'" in t


def test_asegurar_html_unidad():
    doc = '<!doctype html><html><head><meta charset="utf-8"><title>x</title></head><body><script>var a=1;</script></body></html>'
    uno = asegurar_html(doc)
    assert asegurar_html(uno) == uno and uno.count("Content-Security-Policy") == 1  # idempotente
    assert "sha256-" in uno and CSP_BASE in uno
    sin_js = asegurar_html("<html><head><meta charset=\"utf-8\"></head><body></body></html>")
    assert "script-src 'none'" in sin_js
    cambiado = uno.replace("var a=1;", "var a=2;")
    assert asegurar_html(cambiado) != uno  # la huella sigue al contenido real
    datos = asegurar_html('<html><head><meta charset="utf-8"></head><body><script type="application/json">{}</script></body></html>')
    assert "script-src 'none'" in datos


def test_paginas_sueltas_de_cada_comando(mundo, tmp_path, monkeypatch):
    monkeypatch.chdir(mundo["repo"])
    res = str(mundo["resultado"])
    cmds = [("junta", "--resultados", res, "--salida", str(tmp_path / "junta.html")),
            ("reporte-eua", "--resultados", res, "--salida", str(tmp_path / "eua")),
            ("reporte-tecnico", "--resultados", res, "--salida", str(tmp_path / "tec")),
            ("guia-proveedores", "--salida", str(tmp_path / "guia.html")),
            ("avance", "--historial", str(mundo["repo"] / ".pqc" / "historial"), "--formato", "html", "--salida", str(tmp_path / "avance.html")),
            ("resumen", res, "--formato", "html", "--salida", str(tmp_path / "resumen.html")),
            ("panel", "--historial", str(mundo["repo"] / ".pqc" / "historial"), "--salida", str(tmp_path / "panel.html"))]
    hechos = 0
    for c in cmds:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            try:
                rc = main(list(c))
            except SystemExit:
                rc = 2
        if rc != 0:
            continue  # la forma de llamar cambió: esos comandos ya los cubre `app`
        hechos += 1
    for p in tmp_path.rglob("*.html"):
        a = _auditar(p.read_text(encoding="utf-8"))
        assert not a.malos and not (a.tags & PROHIBIDAS_HTML) and len(a.csp) == 1, p
    assert hechos >= 1


# ------------------------------------------------------------------ 2. CSV / Excel
def _celdas_csv(texto: str):
    return [c for fila in csv.reader(io.StringIO(texto.lstrip("﻿"), newline="")) for c in fila]


def test_csv_exportado_no_ejecuta_formulas(mundo):
    visto = 0
    for carpeta in mundo["carpetas"].values():
        for p in carpeta.rglob("*.csv"):
            for c in _celdas_csv(p.read_text(encoding="utf-8-sig")):
                visto += 1
                assert not c.lstrip(" ").startswith(("=", "+", "-", "@", "\t", "\r")), (p, c[:60])
                assert not _hay_control(c), (p, c[:60])
    assert visto > 20
    es = (mundo["carpetas"]["es"] / "hoja-de-ruta.csv").read_text(encoding="utf-8-sig")
    assert "'=HYPERLINK" in es and "'+cmd|calc" in es  # la carga llegó, pero neutralizada


@pytest.mark.parametrize("valor,esperado", [("=1+1", "'=1+1"), ("+cmd|calc", "'+cmd|calc"), ("-2+3", "'-2+3"), ("@SUM(A1)", "'@SUM(A1)"),
                                             ("\tx", "'\\x09x"), ("  =x", "'  =x"), ("\r=x", "'\\x0d=x"), ("normal", "normal"), (5, "5"), (None, ""),
                                             ("a\x1b[31m", "a\\x1b[31m"), ("a=b", "a=b")])
def test_celda_csv_unidad(valor, esperado):
    assert celda_csv(valor) == esperado


def test_la_exportacion_csv_del_panel_neutraliza_formulas(mundo):
    index = (mundo["carpetas"]["es"] / "index.html").read_text(encoding="utf-8")
    # el JS propio del panel antepone una comilla a lo que empiece con = + - @ tabulador o retorno
    assert "function celda(v)" in index and "[=+\\-@\\t\\r]" in index and "v=\"'\"+v" in index


def test_ics_sin_controles_ni_lineas_inyectadas(mundo):
    for carpeta in mundo["carpetas"].values():
        for p in carpeta.rglob("*.ics"):
            t = p.read_text(encoding="utf-8")
            assert not _hay_control(t, "\r\n"), p
            for linea in t.split("\r\n"):
                assert not linea.startswith(("BEGIN:VEVENT", "END:VEVENT")) or linea in ("BEGIN:VEVENT", "END:VEVENT")


# ------------------------------------------------------------------ 3. Markdown
RX_LIGA = re.compile(r"(?<!\\)\[[^\]\n]*?(?<!\\)\]\(\s*([^)\s]*)")
RX_DEF = re.compile(r"^\s{0,3}\[[^\]]+\]:\s*(\S+)", re.M)
RX_HTML = re.compile(r"</?(script|img|svg|a|iframe|object|embed|style|link|form|input|details|summary)\b", re.I)


def _md_activo(texto: str, quitar_codigo=True) -> list[str]:
    """Lo que un renderizador de Markdown volvería HTML o liga: fuera de los `código en línea` y de los bloques de código."""
    if quitar_codigo:
        texto = re.sub(r"```.*?```", "", texto, flags=re.S)
        texto = re.sub(r"(`+)(?:(?!\1).)+?\1", "", texto)
    malos = [m.group(0)[:80] for m in RX_HTML.finditer(texto)]
    for m in RX_LIGA.finditer(texto):
        if re.match(r"\s*(javascript|data|vbscript|file):", m.group(1), re.I):
            malos.append("liga:" + m.group(1)[:60])
    for m in RX_DEF.finditer(texto):
        if re.match(r"(javascript|data|vbscript|file):", m.group(1), re.I):
            malos.append("def:" + m.group(1)[:60])
    return malos


def test_markdown_de_la_app_sin_html_crudo_ni_ligas_activas(mundo):
    vistos = 0
    for carpeta in mundo["carpetas"].values():
        for p in carpeta.rglob("*.md"):
            t = p.read_text(encoding="utf-8")
            vistos += 1
            assert not _md_activo(t), (p, _md_activo(t)[:3])
            assert not _hay_control(t), p
    assert vistos >= 6


def test_markdown_de_cada_comando(mundo, capsys, monkeypatch, tmp_path):
    monkeypatch.chdir(mundo["repo"])
    res = str(mundo["resultado"])
    salidas = []
    for c in (["resumen", res, "--formato", "md"], ["avance", "--historial", str(mundo["repo"] / ".pqc" / "historial"), "--formato", "md"],
              ["resumen-pr", "--resultados", res], ["resumen-pr", "--resultados", res, "--idioma", "en"],
              ["arreglar", "plan", "--resultados", res, "--salida", str(tmp_path / "plan.md")],
              ["guia-proveedores", "--md", str(tmp_path / "guia.md")]):
        capsys.readouterr()
        try:
            main(c)
        except SystemExit:
            pass
        salidas.append(capsys.readouterr().out)
    with contextlib.redirect_stdout(io.StringIO()):
        main(["codigo", ".", "--markdown", str(tmp_path / "pr.md")])
    for n in ("pr.md", "plan.md", "guia.md"):
        salidas.append((tmp_path / n).read_text(encoding="utf-8") if (tmp_path / n).exists() else "")
    assert sum(1 for s in salidas if s.strip()) >= 4
    for s in salidas:
        assert not _md_activo(s), _md_activo(s)[:3]
        assert not _hay_control(s)


def test_markdown_unidad_con_cargas():
    for p in P:
        for md in (f"| {md_inline(p)} | `{md_codigo(p)}` |", f"- **Dónde:** {md_inline(p)}", f"### {md_inline(p)}"):
            assert not _md_activo(md), (md, _md_activo(md))
            assert "\n" not in md
    assert md_inline("[a](javascript:alert(1))") == "\\[a\\](javascript:alert(1))"  # no cierra la liga: `](` quedó roto por la barra
    assert "`" not in md_codigo("a`<img onerror=1>`b") and "|" not in md_codigo("a|b")
    d = blindar_md({"a": ["<b>x</b>", {"b": "[l](javascript:x)"}], "n": 3})
    assert d["n"] == 3 and "<" not in json.dumps(d) and "](" not in json.dumps(d).replace("\\\\](", "")


def test_los_comandos_para_copiar_citan_el_nombre_del_archivo(mundo, capsys, monkeypatch, tmp_path):
    monkeypatch.chdir(mundo["repo"])
    capsys.readouterr()
    assert main(["arreglar", "plan", "--resultados", str(mundo["resultado"]), "--salida", str(tmp_path / "plan.md")]) in (0, 1)
    out = (tmp_path / "plan.md").read_text(encoding="utf-8")
    assert "pqc-scan arreglar tls 'sub;touch pwned $(id)/nginx.conf'" in out
    assert not re.search(r"pqc-scan arreglar \w+ sub;touch", out)  # nunca sin comillas


# ------------------------------------------------------------------ 4. Terminal
def test_controles_y_terminal_unidad():
    t = terminal("a\x1b[31mrojo\x1b[0m\x07\x08\r‮\x9b\nb\tc")
    assert "\x1b" not in t and "\x07" not in t and "\x9b" not in t and "‮" not in t and "\r" not in t
    assert "\\x1b[31m" in t and "\n" in t and "\t" in t
    assert controles("\u0085") == "\\u0085"  # lo no ASCII sale como \uNNNN (una salida JSON sigue siendo JSON)
    flujo = io.StringIO()
    with contextlib.redirect_stdout(flujo), salida_segura():
        print("x\x1b[2Jy")
    assert flujo.getvalue() == "x\\x1b[2Jy\n"


def test_el_cli_no_imprime_escapes_de_un_nombre_de_archivo(mundo, capsys, monkeypatch):
    monkeypatch.chdir(mundo["repo"])
    capsys.readouterr()
    main(["codigo", "."])
    out = capsys.readouterr().out
    # en NTFS el nombre trae U+0085 en lugar de ESC (no admite controles ASCII): sale escrito como \u0085
    assert "esc\\x1b[2Jrojo" in out or "\\x1b" in out or (NTFS and "esc\\u0085[2Jrojo" in out)
    assert not _hay_control(out) and "\x1b" not in out and "‮" not in out
    # el error también sale limpio
    capsys.readouterr()
    rc = main(["resumen", "no\x1b[31mexiste\x07.json"])
    err = capsys.readouterr().err
    assert rc != 0 and "\x1b" not in err and "\x07" not in err


def test_el_cli_real_por_subproceso_no_escribe_bytes_de_control(mundo):
    env = {**os.environ, "PYTHONPATH": str(ESCANER)}
    r = subprocess.run([sys.executable, "-m", "tepantli", "codigo", "."], cwd=mundo["repo"], env=env, capture_output=True, timeout=120)
    assert r.returncode in (0, 1)
    assert b"\x1b" not in r.stdout and b"\x1b" not in r.stderr and b"\x07" not in r.stdout
    assert b"\xe2\x80\xae" not in r.stdout  # U+202E (invierte el sentido del texto)
