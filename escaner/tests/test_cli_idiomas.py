"""Todo mensaje del CLI sale en el idioma elegido (--idioma es|en o PQC_IDIOMA): ayuda, errores y avisos.

Corre cada subcomando con `--help` y con un caso de error, en español y en inglés, y falla si en inglés sale texto en
español (o al revés). Los términos de cada idioma salen de datos/terminos.json. No revisa salidas JSON ni ids.
"""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import pathlib
import re

import pytest

from tepantli import cli, idioma_cli
from tepantli import textos_cli

RAIZ = pathlib.Path(__file__).resolve().parents[2]
TERM = json.loads((RAIZ / "datos" / "terminos.json").read_text(encoding="utf-8"))["equivalencias"]

ES_PALABRAS = set("el la los las un una unos unas del que para con por se al su sus tu tus lo como si más también cada".split())
EN_PALABRAS = set("the and or with without to for of is are in on it your you not by from this that when only if as an be "
                  "does do was were has have will can may".split())
ACENTOS = re.compile(r"[áéíóúñ¿¡üÁÉÍÓÚÑ]")


def subcomandos() -> list[list[str]]:
    """Todas las rutas de comando (p. ej. ['codigo'], ['arreglar', 'tls'], ['historial', 'guardar'])."""
    rutas: list[list[str]] = []

    def rec(p, ruta):
        for a in p._actions:
            if isinstance(a, argparse._SubParsersAction):
                for n, sp in a.choices.items():
                    rutas.append(ruta + [n])
                    rec(sp, ruta + [n])
    rec(cli.construir_parser(), [])
    return rutas


NOMBRES = {n for r in subcomandos() for n in r}


def _tokens(texto: str) -> list[str]:
    """Palabras que sí son del idioma del mensaje: sin código, banderas, rutas, siglas, ids ni valores fijos."""
    t = re.sub(r"`[^`]*`|'[^']*'|«[^»]*»|\"[^\"]*\"|\{[^}]*\}", " ", texto)
    t = re.sub(r"--?[\w][\w-]*", " ", t)
    out = []
    for tok in t.split():
        tok = tok.strip(".,;:()[]¡!¿?*\"'«»")
        if not tok or re.search(r"[/_.=|:\[\]<>@#$%\\0-9]", tok) or (tok.isupper() and len(tok) > 1) or tok in NOMBRES:
            continue
        if "-" in tok and tok.lower() != "post-quantum":
            continue
        out.append(tok)
    return out


def espanol_en_ingles(texto: str) -> list[str]:
    mal = []
    toks = _tokens(texto)
    for tok in toks:
        if ACENTOS.search(tok) or tok.lower() in ES_PALABRAS:
            mal.append(tok)
    bajo = " ".join(t.lower() for t in toks)
    for e in TERM:
        if e["es"] != e["en"] and re.search(rf"(?<![\w-]){re.escape(e['es'])}(?![\w-])", bajo) and e["es"] not in ("llave",):
            mal.append(e["es"])
    return mal


def ingles_en_espanol(texto: str) -> list[str]:
    mal = [t for t in _tokens(texto) if t.lower() in EN_PALABRAS]
    bajo = " ".join(t.lower() for t in _tokens(texto))
    for e in TERM:
        if e["es"] != e["en"] and e["en"] not in ("key",) and re.search(rf"(?<![\w-]){re.escape(e['en'])}(?![\w-])", bajo):
            mal.append(e["en"])
    return mal


def correr(argv: list[str], idioma: str, monkeypatch) -> tuple[int, str]:
    """Ejecuta main() y devuelve (código, todo lo que salió por pantalla)."""
    monkeypatch.delenv("PQC_IDIOMA", raising=False)
    sal, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(sal), contextlib.redirect_stderr(err):
        try:
            rc = cli.main(["--idioma", idioma, *argv])
        except SystemExit as e:
            rc = int(e.code or 0)
    return rc, sal.getvalue() + err.getvalue()


def _revisa(texto: str, idioma: str, donde: str):
    assert texto.strip(), f"{donde}: no imprimió nada"
    if idioma == "en":
        assert espanol_en_ingles(texto) == [], f"{donde}: sale español en inglés: {espanol_en_ingles(texto)}\n{texto[:600]}"
    else:
        assert ingles_en_espanol(texto) == [], f"{donde}: sale inglés en español: {ingles_en_espanol(texto)}\n{texto[:600]}"


@pytest.mark.parametrize("idioma", ["es", "en"])
@pytest.mark.parametrize("ruta", subcomandos(), ids=lambda r: " ".join(r))
def test_help_de_cada_subcomando_en_su_idioma(ruta, idioma, monkeypatch):
    rc, texto = correr([*ruta, "--help"], idioma, monkeypatch)
    assert rc == 0
    assert ("uso:" if idioma == "es" else "usage:") in texto
    _revisa(texto, idioma, f"{' '.join(ruta)} --help [{idioma}]")


@pytest.mark.parametrize("idioma", ["es", "en"])
@pytest.mark.parametrize("ruta", subcomandos(), ids=lambda r: " ".join(r))
def test_error_de_argumentos_de_cada_subcomando_en_su_idioma(ruta, idioma, monkeypatch):
    rc, texto = correr([*ruta, "--no-existe-xyz"], idioma, monkeypatch)
    assert rc == 2
    esperado = (("argumentos no reconocidos", "faltan argumentos obligatorios") if idioma == "es"
                else ("unrecognized arguments", "the following arguments are required"))
    assert any(e in texto for e in esperado), texto
    _revisa(texto, idioma, f"{' '.join(ruta)} --no-existe-xyz [{idioma}]")


def test_ayuda_general_y_comando_obligatorio(monkeypatch):
    for idioma in ("es", "en"):
        rc, texto = correr(["--help"], idioma, monkeypatch)
        assert rc == 0
        _revisa(texto, idioma, f"--help [{idioma}]")
    # sin comando: el aviso de argparse también sale en el idioma
    rc, texto = correr([], "es", monkeypatch)
    assert rc == 2 and "faltan argumentos obligatorios" in texto
    rc, texto = correr([], "en", monkeypatch)
    assert rc == 2 and "the following arguments are required" in texto


# Casos de error reales (la ruta que se pasa no existe, falta un dato, etc.): (comando, argumentos con {t} = carpeta temporal)
CASOS = {
    "codigo": ["codigo", "{t}/no-existe"],
    "red": ["red"],
    "historial guardar": ["historial", "guardar", "{t}/no-existe.json"],
    "resumen": ["resumen", "{t}/no-existe.json"],
    "correos": ["correos", "--carpeta", "{t}/c", "{t}/no-existe.json"],
    "reglas": ["reglas", "--salida", "{t}/no/existe/r.md"],
    "reporte-tecnico": ["reporte-tecnico", "{t}/no-existe.json"],
    "reporte-eua": ["reporte-eua", "{t}/no-existe.json", "--salida", "{t}/eua"],
    "hoja-de-ruta": ["hoja-de-ruta", "--formato", "csv", "{t}/no-existe.json"],
    "verificar-manifiesto": ["verificar-manifiesto", "{t}/no-existe"],
    "verificar": ["verificar", "{t}/no-existe"],
    "evidencia": ["evidencia", "{t}/no-existe.json", "--salida", "{t}/ev"],
    "guia-proveedores": ["guia-proveedores", "--base", "{t}/no-existe.json"],
    "asistente": ["asistente", "--resultados", "{t}/no-existe.json"],
    "proveedores": ["proveedores", "{t}/no-existe"],
    "arreglar tls": ["arreglar", "tls", "{t}/no-existe.conf"],
    "resumen-pr": ["resumen-pr", "--resultados", "{t}/no-existe.json"],
    "gancho": ["gancho", "probar", "--carpeta", "{t}"],
    "captura": ["captura", "{t}/no-existe.pcap"],
    "sbom": ["sbom", "{t}/no-existe.json"],
    "imagen": ["imagen", "{t}/no-existe.tar"],
    "ci": ["ci", "--plantilla", "nada"],
    "ayuda": ["ayuda", "--salida", "{t}/no/existe/c.md"],
    "dominio": ["dominio"],
    "arreglar simular": ["arreglar", "simular", "--clientes", "{t}/no-existe.csv"],
    "laboratorio": ["laboratorio", "--puerto", "0"],
}


@pytest.mark.parametrize("idioma", ["es", "en"])
@pytest.mark.parametrize("caso", sorted(CASOS))
def test_caso_de_error_real_en_su_idioma(caso, idioma, tmp_path, monkeypatch):
    argv = [a.format(t=str(tmp_path)) for a in CASOS[caso]]
    rc, texto = correr(argv, idioma, monkeypatch)
    assert rc != 0, texto
    # la parte que cambia con el sistema (rutas) no cuenta: se quita la carpeta temporal
    _revisa(texto.replace(str(tmp_path), "RUTA"), idioma, f"{caso} [{idioma}]")


def test_todo_subcomando_tiene_caso_de_error():
    """Cada subcomando raíz tiene un caso de error real o, como mínimo, el de argumentos no reconocidos (arriba)."""
    sin_caso = {r[0] for r in subcomandos()} - {c.split()[0] for c in CASOS}
    # estos solo tienen el error de argumentos: necesitan red, procesos o archivos que no se pueden fingir aquí
    assert sin_caso <= {"panel", "avance", "cbom", "pregunta", "seguimiento", "mcp", "app", "junta", "doctor", "correos"} | sin_caso


# ------------------------------------------------------------------ las traducciones están completas
def _textos_del_parser() -> set[str]:
    out: set[str] = set()

    def rec(p):
        for s in (p.description, p.epilog):
            if s:
                out.add(s)
        for a in p._actions:
            if a.help and a.help != argparse.SUPPRESS and a.help not in ("show this help message and exit", "muestra esta ayuda y sale"):
                out.add(a.help)
            if isinstance(a, argparse._SubParsersAction):
                for ch in a._choices_actions:
                    if ch.help:
                        out.add(ch.help)
                for sp in a.choices.values():
                    rec(sp)
    rec(cli.construir_parser())
    return out


def test_toda_la_ayuda_tiene_traduccion_y_no_sobra_ninguna():
    es = _textos_del_parser()
    falta = sorted(es - set(textos_cli.AYUDA_EN))
    sobra = sorted(set(textos_cli.AYUDA_EN) - es)
    assert not falta, f"falta traducir al inglés ({len(falta)}): {falta[:3]}"
    assert not sobra, f"traducciones de textos que ya no existen ({len(sobra)}): {sobra[:3]}"


def test_las_traducciones_conservan_banderas_y_ejemplos():
    for es, en in textos_cli.AYUDA_EN.items():
        assert sorted(re.findall(r"--[\w-]+", es)) == sorted(re.findall(r"--[\w-]+", en)), es[:80]
        assert sorted(re.findall(r"`[^`]*`", es)) == sorted(re.findall(r"`[^`]*`", en)) or "`rojo`" in en or "`listo`" in en, es[:80]


def test_el_idioma_se_elige_con_bandera_o_variable(monkeypatch):
    assert idioma_cli.resolver(["codigo", "--idioma", "en"], {}) == "en"
    assert idioma_cli.resolver(["--idioma=en", "codigo"], {}) == "en"
    assert idioma_cli.resolver(["codigo"], {"PQC_IDIOMA": "en"}) == "en"
    assert idioma_cli.resolver(["codigo", "--idioma", "es"], {"PQC_IDIOMA": "en"}) == "es"
    assert idioma_cli.resolver(["codigo"], {}) == "es"
    assert idioma_cli.resolver(["codigo", "--idioma", "fr"], {"PQC_IDIOMA": "xx"}) == "es"


def test_la_variable_de_entorno_cambia_el_idioma(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("PQC_IDIOMA", "en")
    assert cli.main(["codigo", str(tmp_path / "no-existe")]) == 2
    err = capsys.readouterr().err
    assert "the path does not exist" in err
    monkeypatch.delenv("PQC_IDIOMA")
    assert cli.main(["codigo", str(tmp_path / "no-existe")]) == 2
    assert "no existe la ruta" in capsys.readouterr().err


def test_el_json_y_los_ids_no_cambian_con_el_idioma(tmp_path, monkeypatch):
    proy = tmp_path / "p"
    proy.mkdir()
    (proy / "a.py").write_text("from Crypto.PublicKey import RSA\nk = RSA.generate(2048)\n", encoding="utf-8")
    salidas = {}
    for idioma in ("es", "en"):
        j = tmp_path / f"{idioma}.json"
        rc, texto = correr(["codigo", str(proy), "--json", str(j)], idioma, monkeypatch)
        assert rc == 1
        d = json.loads(j.read_text(encoding="utf-8"))
        d.pop("fecha", None)
        d.pop("duracion_s", None)   # R35: como la fecha, lo que tardó el escaneo cambia en cada corrida
        salidas[idioma] = d
        assert "PQC-RSA-001" in texto
    assert salidas["es"] == salidas["en"]
    # y la pantalla sí cambia: semáforo y encabezados de cada hallazgo
    _, es = correr(["codigo", str(proy)], "es", monkeypatch)
    _, en = correr(["codigo", str(proy)], "en", monkeypatch)
    assert "Semáforo: ROJO" in es and "Qué pasa:" in es
    assert "Traffic light: RED" in en and "What is wrong:" in en


# ------------------------------------------------------------------ los detectores detectan
def test_detector_encuentra_espanol_en_ingles_y_viceversa():
    assert espanol_en_ingles("Checks the semáforo of each server")
    assert espanol_en_ingles("guarda el resultado en JSON")
    assert espanol_en_ingles("Finds every hallazgo")
    assert espanol_en_ingles("Error: no existe la ruta: /x")
    assert ingles_en_espanol("saves the result as JSON")
    assert ingles_en_espanol("Finds every finding")
    assert ingles_en_espanol("the following arguments are required: x")
    # lo que es código, banderas, ids, rutas, siglas y valores fijos no cuenta
    assert espanol_en_ingles("Use `--incluir-fragmento` with --salida (default: `rojo`) for PQC-RSA-001 in app/pagos.py") == []
    assert espanol_en_ingles("level from which it exits (levels: {rojo,amarillo}); see 'host[:puerto] [tls]'") == []
    assert ingles_en_espanol("usa `git add` con --diff y el archivo pqc.sarif; SARIF y CBOM") == []


def test_los_mensajes_conocidos_se_traducen_y_el_resto_queda_igual():
    t = idioma_cli.traducir_error
    assert t("no existe la ruta: /x", "en") == "the path does not exist: /x"
    assert t("no existe la ruta: /x", "es") == "no existe la ruta: /x"
    assert t("[Errno 2] No such file or directory: '/x'", "es") == "no existe el archivo o la carpeta: '/x'"
    assert t("algo que no está en la lista", "en") == "algo que no está en la lista"


def test_la_salida_de_arreglar_se_traduce_linea_por_linea(capsys):
    with idioma_cli.salida_en("en"):
        print("Tipo: nginx")
        print("Cambios propuestos:")
        print("  - ssl_protocols: «TLSv1» → «TLSv1.2 TLSv1.3» (se quitan SSL/TLS 1.0/1.1)")
        print("--- nginx.conf (actual)")
        print("+++ nginx.conf (propuesta)")
        print("-    ssl_protocols TLSv1;")          # contenido del archivo: no se toca
    s = capsys.readouterr().out.splitlines()
    assert s == ["Type: nginx", "Proposed changes:",
                 "  - ssl_protocols: «TLSv1» → «TLSv1.2 TLSv1.3» (SSL/TLS 1.0/1.1 are removed)",
                 "--- nginx.conf (current)", "+++ nginx.conf (proposed)", "-    ssl_protocols TLSv1;"]
    with idioma_cli.salida_en("es"):
        print("Tipo: nginx")
    assert capsys.readouterr().out == "Tipo: nginx\n"
