"""Ejemplos de configuración MCP por cliente (R7.7): válidos, sin red, con fuente y fecha."""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
try:
    import tomllib
except ImportError:   # Python 3.10: el producto no usa tomllib; solo estas pruebas lo necesitan
    tomllib = None
import pathlib

import pytest

from tepantli.mcp.clientes import CLIENTES, FECHA, texto_cliente

def _toml(texto):
    if tomllib is None:
        pytest.skip("tomllib solo existe desde Python 3.11; el producto no lo usa (R33)")
    return tomllib.loads(texto)


ESCANER = pathlib.Path(__file__).resolve().parents[1]
RAIZ = ESCANER.parent


NUEVOS = ("gemini", "windsurf", "zed", "jetbrains", "cline")


def _cargar(c):
    return _toml(c["ejemplo"]) if c["lenguaje"] == "toml" else json.loads(c["ejemplo"])


def _servidor(clave):
    d = _cargar(CLIENTES[clave])
    for raiz in ("mcpServers", "servers", "mcp_servers", "context_servers"):
        if raiz in d:
            return raiz, d[raiz]["pqc-scan"]
    raise AssertionError("sin tabla de servidores")


@pytest.mark.parametrize("clave", sorted(CLIENTES))
def test_ejemplos_validos_y_apuntan_a_pqc_scan_mcp(clave):
    _, srv = _servidor(clave)
    assert srv["command"] == "pqc-scan"
    assert srv["args"][:2] == ["mcp", "--raiz"] and srv["args"][3:] == ["--solo-lectura"]
    c = CLIENTES[clave]
    assert re.fullmatch(r"\d{4}-\d\d-\d\d", FECHA) and c["fuente"] and c["estado"]


def test_formato_de_cada_cliente_segun_su_documentacion():
    assert _servidor("codex")[0] == "mcp_servers"        # TOML [mcp_servers.NOMBRE]
    assert _servidor("vscode")[0] == "servers"            # VS Code usa "servers", no "mcpServers"
    assert _servidor("vscode")[1]["type"] == "stdio"      # obligatorio en VS Code
    assert _servidor("claude")[0] == "mcpServers"
    assert _servidor("cursor")[0] == "mcpServers"
    assert CLIENTES["cursor"]["estado"] == "por confirmar"  # su doc oficial no se pudo leer
    # R21.3: clientes nuevos, cada uno con la clave raíz que dice su documentación oficial
    for k in ("gemini", "windsurf", "jetbrains", "cline"):
        assert _servidor(k)[0] == "mcpServers"
    assert _servidor("zed")[0] == "context_servers"       # Zed: clave dentro de su settings.json
    assert _servidor("cline")[1]["autoApprove"] == [] and _servidor("cline")[1]["disabled"] is False
    assert CLIENTES["gemini"]["comando"].startswith("gemini mcp add ")
    assert "trust" in CLIENTES["gemini"]["nota_es"] and '"trust": true' not in CLIENTES["gemini"]["ejemplo"]
    for k in NUEVOS:  # cada uno: ejemplo válido, fuente y fecha propia, y lo no confirmado marcado
        c = CLIENTES[k]
        assert re.fullmatch(r"\d{4}-\d\d-\d\d", c["fecha"]) and "." in c["fuente"] and "sin probar" in c["estado"]
        assert "por confirmar" in (c["estado"] + c["nota_es"]).lower() or k in ("gemini", "jetbrains")
        assert _cargar(c)  # JSON válido


def test_cli_imprime_cada_cliente_sin_red_ni_cambios(tmp_path):
    env = {**os.environ, "PYTHONPATH": str(ESCANER)}
    for clave in CLIENTES:
        for idioma in ("es", "en"):
            r = subprocess.run([sys.executable, "-m", "tepantli", "mcp", "--cliente", clave, "--idioma", idioma],
                               cwd=tmp_path, env=env, capture_output=True, timeout=30)
            assert r.returncode == 0
            t = r.stdout.decode("utf-8").replace("\r\n", "\n")   # Windows: la salida a un pipe termina las líneas con CRLF
            assert "pqc-scan" in t and CLIENTES[clave].get("fecha", FECHA) in t and CLIENTES[clave]["fuente"] in t
            assert t == texto_cliente(clave, idioma)
    assert list(tmp_path.iterdir()) == []  # no escribió nada
    r = subprocess.run([sys.executable, "-m", "tepantli", "mcp", "--cliente", "codex", "--instrucciones"],
                       cwd=tmp_path, env=env, capture_output=True, timeout=30)
    t = r.stdout.decode("utf-8").replace("\r\n", "\n")
    assert "[mcp_servers.pqc-scan]" in t and "reverificar" in t


def test_cli_acepta_los_cinco_clientes_nuevos_y_los_documentos_los_listan():
    leeme = (ESCANER / "tepantli" / "mcp" / "LEEME.md").read_text(encoding="utf-8")
    for k in NUEVOS:
        assert CLIENTES[k]["fuente"] in leeme and CLIENTES[k]["ejemplo"] in leeme
        for pagina in ("pagina/con-tu-ia.html", "pagina/en/with-your-ai.html"):
            t = (RAIZ / pagina).read_text(encoding="utf-8")
            assert CLIENTES[k]["nombre"].split(" (")[0] in t and CLIENTES[k]["fecha"] in t
    for k in NUEVOS:
        assert k in leeme.split("--cliente codex")[1].split("\n")[0]


def test_documentos_traen_los_tres_clientes_con_fuente_y_fecha():
    leeme = (ESCANER / "tepantli" / "mcp" / "LEEME.md").read_text(encoding="utf-8")
    for pagina in ("pagina/con-tu-ia.html", "pagina/en/with-your-ai.html"):
        t = (RAIZ / pagina).read_text(encoding="utf-8")
        for k in ("codex", "cursor", "vscode"):
            assert CLIENTES[k]["nombre"] in t
        assert FECHA in t and "mcp_servers.pqc-scan" in t and "$" not in t
        assert not re.search(r"https?://", t)
    for k in ("codex", "cursor", "vscode"):
        assert CLIENTES[k]["fuente"] in leeme and CLIENTES[k]["ejemplo"] in leeme
    assert "por confirmar" in leeme.lower() or "por confirmar" in CLIENTES["cursor"]["nota_es"].lower()


def test_cliente_e_instrucciones_recomiendan_solo_lectura():
    from tepantli.mcp.prompts import bloque_instrucciones
    for idioma in ("es", "en"):
        assert "--solo-lectura" in bloque_instrucciones(idioma)
        for clave in CLIENTES:
            assert "--solo-lectura" in texto_cliente(clave, idioma)


def test_codex_cwd_ya_confirmado():
    c = CLIENTES["codex"]
    assert "cwd" in c["nota_es"] and "por confirmar" not in c["nota_es"] and "to be confirmed" not in c["nota_en"]


# ---------------------------------------------------------------- R19.23: cada bloque que se imprime o se publica es válido
def _bloques_html(ruta):
    import html
    t = (RAIZ / ruta).read_text(encoding="utf-8")
    return [html.unescape(b) for b in re.findall(r'<pre class="card"><code>(.*?)</code></pre>', t, flags=re.S)]


def _parsear(bloque):
    try:
        return json.loads(bloque)
    except ValueError:
        return _toml(bloque)


def test_cada_bloque_de_la_pagina_y_del_leeme_es_json_o_toml_valido():
    for pagina in ("pagina/con-tu-ia.html", "pagina/en/with-your-ai.html"):
        bloques = [b for b in _bloques_html(pagina) if "pqc-scan" in b and ("{" in b or "[mcp_servers" in b)]
        assert len(bloques) == 8, pagina  # Codex (TOML) y los demás (JSON): 3 de antes + Gemini, Windsurf, Zed, JetBrains, Cline
        for b in bloques:
            d = _parsear(b)
            raiz = next(k for k in ("mcpServers", "servers", "mcp_servers", "context_servers") if k in d)
            srv = d[raiz]["pqc-scan"]
            assert srv["command"] == "pqc-scan" and srv["args"][-1] == "--solo-lectura"  # igual que `pqc-scan mcp --cliente`
    leeme = (ESCANER / "tepantli" / "mcp" / "LEEME.md").read_text(encoding="utf-8")
    n = 0
    for lang, b in re.findall(r"```(json|toml)\n(.*?)```", leeme, flags=re.S):
        (json.loads if lang == "json" else _toml)(b)
        n += 1
    assert n >= 8


@pytest.mark.parametrize("clave", sorted(CLIENTES))
def test_el_texto_impreso_trae_un_bloque_valido_y_no_escribe_en_la_configuracion(clave, tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    for idioma in ("es", "en"):
        t = texto_cliente(clave, idioma)
        assert CLIENTES[clave]["ejemplo"].rstrip("\n") in t
        _cargar(CLIENTES[clave])
    assert list(tmp_path.iterdir()) == []  # solo texto: no toca ~/.codex, .cursor, .vscode ni .mcp.json


def test_servidor_anuncia_las_dos_epocas_del_protocolo(tmp_path):
    """R19.30: `initialize` sigue hasta 2025-11-25 y `server/discover` anuncia también la 2026-07-28 (detalle en test_mcp_2026.py)."""
    from test_mcp_cliente import ClienteMCP
    c = ClienteMCP(tmp_path)
    try:
        r = c.pedir("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                                   "clientInfo": {"name": "t", "version": "1"}})
        assert r["result"]["protocolVersion"] == "2025-11-25"
        d = c.pedir("server/discover", {"_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
                                                  "io.modelcontextprotocol/clientCapabilities": {}}})
        assert d["result"]["supportedVersions"][0] == "2026-07-28" and "2025-11-25" in d["result"]["supportedVersions"]
    finally:
        c.cerrar()
