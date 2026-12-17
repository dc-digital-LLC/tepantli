"""PDF de los reportes con la biblioteca estándar (R26.6): estructura válida, acentos, escape de datos hostiles y páginas."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import zlib

import pytest

from tepantli.cli import main
from tepantli.reportes import pdf

PROHIBIDAS = (r"\bcertificado\b|\bcertificada\b|\bcumple\b|\bcumplen\b|\bgarantizado\b|\bgarantizamos\b|"
              r"\bcertified\b|\bcompliant\b|\bcomplies\b|\bguaranteed\b")
OPERADORES = {"BT", "ET", "Tf", "Td", "Tj", "g", "rg", "G", "w", "m", "l", "S", "re", "f"}
SECRETO = "SECRETO_DE_CODIGO"


def _h(regla, nivel, archivo, linea=1, algoritmo="RSA", categoria="codigo"):
    return {"regla": regla, "nivel": nivel, "categoria": categoria, "algoritmo": algoritmo, "archivo": archivo,
            "linea": linea, "explicacion_es": "x", "arreglo_es": "y", "fragmento": f"{SECRETO} = rsa.generate()"}


def _res(*hs):
    return {"herramienta": "pqc-scan", "version": "0.1.0", "tipo": "codigo", "fecha": "2026-12-11T10:00:00+00:00",
            "objetivo": "repo", "hallazgos": list(hs)}


MALA = "src/a) Tj (inyectado) Tj ET BT\\x(ñ)\x1b[31m.py"


def _caso():
    return _res(_h("PQC-RSA-001", "rojo", "src/pagos.py", 3),
                _h("PQC-RSA-001", "rojo", MALA, 7),
                _h("PQC-MD5-001", "rojo", "src/señal/h.ts", 9, algoritmo="MD5"),
                _h("PQC-ECC-001", "amarillo", "web/servidor.js", 4, algoritmo="ECDSA"))


# --- lectura propia del PDF (sin herramientas externas) ---------------------------------------------
def estructura(b: bytes) -> list[str]:
    """Comprueba encabezado, xref (desplazamientos reales), trailer y %%EOF; devuelve los flujos descomprimidos."""
    assert b.startswith(b"%PDF-1.4\n")
    assert b.endswith(b"%%EOF\n")
    inicio = int(re.search(rb"startxref\n(\d+)\n%%EOF\n$", b).group(1))
    assert b[inicio:inicio + 5] == b"xref\n"
    m = re.match(rb"xref\n0 (\d+)\n", b[inicio:])
    n = int(m.group(1))
    tabla = b[inicio + m.end(): inicio + m.end() + 20 * n]
    entradas = [tabla[i * 20:(i + 1) * 20] for i in range(n)]
    assert entradas[0] == b"0000000000 65535 f \n"
    assert int(re.search(rb"/Size (\d+)", b[inicio:]).group(1)) == n
    flujos = []
    for num in range(1, n):
        e = entradas[num]
        assert re.fullmatch(rb"\d{10} 00000 n \n", e), e
        off = int(e[:10])
        assert b[off:].startswith(f"{num} 0 obj\n".encode()), num
        fin = b.index(b"endobj", off)
        cuerpo = b[off:fin]
        if b"stream\n" in cuerpo:
            largo = int(re.search(rb"/Length (\d+)", cuerpo).group(1))
            ini = cuerpo.index(b"stream\n") + 7
            datos = cuerpo[ini:ini + largo]
            assert cuerpo[ini + largo:].startswith(b"\nendstream")
            flujos.append(zlib.decompress(datos).decode("ascii"))
    assert b"/Encoding /WinAnsiEncoding" in b and b"/BaseFont /Helvetica-Bold" in b
    return flujos


def textos(flujo: str) -> list[str]:
    """Tokeniza el flujo: cada cadena literal (con sus escapes) y cada operador; falla con operadores ajenos."""
    out, i, pila = [], 0, []
    while i < len(flujo):
        c = flujo[i]
        if c.isspace():
            i += 1
        elif c == "(":
            prof, i, buf = 1, i + 1, bytearray()
            while prof:
                c = flujo[i]
                if c == "\\":
                    sig = flujo[i + 1]
                    if sig in "01234567":
                        buf.append(int(flujo[i + 1:i + 4], 8))
                        i += 4
                        continue
                    buf.append(ord(sig))
                    i += 2
                    continue
                if c == "(":
                    prof += 1
                elif c == ")":
                    prof -= 1
                    if not prof:
                        i += 1
                        break
                buf.append(ord(c))
                i += 1
            pila.append(("s", buf.decode("cp1252")))
        else:
            j = i
            while j < len(flujo) and not flujo[j].isspace() and flujo[j] != "(":
                j += 1
            tok = flujo[i:j]
            i = j
            if tok.startswith("/") or re.fullmatch(r"-?\d+(\.\d+)?", tok):
                pila.append(("v", tok))
                continue
            assert tok in OPERADORES, tok
            if tok == "Tj":
                assert pila and pila[-1][0] == "s", "Tj sin cadena"
                out.append(pila[-1][1])
            pila = []
    return out


def texto_pdf(b: bytes) -> str:
    return "\n".join(t for f in estructura(b) for t in textos(f))


# --- pruebas ---------------------------------------------------------------------------------------------
def _dueno(tmp_path, idioma="es", resultados=None):
    r = tmp_path / "r.json"
    r.write_text(json.dumps(resultados or _caso()), encoding="utf-8")
    salida = tmp_path / f"dueno-{idioma}.pdf"
    assert main(["resumen", str(r), "--pdf", str(salida), "--idioma", idioma,
                 "--historial", str(tmp_path / "nohay"), "--tareas", str(tmp_path / "nohay.json")]) == 0
    return salida.read_bytes()


def _eua(tmp_path, resultados=None):
    r = tmp_path / "r.json"
    r.write_text(json.dumps(resultados or _caso()), encoding="utf-8")
    assert main(["reporte-eua", str(r), "--salida", str(tmp_path / "out"), "--pdf",
                 "--historial", str(tmp_path / "nohay")]) == 0
    return (tmp_path / "out" / "report.pdf").read_bytes()


def test_dueno_es_valido_con_acentos_firma_y_sin_promesas(tmp_path):
    t = texto_pdf(_dueno(tmp_path))
    assert "Resumen para el dueño" in t
    assert "Inventario y plan de migración" in t
    for palabra in ("Semáforo general", "Qué hacer", "Quién lo hace", "src/señal/h.ts"):
        assert palabra in t, palabra
    assert "Revisó:" in t and "Página 1 de" in t
    assert SECRETO not in t
    assert not re.search(PROHIBIDAS, t, re.I)


def test_dueno_en(tmp_path):
    t = texto_pdf(_dueno(tmp_path, "en"))
    assert "Owner summary" in t and "inventory and migration plan" in t.lower()
    assert "Reviewed by:" in t and "Page 1 of" in t
    assert not re.search(PROHIBIDAS, t, re.I)


def test_eua_valido_y_en_la_carpeta_con_manifiesto(tmp_path):
    t = texto_pdf(_eua(tmp_path))
    assert "Cryptographic Inventory and Post-Quantum Migration Plan" in t
    assert "6. Expert review and signature" in t and "Reviewed by:" in t
    assert "inventory and migration plan" in t.lower()
    assert SECRETO not in t
    assert not re.search(PROHIBIDAS, t, re.I)
    assert "report.pdf" in (tmp_path / "out" / "MANIFIESTO.sha256").read_text(encoding="utf-8")


def test_sin_pdf_no_cambia_la_carpeta_y_el_mensaje_menciona_la_opcion(tmp_path, capsys):
    r = tmp_path / "r.json"
    r.write_text(json.dumps(_caso()), encoding="utf-8")
    assert main(["reporte-eua", str(r), "--salida", str(tmp_path / "o"), "--historial", str(tmp_path / "x")]) == 0
    assert not (tmp_path / "o" / "report.pdf").exists()
    assert "--pdf" in capsys.readouterr().out


def test_ruta_maliciosa_no_rompe_el_pdf(tmp_path):
    for b in (_dueno(tmp_path), _eua(tmp_path)):
        flujos = estructura(b)
        todo = [t for f in flujos for t in textos(f)]   # falla si aparece un operador inyectado
        junto = re.sub(r"\s", "", "".join(todo))   # la ruta puede partirse en renglones
        assert "src/a)Tj(inyectado)TjETBT\\x(ñ)" in junto
        assert "\x1b" not in junto and "\\x1b" in junto   # el control se ve, no se ejecuta


def test_escape_y_sustitucion():
    assert pdf.literal("a(b)c\\d") == "(a\\(b\\)c\\\\d)"
    assert pdf.literal("ñ€—") == "(\\361\\200\\227)"
    assert pdf.winansi("≥ ● ✓ 中") == ">= • [x] [U+4E2D]"
    assert pdf.winansi("a\nb\x07") == "a b\\x07"


def test_corte_por_ancho_real():
    # Helvetica: "i" mide 222 y "m" 833 milésimas; a 10 pt, 100 pt caben 45 «i» pero solo 12 «m».
    assert pdf.ancho("i" * 45, "F1", 10) == pytest.approx(99.9)
    assert [len(x) for x in pdf.cortar("m" * 30, 100, "F1", 10)] == [12, 12, 6]
    assert pdf.ancho("Á", "F2", 10) == pytest.approx(7.22)
    for ln in pdf.cortar("palabra " * 80, 200, "F1", 10):
        assert pdf.ancho(ln, "F1", 10) <= 200


def test_reporte_grande_pagina_bien(tmp_path):
    hs = [_h("PQC-RSA-001" if i % 2 else "PQC-ECC-001", "rojo" if i % 3 else "amarillo",
             f"src/modulo_{i:04d}/archivo_con_nombre_largo_{i}.py", i) for i in range(600)]
    b = _eua(tmp_path, _res(*hs))
    flujos = estructura(b)
    n = len(flujos)
    assert n > 10
    for i, f in enumerate(flujos, 1):
        t = textos(f)
        assert f"Page {i} of {n}" in t
        # nada se dibuja fuera de la hoja (ni debajo del pie)
        for x, y in re.findall(r"(-?[\d.]+) (-?[\d.]+) Td", f):
            assert 0 <= float(x) <= 612 and 20 <= float(y) <= 792
    assert b.count(b"/Type /Page ") == n
    assert f"/Count {n}".encode() in b


@pytest.mark.skipif(not shutil.which("pdftotext"), reason="pdftotext no está instalado")
def test_pdftotext_lee_acentos_y_ingles(tmp_path):
    for b, esperado in ((_dueno(tmp_path), ["Resumen para el dueño", "Semáforo general", "Quién lo hace",
                                            "src/señal/h.ts", "Revisó:"]),
                        (_eua(tmp_path), ["Cryptographic Inventory and Post-Quantum Migration Plan",
                                          "Expert review and signature", "inventory and migration plan"])):
        f = tmp_path / "x.pdf"
        f.write_bytes(b)
        p = subprocess.run(["pdftotext", "-enc", "UTF-8", str(f), "-"], capture_output=True, timeout=60)
        assert p.returncode == 0, p.stderr
        assert not p.stderr.strip(), p.stderr
        t = re.sub(r"\s+", " ", p.stdout.decode("utf-8"))
        for e in esperado:
            assert e in t, e
        assert not re.search(PROHIBIDAS, t, re.I)
        assert SECRETO not in t
