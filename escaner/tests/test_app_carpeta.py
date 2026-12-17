import json
import pathlib
import re

import pytest

from tepantli.cli import main
from tepantli.modelo import Hallazgo, Resultado

PROHIBIDAS = r"\bcertificado\b|\bcumple\b|\bgarantizado\b|\bcertified\b|\bcomplies\b|\bguaranteed\b"
BASICAS = ["index.html", "asistente.html", "resumen-dueno.html", "reporte-tecnico.html"]


def _resultado(tmp_path):
    hs = [Hallazgo("PQC-RSA-001", "rojo", "codigo", "RSA-2048", "Usa RSA.", "Cambia a ML-KEM.", archivo="app.py", linea=3),
          Hallazgo("PQC-TLS-012", "amarillo", "tls", "TLS 1.2", "Sin híbrido.", "Activa X25519MLKEM768.",
                   objetivo="ejemplo.mx:443")]
    p = tmp_path / "r.json"
    p.write_text(Resultado("codigo", "/repo", hs, fecha="2026-11-05T10:00:00+00:00").a_json(), encoding="utf-8")
    return p


def _paginas(carpeta):
    return sorted(pathlib.Path(carpeta).rglob("*.html"))


def _correr(tmp_path, monkeypatch, *args):
    monkeypatch.chdir(tmp_path)
    salida = tmp_path / "app"
    assert main(["app", "--salida", str(salida), "--historial", str(tmp_path / "h"), *args]) == 0
    return salida


def test_con_datos(tmp_path, monkeypatch):
    salida = _correr(tmp_path, monkeypatch, "--resultados", str(_resultado(tmp_path)))
    for n in BASICAS:
        assert (salida / n).exists()
    assert (salida / "eua" / "report.html").exists()
    index = (salida / "index.html").read_text(encoding="utf-8")
    assert "asistente.html" in index and "eua/report.html" in index and "id='riesgo'" in index
    assert "RSA-2048" in (salida / "asistente.html").read_text(encoding="utf-8") or \
        "¿Estoy seguro?" in (salida / "asistente.html").read_text(encoding="utf-8")


@pytest.mark.parametrize("con_datos", [True, False])
def test_enlaces_relativos_existen(tmp_path, monkeypatch, con_datos):
    args = ["--resultados", str(_resultado(tmp_path))] if con_datos else []
    salida = _correr(tmp_path, monkeypatch, *args)
    for pag in _paginas(salida):
        t = pag.read_text(encoding="utf-8")
        for href in re.findall(r"href=['\"]([^'\"]+)['\"]", t):
            if href.startswith("#"):
                continue
            assert not re.match(r"[a-z]+:|//", href), href
            destino = (pag.parent / href.split("#")[0]).resolve()
            assert destino.exists(), f"{pag.name} enlaza a {href}"


@pytest.mark.parametrize("con_datos", [True, False])
def test_sin_recursos_externos_ni_palabras_prohibidas(tmp_path, monkeypatch, con_datos):
    args = ["--resultados", str(_resultado(tmp_path))] if con_datos else []
    salida = _correr(tmp_path, monkeypatch, *args)
    for pag in _paginas(salida):
        t = pag.read_text(encoding="utf-8")
        for p in ("fetch(", "XMLHttpRequest", "sendBeacon", "WebSocket", "EventSource", "<link", "src=", "@import"):
            assert p not in t, (pag.name, p)
        if pag.parent.name != "eua":   # el reporte en inglés tiene sus propias pruebas
            assert "http://" not in t and "https://" not in t, pag.name
            assert not re.search(PROHIBIDAS, t.lower()), pag.name


def test_sin_datos(tmp_path, monkeypatch):
    salida = _correr(tmp_path, monkeypatch)
    for n in BASICAS:
        assert "Todavía no hay datos" in (salida / n).read_text(encoding="utf-8"), n
    assert not (salida / "eua").exists()


def test_desde_historial(tmp_path, monkeypatch):
    from tepantli.historial import guardar
    guardar(_resultado(tmp_path), tmp_path / "h")
    salida = _correr(tmp_path, monkeypatch)
    assert "PQC-RSA-001" in (salida / "reporte-tecnico.html").read_text(encoding="utf-8")
