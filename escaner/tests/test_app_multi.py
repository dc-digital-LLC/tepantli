import json
import re

import pytest

from tepantli.cli import main
from tepantli.historial.textos import ES, EN

PROHIBIDAS = r"\bcertificado\b|\bcumple\b|\bgarantizado\b|\bcertified\b|\bcompliant\b|\bcomplies\b|\bguaranteed\b"


def _h(regla, nivel, archivo, algoritmo="RSA-2048", contexto=None):
    h = {"regla": regla, "nivel": nivel, "categoria": "codigo", "algoritmo": algoritmo, "archivo": archivo,
         "linea": 1, "explicacion_es": "Usa RSA.", "arreglo_es": "Cambia a ML-KEM.",
         "explicacion_en": "Uses RSA.", "arreglo_en": "Switch to ML-KEM."}
    if contexto:
        h["contexto"] = contexto
    return h


def _escaneo(hs, nombre):
    return {"herramienta": "pqc-scan", "version": "x", "tipo": "codigo", "objetivo": nombre,
            "fecha": "2026-12-01T10:00:00+00:00", "hallazgos": hs}


@pytest.fixture
def tres(tmp_path):
    casos = {
        "Tienda en línea": [_h("PQC-OK-001", "verde", "ok.py", "ML-KEM-768")],
        "Sistema interno": [_h("PQC-RSA-001", "rojo", "tests/test_x.py", contexto="prueba")],
        "Facturación": [_h("PQC-RSA-001", "rojo", "pagos.py"), _h("PQC-MD5-001", "rojo", "h.py", "MD5"),
                        _h("PQC-TLS-012", "amarillo", "tls.py", "TLS 1.2")],
    }
    args = []
    for nombre, hs in casos.items():
        h = tmp_path / nombre / ".pqc" / "historial"
        h.mkdir(parents=True)
        (h / "a.json").write_text(json.dumps(_escaneo(hs, nombre)), encoding="utf-8")
        args.append(f"{nombre}={tmp_path / nombre}")
    return args


def _correr(tmp_path, monkeypatch, args, idioma="es"):
    monkeypatch.chdir(tmp_path)
    salida = tmp_path / "app"
    assert main(["app", "--idioma", idioma, "--salida", str(salida), "--proyectos", *args]) == 0
    return salida


@pytest.mark.parametrize("idioma", ["es", "en"])
def test_portada_y_subcarpetas(tmp_path, monkeypatch, tres, idioma):
    salida = _correr(tmp_path, monkeypatch, tres, idioma)
    portada = (salida / "index.html").read_text(encoding="utf-8")
    t = ES if idioma == "es" else EN
    assert t["emp_titulo"] in portada
    # general = el peor (rojo); el de pruebas es amarillo; el verde queda verde
    assert f"<b>{t['nivel']['rojo']}</b>" in portada
    for slug in ("tienda-en-linea", "sistema-interno", "facturacion"):
        assert (salida / slug / "index.html").exists()
        assert f"{slug}/index.html" in portada
        sub = (salida / slug / "index.html").read_text(encoding="utf-8")
        assert "../index.html" in sub
    assert t["emp_solo_pruebas"].strip() in portada
    # problemas de la empresa con su proyecto y su "cuándo"
    assert "Facturación" in portada and ("Cuándo" in portada or "When" in portada)
    assert re.search(r"(Antes de|Ahora|Before|Now)", portada)


def test_semaforo_general_ignora_proyecto_que_no_cuenta(tmp_path, monkeypatch, tres):
    proy = {"A": {"ruta": tres[0].split("=")[1]}, "B": {"ruta": tres[2].split("=")[1], "produccion": False}}
    (tmp_path / "proyectos.json").write_text(json.dumps(proy), encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    assert main(["app", "--salida", str(tmp_path / "app"), "--proyectos", "proyectos.json"]) == 0
    portada = (tmp_path / "app" / "index.html").read_text(encoding="utf-8")
    assert "<b>verde</b>" in portada and "no cuenta" in portada


@pytest.mark.parametrize("idioma", ["es", "en"])
def test_enlaces_recursos_y_palabras(tmp_path, monkeypatch, tres, idioma):
    salida = _correr(tmp_path, monkeypatch, tres, idioma)
    for pag in salida.rglob("*.html"):
        t = pag.read_text(encoding="utf-8")
        for href in re.findall(r"href=['\"]([^'\"]+)['\"]", t):
            if href.startswith("#"):
                continue
            assert not re.match(r"[a-z]+:|//", href), href
            assert (pag.parent / href.split("#")[0]).exists(), (pag, href)
        for p in ("fetch(", "XMLHttpRequest", "sendBeacon", "WebSocket", "EventSource", "<link", "src=", "@import"):
            assert p not in t, (pag.name, p)
        if pag.parent.name != "eua" and pag.parent == salida:
            assert "http://" not in t and "https://" not in t
            quitado = re.sub(r"(not a certification[^.<]*|no es una certificación[^.<]*)", "", t, flags=re.I)
            assert not re.search(PROHIBIDAS, quitado.lower()), pag


def test_accesible(tmp_path, monkeypatch, tres):
    portada = (_correr(tmp_path, monkeypatch, tres) / "index.html").read_text(encoding="utf-8")
    assert "scope='col'" in portada and "scope='row'" in portada and 'lang="es"' in portada
    assert "role='status'" in portada and "aria-hidden" in portada   # el color nunca es lo único: va el texto


def test_sin_datos(tmp_path, monkeypatch):
    (tmp_path / "vacio").mkdir()
    salida = _correr(tmp_path, monkeypatch, [f"Vacío={tmp_path / 'vacio'}"])
    assert "Todavía no hay datos" in (salida / "index.html").read_text(encoding="utf-8")
    assert (salida / "vacio" / "index.html").exists()


def test_proyecto_mal_escrito(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert main(["app", "--proyectos", "sin-igual"]) == 2
