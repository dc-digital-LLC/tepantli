import json
import re

import pytest

from tepantli.app import junta
from tepantli.cli import main
from tepantli.historial.textos import ES, EN

PROHIBIDAS = r"\bcertificado\b|\bcumple\b|\bgarantizado\b|\bcertified\b|\bcompliant\b|\bcomplies\b|\bguaranteed\b"
TECNICAS = r"RSA|ML-KEM|TLS|SHA|MD5|\.py\b|PQC-|AES"


def _h(regla, nivel, archivo="a.py", contexto=None):
    h = {"regla": regla, "nivel": nivel, "categoria": "codigo", "algoritmo": "RSA-2048", "archivo": archivo,
         "linea": 1, "explicacion_es": "Usa RSA.", "arreglo_es": "Cambia.", "explicacion_en": "Uses RSA.",
         "arreglo_en": "Switch."}
    if contexto:
        h["contexto"] = contexto
    return h


def _esc(hs, fecha):
    return {"herramienta": "pqc-scan", "version": "x", "tipo": "codigo", "objetivo": "p", "fecha": fecha, "hallazgos": hs}


@pytest.fixture
def carpeta(tmp_path):
    h = tmp_path / "historial"
    h.mkdir()
    fechas = ["2026-10-01", "2026-11-01", "2026-12-01", "2026-12-10"]
    for i, f in enumerate(fechas):
        hs = [_h("PQC-RSA-001", "rojo", f"x{k}.py") for k in range(4 - i)] + [_h("PQC-X", "amarillo", "t.py", "prueba")]
        (h / f"{i}.json").write_text(json.dumps(_esc(hs, f + "T10:00:00+00:00")), encoding="utf-8")
    (tmp_path / "seg.json").write_text(json.dumps({"proveedores": {"banco": {
        "nombre": "Banco Ejemplo", "estado_correo": "enviado"}}}), encoding="utf-8")
    (tmp_path / "exc.json").write_text(json.dumps({"PQC-RSA-001": {
        "motivo": "Espera al proveedor", "fecha": "2026-11-01", "aprobo_rol": "Dirección", "vence": "2026-12-20"}}),
        encoding="utf-8")
    return tmp_path


def _correr(carpeta, idioma, extra=()):
    sal = carpeta / f"c-{idioma}.html"
    assert main(["junta", "--historial", str(carpeta / "historial"), "--seguimiento", str(carpeta / "seg.json"),
                 "--plan", str(carpeta / "no.json"), "--excepciones", str(carpeta / "exc.json"),
                 "--idioma", idioma, "--salida", str(sal), *extra]) == 0
    return sal.read_text(encoding="utf-8")


@pytest.mark.parametrize("idioma", ["es", "en"])
def test_carta_contenido_y_limites(carpeta, idioma):
    t = _correr(carpeta, idioma)
    L = ES if idioma == "es" else EN
    assert "@page{margin" in t and "@media print" in t   # sin tamaño fijo: carta y A4
    assert t.count("<li>") <= junta.N_DECISIONES + junta.N_FECHAS
    assert len(re.findall(r"<ol>.*?</ol>", t, re.S)[0].split("<li>")) - 1 == 3
    assert len(re.findall(r"<tr><th scope='row'>", t)) <= 3          # últimas 3 revisiones
    assert "Banco Ejemplo" in t and "Espera al proveedor" in t
    assert L["jt_decisiones"] in t and L["jt_fechas"] in t
    assert len(re.sub(r"<[^>]+>", " ", re.sub(r"<style>.*?</style>", " ", t, flags=re.S))) < 4500   # cabe en una hoja
    assert not re.search(r"https?://|src=|<link|fetch\(|XMLHttpRequest|sendBeacon|@import|url\(", t)
    texto = re.sub(r"<style>.*?</style>", "", t, flags=re.S)
    from tepantli.historial.textos import aviso
    sin_aviso = texto.replace(aviso(idioma), "")
    assert not re.search(PROHIBIDAS, sin_aviso, re.I)
    assert not re.search(TECNICAS, sin_aviso)
    assert aviso(idioma) in t
    assert not re.search(r"\$|USD|MXN|precio|price", sin_aviso)


def test_semaforo_solo_produccion_y_forma(carpeta):
    t = _correr(carpeta, "es")
    assert "ROJO" in t and "b-rojo" in t          # no solo color: palabra y forma
    d = junta.desde_carpeta(historial=str(carpeta / "historial"), hoy="2026-12-12")
    assert d["cuenta"]["rojo"] == 1 and d["cuenta"]["amarillo"] == 0   # lo de prueba no cuenta


def test_excepcion_vencida_y_sin_datos(carpeta, tmp_path):
    d = junta.desde_carpeta(historial=str(carpeta / "historial"), excepciones=str(carpeta / "exc.json"), hoy="2027-01-05")
    assert "Espera al proveedor" in " ".join(d["decisiones"]) and len(d["decisiones"]) == 3
    vacio = junta.a_html(junta.desde_carpeta(historial=str(tmp_path / "nada"), hoy="2026-12-12"))
    assert vacio.count("<li>") >= 3 and ES["jt_sem_vacio"] in vacio


def test_proyectos_y_enlace_en_app(carpeta, tmp_path, capsys):
    p = tmp_path / "proy" / ".pqc" / "historial"
    p.mkdir(parents=True)
    (p / "a.json").write_text(json.dumps(_esc([_h("PQC-RSA-001", "rojo")], "2026-12-01T10:00:00+00:00")), encoding="utf-8")
    sal = tmp_path / "j.html"
    assert main(["junta", "--proyectos", f"Tienda={tmp_path / 'proy'}", "--salida", str(sal)]) == 0
    assert "ROJO" in sal.read_text(encoding="utf-8")
    for idioma, nombre in (("es", "carta-junta.html"), ("en", "board-letter.html")):
        app = tmp_path / f"app-{idioma}"
        assert main(["app", "--historial", str(carpeta / "historial"), "--salida", str(app), "--idioma", idioma]) == 0
        assert nombre in (app / "index.html").read_text(encoding="utf-8")
        assert (app / nombre).exists()
        emp = tmp_path / f"emp-{idioma}"
        assert main(["app", "--proyectos", f"Tienda={tmp_path / 'proy'}", "--salida", str(emp), "--idioma", idioma]) == 0
        assert nombre in (emp / "index.html").read_text(encoding="utf-8") and (emp / nombre).exists()


def test_textos_iguales():
    assert set(ES) == set(EN)
