import json
import pathlib
import re

from tepantli.cli import main
from tepantli.reportes import proveedores as pv
from tepantli.reportes.pagina import a_html, a_markdown
from tepantli.reportes.resumen import resumen_dueno

FIX = pathlib.Path(__file__).parent / "datos" / "proveedores-detectados-prueba.json"


def _datos():
    return json.loads(FIX.read_text(encoding="utf-8"))


def _provs():
    return pv.proveedores_de([_datos()])


def _por_id():
    return {p["id"]: p for p in _provs()}


def test_semaforo():
    p = _por_id()
    assert p["nube-ejemplo"]["semaforo"] == "verde" and p["nube-ejemplo"]["etiqueta"] == "Listo"
    assert p["pac-ejemplo"]["semaforo"] == "amarillo" and p["pac-ejemplo"]["etiqueta"] == "En camino"
    assert p["banco-ejemplo"]["semaforo"] == "rojo" and p["banco-ejemplo"]["etiqueta"] == "Sin plan"
    assert p["correo-ejemplo"]["semaforo"] == "rojo" and p["correo-ejemplo"]["etiqueta"] == "No sabemos"
    # sin cripto vieja ligada: amarillo aunque no tenga plan
    assert p["hosting-ejemplo"]["semaforo"] == "amarillo"
    orden = [x["semaforo"] for x in _provs()]
    assert orden == sorted(orden, key=["rojo", "amarillo", "verde"].index)


def test_sin_fuente_no_afirma_listo():
    d = _datos()
    d["hallazgos"][0]["evidencia"]["fuentes"] = []
    p = {x["id"]: x for x in pv.proveedores_de([d])}
    assert p["nube-ejemplo"]["estado"] == "desconocido"


def test_tabla_con_fuente_y_motivo():
    md = pv.tabla_markdown(_provs())
    assert "Tus proveedores" in md and "https://pac.ejemplo.mx/seguridad" in md
    assert "Sin fuente pública" in md and "criptografía vieja" in md


def test_resumen_integra_seccion():
    r = resumen_dueno([_datos()])
    assert "Tus proveedores" not in a_markdown(r)
    assert "Tus proveedores" in a_markdown(r, "x", _provs())
    assert "Tus proveedores" in a_html(r, "x", _provs())


def test_correos_encabezado_y_contenido():
    c = pv.correos(_provs())
    assert "nube-ejemplo.es.txt" not in c           # ya está listo
    assert len(c) == 10                              # 5 proveedores x 2 idiomas
    for nombre, t in c.items():
        assert t.startswith("BORRADOR — lo revisa y lo manda el dueño. La app nunca envía correos."), nombre
    es, en = c["banco-ejemplo.es.txt"], c["banco-ejemplo.en.txt"]
    assert "X25519MLKEM768" in es and "X25519MLKEM768" in en
    assert "Asunto:" in es and "Subject:" in en
    assert "¿A quién podemos contactar" in es and "Whom can we contact" in en


def test_gobierno_es_nota_no_correo():
    t = pv.correos(_provs())["sat.es.txt"]
    assert "Seguimiento a anuncios oficiales" in t and "Asunto:" not in t


def test_sin_promesas_ni_rutas_ni_envio():
    for nombre, t in pv.correos(_provs()).items():
        assert not re.search(r"certificad|\bcumple|garantiz|guarantee|certified|complian", t, re.I), nombre
        assert not re.search(r"smtp|mailto|/home/|\.py\b|\.tf\b|\.yml\b", t, re.I), nombre
    md = pv.tabla_markdown(_provs())
    assert not re.search(r"certificad|\bcumple|garantiz", md, re.I)
    assert "facturar.py" not in md


def test_html_sin_recursos_externos():
    h = a_html(resumen_dueno([_datos()]), "x", _provs())
    assert not re.search(r"""(src|href)\s*=\s*["']?\s*(https?:)?//""", h, re.I)
    assert not re.search(r"url\(\s*['\"]?(https?:)?//", h, re.I)
    assert "<script" not in h and "mailto" not in h


def test_cli(tmp_path):
    out = tmp_path / "salida"
    assert main(["correos", str(FIX), "--carpeta", str(out)]) == 0
    assert len(list(out.glob("*.txt"))) == 10
    md = tmp_path / "r.md"
    assert main(["resumen", str(FIX), "--proveedores", str(FIX), "--md", str(md)]) in (0, 1)
    assert "Tus proveedores" in md.read_text(encoding="utf-8")
