"""Recorre TODAS las reglas del escáner (R4.15) y vigila que escaner/REGLAS.md esté al día."""
import pathlib

from tepantli.codigo import lenguajes as L
from tepantli.codigo import reglas as R
from tepantli.reportes import reglas

RAIZ = pathlib.Path(__file__).resolve().parents[1]
NIVELES = {"rojo", "amarillo", "verde"}


def test_cada_regla_tiene_nivel_y_textos_es_en():
    cat = reglas.catalogo()
    assert len(cat) >= 80
    for r in cat:
        assert r["id"].startswith("PQC-"), r
        assert set(r["nivel"].split("/")) <= NIVELES, r
        for campo in ("detecta_es", "detecta_en", "por_que_es", "por_que_en", "arreglo_es", "arreglo_en"):
            assert r[campo].strip(), f"{r['id']} no tiene {campo}"
        assert "{" not in r["por_que_es"] + r["arreglo_es"] + r["por_que_en"] + r["arreglo_en"], r["id"]


def test_ids_unicos():
    ids = [r["id"] for r in reglas.catalogo()]
    assert len(ids) == len(set(ids)), sorted({i for i in ids if ids.count(i) > 1})


def test_incluye_todas_las_reglas_de_codigo_y_lenguajes():
    ids = {r["id"] for r in reglas.catalogo()}
    for r in R.TODAS + L.TODAS_LENG:
        assert r.id in ids and r.nivel in NIVELES
        for t in (r.explicacion_es, r.arreglo_es, r.explicacion_en, r.arreglo_en):
            assert t.strip(), r.id
    assert R.RSA_CORTA_ID in ids


def test_ninguna_regla_del_codigo_queda_sin_ficha():
    escritos = reglas.ids_en_codigo(RAIZ / "tepantli")
    fichas = {r["id"] for r in reglas.catalogo()}
    sin_ficha = sorted(escritos - fichas)
    assert not sin_ficha, (f"Estas reglas existen en el código pero no están en el catálogo: {sin_ficha}. "
                           "Si son de código o lenguajes se agregan solas; si se arman dentro de red, alertas "
                           "o proveedores, agrega su ficha en tepantli/reportes/reglas.py (_OTRAS) y regenera.")
    huerfanas = sorted(fichas - escritos)
    assert not huerfanas, f"Fichas sin regla en el código: {huerfanas}"


def test_reglas_md_esta_al_dia():
    esperado = reglas.a_markdown()
    actual = (RAIZ / "REGLAS.md").read_text(encoding="utf-8")
    assert actual == esperado, ("escaner/REGLAS.md no está al día con las reglas del escáner. "
                                f"Regenéralo con:  {reglas.COMO_REGENERAR}")


def test_reglas_md_explica_el_semaforo_y_lleva_aviso():
    md = (RAIZ / "REGLAS.md").read_text(encoding="utf-8")
    assert md.index("Qué significa el semáforo") < md.index("PQC-")
    assert md.index("What the traffic light means") < md.index("# Scanner rules") + 400
    assert md.index("# Scanner rules (pqc-scan)") > md.index("Qué significa el semáforo")   # ES arriba, EN abajo
    assert reglas.AVISO_ES in md and reglas.AVISO_EN in md
    for r in reglas.catalogo():
        assert md.count(f"`{r['id']}`") == 2      # una vez en español y una en inglés
