"""R20.7: el texto sencillo de cada ficha de regla (lo que lee el dueño), ES y EN.

Largo máximo, siglas en el glosario (con liga en REGLAS.md), pares ES/EN completos, qué pasa si no se arregla y quién lo
arregla, tono tranquilo. El texto técnico (qué detecta, por qué, arreglo) no se revisa aquí: no se toca.
"""
from __future__ import annotations

import pathlib
import re

import pytest

from tepantli.reportes import fichas_dueno as F
from tepantli.reportes import reglas

RAIZ = pathlib.Path(__file__).resolve().parents[1]
PAGINA = RAIZ.parent / "pagina"
CAT = reglas.catalogo()
MAX_CHARS = 300
MAX_FRASES = 2
ALARMISTAS_ES = r"peligro|grave|cr[ií]tic|urgent|inmediat|catastr|desastre|alarma|¡|!|\bya\s+te\b|hackea|robar[ao]n|pánico"
ALARMISTAS_EN = r"danger|critical|urgent|immediate|catastroph|disaster|alarm|!|panic|hacked|severe"


def _terminos(ruta: pathlib.Path) -> dict[str, str]:
    """Glosario: sigla -> id de su término (el que la nombra en su <dt>)."""
    t = ruta.read_text(encoding="utf-8")
    out: dict[str, str] = {}
    for m in re.finditer(r'id="(t\d+)"[^>]*><dt><strong>(.*?)</strong>', t):
        for tok in F.SIGLA.findall(m.group(2)):
            out[tok] = m.group(1)
    return out


GLO_ES = _terminos(PAGINA / "glosario.html")
GLO_EN = _terminos(PAGINA / "en" / "glossary.html")


def _frases(t: str) -> int:
    return len(re.findall(r"[.!?](?:\s|$)", re.sub(r"\d\.\d", "", t)))


def test_cada_regla_tiene_su_explicacion_sencilla():
    assert len(CAT) >= 320
    for r in CAT:
        for k in ("dueno_es", "dueno_en", "quien"):
            assert r[k].strip(), (r["id"], k)


@pytest.mark.parametrize("idioma", ["es", "en"])
def test_largo_maximo_y_una_o_dos_frases(idioma):
    for r in CAT:
        t = r["dueno_" + idioma]
        assert len(t) <= MAX_CHARS, (r["id"], len(t), t)
        assert 1 <= _frases(t) <= MAX_FRASES, (r["id"], t)
        assert "{" not in t and "<" not in t and "`" not in t, (r["id"], t)


@pytest.mark.parametrize("idioma,glosario", [("es", GLO_ES), ("en", GLO_EN)])
def test_siglas_en_el_glosario_y_con_liga(idioma, glosario):
    md = (RAIZ / "REGLAS.md").read_text(encoding="utf-8")
    base = reglas.GLOSARIO_EN if idioma == "en" else reglas.GLOSARIO_ES
    for r in CAT:
        for sg in F.siglas(r["dueno_" + idioma]):
            assert sg in glosario, f"{r['id']}: la sigla {sg} no está en el glosario ({idioma})"
            assert sg in reglas.SIGLAS_GLOSARIO, f"{r['id']}: {sg} no tiene liga"
            assert reglas.SIGLAS_GLOSARIO[sg] == glosario[sg], f"{sg}: la liga no es la de su término"
            assert f"[{sg}]({base}#{glosario[sg]})" in md, (r["id"], sg)


def test_las_ligas_del_glosario_existen():
    for sg, ancla in reglas.SIGLAS_GLOSARIO.items():
        assert any(ancla == v for k, v in {**GLO_ES, **GLO_EN}.items()), (sg, ancla)
    for ruta, nombre in ((PAGINA / "glosario.html", reglas.GLOSARIO_ES), (PAGINA / "en" / "glossary.html", reglas.GLOSARIO_EN)):
        assert (RAIZ / nombre).resolve() == ruta.resolve()
        for ancla in set(reglas.SIGLAS_GLOSARIO.values()):
            assert f'id="{ancla}"' in ruta.read_text(encoding="utf-8"), (ruta.name, ancla)


def test_pares_es_en_completos():
    for r in CAT:
        es, en = r["dueno_es"], r["dueno_en"]
        assert es != en, r["id"]
        assert _frases(es) == _frases(en), (r["id"], es, en)
        assert not re.search(r"[áéíóúñ¿¡]", en), (r["id"], en)           # nada en español dentro del inglés
        assert not re.search(r"\b(el|la|los|las|que|con|una|para)\b", en.lower()), (r["id"], en)
        cambia = lambda s: {"IT": "TI"}.get(s, s)  # noqa: E731
        assert {cambia(s) for s in F.siglas(en)} == F.siglas(es), (r["id"], F.siglas(es), F.siglas(en))


def test_dice_que_pasa_y_quien_lo_arregla():
    for r in CAT:
        es, en, q = r["dueno_es"], r["dueno_en"], r["quien"]
        if q == "ninguno":
            assert r["nivel"].split("/")[-1] == "verde" or r["id"] in F.POR_ID or "verde" in r["nivel"], r["id"]
            assert F.NADA_ES in es and F.NADA_EN in en, r["id"]
            continue
        assert q in F.QUIEN, (r["id"], q)
        assert "Si no se arregla" in es or r["id"] in F.POR_ID, (r["id"], es)
        assert "If it is not fixed" in en or r["id"] in F.POR_ID, (r["id"], en)
        qes, qen = F.QUIEN[q]
        assert qes in es and qen in en, (r["id"], q)
        if r["id"] in F.POR_ID:
            assert "arregla" in es and "fixes" in en, r["id"]


def test_quien_es_el_programador_el_proveedor_o_ti():
    usados = {r["quien"] for r in CAT}
    assert {"prog", "ti", "prov", "ti_prov"} <= usados
    assert usados <= set(F.QUIEN) | {"ninguno"}


def test_tono_tranquilo_y_sin_promesas():
    for r in CAT:
        assert not re.search(ALARMISTAS_ES, r["dueno_es"], re.I), (r["id"], r["dueno_es"])
        assert not re.search(ALARMISTAS_EN, r["dueno_en"], re.I), (r["id"], r["dueno_en"])
        for t in (r["dueno_es"], r["dueno_en"]):
            assert not re.search(r"\$|precio|price|certificado\b|certified|garantiz|guarantee|cumple|complies|\b(first|best|único|primero)\b", t, re.I), (r["id"], t)
            assert not re.search(r"\bclave\b", t, re.I), r["id"]


def test_el_texto_tecnico_sigue_en_su_lugar():
    md = (RAIZ / "REGLAS.md").read_text(encoding="utf-8")
    for r in CAT:
        for k in ("detecta_es", "por_que_es", "arreglo_es", "detecta_en", "por_que_en", "arreglo_en"):
            assert " ".join(r[k].replace("|", "/").split()) in md, (r["id"], k)
        assert md.count(f"`{r['id']}`") == 2


def test_reglas_md_trae_la_columna_para_el_dueno():
    md = (RAIZ / "REGLAS.md").read_text(encoding="utf-8")
    assert "| Id | Nivel | En palabras sencillas | Qué detecta | Por qué | Arreglo |" in md
    assert "| Id | Level | In plain words | What it detects | Why | Fix |" in md
    assert md.count("| En palabras sencillas |") == md.count("| In plain words |") > 20


def test_todos_los_temas_tienen_pares_y_prefijo_conocido():
    for p, (quien, niveles) in F.TEMAS.items():
        assert quien in F.QUIEN, p
        for n, t in niveles.items():
            assert n in ("rojo", "amarillo", "verde"), (p, n)
            assert len(t) == (2 if n == "verde" else 4), (p, n)
            assert all(x.strip() for x in t), (p, n)
