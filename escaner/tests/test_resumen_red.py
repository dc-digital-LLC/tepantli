"""R34: el resumen del dueño explica los hallazgos de la red (correo, dominio, sitio...) con «quién lo arregla», ES y EN."""
import re

import pytest

from tepantli.reportes import resumen, resumen_en

PROMESA = re.compile(r"certificad|cumple|garantiz|certified|guarantee|compliant", re.I)
FAMILIAS = ("CORREO", "DNS", "WEB", "HIST", "K8S", "RED", "CAP")
REGLAS = {"CORREO": "PQC-CORREO-004", "DNS": "PQC-DNS-002", "WEB": "PQC-WEB-001", "HIST": "PQC-HIST-001",
          "K8S": "PQC-K8S-001", "RED": "PQC-RED-CONN-001", "CAP": "PQC-CAP-001"}


def test_catalogo_es_y_en_tienen_las_mismas_familias_de_red():
    for f in FAMILIAS:
        assert f in resumen._CATALOGO and f in resumen_en.CATALOGO
        assert set(resumen._CATALOGO[f]) - {"peso"} == set(resumen_en.CATALOGO[f])


@pytest.mark.parametrize("fam", FAMILIAS)
@pytest.mark.parametrize("idioma", ("es", "en"))
def test_problema_de_red_trae_quien_y_no_promete(fam, idioma):
    r = [{"objetivo": "ejemplo.invalid", "hallazgos": [{"regla": REGLAS[fam], "nivel": "amarillo", "objetivo": "127.0.0.1:443"}]}]
    p = resumen.resumen_dueno(r, idioma=idioma)["problemas"][0]
    assert p["quien"] and "Pásale" not in p["que_hacer"] and "Pass this on" not in p["que_hacer"]
    for campo in ("titulo", "que_pasa", "por_que_importa", "que_hacer", "quien"):
        assert not PROMESA.search(p[campo]), (fam, campo)
    assert ("hosting" in p["quien"].lower() or "TI" in p["quien"] or "IT" in p["quien"] or "correo" in p["quien"].lower()
            or "email" in p["quien"].lower())
    if idioma == "en":
        assert not re.search(r"[áéíóúñ]", p["que_pasa"] + p["que_hacer"])
