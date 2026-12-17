"""`pqc-scan hoja-de-ruta` (R8.6): CSV y .ics válidos, con las mismas fechas que el plan."""
import csv
import io
import json
import re

import pytest

from tepantli.cli import main
from tepantli.reportes import calendario as cal
from tepantli.reportes import plan as _plan
from tepantli.reportes.resumen import resumen_dueno

CODIGO = "SECRETO_DE_CODIGO = rsa.generate()"


def _res():
    hs = [{"regla": r, "nivel": "rojo", "categoria": "codigo", "algoritmo": "RSA", "explicacion_es": "x",
           "arreglo_es": "y", "archivo": a, "linea": 3, "fragmento": CODIGO}
          for r, a in (("PQC-RSA-001", "a.py"), ("PQC-MD5-001", "b.py"), ("PQC-ECC-001", "c.py"))]
    return [{"herramienta": "pqc-scan", "tipo": "codigo", "objetivo": "repo", "fecha": "2026-12-11T10:00:00+00:00",
             "hallazgos": hs}]


def _desplegar(ics: str) -> list[str]:
    """Quita el plegado (CRLF + espacio) como lo haría un lector de iCalendar."""
    return ics.replace("\r\n ", "").split("\r\n")


def _eventos(ics: str) -> list[dict]:
    ev, actual = [], None
    for l in _desplegar(ics):
        if l == "BEGIN:VEVENT":
            actual = {}
        elif l == "END:VEVENT":
            ev.append(actual)
            actual = None
        elif actual is not None and l:
            k, v = l.split(":", 1)
            actual[k.split(";")[0]] = v
    return ev


@pytest.mark.parametrize("idioma", ["es", "en"])
def test_ics_valido_crlf_y_plegado(idioma):
    ics = cal.a_ics(cal.datos(_res(), idioma=idioma))
    assert ics.startswith("BEGIN:VCALENDAR\r\nVERSION:2.0\r\n") and ics.endswith("END:VCALENDAR\r\n")
    assert "\n" not in ics.replace("\r\n", "")                       # solo CRLF
    for linea in ics.split("\r\n")[:-1]:
        assert len(linea.encode("utf-8")) <= 75, linea
    assert ics.count("BEGIN:VEVENT") == ics.count("END:VEVENT") >= 5
    for e in _eventos(ics):
        assert re.fullmatch(r"\d{8}", e["DTSTART"]) and re.fullmatch(r"\d{8}T\d{6}Z", e["DTSTAMP"])
        assert e["DTEND"] > e["DTSTART"] and e["UID"].endswith("@tepantli.local")


def test_mismas_fechas_que_el_plan_y_uid_estable():
    an = _plan.analizar(_res())
    ev = {e["UID"]: e for e in _eventos(cal.a_ics(cal.datos(_res())))}
    for et in an["etapas"]:
        e = ev[f"pqc-etapa-{et['id']}@tepantli.local"]
        assert e["DTSTART"] == str(et["target_date"])[:10].replace("-", "")
    assert cal.a_ics(cal.datos(_res())) == cal.a_ics(cal.datos(_res()))     # sin hora de reloj: mismo archivo
    fechas = {p["regla"]: p["fecha_objetivo"] for p in resumen_dueno(_res(), max_problemas=3)["problemas"]}
    for p in cal.datos(_res())["problemas"]:
        assert p["fecha"] == fechas[p["regla"]]


def test_escapado_y_plegado_de_valores_largos():
    assert cal.escapar("a,b;c\\d\ne") == r"a\,b\;c\\d\ne"
    largo = "DESCRIPTION:" + "ñ," * 80
    trozos = cal.plegar(largo)
    assert len(trozos) > 1 and all(len(t.encode("utf-8")) <= 75 for t in trozos)
    assert all(t.startswith(" ") for t in trozos[1:])
    assert "".join([trozos[0]] + [t[1:] for t in trozos[1:]]) == largo      # no se pierde ni se parte un carácter


def test_sin_codigo_ni_promesas_y_con_aviso():
    for idioma, aviso in (("es", "no es una certificación ni garantía de cumplimiento legal"),
                          ("en", "not a certification")):
        d = cal.datos(_res(), idioma=idioma)
        for texto in (cal.a_ics(d), cal.a_csv(d)):
            assert CODIGO not in texto and "a.py" not in texto and "SECRETO" not in texto
            assert aviso in texto.lower().replace("\r\n ", "")
            assert not re.search(r"(?i)\b(cumple|certificado|garantizado|complies|guaranteed)\b", texto)
            assert not re.search(r"(?i)\bhttps?://", texto)


def test_csv_columnas_y_fechas():
    d = cal.datos(_res())
    filas = list(csv.reader(io.StringIO(cal.a_csv(d))))
    assert filas[0][0] == "tipo" and len(filas[0]) == 7
    etapas = {f[1]: f[3] for f in filas if f[0] == "Etapa"}
    assert etapas == {e["id"]: e["fecha"] for e in d["etapas"]} and len(etapas) == 5
    assert cal.a_csv(d).count("\r\n") == len(filas)
    en = list(csv.reader(io.StringIO(cal.a_csv(cal.datos(_res(), idioma="en")))))
    assert en[0][0] == "type" and any(f[0] == "Stage" for f in en)


def test_problemas_0_a_5():
    assert cal.datos(_res(), max_problemas=0)["problemas"] == []
    assert len(cal.datos(_res(), max_problemas=5)["problemas"]) >= 3
    with pytest.raises(ValueError):
        cal.datos(_res(), max_problemas=6)


def test_comando_escribe_archivo(tmp_path, capsys):
    ent = tmp_path / "r.json"
    ent.write_text(json.dumps(_res()[0]), encoding="utf-8")
    for fmt in ("ics", "csv"):
        sal = tmp_path / f"h.{fmt}"
        assert main(["hoja-de-ruta", str(ent), "--formato", fmt, "--salida", str(sal)]) == 0
        assert sal.read_bytes().count(b"\r\n") > 5
    assert (tmp_path / "h.csv").read_bytes().startswith(b"\xef\xbb\xbf")
    assert main(["hoja-de-ruta", str(ent), "--formato", "ics", "--problemas", "9"]) != 0
    assert main(["hoja-de-ruta", str(ent), "--formato", "ics", "--idioma", "en", "--salida", str(tmp_path / "e.ics")]) == 0
    assert "Nothing was sent" in capsys.readouterr().out


def test_app_agrega_enlace_al_calendario(tmp_path):
    from tepantli.app.cli import construir
    for idioma, ics, texto in (("es", "hoja-de-ruta.ics", "Agregar a mi calendario"),
                               ("en", "roadmap.ics", "Add to my calendar")):
        carpeta = tmp_path / idioma
        rutas = construir(_res(), carpeta, idioma=idioma)
        assert (carpeta / ics).is_file() and (carpeta / ics.replace(".ics", ".csv")).is_file()
        index = rutas["index"].read_text(encoding="utf-8")
        assert texto in index and f"href='{ics}'" in index.replace('"', "'")
    vacia = tmp_path / "vacia"
    construir([], vacia)
    assert not (vacia / "hoja-de-ruta.ics").exists()
