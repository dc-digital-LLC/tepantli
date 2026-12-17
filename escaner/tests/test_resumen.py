import json
import re

from tepantli.cli import main
from tepantli.reportes.pagina import a_html, a_markdown
from tepantli.reportes.resumen import AVISO, resumen_dueno


def _h(regla, nivel, archivo=None, linea=1, categoria="codigo", algoritmo="X", objetivo=None):
    h = {"regla": regla, "nivel": nivel, "categoria": categoria, "algoritmo": algoritmo,
         "explicacion_es": "Algo pasa.", "arreglo_es": "Arréglalo."}
    if archivo:
        h.update(archivo=archivo, linea=linea)
    if objetivo:
        h["objetivo"] = objetivo
    return h


def _res(*hs):
    return {"herramienta": "pqc-scan", "fecha": "2026-12-11T10:00:00+00:00", "objetivo": "x", "hallazgos": list(hs)}


def _caso():
    return [_res(
        *[_h("PQC-MD5-001", "rojo", "a.ts", i) for i in range(1, 11)],
        _h("PQC-RSA-001", "rojo", "pagos.py", 3),
        _h("PQC-TLS-012", "amarillo", categoria="tls", objetivo="ejemplo.mx:443"),
        _h("PQC-PEM-004", "amarillo", "k.pem", 1),
        _h("PQC-ECC-001", "amarillo", "e.py", 2),
    )]


def test_agrupa_repetidos():
    r = resumen_dueno(_caso())
    md5 = [p for p in r["problemas"] + r["otros"] if p["regla"] == "PQC-MD5-001"]
    assert len(md5) == 1 and md5[0]["cantidad"] == 10
    assert r["totales"]["problemas"] == 5


def test_top3_ordenado():
    r = resumen_dueno(_caso())
    assert len(r["problemas"]) == 3
    assert r["problemas"][0]["regla"] == "PQC-RSA-001"      # rojo no-huella primero
    assert r["problemas"][1]["regla"] == "PQC-MD5-001"      # rojo, aunque huella
    assert r["problemas"][2]["regla"] == "PQC-TLS-012"      # amarillo: servidor público antes que el resto
    for p in r["problemas"]:
        for campo in ("que_pasa", "por_que_importa", "que_hacer", "quien", "dificultad"):
            assert p[campo]
        assert p["dificultad"] in ("fácil", "mediano", "difícil")


def test_alerta_y_tls_publico_primero_entre_rojos():
    r = resumen_dueno([_res(_h("PQC-RSA-001", "rojo", "a.py"),
                            _h("PQC-TLS-001", "rojo", categoria="tls", objetivo="x.mx:443"))])
    assert r["problemas"][0]["regla"] == "PQC-TLS-001"


def test_excepciones_no_cuentan_en_semaforo():
    res = [_res(_h("PQC-RSA-001", "rojo", "src/cfdi/csd.ts", 7), _h("PQC-RSA-001", "rojo", "src/cfdi/csd.ts", 9))]
    r = resumen_dueno(res, {"csd.ts": "Depende del SAT"})
    assert r["semaforo"] == "verde"
    assert r["problemas"] == []
    assert len(r["proveedor"]) == 1 and r["proveedor"][0]["cantidad"] == 2
    assert r["proveedor"][0]["depende_proveedor"] and "SAT" in r["proveedor"][0]["motivo"]
    sin = resumen_dueno(res)
    assert sin["semaforo"] == "rojo"


def test_excepcion_por_regla():
    r = resumen_dueno([_res(_h("PQC-RSA-001", "rojo", "a.py"))], {"PQC-RSA-001": "Proveedor"})
    assert r["semaforo"] == "verde" and len(r["proveedor"]) == 1


def test_varios_resultados_sin_duplicar():
    a = _res(_h("PQC-RSA-001", "rojo", "a.py", 1))
    r = resumen_dueno([a, a, _res(_h("PQC-RSA-001", "rojo", "b.py", 2))])
    assert r["problemas"][0]["cantidad"] == 2


def test_html_y_markdown():
    r = resumen_dueno(_caso(), {"k.pem": "Proveedor X"})
    h = a_html(r)
    assert "http://" not in h and "https://" not in h
    assert "<script" not in h and "prefers-color-scheme" in h and "@page" in h
    assert AVISO in h and AVISO in a_markdown(r)
    assert "<b>" not in h or "&lt;" not in h  # sin inyección accidental


def test_html_escapa():
    r = resumen_dueno([_res(_h("PQC-RSA-001", "rojo", "<img>.py"))])
    assert "<img>" not in a_html(r)


def test_sin_promesas():
    r = resumen_dueno(_caso(), {"k.pem": "Proveedor X"})
    for texto in (a_html(r), a_markdown(r), json.dumps(r, ensure_ascii=False)):
        assert not re.search(r"(?i)certificado", texto)
        assert not re.search(r"(?i)\bcumple", texto)


def test_verde_sin_hallazgos():
    r = resumen_dueno([_res()])
    assert r["semaforo"] == "verde" and r["problemas"] == []


def test_cli(tmp_path):
    a = tmp_path / "a.json"
    a.write_text(json.dumps(_caso()[0]), encoding="utf-8")
    exc = tmp_path / "e.json"
    exc.write_text(json.dumps({"pagos.py": "Depende del banco"}), encoding="utf-8")
    h, m = tmp_path / "s.html", tmp_path / "s.md"
    assert main(["resumen", str(a), "--excepciones", str(exc), "--html", str(h), "--md", str(m)]) == 0
    assert AVISO in h.read_text(encoding="utf-8") and "banco" in m.read_text(encoding="utf-8")
