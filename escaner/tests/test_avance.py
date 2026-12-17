"""Pruebas de `pqc-scan avance` (R4.23) con un historial de ejemplo de 3 escaneos."""
import json

from tepantli.cli import main
from tepantli.historial import normalizar
from tepantli.reportes import avance, eua

CODIGO = "SECRETO_DE_CODIGO = rsa.generate()"
AVISO_ES = "No es una certificación ni garantía de cumplimiento legal"
AVISO_EN = "not a certification or a guarantee"


def _h(regla, nivel, archivo, linea=1):
    return {"regla": regla, "nivel": nivel, "categoria": "codigo", "algoritmo": "X", "explicacion_es": "x",
            "arreglo_es": "y", "archivo": archivo, "linea": linea, "fragmento": CODIGO}


def _sc(fecha, *hs):
    return {"herramienta": "pqc-scan", "version": "0.1.0", "tipo": "codigo", "objetivo": "repo",
            "fecha": fecha, "hallazgos": list(hs)}


def _historial():
    return [
        _sc("2026-10-01T10:00:00+00:00", _h("PQC-RSA-001", "rojo", "a.py"), _h("PQC-MD5-001", "rojo", "b.py"),
            _h("PQC-ECC-001", "rojo", "c.py"), _h("PQC-PEM-004", "amarillo", "k.pem")),
        _sc("2026-11-15T10:00:00+00:00", _h("PQC-RSA-001", "rojo", "a.py"), _h("PQC-ECC-001", "rojo", "c.py")),
        _sc("2026-12-11T10:00:00+00:00", _h("PQC-RSA-001", "rojo", "a.py"), _h("PQC-SHA1-001", "rojo", "z.py", 4)),
    ]


SEG = {"proveedores": {
    "sat": {"nombre": "SAT", "estado_correo": "contesto", "fecha_respuesta": "2026-11-20",
            "respuesta_estado": "en_camino", "respuesta": "Estamos certificados y garantizamos todo"},
    "banco": {"nombre": "Banco X", "estado_correo": "contesto", "fecha_respuesta": "2026-09-01",
              "respuesta_estado": "listo"},
    "pac": {"nombre": "PAC Y", "estado_correo": "enviado", "fecha_enviado": "2026-11-01"}}}


def _d(idioma="es", **kw):
    return avance.datos([normalizar(e) for e in _historial()], seguimiento=SEG, idioma=idioma, **kw)


def test_cerrados_nuevos_y_semaforo():
    d = _d()
    assert d["hay_comparacion"] and d["fecha_antes"] == "2026-10-01" and d["fecha_ahora"] == "2026-12-11"
    assert d["n_cerrados"] == 2 and d["n_nuevos"] == 1          # cerró MD5 y ECC; apareció SHA-1
    assert d["semaforo_antes"] == "rojo" and d["semaforo_ahora"] == "rojo"
    assert d["progreso"]["hay"] and d["progreso"]["antes"] == 4 and d["progreso"]["ahora"] == 2
    assert d["etapa"]["id"] == "S1" and d["sigue"] and all(x["cuando"] for x in d["sigue"])


def test_desde_cambia_la_base():
    d = _d(desde="2026-11-15")
    assert d["fecha_antes"] == "2026-11-15" and d["n_cerrados"] == 1 and d["n_nuevos"] == 1


def test_proveedores_que_contestaron_en_el_periodo():
    nombres = [p["nombre"] for p in _d()["proveedores"]]
    assert nombres == ["SAT"]                        # el banco contestó antes del periodo; el PAC no ha contestado
    assert [p["nombre"] for p in _d(desde="2026-08-01")["proveedores"]] == ["SAT"]  # base = primer escaneo


def test_semaforo_mejora_a_verde_o_amarillo():
    hist = [normalizar(_sc("2026-10-01T10:00:00+00:00", _h("PQC-RSA-001", "rojo", "a.py"))),
            normalizar(_sc("2026-12-01T10:00:00+00:00", _h("PQC-PEM-004", "amarillo", "k.pem")))]
    d = avance.datos(hist)
    assert (d["semaforo_antes"], d["semaforo_ahora"]) == ("rojo", "amarillo") and "→" in avance.a_markdown(d)


def test_un_solo_escaneo_o_ninguno():
    for hist in ([], [normalizar(_historial()[0])]):
        for idioma, frase in (("es", "Todavía no hay con qué comparar"), ("en", "nothing to compare with yet")):
            d = avance.datos(hist, idioma=idioma)
            assert not d["hay_comparacion"] and frase in avance.a_markdown(d) and frase in avance.a_html(d)


def test_es_y_en_mismos_numeros():
    es, en = _d("es"), _d("en")
    for k in ("n_cerrados", "n_nuevos", "fecha_antes", "fecha_ahora", "semaforo_ahora", "progreso"):
        assert es[k] == en[k], k
    assert [x["cuando"] for x in es["sigue"]][0].startswith("Antes de ")
    assert [x["cuando"] for x in en["sigue"]][0].startswith("Before ")
    assert "Semáforo" not in avance.a_markdown(en) and "Status" in avance.a_markdown(en)


def test_aviso_sin_promesas_ni_codigo():
    plan = {"organization": "Empresa certificada"}
    for idioma, aviso in (("es", AVISO_ES), ("en", AVISO_EN)):
        d = _d(idioma, plan=plan)
        for t in (avance.a_markdown(d), avance.a_html(d), json.dumps(d, ensure_ascii=False)):
            assert aviso.lower() in t.lower().replace("_", " ").replace("*", "") or t.startswith("{")
            limpio = t.replace(d["aviso"], "")
            assert not eua.PROHIBIDAS.findall(limpio), eua.PROHIBIDAS.findall(limpio)
            assert not __import__("tepantli.reportes.tecnico", fromlist=["x"]).PROHIBIDAS.findall(limpio)
            assert CODIGO not in t and "rsa.generate" not in t
        assert "garantizamos" not in avance.a_markdown(d)   # el texto libre del proveedor no se copia


def test_html_escapa_y_sin_recursos_externos():
    d = _d()
    d["sigue"][0]["titulo"] = "<script>alert(1)</script>"
    h = avance.a_html(d)
    assert "<script>" not in h and "http://" not in h and "https://" not in h


def test_cli(tmp_path):
    hist = tmp_path / "h"
    hist.mkdir()
    for i, e in enumerate(_historial()):
        (hist / f"{i}.json").write_text(json.dumps(e), encoding="utf-8")
    seg = tmp_path / "seg.json"
    seg.write_text(json.dumps(SEG), encoding="utf-8")
    for ext in ("md", "html"):
        out = tmp_path / f"a.{ext}"
        assert main(["avance", "--historial", str(hist), "--seguimiento", str(seg), "--idioma", "en",
                     "--salida", str(out)]) == 0
        t = out.read_text(encoding="utf-8")
        assert "Progress" in t and "SAT" in t
    assert main(["avance", "--historial", str(hist), "--desde", "ayer"]) != 0


def test_usa_la_comparacion_comun_y_reporta_lo_que_cambio():
    from tepantli import comparar
    ant = [_h("PQC-TLS-012", "rojo", "web.tf", 5), _h("PQC-MD5-001", "rojo", "b.py")]
    aho = [dict(_h("PQC-TLS-012", "amarillo", "web.tf", 6), algoritmo="TLS 1.2")]   # mismo sitio editado: cambió
    c = comparar.comparar(ant, aho)
    assert len(c["cambiaron"]) == 1 and c["cambiaron"][0]["mejoro"]
    d = avance.datos([normalizar(_sc("2026-10-01T10:00:00+00:00", *ant)), normalizar(_sc("2026-12-01T10:00:00+00:00", *aho))])
    assert d["n_cerrados"] == 1 and d["n_nuevos"] == 0                      # solo MD5 se cerró
    assert d["cambiaron"] and d["cambiaron"][0]["mejoro"] and d["cambiaron"][0]["antes"] == "rojo"
    md = avance.a_markdown(d)
    assert "Lo que cambió de nivel" in md and "mejoró" in md
    assert "What changed level" in avance.a_markdown(avance.datos(
        [normalizar(_sc("2026-10-01T10:00:00+00:00", *ant)), normalizar(_sc("2026-12-01T10:00:00+00:00", *aho))], idioma="en"))


def test_app_incluye_la_pagina_de_avance(tmp_path):
    hist = tmp_path / "h"
    hist.mkdir()
    for i, e in enumerate(_historial()):
        (hist / f"{i}.json").write_text(json.dumps(e), encoding="utf-8")
    for idioma, pagina in (("es", "avance.html"), ("en", "progress.html")):
        out = tmp_path / idioma
        assert main(["app", "--historial", str(hist), "--salida", str(out), "--idioma", idioma,
                     "--seguimiento", str(tmp_path / "no"), "--plan", str(tmp_path / "no")]) == 0
        assert (out / pagina).is_file() and pagina in (out / "index.html").read_text(encoding="utf-8")
        assert "index.html" in (out / pagina).read_text(encoding="utf-8")        # enlace de vuelta
