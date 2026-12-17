"""R24.7: «Servers and keys seen without connecting» en el reporte de EUA (HTML y report-data.json)."""
import json
import re

from tepantli import modelo
from tepantli.cli import main
from tepantli.red import desde
from tepantli.reportes import eua, textos

KEY = "AAAAB3NzaC1yc2EAAAADAQABAAABgQDSECRETOLLAVEXYZ"
KNOWN = f"web1.ejemplo.mx ssh-ed25519 {KEY}\nweb2.ejemplo.mx ssh-rsa {KEY}\nweb3.ejemplo.mx ssh-rsa {KEY}\n"
CODIGO = modelo.Hallazgo(regla="PQC-RSA-001", nivel="rojo", categoria="codigo", algoritmo="RSA", archivo="app.py",
                         linea=3, explicacion_es="Usa RSA.", arreglo_es="Cambiar.", explicacion_en="Uses RSA.",
                         arreglo_en="Change.")
TITULO = "Servers and keys seen without connecting"


def _generar(tmp_path, con_desde):
    hs = [CODIGO]
    if con_desde:
        kh = tmp_path / "known_hosts"
        kh.write_text(KNOWN)
        hs += desde.leer(str(kh)).hallazgos
    f = tmp_path / "r.json"
    f.write_text(json.dumps(modelo.Resultado("red", "lista", hs).a_dict()), encoding="utf-8")
    out = tmp_path / "out"
    assert main(["reporte-eua", str(f), "--salida", str(out), "--historial", str(tmp_path / "nohay")]) == 0
    return (out / "report.html").read_text(encoding="utf-8"), \
        json.loads((out / "report-data.json").read_text(encoding="utf-8")), \
        (out / "cbom.cdx.json").read_text(encoding="utf-8")


def test_sin_desde_no_aparece(tmp_path):
    html, datos, _ = _generar(tmp_path, False)
    assert TITULO not in html and "servers_seen_without_connecting" not in datos


def test_con_desde_aparece_en_html_y_json(tmp_path):
    html, datos, cbom = _generar(tmp_path, True)
    sv = datos["servers_seen_without_connecting"]
    assert sv["servers_listed"] == 3 and sv["with_classical_key"] == 3
    assert TITULO in html and "do not come from a connection" in html
    assert html.index("Cryptographic inventory") < html.index(TITULO) < html.index("3. Risk assessment")
    for t in (html, json.dumps(datos), cbom):
        assert KEY not in t


def test_sin_palabras_prohibidas(tmp_path):
    html, datos, _ = _generar(tmp_path, True)
    texto = html.replace(eua.DISCLAIMER, "") + json.dumps(datos["servers_seen_without_connecting"])
    assert not re.search(textos.PROHIBIDAS_EN, texto, re.I)
    assert not eua.PROHIBIDAS.findall(texto.replace(eua.DISCLAIMER, ""))
