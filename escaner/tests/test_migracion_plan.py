"""R8.18: `arreglar plan` (orden, deshacer en cada paso, sin código del cliente, ES/EN, no aplica nada)."""
from __future__ import annotations

import json
import re

import pytest

from tepantli.cli import main
from tepantli.migracion.plan import construir, texto

SECRETO = "SECRETO_DEL_CLIENTE_42"


def _h(regla, archivo, linea=1, categoria="codigo", nivel="rojo"):
    return {"regla": regla, "nivel": nivel, "categoria": categoria, "algoritmo": "X", "archivo": archivo,
            "linea": linea, "fragmento": SECRETO}


@pytest.fixture
def proyecto(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "nginx.conf").write_text("server {\n listen 443 ssl;\n ssl_certificate_key /k;\n ssl_protocols TLSv1 TLSv1.2;\n}\n")
    (tmp_path / "sshd_config").write_text("Port 22\n")
    (tmp_path / "alb.tf").write_text('resource "aws_lb_listener" "x" {\n protocol = "HTTPS"\n ssl_policy = "ELBSecurityPolicy-2016-08"\n}\n')
    (tmp_path / "app.py").write_text(f"h = md5(x)  # {SECRETO}\n")
    res = {"herramienta": "pqc-scan", "objetivo": str(tmp_path), "hallazgos": [
        _h("PQC-IAC-001", "nginx.conf"), _h("PQC-SSH-001", "sshd_config"), _h("PQC-CLOUD-002", "alb.tf"),
        _h("PQC-MD5-001", "app.py"), _h("PQC-CERT-001", "cert.pem", categoria="certificado"),
        _h("PQC-PROV-001", "x.py", categoria="proveedor", nivel="amarillo")]}
    (tmp_path / "res.json").write_text(json.dumps(res))
    return tmp_path, res


def test_orden_certificados_al_final_y_grupos_primero(proyecto):
    _, res = proyecto
    fases = [p["fase"] for p in construir(res, "es", "2026-12-12")["pasos"]]
    assert fases == sorted(fases) and fases[0] == 1 and fases[-1] == 5
    pasos = construir(res, "es", "2026-12-12")["pasos"]
    assert pasos[-1]["archivo"] == "cert.pem"
    # nginx (grupos híbridos) antes que la política vieja del ALB (versión mínima)
    nombres = [p["archivo"] for p in pasos]
    assert nombres.index("nginx.conf") < nombres.index("alb.tf")


def test_cada_paso_tiene_deshacer_rol_etapa_y_diff(proyecto):
    _, res = proyecto
    for idioma in ("es", "en"):
        for p in construir(res, idioma, "2026-12-12")["pasos"]:
            assert p["deshacer"] and all(d.strip() for d in p["deshacer"])
            assert p["rol_nombre"] and re.fullmatch(r"S[0-4]", p["etapa"]) and p["ver"] and p["antes"] and p["despues"]


def test_comandos_exactos_y_verificar(proyecto):
    _, res = proyecto
    md = texto(res, "es", "2026-12-12")
    assert "pqc-scan arreglar pendientes --uno 2" in md and "--aplicar 2" in md and "--deshacer 2" in md
    assert "--verificar" in md and "NO cierres la sesión SSH actual" in md
    assert "pqc-scan arreglar codigo app.py:1" in md and "pqc-scan arreglar certificado cert.pem" in md
    assert "clientes viejos" in md and "no es una certificación" in md.lower()


def test_sin_codigo_del_cliente(proyecto):
    _, res = proyecto
    for idioma in ("es", "en"):
        assert SECRETO not in texto(res, idioma, "2026-12-12")


def test_ingles_y_espanol(proyecto):
    _, res = proyecto
    es, en = texto(res, "es", "2026-12-12"), texto(res, "en", "2026-12-12")
    assert "# Plan de cambio" in es and "Cómo deshacer" in es
    assert "# Change plan" in en and "How to undo" in en and "Cómo deshacer" not in en
    assert "not a certification" in en.lower() or "not a certification" in en


def test_no_aplica_nada(proyecto, capsys):
    tmp, _ = proyecto
    antes = {p.name: p.read_bytes() for p in tmp.iterdir()}
    assert main(["arreglar", "plan", "--resultados", "res.json", "--salida", "PLAN-DE-CAMBIO.md"]) == 0
    assert (tmp / "PLAN-DE-CAMBIO.md").is_file()
    despues = {p.name: p.read_bytes() for p in tmp.iterdir() if p.name != "PLAN-DE-CAMBIO.md"}
    assert despues == antes and not (tmp / ".pqc").exists()
    assert main(["arreglar", "plan", "--resultados", "res.json", "--idioma", "en"]) == 0
    assert "# Change plan" in capsys.readouterr().out


def test_sin_pendientes(tmp_path):
    assert "No hay arreglos pendientes" in texto({"objetivo": str(tmp_path), "hallazgos": []}, "es", "2026-12-12")
    assert "no pending fixes" in texto({"objetivo": str(tmp_path), "hallazgos": []}, "en", "2026-12-12")


def test_la_carpeta_de_la_app_trae_el_plan(proyecto):
    from tepantli.app.cli import construir as app
    tmp, res = proyecto
    res = dict(res, tipo="codigo", fecha="2026-12-12T10:00:00+00:00", resumen={"rojo": 4, "amarillo": 1, "verde": 0, "semaforo": "rojo", "total": 5})
    for idioma, nombre in (("es", "plan-de-cambio.html"), ("en", "change-plan.html")):
        rutas = app([res], tmp / f"app-{idioma}", hoy="2026-12-12", idioma=idioma)
        pagina = rutas["plan"].read_text(encoding="utf-8")
        assert rutas["plan"].name == nombre and "pqc-scan arreglar pendientes --uno" in pagina
        assert SECRETO not in pagina
        assert nombre in (tmp / f"app-{idioma}" / "index.html").read_text(encoding="utf-8")
