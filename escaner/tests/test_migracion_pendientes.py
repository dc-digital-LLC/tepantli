"""R4.17: `arreglar pendientes` (listar -> uno -> aplicar -> deshacer), siempre uno por uno."""
from __future__ import annotations

import json

import pytest

from tepantli.cli import main

NGINX = "server {\n    listen 443 ssl;\n    ssl_certificate_key /k.key;\n    ssl_protocols TLSv1 TLSv1.2;\n}\n"
SSHD = "Port 22\nKexAlgorithms curve25519-sha256,diffie-hellman-group14-sha1\n"
TF = 'resource "aws_lb_listener" "x" {\n  protocol = "HTTPS"\n  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"\n}\n'


def _h(regla, archivo):
    return {"regla": regla, "nivel": "amarillo", "categoria": "codigo", "algoritmo": "TLS",
            "explicacion_es": "x", "arreglo_es": "y", "archivo": archivo, "linea": 1}


@pytest.fixture
def proyecto(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "nginx.conf").write_text(NGINX)
    (tmp_path / "sshd_config").write_text(SSHD)
    (tmp_path / "alb.tf").write_text(TF)
    res = {"herramienta": "pqc-scan", "tipo": "codigo", "objetivo": str(tmp_path),
           "hallazgos": [_h("PQC-IAC-001", "nginx.conf"), _h("PQC-TLS-002", "nginx.conf"),
                         _h("PQC-SSH-001", "sshd_config"), _h("PQC-CLOUD-001", "alb.tf"),
                         {**_h("PQC-RSA-001", "app.py")}]}
    (tmp_path / "res.json").write_text(json.dumps(res))
    return tmp_path


@pytest.mark.parametrize("n,nombre", [(1, "alb.tf"), (2, "nginx.conf"), (3, "sshd_config")])
def test_flujo_completo(proyecto, capsys, n, nombre):
    f = proyecto / nombre
    antes = f.read_bytes()
    base = ["arreglar", "pendientes", "--resultados", "res.json"]
    assert main(base) == 0
    s = capsys.readouterr().out
    assert "Arreglos pendientes: 3" in s and nombre in s and "app.py" not in s
    assert f.read_bytes() == antes

    assert main(base + ["--uno", str(n)]) == 0
    s = capsys.readouterr().out
    assert "+++" in s and "No cambié nada" in s and f.read_bytes() == antes

    assert main(base + ["--aplicar", str(n)]) == 0
    assert f.read_bytes() != antes
    assert len(list(proyecto.glob(nombre + ".pqc-respaldo-*"))) == 1
    # los demás no se tocaron (nada en lote)
    for otro in ("alb.tf", "nginx.conf", "sshd_config"):
        if otro != nombre:
            assert not list(proyecto.glob(otro + ".pqc-respaldo-*"))

    # aplicar otra vez exige ver el diff de nuevo (y ya no hay nada)
    assert main(base + ["--aplicar", str(n)]) == 0
    assert len(list(proyecto.glob(nombre + ".pqc-respaldo-*"))) == 1

    assert main(base + ["--deshacer", str(n)]) == 0
    assert f.read_bytes() == antes


def test_aplicar_sin_diff_previo_falla(proyecto, capsys):
    antes = (proyecto / "nginx.conf").read_bytes()
    assert main(["arreglar", "pendientes", "--resultados", "res.json", "--aplicar", "2"]) == 2
    assert "antes tienes que ver el diff" in capsys.readouterr().err
    assert (proyecto / "nginx.conf").read_bytes() == antes
    assert not list(proyecto.glob("nginx.conf.pqc-respaldo-*"))


def test_diff_de_otro_n_no_sirve(proyecto):
    base = ["arreglar", "pendientes", "--resultados", "res.json"]
    assert main(base + ["--uno", "3"]) == 0
    assert main(base + ["--aplicar", "2"]) == 2


def test_archivo_cambiado_entre_diff_y_aplicar_falla(proyecto, capsys):
    f = proyecto / "nginx.conf"
    base = ["arreglar", "pendientes", "--resultados", "res.json"]
    assert main(base + ["--uno", "2"]) == 0
    f.write_text(f.read_text() + "# cambio a mano\n")
    editado = f.read_bytes()
    capsys.readouterr()
    assert main(base + ["--aplicar", "2"]) == 2
    assert "cambió desde que viste el diff" in capsys.readouterr().err
    assert f.read_bytes() == editado
    assert main(base + ["--uno", "2"]) == 0 and main(base + ["--aplicar", "2"]) == 0


def test_copia_no_toca_original(proyecto):
    f = proyecto / "sshd_config"
    antes = f.read_bytes()
    assert main(["arreglar", "pendientes", "--resultados", "res.json", "--uno", "3", "--copia", "prueba"]) in (0, 1)
    assert f.read_bytes() == antes and (proyecto / "prueba" / "sshd_config").read_bytes() != antes


def test_sin_hallazgos(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "r.json").write_text(json.dumps({"herramienta": "pqc-scan", "objetivo": ".", "hallazgos": []}))
    assert main(["arreglar", "pendientes", "--resultados", "r.json"]) == 0
    assert "No hay arreglos pendientes" in capsys.readouterr().out


def test_historial(proyecto, capsys):
    h = proyecto / ".pqc" / "historial"
    h.mkdir(parents=True)
    (h / "a.json").write_text((proyecto / "res.json").read_text())
    assert main(["arreglar", "pendientes"]) == 0
    assert "Arreglos pendientes: 3" in capsys.readouterr().out


def test_no_hay_aplicar_en_lote(proyecto):
    with pytest.raises(SystemExit):
        main(["arreglar", "pendientes", "--resultados", "res.json", "--aplicar"])


# ---------------------------------------------------------------- R8.12: políticas ALB/NLB viejas

import pytest as _pytest

from tepantli.migracion import proponer as _proponer


def _tf(politica, protocolo="HTTPS"):
    return (f'resource "aws_lb_listener" "x" {{\n  protocol = "{protocolo}"\n  ssl_policy = "{politica}"\n}}\n')


@_pytest.mark.parametrize("politica", ["ELBSecurityPolicy-2016-08", "ELBSecurityPolicy-FS-1-2-2019-08",
                                       "ELBSecurityPolicy-TLS-1-2-2017-01"])
def test_politica_vieja_alb_propone_la_recomendada(politica):
    p = _proponer("terraform-aws", _tf(politica))
    assert p.hay_cambios and 'ssl_policy = "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"' in p.nuevo
    aviso = " ".join(p.avisos)
    assert "versión mínima de TLS" in aviso and "clientes viejos" in aviso and not p.a_mano


def test_politica_vieja_nlb_propone_la_recomendada_de_nlb():
    p = _proponer("terraform-aws", _tf("ELBSecurityPolicy-2016-08", "TLS"))
    assert 'ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"' in p.nuevo


def test_sin_recomendacion_requiere_mano_nunca_al_dia():
    p = _proponer("terraform-aws", 'resource "aws_lb_listener" "x" {\n  ssl_policy = "ELBSecurityPolicy-2016-08"\n}\n')
    assert not p.hay_cambios and p.a_mano and "requiere elegir política a mano" in " ".join(p.avisos)


@_pytest.mark.parametrize("protocolo,esperado", [("HTTPS", "pendiente"), ("HTTP", "a_mano")])
def test_pendientes_no_dice_al_dia(tmp_path, monkeypatch, capsys, protocolo, esperado):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "alb.tf").write_text(_tf("ELBSecurityPolicy-2016-08", protocolo))
    res = {"herramienta": "pqc-scan", "objetivo": str(tmp_path), "hallazgos": [_h("PQC-CLOUD-002", "alb.tf")]}
    (tmp_path / "r.json").write_text(json.dumps(res))
    assert main(["arreglar", "pendientes", "--resultados", "r.json"]) == 0
    s = capsys.readouterr().out
    assert "ya está al día" not in s
    assert ("Arreglos pendientes: 1" in s) if esperado == "pendiente" else ("a mano" in s and "No hay arreglos pendientes" not in s)
    assert main(["arreglar", "pendientes", "--resultados", "r.json", "--uno", "1"]) == 0
    assert capsys.readouterr().out
