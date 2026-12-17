"""R25.7: `PQC-K8S-001` (kubeconfig con insecure-skip-tls-verify) tiene guía en `arreglar pendientes` y `arreglar plan`. Solo texto."""
from __future__ import annotations

import hashlib
import json
import socket

import pytest

from tepantli.cli import main
from tepantli.migracion import pendientes as P
from tepantli.migracion.plan import construir, texto
from tepantli.red import desde

TOKEN = "eyJTOKENSECRETO123"
LLAVE = "LS0tLS1CRUdJTiBSU0EgUFJJVkFURSBLRVktLS0tLQ=="
KUBE = (f"kind: Config\nclusters:\n- name: dev; rm -rf ~ `x`\n  cluster:\n    server: https://k8s.ejemplo.mx:6443\n"
        f"    insecure-skip-tls-verify: true\nusers:\n- name: u\n  user:\n    token: {TOKEN}\n    client-key-data: {LLAVE}\n")


@pytest.fixture
def kube(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    def no(*a, **k):
        raise AssertionError("sin red")
    monkeypatch.setattr(socket, "create_connection", no)
    f = tmp_path / "config"
    f.write_text(KUBE)
    return f


def _res(f, nivel):
    hs = [h.a_dict() for h in desde.leer(str(f)).hallazgos]
    assert [h["regla"] for h in hs] == ["PQC-K8S-001"]
    for h in hs:
        h["nivel"] = nivel
    return {"objetivo": str(f.parent), "hallazgos": hs}


@pytest.mark.parametrize("nivel", ["rojo", "amarillo"])
def test_pendientes_y_plan_rojo_o_amarillo_sin_tocar_el_archivo(kube, nivel, capsys):
    antes = hashlib.sha256(kube.read_bytes()).hexdigest()
    res = _res(kube, nivel)
    (kube.parent / "res.json").write_text(json.dumps(res))
    it = P.reunir(res)
    assert len(it) == 1 and it[0]["tipo"] == "kubeconfig" and it[0]["estado"] == "a_mano"
    salida = ""
    for idi in ("es", "en"):
        for args in (["arreglar", "pendientes", "--resultados", "res.json", "--idioma", idi],
                     ["arreglar", "pendientes", "--resultados", "res.json", "--uno", "1", "--idioma", idi],
                     ["arreglar", "plan", "--resultados", "res.json", "--idioma", idi]):
            assert main(args) == 0
            salida += capsys.readouterr().out
        salida += texto(res, idi, "2026-12-15")
    for campo in ("insecure-skip-tls-verify", "certificate-authority", "certificate-authority-data", "tls-server-name", "NOMBRE_DEL_CLUSTER"):
        assert campo in salida
    assert "huella" in salida and "fingerprint" in salida
    assert "kubectl config" not in salida.replace("kubectl config set-cluster` ", "").replace("`kubectl config set-cluster`", "")
    assert not any(l.strip().startswith("kubectl config") for l in salida.splitlines())
    # nada del archivo no confiable ni credenciales
    for malo in (TOKEN, LLAVE, "rm -rf", "k8s.ejemplo.mx"):
        assert malo not in salida
    assert hashlib.sha256(kube.read_bytes()).hexdigest() == antes
    assert not (kube.parent / ".pqc").exists() or not list((kube.parent / ".pqc").glob("*.bak"))


def test_plan_paso_ordenado_y_sin_aplicar(kube):
    pasos = construir(_res(kube, "rojo"), "es", "2026-12-15")["pasos"]
    assert len(pasos) == 1 and pasos[0]["aplicar"] is None and "tls --tipo" not in " ".join(pasos[0]["antes"])


def test_aplicar_no_hace_nada(kube, capsys):
    (kube.parent / "res.json").write_text(json.dumps(_res(kube, "rojo")))
    antes = kube.read_bytes()
    main(["arreglar", "pendientes", "--resultados", "res.json", "--aplicar", "1"])
    assert kube.read_bytes() == antes


@pytest.mark.parametrize("idi", ["es", "en"])
def test_plan_kubeconfig_textos_propios(kube, idi):
    md = texto(_res(kube, "rojo"), idi, "2026-12-15")
    assert "### " in md and "`config`" not in md.split("- **")[0]
    for malo in ("--deshacer", "--undo", "Requiere decidir a mano", "hand-picked policy", "Recarga tú", "Reload the service yourself",
                 "See the diff", "Ver el diff", "mínima de TLS", "minimum TLS version"):
        assert malo not in md, malo
    assert ("Ver la guía" if idi == "es" else "See the guide") in md
    assert ("no hay nada que deshacer" if idi == "es" else "nothing to undo") in md
    assert "Kubeconfig" in md
