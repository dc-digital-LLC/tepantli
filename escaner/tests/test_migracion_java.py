"""R17.6: `arreglar java java.security` (jdk.tls.disabledAlgorithms y jdk.certpath.disabledAlgorithms) con diff, copia, aplicar y deshacer."""
from __future__ import annotations

import json

import pytest

from tepantli.cli import main
from tepantli.migracion import adivinar_tipo, proponer
from tepantli.migracion.plan import texto as plan_texto

JS = """\
# java.security de la tienda  (comentarios y orden deben quedar igual)
security.provider.1=SUN
# jdk.tls.disabledAlgorithms=NADA   <- comentado: no se toca
jdk.tls.disabledAlgorithms=SSLv3, RC4, DES, \\
    MD5withRSA, DH keySize < 1024
jdk.certpath.disabledAlgorithms=MD2, MD5, \\
    RSA keySize < 1024, DSA keySize < 1024
jdk.security.legacyAlgorithms=SHA1, RSA keySize < 2048
"""


def _h(regla, linea):
    return {"regla": regla, "nivel": "rojo", "categoria": "codigo", "algoritmo": "TLS", "archivo": "java.security", "linea": linea}


@pytest.fixture
def proyecto(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "java.security").write_text(JS)
    res = {"herramienta": "pqc-scan", "objetivo": str(tmp_path),
           "hallazgos": [_h("PQC-SVC-050", 4), _h("PQC-SVC-051", 4)]}
    (tmp_path / "res.json").write_text(json.dumps(res))
    return tmp_path


def test_agrega_lo_que_falta_y_conserva_el_resto():
    p = proponer("java", JS)
    n = p.nuevo.splitlines()
    assert n[:3] == JS.splitlines()[:3]
    assert n[3] == "jdk.tls.disabledAlgorithms=SSLv3, RC4, DES, \\"
    assert n[4] == "    MD5withRSA, DH keySize < 1024, \\" and n[5] == "    TLSv1, TLSv1.1"
    assert "RSA keySize < 2048, DSA keySize < 1024" in p.nuevo          # 1024 -> 2048 en su sitio
    assert "SHA1" in " ".join(p.cambios) and "jdk.security.legacyAlgorithms=SHA1, RSA keySize < 2048" in p.nuevo
    assert "sistemas viejos" in " ".join(p.avisos)


def test_idempotente_y_crlf():
    p = proponer("java", JS)
    assert not proponer("java", p.nuevo).hay_cambios
    crlf = proponer("java", JS.replace("\n", "\r\n")).nuevo
    assert "\n" not in crlf.replace("\r\n", "") and "TLSv1, TLSv1.1" in crlf
    assert not proponer("java", "jdk.tls.disabledAlgorithms=SSLv3, TLSv1, TLSv1.1\njdk.certpath.disabledAlgorithms=SHA1 jdkCA & usage TLSServer, RSA keySize < 2048\n").hay_cambios


def test_una_sola_linea_y_sha1_solo_jar_no_cuenta():
    p = proponer("java", "jdk.tls.disabledAlgorithms=SSLv3\njdk.certpath.disabledAlgorithms=MD5, SHA1 usage SignedJAR & denyAfter 2019-01-01\n")
    assert p.nuevo == ("jdk.tls.disabledAlgorithms=SSLv3, TLSv1, TLSv1.1\n"
                       "jdk.certpath.disabledAlgorithms=MD5, SHA1 usage SignedJAR & denyAfter 2019-01-01, SHA1, RSA keySize < 2048\n")


def test_si_la_propiedad_no_esta_no_se_inventa():
    p = proponer("java", "security.provider.1=SUN\n")
    assert not p.hay_cambios and p.a_mano and "REEMPLAZA" in " ".join(p.avisos)


def test_adivina_tipo():
    assert adivinar_tipo("conf/security/java.security", JS) == "java"


def test_flujo_pendientes_diff_copia_aplicar_deshacer(proyecto, capsys):
    f = proyecto / "java.security"
    antes = f.read_bytes()
    base = ["arreglar", "pendientes", "--resultados", "res.json"]
    assert main(base) == 0 and "[java] java.security" in capsys.readouterr().out
    assert main(base + ["--aplicar", "1"]) == 2 and f.read_bytes() == antes
    assert main(base + ["--uno", "1", "--copia", "prueba"]) in (0, 1)
    assert f.read_bytes() == antes and b"TLSv1.1" in (proyecto / "prueba" / "java.security").read_bytes()
    assert main(base + ["--aplicar", "1"]) == 0 and f.read_bytes() != antes
    assert main(base + ["--deshacer", "1"]) == 0 and f.read_bytes() == antes


def test_comando_arreglar_java(proyecto, capsys):
    f = proyecto / "java.security"
    antes = f.read_bytes()
    assert main(["arreglar", "java", "java.security"]) == 0
    s = capsys.readouterr().out
    assert "+++" in s and f.read_bytes() == antes
    assert main(["arreglar", "java", "java.security", "--aplicar"]) == 0 and f.read_bytes() != antes
    assert main(["arreglar", "java", "java.security", "--deshacer"]) == 0 and f.read_bytes() == antes


def test_el_escaner_queda_limpio_despues_del_arreglo():
    from tepantli.codigo.escaner import escanear_texto
    mal = "jdk.tls.disabledAlgorithms=SSLv3, RC4\n"
    assert any(h.regla == "PQC-SVC-050" for h in escanear_texto(mal, "java.security"))
    nuevo = proponer("java", mal + "jdk.certpath.disabledAlgorithms=MD5\n").nuevo
    hs = [h.regla for h in escanear_texto(nuevo, "java.security") if h.regla.startswith("PQC-SVC-05")]
    assert hs == []


def test_plan_incluye_java(proyecto):
    md = plan_texto(json.loads((proyecto / "res.json").read_text()), "es", "2026-12-13")
    assert "java.security" in md and "--deshacer 1" in md and "TLS 1.0/1.1" in md
