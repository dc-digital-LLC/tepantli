"""Pruebas de `pqc-scan red --lista` (inventario) y su CBOM. Solo servidores locales 127.0.0.1."""
import json

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from tepantli.cli import main
from tepantli.red import cbom_red, dns, inventario
from test_red import ServidorTLS, srv, ssh_falso  # noqa: F401


@pytest.fixture
def sin_pausa(monkeypatch):
    pausas = []
    monkeypatch.setattr(inventario.time, "sleep", lambda s: pausas.append(s))
    return pausas


def lista(tmp_path, texto):
    f = tmp_path / "hosts.txt"
    f.write_text(texto)
    return str(f)


def ref_validos(cbom):
    refs = []
    for c in cbom["components"]:
        refs.append(c["bom-ref"])
    for s in cbom["services"]:
        refs.append(s["bom-ref"])
    assert len(refs) == len(set(refs)), "bom-ref repetidos"
    usados = []
    for c in cbom["components"]:
        cp = c["cryptoProperties"]
        usados += cp.get("protocolProperties", {}).get("cryptoRefArray", [])
        cert = cp.get("certificateProperties", {})
        usados += [cert[k] for k in ("signatureAlgorithmRef", "subjectPublicKeyRef") if k in cert]
        m = cp.get("relatedCryptoMaterialProperties", {})
        if "algorithmRef" in m:
            usados.append(m["algorithmRef"])
        for sec in cp.values():
            if isinstance(sec, dict):
                usados += [r["ref"] for r in sec.get("relatedCryptographicAssets", [])]
    assert set(usados) <= set(refs), set(usados) - set(refs)


def test_leer_lista_con_comentarios(tmp_path):
    f = lista(tmp_path, "# mis servidores\n\nexample.mx\nsrv.mx:8443 tls   # web\nbastion:2222 ssh\n"
                        "correo.mx smtp\nexample.mx\n")
    objs = inventario.leer_lista(f)
    assert [(o.tipo, o.host, o.puerto) for o in objs] == [
        ("tls", "example.mx", 443), ("tls", "srv.mx", 8443), ("ssh", "bastion", 2222), ("smtp", "correo.mx", 25)]


def test_lista_con_errores_no_revisa_nada(tmp_path):
    f = lista(tmp_path, "ok.mx\nmal.mx telnet\nx:99999\na b c\n")
    with pytest.raises(ValueError) as e:
        inventario.leer_lista(f)
    msg = str(e.value)
    assert "3 línea(s)" in msg and "línea 2" in msg and "línea 3" in msg and "línea 4" in msg
    with pytest.raises(ValueError, match="ningún objetivo"):
        inventario.leer_lista(lista(tmp_path, "# nada\n"))


def test_varios_sin_confirmar_es_error(tmp_path, capsys, sin_pausa):
    f = lista(tmp_path, "127.0.0.1:1\n127.0.0.1:2\n")
    assert main(["red", "--lista", f]) == 2
    assert "--confirmar-objetivos" in capsys.readouterr().err


def test_limite_de_objetivos(tmp_path, capsys, sin_pausa):
    f = lista(tmp_path, "\n".join(f"127.0.0.1:{p}" for p in range(2000, 2004)))
    assert main(["red", "--lista", f, "--confirmar-objetivos", "--max-objetivos", "3"]) == 2
    assert "máximo es 3" in capsys.readouterr().err


def test_inventario_completo_con_cbom(srv, ssh_falso, tmp_path, capsys, sin_pausa):
    t_rsa = srv()
    t_ec = srv(llave=ec.generate_private_key(ec.SECP256R1()))
    p_ssh = ssh_falso(["mlkem768x25519-sha256", "curve25519-sha256"], ["ssh-ed25519"])
    f = lista(tmp_path, f"# inventario\n127.0.0.1:{t_rsa.puerto}\n127.0.0.1:{t_ec.puerto} tls\n"
                        f"127.0.0.1:{p_ssh} ssh\n127.0.0.1:1 tls  # cerrado\n")
    salida, cb = tmp_path / "r.json", tmp_path / "red.cdx.json"
    rc = main(["red", "--lista", f, "--confirmar-objetivos", "--pausa", "0.25",
               "--json", str(salida), "--cbom", str(cb)])
    cap = capsys.readouterr()
    assert "PROPIOS" in cap.err
    assert sin_pausa[:3] == [0.25] * 3 and set(sin_pausa) == {0.25}                     # una pausa entre cada par de objetivos
    res = json.loads(salida.read_text())
    assert res["tipo"] == "red" and len(res["objetivo"].split(", ")) == 4
    # O-074: las credenciales RSA/EC firman (amarillo); sin rojos, el puerto cerrado (gris) da código 3
    assert rc == (1 if any(h["nivel"] == "rojo" for h in res["hallazgos"]) else 3)
    reglas = {h["regla"] for h in res["hallazgos"]}
    assert {"PQC-CERT-RSA-001", "PQC-CERT-EC-001", "PQC-SSH-KEX-001", "PQC-RED-CONN-001"} <= reglas

    c = json.loads(cb.read_text())
    assert c["bomFormat"] == "CycloneDX" and c["specVersion"] == "1.7" and c["serialNumber"].startswith("urn:uuid:")
    assert len(c["services"]) == 4 and all(s["endpoints"][0].startswith(("tls://", "ssh://")) for s in c["services"])
    ref_validos(c)
    tipos = {x["cryptoProperties"]["assetType"] for x in c["components"]}
    assert {"protocol", "algorithm", "certificate", "related-crypto-material"} <= tipos
    nombres = {x["name"] for x in c["components"]}
    assert {"mlkem768x25519-sha256", "ssh-ed25519", "RSA-2048"} <= nombres
    proto = {x["cryptoProperties"]["protocolProperties"]["type"] for x in c["components"]
             if x["cryptoProperties"]["assetType"] == "protocol"}
    assert proto == {"tls", "ssh"}
    llaves = [x for x in c["components"] if x["cryptoProperties"]["assetType"] == "related-crypto-material"]
    assert any(k["cryptoProperties"]["relatedCryptoMaterialProperties"].get("size") == 2048 for k in llaves)
    assert "PRIVATE" not in cb.read_text()


def test_pausa_por_defecto_es_1s(srv, tmp_path, capsys, sin_pausa):
    a, b = srv(), srv()
    f = lista(tmp_path, f"127.0.0.1:{a.puerto}\n127.0.0.1:{b.puerto}\n")
    main(["red", "--lista", f, "--confirmar-objetivos"])
    assert sin_pausa[:1] == [1.0] and set(sin_pausa) == {1.0}


def test_un_solo_objetivo_no_pide_confirmar(srv, tmp_path, capsys, sin_pausa):
    a = srv()
    assert main(["red", "--lista", lista(tmp_path, f"127.0.0.1:{a.puerto}\n")]) in (0, 1)
    assert set(sin_pausa) <= {1.0}   # sin pausa entre objetivos; solo las de los saludos por grupo (R20.6)


def test_tipo_dominio_agrega_dns(srv, tmp_path, capsys, sin_pausa, monkeypatch):
    a = srv()
    visto = []
    monkeypatch.setattr(dns, "revisar", lambda host, res, t: visto.append(host) or [dns.no_comprobado(host, "prueba")])
    main(["red", "--lista", lista(tmp_path, f"localhost:{a.puerto} dominio\n"), "--json", str(tmp_path / "o.json")])
    assert visto == ["localhost"]
    assert any(h["regla"] == "PQC-DNS-005" for h in json.loads((tmp_path / "o.json").read_text())["hallazgos"])


def test_historial_por_objetivo(srv, tmp_path, capsys, sin_pausa):
    a, b = srv(), srv()
    f = lista(tmp_path, f"127.0.0.1:{a.puerto}\n127.0.0.1:{b.puerto}\n")
    h = tmp_path / "hist"
    for _ in range(2):
        main(["red", "--lista", f, "--confirmar-objetivos", "--historial", str(h), "--json", str(tmp_path / "o.json")])
    assert len(list(h.glob("*/*.json"))) == 4 and len(list(h.iterdir())) == 2
    # cada archivo guardado solo trae su propio objetivo
    for arch in h.glob("*/*.json"):
        assert "," not in json.loads(arch.read_text())["objetivo"]
