"""R39 (O-070, R35.7): la posición del certificado en el texto va traducida («(raíz)» / «(root)»), no la clave interna."""
from __future__ import annotations

import datetime as dt

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from tepantli.red import certificados as C


def _cert():
    k = ec.generate_private_key(ec.SECP256R1())
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "prueba")])
    ahora = dt.datetime.now(dt.timezone.utc)
    return (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key())
            .serial_number(1).not_valid_before(ahora - dt.timedelta(days=1)).not_valid_after(ahora + dt.timedelta(days=30))
            .sign(k, hashes.SHA256()))


def test_posicion_traducida_en_los_dos_idiomas():
    c = _cert()
    casos = {"raiz": ("(raíz)", "(root)"), "intermedio": ("(intermedio)", "(intermediate)"),
             "archivo": ("(archivo)", "(file)"), "cadena[2]": ("(cadena[2])", "(chain[2])")}
    for pos, (es, en) in casos.items():
        hs = C.analizar_certificado(c, objetivo="x", posicion=pos)
        assert hs and all(es in h.explicacion_es for h in hs if "certificado" in h.explicacion_es), (pos, hs)
        assert any(en in h.explicacion_en for h in hs), (pos, [h.explicacion_en for h in hs])
        assert not any("(raiz)" in h.explicacion_es or "(raiz)" in h.explicacion_en for h in hs)
        assert all(h.evidencia.get("posicion") == pos for h in hs)     # la clave interna del JSON no cambia
    hoja = C.analizar_certificado(c, objetivo="x", posicion="hoja")
    assert not any("(hoja)" in h.explicacion_es or "(leaf)" in h.explicacion_en for h in hoja)


def test_der_crudo_tambien_traduce():
    assert C._donde("raiz") == (" (raíz)", " (root)")
    assert C._donde("hoja") == ("", "")
    assert C._donde("cadena[10]") == (" (cadena[10])", " (chain[10])")
