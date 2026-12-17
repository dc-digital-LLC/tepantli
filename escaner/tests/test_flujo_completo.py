"""R8.25: flujo completo con el proyecto de la demo, todo local (tmp, sin red externa).

codigo + historial -> arreglar plan -> arreglar pendientes (--uno --copia, --aplicar en la copia) ->
servidor TLS local con la config arreglada -> --verificar 127.0.0.1:PUERTO -> re-escanear -> avance -> app.

El servidor es de Python (`ssl`) y solo ofrece X25519MLKEM768 si el OpenSSL local es 3.5 o más nuevo;
si no, esa parte se salta con la razón. Sin nginx real: la config arreglada decide qué curva fuerza el servidor.
"""
from __future__ import annotations

import datetime as _dt
import json
import re
import shutil
import socket
import ssl
import threading
import time
from pathlib import Path

import pytest

from tepantli.cli import main
from tepantli.migracion import pendientes as P

TIENDA = Path(__file__).resolve().parents[2] / "pruebas" / "demo" / "tienda"
PQ_OK = ssl.OPENSSL_VERSION_INFO >= (3, 5)


def _certificado(carpeta: Path) -> tuple[Path, Path]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization as s
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    llave = ec.generate_private_key(ec.SECP256R1())
    nombre = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    ahora = _dt.datetime.now(_dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(nombre).issuer_name(nombre).public_key(llave.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(ahora - _dt.timedelta(days=1))
            .not_valid_after(ahora + _dt.timedelta(days=1)).sign(llave, hashes.SHA256()))
    c, k = carpeta / "c.pem", carpeta / "k.pem"
    c.write_bytes(cert.public_bytes(s.Encoding.PEM))
    k.write_bytes(llave.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption()))
    return c, k


class Servidor:
    """Servidor TLS local mínimo. `curva_forzada`: lo que haría `ssl_ecdh_curve` de una sola curva clásica."""

    def __init__(self, carpeta: Path, curva_forzada: str | None):
        c, k = _certificado(carpeta)
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(c, k)
        if curva_forzada:
            self.ctx.set_ecdh_curve(curva_forzada)
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.sock.settimeout(0.2)
        self.puerto = self.sock.getsockname()[1]
        self.activo = True
        self.hilo = threading.Thread(target=self._servir, daemon=True)
        self.hilo.start()

    def _servir(self):
        while self.activo:
            try:
                conn, _ = self.sock.accept()
            except (socket.timeout, OSError):
                continue
            try:
                conn.settimeout(3)
                with self.ctx.wrap_socket(conn, server_side=True):
                    pass
            except (ssl.SSLError, OSError):
                pass
            finally:
                conn.close()

    def cerrar(self):
        self.activo = False
        self.hilo.join(timeout=3)
        self.sock.close()


def _curva_de_nginx(ruta: Path) -> str | None:
    """Lo que fuerza el servidor según la config: una curva clásica sola, o nada (lista por defecto de OpenSSL)."""
    m = re.search(r"^\s*ssl_ecdh_curve\s+([^;]+);", ruta.read_text(encoding="utf-8"), re.M)
    if not m:
        return None
    lista = m.group(1).strip().split(":")
    return None if "X25519MLKEM768" in lista else lista[0]


@pytest.fixture
def proyecto(tmp_path, monkeypatch):
    destino = tmp_path / "tienda"
    shutil.copytree(TIENDA, destino)
    monkeypatch.chdir(destino)
    return tmp_path


def test_flujo_completo(proyecto, capsys):
    raiz = proyecto
    tienda = raiz / "tienda"
    hist, reg = raiz / "historial", raiz / "arreglos.json"

    # 1. codigo + historial
    assert main(["codigo", ".", "--json", str(raiz / "antes.json")]) == 1   # hay rojos
    assert main(["historial", "guardar", str(raiz / "antes.json"), "--carpeta", str(hist)]) == 0
    antes = json.loads((raiz / "antes.json").read_text(encoding="utf-8"))
    assert antes["resumen"]["semaforo"] == "rojo"

    # 2. plan de cambio (solo texto)
    assert main(["arreglar", "plan", "--resultados", str(raiz / "antes.json"), "--salida", str(raiz / "PLAN.md")]) == 0
    plan = (raiz / "PLAN.md").read_text(encoding="utf-8")
    assert "Cómo deshacer" in plan and "infra/nginx.conf" in plan and "--verificar" in plan
    assert plan.index("infra/nginx.conf") < plan.index("infra/alb.tf")  # grupos híbridos antes que versiones mínimas

    # 3. pendientes: --uno N --copia (original intacto)
    items = {it["archivo"]: it["n"] for it in P.reunir(antes)}
    n = items["infra/nginx.conf"]
    original = (tienda / "infra" / "nginx.conf").read_bytes()
    assert main(["arreglar", "pendientes", "--resultados", str(raiz / "antes.json"), "--uno", str(n),
                 "--copia", str(raiz / "prueba"), "--registro", str(reg)]) == 0
    assert (tienda / "infra" / "nginx.conf").read_bytes() == original
    copia = raiz / "prueba" / "nginx.conf"
    assert "X25519MLKEM768" in copia.read_text(encoding="utf-8")

    # 4. servidor TLS local con la config arreglada y --verificar
    if PQ_OK:
        viejo = Servidor(raiz, _curva_de_nginx(tienda / "infra" / "nginx.conf"))
        try:
            from tepantli.migracion import verificar as V
            assert V.verificar(f"127.0.0.1:{viejo.puerto}")["resultado"] == "no"   # config vieja: una curva clásica
        finally:
            viejo.cerrar()
        nuevo = Servidor(raiz, _curva_de_nginx(copia))
        try:
            capsys.readouterr()
            assert main(["arreglar", "tls", "infra/nginx.conf", "--tipo", "nginx", "--copia", str(raiz / "prueba2"),
                         "--verificar", f"127.0.0.1:{nuevo.puerto}", "--registro", str(reg)]) == 0
            assert "Verificado" in capsys.readouterr().out
        finally:
            nuevo.cerrar()
        entradas = json.loads(reg.read_text(encoding="utf-8"))
        assert any(e.get("verificacion", {}).get("resultado") == "si" for e in entradas)
    else:
        print(f"SALTADO el servidor TLS: el OpenSSL local es {ssl.OPENSSL_VERSION}, hace falta 3.5+ para X25519MLKEM768")

    # 5. aplicar en una COPIA del proyecto, uno por uno (primero el diff)
    arreglada = raiz / "tienda-arreglada"
    shutil.copytree(tienda, arreglada)
    import os
    os.chdir(arreglada)
    base = ["arreglar", "pendientes", "--resultados", str(raiz / "antes.json"), "--registro", str(reg)]
    assert main(base + ["--aplicar", str(n)]) == 2                      # sin ver el diff: no aplica
    for it in sorted(items.values()):
        assert main(base + ["--uno", str(it)]) == 0
        assert main(base + ["--aplicar", str(it)]) == 0
    assert "X25519MLKEM768" in (arreglada / "infra" / "nginx.conf").read_text(encoding="utf-8")
    assert (tienda / "infra" / "nginx.conf").read_bytes() == original

    # 6. re-escanear y avance
    time.sleep(1.1)   # el historial se ordena por segundo
    assert main(["codigo", ".", "--json", str(raiz / "despues.json")]) in (0, 1)
    assert main(["historial", "guardar", str(raiz / "despues.json"), "--carpeta", str(hist)]) == 0
    despues = json.loads((raiz / "despues.json").read_text(encoding="utf-8"))
    assert despues["resumen"]["rojo"] < antes["resumen"]["rojo"] and despues["resumen"]["verde"] > antes["resumen"]["verde"]
    assert main(["avance", "--historial", str(hist), "--salida", str(raiz / "avance.md")]) == 0
    av = (raiz / "avance.md").read_text(encoding="utf-8")
    assert "Mejoró:" in av and "Problemas en rojo que ya se cerraron" in av
    assert "Lo que cambió de nivel" in av and "de ROJO a VERDE (mejoró)" in av

    # 7. app: index y enlaces válidos
    assert main(["app", "--historial", str(hist), "--arreglos", str(reg), "--salida", str(raiz / "app")]) == 0
    index = (raiz / "app" / "index.html").read_text(encoding="utf-8")
    enlaces = [h for h in re.findall(r"href=['\"]([^'\"#]+)['\"]", index) if not h.startswith(("http", "mailto"))]
    assert "plan-de-cambio.html" in enlaces and "avance.html" in enlaces
    for h in enlaces:
        assert (raiz / "app" / h).is_file(), h
    assert "--uno" in (raiz / "app" / "index.html").read_text(encoding="utf-8") or "Pruebas" in index
