#!/usr/bin/env python3
"""Mide la red de la demo «ya migrada» (O-090) SOLO en 127.0.0.1 y guarda el resultado para las muestras de venta.

Uso:  python3 pruebas/demo/red-migrada/medir.py [--openssl RUTA] [--guardar]
      (sin --guardar solo imprime; con --guardar reescribe red-laboratorio.json en esta carpeta)

Qué mide, todo en tu compu y nada hacia fuera:
  1. TLS: el laboratorio de Tepantli (`tepantli/red/laboratorio.py`) arma con OpenSSL 3.5+ una CA de PRUEBA ML-DSA-65,
     un certificado de prueba para localhost y un `openssl s_server` real que solo acepta TLS 1.3 con X25519MLKEM768
     (lo mismo que pide `tienda-migrada/infra/nginx.conf`). El escáner propio (`red/tls.py`, `red/certificados.py`) lo revisa.
  2. SSH: en esta máquina no hay `sshd` (ni OpenSSH). Se usa un SALUDO DE PRUEBA propio, escrito para la demo: escucha en
     127.0.0.1, manda el banner y el KEXINIT con los algoritmos de `tienda-migrada/infra/sshd_config` (KexAlgorithms y
     HostKeyAlgorithms) y cierra. No es OpenSSH, no tiene llaves ni deja entrar a nadie. El escáner propio (`red/ssh.py`)
     lo lee igual que a un servidor real: solo banner y KEXINIT.
El resultado guardado lleva puertos y fechas fijos (para que las muestras no cambien) y dice de dónde salió.
Sin OpenSSL 3.5+ (ni oqs-provider) no mide TLS: lo dice y sale con código 2 sin tocar nada.
Solo biblioteca estándar + el propio Tepantli.
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import socket
import struct
import sys
import threading

AQUI = pathlib.Path(__file__).resolve().parent
RAIZ = AQUI.parents[2]
sys.path.insert(0, str(RAIZ / "escaner"))

from tepantli.modelo import Resultado                 # noqa: E402
from tepantli.red import laboratorio, ssh             # noqa: E402

HOST = "127.0.0.1"
SSHD_CONFIG = RAIZ / "pruebas" / "demo" / "tienda-migrada" / "infra" / "sshd_config"
GUARDADO = AQUI / "red-laboratorio.json"
FECHA_DEMO = "2026-12-15T12:00:00+00:00"           # la misma fecha fija de ventas/muestras/regenerar.py
VENCE_DEMO = "2026-12-16T12:00:00+00:00"           # el certificado de prueba del laboratorio vale 1 día
PUERTO_TLS, PUERTO_SSH = 8443, 2222                 # puertos que se escriben en el resultado guardado (los reales son libres al azar)
BANNER = b"SSH-2.0-Tepantli_demo_saludo_de_prueba\r\n"
ORIGEN = {
    "es": ("Resultado guardado del laboratorio local (127.0.0.1). TLS: servidor real `openssl s_server` con OpenSSL 3.5, "
           "X25519MLKEM768 y certificado de PRUEBA ML-DSA-65. SSH: saludo de prueba de la demo (no es OpenSSH) con los "
           "algoritmos de sshd_config de la tienda. Puertos y fechas fijados para la muestra."),
    "en": ("Saved result from the local lab (127.0.0.1). TLS: a real `openssl s_server` with OpenSSL 3.5, X25519MLKEM768 "
           "and a TEST ML-DSA-65 certificate. SSH: the demo's test greeting (not OpenSSH) with the shop's sshd_config "
           "algorithms. Ports and dates fixed for the sample."),
}


def algoritmos_sshd(ruta: pathlib.Path = SSHD_CONFIG) -> dict:
    """KexAlgorithms y HostKeyAlgorithms de un sshd_config (lo único que anuncia el saludo de prueba)."""
    out = {"kex": [], "host_key": []}
    for linea in ruta.read_text(encoding="utf-8").splitlines():
        partes = linea.split("#", 1)[0].split()
        if len(partes) == 2 and partes[0].lower() == "kexalgorithms":
            out["kex"] = partes[1].split(",")
        elif len(partes) == 2 and partes[0].lower() == "hostkeyalgorithms":
            out["host_key"] = partes[1].split(",")
    if not out["kex"] or not out["host_key"]:
        raise SystemExit(f"{ruta.name}: faltan KexAlgorithms o HostKeyAlgorithms")
    return out


def kexinit(alg: dict) -> bytes:
    """Paquete SSH_MSG_KEXINIT (RFC 4253, sección 7.1) sin cifrar, con relleno a múltiplo de 8."""
    listas = [alg["kex"], alg["host_key"], ["chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"],
              ["chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"], ["hmac-sha2-256-etm@openssh.com"],
              ["hmac-sha2-256-etm@openssh.com"], ["none"], ["none"], [], []]
    carga = bytes([20]) + os.urandom(16)
    for lista in listas:
        b = ",".join(lista).encode("ascii")
        carga += struct.pack(">I", len(b)) + b
    carga += b"\x00" + struct.pack(">I", 0)
    relleno = 8 - (len(carga) + 5) % 8
    relleno += 8 if relleno < 4 else 0
    return struct.pack(">IB", len(carga) + relleno + 1, relleno) + carga + b"\x00" * relleno


class SaludoSSH:
    """Saludo SSH de prueba en 127.0.0.1: banner + KEXINIT y cierra. Atiende pocas conexiones y se apaga solo."""

    def __init__(self, alg: dict):
        self.paquete = kexinit(alg)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind((HOST, 0))
        self.sock.listen(4)
        self.sock.settimeout(10)
        self.puerto = self.sock.getsockname()[1]
        self.hilo = threading.Thread(target=self._atender, daemon=True)

    def _atender(self):
        for _ in range(4):
            try:
                con, _ = self.sock.accept()
            except OSError:
                return
            with con:
                con.settimeout(5)
                try:
                    con.sendall(BANNER)
                    con.recv(256)                      # banner del cliente; no se usa
                    con.sendall(self.paquete)
                except OSError:
                    pass

    def __enter__(self):
        self.hilo.start()
        return self

    def __exit__(self, *a):
        self.sock.close()
        self.hilo.join(timeout=5)


def medir_ssh(alg: dict | None = None) -> list:
    with SaludoSSH(alg or algoritmos_sshd()) as srv:
        return ssh.escanear(HOST, srv.puerto, timeout=5.0)


def medir_tls(det: dict) -> tuple[list, str]:
    r = laboratorio.correr_laboratorio(det, aviso=lambda *_: None)
    return r["hallazgos"], r["modo"]


def _fijar(d: dict, real: int, fijo: int) -> dict:
    texto = json.dumps(d, ensure_ascii=False)
    texto = texto.replace(f"{HOST}:{real}", f"{HOST}:{fijo}")
    texto = re.sub(r'"vence": "[^"]*"', f'"vence": "{VENCE_DEMO}"', texto)
    d = json.loads(texto)
    ev = d.get("evidencia")
    if isinstance(ev, dict) and "dias_restantes" in ev:
        # el certificado de prueba vale 1 día: sin esto el calendario diría «vence en 0-30 días» en una muestra de venta
        del ev["dias_restantes"]
        ev["laboratorio"] = True
    return d


def medir(openssl: str | None = None) -> dict:
    det = laboratorio.detectar(openssl or os.environ.get("TEPANTLI_OPENSSL"))
    if not det["listo"]:
        raise SystemExit("No se midió (no se tocó nada). Falta: " + det["falta_es"] + " / Missing: " + det["falta_en"])
    hs_tls, modo = medir_tls(det)
    hs_ssh = medir_ssh()
    res = Resultado(tipo="red", objetivo=f"{HOST} (laboratorio de la demo)", hallazgos=hs_tls + hs_ssh,
                    fecha=FECHA_DEMO).a_dict()
    hall = []
    for h in res["hallazgos"]:
        puerto = int(h["objetivo"].rsplit(":", 1)[1])
        hall.append(_fijar(h, puerto, PUERTO_SSH if h["categoria"] == "ssh" else PUERTO_TLS))
    res["hallazgos"] = hall
    res["laboratorio"] = {"origen_es": ORIGEN["es"], "origen_en": ORIGEN["en"], "openssl": det["version"],
                          "modo_openssl": det["modo"], "revision_tls": modo, "ssh": "saludo de prueba (no es OpenSSH)"}
    return res


def leer_guardado() -> dict:
    return json.loads(GUARDADO.read_text(encoding="utf-8"))


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Mide en 127.0.0.1 la red de la demo «ya migrada» (TLS y SSH).")
    p.add_argument("--openssl", metavar="RUTA", help="programa openssl 3.5+ (por defecto TEPANTLI_OPENSSL o el del PATH)")
    p.add_argument("--guardar", action="store_true", help=f"reescribe {GUARDADO.name}")
    a = p.parse_args(argv)
    try:
        res = medir(a.openssl)
    except SystemExit as e:
        print(e, file=sys.stderr)
        return 2
    texto = json.dumps(res, ensure_ascii=False, indent=2) + "\n"
    if a.guardar:
        GUARDADO.write_text(texto, encoding="utf-8")
        print("listo:", GUARDADO.name, "-", res["resumen"])
    else:
        print(texto, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
