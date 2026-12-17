"""`pqc-scan laboratorio` (también `tepantli laboratorio`): laboratorio postcuántico en tu propia compu (O-062, punto #21).

Con el `openssl` que YA tengas instalado arma, en una carpeta temporal:
  1. una CA de prueba con llave ML-DSA-65 (vale 1 día; solo para este laboratorio),
  2. un certificado de servidor ML-DSA-65 para `localhost` / 127.0.0.1 firmado por esa CA,
  3. un servidor `openssl s_server` que escucha SOLO en 127.0.0.1 y solo acepta TLS 1.3 con X25519MLKEM768,
y lo revisa con nuestro propio escáner (`red/tls.py` y `red/certificados.py`): debe salir en verde.
Al terminar se apaga el servidor y se borra la carpeta temporal (llaves incluidas).

Qué necesita (detección opcional; nunca es dependencia de Tepantli y no se instala nada):
- OpenSSL 3.5 o más nuevo (trae ML-DSA, ML-KEM y X25519MLKEM768), u
- OpenSSL 3.x con oqs-provider (nombres `mldsa65` y `X25519MLKEM768`).
Si no hay ninguno, explica qué falta en español o inglés y sale sin error (código 0) sin crear nada.

Licencias (solo se USAN los programas instalados; no se copia ni se empaqueta su código):
- OpenSSL 3.x: Apache-2.0 (https://raw.githubusercontent.com/openssl/openssl/master/LICENSE.txt, leído 2026-12-17).
- oqs-provider: MIT, «Copyright (c) 2016-2024 The Open Quantum Safe project authors»
  (https://raw.githubusercontent.com/open-quantum-safe/oqs-provider/main/LICENSE.txt, leído 2026-12-17).
Fuentes técnicas: OpenSSL 3.5.0 NEWS.md («Support for PQC algorithms (ML-KEM, ML-DSA and SLH-DSA)»), rama openssl-3.5;
oqs-provider ALGORITHMS.md (mldsa65 0x0905, X25519MLKEM768 0x11ec). Leídos 2026-12-17.

PRIVACIDAD: la única red que usa es 127.0.0.1 (el servidor del laboratorio en tu compu). No sale nada hacia fuera.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import signal
import socket
import stat
import subprocess
import tempfile
import time
from pathlib import Path

from ..modelo import Hallazgo, Resultado, semaforo
from ..seguro import limpio, programa_en_path
from . import certificados, tls

HOST = "127.0.0.1"
GRUPO = "X25519MLKEM768"
ESPERA = 10.0
PREFIJO = "tepantli-laboratorio-"
EDAD_VIEJA = 1800.0   # s: más que el máximo de --mantener (600) con holgura; una corrida en curso nunca se borra
_CNF = """\
[ req ]
distinguished_name = dn
[ dn ]
[ v3_ca ]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
[ v3_srv ]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost,IP:127.0.0.1
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
"""


def _t(idioma: str, es: str, en: str) -> str:
    return en if idioma == "en" else es


def _correr(cmd: list[str], cwd: Path | None = None, env: dict | None = None, timeout: float = 60) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=cwd, env=env, timeout=timeout, capture_output=True, text=True,
                          stdin=subprocess.DEVNULL, check=False)


def version_openssl(texto: str) -> tuple[int, int, int] | None:
    """`OpenSSL 3.5.4 30 Sep 2025 (...)` -> (3, 5, 4). LibreSSL u otro: None."""
    m = re.match(r"\s*OpenSSL (\d+)\.(\d+)\.(\d+)", texto or "")
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None


def detectar(ruta: str | None = None) -> dict:
    """{"listo": bool, "ruta", "version", "modo": "nativo"|"oqs"|None, "firma", "proveedor": [...], "falta_es", "falta_en"}"""
    d: dict = {"listo": False, "ruta": None, "version": None, "modo": None, "firma": None, "proveedor": []}
    exe = ruta or programa_en_path("openssl")   # S38-03: nunca el openssl de la carpeta actual
    if not exe or not Path(exe).is_file():
        if ruta:   # R39 (O-070, R35.7): el usuario dio una ruta; no hablar del PATH
            d.update(falta_es=f"no existe el archivo {limpio(ruta)} (--openssl).",
                     falta_en=f"the file {limpio(ruta)} does not exist (--openssl).")
        else:
            d.update(falta_es="no encontré el programa `openssl` en tu PATH.",
                     falta_en="I could not find the `openssl` program in your PATH.")
        return d
    d["ruta"] = exe
    try:
        r = _correr([exe, "version"], timeout=20)
    except (OSError, subprocess.SubprocessError) as e:
        d.update(falta_es=f"no pude correr `openssl version`: {limpio(e)}", falta_en=f"I could not run `openssl version`: {limpio(e)}")
        return d
    if r.returncode != 0:
        # R39 (O-070, R35.7): un OpenSSL compilado sin rpath no arranca sin LD_LIBRARY_PATH; no es «no es OpenSSL»
        lineas = [x.strip() for x in (r.stderr or "").splitlines() if x.strip()]
        err = limpio(lineas[-1][:200]) if lineas else f"código {r.returncode}"
        err_en = limpio(lineas[-1][:200]) if lineas else f"exit code {r.returncode}"
        d.update(falta_es=f"`openssl version` falló ({err}). El programa no arranca: si lo compilaste tú, revisa "
                          "LD_LIBRARY_PATH (o compílalo con rpath).",
                 falta_en=f"`openssl version` failed ({err_en}). The program does not start: if you built it yourself, "
                          "check LD_LIBRARY_PATH (or build it with rpath).")
        return d
    v = version_openssl(r.stdout)
    d["version"] = (r.stdout or "").strip()[:80]
    if v is None:
        d.update(falta_es=f"`openssl version` dice «{limpio(d['version'])}»: no es OpenSSL.",
                 falta_en=f"`openssl version` says «{limpio(d['version'])}»: it is not OpenSSL.")
        return d
    if v >= (3, 5, 0):
        d.update(listo=True, modo="nativo", firma="ML-DSA-65")
        return d
    if v >= (3, 0, 0):
        prov = ["-provider", "oqsprovider", "-provider", "default"]
        try:
            r = _correr([exe, "list", "-signature-algorithms", *prov], timeout=20)
            hay_oqs = r.returncode == 0 and "mldsa65" in (r.stdout or "").lower()
        except (OSError, subprocess.SubprocessError):
            hay_oqs = False
        if hay_oqs:
            d.update(listo=True, modo="oqs", firma="mldsa65", proveedor=prov)
            return d
    vs = ".".join(map(str, v))
    d.update(falta_es=f"tienes OpenSSL {vs}; hace falta OpenSSL 3.5 o más nuevo, u OpenSSL 3.x con oqs-provider "
                      "(si ya lo instalaste, revisa que `openssl list -providers -provider oqsprovider` lo encuentre; "
                      "la variable OPENSSL_MODULES dice dónde buscarlo).",
             falta_en=f"you have OpenSSL {vs}; it needs OpenSSL 3.5 or newer, or OpenSSL 3.x with oqs-provider "
                      "(if you already installed it, check that `openssl list -providers -provider oqsprovider` finds it; "
                      "the OPENSSL_MODULES variable says where to look).")
    return d


def _puerto_libre() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((HOST, 0))
        return s.getsockname()[1]


def _esperar(puerto: int, proc: subprocess.Popen, limite: float = ESPERA) -> bool:
    fin = time.monotonic() + limite
    while time.monotonic() < fin:
        if proc.poll() is not None:
            return False
        try:
            with socket.create_connection((HOST, puerto), timeout=0.5):
                pass
            # R40 (S38-07): que contestó alguien no basta; s_server debe seguir vivo (si no, era otro programa en ese puerto)
            time.sleep(0.2)
            return proc.poll() is None
        except OSError:
            time.sleep(0.1)
    return False


class ErrorLaboratorio(RuntimeError):
    pass


def limpiar_viejas(base: str | Path | None = None, edad: float = EDAD_VIEJA, ahora: float | None = None) -> int:
    """R40 (S38-07): borra carpetas del laboratorio que quedaron de una corrida matada con SIGKILL. Solo las PROPIAS:
    prefijo del laboratorio, directorio real (no enlace), dueño = usuario actual y más viejas que `edad` segundos.
    Devuelve cuántas borró. Nunca falla."""
    n = 0
    try:
        base = Path(base or tempfile.gettempdir())
        ahora = time.time() if ahora is None else ahora
        for e in os.listdir(base):
            if not e.startswith(PREFIJO):
                continue
            ruta = base / e
            try:
                st = os.lstat(ruta)
                if not stat.S_ISDIR(st.st_mode) or (hasattr(os, "getuid") and st.st_uid != os.getuid()):
                    continue
                if ahora - st.st_mtime < edad:
                    continue
                shutil.rmtree(ruta, ignore_errors=True)
                n += 0 if ruta.exists() else 1
            except OSError:
                continue
    except OSError:
        pass
    return n


def _puerto_ocupado(puerto: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind((HOST, puerto))
        except OSError:
            return True
    return False


class _Senales:
    """Mientras corre el laboratorio, SIGTERM/SIGHUP hacen la limpieza (el `finally` corre) y se restaura lo anterior."""
    def __enter__(self):
        self.previos = {}
        for nombre in ("SIGTERM", "SIGHUP"):
            sig = getattr(signal, nombre, None)
            if sig is None:
                continue
            try:
                self.previos[sig] = signal.signal(sig, self._tomar)
            except (ValueError, OSError):   # no es el hilo principal
                pass
        return self

    @staticmethod
    def _tomar(signum, frame):
        raise SystemExit(128 + signum)

    def __exit__(self, *a):
        for sig, previo in self.previos.items():
            try:
                signal.signal(sig, previo if previo is not None else signal.SIG_DFL)
            except (ValueError, OSError):
                pass
        return False


def armar(det: dict, carpeta: Path) -> dict:
    """Crea CA, certificado y llaves en `carpeta`. Devuelve rutas. Lanza ErrorLaboratorio si un paso falla."""
    exe, prov, alg = det["ruta"], det["proveedor"], det["firma"]
    cnf = carpeta / "laboratorio.cnf"
    cnf.write_text(_CNF, encoding="utf-8")
    env = dict(os.environ, OPENSSL_CONF=str(cnf))    # config mínima propia: no depende del openssl.cnf del sistema
    pasos = [
        ["genpkey", "-algorithm", alg, *prov, "-out", "ca.key"],
        ["req", "-x509", "-new", "-key", "ca.key", *prov, "-subj", "/CN=Tepantli laboratorio CA (solo prueba)",
         "-days", "1", "-extensions", "v3_ca", "-out", "ca.pem"],
        ["genpkey", "-algorithm", alg, *prov, "-out", "servidor.key"],
        ["req", "-new", "-key", "servidor.key", *prov, "-subj", "/CN=localhost", "-out", "servidor.csr"],
        ["x509", "-req", "-in", "servidor.csr", "-CA", "ca.pem", "-CAkey", "ca.key", *prov, "-set_serial", "2",
         "-days", "1", "-extfile", str(cnf), "-extensions", "v3_srv", "-out", "servidor.pem"],
    ]
    for p in pasos:
        r = _correr([exe, *p], cwd=carpeta, env=env)
        if r.returncode != 0:
            raise ErrorLaboratorio(f"openssl {p[0]}: {limpio((r.stderr or r.stdout or '').strip().splitlines()[-1:] or ['?'])}")
    for f in ("ca.key", "servidor.key"):
        os.chmod(carpeta / f, 0o600)
    return {"ca": carpeta / "ca.pem", "cert": carpeta / "servidor.pem", "llave": carpeta / "servidor.key", "env": env}


def _pem_a_der(ruta: Path) -> list[bytes]:
    import base64
    texto = ruta.read_text(encoding="ascii", errors="replace")
    return [base64.b64decode("".join(b.split()))
            for b in re.findall(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", texto, re.S)]


def revisar(puerto: int, archivos: dict) -> tuple[list[Hallazgo], str]:
    """Revisa el servidor con el escáner propio. Si el Python de esta compu no puede completar el saludo con
    ML-DSA (su OpenSSL es anterior a 3.5), la sonda X25519MLKEM768 va igual por red (no depende del OpenSSL de
    Python) y la cadena se lee del archivo que el servidor está usando. Devuelve (hallazgos, modo)."""
    objetivo = f"{HOST}:{puerto}"
    hs = tls.escanear(HOST, puerto, timeout=5.0)
    if not any(h.regla == "PQC-RED-CONN-001" for h in hs):
        return hs, "completo"
    info = {"version": "TLSv1.3", "cifrado": None, "bits_cifrado": None}
    hs = tls.analizar_tls(objetivo, info, tls.sonda_hibrido(HOST, puerto, timeout=5.0))
    hs += certificados.analizar_cadena_der(_pem_a_der(archivos["cert"]) + _pem_a_der(archivos["ca"]), objetivo)
    return hs, "sonda+archivo"


def correr_laboratorio(det: dict, puerto: int | None = None, mantener: float = 0.0, aviso=print, idioma: str = "es") -> dict:
    limpiar_viejas()
    if puerto is not None and _puerto_ocupado(puerto):
        raise ErrorLaboratorio(_t(idioma, f"el puerto {puerto} de {HOST} ya está ocupado por otro programa; elige otro con --puerto.",
                                  f"port {puerto} on {HOST} is already in use by another program; pick another with --puerto."))
    with _Senales():
        return _correr_lab(det, puerto, mantener, aviso, idioma)


def _correr_lab(det: dict, puerto: int | None, mantener: float, aviso, idioma: str) -> dict:
    carpeta = Path(tempfile.mkdtemp(prefix=PREFIJO))
    proc = None
    err_f = None
    try:
        archivos = armar(det, carpeta)
        puerto = puerto or _puerto_libre()
        cmd = [det["ruta"], "s_server", "-accept", f"{HOST}:{puerto}", "-cert", str(archivos["cert"]),
               "-key", str(archivos["llave"]), "-cert_chain", str(archivos["ca"]), *det["proveedor"],
               "-tls1_3", "-groups", GRUPO, "-www", "-quiet"]
        # R40 (S38-07): stderr a un archivo dentro de la carpeta temporal (no PIPE: no se llena ni bloquea con --mantener)
        err_ruta = carpeta / "s_server.err"
        err_f = open(err_ruta, "wb")
        proc = subprocess.Popen(cmd, cwd=carpeta, env=archivos["env"], stdin=subprocess.PIPE,
                                stdout=subprocess.DEVNULL, stderr=err_f)
        if not _esperar(puerto, proc):
            err = ""
            try:
                err_f.flush()
                lineas = err_ruta.read_bytes()[-4000:].decode("utf-8", "replace").strip().splitlines()
                err = lineas[-1] if lineas else ""
            except OSError:
                pass
            raise ErrorLaboratorio(_t(idioma, f"openssl s_server no arrancó en {HOST}:{puerto} {limpio(err)}",
                                      f"openssl s_server did not start on {HOST}:{puerto} {limpio(err)}").strip())
        hs, modo = revisar(puerto, archivos)
        if mantener > 0:
            aviso(_t(idioma, f"El servidor sigue en {HOST}:{puerto} por {mantener:g} s. Pruébalo, por ejemplo: "
                             f"openssl s_client -connect {HOST}:{puerto} -groups {GRUPO} -CAfile {archivos['ca']}",
                     f"The server stays up at {HOST}:{puerto} for {mantener:g} s. Try it, for example: "
                     f"openssl s_client -connect {HOST}:{puerto} -groups {GRUPO} -CAfile {archivos['ca']}"))
            time.sleep(mantener)
        return {"puerto": puerto, "hallazgos": hs, "modo": modo}
    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
            if proc.stdin:
                proc.stdin.close()
        if err_f is not None:
            err_f.close()
        shutil.rmtree(carpeta, ignore_errors=True)


DESCRIPCION = """Arma en TU compu un laboratorio postcuántico y lo revisa con el escáner: una CA de prueba ML-DSA-65, un
certificado para localhost y un servidor TLS 1.3 con X25519MLKEM768 que escucha SOLO en 127.0.0.1. Debe salir en verde.

Usa el `openssl` que ya tengas: OpenSSL 3.5 o más nuevo, u OpenSSL 3.x con oqs-provider. No instala nada. Si falta,
te dice qué falta y sale sin error. Todo va en una carpeta temporal que se borra al terminar (llaves incluidas).
Nada sale de tu computadora.

Aviso: el servidor del laboratorio usa `-www`, que contesta una página de estado; mientras corre, cualquier usuario local
de esta máquina puede verla (solo escucha en 127.0.0.1, pero no pide usuario ni contraseña).
Si una corrida anterior murió a la fuerza (SIGKILL), al arrancar se borran sus carpetas temporales viejas propias."""


def registrar(sub) -> None:
    p = sub.add_parser("laboratorio", help="Laboratorio postcuántico local: CA ML-DSA de prueba + servidor X25519MLKEM768 en 127.0.0.1, revisado por el escáner",
                       description=DESCRIPCION)
    p.add_argument("--openssl", metavar="RUTA", help="programa openssl que se usa (por defecto, el del PATH)")
    p.add_argument("--puerto", type=int, metavar="PUERTO", help="puerto en 127.0.0.1 (por defecto, uno libre)")
    p.add_argument("--mantener", type=float, default=0.0, metavar="SEG",
                   help="deja el servidor prendido estos segundos para que lo pruebes tú (máximo 600)")
    p.add_argument("--json", action="store_true", help="imprime el resultado en JSON")
    p.set_defaults(ejecutar=ejecutar)


def ejecutar(args) -> int:
    idioma = getattr(args, "_idioma", "es")
    if args.puerto is not None and not 1 <= args.puerto <= 65535:
        raise ValueError("--puerto va de 1 a 65535")
    if not 0 <= args.mantener <= 600:
        raise ValueError("--mantener va de 0 a 600 segundos")
    det = detectar(args.openssl)
    if not det["listo"]:
        if args.json:
            print(json.dumps({"laboratorio": "no_disponible", "openssl": det["version"], "falta_es": det["falta_es"],
                              "falta_en": det["falta_en"]}, ensure_ascii=False, indent=2))
            return 0
        print(_t(idioma, "No se armó el laboratorio (no se creó ni se instaló nada).",
                 "The lab was not set up (nothing was created or installed)."))
        print(_t(idioma, f"Falta: {det['falta_es']}", f"Missing: {det['falta_en']}"))
        print(_t(idioma, "Cuando tengas OpenSSL 3.5+ (o oqs-provider), vuelve a correr: pqc-scan laboratorio",
                 "When you have OpenSSL 3.5+ (or oqs-provider), run again: pqc-scan laboratorio"))
        return 0
    modo_txt = {"nativo": _t(idioma, "nativo", "native"), "oqs": "oqs-provider"}[det["modo"]]
    if not args.json:
        print(_t(idioma, f"Usando {limpio(det['version'])} ({modo_txt}). Armando CA ML-DSA y servidor {GRUPO} en {HOST}...",
                 f"Using {limpio(det['version'])} ({modo_txt}). Setting up an ML-DSA CA and an {GRUPO} server on {HOST}..."))
    try:
        r = correr_laboratorio(det, args.puerto, args.mantener, idioma=idioma)
    except (ErrorLaboratorio, OSError, subprocess.SubprocessError) as e:
        raise ValueError(f"no se pudo armar el laboratorio: {limpio(e)}") from None
    hs = r["hallazgos"]
    sem = semaforo(hs)
    if args.json:
        res = Resultado(tipo="red", objetivo=f"laboratorio:{HOST}:{r['puerto']}", hallazgos=hs).a_dict()
        res["laboratorio"] = {"openssl": det["version"], "modo": det["modo"], "revision": r["modo"], "semaforo": sem}
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        if r["modo"] != "completo":
            print(_t(idioma, "Tu Python no pudo completar el saludo con ML-DSA (su OpenSSL es anterior a 3.5): la sonda "
                             f"{GRUPO} se hizo por red y la cadena se leyó del archivo que usa el servidor.",
                     "Your Python could not complete the handshake with ML-DSA (its OpenSSL is older than 3.5): the "
                     f"{GRUPO} probe went over the network and the chain was read from the file the server uses."))
        en_color = {"verde": "green", "amarillo": "yellow", "rojo": "red"}
        print(_t(idioma, f"Semáforo del laboratorio: {sem.upper()}", f"Lab traffic light: {en_color[sem].upper()}"))
        for h in hs:
            nivel = en_color[h.nivel] if idioma == "en" else h.nivel
            print(f"  [{nivel}] {h.regla} {h.algoritmo}: {h.explicacion_en if idioma == 'en' else h.explicacion_es}")
        print(_t(idioma, "Listo: el servidor se apagó y la carpeta temporal (con las llaves de prueba) se borró.",
                 "Done: the server was stopped and the temporary folder (with the test keys) was deleted."))
    return 0 if sem == "verde" else 1
