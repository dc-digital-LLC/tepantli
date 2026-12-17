"""R35 (O-058, punto #20): firma del `MANIFIESTO.sha256` en la computadora del cliente.

- Si liboqs (el módulo de Python `oqs`, licencia MIT) ya está instalado, se firma con ML-DSA (FIPS 204); si no trae
  ML-DSA, con SLH-DSA (FIPS 205). liboqs NO es dependencia de Tepantli: solo se detecta.
- Si no está, se firma con Ed25519 de `cryptography` (que ya usamos). Ed25519 NO es postcuántica: el archivo de firma y el
  resumen lo dicen claro.
- La firma va en `MANIFIESTO.firma.json`, junto al manifiesto (el manifiesto no la incluye a ella). Firma los bytes exactos
  del manifiesto, con un prefijo fijo para que la firma no sirva para otra cosa.
- `pqc-scan verificar` la revisa. Una firma válida solo prueba que el manifiesto lo firmó quien tiene la llave con esa
  huella: la huella se compara por otro medio con la que dio quien hizo el paquete. Es evidencia, no un certificado.

Cuidado (liboqs-python, oqs/oqs.py): si al importar `oqs` no encuentra la biblioteca compartida de liboqs, intenta bajarla
de internet y compilarla. Por eso NUNCA se importa `oqs` si antes no se encontró la biblioteca en esta computadora.
Todo es local: nada sale a la red.

R39 (O-070, R35.7): liboqs-python 0.17.0 (oqs/oqs.py:52-65) ata un `logging.StreamHandler` a stdout y al importarse escribe
«liboqs-python faulthandler is disabled». Eso rompía `pqc-scan verificar --json`. Por eso `oqs` se importa y se usa dentro de
`_silencio()` y sus manejadores de logging se mandan a un flujo nulo: nada de liboqs-python sale por stdout ni stderr.
"""
from __future__ import annotations

import base64
import contextlib
import ctypes.util
import datetime as _dt
import hashlib
import importlib.util
import io
import json
import logging
import os
import pathlib

from ..seguro import cargar_json_texto, escribir_atomico, leer_sin_enlaces
from . import manifiesto as _m
from .manifiesto import FIRMA as NOMBRE

FORMATO = "tepantli-firma-manifiesto/1"
PREFIJO = b"tepantli-manifiesto-v1\n"     # separación de dominio: la firma solo vale para un manifiesto de Tepantli
TOPE_FIRMA = 1 << 20                      # una firma SLH-DSA grande cabe de sobra en 1 MB
TOPE_LLAVE = 1 << 20
PREFERIDOS_ML_DSA = ("ML-DSA-65", "ML-DSA-87", "ML-DSA-44")
SIN_LIBOQS = "TEPANTLI_SIN_LIBOQS"        # si vale algo, no se busca liboqs (para pruebas o para forzar Ed25519)

AVISO = {
    "es": "Firma del manifiesto hecha en la computadora de quien generó el paquete. Prueba que el manifiesto lo firmó quien "
          "tiene la llave con esta huella; compare la huella por otro medio. Es evidencia, no un certificado.",
    "en": "Manifest signature made on the computer of whoever generated the package. It proves the manifest was signed by "
          "whoever holds the key with this fingerprint; compare the fingerprint through another channel. It is evidence, "
          "not a certificate.",
}
NOTA_ALGORITMO = {
    "pq": {"es": "Firmado con {alg} (postcuántica, liboqs instalado en esta computadora).",
           "en": "Signed with {alg} (post-quantum, liboqs installed on this computer)."},
    "clasica": {"es": "Firmado con Ed25519 (de la librería cryptography). Ed25519 NO es postcuántica: liboqs no estaba "
                      "instalado en esta computadora.",
                "en": "Signed with Ed25519 (from the cryptography library). Ed25519 is NOT post-quantum: liboqs was not "
                      "installed on this computer."},
}


class _Nulo(io.TextIOBase):
    """Flujo de texto que tira todo lo que le escriben."""

    def writable(self) -> bool:
        return True

    def write(self, s) -> int:
        return len(s)


@contextlib.contextmanager
def _silencio():
    """Calla stdout y stderr de Python mientras se importa o se usa `oqs`, para que `--json` siga siendo JSON."""
    nulo = _Nulo()
    with contextlib.redirect_stdout(nulo), contextlib.redirect_stderr(nulo):
        yield


def _callar_logging_oqs() -> None:
    """Manda a un flujo nulo los StreamHandler que liboqs-python ató a stdout (aunque `oqs` se haya importado antes)."""
    for nombre in ("oqs", "oqs.oqs"):
        for h in logging.getLogger(nombre).handlers:
            if type(h) is logging.StreamHandler:
                h.setStream(_Nulo())


class ErrorFirma(ValueError):
    """Error con texto en los dos idiomas: args = (es, en)."""

    def texto(self, idioma: str = "es") -> str:
        return self.args[1] if idioma == "en" and len(self.args) > 1 else self.args[0]

    def __str__(self) -> str:
        return " / ".join(self.args[:2])


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _de_b64(t) -> bytes:
    if not isinstance(t, str):
        raise ValueError("no es texto base64")
    return base64.b64decode(t.encode("ascii"), validate=True)


def huella_llave(publica: bytes) -> str:
    return "sha256:" + hashlib.sha256(publica).hexdigest()


# ------------------------------------------------------------------ liboqs: solo detección, nunca dependencia
def _hay_libreria_liboqs() -> bool:
    """¿Está la biblioteca compartida de liboqs en esta computadora? Solo mira; no baja ni compila nada."""
    for n in ("oqs", "liboqs"):
        try:
            if ctypes.util.find_library(n):
                return True
        except (OSError, RuntimeError):   # find_library puede fallar en sistemas raros: se toma como «no hay»
            pass
    base = os.environ.get("OQS_INSTALL_PATH") or os.path.join(os.path.expanduser("~"), "_oqs")
    for sub in ("lib", "lib64", "bin"):
        for f in ("liboqs.so", "liboqs.dylib", "oqs.dll", "liboqs.dll"):
            if os.path.isfile(os.path.join(base, sub, f)):
                return True
    return False


def detectar_liboqs():
    """El módulo `oqs` si liboqs está instalado y se puede usar sin red; si no, None."""
    if os.environ.get(SIN_LIBOQS):
        return None
    try:
        if importlib.util.find_spec("oqs") is None:
            return None
    except (ImportError, ValueError):
        return None
    if not _hay_libreria_liboqs():
        return None          # sin la biblioteca, `import oqs` intentaría bajarla de internet: no se importa
    try:
        with _silencio():
            import oqs  # noqa: PLC0415  (opcional, MIT; solo si ya está instalado)
    except (Exception, SystemExit):  # noqa: BLE001  (liboqs-python sale con SystemExit si no puede cargar)
        return None
    _callar_logging_oqs()
    if not hasattr(oqs, "Signature") or not hasattr(oqs, "get_enabled_sig_mechanisms"):
        return None
    return oqs


def elegir_algoritmo_pq(oqs) -> str | None:
    """ML-DSA (preferido) o SLH-DSA, según lo que tenga habilitado liboqs."""
    try:
        with _silencio():
            habilitados = list(oqs.get_enabled_sig_mechanisms())
    except Exception:  # noqa: BLE001
        return None
    for a in PREFERIDOS_ML_DSA:
        if a in habilitados:
            return a
    return next((a for a in habilitados if str(a).upper().replace("_", "-").startswith("SLH-DSA")), None)


def familia(alg: str) -> str:
    a = str(alg).upper().replace("_", "-")
    if a.startswith("ML-DSA"):
        return "ML-DSA"
    if a.startswith("SLH-DSA"):
        return "SLH-DSA"
    if a == "ED25519":
        return "Ed25519"
    return "?"


# ------------------------------------------------------------------ llaves
class Llave:
    """Par de llaves en memoria. `privada` nunca se imprime ni va al paquete."""

    def __init__(self, algoritmo: str, biblioteca: str, publica: bytes, privada: bytes, de_un_uso: bool):
        self.algoritmo, self.biblioteca = algoritmo, biblioteca
        self.publica, self.privada, self.de_un_uso = publica, privada, de_un_uso

    @property
    def postcuantica(self) -> bool:
        return familia(self.algoritmo) in ("ML-DSA", "SLH-DSA")

    def firmar(self, mensaje: bytes) -> bytes:
        if self.algoritmo == "Ed25519":
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            return Ed25519PrivateKey.from_private_bytes(self.privada).sign(mensaje)
        oqs = detectar_liboqs()
        if oqs is None:
            raise ErrorFirma("Esta llave es de liboqs, pero liboqs no está instalado en esta computadora.",
                             "This key is from liboqs, but liboqs is not installed on this computer.")
        with _silencio(), oqs.Signature(self.algoritmo, self.privada) as s:
            return s.sign(mensaje)


def _nueva(modo: str) -> Llave:
    if modo not in ("auto", "ed25519", "pq"):
        raise ErrorFirma(f"Modo de firma desconocido: {modo}", f"Unknown signing mode: {modo}")
    if modo in ("auto", "pq"):
        oqs = detectar_liboqs()
        alg = elegir_algoritmo_pq(oqs) if oqs is not None else None
        if alg:
            with _silencio(), oqs.Signature(alg) as s:
                publica = s.generate_keypair()
                privada = s.export_secret_key()
            return Llave(alg, "liboqs", bytes(publica), bytes(privada), True)
        if modo == "pq":
            raise ErrorFirma("Pediste firma postcuántica (--firma pq), pero liboqs (módulo oqs de Python) no está instalado "
                             "en esta computadora o no trae ML-DSA ni SLH-DSA. Usa --firma auto para firmar con Ed25519.",
                             "You asked for a post-quantum signature (--firma pq), but liboqs (Python module oqs) is not "
                             "installed on this computer or has neither ML-DSA nor SLH-DSA. Use --firma auto to sign with Ed25519.")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    k = Ed25519PrivateKey.generate()
    privada = k.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    publica = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return Llave("Ed25519", "cryptography", publica, privada, True)


def obtener_llave(modo: str = "auto", ruta: str | os.PathLike | None = None) -> Llave:
    """Sin `ruta`: llave nueva de un solo uso (no se guarda). Con `ruta`: la lee si existe; si no, la crea ahí (0600)."""
    if ruta is None:
        return _nueva(modo)
    p = pathlib.Path(os.path.abspath(ruta))
    if os.path.lexists(p):
        import stat as _st
        try:
            _modo = os.lstat(p).st_mode
        except OSError:
            _modo = 0
        if not _st.S_ISREG(_modo):   # S38-08: un FIFO o dispositivo dejaría el comando esperando
            raise ErrorFirma("El archivo de llave debe ser un archivo normal (no un enlace, carpeta, FIFO ni dispositivo).",
                             "The key file must be a regular file (not a link, folder, FIFO or device).")
        if os.name != "nt" and _modo & 0o077:   # S38-08: aviso, no error
            import sys as _sys
            print("Aviso: la llave de firma tiene permisos amplios; corre `chmod 600` sobre ella. / "
                  "Warning: the signing key has broad permissions; run `chmod 600` on it.", file=_sys.stderr)
        try:
            d = cargar_json_texto(leer_sin_enlaces(p, TOPE_LLAVE), "llave")
            llave = Llave(str(d["algoritmo"]), str(d["biblioteca"]), _de_b64(d["publica"]), _de_b64(d["privada"]), False)
        except (OSError, ValueError, KeyError, TypeError, UnicodeDecodeError) as e:
            raise ErrorFirma("No pude leer el archivo de llave (debe ser el que creó `pqc-scan evidencia --llave`).",
                             "I could not read the key file (it must be the one made by `pqc-scan evidencia --llave`).") from e
        if modo == "pq" and not llave.postcuantica:
            raise ErrorFirma("El archivo de llave es Ed25519, pero pediste --firma pq.",
                             "The key file is Ed25519, but you asked for --firma pq.")
        if modo == "ed25519" and llave.algoritmo != "Ed25519":
            raise ErrorFirma("El archivo de llave no es Ed25519, pero pediste --firma ed25519.",
                             "The key file is not Ed25519, but you asked for --firma ed25519.")
        return llave
    llave = _nueva(modo)
    llave.de_un_uso = False
    datos = {"formato": "tepantli-llave-firma/1", "algoritmo": llave.algoritmo, "biblioteca": llave.biblioteca,
             "publica": _b64(llave.publica), "privada": _b64(llave.privada),
             "aviso": "Llave PRIVADA para firmar paquetes de evidencia. No la compartas ni la subas a ningún repositorio. / "
                      "PRIVATE key to sign evidence packages. Do not share it or upload it to any repository."}
    escribir_atomico(p, json.dumps(datos, ensure_ascii=False, indent=2) + "\n", 0o600)
    return llave


# ------------------------------------------------------------------ firmar y revisar
def firmar_manifiesto(carpeta, llave: Llave, fecha: str | None = None) -> pathlib.Path:
    """Firma el MANIFIESTO.sha256 de la carpeta y escribe MANIFIESTO.firma.json. No manda nada."""
    base = pathlib.Path(carpeta)
    crudo = leer_sin_enlaces(base / _m.NOMBRE, _m.TOPE_MANIFIESTO + 1)
    if len(crudo) > _m.TOPE_MANIFIESTO:
        raise ErrorFirma("El manifiesto es demasiado grande para firmarlo.", "The manifest is too large to sign.")
    firma = llave.firmar(PREFIJO + crudo)
    tipo = "pq" if llave.postcuantica else "clasica"
    datos = {
        "formato": FORMATO,
        "archivo_firmado": _m.NOMBRE,
        "sha256_manifiesto": hashlib.sha256(crudo).hexdigest(),
        "algoritmo": llave.algoritmo,
        "familia": familia(llave.algoritmo),
        "postcuantica": llave.postcuantica,
        "biblioteca": llave.biblioteca,
        "llave_de_un_uso": llave.de_un_uso,
        "llave_publica": _b64(llave.publica),
        "huella_llave_publica": huella_llave(llave.publica),
        "firma": _b64(bytes(firma)),
        "fecha": fecha or _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat(),
        "nota": {k: NOTA_ALGORITMO[tipo][k].format(alg=llave.algoritmo) for k in ("es", "en")},
        "aviso": AVISO,
    }
    destino = base / NOMBRE
    escribir_atomico(destino, json.dumps(datos, ensure_ascii=False, indent=2) + "\n", 0o644)
    return destino


def revisar(crudo_firma: bytes | None, crudo_manifiesto: bytes | None) -> dict:
    """Revisa una firma. estado: ausente | valida | invalida | sin_revisar (falta liboqs o cryptography) | mala (archivo roto).
    `verificar` agrega el estado «falta» (R39): evidencia.json dice que se firmó y MANIFIESTO.firma.json no está."""
    r = {"estado": "ausente", "algoritmo": None, "postcuantica": None, "huella_llave": None, "motivo": ""}
    if crudo_firma is None:
        return r
    try:
        d = cargar_json_texto(crudo_firma, "MANIFIESTO.firma.json")
        if not isinstance(d, dict) or d.get("formato") != FORMATO:
            raise ValueError("formato")
        alg = str(d["algoritmo"])
        publica, firma = _de_b64(d["llave_publica"]), _de_b64(d["firma"])
    except (ValueError, KeyError, TypeError, UnicodeDecodeError, RecursionError):
        r.update(estado="mala", motivo="formato")
        return r
    r.update(algoritmo=alg[:40], postcuantica=familia(alg) in ("ML-DSA", "SLH-DSA"), huella_llave=huella_llave(publica))
    if familia(alg) == "?":
        # S38-02: Tepantli solo firma con ML-DSA, SLH-DSA o Ed25519. Un algoritmo inventado no es «no se pudo revisar
        # en esta computadora» (eso daba código 0): es un archivo de firma que no es nuestro.
        r.update(estado="mala", motivo="algoritmo_desconocido")
        return r
    if crudo_manifiesto is None:
        r.update(estado="invalida", motivo="sin_manifiesto")
        return r
    if d.get("sha256_manifiesto") != hashlib.sha256(crudo_manifiesto).hexdigest():
        r.update(estado="invalida", motivo="manifiesto_distinto")
        return r
    mensaje = PREFIJO + crudo_manifiesto
    fam = familia(alg)
    if fam == "Ed25519":
        try:
            from cryptography.exceptions import InvalidSignature
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        except ModuleNotFoundError:
            r.update(estado="sin_revisar", motivo="sin_cryptography")
            return r
        try:
            Ed25519PublicKey.from_public_bytes(publica).verify(firma, mensaje)
            r["estado"] = "valida"
        except (InvalidSignature, ValueError):
            r.update(estado="invalida", motivo="firma")
        return r
    if fam in ("ML-DSA", "SLH-DSA"):
        oqs = detectar_liboqs()
        if oqs is None:
            r.update(estado="sin_revisar", motivo="sin_liboqs")
            return r
        try:
            with _silencio(), oqs.Signature(alg) as v:
                ok = bool(v.verify(mensaje, firma, publica))
        except Exception:  # noqa: BLE001  (algoritmo no habilitado en este liboqs)
            r.update(estado="sin_revisar", motivo="algoritmo_no_habilitado")
            return r
        r.update(estado="valida" if ok else "invalida", motivo="" if ok else "firma")
        return r
    r.update(estado="mala", motivo="algoritmo_desconocido")   # no se llega aquí (ver arriba); por si cambia familia()
    return r


MENSAJES = {
    "es": {
        "valida": "Firma del manifiesto válida ({alg}{pq}). Huella de la llave pública: {h} — compárela por otro medio con la que le dio quien hizo el paquete.",
        "invalida": "La firma del manifiesto NO es válida ({alg}): el manifiesto cambió después de firmarse o la firma no corresponde.",
        "mala": "El archivo MANIFIESTO.firma.json está dañado o no es de Tepantli.",
        "falta": "ATENCIÓN: falta la firma. Este paquete se firmó ({alg}, según evidencia.json), pero MANIFIESTO.firma.json ya no está: alguien pudo quitarla. No lo dé por bueno; pida otra vez el paquete firmado a quien lo hizo.",
        "sin_revisar_sin_liboqs": "La firma usa {alg} (postcuántica) y no se pudo revisar: liboqs no está instalado en esta computadora. Las huellas del manifiesto sí se revisaron.",
        "sin_revisar": "La firma ({alg}) no se pudo revisar en esta computadora. Las huellas del manifiesto sí se revisaron.",
        "pq": ", postcuántica",
        "clasica": ", NO postcuántica",
    },
    "en": {
        "valida": "Manifest signature is valid ({alg}{pq}). Public key fingerprint: {h} — compare it through another channel with the one the package's author gave you.",
        "invalida": "The manifest signature is NOT valid ({alg}): the manifest changed after it was signed or the signature does not match.",
        "mala": "The MANIFIESTO.firma.json file is damaged or not from Tepantli.",
        "falta": "WARNING: the signature is missing. This package was signed ({alg}, according to evidencia.json), but MANIFIESTO.firma.json is no longer there: someone may have removed it. Do not accept it; ask its author for the signed package again.",
        "sin_revisar_sin_liboqs": "The signature uses {alg} (post-quantum) and could not be checked: liboqs is not installed on this computer. The manifest fingerprints were checked.",
        "sin_revisar": "The signature ({alg}) could not be checked on this computer. The manifest fingerprints were checked.",
        "pq": ", post-quantum",
        "clasica": ", NOT post-quantum",
    },
}


def mensaje(r: dict, idioma: str = "es") -> str | None:
    t = MENSAJES["en" if idioma == "en" else "es"]
    e = r.get("estado")
    if e in (None, "ausente"):
        return None
    alg = r.get("algoritmo") or "?"
    if e == "valida":
        return t["valida"].format(alg=alg, pq=t["pq"] if r.get("postcuantica") else t["clasica"], h=r.get("huella_llave"))
    if e == "sin_revisar":
        return t["sin_revisar_sin_liboqs" if r.get("motivo") == "sin_liboqs" else "sin_revisar"].format(alg=alg)
    return t[e].format(alg=alg)
