"""`pqc-scan doctor`: revisa que tu computadora esté lista para usar pqc-scan (R8.9).

Mira, sin red y sin tocar nada tuyo:
- la versión de Python,
- la versión de OpenSSL que usa Python y si puede ofrecer el intercambio híbrido X25519MLKEM768,
- la librería `cryptography`,
- si hay `git` (lo usa `--diff` y la comparación con la rama base),
- si se puede escribir en `.pqc/` (ahí se guardan resultados y pruebas).

Cada punto sale con semáforo (verde, amarillo, rojo) y qué hacer en palabras sencillas.
Fuente del umbral de OpenSSL 3.5 para X25519MLKEM768: project docs (Apache mod_ssl, OpenSSL 3.5+).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

from .red.local import puede_fijar_grupo as _puede_fijar_grupo  # noqa: E402
from .red.local import version_ssl as _version_ssl  # noqa: E402

NIVELES = ("verde", "amarillo", "rojo")
PYTHON_MINIMO = (3, 10)  # igual que requires-python en pyproject.toml
OPENSSL_PQ = (3, 5)  # primera versión con X25519MLKEM768 de serie (project docs)
GRUPO = "X25519MLKEM768"

T = {
    "es": {
        "titulo": "pqc-scan doctor: ¿está lista tu computadora?",
        "semaforo": "Semáforo general", "verde": "VERDE", "amarillo": "AMARILLO", "rojo": "ROJO",
        "python": "Python", "openssl": "OpenSSL de Python", "grupo": f"Intercambio híbrido {GRUPO}",
        "cryptography": "Librería cryptography", "git": "git", "pqc": "Carpeta .pqc/",
        "py_ok": "Python {v}: bien.",
        "py_mal": "Python {v} es muy viejo. Instala Python {m}+ (python.org) y vuelve a instalar pqc-scan.",
        "ssl_ok": "{v}: bien (3.5 o más nuevo).",
        "ssl_med": "{v}: funciona, pero es anterior a 3.5, así que Python no ofrecerá el intercambio postcuántico de serie. "
                   "No afecta al escáner; sí a probar tus conexiones desde esta computadora. Actualiza Python o tu sistema cuando puedas.",
        "ssl_mal": "{v}: es muy viejo. Actualiza tu sistema o Python.",
        "g_ok": "Esta computadora puede ofrecer {g} (se aceptó el grupo).",
        "g_ver": "Por la versión de OpenSSL (3.5 o más), esta computadora debería poder ofrecer {g} (deducido por versión; esta versión de Python no deja fijar el grupo para comprobarlo).",
        "g_no": "Esta computadora no ofrecerá {g} de serie (OpenSSL anterior a 3.5). Para revisar un servidor usa `pqc-scan red`, que lo prueba aparte.",
        "c_ok": "cryptography {v}: bien.",
        "c_vie": "cryptography {v} es vieja. Actualízala: pip install -U cryptography.",
        "c_no": "No se encontró cryptography. Instálala: pip install cryptography (pqc-scan la necesita para leer certificados).",
        "git_ok": "git {v}: bien.",
        "git_no": "No se encontró git. El escáner funciona, pero no podrás revisar solo lo nuevo de un PR (--diff). Instala git si lo necesitas.",
        "pqc_ok": "Se puede escribir en {d}: bien.",
        "pqc_no": "No se puede escribir en {d}. Ahí se guardan resultados y pruebas. Revisa los permisos de la carpeta o corre pqc-scan en otra.",
        "fin_ok": "Todo listo.", "fin_amar": "Funciona, con avisos arriba.", "fin_rojo": "Hay algo que arreglar antes de usarlo (marcado en rojo).",
        "aviso": "Revisión local: no usa internet ni manda nada.",
    },
    "en": {
        "titulo": "pqc-scan doctor: is your computer ready?",
        "semaforo": "Overall", "verde": "GREEN", "amarillo": "YELLOW", "rojo": "RED",
        "python": "Python", "openssl": "Python's OpenSSL", "grupo": f"Hybrid exchange {GRUPO}",
        "cryptography": "cryptography library", "git": "git", "pqc": ".pqc/ folder",
        "py_ok": "Python {v}: good.",
        "py_mal": "Python {v} is too old. Install Python {m}+ (python.org) and reinstall pqc-scan.",
        "ssl_ok": "{v}: good (3.5 or newer).",
        "ssl_med": "{v}: works, but it is older than 3.5, so Python will not offer the post-quantum exchange by default. "
                   "It does not affect the scanner; it does affect testing your connections from this computer. Update Python or your system when you can.",
        "ssl_mal": "{v}: is very old. Update your system or Python.",
        "g_ok": "This computer can offer {g} (the group was accepted).",
        "g_ver": "Judging by the OpenSSL version (3.5 or newer), this computer should be able to offer {g} (deduced from the version; this Python does not let us set the group to check).",
        "g_no": "This computer will not offer {g} by default (OpenSSL older than 3.5). To check a server use `pqc-scan red`, which tests it separately.",
        "c_ok": "cryptography {v}: good.",
        "c_vie": "cryptography {v} is old. Update it: pip install -U cryptography.",
        "c_no": "cryptography was not found. Install it: pip install cryptography (pqc-scan needs it to read certificates).",
        "git_ok": "git {v}: good.",
        "git_no": "git was not found. The scanner works, but you cannot review only what is new in a PR (--diff). Install git if you need it.",
        "pqc_ok": "Can write to {d}: good.",
        "pqc_no": "Cannot write to {d}. Results and proofs are saved there. Check the folder permissions or run pqc-scan in another one.",
        "fin_ok": "All set.", "fin_amar": "Works, with the warnings above.", "fin_rojo": "Something needs fixing before you use it (marked red).",
        "aviso": "Local check: it does not use the internet and sends nothing.",
    },
}


def _version_cryptography() -> str | None:
    try:
        import cryptography
        return cryptography.__version__
    except ImportError:
        return None


def _version_git() -> str | None:
    from .seguro import programa_en_path   # S38-03: nunca un git.exe de la carpeta actual
    ruta = programa_en_path("git")
    if not ruta:
        return None
    import subprocess
    try:
        r = subprocess.run([ruta, "--version"], capture_output=True, text=True, timeout=10,
                           stdin=subprocess.DEVNULL)
        return r.stdout.strip().replace("git version ", "") or "?"
    except (OSError, subprocess.SubprocessError):
        return None


def _escribe(carpeta: Path) -> bool:
    """Prueba escribir en <carpeta>/.pqc sin dejar nada nuevo atrás."""
    pqc = carpeta / ".pqc"
    existia = pqc.is_dir()
    try:
        pqc.mkdir(exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=pqc, prefix=".doctor-", delete=True) as f:
            f.write(b"ok")
        return True
    except OSError:
        return False
    finally:
        if not existia:
            try:
                pqc.rmdir()
            except OSError:
                pass


def revisar(carpeta: str | Path = ".", idioma: str = "es", probar_escritura: bool = True) -> dict:
    """`probar_escritura=False` (conector MCP de solo lectura): no crea nada; mira el permiso con os.access."""
    t = T[idioma]
    puntos = []

    def punto(id_, nivel, texto, valor=None):
        puntos.append({"id": id_, "nombre": t[id_], "nivel": nivel, "valor": valor, "que_hacer": texto})

    v = sys.version_info
    vtxt = f"{v.major}.{v.minor}.{v.micro}"
    if tuple(v[:2]) >= PYTHON_MINIMO:
        punto("python", "verde", t["py_ok"].format(v=vtxt), vtxt)
    else:
        punto("python", "rojo", t["py_mal"].format(v=vtxt, m=".".join(map(str, PYTHON_MINIMO))), vtxt)

    info, completa = _version_ssl()
    if info >= (3, 5):
        punto("openssl", "verde", t["ssl_ok"].format(v=completa), completa)
    elif info >= (3, 0):
        punto("openssl", "amarillo", t["ssl_med"].format(v=completa), completa)
    else:
        punto("openssl", "rojo", t["ssl_mal"].format(v=completa), completa)

    fija = _puede_fijar_grupo()
    if fija is True:
        punto("grupo", "verde", t["g_ok"].format(g=GRUPO), GRUPO)
    elif info >= OPENSSL_PQ and fija is None:
        punto("grupo", "verde", t["g_ver"].format(g=GRUPO), GRUPO)
    else:
        punto("grupo", "amarillo", t["g_no"].format(g=GRUPO), GRUPO)

    c = _version_cryptography()
    if c is None:
        punto("cryptography", "rojo", t["c_no"])
    else:
        try:
            mayor = int(c.split(".")[0])
        except ValueError:
            mayor = 0
        punto("cryptography", "verde" if mayor >= 42 else "amarillo", (t["c_ok"] if mayor >= 42 else t["c_vie"]).format(v=c), c)

    g = _version_git()
    punto("git", "verde" if g else "amarillo", (t["git_ok"].format(v=g) if g else t["git_no"]), g)

    carpeta = Path(carpeta)
    ok = _escribe(carpeta) if probar_escritura else os.access(carpeta, os.W_OK)
    d = (carpeta / ".pqc").as_posix()
    punto("pqc", "verde" if ok else "amarillo", (t["pqc_ok"] if ok else t["pqc_no"]).format(d=d), d)

    peor = max(NIVELES.index(p["nivel"]) for p in puntos)
    return {"herramienta": "pqc-scan", "tipo": "doctor", "semaforo": NIVELES[peor], "puntos": puntos,
            "conclusion": [t["fin_ok"], t["fin_amar"], t["fin_rojo"]][peor], "aviso": t["aviso"]}


def a_texto(r: dict, idioma: str = "es") -> str:
    t = T[idioma]
    marca = {"verde": "[VERDE]   ", "amarillo": "[AMARILLO]", "rojo": "[ROJO]    "} if idioma == "es" else \
            {"verde": "[GREEN]   ", "amarillo": "[YELLOW]  ", "rojo": "[RED]     "}
    L = [t["titulo"], ""]
    for p in r["puntos"]:
        L.append(f"{marca[p['nivel']]} {p['nombre']}")
        L.append(f"           {p['que_hacer']}")
    L += ["", f"{t['semaforo']}: {t[r['semaforo']]}. {r['conclusion']}", r["aviso"]]
    return "\n".join(L) + "\n"


def registrar(sub) -> None:
    p = sub.add_parser("doctor", help="Revisa que tu computadora esté lista (Python, OpenSSL, cryptography, git, .pqc/); sin red")
    p.add_argument("--idioma", choices=["es", "en"], default="es")
    p.add_argument("--json", action="store_true", help="imprime el resultado en JSON")
    p.add_argument("--carpeta", default=".", help="carpeta donde se prueba la escritura de .pqc/ (por defecto: la actual)")
    p.set_defaults(ejecutar=ejecutar)


def ejecutar(args: argparse.Namespace) -> int:
    r = revisar(args.carpeta, args.idioma)
    sys.stdout.write(json.dumps(r, ensure_ascii=False, indent=2) + "\n" if args.json else a_texto(r, args.idioma))
    return 1 if r["semaforo"] == "rojo" else 0
