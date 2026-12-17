"""Comprobar que de verdad se negocia X25519MLKEM768 (no solo que está instalado).

La red la usa `tepantli.red` (la única parte que puede), y solo hacia el objetivo
que el usuario escribe en `--verificar`. Esta carpeta no abre conexiones.
"""
from __future__ import annotations

import datetime as _dt


def verificar(objetivo: str, timeout: float = 5.0) -> dict:
    from ..red import cli as _rc, tls as _rt  # import tardío: sin --verificar no se toca la red
    host, puerto = _rc.parsear_objetivo(objetivo, 443)
    sonda = _rt.sonda_hibrido(host, puerto, timeout)
    return {
        "objetivo": f"{host}:{puerto}",
        "grupo": sonda.get("grupo_nombre") or "X25519MLKEM768",
        "resultado": sonda["resultado"],  # si | no | desconocido
        "motivo": sonda["motivo"],
        "fecha": _dt.datetime.now().isoformat(timespec="seconds"),
    }


_MOTIVOS_EN = {
    "ofrece ": "offers ",
    "solo ofrece intercambios clásicos": "it only offers classical exchanges",
}


def _motivo(v: dict, idioma: str) -> str:
    m = str(v["motivo"])
    if idioma != "en":
        return m
    for es, en in _MOTIVOS_EN.items():
        m = m.replace(es, en)
    return m


def explicar(v: dict, idioma: str = "es") -> str:
    if idioma == "en":
        if v["resultado"] == "si":
            return f"Verified: {v['objetivo']} negotiates {v.get('grupo', 'X25519MLKEM768')}."
        if v["resultado"] == "no":
            return (f"NOT verified: {v['objetivo']} does not negotiate any ML-KEM group ({_motivo(v, idioma)}). "
                    "Did you already reload the server? Check that it uses OpenSSL 3.5+ or equivalent.")
        return (f"Could not check {v['objetivo']}: {_motivo(v, idioma)}. "
                "Try again when the server is up.")
    if v["resultado"] == "si":
        return f"Verificado: {v['objetivo']} negocia {v.get('grupo', 'X25519MLKEM768')}."
    if v["resultado"] == "no":
        return (f"NO verificado: {v['objetivo']} no negocia ningún grupo ML-KEM ({v['motivo']}). "
                "¿Ya recargaste el servidor? Revisa que use OpenSSL 3.5+ o equivalente.")
    return f"No se pudo comprobar {v['objetivo']}: {v['motivo']}. Vuelve a intentar cuando el servidor esté arriba."


def verificar_ssh(objetivo: str, timeout: float = 5.0) -> dict:
    """Lee el KEXINIT del servidor SSH (sin autenticarse) y mira si ofrece un intercambio postcuántico."""
    from ..red import cli as _rc, ssh as _rs
    host, puerto = _rc.parsear_objetivo(objetivo, 22)
    try:
        info = _rs.leer_servidor(host, puerto, timeout)
    except (OSError, ValueError) as e:
        resultado, motivo, pq = "desconocido", str(e), []
    else:
        pq = [k for k in info["kex"] if k in _rs.KEX_PQ]
        resultado, motivo = ("si", "ofrece " + ", ".join(pq)) if pq else ("no", "solo ofrece intercambios clásicos")
    return {
        "objetivo": f"{host}:{puerto}",
        "grupo": pq[0] if pq else "mlkem768x25519-sha256",
        "resultado": resultado,
        "motivo": motivo,
        "fecha": _dt.datetime.now().isoformat(timespec="seconds"),
    }


def explicar_ssh(v: dict, idioma: str = "es") -> str:
    if idioma == "en":
        if v["resultado"] == "si":
            return f"Verified: {v['objetivo']} {_motivo(v, idioma)}."
        if v["resultado"] == "no":
            return (f"NOT verified: {v['objetivo']} {_motivo(v, idioma)}. Did you already reload sshd? "
                    "Check that it is OpenSSH 9.9 or newer (`ssh -V`).")
        return f"Could not check {v['objetivo']}: {_motivo(v, idioma)}."
    if v["resultado"] == "si":
        return f"Verificado: {v['objetivo']} {v['motivo']}."
    if v["resultado"] == "no":
        return (f"NO verificado: {v['objetivo']} {v['motivo']}. ¿Ya recargaste sshd? "
                "Revisa que sea OpenSSH 9.9 o más nuevo (`ssh -V`).")
    return f"No se pudo comprobar {v['objetivo']}: {v['motivo']}."
