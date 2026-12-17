"""R35 (O-060 #9): por servidor, un renglón de intercambio de llaves y otro de certificado, y si acepta clientes solo clásicos.

Se arman SOLO con los hallazgos que ya se calcularon (no abren conexiones). Estados: verde, amarillo, rojo, gris (y «no_aplica» para el certificado de SSH)
(«no se pudo confirmar / could not confirm»). El gris nunca se cuenta como arreglado ni como verde.
"""
from __future__ import annotations

from ..modelo import NIVELES, Hallazgo

GRIS = "gris"

_KEX = {
    "PQC-TLS-KEX-001": ("verde", "Acepta un intercambio postcuántico", "Accepts a post-quantum key exchange"),
    "PQC-TLS-KEX-002": ("rojo", "Solo intercambio clásico (TLS 1.3 sin ML-KEM)", "Classical key exchange only (TLS 1.3 without ML-KEM)"),
    "PQC-TLS-VER-001": ("rojo", "Versión TLS obsoleta: intercambio clásico", "Obsolete TLS version: classical key exchange"),
    "PQC-TLS-VER-002": ("rojo", "TLS 1.2: intercambio clásico", "TLS 1.2: classical key exchange"),
    "PQC-SSH-KEX-001": ("verde", "Ofrece intercambio SSH postcuántico híbrido", "Offers hybrid post-quantum SSH key exchange"),
    "PQC-SSH-KEX-002": ("rojo", "Solo intercambios SSH clásicos", "Classical SSH key exchanges only"),
}
_NO_CONFIRMADO = {"PQC-TLS-KEX-003", "PQC-RED-CONN-001"}


def _peor(niveles: list[str]) -> str:
    return max(niveles, key=NIVELES.index) if niveles else GRIS


def renglones_de(objetivo: str, hs: list[Hallazgo]) -> dict:
    """Renglones de UN servidor a partir de sus hallazgos."""
    kex_es = kex_en = None
    estado_kex = None
    conexion_fallo = any(h.regla == "PQC-RED-CONN-001" for h in hs)
    for h in hs:
        if h.regla in _KEX:
            estado_kex, kex_es, kex_en = _KEX[h.regla]
            if h.algoritmo and h.regla in ("PQC-TLS-KEX-001", "PQC-SSH-KEX-001"):
                kex_es, kex_en = f"{kex_es}: {h.algoritmo}", f"{kex_en}: {h.algoritmo}"
            break
    if estado_kex is None:
        estado_kex = GRIS
        kex_es = "No se pudo confirmar el intercambio de llaves" + (" (sin conexión)" if conexion_fallo else "")
        kex_en = "Could not confirm the key exchange" + (" (no connection)" if conexion_fallo else "")
    certs = [h for h in hs if h.categoria == "certificado"]
    if conexion_fallo and not certs:
        cert = {"estado": GRIS, "texto_es": "No se pudo confirmar el certificado (sin conexión)",
                "texto_en": "Could not confirm the certificate (no connection)"}
    elif not certs:
        if any(h.categoria == "ssh" for h in hs):
            cert = {"estado": "no_aplica", "texto_es": "SSH no usa certificado X.509: se revisa la llave de host",
                    "texto_en": "SSH has no X.509 certificate: the host key is checked instead"}
        else:
            cert = {"estado": GRIS, "texto_es": "No se pudo confirmar el certificado (no se vio ninguno)",
                    "texto_en": "Could not confirm the certificate (none was seen)"}
    else:
        n = _peor([h.nivel for h in certs])
        peor = next(h for h in certs if h.nivel == n)
        cert = {"estado": n, "texto_es": peor.explicacion_es, "texto_en": peor.explicacion_en or peor.explicacion_es,
                "algoritmo": peor.algoritmo}
    ref = next((h for h in hs if h.regla == "PQC-TLS-KEX-001"), None)
    clasicos = None
    if ref is not None:
        clasicos = ref.evidencia.get("acepta_solo_clasicos")
    return {"servidor": objetivo,
            "intercambio": {"estado": estado_kex, "texto_es": kex_es, "texto_en": kex_en},
            "certificado": cert,
            "acepta_solo_clasicos": clasicos}      # True/False si se probó; None = no se pudo confirmar


def por_servidor(por_objetivo) -> list[dict]:
    """`por_objetivo`: lista de (Objetivo, [Hallazgo]) como la arma `red/cli.py`."""
    return [renglones_de(o.etiqueta, hs) for o, hs in por_objetivo]


def imprimir(rens: list[dict], idioma: str, f) -> None:
    en = idioma == "en"
    marca = {"verde": "[verde]", "amarillo": "[amarillo]", "rojo": "[rojo]", GRIS: "[gris]", "no_aplica": "[n/a]"}
    if en:
        marca = {"verde": "[green]", "amarillo": "[yellow]", "rojo": "[red]", GRIS: "[grey]", "no_aplica": "[n/a]"}
    print("\n" + ("Per server: key exchange and certificate" if en else "Por servidor: intercambio de llaves y certificado"), file=f)
    for r in rens:
        t = "texto_en" if en else "texto_es"
        print(f"  {r['servidor']}", file=f)
        print(f"    {'key exchange' if en else 'intercambio':<12} {marca[r['intercambio']['estado']]:<10} {r['intercambio'][t]}", file=f)
        print(f"    {'certificate' if en else 'certificado':<12} {marca[r['certificado']['estado']]:<10} {r['certificado'][t]}", file=f)
        c = r["acepta_solo_clasicos"]
        if c is not None:
            print(f"    {'classical-only clients' if en else 'clientes solo clásicos':<22} "
                  f"{('accepted' if c else 'not accepted') if en else ('los acepta' if c else 'no los acepta')}", file=f)
    if any(GRIS in (r["intercambio"]["estado"], r["certificado"]["estado"]) for r in rens):
        print("  " + ("Grey = could not confirm: it never counts as fixed or green, and the exit code is 3 if nothing worse shows up."
                      if en else "Gris = no se pudo confirmar: nunca cuenta como arreglado ni como verde, y el código de salida es 3 si no hay nada peor."), file=f)
