"""Schannel (TLS de Windows) en archivos de configuración: `.reg`, PowerShell (módulo TLS) e IIS (PQC-SCH-*).

Qué se confirmó con documentación oficial de Microsoft (project docs, R19.38):
- Windows 11 24H2/25H2 y Windows Server 2025 (con las actualizaciones de 2026) traen en Schannel los grupos híbridos
  con ML-KEM (`x25519_mlkem768`, `secp256r1_mlkem768`, `secp384r1_mlkem1024`) y los puros (`mlkem512/768/1024`):
  solo TLS 1.3, APAGADOS por defecto, no disponibles en modo FIPS. Se activan con la política de grupo "ECC Curve
  Order" o con `Enable-TlsEccCurve -Name "X25519_MLKEM768" -Position 0` (la política de grupo manda sobre el cmdlet).
- El orden de curvas ECC se configura aparte del de cifrados desde Windows 10 / Windows Server 2016, y toma efecto en el
  siguiente reinicio. El módulo TLS de PowerShell puede activar y desactivar cifrados.

POR CONFIRMAR (no se pudo abrir la página oficial): las llaves `SCHANNEL\\Protocols\\...\\Enabled/DisabledByDefault`,
`Ciphers\\...`, el valor `EccCurves` de la política y los nombres exactos de `Disable-TlsEccCurve` y
`Enable-TlsCipherSuite`. Esas reglas llevan `por_confirmar` en la evidencia.

Solo lee texto. No toca el registro ni ejecuta nada. Escrito desde cero para Tepantli.
"""
from __future__ import annotations

from .. import semaforo_uso as _uso   # O-076: grupos sin ML-KEM = intercambio sin PQ = rojo «alto»
import re
from typing import Optional

from ..modelo import Hallazgo
from .iac import _Salida, limpiar_comentarios
from .reglas import IGNORAR

_PC_ES = " Nombre o llave por confirmar con la documentación de Microsoft de tu versión de Windows."
_PC_EN = " Name or key to be confirmed against Microsoft's documentation for your Windows version."
_GUIA_ES = " Solo guía: `pqc-scan arreglar iis` no cambia el registro ni ejecuta nada."
_GUIA_EN = " Guidance only: `pqc-scan arreglar iis` does not change the registry or run anything."
_HIB_ES = "(Windows 11 24H2/25H2 y Windows Server 2025 con las actualizaciones de 2026; apagado por defecto; solo TLS 1.3)"
_HIB_EN = "(Windows 11 24H2/25H2 and Windows Server 2025 with the 2026 updates; off by default; TLS 1.3 only)"

T: dict[str, tuple[str, str, str, str]] = {
    "PROTO_SSL": (
        "El registro deja ACTIVADO {p} para {lado}: es un protocolo roto desde hace años y además no puede usar intercambio postcuántico." + _PC_ES,
        "Pon `Enabled=0` y `DisabledByDefault=1` para {p}, prueba en un servidor de pruebas y reinicia." + _GUIA_ES,
        "The registry has {p} ENABLED for {lado}: it is a long-broken protocol and also cannot use post-quantum key exchange." + _PC_EN,
        "Set `Enabled=0` and `DisabledByDefault=1` for {p}, test on a staging server and reboot." + _GUIA_EN,
    ),
    "PROTO_VIEJO": (
        "El registro deja ACTIVADO {p} para {lado}: protocolo viejo con fallas conocidas que además no puede usar intercambio postcuántico (el híbrido ML-KEM es solo de TLS 1.3)." + _PC_ES,
        "Si ya no tienes clientes que lo necesiten, pon `Enabled=0` y `DisabledByDefault=1` para {p}, prueba primero en un servidor de pruebas y reinicia. Deja TLS 1.2 y 1.3." + _GUIA_ES,
        "The registry has {p} ENABLED for {lado}: an old protocol with known flaws that also cannot use post-quantum key exchange (the ML-KEM hybrid is TLS 1.3 only)." + _PC_EN,
        "If no clients still need it, set `Enabled=0` and `DisabledByDefault=1` for {p}, test on a staging server first and reboot. Keep TLS 1.2 and 1.3." + _GUIA_EN,
    ),
    "PROTO_NUEVO_OFF": (
        "El registro APAGA {p} para {lado}: sin TLS 1.3 el servidor no puede usar el intercambio híbrido con ML-KEM (que es solo de TLS 1.3)." + _PC_ES,
        "Quita ese `Enabled=0` (o pon `Enabled=1` y `DisabledByDefault=0`) cuando tu Windows soporte {p}; prueba y reinicia." + _GUIA_ES,
        "The registry turns {p} OFF for {lado}: without TLS 1.3 the server cannot use the ML-KEM hybrid exchange (TLS 1.3 only)." + _PC_EN,
        "Remove that `Enabled=0` (or set `Enabled=1` and `DisabledByDefault=0`) once your Windows supports {p}; test and reboot." + _GUIA_EN,
    ),
    "CIFRADO": (
        "El registro deja ACTIVADO el cifrado {c}: es débil (no es un problema cuántico, es de hoy).",
        "Pon `Enabled=0` para ese cifrado en `SCHANNEL\\Ciphers`, prueba en un servidor de pruebas y reinicia." + _GUIA_ES + _PC_ES,
        "The registry has the {c} cipher ENABLED: it is weak (not a quantum problem, a problem today).",
        "Set `Enabled=0` for that cipher under `SCHANNEL\\Ciphers`, test on a staging server and reboot." + _GUIA_EN + _PC_EN,
    ),
    "CURVAS_SIN_PQ": (
        "La política de curvas ECC (`EccCurves`) fija una lista sin un grupo híbrido con ML-KEM: esa lista manda sobre la de Windows, así que el tráfico grabado hoy podría descifrarse después." + _PC_ES,
        "Agrega `X25519_MLKEM768` al inicio de la lista (política de grupo \"ECC Curve Order\" o `Enable-TlsEccCurve -Name \"X25519_MLKEM768\" -Position 0`) " + _HIB_ES + ", y deja las curvas clásicas como respaldo. Toma efecto al reiniciar." + _GUIA_ES,
        "The ECC curve policy (`EccCurves`) sets a list without a hybrid ML-KEM group: that list overrides Windows' own, so traffic recorded today could be decrypted later." + _PC_EN,
        "Add `X25519_MLKEM768` at the start of the list (\"ECC Curve Order\" group policy or `Enable-TlsEccCurve -Name \"X25519_MLKEM768\" -Position 0`) " + _HIB_EN + ", and keep the classical curves as fallback. Takes effect after a reboot." + _GUIA_EN,
    ),
    "CURVAS_PQ": (
        "{d} incluye un grupo híbrido con ML-KEM. Bien hecho " + _HIB_ES + ".",
        "Nada que cambiar. Mantén las curvas clásicas de respaldo y confirma con `pqc-scan red SERVIDOR:443` que se negocia.",
        "{d} includes a hybrid ML-KEM group. Well done " + _HIB_EN + ".",
        "Nothing to change. Keep the classical fallback curves and confirm with `pqc-scan red SERVER:443` that it is negotiated.",
    ),
    "PS_CURVA_CLASICA": (
        "`Enable-TlsEccCurve` activa la curva clásica `{n}`: está bien como respaldo, pero este script no agrega ningún grupo híbrido con ML-KEM (informativo).",
        "Para el intercambio postcuántico agrega `Enable-TlsEccCurve -Name \"X25519_MLKEM768\" -Position 0` (necesita un Windows con los grupos ML-KEM " + _HIB_ES + "; si hay política de grupo, esa manda sobre el cmdlet)." + _GUIA_ES,
        "`Enable-TlsEccCurve` turns on the classical curve `{n}`: fine as a fallback, but this script adds no hybrid ML-KEM group (informational).",
        "For the post-quantum exchange add `Enable-TlsEccCurve -Name \"X25519_MLKEM768\" -Position 0` (needs a Windows with the ML-KEM groups " + _HIB_EN + "; if a group policy exists it overrides the cmdlet)." + _GUIA_EN,
    ),
    "PS_APAGA_PQ": (
        "`Disable-TlsEccCurve` apaga el grupo `{n}`, que es de ML-KEM: Windows deja de ofrecer el intercambio postcuántico en TLS." + _PC_ES,
        "Quita esa línea para que Windows siga ofreciéndolo, salvo que un cliente falle con el híbrido (anótalo con fecha para revisarlo)." + _GUIA_ES,
        "`Disable-TlsEccCurve` turns off the group `{n}`, which is ML-KEM: Windows stops offering the post-quantum exchange in TLS." + _PC_EN,
        "Remove that line so Windows keeps offering it, unless a client fails with the hybrid (note it with a date to review it)." + _GUIA_EN,
    ),
    "PS_CIFRADO": (
        "`Enable-TlsCipherSuite` activa `{n}`: es un cifrado débil (RC4, DES/3DES, NULL, MD5 o EXPORT), un problema de hoy." + _PC_ES,
        "Quita esa línea (o usa `Disable-TlsCipherSuite` para ese cifrado), prueba y reinicia." + _GUIA_ES,
        "`Enable-TlsCipherSuite` turns on `{n}`: it is a weak cipher (RC4, DES/3DES, NULL, MD5 or EXPORT), a problem today." + _PC_EN,
        "Remove that line (or use `Disable-TlsCipherSuite` for that cipher), test and reboot." + _GUIA_EN,
    ),
    "IIS_BINDING": (
        "Este sitio de IIS usa HTTPS, pero el protocolo TLS y los grupos de intercambio NO se fijan en `applicationHost.config`: los decide Schannel, el TLS de Windows (informativo; por confirmar con la documentación de IIS)." + _PC_ES,
        "Revisa el registro de Schannel y los cmdlets del módulo TLS de ese servidor (`pqc-scan arreglar iis`) y confirma con `pqc-scan red SERVIDOR:443` qué se negocia." + _GUIA_ES,
        "This IIS site uses HTTPS, but the TLS protocol and key-exchange groups are NOT set in `applicationHost.config`: Schannel, Windows' TLS, decides them (informational; to be confirmed against IIS documentation)." + _PC_EN,
        "Review the server's Schannel registry and the TLS module cmdlets (`pqc-scan arreglar iis`) and confirm with `pqc-scan red SERVER:443` what is negotiated." + _GUIA_EN,
    ),
    "FICHA_REG": (
        "Exportación `.reg` de Schannel: protocolos viejos activados (SSL 2.0/3.0 rojo, TLS 1.0/1.1 amarillo), TLS 1.2/1.3 apagados, cifrados débiles (RC4, DES, 3DES, NULL) activados, y la política `EccCurves` sin híbrido ML-KEM (llaves por confirmar).",
        "Apaga lo viejo, deja TLS 1.2/1.3 y agrega `X25519_MLKEM768` al inicio del orden de curvas. Solo guía.",
        "Schannel `.reg` export: old protocols enabled (SSL 2.0/3.0 red, TLS 1.0/1.1 yellow), TLS 1.2/1.3 off, weak ciphers (RC4, DES, 3DES, NULL) enabled, and the `EccCurves` policy without an ML-KEM hybrid (keys to be confirmed).",
        "Turn off the old, keep TLS 1.2/1.3 and add `X25519_MLKEM768` at the start of the curve order. Guidance only.",
    ),
    "FICHA_PS": (
        "PowerShell del módulo TLS: `Enable-TlsEccCurve` con una curva clásica y sin híbrido (informativo), `Disable-TlsEccCurve` de un grupo ML-KEM y `Enable-TlsCipherSuite` de un cifrado débil.",
        "Agrega `Enable-TlsEccCurve -Name \"X25519_MLKEM768\" -Position 0` y quita los cifrados débiles. Solo guía.",
        "TLS module PowerShell: `Enable-TlsEccCurve` with a classical curve and no hybrid (informational), `Disable-TlsEccCurve` of an ML-KEM group and `Enable-TlsCipherSuite` of a weak cipher.",
        "Add `Enable-TlsEccCurve -Name \"X25519_MLKEM768\" -Position 0` and remove the weak ciphers. Guidance only.",
    ),
}

_PROTOS = {"ssl 2.0": ("SSL 2.0", "SSL"), "ssl 3.0": ("SSL 3.0", "SSL"), "tls 1.0": ("TLS 1.0", "VIEJO"),
           "tls 1.1": ("TLS 1.1", "VIEJO"), "tls 1.2": ("TLS 1.2", "NUEVO"), "tls 1.3": ("TLS 1.3", "NUEVO")}
_DEBILES = re.compile(r"^(rc4|rc2|des|triple des|null)\b", re.I)
_HIB = re.compile(r"mlkem|ml_kem|ml-kem", re.I)
_SUITE_DEBIL = re.compile(r"RC4|_DES_|3DES|_NULL_|_MD5\b|EXPORT", re.I)


def _t(clave: str, **fmt) -> dict:
    es, arr_es, en, arr_en = T[clave]
    return {"explicacion_es": es.format(**fmt), "arreglo_es": arr_es.format(**fmt),
            "explicacion_en": en.format(**fmt), "arreglo_en": arr_en.format(**fmt)}


# --------------------------------------------------------------------------- .reg
_CLAVE = re.compile(r"^\[(-?)(.+)\]\s*$")
_VAL = re.compile(r'^"([^"]+)"\s*=\s*(.*)$')


def _dword(v: str) -> Optional[int]:
    m = re.match(r"^dword:([0-9a-fA-F]{8})", v.strip())
    return int(m.group(1), 16) if m else None


def _multi_sz(v: str) -> Optional[list[str]]:
    """Valor `hex(7):...` (REG_MULTI_SZ en UTF-16LE) a lista de cadenas; None si no es de ese tipo."""
    m = re.match(r"^hex\(7\):(.*)$", v.strip())
    if not m:
        return None
    try:
        datos = bytes(int(x, 16) for x in re.findall(r"[0-9a-fA-F]{2}", m.group(1)))
        return [s for s in datos.decode("utf-16-le", errors="replace").split("\x00") if s]
    except ValueError:
        return None


def _reg(crudas: list[str], s: _Salida) -> None:
    clave = ""
    borrar = False
    for i, l in enumerate(crudas, 1):
        t = l.strip()
        if not t or t.startswith(";"):
            continue
        m = _CLAVE.match(t)
        if m:
            borrar, clave = bool(m.group(1)), m.group(2)
            continue
        if borrar or not clave:
            continue
        v = _VAL.match(t)
        if not v:
            continue
        nombre, valor = v.group(1), v.group(2)
        partes = [p for p in clave.replace("/", "\\").split("\\") if p]
        low = [p.lower() for p in partes]
        if "schannel" in low and "protocols" in low:
            k = low.index("protocols")
            if len(partes) > k + 1 and low[k + 1] in _PROTOS and nombre.lower() == "enabled":
                p, tipo = _PROTOS[low[k + 1]]
                lado = partes[k + 2] if len(partes) > k + 2 else "Server y Client"
                n = _dword(valor)
                if n is None:
                    continue
                if tipo in ("SSL", "VIEJO") and n != 0:
                    s.add(i, "PQC-SCH-001", "rojo" if tipo == "SSL" else "amarillo", f"{p} activado", "TLS", "protocol",
                          _t("PROTO_SSL" if tipo == "SSL" else "PROTO_VIEJO", p=p, lado=lado), "reg",
                          protocolo=p, por_confirmar=True)
                elif tipo == "NUEVO" and n == 0:
                    s.add(i, "PQC-SCH-002", "amarillo", f"{p} apagado", "TLS", "protocol",
                          _t("PROTO_NUEVO_OFF", p=p, lado=lado), "reg", protocolo=p, por_confirmar=True)
        elif "schannel" in low and "ciphers" in low and nombre.lower() == "enabled":
            k = low.index("ciphers")
            if len(partes) > k + 1 and _DEBILES.match(partes[k + 1]):
                n = _dword(valor)
                if n is not None and n != 0:
                    s.add(i, "PQC-SCH-003", "amarillo", f"Cifrado débil {partes[k + 1]}", "SIM", "block-cipher",
                          _t("CIFRADO", c=partes[k + 1]), "reg", cifrado=partes[k + 1], por_confirmar=True)
        elif nombre.lower() == "ecccurves" and "cryptography" in low and "ssl" in low:
            lista = _multi_sz(valor)
            if lista is None:
                lista = re.findall(r'[\w\-]+', valor.replace('"', ' ')) if valor.lstrip().startswith('"') else None
            if lista is None:
                continue
            if any(_HIB.search(x) for x in lista):
                s.add(i, "PQC-SCH-005", "verde", "Híbrido ML-KEM en EccCurves", "PQ", "kem",
                      _t("CURVAS_PQ", d="`EccCurves`"), "reg", por_confirmar=True)
            else:
                s.add(i, "PQC-SCH-004", _uso.nivel(_uso.SECRETO), "EccCurves sin híbrido ML-KEM", "TLS", "protocol",
                      _t("CURVAS_SIN_PQ"), "reg", por_confirmar=True)


# --------------------------------------------------------------------------- PowerShell
_PS = re.compile(r"\b(Enable-TlsEccCurve|Disable-TlsEccCurve|Enable-TlsCipherSuite)\b(.*)$", re.I)
_PS_NOMBRE = re.compile(r"""(?:-Name\s+|^\s*)["']?([\w\-.]+)["']?""", re.I)


def _powershell(lineas: list[str], s: _Salida) -> None:
    for i, l in enumerate(lineas, 1):
        m = _PS.search(l)
        if not m:
            continue
        cmd, resto = m.group(1).lower(), m.group(2)
        nom = re.search(r"""-Name\s+["']?([\w\-.]+)["']?""", resto, re.I) or re.match(r"""\s*["']?([\w\-.]+)["']?""", resto)
        n = nom.group(1) if nom else ""
        if cmd == "enable-tlsecccurve":
            if _HIB.search(n):
                s.add(i, "PQC-SCH-010", "verde", "Enable-TlsEccCurve con híbrido ML-KEM", "PQ", "kem",
                      _t("CURVAS_PQ", d="`Enable-TlsEccCurve`"), "powershell", cmdlet="Enable-TlsEccCurve", grupo=n)
            elif n:
                s.add(i, "PQC-SCH-011", "amarillo", "Enable-TlsEccCurve sin híbrido ML-KEM (informativo)", "TLS", "protocol",
                      _t("PS_CURVA_CLASICA", n=n), "powershell", cmdlet="Enable-TlsEccCurve", grupo=n, informativo=True)
        elif cmd == "disable-tlsecccurve":
            if _HIB.search(n):
                s.add(i, "PQC-SCH-012", _uso.nivel(_uso.SECRETO), "Disable-TlsEccCurve apaga un grupo ML-KEM", "TLS", "protocol",
                      _t("PS_APAGA_PQ", n=n), "powershell", cmdlet="Disable-TlsEccCurve", grupo=n, por_confirmar=True)
        elif n and _SUITE_DEBIL.search(n):
            s.add(i, "PQC-SCH-013", "amarillo", f"Enable-TlsCipherSuite débil {n}", "SIM", "block-cipher",
                  _t("PS_CIFRADO", n=n), "powershell", cmdlet="Enable-TlsCipherSuite", cifrado=n, por_confirmar=True)


# --------------------------------------------------------------------------- IIS
def _iis(texto: str, crudas: list[str], s: _Salida) -> None:
    for i, l in enumerate(crudas, 1):
        if re.search(r"<binding\b[^>]*\bprotocol\s*=\s*[\"']https[\"']", l, re.I):
            s.add(i, "PQC-SCH-020", "amarillo", "Sitio IIS con HTTPS: TLS lo decide Schannel (informativo)", "TLS",
                  "protocol", _t("IIS_BINDING"), "iis", por_confirmar=True, informativo=True)
            return  # una vez por archivo


_PISTA = re.compile(r"SCHANNEL|EccCurve|TlsCipherSuite|<binding", re.I)


def revisar(texto: str, rel: str) -> tuple[list[Hallazgo], set[int]]:
    """(hallazgos PQC-WIN-*, líneas que cubren: el motor quita ahí las reglas genéricas de curvas)."""
    n = rel.lower().replace("\\", "/").rsplit("/", 1)[-1]
    if not _PISTA.search(texto):
        return [], set()
    crudas = texto.splitlines()
    s = _Salida(rel, crudas)
    if n.endswith(".reg"):
        _reg(crudas, s)
    elif n.endswith((".ps1", ".psm1")):
        _powershell(limpiar_comentarios(texto, "hash"), s)
    elif n == "applicationhost.config":
        _iis(texto, crudas, s)
    else:
        return [], set()
    hs = [h for h in s.hallazgos if not IGNORAR.search(crudas[(h.linea or 1) - 1])]
    return hs, {h.linea for h in hs if h.linea}
