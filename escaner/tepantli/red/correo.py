"""`pqc-scan dominio EJEMPLO.COM --correo`: el correo del dominio, visto desde afuera.

Pasos (todo con stdlib y la consulta DNS hecha a mano de `dns.py`):
  1. Consulta MX del dominio, TXT de `_mta-sts.DOMINIO` y TXT de `_smtp._tls.DOMINIO` (3 consultas UDP).
  2. Para cada MX (máximo 3, por preferencia) abre el puerto 25, pide STARTTLS (solo EHLO y STARTTLS, nunca
     MAIL/RCPT/AUTH) y reusa el análisis de TLS de `tls.py` (versión y ML-KEM híbrido).
  3. Dice si el dominio publica MTA-STS (RFC 8461) y TLS-RPT (RFC 8460): solo el registro TXT.

No descarga la política MTA-STS (https://mta-sts.DOMINIO/.well-known/mta-sts.txt) ni valida nada: ver
the pending-items list. Solo para dominios propios o con permiso. No manda correo.
"""
from __future__ import annotations

import socket
import ssl
import sys

from ..modelo import Hallazgo
from . import dns, starttls as _st, tls

MAX_MX = 3
PUERTO_SMTP = 25


def _h(regla, nivel, alg, es, arreglo_es, en, arreglo_en, objetivo, ev=None, cat="correo"):
    return Hallazgo(regla=regla, nivel=nivel, categoria=cat, algoritmo=alg, explicacion_es=es, arreglo_es=arreglo_es,
                    explicacion_en=en, arreglo_en=arreglo_en, objetivo=objetivo, evidencia=ev or {})


# ------------------------------------------------------------------ DNS
def _consulta(nombre: str, tipo: int, resolvedor: str, timeout: float, puerto: int) -> dict:
    r = dns.consultar(nombre, tipo, resolvedor, timeout, puerto)
    if r["rcode"] not in (0, 3):
        raise dns.ErrorDNS(f"el resolvedor respondió con código {r['rcode']}")
    if r["tc"] and not r["respuestas"]:
        raise dns.ErrorDNS("respuesta truncada (más grande que UDP)")
    return r


def leer_mx(r: dict) -> list[tuple[int, str]]:
    """[(preferencia, servidor)] ordenado. Un MX nulo (RFC 7505, destino ".") sale como (pref, "")."""
    out = []
    for (tipo, rdata), pos in zip(r["respuestas"], r["pos"]):
        if tipo != dns.TIPO_MX or len(rdata) < 3:
            continue
        pref = int.from_bytes(rdata[:2], "big")
        try:
            nombre, _ = dns._nombre(r["msg"], pos + 2)
        except dns.ErrorDNS:
            continue
        out.append((pref, nombre.rstrip(".").lower()))
    return sorted(out)


def leer_txt(r: dict) -> list[str]:
    """Cada registro TXT como un solo texto (las cadenas de 255 bytes se pegan)."""
    out = []
    for tipo, rdata in r["respuestas"]:
        if tipo != dns.TIPO_TXT:
            continue
        p, partes = 0, []
        while p < len(rdata):
            n = rdata[p]
            partes.append(rdata[p + 1:p + 1 + n].decode("utf-8", "replace"))
            p += 1 + n
        out.append("".join(partes))
    return out


def _registro(txts: list[str], version: str) -> str | None:
    for t in txts:
        if t.strip().lower().replace(" ", "").startswith(f"v={version}".lower()):
            return t.strip()
    return None


# ------------------------------------------------------------------ MX
def revisar_mx(host: str, puerto: int, timeout: float) -> list[Hallazgo]:
    """STARTTLS de un MX + versión TLS + ML-KEM. Sin STARTTLS = rojo; TLS 1.0/1.1 = rojo (como en `red`); TLS 1.2 sin ML-KEM = rojo (intercambio clásico, O-074)."""
    objetivo = f"smtp+starttls://{host}:{puerto}"
    try:
        info = tls.conectar(host, puerto, timeout, "smtp")
    except _st.NoOfreceStartTLS as e:
        return [_h("PQC-CORREO-002", "rojo", "sin STARTTLS",
                   f"El servidor de correo {host} no ofrece STARTTLS ({e}): el correo le llegaría en texto plano.",
                   "Activa STARTTLS con un certificado válido en el servidor de correo (Postfix: `smtpd_tls_security_level = may`; "
                   "Exchange: conector de recepción con TLS) o pídeselo a tu proveedor.",
                   f"The mail server {host} does not offer STARTTLS ({e}): mail would reach it in plain text.",
                   "Enable STARTTLS with a valid certificate on the mail server (Postfix: `smtpd_tls_security_level = may`; "
                   "Exchange: receive connector with TLS) or ask your provider.",
                   objetivo, {"mx": host, "puerto": puerto, "motivo": str(e)})]
    except (OSError, ssl.SSLError) as e:
        return [_h("PQC-CORREO-003", "amarillo", "MX no comprobado",
                   f"No se pudo revisar el servidor de correo {host}:{puerto}: {e}. Muchas redes bloquean el puerto 25 de "
                   "salida; si es tu caso, corre el comando desde un servidor sin ese bloqueo.",
                   "Revisa que el puerto 25 no esté bloqueado en tu red y vuelve a correrlo.",
                   f"Could not check the mail server {host}:{puerto}: {e}. Many networks block outbound port 25; "
                   "if so, run the command from a server without that block.",
                   "Check that outbound port 25 is not blocked in your network and run it again.",
                   objetivo, {"mx": host, "puerto": puerto, "error": str(e)})]
    out = tls.analizar_tls(objetivo, info, lambda: tls.sonda_hibrido(host, puerto, timeout, "smtp"))
    for h in out:
        h.evidencia["mx"] = host
    return out


# ------------------------------------------------------------------ todo junto
def revisar(dominio: str, resolvedor: str | None = None, timeout: float = 4.0, puerto_dns: int = 53,
            puerto_smtp: int = PUERTO_SMTP, permitido=None) -> tuple[list[Hallazgo], dict]:
    """Hallazgos de correo del dominio y un resumen (`mx`, `revisados`, `mta_sts`, `tls_rpt`)."""
    resumen: dict = {"mx": [], "revisados": [], "mta_sts": None, "tls_rpt": None}
    try:
        res = resolvedor or dns.resolvedor_del_sistema()
        r_mx = _consulta(dominio, dns.TIPO_MX, res, timeout, puerto_dns)
        r_sts = _consulta(f"_mta-sts.{dominio}", dns.TIPO_TXT, res, timeout, puerto_dns)
        r_rpt = _consulta(f"_smtp._tls.{dominio}", dns.TIPO_TXT, res, timeout, puerto_dns)
    except dns.ErrorDNS as e:
        return [_h("PQC-CORREO-006", "amarillo", "correo no comprobado",
                   f"No se pudo revisar el correo de {dominio}: {e}.",
                   "Repite con --resolvedor IP de un resolvedor que funcione.",
                   f"Could not check the mail of {dominio}: {e}.", "Retry with --resolvedor IP of a working resolver.",
                   dominio, {"motivo": str(e)})], resumen
    out: list[Hallazgo] = []
    mx = leer_mx(r_mx)
    resumen["mx"] = [h for _p, h in mx]
    reales = [(p, h) for p, h in mx if h]
    if not reales:
        nulo = bool(mx)
        out.append(_h("PQC-CORREO-001", "amarillo", "sin MX",
                      f"{dominio} " + ("declara que no recibe correo (MX nulo)." if nulo else
                                       "no publica registros MX: no se revisó ningún servidor de correo (si no recibe correo, es normal)."),
                      "Si el dominio sí debe recibir correo, publica los registros MX que te dé tu proveedor.",
                      f"{dominio} " + ("declares it receives no mail (null MX)." if nulo else
                                       "publishes no MX records: no mail server was checked (normal if it receives no mail)."),
                      "If the domain should receive mail, publish the MX records your provider gives you.",
                      dominio, {"mx_nulo": nulo}))
    for pref, host in reales[:MAX_MX]:
        if permitido is not None and not permitido(host):      # el MX viene del DNS: sin estar en la lista, no se conecta
            resumen.setdefault("fuera_lista", []).append(host)
            print(f"Aviso: el MX {host} no está en tu lista de permitidos y no se revisó "
                  "(agrégalo al archivo de --permitidos si es tuyo).", file=sys.stderr)
            continue
        resumen["revisados"].append(host)
        out += revisar_mx(host, puerto_smtp, timeout)
    if len(reales) > MAX_MX:
        resumen["omitidos"] = [h for _p, h in reales[MAX_MX:]]
    sts = _registro(leer_txt(r_sts), "STSv1")
    rpt = _registro(leer_txt(r_rpt), "TLSRPTv1")
    resumen["mta_sts"], resumen["tls_rpt"] = bool(sts), bool(rpt)
    if not sts:
        out.append(_h("PQC-CORREO-004", "amarillo", "sin MTA-STS",
                      f"{dominio} no publica MTA-STS (no hay un TXT `v=STSv1` en `_mta-sts.{dominio}`). Es informativo: sin él, "
                      "un atacante en el camino puede quitar el STARTTLS y leer el correo.",
                      "Publica una política MTA-STS (un TXT en `_mta-sts` y un archivo en `https://mta-sts.TUDOMINIO/.well-known/mta-sts.txt`); "
                      "empieza en modo `testing`.",
                      f"{dominio} does not publish MTA-STS (no `v=STSv1` TXT at `_mta-sts.{dominio}`). Informational: without it "
                      "an attacker on the path can strip STARTTLS and read the mail.",
                      "Publish an MTA-STS policy (a TXT at `_mta-sts` and a file at `https://mta-sts.YOURDOMAIN/.well-known/mta-sts.txt`); "
                      "start in `testing` mode.", dominio, {}))
    if not rpt:
        out.append(_h("PQC-CORREO-005", "amarillo", "sin TLS-RPT",
                      f"{dominio} no publica TLS-RPT (no hay un TXT `v=TLSRPTv1` en `_smtp._tls.{dominio}`). Es informativo: no recibirás "
                      "avisos cuando otros servidores no puedan cifrar el correo hacia ti.",
                      "Publica un TXT `v=TLSRPTv1; rua=mailto:...` en `_smtp._tls` con un buzón tuyo.",
                      f"{dominio} does not publish TLS-RPT (no `v=TLSRPTv1` TXT at `_smtp._tls.{dominio}`). Informational: you will get "
                      "no reports when other servers cannot encrypt mail to you.",
                      "Publish a `v=TLSRPTv1; rua=mailto:...` TXT at `_smtp._tls` with a mailbox of yours.", dominio, {}))
    if sts and rpt:
        out.append(_h("PQC-CORREO-007", "verde", "MTA-STS y TLS-RPT",
                      f"{dominio} publica MTA-STS y TLS-RPT (solo se vio el registro TXT; no se descargó ni se validó la política).",
                      "Nada que hacer; revisa que la política de MTA-STS esté en modo `enforce` cuando ya funcione.",
                      f"{dominio} publishes MTA-STS and TLS-RPT (only the TXT record was seen; the policy was not downloaded or validated).",
                      "Nothing to do; move the MTA-STS policy to `enforce` once it works.", dominio,
                      {"mta_sts": sts[:200], "tls_rpt": rpt[:200]}))
    return out, resumen


def resumen_texto(r: dict, hs: list[Hallazgo], en: bool = False) -> list[str]:
    """Líneas sencillas para el dueño."""
    l = []
    if r["mx"]:
        rev = ", ".join(r["revisados"]) or "-"
        l.append(f"Mail servers (MX): {len(r['mx'])}; checked: {rev}." if en else f"Servidores de correo (MX): {len(r['mx'])}; revisados: {rev}.")
    sin = [h.evidencia.get("mx") for h in hs if h.regla == "PQC-CORREO-002"]
    if sin:
        l.append(f"WITHOUT STARTTLS: {', '.join(sin)}." if en else f"SIN STARTTLS: {', '.join(sin)}.")
    sino = lambda v: ("yes" if v else "no") if en else ("sí" if v else "no")  # noqa: E731
    l.append(f"MTA-STS: {sino(r['mta_sts'])}; TLS-RPT: {sino(r['tls_rpt'])}." if r["mta_sts"] is not None else
             ("Mail: could not be checked." if en else "Correo: no se pudo comprobar."))
    return l
