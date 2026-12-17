"""«Servidores y llaves vistos sin conectarse» para el resumen del dueño (R23.9).

Reconoce los hallazgos de `pqc-scan red --desde` (known_hosts, ssh_config, kubeconfig; el inventario de Ansible
solo da la lista de servidores y no genera hallazgos) y arma unas pocas líneas con conteos: cuántos servidores,
cuántos con llave vieja y qué hacer. Solo cuenta: nunca muestra llaves, tokens ni código. Sin red, solo stdlib.
Si no hay esos hallazgos devuelve None y el resumen queda exactamente igual que antes.
"""
from __future__ import annotations

import re

from . import textos as _tx

_ORIGEN_KUBE = re.compile(r"^kubeconfig:(?:cluster|user)/(.+?)/(?:CA|cert-cliente)$")


def _clase(h: dict) -> str | None:
    """'kh' (known_hosts), 'kube', 'ssh' (ssh_config) o None si el hallazgo no viene de `red --desde`."""
    ev = h.get("evidencia") or {}
    if not isinstance(ev, dict):
        ev = {}
    if ev.get("formato") == "known_hosts":
        return "kh"
    if str(ev.get("origen", "")).startswith("kubeconfig:"):
        return "kube"
    if ev.get("formato") == "ssh" and h.get("objetivo") and h.get("archivo"):
        return "ssh"
    return None


def calcular(hallazgos: list[dict]) -> dict | None:
    kh_total = kh_viejas = 0
    clusters: dict[str, bool] = {}
    ajustes = 0
    sitios: list[str] = []
    for h in hallazgos:
        c = _clase(h)
        if c is None:
            continue
        nivel = h.get("nivel")
        sitio = h.get("archivo") or h.get("objetivo") or ""
        if sitio and sitio not in sitios:
            sitios.append(sitio)
        if c == "kh":
            n = (h.get("evidencia") or {}).get("lineas")
            n = n if isinstance(n, int) and n > 0 else 1
            kh_total += n
            if nivel in ("rojo", "amarillo"):
                kh_viejas += n
        elif c == "kube":
            m = _ORIGEN_KUBE.match(str(h["evidencia"].get("origen", "")))
            nombre = m.group(1) if m else str(h["evidencia"].get("origen"))
            clusters[nombre] = clusters.get(nombre, False) or nivel in ("rojo", "amarillo")
        elif nivel in ("rojo", "amarillo"):
            ajustes += 1
    servidores = kh_total + len(clusters)
    if not servidores and not ajustes and not sitios:
        return None
    return {"servidores": servidores, "con_llave_vieja": kh_viejas + sum(clusters.values()),
            "ajustes_viejos": ajustes, "donde": sitios[:3]}


def titulo(idioma: str = "es") -> str:
    return _tx.DESDE["en" if idioma == "en" else "es"]["titulo"]


def lineas(d: dict | None, idioma: str = "es") -> list[str]:
    if not d:
        return []
    L = _tx.DESDE["en" if idioma == "en" else "es"]
    n = d["servidores"]
    uno, varios = L["servidor"]
    out = []
    if n:
        out.append(L["servidores"].format(n=uno if n == 1 else varios.format(n=n)))
        out.append(L["viejas"].format(n=d["con_llave_vieja"]) if d["con_llave_vieja"] else L["sin_viejas"])
    if d["ajustes_viejos"]:
        out.append(L["ajustes"].format(n=d["ajustes_viejos"]))
    out.append(L["hacer"] if d["con_llave_vieja"] or d["ajustes_viejos"] else L["nada"])
    return out
