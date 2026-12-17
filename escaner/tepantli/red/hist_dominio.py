"""Historial local de `pqc-scan dominio --historial`.

Guarda, en una carpeta de tu computadora, el resultado de cada dominio (solo de
ese dominio) y lo compara con la revisión anterior. No manda nada a ningún lado.
"""
from __future__ import annotations
from ..estado import crear_carpeta
from ..seguro import cargar_json_tope, escribir_atomico

import datetime as _dt
import json
import re
from pathlib import Path

from ..modelo import NIVELES, Hallazgo, Resultado, semaforo

DEFECTO = ".pqc/dominios/"
ORDEN_TLS = {"SSLv3": 0, "TLSv1": 1, "TLSv1.1": 2, "TLSv1.2": 3, "TLSv1.3": 4}
DIAS_AVISO = 30


def _carpeta_dominio(carpeta: str, objetivo: str) -> Path:
    return Path(carpeta) / re.sub(r"[^A-Za-z0-9._-]", "_", objetivo)


def fuerza_llave(algoritmo: str) -> int:
    """Bits de seguridad aproximados de la llave del certificado (para comparar)."""
    a = algoritmo or ""
    if a.startswith(("ML-DSA", "SLH-DSA", "FN-DSA", "Falcon", "Dilithium")):
        return 300
    m = re.match(r"(RSA|DSA)-(\d+)", a)
    if m:
        bits = int(m.group(2))
        if m.group(1) == "DSA" or bits < 2048:
            return 80
        return 112 if bits < 3072 else 128 if bits < 4096 else 140
    for etiqueta, v in (("P-256", 128), ("P-384", 192), ("P-521", 256), ("Ed25519", 128), ("Ed448", 224)):
        if etiqueta in a:
            return v
    return 100


def firma_de(d: dict) -> dict:
    """Lo que se compara entre dos revisiones, sacado de un resultado en dict."""
    hs = d.get("hallazgos", [])
    version = next((h["evidencia"]["version"] for h in hs
                    if h.get("categoria") == "tls" and h.get("evidencia", {}).get("version")), None)
    llave = next((h["algoritmo"] for h in hs
                  if h.get("categoria") == "certificado" and h.get("evidencia", {}).get("posicion") == "hoja"
                  and h["regla"].startswith("PQC-CERT-") and h["regla"] != "PQC-CERT-HASH-001"), None)
    dias = next((h["evidencia"]["dias_restantes"] for h in hs
                 if h.get("categoria") == "certificado" and h.get("evidencia", {}).get("posicion") == "hoja"
                 and "dias_restantes" in h.get("evidencia", {})), None)
    return {"semaforo": d.get("resumen", {}).get("semaforo", "verde"), "version": version, "llave": llave,
            "mlkem": any(h["regla"] == "PQC-TLS-KEX-001" for h in hs), "dias": dias}


def _alerta(regla, nivel, es, en, arreglo_es, arreglo_en, objetivo, ev=None) -> Hallazgo:
    return Hallazgo(regla=regla, nivel=nivel, categoria="alerta", algoritmo="historial", explicacion_es=es,
                    arreglo_es=arreglo_es, explicacion_en=en, arreglo_en=arreglo_en, objetivo=objetivo,
                    evidencia=ev or {})


def comparar(antes: dict | None, ahora: dict, objetivo: str) -> tuple[str, list[Hallazgo]]:
    """Devuelve (estado, alertas). estado: primera | igual | mejoro | empeoro."""
    alertas: list[Hallazgo] = []
    if ahora["dias"] is not None and ahora["dias"] < DIAS_AVISO:
        d = ahora["dias"]
        if d < 0:
            alertas.append(_alerta("PQC-HIST-VENCE", "rojo", f"El certificado de {objetivo} ya venció hace {-d} día(s).",
                                   f"The certificate for {objetivo} expired {-d} day(s) ago.",
                                   "Renuévalo ya.", "Renew it now.", objetivo, {"dias_restantes": d}))
        else:
            alertas.append(_alerta("PQC-HIST-VENCE", "amarillo", f"El certificado de {objetivo} vence en {d} día(s).",
                                   f"The certificate for {objetivo} expires in {d} day(s).",
                                   "Renuévalo antes de la fecha.", "Renew it before the deadline.", objetivo,
                                   {"dias_restantes": d}))
    if antes is None:
        return "primera", alertas
    peor = False
    if antes["mlkem"] and not ahora["mlkem"]:
        peor = True
        alertas.append(_alerta("PQC-HIST-001", "rojo", f"{objetivo} perdió el ML-KEM híbrido que tenía antes.",
                               f"{objetivo} lost the hybrid ML-KEM it had before.",
                               "Revisa si cambió el servidor, el CDN o OpenSSL y vuelve a activar X25519MLKEM768.",
                               "Check whether the server, CDN or OpenSSL changed and re-enable X25519MLKEM768.", objetivo))
    va, vn = ORDEN_TLS.get(antes["version"] or ""), ORDEN_TLS.get(ahora["version"] or "")
    if va is not None and vn is not None and vn < va:
        peor = True
        alertas.append(_alerta("PQC-HIST-002", "rojo", f"{objetivo} bajó de {antes['version']} a {ahora['version']}.",
                               f"{objetivo} dropped from {antes['version']} to {ahora['version']}.",
                               "Revisa la configuración de TLS: algo la dejó con una versión más vieja.",
                               "Review the TLS configuration: something left it on an older version.", objetivo))
    if antes["llave"] and ahora["llave"] and fuerza_llave(ahora["llave"]) < fuerza_llave(antes["llave"]):
        peor = True
        alertas.append(_alerta("PQC-HIST-003", "rojo",
                               f"La llave del certificado de {objetivo} cambió a una más débil: {antes['llave']} -> {ahora['llave']}.",
                               f"The certificate key of {objetivo} changed to a weaker one: {antes['llave']} -> {ahora['llave']}.",
                               "Reemite el certificado con una llave igual o más fuerte.",
                               "Reissue the certificate with an equal or stronger key.", objetivo))
    sa, sn = NIVELES.index(antes["semaforo"]), NIVELES.index(ahora["semaforo"])
    if sn > sa and not peor:
        peor = True
        alertas.append(_alerta("PQC-HIST-004", "amarillo", f"El semáforo de {objetivo} empeoró: {antes['semaforo']} -> {ahora['semaforo']}.",
                               f"The traffic light for {objetivo} got worse: {antes['semaforo']} -> {ahora['semaforo']}.",
                               "Compara con la revisión anterior.", "Compare with the previous check.", objetivo))
    if peor:
        return "empeoro", alertas
    if sn < sa or (ahora["mlkem"] and not antes["mlkem"]) or \
            (va is not None and vn is not None and vn > va) or \
            (antes["llave"] and ahora["llave"] and fuerza_llave(ahora["llave"]) > fuerza_llave(antes["llave"])):
        return "mejoro", alertas
    return "igual", alertas


def registrar_y_comparar(res: Resultado, objetivo: str, carpeta: str = DEFECTO) -> tuple[str, list[Hallazgo]]:
    """Compara `res` (de un solo dominio) con el último guardado, lo guarda y devuelve (estado, alertas)."""
    d = _carpeta_dominio(carpeta, objetivo)
    previos = sorted(d.glob("*.json")) if d.is_dir() else []
    antes = None
    if previos:
        try:
            antes = firma_de(cargar_json_tope(previos[-1]))
        except (OSError, ValueError, KeyError):
            antes = None
    estado, alertas = comparar(antes, firma_de(res.a_dict()), objetivo)
    crear_carpeta(d)
    nombre = _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ") + ".json"
    escribir_atomico(d / nombre, res.a_json())   # R27.9: sin seguir enlaces
    return estado, alertas
