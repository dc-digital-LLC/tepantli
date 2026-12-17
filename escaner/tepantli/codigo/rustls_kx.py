"""rustls: `kx_groups` sin grupo ML-KEM (PQC-RS-010, rojo «alto» desde O-076). R19.19.

Mira los archivos `.rs` que mencionan rustls y buscan `kx_groups: ...` o `kx_groups = ...` (el campo de
`CryptoProvider`). Si la lista, escrita ahí mismo, solo trae grupos clásicos (X25519, SECP256R1, SECP384R1) y
ningún grupo ML-KEM, avisa. `aws_lc_rs::DEFAULT_KX_GROUPS` ya trae X25519MLKEM768 (desde rustls 0.23.22); la lista
`ring::DEFAULT_KX_GROUPS`/`ALL_KX_GROUPS` no tiene ML-KEM (rustls 0.23.49). Los que traen ML-KEM salen verdes por
las reglas de siempre (`PQC-PQ-001`). Fuentes: project docs (R19.19).

Escrito desde cero para Tepantli.
"""
from __future__ import annotations

from .. import semaforo_uso as _uso   # O-076: grupos sin ML-KEM = intercambio sin PQ = rojo «alto»
import re

from ..modelo import Hallazgo
from .iac import _Salida, limpiar_comentarios
from .reglas import IGNORAR

T = {
    "KX": (
        "Esta configuración de rustls fija los grupos de intercambio de llaves (`kx_groups`) con {v}, sin X25519MLKEM768 ni ningún "
        "grupo ML-KEM: el intercambio de llaves TLS no tiene protección contra computadoras cuánticas (alguien puede guardar hoy el tráfico y abrirlo después).",
        "Pon `X25519MLKEM768` primero en la lista (en el proveedor aws-lc-rs de rustls 0.23.22 o más nueva: `rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768`) "
        "y deja `X25519` y `SECP256R1` de respaldo, o usa `aws_lc_rs::DEFAULT_KX_GROUPS`. El proveedor `ring` no ofrece ML-KEM.",
        "This rustls configuration sets the key exchange groups (`kx_groups`) to {v}, without X25519MLKEM768 or any ML-KEM group: the TLS key exchange "
        "has no protection against quantum computers (someone can record traffic today and open it later).",
        "Put `X25519MLKEM768` first in the list (in rustls 0.23.22 or newer, aws-lc-rs provider: `rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768`) "
        "and keep `X25519` and `SECP256R1` as fallback, or use `aws_lc_rs::DEFAULT_KX_GROUPS`. The `ring` provider has no ML-KEM.",
    ),
}
_INICIO = re.compile(r"\bkx_groups\s*(?::|=)(?!=)")
_CLASICOS = re.compile(r"\b(X25519|SECP256R1|SECP384R1|SECP521R1)\b")


def _sentencia(lineas: list[str], i: int, desde: int) -> tuple[str, int]:
    """(texto de la lista, última línea (índice) que ocupa)."""
    prof, buf = 0, []
    for k in range(i, min(i + 15, len(lineas))):
        tramo = lineas[k][desde:] if k == i else lineas[k]
        for ch in tramo:
            if ch in "([{":
                prof += 1
            elif ch in ")]}":
                prof -= 1
                if prof < 0:
                    return "".join(buf), k
            elif ch in ",;" and prof == 0:
                return "".join(buf), k
            buf.append(ch)
        buf.append("\n")
    return "".join(buf), min(i + 14, len(lineas) - 1)


def revisar(texto: str, rel: str) -> tuple[list[Hallazgo], set[int]]:
    """(hallazgos, líneas de la lista: el motor quita ahí las reglas genéricas de curvas)."""
    if not rel.lower().endswith(".rs") or "rustls" not in texto or "kx_groups" not in texto:
        return [], set()
    lineas = limpiar_comentarios(texto, "c")
    crudas = texto.splitlines()
    s = _Salida(rel, crudas)
    cub: set[int] = set()
    for i, l in enumerate(lineas):
        m = _INICIO.search(l)
        if not m:
            continue
        st, fin = _sentencia(lineas, i, m.end())
        if re.search(r"mlkem", st, re.I):
            continue
        if re.search(r"DEFAULT_KX_GROUPS|ALL_KX_GROUPS", st):
            if not re.search(r"\bring\b", st):
                continue   # sin proveedor a la vista, o aws_lc_rs (que ya trae X25519MLKEM768): no se adivina
            v = "los de `ring`"
        else:
            nombres = sorted(set(_CLASICOS.findall(st)))
            if not nombres:
                continue
            v = " y ".join(f"`{n}`" for n in nombres)
        es, arr_es, en, arr_en = T["KX"]
        v_en = v.replace(" y ", " and ").replace("los de", "the")
        s.add(i + 1, "PQC-RS-010", _uso.nivel(_uso.SECRETO), "Grupos TLS sin ML-KEM", "TLS", "key-agree",
              {"explicacion_es": es.format(v=v), "arreglo_es": arr_es, "explicacion_en": en.format(v=v_en), "arreglo_en": arr_en},
              "rustls", directiva="kx_groups")
        cub.update(range(i + 1, fin + 2))
    return [h for h in s.hallazgos if not IGNORAR.search(crudas[(h.linea or 1) - 1])], cub
