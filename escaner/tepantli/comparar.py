"""Comparación de dos escaneos: arreglados, cambiaron, siguen y nuevos.

La usan `reverificar` (conector MCP) y `pqc-scan resumen-pr`. Solo trabaja con
el resumen de cada hallazgo (regla, nivel, algoritmo, archivo, línea), nunca con código.
"""
from __future__ import annotations

from collections import Counter

from .modelo import NIVELES


def clave_comparacion(h: dict) -> tuple:
    # Sin la línea: al editar, las líneas se mueven y el hallazgo es "el mismo".
    return (h.get("regla"), h.get("archivo"), h.get("algoritmo"))


def tomar(contador: Counter, h: dict) -> bool:
    k = clave_comparacion(h)
    if contador[k] > 0:
        contador[k] -= 1
        return True
    return False


def emparejar_cambios(arreglados: list[dict], nuevos: list[dict]) -> tuple[list[dict], list[dict], list[dict]]:
    """Junta un hallazgo "arreglado" con uno "nuevo" que es el mismo sitio editado.

    Si al editar cambió el algoritmo (RSA-2048 a RSA-3072) o la regla (política TLS sin
    ML-KEM a con ML-KEM), no son dos hallazgos distintos: es uno que **cambió**.
    Primero se empareja por archivo y regla; lo que sobre, por archivo y línea.
    Devuelve (arreglados que quedan, nuevos que quedan, cambiaron).
    """
    cambiaron: list[dict] = []
    restan_a, restan_n = list(arreglados), list(nuevos)

    def pasada(clave):
        nonlocal restan_a, restan_n
        libres_n = list(restan_n)
        quedan_a = []
        for a in restan_a:
            par = next((n for n in libres_n if clave(a) == clave(n)), None)
            if par is None:
                quedan_a.append(a)
                continue
            libres_n.remove(par)
            cambiaron.append({
                "archivo": par.get("archivo"), "linea": par.get("linea"),
                "antes": {k: a.get(k) for k in ("regla", "nivel", "algoritmo", "linea")},
                "ahora": {k: par.get(k) for k in ("regla", "nivel", "algoritmo", "linea")},
                "mejoro": NIVELES.index(par["nivel"]) < NIVELES.index(a["nivel"]),
            })
        restan_a, restan_n = quedan_a, libres_n

    pasada(lambda h: (h.get("archivo"), h.get("regla")))
    pasada(lambda h: (h.get("archivo"), h.get("linea")))
    return restan_a, restan_n, cambiaron


def comparar(anterior: list[dict], ahora_lista: list[dict]) -> dict:
    """Devuelve {"arreglados", "cambiaron", "siguen", "nuevos"} (listas de dicts)."""
    antes = Counter(clave_comparacion(h) for h in anterior)
    ahora = Counter(clave_comparacion(h) for h in ahora_lista)
    arreglados_c, nuevos_c = antes - ahora, ahora - antes
    arreglados = [h for h in anterior if tomar(arreglados_c, h)]
    nuevos = [h for h in ahora_lista if tomar(nuevos_c, h)]
    ids_nuevos = {id(h) for h in nuevos}
    siguen = [h for h in ahora_lista if id(h) not in ids_nuevos]
    # R35 #9: si el servidor ahora sale «no se pudo confirmar» (gris), lo que antes tenía NO se cuenta como arreglado:
    # que deje de contestar no es que se arregló. Pasa a `sin_confirmar` (y no se puede dar por bueno).
    grises = {h.get("objetivo") for h in ahora_lista
              if h.get("estado") == "no_confirmado" and h.get("objetivo")}
    sin_confirmar = [h for h in arreglados if h.get("objetivo") in grises]
    if sin_confirmar:
        ids = {id(h) for h in sin_confirmar}
        arreglados = [h for h in arreglados if id(h) not in ids]
    # un «no se pudo confirmar» nuevo no es «el mismo sitio editado»: no se empareja con lo arreglado
    nuevos_grises = [h for h in nuevos if h.get("estado") == "no_confirmado"]
    arreglados, nuevos, cambiaron = emparejar_cambios(arreglados, [h for h in nuevos if h.get("estado") != "no_confirmado"])
    nuevos = nuevos + nuevos_grises
    out = {"arreglados": arreglados, "cambiaron": cambiaron, "siguen": siguen, "nuevos": nuevos}
    if sin_confirmar:
        out["sin_confirmar"] = sin_confirmar     # solo aparece cuando hay (los conteos de quien llama no cambian)
    return out
