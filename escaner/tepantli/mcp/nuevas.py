"""R35 (O-061): seis herramientas MCP nuevas, escritas desde cero para Tepantli (ideas de la nota
project docs, punto #11; nada de código ajeno).

Todas corren en la computadora del programador, sin red y sin devolver el texto del código:
  delta_puntaje, certificados_por_vencer, objetos_por_hallazgo, ejemplos_arreglo  -> solo lectura
  paquete_triaje -> solo lectura;  aplicar_triaje -> escribe SOLO `.pqc/mcp/triaje.json` (la IA anota).

Regla del triaje: la IA ANOTA el hallazgo (veredicto y nota), nunca lo oculta ni lo borra: el semáforo y los
conteos no cambian, y `escanear` sigue mostrándolo. Dejar de contarlo solo lo decide el dueño (excepciones).
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
import re
from collections import Counter
from pathlib import Path

from ..estado import crear_carpeta
from ..historial import PESO, riesgo, versionado_en_git
from ..migracion import recetas as _rec
from ..seguro import escribir_atomico, leer_estado_tope, limpio as _limpio

VEREDICTOS = ("confirmado", "probable_falso_positivo", "revisar_a_mano")
MAX_NOTA = 300
MAX_ANOTACIONES_LLAMADA = 100
MAX_ANOTACIONES_ARCHIVO = 5000
MAX_BYTES_TRIAJE = 4 * 1024 * 1024
ARCHIVO_TRIAJE = "triaje.json"
_ID = re.compile(r"t-[0-9a-f]{12}")

AVISO = {
    "es": ("Información para revisar con tu equipo; no es una certificación ni garantía de cumplimiento legal. "
           "Solo se leyó tu computadora: no se usó la red."),
    "en": ("Information to review with your team; it is not a certification or a guarantee of legal compliance. "
           "Only your computer was read: the network was not used."),
}
AVISO_TRIAJE = {
    "es": ("La IA solo ANOTA: el hallazgo no se oculta ni se borra y el semáforo y los conteos no cambian. "
           "Solo el dueño puede decidir dejar de contar algo (archivo de excepciones, con motivo y fecha)."),
    "en": ("The AI only ANNOTATES: the finding is not hidden or deleted and the traffic light and counts do not change. "
           "Only the owner can decide to stop counting something (exceptions file, with reason and date)."),
}


AVISO_ORIGEN = {
    "es": ("Las anotaciones previas pueden venir del repositorio y no de tu IA: `.pqc` no está en `.gitignore`. "
           "No confíes en un veredicto ya anotado: revisa cada hallazgo otra vez."),
    "en": ("The earlier annotations may come from the repository, not from your AI: `.pqc` is not in `.gitignore`. "
           "Do not trust an existing verdict: review every finding again."),
}


def id_hallazgo(h) -> str:
    """Identificador estable de un hallazgo entre llamadas (regla, archivo, línea y algoritmo)."""
    base = f"{h.regla}|{h.archivo or h.objetivo or ''}|{h.linea or 0}|{h.algoritmo}"
    return "t-" + hashlib.sha256(base.encode("utf-8", "surrogateescape")).hexdigest()[:12]


def _idioma(args: dict) -> str:
    v = args.get("idioma", "es")
    if v not in ("es", "en"):
        raise ValueError("'idioma' debe ser 'es' o 'en'")
    return v


def _t(h, idioma: str, es: str, en: str) -> str:
    return (getattr(h, en) if idioma == "en" and getattr(h, en) else getattr(h, es))


# ------------------------------------------------------------------ delta_puntaje
def delta_puntaje(c, args: dict) -> dict:
    """Puntaje de riesgo (rojo=3, amarillo=1, verde=0, el mismo de `pqc-scan historial`) del último escaneo del historial
    contra el anterior, por objetivo. Menos es mejor. No escanea: solo lee el historial guardado."""
    idioma = _idioma(args)
    defecto = ".pqc/historial"
    ruta_h = args.get("historial", defecto)
    objetivo = args.get("objetivo")
    for k, v in (("historial", ruta_h), ("objetivo", objetivo)):
        if v is not None and (not isinstance(v, str) or not v.strip()):
            raise ValueError(f"'{k}' debe ser texto no vacío")
    base = {"hay_delta": False, "pesos": dict(PESO), "unidad": "puntos de riesgo (menos es mejor)" if idioma == "es"
            else "risk points (lower is better)", "objetivos": [], "incluye_codigo": False,
            "se_conecto_a_la_red": False, "escaneo_nuevo": False, "aviso": AVISO[idioma]}
    falta = {"es": "No hay con qué comparar: hacen falta al menos 2 escaneos del mismo objetivo en el historial "
                   "(`pqc-scan historial guardar RESULTADO.json` en tu terminal). Esta herramienta no escanea.",
             "en": "Nothing to compare against: at least 2 scans of the same target are needed in the history "
                   "(`pqc-scan historial guardar RESULT.json` in your terminal). This tool does not scan."}
    if ruta_h == defecto and not os.path.lexists(c.raiz / ".pqc" / "historial"):
        return {**base, "mensaje": falta[idioma], "escaneos_en_historial": 0}
    real, _ = c.resolver(ruta_h)
    if not real.is_dir():
        raise ValueError("'historial' debe ser una carpeta")
    escaneos = c._leer_historial(real)
    if objetivo is not None:
        escaneos = [e for e in escaneos if str(e.get("objetivo")) == objetivo or c._objetivo_visible(e.get("objetivo")) == objetivo]
    grupos: dict[tuple, list[dict]] = {}
    for e in sorted(escaneos, key=lambda d: d.get("fecha", "")):
        grupos.setdefault((e.get("tipo"), e.get("objetivo")), []).append(e)
    salida = []
    for (tipo, obj), g in grupos.items():
        if len(g) < 2:
            continue
        a, b = g[-2], g[-1]
        pa, pb = riesgo(a), riesgo(b)
        ra, rb = a.get("resumen", {}), b.get("resumen", {})
        salida.append({
            "tipo_escaneo": _limpio(tipo, 40), "objetivo": c._objetivo_visible(obj),
            "antes": _limpio(a.get("fecha"), 40), "ahora": _limpio(b.get("fecha"), 40),
            "puntaje_antes": pa, "puntaje_ahora": pb, "delta": pb - pa,
            "tendencia": "igual" if pb == pa else ("mejoro" if pb < pa else "empeoro"),
            "semaforo_antes": _limpio(ra.get("semaforo"), 20), "semaforo_ahora": _limpio(rb.get("semaforo"), 20),
            "rojos": {"antes": int(ra.get("rojo", 0)), "ahora": int(rb.get("rojo", 0))},
            "amarillos": {"antes": int(ra.get("amarillo", 0)), "ahora": int(rb.get("amarillo", 0))}})
        if len(salida) >= 20:
            break
    if not salida:
        return {**base, "mensaje": falta[idioma], "escaneos_en_historial": len(escaneos)}
    return {**base, "hay_delta": True, "escaneos_en_historial": len(escaneos), "objetivos": salida}


# ------------------------------------------------------------------ certificados_por_vencer
def certificados_por_vencer(c, args: dict) -> dict:
    """Certificados de la ruta que vencen en `dias` o menos (los ya vencidos van primero). Escanea la ruta; sin red."""
    idioma = _idioma(args)
    dias = args.get("dias", 30)
    if isinstance(dias, bool) or not isinstance(dias, int) or not 0 <= dias <= 3650:
        raise ValueError("'dias' debe ser un entero entre 0 y 3650")
    real, rel = c.resolver(args.get("ruta", "."))
    filas = []
    revisados = 0
    for h in c._escanear(real, rel):
        d = (h.evidencia or {}).get("dias_restantes")
        if h.categoria != "certificado" or isinstance(d, bool) or not isinstance(d, int):
            continue
        revisados += 1
        if d > dias:
            continue
        ev = h.evidencia
        filas.append({"archivo": h.archivo or "", "linea": h.linea, "regla": h.regla, "algoritmo": h.algoritmo,
                      "vence": _limpio(ev.get("vence"), 40), "dias_restantes": d,
                      "estado": ("vencido" if idioma == "es" else "expired") if d < 0 else
                                ("por vencer" if idioma == "es" else "expiring"),
                      "sujeto": _limpio(ev.get("sujeto"), 200), "posicion": _limpio(ev.get("posicion"), 20)})
    filas.sort(key=lambda f: (f["dias_restantes"], f["archivo"], f["linea"] or 0))
    filas = filas[:200]
    return {"ruta": rel, "dias": dias, "certificados_revisados": revisados, "total": len(filas),
            "vencidos": sum(1 for f in filas if f["dias_restantes"] < 0), "certificados": filas,
            "incluye_codigo": False, "se_conecto_a_la_red": False, "aviso": AVISO[idioma],
            "siguiente_paso": ("Renueva primero los vencidos; después los de menos días. Al renovar, aprovecha para pedir "
                               "la llave y la firma nuevas (ver `plan_arreglo` y `proveedores`)." if idioma == "es" else
                               "Renew the expired ones first, then those with the fewest days left. When renewing, ask for the "
                               "new key and signature too (see `plan_arreglo` and `proveedores`).")}


# ------------------------------------------------------------------ objetos_por_hallazgo
def objetos_por_hallazgo(c, args: dict) -> dict:
    """Sin `regla`: índice (cuántos objetos afecta cada regla). Con `regla`: los objetos (archivo/línea/objetivo) afectados."""
    idioma = _idioma(args)
    regla = args.get("regla")
    if regla is not None and (not isinstance(regla, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,60}", regla)):
        raise ValueError("'regla' debe ser un identificador como PQC-RSA-001")
    real, rel = c.resolver(args.get("ruta", "."))
    hs = c._escanear(real, rel)
    if regla is None:
        cuenta: dict[str, dict] = {}
        for h in hs:
            r = cuenta.setdefault(h.regla, {"regla": h.regla, "nivel": h.nivel, "algoritmo": _limpio(h.algoritmo, 80),
                                            "objetos": 0, "_arch": set()})
            r["objetos"] += 1
            r["_arch"].add(h.archivo or h.objetivo or "")
        reglas = sorted(({**{k: v for k, v in r.items() if k != "_arch"}, "archivos": len(r["_arch"])} for r in cuenta.values()),
                        key=lambda r: ({"rojo": 0, "amarillo": 1, "verde": 2}[r["nivel"]], -r["objetos"], r["regla"]))
        pag, info = c._pagina_lista(reglas, args)
        return {"ruta": rel, "modo": "indice", "reglas": pag, "pagina": info, "incluye_codigo": False,
                "se_conecto_a_la_red": False, "aviso": AVISO[idioma]}
    objetos = [h for h in hs if h.regla == regla]
    objetos.sort(key=lambda h: (h.archivo or h.objetivo or "", h.linea or 0))
    filas = [{"id": id_hallazgo(h), "archivo": h.archivo, "linea": h.linea, "objetivo": _limpio(h.objetivo, 200) if h.objetivo else None,
              "nivel": h.nivel, "algoritmo": _limpio(h.algoritmo, 80), "contexto": h.contexto} for h in objetos]
    filas = [{k: v for k, v in f.items() if v is not None} for f in filas]
    pag, info = c._pagina_lista(filas, args)
    primero = objetos[0] if objetos else None
    return {"ruta": rel, "modo": "objetos", "regla": regla, "total": len(filas),
            "por_archivo": dict(Counter(f.get("archivo") or f.get("objetivo") or "" for f in filas).most_common(20)),
            "objetos": pag, "pagina": info,
            "explicacion": _limpio(_t(primero, idioma, "explicacion_es", "explicacion_en"), 600) if primero else "",
            "arreglo": _limpio(_t(primero, idioma, "arreglo_es", "arreglo_en"), 600) if primero else "",
            "incluye_codigo": False, "se_conecto_a_la_red": False, "aviso": AVISO[idioma]}


# ------------------------------------------------------------------ ejemplos_arreglo
def _norm(t: str) -> str:
    return re.sub(r"[^a-z0-9]", "", t.lower())


def ejemplos_arreglo(c, args: dict) -> dict:
    """Ejemplos «antes y después» de las recetas INTEGRADAS (texto nuestro, no del repo). Se busca por `consulta`
    (id de receta o palabra: sha1, rsa...) o por `regla` (se usa su algoritmo)."""
    idioma = _idioma(args)
    consulta, regla = args.get("consulta"), args.get("regla")
    for k, v in (("consulta", consulta), ("regla", regla)):
        if v is not None and (not isinstance(v, str) or not v.strip() or len(v) > 80):
            raise ValueError(f"'{k}' debe ser texto no vacío de hasta 80 caracteres")
    aguja = consulta
    if regla is not None:
        from . import guias
        ficha = guias.catalogo().get(regla)
        if ficha is None:
            raise ValueError(f"no conozco la regla «{_limpio(regla, 60)}»")
        aguja = aguja or ficha["algoritmo"]
    carga = _rec.Carga()
    _rec._integradas(carga)
    pedazos = [_norm(p) for p in re.split(r"[\s/,()]+", aguja or "") if len(_norm(p)) >= 2]
    sal = []
    for r in carga.recetas:
        pajar = _norm(f"{r.id} {r.titulo_es} {r.titulo_en} {r.descripcion_es}")
        if aguja and not (_norm(aguja) in pajar or (pedazos and any(p in pajar for p in pedazos))):
            continue
        sal.append({"receta": r.id, "titulo": r.titulo(idioma), "descripcion": _limpio(r.descripcion(idioma), 600),
                    "tipo": "nota" if r.es_nota() else "cambio", "extensiones": list(r.extensiones),
                    "ejemplos": [{"antes": a, "despues": d} for a, d in r.ejemplos[:3]],
                    "aviso": _limpio(r.aviso(idioma) or r.nota(idioma), 600), "licencia": r.licencia})
    msg = "" if sal else ("No hay una receta integrada para eso. Usa `sugerir_cambio` o `plan_arreglo` y revisa cada diff." if idioma == "es"
                          else "There is no built-in recipe for that. Use `sugerir_cambio` or `plan_arreglo` and review every diff.")
    return {"consulta": _limpio(aguja, 80) if aguja else None, "regla": regla, "total": len(sal), "recetas": sal[:20],
            "mensaje": msg, "cambia_archivos": False, "incluye_codigo": False, "se_conecto_a_la_red": False,
            "aviso": ("Son ejemplos para que tu IA entienda el cambio; revisa el diff y corre tus pruebas. No cambié nada." if idioma == "es"
                      else "These are examples so your AI understands the change; review the diff and run your tests. Nothing was changed.")}


# ------------------------------------------------------------------ triaje
def _archivo_triaje(c) -> Path:
    return c._carpeta_estado() / ARCHIVO_TRIAJE


def _leer_triaje(c) -> dict:
    """S38-04: sin enlaces en NINGÚN componente (`.pqc`, `.pqc/mcp` o el archivo): antes solo se miraba el archivo final y
    un `.pqc` enlazado del repo hacía leer anotaciones de fuera de la raíz."""
    f = _archivo_triaje(c)
    try:
        if not os.path.lexists(f):
            return {}
        d = json.loads(leer_estado_tope(f, MAX_BYTES_TRIAJE).decode("utf-8"))
    except (OSError, ValueError):
        return {}
    a = d.get("anotaciones") if isinstance(d, dict) else None
    return {k: v for k, v in a.items() if _ID.fullmatch(str(k)) and isinstance(v, dict)} if isinstance(a, dict) else {}


def paquete_triaje(c, args: dict) -> dict:
    """Los hallazgos rojos y amarillos con un id estable, para que la IA los clasifique con `aplicar_triaje`."""
    idioma = _idioma(args)
    real, rel = c.resolver(args.get("ruta", "."))
    hs = c._escanear(real, rel)
    previas = _leer_triaje(c)
    activos = [h for h in hs if h.nivel != "verde"]
    activos.sort(key=lambda h: ({"rojo": 0, "amarillo": 1}[h.nivel], h.archivo or h.objetivo or "", h.linea or 0))
    filas = []
    for h in activos:
        i = id_hallazgo(h)
        f = {"id": i, "regla": h.regla, "nivel": h.nivel, "algoritmo": _limpio(h.algoritmo, 80), "archivo": h.archivo,
             "linea": h.linea, "contexto": h.contexto, "explicacion": _limpio(_t(h, idioma, "explicacion_es", "explicacion_en"), 400)}
        if i in previas:
            p = previas[i]
            f["triaje"] = {"veredicto": _limpio(p.get("veredicto"), 40), "nota": _limpio(p.get("nota"), MAX_NOTA),
                           "fecha": _limpio(p.get("fecha"), 40)}
        filas.append({k: v for k, v in f.items() if v is not None})
    pag, info = c._pagina_lista(filas, args, defecto=50)
    ids = {f["id"] for f in filas}
    extra = {}
    if previas and versionado_en_git(_archivo_triaje(c).parent):
        # S38-04: `.pqc` no está en `.gitignore`: estas anotaciones pudieron venir del repo (no de tu IA).
        extra["aviso_origen"] = AVISO_ORIGEN[idioma]
    return {**extra, "ruta": rel, "idioma": idioma, "veredictos_permitidos": list(VEREDICTOS), "max_nota": MAX_NOTA,
            "conteos": c._conteos(hs), "total_a_revisar": len(filas), "ya_anotados": sum(1 for f in filas if "triaje" in f),
            "anotaciones_huerfanas": sum(1 for k in previas if k not in ids), "hallazgos": pag, "pagina": info,
            "como_anotar": ("Para cada hallazgo que revises llama `aplicar_triaje` con anotaciones=[{id, veredicto, nota}]. "
                            "La nota explica en una frase por qué (sin pegar código ni secretos). Ante la duda usa `revisar_a_mano`."
                            if idioma == "es" else
                            "For each finding you review call `aplicar_triaje` with anotaciones=[{id, veredicto, nota}]. "
                            "The note explains why in one sentence (no pasted code or secrets). When in doubt use `revisar_a_mano`."),
            "reglas_del_triaje": AVISO_TRIAJE[idioma], "incluye_codigo": False, "se_conecto_a_la_red": False}


def aplicar_triaje(c, args: dict) -> dict:
    """Guarda las anotaciones de la IA en `.pqc/mcp/triaje.json`. No cambia hallazgos, conteos ni semáforo."""
    idioma = _idioma(args)
    c._exigir_escritura(True)
    lista = args.get("anotaciones")
    if not isinstance(lista, list) or not lista:
        raise ValueError("'anotaciones' debe ser una lista no vacía de {id, veredicto, nota}")
    if len(lista) > MAX_ANOTACIONES_LLAMADA:
        raise ValueError(f"máximo {MAX_ANOTACIONES_LLAMADA} anotaciones por llamada")
    real, rel = c.resolver(args.get("ruta", "."))
    hs = c._escanear(real, rel)
    por_id = {id_hallazgo(h): h for h in hs}
    previas = _leer_triaje(c)
    ahora = _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")
    guardadas, rechazadas = [], []
    for n, a in enumerate(lista):
        if not isinstance(a, dict):
            rechazadas.append({"posicion": n, "motivo": "no es un objeto"})
            continue
        i, v, nota = a.get("id"), a.get("veredicto"), a.get("nota", "")
        if not isinstance(i, str) or i not in por_id:
            rechazadas.append({"posicion": n, "motivo": "id desconocido (pide `paquete_triaje` otra vez)"})
        elif v not in VEREDICTOS:
            rechazadas.append({"posicion": n, "id": i, "motivo": "veredicto no permitido: usa " + ", ".join(VEREDICTOS)})
        elif not isinstance(nota, str) or len(nota) > MAX_NOTA:
            rechazadas.append({"posicion": n, "id": i, "motivo": f"'nota' debe ser texto de hasta {MAX_NOTA} caracteres"})
        else:
            h = por_id[i]
            previas[i] = {"veredicto": v, "nota": _limpio(nota, MAX_NOTA), "fecha": ahora, "anotado_por": "ia",
                          "regla": h.regla, "archivo": h.archivo, "linea": h.linea}
            guardadas.append(i)
    if len(previas) > MAX_ANOTACIONES_ARCHIVO:
        raise ValueError("el archivo de triaje ya tiene demasiadas anotaciones")
    if guardadas:
        crear_carpeta(c._carpeta_estado())
        escribir_atomico(_archivo_triaje(c), json.dumps({"herramienta": "pqc-scan", "anotaciones": previas},
                                                         ensure_ascii=False, indent=2))
    return {"ruta": rel, "guardadas": len(guardadas), "ids_guardados": guardadas, "rechazadas": rechazadas,
            "archivo": (Path(".pqc") / "mcp" / ARCHIVO_TRIAJE).as_posix() if guardadas else None,
            "conteos": c._conteos(hs), "hallazgos_ocultados": 0, "hallazgos_borrados": 0,
            "reglas_del_triaje": AVISO_TRIAJE[idioma], "incluye_codigo": False, "se_conecto_a_la_red": False}


HERRAMIENTAS = ("delta_puntaje", "certificados_por_vencer", "objetos_por_hallazgo", "ejemplos_arreglo", "paquete_triaje", "aplicar_triaje")
