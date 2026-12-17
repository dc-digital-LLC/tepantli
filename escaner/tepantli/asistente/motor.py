"""Motor del asistente: contesta con base SOLO en los escaneos que se le dan.

Cada respuesta trae:
  - texto corto en español sencillo para el dueño,
  - fuentes: de qué hallazgo (regla, archivo:línea u objetivo) sale lo que dice,
  - opcional: un borrador de correo (la app nunca lo envía).

Si algo no está en el escaneo, lo dice ("eso no lo revisé todavía") en vez de inventar.
"""
from __future__ import annotations

import dataclasses
from ..seguro import cargar_json_tope
import datetime as _dt
import json
import pathlib
import re
from collections import Counter, OrderedDict

from ..historial import estado_actual
from .. import seguimiento as SEG
from ..reportes.resumen import _coincide, resumen_dueno
from . import entender as E
from .textos import AVISO, CUANDO, GLOSARIO, SUGERENCIAS, TEXTO_PRECIO

PESO = {"rojo": 3, "amarillo": 1, "verde": 0}
CUANTICAS = ("RSA", "ECC", "DH", "DSA")
NOMBRE_FAMILIA = {"RSA": "RSA", "ECC": "curvas elípticas", "DH": "Diffie-Hellman", "DSA": "DSA",
                  "MD5": "MD5", "SHA1": "SHA-1", "TLS": "TLS", "SSH": "SSH", "PQ": "postcuántica",
                  "OTRO": "otros"}
NOMBRE_TEMA = {
    "codigo": "el código de tu sistema",
    "dependencias": "las librerías que usa tu sistema",
    "servidores": "tus servidores y tu página web (la conexión segura TLS)",
    "ssh": "el acceso SSH a tus servidores",
    "llaves de sitio web": "las llaves del candado de tu sitio web",
}
COMANDO_TEMA = {
    "codigo": "pqc-scan codigo CARPETA-DEL-SISTEMA",
    "dependencias": "pqc-scan codigo CARPETA-DEL-SISTEMA",
    "servidores": "pqc-scan red tu-dominio.mx",
    "ssh": "pqc-scan red --ssh tu-servidor",
    "llaves de sitio web": "pqc-scan red tu-dominio.mx",
}
MESES = ("enero", "febrero", "marzo", "abril", "mayo", "junio", "julio", "agosto", "septiembre",
         "octubre", "noviembre", "diciembre")
FACTURACION = ("cfdi", "csd", "efirma", "e-firma", "fiel", "/sat", "sat/", "factura", "invoice")


# ----------------------------------------------------------------- utilidades

def familia(h: dict) -> str:
    """Familia sencilla del hallazgo: RSA, ECC, DH, DSA, MD5, SHA1, TLS, SSH, PQ u OTRO."""
    ev = str((h.get("evidencia") or {}).get("familia", "")).upper()
    t = f"{h.get('regla', '')} {h.get('algoritmo', '')} {ev}".upper()
    if h.get("nivel") == "verde" or ev == "PQ" or re.search(r"ML-?KEM|ML-?DSA|SLH-?DSA|MLKEM|SNTRUP", t):
        return "PQ"
    if "MD5" in t:
        return "MD5"
    if re.search(r"SHA-?1(?!\d)", t):
        return "SHA1"
    if "RSA" in t:
        return "RSA"
    if re.search(r"ECDSA|ECDH|ECC|\bEC\b|P-?256|P-?384|P-?521|ED25519|ED448|X25519|X448|CURVE|SECP|NISTP", t):
        return "ECC"
    if re.search(r"\bDH\b|DIFFIE|-DH-|DHE", t):
        return "DH"
    if "DSA" in t:
        return "DSA"
    if "SSH" in t or h.get("categoria") == "ssh":
        return "SSH"
    if "TLS" in t or h.get("categoria") == "tls":
        return "TLS"
    return "OTRO"


def roto_hoy(h: dict) -> bool:
    """Roto hoy, sin computadora cuántica (MD5, SHA-1, llaves cortas, TLS viejo)."""
    if h.get("nivel") != "rojo":
        return False
    f = familia(h)
    if f in ("MD5", "SHA1"):
        return True
    tam = (h.get("evidencia") or {}).get("tamano")
    if f == "RSA" and isinstance(tam, int) and tam < 2048:
        return True
    return f == "TLS" and bool(re.search(r"TLS ?1\.[01]\b|SSL", str(h.get("algoritmo", "")).upper()))


def es_prueba(h: dict) -> bool:
    a = (h.get("archivo") or "").lower()
    return bool(a) and bool(re.search(r"(^|/)(tests?|__tests__|spec|fixtures?)(/|$)|\.(test|spec)\.|(^|/)test_", a))


def toca_facturacion(h: dict) -> bool:
    a = (h.get("archivo") or "").lower()
    return any(p in a for p in FACTURACION)


def donde(h: dict) -> str:
    if h.get("archivo"):
        return f"{h['archivo']}:{h['linea']}" if h.get("linea") is not None else h["archivo"]
    return h.get("objetivo") or ""


def fecha_bonita(iso: str) -> str:
    try:
        d = _dt.datetime.fromisoformat(iso)
    except (TypeError, ValueError):
        return str(iso)
    return f"{d.day} de {MESES[d.month - 1]} de {d.year}"


def plural(n: int, uno: str, varios: str) -> str:
    return f"{n} {uno if n == 1 else varios}"


def _por_archivo(hs: list[dict], maximo: int = 3) -> str:
    grupos: "OrderedDict[str, list]" = OrderedDict()
    for h in hs:
        grupos.setdefault(h.get("archivo") or h.get("objetivo") or "?", []).append(h)
    orden = sorted(grupos.items(), key=lambda kv: -len(kv[1]))
    partes = []
    for nombre, lista in orden[:maximo]:
        lineas = [str(h["linea"]) for h in lista if h.get("linea") is not None]
        if lineas:
            partes.append(f"{nombre} (línea{'s' if len(lineas) > 1 else ''} {', '.join(lineas[:6])}"
                          f"{'…' if len(lineas) > 6 else ''})")
        else:
            partes.append(nombre)
    resto = len(orden) - maximo
    if resto > 0:
        partes.append(f"y {plural(resto, 'lugar más', 'lugares más')}")
    return "; ".join(partes)


def _conteo_familias(hs: list[dict]) -> str:
    c = Counter(NOMBRE_FAMILIA[f] if (f := familia(h)) not in ("OTRO", "TLS", "SSH") else str(h.get("algoritmo") or "otros")
                for h in hs)
    return ", ".join(f"{k}: {v}" for k, v in c.most_common())


# ----------------------------------------------------------------- modelo

@dataclasses.dataclass
class Fuente:
    """De dónde sale una afirmación: un hallazgo del JSON o el resumen de un escaneo."""
    escaneo: str                 # "tipo · objetivo · fecha"
    regla: str | None = None
    nivel: str | None = None
    algoritmo: str | None = None
    archivo: str | None = None
    linea: int | None = None
    objetivo: str | None = None

    def texto(self) -> str:
        if self.regla is None:
            return f"resumen del escaneo [{self.escaneo}]"
        d = f"{self.archivo}:{self.linea}" if self.archivo and self.linea is not None else (
            self.archivo or self.objetivo or "")
        return f"{self.regla} ({self.nivel}, {self.algoritmo}) · {d}"

    def a_dict(self) -> dict:
        return {k: v for k, v in dataclasses.asdict(self).items() if v is not None}


@dataclasses.dataclass
class Respuesta:
    pregunta: str
    intencion: str
    texto: str
    fuentes: list[Fuente] = dataclasses.field(default_factory=list)
    borrador: str | None = None
    sugerencias: list[str] = dataclasses.field(default_factory=list)
    semaforo: str | None = None

    def a_dict(self) -> dict:
        d = {"pregunta": self.pregunta, "intencion": self.intencion, "texto": self.texto,
             "fuentes": [f.a_dict() | {"texto": f.texto()} for f in self.fuentes],
             "semaforo": self.semaforo}
        if self.borrador:
            d["borrador"] = self.borrador
        if self.sugerencias:
            d["sugerencias"] = self.sugerencias
        return d

    def como_texto(self, max_fuentes: int = 12) -> str:
        partes = [self.texto]
        if self.borrador:
            partes.append("\n----- BORRADOR (no se ha enviado) -----\n" + self.borrador +
                          "\n----- fin del borrador -----")
        if self.sugerencias:
            partes.append("Puedes preguntarme:\n" + "\n".join(f"  • {s}" for s in self.sugerencias))
        if self.fuentes:
            lineas = [f"  - {f.texto()}" for f in self.fuentes[:max_fuentes]]
            if len(self.fuentes) > max_fuentes:
                lineas.append(f"  - … y {len(self.fuentes) - max_fuentes} más")
            partes.append("De dónde sale:\n" + "\n".join(lineas))
        else:
            partes.append("De dónde sale: no hay hallazgos que citar.")
        return "\n\n".join(partes)


# ----------------------------------------------------------------- asistente

class Asistente:
    def __init__(self, escaneos: list[dict], excepciones: dict | None = None,
                 seguimiento: dict | None = None, hoy: str | None = None):
        self.seguimiento = seguimiento
        self.hoy = hoy or SEG.hoy_iso()
        validos = [e for e in escaneos if isinstance(e, dict) and e.get("herramienta") == "pqc-scan"]
        validos.sort(key=lambda e: str(e.get("fecha", "")))
        self.todos = validos
        self.actuales = estado_actual(validos) if validos else []
        self.excepciones = excepciones or {}
        todos = [(e, h) for e in self.actuales for h in e.get("hallazgos", []) if isinstance(h, dict)]
        # Lo que depende de un proveedor (excepciones) se separa: no cuenta como "por cambiar".
        self.de_proveedor: list[tuple[dict, dict]] = [
            (e, h) for e, h in todos if h.get("nivel") != "verde" and self._exceptuado(h)]
        ids = {id(h) for _, h in self.de_proveedor}
        self.hallazgos: list[tuple[dict, dict]] = [(e, h) for e, h in todos if id(h) not in ids]
        # Mismo resumen (orden, agrupación y tono) que ve el dueño en `pqc-scan resumen`.
        self.resumen = resumen_dueno(self.actuales, self.excepciones) if self.actuales else None

    def _exceptuado(self, h: dict) -> bool:
        return any(_coincide(k, h) for k in self.excepciones)

    @classmethod
    def desde_archivos(cls, rutas, excepciones: dict | None = None, seguimiento: dict | None = None,
                       hoy: str | None = None) -> "Asistente":
        escaneos = []
        for r in rutas:
            d = cargar_json_tope(r)
            if d.get("herramienta") != "pqc-scan":
                raise ValueError(f"{r} no es un resultado de pqc-scan")
            escaneos.append(d)
        return cls(escaneos, excepciones, seguimiento, hoy)

    # --- datos derivados

    def semaforo(self) -> str | None:
        if not self.actuales:
            return None
        niveles = {h.get("nivel") for _, h in self.hallazgos}
        return "rojo" if "rojo" in niveles else "amarillo" if "amarillo" in niveles else "verde"

    def _sel(self, filtro) -> list[tuple[dict, dict]]:
        return [(e, h) for e, h in self.hallazgos if filtro(h)]

    @staticmethod
    def _fuente(e: dict, h: dict | None = None) -> Fuente:
        esc = f"{e.get('tipo', '?')} · {e.get('objetivo', '?')} · {e.get('fecha', '?')}"
        if h is None:
            return Fuente(escaneo=esc)
        return Fuente(escaneo=esc, regla=h.get("regla"), nivel=h.get("nivel"), algoritmo=h.get("algoritmo"),
                      archivo=h.get("archivo"), linea=h.get("linea"), objetivo=h.get("objetivo"))

    def _fuentes(self, pares) -> list[Fuente]:
        return [self._fuente(e, h) for e, h in pares]

    def _fuentes_resumen(self) -> list[Fuente]:
        return [self._fuente(e) for e in self.actuales]

    def temas_cubiertos(self) -> set[str]:
        temas: set[str] = set()
        for e in self.actuales:
            if e.get("tipo") == "codigo":
                temas |= {"codigo", "dependencias"}
            elif e.get("tipo") == "red":
                temas.add("servidores")
                cats = {h.get("categoria") for h in e.get("hallazgos", [])}
                if "ssh" in cats:
                    temas.add("ssh")
                if cats & {"certificado", "tls"}:
                    temas.add("llaves de sitio web")
        return temas

    def cobertura(self) -> str:
        if not self.actuales:
            return "nada todavía"
        partes = []
        for e in self.actuales:
            que = "tu código" if e.get("tipo") == "codigo" else "tus servidores" if e.get("tipo") == "red" else e.get("tipo")
            partes.append(f"{que} ({e.get('objetivo')}, {fecha_bonita(e.get('fecha', ''))})")
        return "; ".join(partes)

    def _no_revisado(self, temas: list[str] | None = None) -> list[str]:
        cubiertos = self.temas_cubiertos()
        temas = temas if temas is not None else ["codigo", "servidores", "ssh"]
        vistos, salida = set(), []
        for t in temas:
            if t not in cubiertos and NOMBRE_TEMA[t] not in vistos:
                vistos.add(NOMBRE_TEMA[t])
                salida.append(t)
        return salida

    def _nota_no_revisado(self, temas: list[str]) -> str:
        if not temas:
            return ""
        que = ", ".join(NOMBRE_TEMA[t] for t in temas)
        cmds = ", ".join(sorted({COMANDO_TEMA[t] for t in temas}))
        return f"Lo que no revisé todavía: {que}. Para revisarlo, tu programador corre: {cmds}."

    @staticmethod
    def _de_pac(h: dict) -> bool:
        """Firmas/cifrado viejo en la parte de facturación (CFDI, CSD, e.firma): depende del PAC y del SAT."""
        return h.get("nivel") == "rojo" and familia(h) in CUANTICAS and toca_facturacion(h)

    # --- respuesta principal

    def responder(self, pregunta: str) -> Respuesta:
        intencion = E.clasificar(pregunta)
        pedidos = E.temas_en(pregunta)
        faltan = self._no_revisado(pedidos) if pedidos else []
        fuera = E.fuera_de_alcance(pregunta)

        if intencion == E.PRECIO:
            return Respuesta(pregunta, E.PRECIO, TEXTO_PRECIO, sugerencias=list(SUGERENCIAS), semaforo=self.semaforo())

        if intencion == E.NO_REVISADO or (fuera and intencion in (E.NO_ENTENDI, E.SEGURO, E.RIESGO)):
            return self._r_no_revisado(pregunta, faltan, fuera)

        metodo = {
            E.SEGURO: self._r_seguro, E.QUE_HACER: self._r_que_hacer, E.RIESGO: self._r_riesgo,
            E.PROVEEDOR: self._r_proveedor, E.SEGUIMIENTO: self._r_seguimiento, E.GLOSARIO: self._r_glosario, E.CUANDO: self._r_cuando,
        }.get(intencion)
        if metodo is None:
            return Respuesta(pregunta, E.NO_ENTENDI,
                             "No entendí la pregunta. Solo sé contestar sobre tu escaneo de criptografía. "
                             "Prueba con alguna de estas:", sugerencias=list(SUGERENCIAS),
                             semaforo=self.semaforo())
        r = metodo(pregunta)
        if faltan and intencion in (E.SEGURO, E.QUE_HACER, E.RIESGO):
            que = ", ".join(NOMBRE_TEMA[t] for t in faltan)
            general = self._nota_no_revisado(self._no_revisado())
            if general:
                r.texto = r.texto.replace(" " + general, "").replace("\n" + general, "")
            r.texto = (f"Eso no lo revisé todavía: {que}. Para revisarlo, tu programador corre: "
                       f"{', '.join(sorted({COMANDO_TEMA[t] for t in faltan}))}. "
                       f"Lo que te digo abajo es solo sobre lo que sí revisé: {self.cobertura()}.\n\n" + r.texto)
        return r

    def _sin_escaneo(self, pregunta: str, intencion: str) -> Respuesta:
        return Respuesta(
            pregunta, intencion,
            "Todavía no tengo ningún escaneo tuyo, así que no te puedo contestar eso sin inventar. "
            "Primero tu programador corre el escaneo (por ejemplo: pqc-scan codigo CARPETA --json "
            "resultado.json) y luego me pasas el resultado.", semaforo=None)

    # --- ¿estoy seguro?

    def _r_seguro(self, pregunta: str) -> Respuesta:
        if not self.actuales:
            return self._sin_escaneo(pregunta, E.SEGURO)
        sem = self.semaforo()
        rojos = self._sel(lambda h: h.get("nivel") == "rojo")
        amar = self._sel(lambda h: h.get("nivel") == "amarillo")
        verdes = self._sel(lambda h: h.get("nivel") == "verde")
        partes = []
        if sem == "rojo":
            hs = [h for _, h in rojos]
            partes.append(f"Todavía no. El semáforo está en ROJO: encontré "
                          f"{plural(len(hs), 'lugar', 'lugares')} con criptografía vieja ({_conteo_familias(hs)}).")
            hoy = [h for h in hs if roto_hoy(h)]
            cuant = [h for h in hs if familia(h) in CUANTICAS and not roto_hoy(h)]
            if hoy:
                partes.append(f"{plural(len(hoy), 'de ellos usa', 'de ellos usan')} algo que ya está roto hoy "
                              f"({_conteo_familias(hoy)}), sin necesidad de computadora cuántica.")
            if cuant:
                partes.append(f"{plural(len(cuant), 'usa', 'usan')} candados ({_conteo_familias(cuant)}) que una "
                              "computadora cuántica podría abrir; lo que se grabe hoy se podría leer después.")
            partes.append("Lo bueno: ya sabes exactamente dónde está y se puede cambiar. "
                          "Pregúntame \"¿qué tengo que hacer?\" para ver por dónde empezar.")
            fuentes = self._fuentes(rojos)
        elif sem == "amarillo":
            hs = [h for _, h in amar]
            partes.append(f"Vas bien, pero todavía no del todo. No encontré nada en rojo, pero hay "
                          f"{plural(len(hs), 'cosa', 'cosas')} en amarillo que conviene planear ({_conteo_familias(hs)}).")
            fuentes = self._fuentes(amar)
        else:
            if verdes:
                partes.append(f"En lo que revisé, vas bien: no encontré criptografía vieja y "
                              f"{plural(len(verdes), 'lugar ya usa', 'lugares ya usan')} criptografía nueva.")
                fuentes = self._fuentes(verdes)
            else:
                partes.append("En lo que revisé, vas bien: no encontré criptografía vieja.")
                fuentes = self._fuentes_resumen()
            partes.append("Ojo: esto no es una promesa de que todo esté protegido; solo hablo de lo que revisé.")
        partes.append(f"Revisé: {self.cobertura()}.")
        if self._nota_proveedor():
            partes.append(self._nota_proveedor())
        nota = self._nota_no_revisado(self._no_revisado())
        if nota:
            partes.append(nota)
        if sem == "verde":
            partes.append(AVISO)
        return Respuesta(pregunta, E.SEGURO, " ".join(partes), fuentes, semaforo=sem)

    # --- ¿qué tengo que hacer?

    def _hallazgos_de(self, problema: dict) -> list[tuple[dict, dict]]:
        return [(e, h) for e, h in self.hallazgos
                if h.get("regla") == problema["regla"] and h.get("nivel") == problema["nivel"]]

    def _nota_proveedor(self) -> str:
        n = len(self.de_proveedor)
        if not n:
            return ""
        return (f"Además, {plural(n, 'lugar depende', 'lugares dependen')} de un proveedor y no se cuenta en el "
                "semáforo; pregúntame \"¿qué le digo a mi proveedor?\".")

    def _r_que_hacer(self, pregunta: str) -> Respuesta:
        if not self.actuales:
            return self._sin_escaneo(pregunta, E.QUE_HACER)
        res = self.resumen
        fuentes: list[Fuente] = []
        pasos = []
        for i, p in enumerate(res["problemas"], 1):
            donde_txt = "; ".join(p["donde"]) + (f" y {p['donde_mas']} más" if p["donde_mas"] else "")
            pasos.append(f"{i}. {p['titulo']}. {p['que_pasa']} Qué hacer: {p['que_hacer']} "
                         f"Lo hace: {p['quien'].lower()} (dificultad: {p['dificultad']})."
                         + (f" Dónde: {donde_txt}." if donde_txt else ""))
            fuentes.extend(self._fuentes(self._hallazgos_de(p)))
        texto_partes = []
        if pasos:
            texto_partes.append("Por dónde empezar, en este orden:\n" + "\n".join(pasos))
            if res["otros"]:
                texto_partes.append(f"Después quedan {plural(len(res['otros']), 'tema más', 'temas más')} de menor "
                                    "prioridad; se ven en el resumen completo (pqc-scan resumen).")
        else:
            texto_partes.append("En lo que revisé no hay nada urgente de su lado. Lo que sigue: volver a escanear "
                                "cada mes o en cada cambio grande, para que no se cuele criptografía vieja.")
            fuentes = self._fuentes(self._sel(lambda h: h.get("nivel") == "verde")) or self._fuentes_resumen()
        if res["proveedor"]:
            lineas = []
            for p in res["proveedor"]:
                titulo = p["titulo"].replace(" (depende de un proveedor)", "")
                lineas.append(f"- {titulo}: {p['motivo']}. {p['que_hacer']}")
            texto_partes.append("Depende de un proveedor (no lo cambia usted solo):\n" + "\n".join(lineas) +
                                "\nPregúntame \"¿qué le digo a mi proveedor?\" y te armo el borrador del correo.")
            fuentes.extend(self._fuentes(self.de_proveedor))
        elif any(self._de_pac(h) for _, h in self.hallazgos):
            texto_partes.append("Ojo: parte de esto toca la facturación (CFDI) y la e.firma, que dependen del SAT y "
                                "de tu PAC; eso no lo puedes cambiar tú solo. Pregúntame \"¿qué le digo a mi "
                                "proveedor?\" y te armo el borrador del correo.")
        if pasos:
            texto_partes.append("Tu programador puede pasarle esta lista a su IA con el conector de pqc-scan y "
                                "luego volver a escanear para comprobar que quedó.")
        nota = self._nota_no_revisado(self._no_revisado())
        if nota:
            texto_partes.append(nota)
        return Respuesta(pregunta, E.QUE_HACER, "\n".join(texto_partes), fuentes, semaforo=self.semaforo())

    # --- ¿cuánto riesgo tengo?

    def _r_riesgo(self, pregunta: str) -> Respuesta:
        if not self.actuales:
            return self._sin_escaneo(pregunta, E.RIESGO)
        sem = self.semaforo()
        rojos = self._sel(lambda h: h.get("nivel") == "rojo")
        amar = self._sel(lambda h: h.get("nivel") == "amarillo")
        puntos = sum(PESO.get(h.get("nivel"), 0) for _, h in self.hallazgos)
        nivel = {"rojo": "ALTO", "amarillo": "MEDIO", "verde": "BAJO (en lo que revisé)"}[sem]
        partes = [f"Tu riesgo es {nivel}. Encontré {len(rojos)} en rojo y {len(amar)} en amarillo: "
                  f"{puntos} puntos de riesgo (cada rojo vale 3 y cada amarillo 1; es el mismo número de "
                  f"la gráfica del panel)."]
        if rojos:
            hs = [h for _, h in rojos]
            reales = [h for h in hs if not es_prueba(h)]
            hoy = [h for h in reales if roto_hoy(h)]
            partes.append(f"De los rojos, {len(reales)} están en tu sistema real y {len(hs) - len(reales)} "
                          f"en archivos de pruebas.")
            if hoy:
                partes.append(f"Lo más delicado: {len(hoy)} ya están rotos hoy ({_conteo_familias(hoy)}); "
                              "no protegen aunque nunca llegue una computadora cuántica.")
            cuant = [h for h in reales if familia(h) in CUANTICAS and not roto_hoy(h)]
            if cuant:
                partes.append(f"Otros {len(cuant)} ({_conteo_familias(cuant)}) funcionan hoy, pero lo que "
                              "protegen podría leerse en el futuro con una computadora cuántica.")
        elif sem == "verde":
            partes.append("Ojo: bajo no quiere decir cero; solo hablo de lo que revisé.")
        tendencia = self._tendencia()
        if tendencia:
            partes.append(tendencia)
        partes.append(f"Revisé: {self.cobertura()}.")
        if self._nota_proveedor():
            partes.append(self._nota_proveedor())
        nota = self._nota_no_revisado(self._no_revisado())
        if nota:
            partes.append(nota)
        fuentes = self._fuentes(rojos + amar) or self._fuentes_resumen()
        return Respuesta(pregunta, E.RIESGO, " ".join(partes), fuentes, semaforo=sem)

    def _tendencia(self) -> str:
        """Compara con el escaneo anterior del mismo objetivo, si lo hay."""
        frases = []
        for actual in self.actuales:
            previos = [e for e in self.todos if e is not actual and e.get("tipo") == actual.get("tipo")
                       and e.get("objetivo") == actual.get("objetivo")]
            if not previos:
                continue
            ant = previos[-1]
            p_ant = sum(PESO.get(h.get("nivel"), 0) for h in ant.get("hallazgos", []))
            p_act = sum(PESO.get(h.get("nivel"), 0) for h in actual.get("hallazgos", []))
            verbo = "bajó" if p_act < p_ant else "subió" if p_act > p_ant else "sigue igual"
            frases.append(f"Comparado con el escaneo del {fecha_bonita(ant.get('fecha', ''))}, el riesgo "
                          f"{verbo} ({p_ant} → {p_act} puntos).")
        return " ".join(frases)

    # --- ¿quién no me ha contestado? / ¿qué proveedor me falta?

    def _r_seguimiento(self, pregunta: str) -> Respuesta:
        provs = SEG.proveedores_de_escaneos(self.actuales)
        fs = SEG.filas(provs, self.seguimiento, self.hoy)
        sug = ["¿Qué le digo a mi proveedor?", "¿Qué tengo que hacer?"]
        if not fs:
            return Respuesta(pregunta, E.SEGUIMIENTO,
                             "Todavía no tengo proveedores que seguir. Tu programador corre "
                             "\"pqc-scan proveedores CARPETA-DEL-SISTEMA\" y guarda el resultado; con eso te armo "
                             "la lista y tú anotas con \"pqc-scan seguimiento\" quién contestó.",
                             sugerencias=sug, semaforo=self.semaforo())
        toks = E.tokens(pregunta)
        falta = any(E.contiene(toks, f) for f in ("falta", "faltan", "pendiente", "pendientes"))
        esperando, sin_mandar = SEG.sin_contestar(fs), SEG.sin_mandar(fs)
        contestaron = [f for f in fs if f["estado_correo"] == "contesto"]
        partes = []
        if falta:
            pend = SEG.pendientes(fs)
            if pend:
                partes.append(f"Te falta saber de {plural(len(pend), 'proveedor', 'proveedores')}:\n"
                              + "\n".join("  • " + SEG.linea(f, self.hoy) for f in pend))
            else:
                partes.append("No te falta ningún proveedor: todos ya contestaron o no llevan correo.")
        else:
            if esperando:
                partes.append("Ya mandaste el correo y todavía no te contestan:\n"
                              + "\n".join("  • " + SEG.linea(f, self.hoy) for f in esperando))
            else:
                partes.append("Ningún proveedor está esperando respuesta tuya ahora mismo.")
            if sin_mandar:
                partes.append(f"Y {plural(len(sin_mandar), 'proveedor sigue', 'proveedores siguen')} con el correo "
                              "sin mandar: " + ", ".join(f["nombre"] for f in sin_mandar) + ".")
        if contestaron:
            partes.append("Ya contestaron: " + ", ".join(f["nombre"] for f in contestaron) + ".")
        recordar = [f for f in fs if f["toca_recordar"]]
        if recordar:
            partes.append("Ya pasó el tiempo sugerido: toca mandarles un recordatorio a "
                          + ", ".join(f["nombre"] for f in recordar) + ".")
        partes.append("Esto sale de lo que tú anotaste; la app no manda ni lee tu correo. Para anotar un cambio: "
                      "pqc-scan seguimiento marcar ID --enviado, o --respuesta \"texto\" --estado listo|en_camino|sin_plan.")
        if not self.seguimiento or not self.seguimiento.get("proveedores"):
            partes.append("Todavía no has anotado nada, así que todos aparecen como borrador.")
        fuentes = [Fuente(escaneo="seguimiento · .pqc/seguimiento.json", regla="SEGUIMIENTO", nivel=f["semaforo"],
                          algoritmo=f["nombre"], archivo=".pqc/seguimiento.json")
                   for f in (SEG.pendientes(fs) if falta else esperando + sin_mandar + contestaron)]
        return Respuesta(pregunta, E.SEGUIMIENTO, "\n\n".join(partes), fuentes, sugerencias=sug,
                         semaforo=self.semaforo())

    # --- ¿qué le digo a mi proveedor?

    def _r_proveedor(self, pregunta: str) -> Respuesta:
        toks = E.tokens(pregunta)
        tipos = [("banco", "tu banco", ("banco",)),
                 ("pac", "tu PAC (facturación)", ("pac", "facturacion", "factura", "facturas", "cfdi", "sat", "efirma")),
                 ("hosting", "tu proveedor de hosting o nube", ("hosting", "nube", "servidor", "aws", "azure")),
                 ("erp", "tu proveedor de sistema administrativo (ERP)", ("erp", "aspel", "contpaqi")),
                 ("correo", "tu proveedor de correo electrónico", ("gmail", "outlook", "proveedor de correo"))]
        clave, quien = None, "tu proveedor"
        for c, nombre, frases in tipos:
            if any(E.contiene(toks, f) for f in frases):
                clave, quien = c, nombre
                break

        if clave == "pac":
            relacionados = [(e, h) for e, h in self.hallazgos if self._de_pac(h)] + [
                (e, h) for e, h in self.de_proveedor if toca_facturacion(h)]
        else:
            relacionados = []
        cuant = self._sel(lambda h: h.get("nivel") == "rojo" and familia(h) in CUANTICAS)

        partes = [f"Te dejo abajo un BORRADOR de correo para {quien}. Es solo un borrador: tú lo revisas, "
                  "lo completas y lo mandas desde tu propio correo. Esta app nunca envía nada."]
        if not self.actuales:
            partes.append("Todavía no tengo tu escaneo, así que el correo es general y no menciona hallazgos.")
            fuentes: list[Fuente] = []
        elif relacionados:
            hs = [h for _, h in relacionados]
            partes.append(f"Por qué preguntarle: en tu escaneo, {plural(len(hs), 'lugar', 'lugares')} de la parte "
                          f"de facturación usan criptografía vieja ({_conteo_familias(hs)}), por ejemplo en "
                          f"{_por_archivo(hs, 2)}. Esa parte depende también de tu PAC y del SAT.")
            fuentes = self._fuentes(relacionados)
        elif cuant:
            hs = [h for _, h in cuant]
            partes.append(f"Por qué preguntarle: en tu propio sistema encontré {plural(len(hs), 'lugar', 'lugares')} "
                          f"con candados que una computadora cuántica podría abrir ({_conteo_familias(hs)}). "
                          "Tus proveedores tienen que hacer el mismo cambio de su lado.")
            fuentes = self._fuentes(cuant)
        else:
            partes.append("En tu escaneo no encontré criptografía vieja; aun así conviene saber el plan de tus "
                          "proveedores, porque eso no lo revisé.")
            fuentes = self._fuentes_resumen()
        partes.append("El correo no incluye detalles de tu sistema: esos se quedan en tu computadora.")

        destinatario = {"banco": "[nombre del banco]", "pac": "[nombre de tu PAC]",
                        "hosting": "[nombre del proveedor de hosting]", "erp": "[nombre del sistema]",
                        "correo": "[nombre del proveedor de correo]"}.get(clave, "[nombre del proveedor]")
        borrador = (
            "BORRADOR — revísalo y mándalo tú. La app no envía correos.\n\n"
            "Para: [correo de contacto]\n"
            "Asunto: Su plan de criptografía postcuántica\n\n"
            f"Hola, equipo de {destinatario}:\n\n"
            "Somos [nombre de tu empresa], clientes suyos. Estamos preparando el cambio a criptografía "
            "postcuántica (los estándares de NIST: ML-KEM, ML-DSA y SLH-DSA) y necesitamos saber cómo "
            "lo harán ustedes en los servicios que nos dan.\n\n"
            "Les pedimos por favor:\n"
            "1. ¿Tienen un plan para pasar a criptografía postcuántica? ¿Nos pueden compartir un resumen?\n"
            "2. ¿En qué fecha estiman tenerlo listo para nosotros?\n"
            "3. ¿Ya ofrecen, o cuándo ofrecerán, conexiones con intercambio híbrido (por ejemplo "
            "X25519MLKEM768)?\n"
            "4. ¿Tendremos que cambiar algo de nuestro lado (llaves, integraciones, firmas)? ¿Con cuánto aviso?\n\n"
            "Les agradeceremos su respuesta por escrito.\n\n"
            "Saludos,\n[tu nombre]\n[tu puesto y teléfono]"
        )
        return Respuesta(pregunta, E.PROVEEDOR, " ".join(partes), fuentes, borrador=borrador,
                         semaforo=self.semaforo())

    # --- glosario

    def _r_glosario(self, pregunta: str) -> Respuesta:
        terms = E.terminos_en(pregunta)
        if not terms:
            return Respuesta(pregunta, E.GLOSARIO,
                             "Esa palabra no está en mi glosario todavía y prefiero no inventar. Las que sí "
                             "te explico: " + ", ".join(GLOSARIO) + ".", semaforo=self.semaforo())
        partes, fuentes = [], []
        for t in terms[:2]:
            definicion, fams = GLOSARIO[t]
            partes.append(f"{t}: {definicion}")
            if not fams:
                continue
            if not self.actuales:
                partes.append("Todavía no tengo tu escaneo para decirte si lo usas.")
                continue
            if "CERT" in fams:
                pares = self._sel(lambda h: h.get("categoria") in ("certificado", "tls"))
            else:
                pares = self._sel(lambda h, fams=fams: familia(h) in fams)
            de_red = {"CERT": "llaves de sitio web", "TLS": "servidores", "SSH": "ssh"}
            falta = [de_red[f] for f in fams if f in de_red and de_red[f] not in self.temas_cubiertos()]
            if not pares and falta:
                partes.append(self._nota_no_revisado(falta).replace("Lo que no revisé todavía",
                                                                    "En tu caso, eso no lo revisé todavía"))
                continue
            if pares:
                hs = [h for _, h in pares]
                partes.append(f"En tu escaneo aparece en {plural(len(hs), 'lugar', 'lugares')}, por ejemplo "
                              f"{_por_archivo(hs, 2)}.")
                fuentes.extend(self._fuentes(pares))
            else:
                partes.append(f"En tu escaneo no apareció ({self.cobertura()}).")
        if not fuentes and self.actuales:
            fuentes = self._fuentes_resumen()
        return Respuesta(pregunta, E.GLOSARIO, "\n".join(partes), fuentes, semaforo=self.semaforo())

    # --- ¿cuándo llega la computadora cuántica?

    def _r_cuando(self, pregunta: str) -> Respuesta:
        partes = [CUANDO]
        fuentes: list[Fuente] = []
        if self.actuales:
            pares = self._sel(lambda h: h.get("nivel") == "rojo" and familia(h) in CUANTICAS)
            if pares:
                hs = [h for _, h in pares]
                partes.append(f"En tu escaneo hay {plural(len(hs), 'lugar', 'lugares')} con candados que entran "
                              f"en ese riesgo ({_conteo_familias(hs)}).")
                fuentes = self._fuentes(pares)
            else:
                partes.append("En lo que revisé no encontré candados de ese tipo.")
                fuentes = self._fuentes_resumen()
        return Respuesta(pregunta, E.CUANDO, " ".join(partes), fuentes, semaforo=self.semaforo())

    # --- eso no lo revisé

    def _r_no_revisado(self, pregunta: str, faltan: list[str], fuera: list[str]) -> Respuesta:
        partes = []
        if fuera:
            partes.append(f"Eso ({', '.join(fuera)}) no lo revisa esta herramienta: pqc-scan solo revisa la "
                          "criptografía (los candados digitales) de tu sistema y tus servidores. Para eso "
                          "necesitas otra revisión.")
        if faltan:
            partes.append("Eso no lo revisé todavía: " + ", ".join(NOMBRE_TEMA[t] for t in faltan) + ". "
                          "Para revisarlo, tu programador corre: "
                          + ", ".join(sorted({COMANDO_TEMA[t] for t in faltan})) + ".")
        if not partes:
            pedidos = E.temas_en(pregunta)
            if pedidos and self.actuales:
                # El tema sí está cubierto: contestamos con el estado de lo revisado.
                return self._r_seguro(pregunta)
            partes.append("Eso no lo revisé todavía, así que no te puedo contestar sin inventar.")
        partes.append(f"Lo que sí revisé: {self.cobertura()}.")
        fuentes = self._fuentes_resumen()
        return Respuesta(pregunta, E.NO_REVISADO, " ".join(partes), fuentes,
                         sugerencias=list(SUGERENCIAS), semaforo=self.semaforo())


# Preguntas frecuentes que se precalculan para el panel HTML.
PREGUNTAS_FRECUENTES = [
    "¿Estoy seguro?",
    "¿Qué tengo que hacer?",
    "¿Cuánto riesgo tengo?",
    "¿Qué le digo a mi proveedor?",
    "¿Qué le digo a mi PAC?",
    "¿Quién no me ha contestado?",
    "¿Qué proveedor me falta?",
    "¿Qué es RSA?",
    "¿Qué es ML-KEM?",
    "¿Qué es MD5?",
    "¿Qué es la computadora cuántica?",
    "¿Cuándo llega la computadora cuántica?",
    "¿Cuánto cuesta?",
    "¿Mis servidores están seguros?",
]
