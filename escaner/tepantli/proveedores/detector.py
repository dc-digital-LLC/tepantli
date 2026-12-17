"""Detecta qué proveedores usa la empresa (tarea 2.2).

Dos fuentes, se pueden juntar:
  1. Una carpeta de código: dominios en código/config/.env.example/terraform,
     paquetes en manifiestos y palabras pista (CFDI, CSD, timbrado…).
  2. Resultados de pqc-scan (JSON): rutas de archivos con hallazgos, objetivos de
     red y emisores/sujetos de certificados.

Todo es local: no se resuelve DNS ni se consulta nada en internet.

Fuerza de cada pista (`por`):
  fuerte  -> "dominio", "paquete", "red", "certificado"
  media   -> "palabra", "ruta"
  débil   -> "mención": el dominio aparece en un comentario, en un URL de
             documentación, en un correo o en un archivo de documentación/licencia.
Un proveedor con solo menciones nunca sale en rojo.
"""
from __future__ import annotations

import re
from pathlib import Path, PurePosixPath
from typing import Iterable, Optional

from ..modelo import Hallazgo, Resultado
from .base import Base, Proveedor

FUERTES = {"dominio", "paquete", "red", "certificado"}
MAX_PISTAS = 50  # por proveedor; el total va en evidencia.pistas_total

# Archivos que se leen al buscar en una carpeta (además de los manifiestos).
EXT_TEXTO = {
    ".py", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".go", ".java", ".kt", ".kts",
    ".scala", ".rb", ".php", ".cs", ".vb", ".swift", ".rs", ".c", ".h", ".cc", ".cpp", ".hpp", ".m",
    ".sh", ".bash", ".zsh", ".ps1", ".sql", ".graphql", ".vue", ".svelte", ".html", ".xml",
    ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".properties", ".env",
    ".tf", ".tfvars", ".hcl", ".gradle", ".md", ".rst", ".txt", ".adoc",
}
NOMBRES_TEXTO = {"dockerfile", "makefile", "procfile", "gemfile", "pipfile", "license", "licence",
                 "notice", "copying", "authors", "changelog"}
# Archivos de documentación: todo lo que se encuentre en ellos es solo "mención".
EXT_DOC = {".md", ".rst", ".txt", ".adoc"}
NOMBRES_DOC = {"license", "licence", "notice", "copying", "authors", "changelog", "readme",
               "third_party_notices", "contributing"}
# Manifiestos y candados de dependencias.
MANIFIESTOS = {
    "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json",
    "pyproject.toml", "pipfile", "pipfile.lock", "poetry.lock", "setup.py", "setup.cfg",
    "go.mod", "go.sum", "pom.xml", "build.gradle", "build.gradle.kts", "gemfile", "gemfile.lock",
    "composer.json", "composer.lock", "cargo.toml", "cargo.lock", "packages.config",
}

_COMENTARIO = re.compile(r"^\s*(#|//|/\*|\*|--|<!--|;|rem\s|')", re.I)
_SUBDOMINIO_DOC = ("docs.", "doc.", "developer.", "developers.", "dev.", "ayuda.", "help.", "support.",
                   "soporte.", "wiki.", "blog.", "www.")
_RUTA_DOC = re.compile(r"/(docs?|documentation|documentacion|ayuda|help|wiki|blog|license|licencia|"
                       r"terms|terminos|privacy|privacidad|faq)\b", re.I)


# ----------------------------------------------------------------- búsquedas

def _patron_palabra(palabra: str) -> re.Pattern:
    """Palabra completa, sin importar mayúsculas; acepta límites camelCase
    (parseCfdi, CsdLoader) y guion bajo/guion como separadores."""
    antes = r"(?:(?<![A-Za-z0-9])|(?<=[a-z])(?=[A-Z]))"
    despues = r"(?:(?![A-Za-z0-9])|(?<=[a-z])(?=[A-Z])|(?<=[A-Za-z])(?=[0-9]))"
    return re.compile(antes + "(?i:" + re.escape(palabra) + ")" + despues)


def _patron_dominio(dominio: str) -> re.Pattern:
    # dominio exacto o subdominio; no parte de otro dominio (notsat.gob.mx ≠ sat.gob.mx)
    return re.compile(r"(?<![A-Za-z0-9\-])((?:[A-Za-z0-9\-]+\.)*" + re.escape(dominio) + r")(?!\.?[A-Za-z0-9\-])",
                      re.I)


def _patron_paquete(paquete: str) -> re.Pattern:
    return re.compile(r"(?<![A-Za-z0-9_.\-/@])" + re.escape(paquete) + r"(?![A-Za-z0-9_\-])", re.I)


class _Patrones:
    def __init__(self, base: Base):
        self.provs = base.proveedores
        self.dom = {p.id: [_patron_dominio(d) for d in p.dominios] for p in base.proveedores}
        self.paq = {p.id: [_patron_paquete(x) for x in p.paquetes] for p in base.proveedores}
        self.pal = {p.id: [_patron_palabra(x) for x in p.palabras] for p in base.proveedores}


def _es_doc(rel: str) -> bool:
    nombre = PurePosixPath(rel).name.lower()
    tronco = nombre.split(".")[0]
    return PurePosixPath(nombre).suffix in EXT_DOC or tronco in NOMBRES_DOC


def _es_manifiesto(rel: str) -> bool:
    n = PurePosixPath(rel).name.lower()
    return n in MANIFIESTOS or (n.startswith("requirements") and n.endswith((".txt", ".in")))


def _se_lee(rel: str) -> bool:
    nombre = PurePosixPath(rel).name.lower()
    if _es_manifiesto(rel) or nombre.startswith(".env") or nombre.endswith(".env.example"):
        return True
    if nombre.split(".")[0] in NOMBRES_TEXTO:
        return True
    return PurePosixPath(nombre).suffix in EXT_TEXTO


def _tipo_dominio(linea: str, m: re.Match, en_doc: bool) -> str:
    """'dominio' si parece uso real; 'mención' si es comentario, documentación o correo."""
    if en_doc or _COMENTARIO.match(linea):
        return "mención"
    ini = m.start(1)
    if ini > 0 and linea[ini - 1] == "@":
        return "mención"  # correo de soporte/contacto
    host = m.group(1).lower()
    if host.startswith(_SUBDOMINIO_DOC[:-1]):  # www. no basta para decir que es documentación
        return "mención"
    resto = linea[m.end(1):].split(None, 1)[0] if linea[m.end(1):].strip() else ""
    if resto.startswith("/") and _RUTA_DOC.search(resto):
        return "mención"
    # comentario al final de la línea: `codigo  # https://docs...` o `x(); // ver sat.gob.mx`
    antes = linea[:ini].replace("://", ":__")
    if re.search(r"(^|\s)#|//|/\*|<!--", antes):
        return "mención"
    return "dominio"


def _rutas_con_palabra(rel: str, pats: list[re.Pattern]) -> bool:
    # se separa por "/" y "." para que "cfdi/csd.ts" cuente CFDI y CSD
    texto = " ".join(re.split(r"[/\\.]", rel))
    return any(p.search(texto) for p in pats)


# ----------------------------------------------------------------- acumulador

class _Acumulador:
    def __init__(self, base: Base):
        self.base = base
        self.pat = _Patrones(base)
        self.pistas: dict[str, list[dict]] = {p.id: [] for p in base.proveedores}
        self._vistas: set[tuple] = set()

    def agregar(self, pid: str, por: str, archivo: Optional[str] = None, linea: Optional[int] = None,
                objetivo: Optional[str] = None) -> None:
        clave = (pid, por, archivo, linea, objetivo)
        if clave in self._vistas:
            return
        self._vistas.add(clave)
        pista: dict = {"por": por}
        if archivo is not None:
            pista["archivo"] = archivo
        if linea is not None:
            pista["linea"] = linea
        if objetivo is not None:
            pista["objetivo"] = objetivo
        self.pistas[pid].append(pista)

    # -- carpeta
    def texto(self, rel: str, texto: str) -> None:
        en_doc = _es_doc(rel)
        manifiesto = _es_manifiesto(rel)
        for p in self.base.proveedores:
            if not en_doc and self.pat.pal[p.id] and _rutas_con_palabra(rel, self.pat.pal[p.id]):
                self.agregar(p.id, "ruta", archivo=rel)
        for n, linea in enumerate(texto.splitlines(), 1):
            if len(linea) > 2000:
                linea = linea[:2000]
            for p in self.base.proveedores:
                for pat in self.pat.dom[p.id]:
                    for m in pat.finditer(linea):
                        self.agregar(p.id, _tipo_dominio(linea, m, en_doc), archivo=rel, linea=n)
                if manifiesto and not _COMENTARIO.match(linea):
                    if any(pat.search(linea) for pat in self.pat.paq[p.id]):
                        self.agregar(p.id, "paquete", archivo=rel, linea=n)
                if any(pat.search(linea) for pat in self.pat.pal[p.id]):
                    self.agregar(p.id, "mención" if en_doc else "palabra", archivo=rel, linea=n)

    # -- resultados de pqc-scan
    def hallazgo(self, h: dict) -> None:
        archivo = h.get("archivo")
        linea = h.get("linea")
        objetivo = h.get("objetivo")
        ev = h.get("evidencia") or {}
        for p in self.base.proveedores:
            if archivo and objetivo != archivo:
                if self.pat.pal[p.id] and not _es_doc(archivo) and _rutas_con_palabra(archivo, self.pat.pal[p.id]):
                    self.agregar(p.id, "ruta", archivo=archivo, linea=linea)
                if any(pat.search(archivo) for pat in self.pat.dom[p.id]):
                    self.agregar(p.id, "ruta", archivo=archivo, linea=linea)
            frag = h.get("fragmento")
            if frag and archivo:
                for pat in self.pat.dom[p.id]:
                    for m in pat.finditer(frag):
                        self.agregar(p.id, _tipo_dominio(frag, m, _es_doc(archivo)), archivo=archivo, linea=linea)
                if any(pat.search(frag) for pat in self.pat.pal[p.id]):
                    self.agregar(p.id, "palabra", archivo=archivo, linea=linea)
            paquete = ev.get("paquete")
            if paquete and any(pat.fullmatch(paquete) or pat.search(paquete) for pat in self.pat.paq[p.id]):
                self.agregar(p.id, "paquete", archivo=archivo, linea=linea)
            if objetivo and objetivo != archivo:
                host = objetivo.rsplit(":", 1)[0] if objetivo.count(":") == 1 else objetivo
                if any(pat.fullmatch(host) for pat in self.pat.dom[p.id]):
                    self.agregar(p.id, "red", objetivo=objetivo)
            for campo in ("sujeto", "emisor"):
                valor = ev.get(campo)
                if not isinstance(valor, str):
                    continue
                if any(pat.search(valor) for pat in self.pat.dom[p.id]) or \
                        any(pat.search(valor) for pat in self.pat.pal[p.id]):
                    self.agregar(p.id, "certificado", archivo=archivo if archivo != objetivo else None,
                                 objetivo=objetivo)


# ----------------------------------------------------------------- ligado a cripto vieja

class _Rojos:
    """Lugares con criptografía vieja (hallazgos rojos que no son de proveedores)."""

    def __init__(self, hallazgos: Iterable[dict]):
        self.archivos: set[str] = set()
        self.carpetas: set[str] = set()
        self.objetivos: set[str] = set()
        for h in hallazgos:
            if h.get("nivel") != "rojo" or h.get("categoria") in ("proveedor", "alerta"):
                continue
            a = h.get("archivo")
            if a and a != h.get("objetivo"):
                self.archivos.add(a)
                carpeta = str(PurePosixPath(a).parent)
                if carpeta not in (".", ""):
                    self.carpetas.add(carpeta)
            elif h.get("objetivo"):
                self.objetivos.add(h["objetivo"])

    def ligado(self, pistas: list[dict]) -> bool:
        for p in pistas:
            if p["por"] == "mención":
                continue  # una mención en un comentario no liga al proveedor con nada
            a = p.get("archivo")
            if a and (a in self.archivos or str(PurePosixPath(a).parent) in self.carpetas):
                return True
            if p.get("objetivo") and p["objetivo"] in self.objetivos:
                return True
        return False


# ----------------------------------------------------------------- hallazgos

_ESTADO_ES = {
    "listo": "ya ofrece criptografía postcuántica",
    "en_camino": "anunció un plan para criptografía postcuántica, pero aún no está listo",
    "sin_plan": "no tiene plan público para criptografía postcuántica",
    "desconocido": "no encontramos información pública sobre su plan postcuántico",
}
_ESTADO_EN = {
    "listo": "already offers post-quantum cryptography",
    "en_camino": "has announced a post-quantum plan, but it is not ready yet",
    "sin_plan": "has no public post-quantum plan",
    "desconocido": "we found no public information about its post-quantum plan",
}


def nivel_de(estado: str, ligado: bool, solo_menciones: bool) -> str:
    """Nivel según datos/LEEME-proveedores.md, con el freno de falsos positivos."""
    if estado == "listo":
        return "verde"
    if estado == "en_camino":
        return "amarillo"
    if not ligado or solo_menciones:
        return "amarillo"
    return "rojo"


def _hallazgo(p: Proveedor, pistas: list[dict], ligado: bool) -> Hallazgo:
    solo_menciones = all(x["por"] == "mención" for x in pistas)
    nivel = nivel_de(p.estado_pq, ligado, solo_menciones)
    orden = {"dominio": 0, "paquete": 0, "red": 0, "certificado": 0, "palabra": 1, "ruta": 2, "mención": 3}
    pistas = sorted(pistas, key=lambda x: (orden.get(x["por"], 9), x.get("archivo") or "",
                                           x.get("linea") or 0, x.get("objetivo") or ""))
    primera = pistas[0]
    resumen = f" {p.resumen_pq.strip()}" if p.resumen_pq.strip() else ""
    exp_es = f"Tu sistema parece usar {p.nombre} ({p.tipo}). Este proveedor {_ESTADO_ES[p.estado_pq]}.{resumen}"
    exp_en = f"Your system appears to use {p.nombre} ({p.tipo}). This provider {_ESTADO_EN[p.estado_pq]}."
    if ligado:
        exp_es += " Hay criptografía vieja en los mismos archivos donde tu sistema se conecta con él."
        exp_en += " There is old cryptography in the same files where your system talks to it."
    if solo_menciones:
        exp_es += " Solo aparece mencionado (comentario o documentación); confirma si de verdad lo usas."
        exp_en += " It is only mentioned (comment or documentation); confirm you actually use it."
    if p.estado_pq == "listo":
        arr_es = f"Activa la opción postcuántica que ya ofrece {p.nombre} y vuelve a escanear."
        arr_en = f"Turn on the post-quantum option {p.nombre} already offers, then scan again."
    elif p.estado_pq == "en_camino":
        arr_es = f"Pregúntale a {p.nombre} la fecha en que tendrá lista la criptografía postcuántica (ML-KEM / ML-DSA)."
        arr_en = f"Ask {p.nombre} for the date its post-quantum cryptography (ML-KEM / ML-DSA) will be ready."
    else:
        arr_es = (f"Pídele a {p.nombre} su plan y fecha para usar criptografía postcuántica (ML-KEM / ML-DSA). "
                  "Mientras, no cambies nada de tu lado que dependa de él sin probarlo antes.")
        arr_en = (f"Ask {p.nombre} for its plan and date to adopt post-quantum cryptography (ML-KEM / ML-DSA). "
                  "Meanwhile, do not change anything on your side that depends on it without testing first.")
    evidencia = {
        "proveedor_id": p.id,
        "tipo": p.tipo,
        "estado_pq": p.estado_pq,
        "pistas": pistas[:MAX_PISTAS],
        "pistas_total": len(pistas),
        "ligado_a_cripto_vieja": ligado,
        "solo_menciones": solo_menciones,
        "fuentes": p.fuentes,
    }
    if p.contacto_publico:
        evidencia["contacto_publico"] = p.contacto_publico
    return Hallazgo(
        regla="PQC-PROV-001", nivel=nivel, categoria="proveedor", algoritmo=p.nombre,
        explicacion_es=exp_es, arreglo_es=arr_es, explicacion_en=exp_en, arreglo_en=arr_en,
        archivo=primera.get("archivo"), linea=primera.get("linea"), objetivo=primera.get("objetivo"),
        evidencia=evidencia,
    )


def detectar(base: Base, carpeta: str | Path | None = None, resultados: Iterable[dict] = (),
             excluir: Iterable[str] = ()) -> Resultado:
    """Detecta proveedores en una carpeta y/o en resultados de pqc-scan.

    Si se da una carpeta y ningún resultado de tipo "codigo", se corre el escáner
    de código en esa carpeta para saber qué archivos tienen criptografía vieja.
    """
    resultados = list(resultados)
    acu = _Acumulador(base)
    todos: list[dict] = []
    for r in resultados:
        for h in r.get("hallazgos", []):
            if h.get("categoria") == "proveedor":
                continue
            todos.append(h)
            acu.hallazgo(h)
    nombres = [str(r.get("objetivo", "")) for r in resultados if r.get("objetivo")]
    if carpeta is not None:
        from ..codigo.escaner import escanear_ruta, iterar_archivos, leer_texto

        raiz = Path(carpeta)
        if not raiz.exists():
            raise FileNotFoundError(f"no existe la ruta: {carpeta}")
        for ruta, rel in iterar_archivos(raiz, excluir):
            if not _se_lee(rel):
                continue
            texto = leer_texto(ruta)
            if texto is not None:
                acu.texto(rel, texto)
        if not any(r.get("tipo") == "codigo" for r in resultados):
            todos += [h.a_dict(incluir_fragmento=True) for h in escanear_ruta(raiz, excluir=excluir)]  # solo en memoria
        nombres.insert(0, str(carpeta))
    rojos = _Rojos(todos)
    hallazgos = [
        _hallazgo(p, acu.pistas[p.id], rojos.ligado(acu.pistas[p.id]))
        for p in base.proveedores if acu.pistas[p.id]
    ]
    orden = {"rojo": 0, "amarillo": 1, "verde": 2}
    hallazgos.sort(key=lambda h: (orden[h.nivel], h.algoritmo.lower()))
    return Resultado(tipo="proveedores", objetivo=" + ".join(nombres) or "(nada)", hallazgos=hallazgos)
