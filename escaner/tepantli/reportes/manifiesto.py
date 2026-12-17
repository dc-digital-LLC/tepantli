"""`MANIFIESTO.sha256`: la huella de cada archivo de una carpeta de reportes, para detectar cambios (R10.6).

- Formato compatible con `sha256sum -c MANIFIESTO.sha256` (hash, dos espacios, ruta con `/`, orden estable).
- La primera línea es un comentario: solo detecta cambios, no es una firma ni una certificación ni una garantía, y no prueba quién lo hizo (quien tenga la carpeta puede cambiar archivos y manifiesto; para probar origen hace falta una firma).
- `pqc-scan verificar-manifiesto CARPETA` dice qué quedó sin cambios, qué cambió, qué falta y qué sobra
  (salida 0 si todo coincide, 1 si no, 2 si no hay manifiesto).
- `escribir_zip` empaqueta la carpeta con su manifiesto en un .zip reproducible (orden estable, fechas fijas) y
  `verificar-manifiesto` también acepta ese .zip. El .zip nunca se manda solo: lo manda la persona, si quiere.
Todo es local y solo biblioteca estándar; nunca manda nada.
"""
from __future__ import annotations

from ..seguro import escribir_atomico, leer_sin_enlaces, verificar_salida

import hashlib
import os
import pathlib
import re
import zipfile

NOMBRE = "MANIFIESTO.sha256"
FIRMA = "MANIFIESTO.firma.json"   # R35 (O-058): firma opcional del manifiesto (reportes/firma.py); el manifiesto no la incluye
AVISO = ("# Huellas SHA-256 de los archivos de esta carpeta. Sirve solo para detectar si algo cambió "
         "(sha256sum -c MANIFIESTO.sha256); no es una firma ni una certificación ni una garantía, y no prueba quién lo hizo (quien tenga la carpeta puede cambiar archivos y manifiesto; para probar origen hace falta una firma).")


TOPE_MANIFIESTO = 4 << 20          # S52-09: el manifiesto es una lista de huellas; 4 MB sobran
TOPE_ZIP_DESCOMPRIMIDO = 1 << 30   # S52-09: suma de lo que se leería de un .zip (1 GB); más es una bomba o no es un reporte


def _demasiado(que: str, tope: int):
    mb = tope >> 20
    return ValueError(f"{que} pesa más de {mb} MB: no lo leo (tope de seguridad). / {que} is larger than {mb} MB: I do not read it (safety limit).")


def _huella(ruta: pathlib.Path) -> str:
    h = hashlib.sha256()
    with open(ruta, "rb") as f:
        for bloque in iter(lambda: f.read(1 << 20), b""):
            h.update(bloque)
    return h.hexdigest()


def archivos(carpeta) -> list[str]:
    """Rutas relativas (con `/`) de todos los archivos de la carpeta, menos el manifiesto (y su firma) de la propia carpeta, en orden estable."""
    base = pathlib.Path(carpeta)
    out = []
    for r, dirs, fs in os.walk(base):
        dirs.sort()
        for f in fs:
            p = pathlib.Path(r) / f
            rel = p.relative_to(base).as_posix()
            if rel not in (NOMBRE, FIRMA) and p.is_file() and not p.is_symlink():
                out.append(rel)
    return sorted(out, key=lambda s: s.encode("utf-8"))


def _escapar(ruta: str) -> tuple[str, str]:
    """Como sha256sum: si el nombre tiene \\ o salto de línea, la línea empieza con \\ y se escapa."""
    if "\\" in ruta or "\n" in ruta:
        return "\\", ruta.replace("\\", "\\\\").replace("\n", "\\n")
    return "", ruta


def _desescapar(ruta: str) -> str:
    sal, i = [], 0
    while i < len(ruta):
        if ruta[i] == "\\" and i + 1 < len(ruta):
            sal.append("\n" if ruta[i + 1] == "n" else ruta[i + 1])
            i += 2
        else:
            sal.append(ruta[i])
            i += 1
    return "".join(sal)


def escribir(carpeta) -> pathlib.Path:
    base = pathlib.Path(carpeta)
    lineas = [AVISO]
    for rel in archivos(base):
        pre, nombre = _escapar(rel)
        lineas.append(f"{pre}{_huella(base / rel)}  {nombre}")
    verificar_salida(base)   # R27.10 (V-2)
    destino = base / NOMBRE
    escribir_atomico(destino, "\n".join(lineas) + "\n", 0o644)
    return destino


def leer(carpeta) -> dict[str, str]:
    """{ruta: huella} del manifiesto de la carpeta. Lanza FileNotFoundError si no hay."""
    ruta = pathlib.Path(carpeta) / NOMBRE
    if not ruta.is_file():
        raise FileNotFoundError(f"No hay {NOMBRE} en {carpeta}. Se crea al generar la carpeta con `pqc-scan app` o `reporte-eua`.")
    datos = leer_sin_enlaces(ruta, TOPE_MANIFIESTO + 1)   # S52-09: sin seguir enlaces y con tope
    if len(datos) > TOPE_MANIFIESTO:
        raise _demasiado(NOMBRE, TOPE_MANIFIESTO)
    return _analizar(datos.decode("utf-8"))


def _analizar(texto: str) -> dict[str, str]:
    out = {}
    for linea in texto.splitlines():
        if not linea.strip() or linea.startswith("#"):
            continue
        escapada = linea.startswith("\\")
        cuerpo = linea[1:] if escapada else linea
        huella, _, nombre = cuerpo.partition("  ")
        if len(huella) != 64 or not nombre:
            raise ValueError(f"Línea no válida en {NOMBRE}: «{linea[:60]}»")
        out[_desescapar(nombre) if escapada else nombre] = huella
    return out


def verificar(carpeta) -> dict[str, list[str]]:
    """Compara la carpeta con su manifiesto: sin_cambios, cambiados, faltan (en el manifiesto, no en la carpeta), sobran."""
    base = pathlib.Path(carpeta)
    if base.is_file():
        return _verificar_zip(base)
    esperado = leer(base)
    reales = set(archivos(base))
    r = {"sin_cambios": [], "cambiados": [], "faltan": [], "sobran": sorted(reales - set(esperado))}
    for rel, huella in sorted(esperado.items()):
        p = base / rel
        if rel not in reales:
            r["faltan"].append(rel)
        elif _huella(p) == huella:
            r["sin_cambios"].append(rel)
        else:
            r["cambiados"].append(rel)
    return r


# --------------------------------------------------------------------------- .zip
FECHA_ZIP = (1980, 1, 1, 0, 0, 0)          # fija: el mismo contenido da siempre el mismo .zip
EXT_CODIGO = {".py", ".js", ".mjs", ".ts", ".tsx", ".jsx", ".java", ".kt", ".go", ".rs", ".c", ".h", ".cpp", ".hpp",
              ".cs", ".php", ".rb", ".swift", ".scala", ".sh", ".ps1", ".bat", ".pl", ".lua", ".sql", ".ipynb",
              ".pem", ".key", ".p12", ".pfx", ".jks", ".crt", ".cer", ".der"}
PARTES_PROHIBIDAS = {".pqc", "historial", ".git"}
_CRUDO = re.compile(r'"herramienta"\s*:\s*"pqc-scan"')
_FRAGMENTO = re.compile(r'"fragmento"\s*:')


def problemas_empaque(carpeta) -> list[str]:
    """Lo que NO debe ir en un .zip para mandar: historial crudo, `.pqc/`, archivos de código/llaves y resultados crudos."""
    base = pathlib.Path(carpeta)
    malos = []
    for rel in archivos(base):
        partes = rel.lower().split("/")
        if set(partes[:-1]) & PARTES_PROHIBIDAS or partes[-1] in PARTES_PROHIBIDAS:
            malos.append(f"{rel}: carpeta interna o historial")
            continue
        if os.path.splitext(partes[-1])[1] in EXT_CODIGO:
            malos.append(f"{rel}: archivo de código o de llaves")
            continue
        if partes[-1].endswith(".json"):
            t = (base / rel).read_text(encoding="utf-8", errors="replace")
            if _CRUDO.search(t) or _FRAGMENTO.search(t):
                malos.append(f"{rel}: resultado crudo del escáner")
    return malos


def escribir_zip(carpeta, destino) -> pathlib.Path:
    """Escribe `destino` (.zip) con la carpeta completa y su MANIFIESTO. Reproducible byte a byte. No manda nada."""
    base = pathlib.Path(carpeta)
    if not (base / NOMBRE).is_file():
        raise FileNotFoundError(f"No hay {NOMBRE} en {carpeta}.")
    malos = problemas_empaque(base)
    if malos:
        raise ValueError("No se empaqueta: " + "; ".join(malos))
    destino = pathlib.Path(os.path.abspath(destino))   # V-2z: NO resolve(): no se sigue un enlace (se perdería la marca `.pqc`)
    real_destino = pathlib.Path(os.path.realpath(destino.parent)) / destino.name   # solo para la comprobación "dentro de la carpeta"
    if base.resolve() in real_destino.parents:
        raise ValueError("El .zip no puede quedar dentro de la carpeta que empaqueta.")
    destino.parent.mkdir(parents=True, exist_ok=True)
    nombres = [NOMBRE] + ([FIRMA] if (base / FIRMA).is_file() else []) + archivos(base)
    import io
    buf = io.BytesIO()   # R27.10: sin `.tmp` de nombre fijo; se escribe con escribir_atomico (temporal al azar, O_EXCL|O_NOFOLLOW)
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as z:
        for rel in nombres:
            info = zipfile.ZipInfo(rel, FECHA_ZIP)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            z.writestr(info, (base / rel).read_bytes(), zipfile.ZIP_DEFLATED, 6)
    escribir_atomico(destino, buf.getvalue(), 0o644)
    return destino


def _nombre_seguro(n: str) -> bool:
    return bool(n) and not n.startswith(("/", "\\")) and ".." not in n.split("/") and ":" not in n.split("/")[0]


def _verificar_zip(ruta: pathlib.Path) -> dict[str, list[str]]:
    if not zipfile.is_zipfile(ruta):
        raise FileNotFoundError(f"{ruta} no es una carpeta ni un .zip válido.")
    with zipfile.ZipFile(ruta) as z:
        infos = [i for i in z.infolist() if not i.is_dir()]
        nombres = [i.filename for i in infos]
        if len(set(nombres)) != len(nombres):
            raise ValueError("El .zip repite nombres de archivo.")
        for n in nombres:
            if not _nombre_seguro(n):
                raise ValueError(f"El .zip trae una ruta no segura: «{n[:60]}»")
        if NOMBRE not in nombres:
            raise FileNotFoundError(f"No hay {NOMBRE} dentro de {ruta}.")
        if sum(i.file_size for i in infos) > TOPE_ZIP_DESCOMPRIMIDO:
            raise _demasiado("El .zip descomprimido / The unzipped .zip", TOPE_ZIP_DESCOMPRIMIDO)
        if next(i for i in infos if i.filename == NOMBRE).file_size > TOPE_MANIFIESTO:
            raise _demasiado(NOMBRE, TOPE_MANIFIESTO)
        esperado = _analizar(z.read(NOMBRE).decode("utf-8"))
        reales = {}
        for i in infos:
            if i.filename not in (NOMBRE, FIRMA):
                h = hashlib.sha256()
                with z.open(i) as f:
                    for bloque in iter(lambda: f.read(1 << 20), b""):
                        h.update(bloque)
                reales[i.filename] = h.hexdigest()
    r = {"sin_cambios": [], "cambiados": [], "faltan": [], "sobran": sorted(set(reales) - set(esperado))}
    for rel, huella in sorted(esperado.items()):
        if rel not in reales:
            r["faltan"].append(rel)
        elif reales[rel] == huella:
            r["sin_cambios"].append(rel)
        else:
            r["cambiados"].append(rel)
    return r


HUELLA_TXT = {
    "es": "Huella del manifiesto: sha256:{h} — compárala con la que te mandó quien hizo el reporte, por otro medio.",
    "en": "Manifest fingerprint: sha256:{h} — compare it with the one the report's author gave you, through another channel.",
}


def huella_manifiesto(ruta) -> str | None:
    """sha256 (hex) del propio MANIFIESTO.sha256, en la carpeta o dentro del .zip. None si no se puede leer. Solo lectura."""
    p = pathlib.Path(ruta)
    try:
        if p.is_dir():
            d = leer_sin_enlaces(p / NOMBRE, TOPE_MANIFIESTO + 1)   # S52-09: sin enlaces y con tope
            return None if len(d) > TOPE_MANIFIESTO else hashlib.sha256(d).hexdigest()
        if p.is_file() and zipfile.is_zipfile(p):
            with zipfile.ZipFile(p) as z:
                if z.getinfo(NOMBRE).file_size > TOPE_MANIFIESTO:
                    return None
                return hashlib.sha256(z.read(NOMBRE)).hexdigest()
    except (OSError, KeyError, zipfile.BadZipFile):
        return None
    return None


def ejecutar(args) -> int:
    r = verificar(args.carpeta)
    ok = not (r["cambiados"] or r["faltan"] or r["sobran"])
    print(f"Sin cambios: {len(r['sin_cambios'])} archivo(s).")
    for clave, rotulo in (("cambiados", "Cambiados"), ("faltan", "Faltan"), ("sobran", "Sobran (no están en el manifiesto)")):
        print(f"{rotulo}: {len(r[clave])}")
        for x in r[clave]:
            print(f"  - {x}")
    print("Todo coincide con el manifiesto." if ok else "La carpeta no coincide con el manifiesto.")
    print("Esto solo detecta cambios: no es una firma ni una certificación, y no prueba quién lo hizo (quien tenga la carpeta puede cambiar archivos y manifiesto; para probar origen hace falta una firma).")
    idioma = getattr(args, "_idioma", "es")
    h = huella_manifiesto(args.carpeta)
    if h:
        print(HUELLA_TXT.get(idioma, HUELLA_TXT["es"]).format(h=h))
    return 0 if ok else 1


def registrar(sub) -> None:
    p = sub.add_parser("verificar-manifiesto", help="Comprueba que una carpeta de reportes no cambió (MANIFIESTO.sha256; sin cambios, cambiados, faltan, sobran)")
    p.add_argument("carpeta", help="carpeta generada por `pqc-scan app` o `reporte-eua`, o el .zip de `pqc-scan app --zip`")
    p.set_defaults(ejecutar=ejecutar)
