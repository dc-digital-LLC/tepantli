"""`pqc-scan arreglar recetas [RECETA [ARCHIVO]]` (R27.3): lista, muestra y aplica recetas TOML.

Sin RECETA lista las recetas; con RECETA la muestra; con RECETA y ARCHIVO muestra el diff. Escribir solo pasa por el flujo
que ya existe (`aplicar.py`): diff -> `--copia` -> `--aplicar` (respaldo + registro) -> `--deshacer`. Nada escribe directo.
"""
from __future__ import annotations

import ast
import difflib
from pathlib import Path

from ..estado import crear_carpeta
from . import aplicar as _ap
from . import recetas as _rec


def _t(args, es: str, en: str) -> str:
    return en if getattr(args, "_idioma", "es") == "en" else es


def _idi(args) -> str:
    return getattr(args, "_idioma", "es")


def _avisos_carga(args, carga: _rec.Carga) -> None:
    for es, en in carga.notas:
        print(f"{_t(args, 'Aviso', 'Warning')}: {en if _idi(args) == 'en' else es}")
    for nombre, motivo in carga.rechazadas:
        print(f"{_t(args, 'Receta rechazada', 'Recipe rejected')} {nombre}: {motivo.texto(_idi(args))}")


def _listar(args, carga: _rec.Carga) -> int:
    print(_t(args, "Recetas disponibles (se aplican solo con tu aprobación, primero en copia):",
             "Available recipes (applied only with your approval, first on a copy):"))
    for r in carga.recetas:
        print(f"  {r.id}  [{', '.join(r.extensiones)}]  {r.licencia}  ({r.origen})")
        print(f"      {r.titulo(_idi(args))}")
    if not carga.recetas:
        print(_t(args, "  (ninguna)", "  (none)"))
    _avisos_carga(args, carga)
    print()
    print(_t(args, "Ver una: pqc-scan arreglar recetas ID.  Probar: pqc-scan arreglar recetas ID ARCHIVO [--copia CARPETA].",
             "Show one: pqc-scan arreglar recetas ID.  Try: pqc-scan arreglar recetas ID FILE [--copia FOLDER]."))
    return 0


def _ver(args, r: _rec.Receta) -> int:
    en = _idi(args) == "en"
    print(f"{r.id}: {r.titulo(_idi(args))}")
    print(r.descripcion(_idi(args)))
    print(f"{_t(args, 'Licencia', 'License')}: {r.licencia}   {_t(args, 'Extensiones', 'Extensions')}: {', '.join(r.extensiones)}   "
          f"{_t(args, 'Origen', 'Source')}: {r.origen}")
    if r.es_nota():
        for b in r.buscar:
            print(f"  {_t(args, 'buscar', 'search')}:     {b}")
        print(_t(args, "  Tipo: nota guiada (NO cambia código: solo antepone este comentario, sin tocar llaves):",
                 "  Kind: guided note (changes NO code: it only adds this comment above, never touching keys):"))
        print(f"  {r.comentario} {_rec.MARCA_NOTA} {r.id}: {r.nota(_idi(args))}")
    else:
        for b, x in zip(r.buscar, r.reemplazar):
            print(f"  {_t(args, 'buscar', 'search')}:     {b}")
            print(f"  {_t(args, 'reemplazar', 'replace')}:  {x}")
    if r.excepto_si:
        print(_t(args, "Queda como guía (no cambia nada) si el archivo coincide con:", "Stays as a guide (changes nothing) if the file matches:"))
        for e in r.excepto_si:
            print(f"  {e}")
    if r.aviso_es:
        print(f"{_t(args, 'Aviso', 'Warning')}: {r.aviso(_idi(args))}")
    for n, (a, d) in enumerate(r.ejemplos, 1):
        print(f"{_t(args, 'Ejemplo', 'Example')} {n}:\n--- {_t(args, 'antes', 'before')}\n{a}--- {_t(args, 'después', 'after')}\n{d}", end="" if d.endswith("\n") else "\n")
    print(_t(args, f"Límites: patrón de hasta {_rec.MAX_PATRON} caracteres, archivos de hasta {_rec.MAX_ARCHIVO_BYTES // 1024} KB, "
                   f"líneas de hasta {_rec.MAX_LINEA} caracteres, {_rec.MAX_SEGUNDOS:g} s; solo se aplica línea por línea.",
             f"Limits: pattern up to {_rec.MAX_PATRON} characters, files up to {_rec.MAX_ARCHIVO_BYTES // 1024} KB, "
             f"lines up to {_rec.MAX_LINEA} characters, {_rec.MAX_SEGUNDOS:g} s; applied line by line only."))
    return 0


def _archivo_ok(args, raiz: Path, ruta: Path) -> Path:
    """Dentro de la raíz, sin enlaces simbólicos, archivo normal."""
    if ruta.is_symlink():
        raise ValueError(_t(args, f"{ruta} es un enlace simbólico; no lo sigo", f"{ruta} is a symbolic link; I do not follow it"))
    if not ruta.is_file():
        raise ValueError(_t(args, f"no encuentro el archivo {ruta}", f"I cannot find the file {ruta}"))
    real = ruta.resolve()
    try:
        real.relative_to(raiz.resolve())
    except ValueError:
        raise ValueError(_t(args, f"{ruta} está fuera de la raíz ({raiz}); usa --raiz para cambiarla",
                            f"{ruta} is outside the root ({raiz}); use --raiz to change it"))
    return real


def _diff(args, nombre: str, antes: str, despues: str) -> str:
    actual, nuevo = ("current", "proposed") if _idi(args) == "en" else ("actual", "propuesta")
    return "".join(difflib.unified_diff(antes.splitlines(keepends=True), despues.splitlines(keepends=True),
                                        fromfile=f"{nombre} ({actual})", tofile=f"{nombre} ({nuevo})"))


def _main(args) -> int:
    raiz = Path(args.raiz)
    if args.deshacer:
        if not args.archivo and args.receta:  # `--deshacer ARCHIVO` también vale
            args.archivo, args.receta = args.receta, None
        if not args.archivo:
            raise ValueError(_t(args, "--deshacer necesita el ARCHIVO", "--deshacer needs the FILE"))
        ruta = _archivo_ok(args, raiz, Path(args.archivo))
        respaldo = _ap.deshacer(ruta, args.registro, args.forzar)
        print(_t(args, f"Listo: {args.archivo} volvió a como estaba (respaldo {respaldo.name}).",
                 f"Done: {args.archivo} is back as it was (backup {respaldo.name})."))
        return 0
    carga = _rec.cargar_todas(raiz)
    if not args.receta:
        return _listar(args, carga)
    r = next((x for x in carga.recetas if x.id == args.receta), None)
    if r is None:
        _avisos_carga(args, carga)
        raise ValueError(_t(args, f"no hay una receta válida con el id «{args.receta}» (mira la lista con `pqc-scan arreglar recetas`)",
                            f"there is no valid recipe with id \"{args.receta}\" (see the list with `pqc-scan arreglar recetas`)"))
    if not args.archivo:
        _ver(args, r)
        _avisos_carga(args, carga)
        return 0
    if args.copia and args.aplicar:
        raise ValueError(_t(args, "--copia no toca el original; usa --copia o --aplicar, no los dos",
                            "--copia does not touch the original; use --copia or --aplicar, not both"))
    ruta_arg = Path(args.archivo)
    ruta = _archivo_ok(args, raiz, ruta_arg)
    if ruta.suffix not in r.extensiones:
        raise ValueError(_t(args, f"la receta {r.id} es para {', '.join(r.extensiones)}; {ruta_arg.name} no es de ese tipo",
                            f"recipe {r.id} is for {', '.join(r.extensiones)}; {ruta_arg.name} is not of that type"))
    if ruta.stat().st_size > _rec.MAX_ARCHIVO_BYTES:
        raise ValueError(_t(args, f"{ruta_arg.name} pasa de {_rec.MAX_ARCHIVO_BYTES // 1024} KB; no lo toco",
                            f"{ruta_arg.name} is over {_rec.MAX_ARCHIVO_BYTES // 1024} KB; I do not touch it"))
    datos = ruta.read_bytes()
    try:
        texto = datos.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError(_t(args, f"{ruta_arg.name} no es UTF-8; no lo toco", f"{ruta_arg.name} is not UTF-8; I do not touch it"))
    res = _rec.aplicar_texto(r, texto, _idi(args))
    print(f"{_t(args, 'Receta', 'Recipe')}: {r.id} ({r.licencia})")
    if res.omitidas:
        print(_t(args, f"Aviso: {res.omitidas} línea(s) de más de {_rec.MAX_LINEA} caracteres se saltaron.",
                 f"Warning: {res.omitidas} line(s) over {_rec.MAX_LINEA} characters were skipped."))
    if res.guia:
        print(_t(args, f"Solo guía: {res.guia}. Lee `pqc-scan arreglar recetas {r.id}` y hazlo a mano.",
                 f"Guide only: the file has something the recipe cannot change without breaking it, so nothing was changed. "
                 f"Read `pqc-scan arreglar recetas {r.id}` and do it by hand."))
        return 0
    if res.nuevo == texto:
        print(_t(args, "Nada que cambiar: ya está al día (o no hay nada que esta receta pueda arreglar).",
                 "Nothing to change: it is already up to date (or there is nothing this recipe can fix)."))
        return 0
    lineas = ", ".join(str(n) for n in res.lineas[:20]) + ("…" if len(res.lineas) > 20 else "")
    if r.es_nota():
        cambios = [f"receta {r.id}: {res.sustituciones} nota(s) de guía antes de las líneas {lineas} (el código no cambia)"]
        cambio_en = f"recipe {r.id}: {res.sustituciones} guide note(s) before lines {lineas} (the code does not change)"
    else:
        cambios = [f"receta {r.id}: {res.sustituciones} sustitución(es) en las líneas {lineas}"]
        cambio_en = f"recipe {r.id}: {res.sustituciones} replacement(s) on lines {lineas}"
    print(_t(args, "Cambios propuestos:", "Proposed changes:"))
    print(f"  - {_t(args, cambios[0], cambio_en)}")
    print()
    print(_diff(args, ruta_arg.name, texto, res.nuevo), end="")
    if r.aviso_es:
        print(f"\n{_t(args, 'Aviso', 'Warning')}: {r.aviso(_idi(args))}")
    nuevo = res.nuevo.encode("utf-8")
    tipo = f"receta:{r.id}"
    if args.copia:
        carpeta = Path(args.copia)
        crear_carpeta(carpeta)
        destino = carpeta / ruta.name
        if destino.resolve() == ruta:
            raise ValueError(_t(args, "la carpeta de la copia no puede ser la del original", "the copy folder cannot be the original's"))
        destino.write_bytes(nuevo)
        _ap.registrar_copia(ruta, destino, tipo, cambios, nuevo, args.registro)
        print()
        print(_t(args, f"Copia con el cambio: {destino}  (el original no se tocó)", f"Copy with the change: {destino}  (the original was not touched)"))
        return _probar_copia(args, ruta, texto, res.nuevo)
    if not args.aplicar:
        print()
        print(_t(args, "No cambié nada. Para probar en copia: agrega --copia CARPETA. Para aplicar: --aplicar (guarda respaldo; --deshacer lo revierte).",
                 "I changed nothing. To try on a copy: add --copia FOLDER. To apply: --aplicar (saves a backup; --deshacer reverts it)."))
        return 0
    respaldo = _ap.aplicar(ruta, nuevo, tipo, cambios, args.registro)
    print()
    print(_t(args, f"Aplicado. Respaldo: {respaldo.name}. Registro: {args.registro}", f"Applied. Backup: {respaldo.name}. Log: {args.registro}"))
    print(_t(args, f"Para volver atrás: pqc-scan arreglar recetas {r.id} {args.archivo} --deshacer",
             f"To go back: pqc-scan arreglar recetas {r.id} {args.archivo} --deshacer"))
    print(_t(args, "Corre tus pruebas y vuelve a escanear: `pqc-scan codigo CARPETA`.", "Run your tests and scan again: `pqc-scan codigo FOLDER`."))
    return 0


def _probar_copia(args, ruta: Path, antes: str, despues: str) -> int:
    if ruta.suffix in (".py", ".pyw"):
        try:
            ast.parse(antes)
        except (SyntaxError, ValueError):
            print(_t(args, "Prueba de la copia: el original ya no es Python válido; no se compara.", "Test of the copy: the original is not valid Python already; not compared."))
            return 0
        try:
            ast.parse(despues)
        except (SyntaxError, ValueError):
            print(_t(args, "Prueba de la copia: FALLA, la copia no es Python válido (sintaxis). No la apruebes.",
                     "Test of the copy: FAILS, the copy is not valid Python (syntax). Do not approve it."))
            return 1
        print(_t(args, "Prueba de la copia: la sintaxis de Python es válida (no se ejecutó nada).", "Test of the copy: the Python syntax is valid (nothing was run)."))
    else:
        print(_t(args, "Prueba de la copia: aquí no se compila este lenguaje; compila y corre tus pruebas con la copia.",
                 "Test of the copy: this language is not compiled here; build and run your tests with the copy."))
    return 0


def registrar(asub) -> None:
    p = asub.add_parser("recetas", help="Recetas de arreglo en TOML (buscar/reemplazar con regex o notas guiadas): listar, ver, copia, aplicar y deshacer",
                        description="Sin RECETA lista las recetas (integradas y .pqc/recetas/ de la raíz); con RECETA la muestra; con RECETA y ARCHIVO "
                                    "muestra el diff. Sin --aplicar no cambia nada. Una receta no ejecuta código y se prueba a sí misma con sus ejemplos. "
                                    "Se aplica por el mismo flujo que los demás arreglos: --copia, --aplicar (con respaldo) y --deshacer.")
    p.add_argument("receta", nargs="?", metavar="RECETA", help="id de la receta (sin él, lista todas)")
    p.add_argument("archivo", nargs="?", metavar="ARCHIVO", help="archivo del repo al que se aplica (dentro de la raíz, sin enlaces simbólicos)")
    g = p.add_mutually_exclusive_group()
    g.add_argument("--aplicar", action="store_true", help="escribe el cambio (guarda respaldo y registro)")
    g.add_argument("--deshacer", action="store_true", help="restaura el último respaldo (byte a byte)")
    p.add_argument("--forzar", action="store_true", help="con --deshacer: restaura aunque el archivo haya cambiado")
    p.add_argument("--copia", metavar="CARPETA", help="escribe el cambio en una copia dentro de CARPETA; no toca el original")
    p.add_argument("--raiz", metavar="CARPETA", default=".", help="raíz del repo: de ahí salen .pqc/recetas/ y los archivos (por defecto, la carpeta actual)")
    p.add_argument("--registro", default=_ap.REGISTRO_DEFECTO, help="registro local de arreglos")
    p.set_defaults(ejecutar=_main)
