"""Lanzador de la app de escritorio de Tepantli para Windows (O-045, prototipo; diseño en project docs).
Desktop app launcher for Windows (O-045, prototype).

Va dentro del zip que arma `escaner/hacer_zip_windows.py`, junto al Python embebido oficial. Lo llaman los `.bat`:
- `Tepantli.bat` (con una carpeta arrastrada encima): revisa la carpeta (solo lee el código), guarda el resultado en
  `<carpeta>/.pqc/` y abre el panel (`pqc-scan app`, archivos HTML locales, sin servidor).
- `Tepantli-aprobar.bat` (con la carpeta arrastrada encima): abre la pantalla para aprobar arreglos
  (`pqc-scan app --aprobar`) en una dirección 127.a.b.c al azar, con el navegador predeterminado.

Reglas (condición del REVISOR, project docs, y project docs):
- Sin red: no importa módulos de red. El único servidor es `tepantli.app.servidor.Pantalla` (solo 127.0.0.0/8).
- El token de un solo uso de la pantalla de aprobar NUNCA se escribe en archivos, bitácoras ni en la salida: solo se le
  pasa al navegador predeterminado con `os.startfile(url)`, igual que hacer clic en el enlace de la terminal.
- Sin actualizaciones, sin estadísticas, sin URLs de internet.
- No sigue enlaces simbólicos: la carpeta arrastrada debe ser una carpeta real.
"""
from __future__ import annotations

import argparse
import contextlib
import io
import locale
import os
import sys
import traceback
import types
from pathlib import Path

GUIA = {"es": "LEEME.txt", "en": "README.txt"}
ERROR = "ultimo-error.txt"
BAT = {"revisar": "Tepantli.bat", "aprobar": "Tepantli-aprobar.bat"}
VARIABLE_LINEA = "TEPANTLI_LINEA"
LOAD_LIBRARY_SEARCH_DEFAULT_DIRS = 0x1000   # por confirmar (ver endurecer_dlls)
CONOCIDAS = "carpetas-revisadas.txt"       # S52-E7: carpetas que ya reviso esta máquina (dentro de Tepantli/, no de la revisada)


class VariasCarpetas(ValueError):
    pass


def carpeta_de_linea(linea: str | None, modo: str) -> str | None:
    """S52-E1: saca la carpeta arrastrada de la línea cruda de cmd.exe (`%cmdcmdline%`), sin que cmd.exe la interprete.

    El Explorador llama `cmd.exe /c ""<unidad>...\\Tepantli.bat" <unidad>ruta\\sin&espacios"` (comillas solo si hay espacios).
    Se busca el nombre del .bat y se toma lo que sigue: una ruta entre comillas o, sin comillas, hasta el primer espacio.
    Devuelve None si la línea no es de un arrastre (p. ej. el .bat se abrió con doble clic o desde una consola).
    Más de un elemento arrastrado: VariasCarpetas (no se adivina cuál).
    """
    if not linea:
        return None
    nombre = BAT[modo].lower()
    i = linea.lower().find(nombre)
    if i < 0:
        return None
    resto = linea[i + len(nombre):]
    if resto.startswith('"'):
        resto = resto[1:]
    resto = resto.strip()
    if resto.endswith('"') and resto.count('"') % 2 == 1:   # la comilla que cierra el `/c "..."`
        resto = resto[:-1].rstrip()
    if not resto:
        return None
    if resto.startswith('"'):
        fin = resto.find('"', 1)
        if fin < 0:
            raise ValueError("línea de cmd.exe mal formada / malformed cmd.exe line")
        carpeta, sobra = resto[1:fin], resto[fin + 1:]
    else:
        partes = resto.split(None, 1)
        carpeta, sobra = partes[0], (partes[1] if len(partes) > 1 else "")
    if sobra.strip():
        raise VariasCarpetas("varias")
    return carpeta or None


def endurecer_dlls() -> bool:
    """S52-E2: solo en Windows, quita la carpeta actual de la búsqueda de DLL y deja solo las carpetas por defecto.
    Windows-only: drops the current directory from the DLL search path. Devuelve True si lo aplicó.
    `SetDllDirectoryW("")` y `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS = 0x1000)`: valores y
    comportamiento POR CONFIRMAR en Microsoft Learn (learn.microsoft.com no abre desde esta sesión: Falta acceso) y en una
    Windows real. En Linux/macOS no hace nada."""
    if sys.platform != "win32":
        return False
    try:
        import ctypes
        kernel = ctypes.windll.kernel32
        kernel.SetDllDirectoryW("")
        kernel.SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS)
    except (AttributeError, OSError, ImportError):
        return False
    return True


def carpeta_app() -> Path:
    """Carpeta del zip descomprimido: .../Tepantli (este archivo está en Tepantli/python/paquetes/)."""
    return Path(__file__).resolve().parents[2]


def idioma_sistema() -> str:
    nombre = (locale.getlocale()[0] or "").lower()
    return "en" if nombre.startswith(("en", "english")) else "es"


def _t(idi: str, es: str, en: str) -> str:
    return en if idi == "en" else es


def abrir_predeterminado(destino: str) -> None:
    """Abre un archivo local o la URL 127.a.b.c con el programa predeterminado de Windows (ShellExecute)."""
    inicio = getattr(os, "startfile", None)
    if inicio is None:   # solo Windows; en las pruebas se pasa otra función
        raise OSError("os.startfile solo existe en Windows / os.startfile only exists on Windows")
    inicio(destino)


def es_enlace(p: Path) -> bool:
    """S52-E6: enlace simbólico O unión de directorio de Windows (junction). `is_symlink()` no ve las uniones."""
    try:
        if p.is_symlink():
            return True
        isj = getattr(os.path, "isjunction", None)       # Python 3.12+
        if isj is not None:
            return bool(isj(p))
        # Respaldo (3.10/3.11): atributo "reparse point" de Windows (FILE_ATTRIBUTE_REPARSE_POINT = 0x400)
        attrs = getattr(os.lstat(p), "st_file_attributes", 0)
        return bool(attrs & 0x400)
    except OSError:
        return True      # si no se puede comprobar, se rechaza (más seguro)


def carpeta_valida(texto: str | None, idi: str) -> Path:
    if not texto:
        raise ValueError(_t(idi, "Arrastra la carpeta que quieres revisar sobre Tepantli.bat.",
                            "Drag the folder you want to check onto Tepantli.bat."))
    p = Path(texto)
    if es_enlace(p) or not p.is_dir():
        raise ValueError(_t(idi, "Eso no es una carpeta (o es un acceso directo/enlace). Arrastra una carpeta real.",
                            "That is not a folder (or it is a shortcut/link). Drag a real folder."))
    return p.resolve()


def _conocidas() -> Path:
    return carpeta_app() / CONOCIDAS


def _ya_revisada(carpeta: Path) -> bool:
    try:
        return str(carpeta) in _conocidas().read_text(encoding="utf-8").splitlines()
    except OSError:
        return False


def _recordar(carpeta: Path) -> None:
    try:
        with _conocidas().open("a", encoding="utf-8") as f:
            f.write(str(carpeta) + "\n")
    except OSError:
        pass


def historial_ajeno(carpeta: Path) -> bool:
    """S52-E7: ¿hay un historial en `.pqc/historial` que esta máquina no generó con este lanzador (carpeta que nunca revisó
    aquí)? Se mira ANTES de escribir. Is there a history in the folder this machine did not create?"""
    h = carpeta / ".pqc" / "historial"
    try:
        hay = h.is_dir() and not h.is_symlink() and any(h.glob("*.json"))
    except OSError:
        return True
    return hay and not _ya_revisada(carpeta)


def revisar(carpeta: Path, idi: str, abrir=abrir_predeterminado) -> int:
    """Revisa la carpeta (solo lee), guarda el resultado en .pqc/ y abre el panel local (archivo, sin servidor).
    S52-E2: NO cambia el directorio de trabajo a la carpeta revisada; todas las rutas van absolutas."""
    from tepantli.cli import main as pqc
    from tepantli.seguro import preparar_carpeta
    pq = carpeta / ".pqc"
    ajeno = historial_ajeno(carpeta)
    preparar_carpeta(pq)   # sin seguir enlaces: si .pqc es un enlace, se rechaza
    ultimo = str(pq / "escritorio-ultimo.json")
    salida = io.StringIO()
    with contextlib.redirect_stdout(salida), contextlib.redirect_stderr(salida):
        rc = pqc(["codigo", str(carpeta), "--json", ultimo])
        if rc not in (0, 1):
            raise RuntimeError(_t(idi, f"La revisión terminó con código {rc}.", f"The check ended with code {rc}.")
                               + "\n" + salida.getvalue()[-2000:])
        pqc(["historial", "guardar", ultimo, "--carpeta", str(pq / "historial")])
        extra = ["--historial-ajeno"] if ajeno else []
        rc_app = pqc(["app", "--idioma", idi, "--historial", str(pq / "historial"), "--salida", str(pq / "app"),
                      "--seguimiento", str(pq / "seguimiento.json"), "--plan", str(pq / "plan.json"),
                      "--arreglos", str(pq / "arreglos.json"), "--tareas", str(pq / "tareas.json")] + extra)
    if rc_app != 0:
        raise RuntimeError(salida.getvalue()[-2000:])
    _recordar(carpeta)
    abrir(str(pq / "app" / "index.html"))
    return 0


def preparar_aprobar(carpeta: Path, idi: str, minutos: int = 10):
    """La pantalla de aprobar arreglos, lista para servir (todavía sin atender)."""
    from tepantli.app import servidor
    pq = carpeta / ".pqc"   # S52-E2: sin chdir; rutas absolutas
    ns = types.SimpleNamespace(resultados=None, historial=str(pq / "historial"))
    return servidor.Pantalla(carpeta, servidor._cargar(ns), str(pq / "arreglos.json"), idi, minutos)


def aprobar(carpeta: Path, idi: str, abrir=abrir_predeterminado, minutos: int = 10) -> int:
    pan = preparar_aprobar(carpeta, idi, minutos)
    try:
        abrir(pan.url)   # el token va SOLO aquí: argumento del navegador predeterminado, nunca a disco ni a la salida
        pan.servir()     # se cierra sola tras `minutos` sin uso
    finally:
        pan.httpd.server_close()
    return 0


def _avisar_error(texto: str, idi: str, abrir) -> None:
    """Sin consola (pythonw): el error se deja en Tepantli/ultimo-error.txt y se abre. Nunca lleva el token."""
    ruta = carpeta_app() / ERROR
    try:
        ruta.write_text(_t(idi, "Tepantli no pudo terminar. Detalle:\n\n", "Tepantli could not finish. Details:\n\n")
                        + texto + "\n", encoding="utf-8")
        abrir(str(ruta))
    except OSError:
        pass


def main(argv: list[str] | None = None, abrir=abrir_predeterminado) -> int:
    endurecer_dlls()   # S52-E2: antes de cargar cualquier otra DLL (cryptography, cffi)
    ap = argparse.ArgumentParser(prog="tepantli_escritorio", add_help=False)
    ap.add_argument("modo", choices=("revisar", "aprobar"))
    ap.add_argument("carpeta", nargs="?")
    ap.add_argument("--idioma", choices=("es", "en"))
    ap.add_argument("--linea", action="store_true")   # la carpeta viene de TEPANTLI_LINEA (los .bat; S52-E1)
    a, _resto = ap.parse_known_args(argv)
    idi = a.idioma or idioma_sistema()
    if a.linea:
        try:
            a.carpeta = carpeta_de_linea(os.environ.get(VARIABLE_LINEA), a.modo)
        except ValueError as e:
            texto = (_t(idi, "Arrastra una sola carpeta a la vez.", "Drop only one folder at a time.")
                     if isinstance(e, VariasCarpetas) else str(e))
            _avisar_error(texto, idi, abrir)
            return 2
    if not a.carpeta:   # doble clic sin carpeta: se abre la guía de 5 pasos
        abrir(str(carpeta_app() / GUIA[idi]))
        return 0
    try:
        carpeta = carpeta_valida(a.carpeta, idi)
        if a.modo == "revisar":
            return revisar(carpeta, idi, abrir)
        return aprobar(carpeta, idi, abrir)
    except Exception as e:   # noqa: BLE001 — sin consola, cualquier error se le muestra al dueño
        detalle = f"{e}" if isinstance(e, (ValueError, FileNotFoundError)) else traceback.format_exc(limit=5)
        _avisar_error(detalle, idi, abrir)
        return 2


if __name__ == "__main__":
    sys.exit(main())
