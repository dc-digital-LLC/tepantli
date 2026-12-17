"""`pqc-scan app --aprobar`: pantalla local para aprobar o rechazar arreglos (R27.4; diseño en project docs).

Abre una pantalla SOLO en tu propia computadora: un servidor `http.server` que escucha únicamente en una dirección de
loopback al azar dentro de 127.0.0.0/8 (o en 127.0.0.1 si el sistema no deja otra, como macOS), en un puerto
que elige el sistema, mientras el comando sigue abierto en la terminal. Es el ÚNICO archivo fuera de `tepantli/red` que puede
importar `http.server` y `socketserver` (lo vigila `tests/test_privacidad.py`); nada más de red.

Reglas (condiciones del REVISOR, project docs):
- Enlace a `_direccion_loopback()` (127.a.b.c al azar) o a `ANFITRION_RESPALDO = "127.0.0.1"`, y puerto 0; `server_bind`
  se niega a enlazar fuera de `RED_LOOPBACK` (127.0.0.0/8); sin bandera para otra dirección; `allow_reuse_address = False`.
- S-05 (seguridad semana 51): las cookies no se separan por puerto (RFC 6265 §8.5); con una dirección 127.a.b.c propia la
  cookie es de un host único. Además el nombre de la cookie lleva una parte al azar, la sesión caduca a los 15 minutos sin
  uso (Max-Age, renovado con cada petición válida) y un POST sin `Origin` se rechaza.
- S-09: como mucho `MAX_CONEXIONES` conexiones a la vez (las demás se cierran al aceptarlas), 5 s por petición y cuerpo de 16 KB.
- No resuelve nombres: `server_bind` no llama a `socket.getfqdn`.
- `Host` distinto de `DIRECCION:PUERTO` (o ausente) = 403. Sin `localhost`. No abre el navegador.
- La URL con el token de un solo uso solo se imprime en la terminal (nunca en archivos ni bitácoras: `log_message` está vacío).
  El token se cambia por una cookie `HttpOnly; SameSite=Strict` distinta y caduca a los 2 minutos si no se usa.
- Sin JavaScript: formularios POST con token anti-CSRF. `Origin` ajeno o `null` = 403. Las acciones son solo POST.
- CSP estricta sin recursos externos, `frame-ancestors 'none'`, `X-Frame-Options: DENY`.
- Se apaga sola tras `--minutos` sin peticiones válidas.
- Aprobar llama a `migracion.pendientes.aplicar_aprobado`, el mismo camino que `arreglar pendientes --aplicar N`. Las rutas
  salen de la lista del servidor (por `id`); nunca de lo que mande el navegador. Sin `--verificar` ni DNS.
- Rechazar solo lo anota en el registro (`pendientes.rechazar`). Deshacer usa `aplicar.deshacer` (sin `--forzar`).
- Este archivo no abre archivos por su cuenta: lee y escribe solo por las funciones de `migracion`, que usan `seguro.py`
  (R27.9). Las rutas se validan una sola vez con `seguro.resolver_en_raiz` (en `pendientes.reunir`); si `.pqc` o el
  registro no son seguros, la pantalla no escribe nada. Deshacer usa `aplicar.deshacer` (`_respaldo_valido`).
"""
from __future__ import annotations

import hashlib
import hmac
import html
import ipaddress
import json
import re
import secrets
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import socketserver

from ..migracion import aplicar as _ap
from ..migracion import pendientes as _pend
from ..migracion.mensajes import traducir as _msg
from ..seguro import cargar_json_tope, EscrituraInsegura, RutaNoPermitida, limpio, preparar_carpeta
from ..texto_seguro import controles

ANFITRION_RESPALDO = "127.0.0.1"   # solo si el sistema no deja enlazar otra dirección de 127.0.0.0/8 (macOS)
RED_LOOPBACK = "127.0.0.0/8"
MAX_CONEXIONES = 16
SESION_SEGUNDOS = 15 * 60
MINUTOS_DEFECTO = 10
MINUTOS_TOPE = 60
TOKEN_SEGUNDOS = 120
MAX_CUERPO = 16 * 1024
_SHUT_WR = 1   # socket.SHUT_WR (el módulo `socket` no se importa aquí: lo prohíbe test_privacidad)
MAX_LINEAS_DIFF = 400
COOKIE_PREFIJO = "pqc_sesion_"
ACCIONES = ("/aprobar", "/rechazar", "/deshacer")
_CAMPOS = {"id", "csrf", "huella"}


def _t(idi: str, es: str, en: str) -> str:
    return en if idi == "en" else es


def _e(texto) -> str:
    """Dato del repositorio = dato no confiable: controles visibles y HTML escapado."""
    return html.escape(controles(str(texto)), quote=True)


def _detalle(e: Exception, idi: str) -> str:
    """Los errores de `seguro.py`/`aplicar.py` vienen como «español / inglés»: se muestra solo la mitad del idioma."""
    texto = limpio(str(e))
    if " / " in texto:
        es, _, en = texto.partition(" / ")
        return en if idi == "en" else es
    return texto


def _sha(texto: str) -> str:
    return hashlib.sha256(texto.encode("utf-8", errors="surrogateescape")).hexdigest()


def _decodificar(valor: str) -> str:
    """`application/x-www-form-urlencoded` (solo ASCII): `+` es espacio y `%XX` es un byte."""
    valor = valor.replace("+", " ")
    datos = re.sub(r"%([0-9A-Fa-f]{2})", lambda m: chr(int(m.group(1), 16)), valor)
    return datos.encode("latin-1").decode("utf-8")


def _formulario(cuerpo: str) -> dict[str, str] | None:
    campos: dict[str, str] = {}
    for parte in cuerpo.split("&") if cuerpo else []:
        nombre, igual, valor = parte.partition("=")
        nombre = _decodificar(nombre)
        if not igual or nombre not in _CAMPOS or nombre in campos:
            return None
        campos[nombre] = _decodificar(valor)
    return campos


def _direccion_loopback() -> str:
    """Una dirección al azar de 127.0.0.0/8 (sin .0 ni .255 al final y nunca 127.0.0.1)."""
    while True:
        b, c, d = secrets.randbelow(256), secrets.randbelow(256), 1 + secrets.randbelow(254)
        if (b, c, d) != (0, 0, 1):
            return f"127.{b}.{c}.{d}"


def _es_loopback(direccion: str) -> bool:
    try:
        return ipaddress.IPv4Address(direccion) in ipaddress.IPv4Network(RED_LOOPBACK)
    except ValueError:
        return False


def _cookie(cabecera: str | None, nombre_cookie: str) -> str | None:
    for parte in (cabecera or "").split(";"):
        nombre, _, valor = parte.strip().partition("=")
        if nombre == nombre_cookie:
            return valor
    return None


class _Servidor(ThreadingHTTPServer):
    allow_reuse_address = False   # condición 2 del REVISOR: en Windows SO_REUSEADDR deja que otro proceso tome el puerto
    allow_reuse_port = False
    daemon_threads = True

    def __init__(self, direccion, manejador):
        self._cupo = threading.BoundedSemaphore(MAX_CONEXIONES)   # S-09
        super().__init__(direccion, manejador)

    def server_bind(self):
        if not _es_loopback(self.server_address[0]):   # nunca 0.0.0.0, :: ni otra red
            raise ValueError(f"solo se escucha dentro de {RED_LOOPBACK}")
        socketserver.TCPServer.server_bind(self)   # sin socket.getfqdn: no se resuelve ningún nombre
        self.server_name, self.server_port = self.server_address[0], self.server_address[1]

    def process_request(self, request, client_address):
        if not self._cupo.acquire(blocking=False):   # demasiadas conexiones a la vez: se cierra sin leerla
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._cupo.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._cupo.release()


def _enlazar() -> tuple[_Servidor, bool]:
    """Servidor en una dirección 127.a.b.c al azar; si el sistema no la deja usar (macOS), en 127.0.0.1."""
    for _ in range(3):
        direccion = _direccion_loopback()
        try:
            return _Servidor((direccion, 0), _Manejador), True
        except OSError:
            continue
    direccion = ANFITRION_RESPALDO
    return _Servidor((direccion, 0), _Manejador), False


class Pantalla:
    """Estado de una pantalla: lista de arreglos, sesión única, token de un solo uso y reloj de inactividad."""

    def __init__(self, raiz, resultado: dict, registro: str, idioma: str = "es", minutos: int = MINUTOS_DEFECTO,
                 reloj=time.monotonic, intervalo: float = 1.0):
        if not 1 <= int(minutos) <= MINUTOS_TOPE:
            raise ValueError(f"--minutos va de 1 a {MINUTOS_TOPE}")
        self.raiz = Path(raiz).resolve()
        if not self.raiz.is_dir():
            raise ValueError(f"la raíz no es una carpeta: {raiz}")
        self.resultado, self.registro, self.idioma = resultado, str(registro), idioma
        self.minutos, self.reloj, self.intervalo = int(minutos), reloj, intervalo
        self.token = secrets.token_urlsafe(32)
        self.token_usado = False
        self.inicio = self.ultimo = reloj()
        self.sesion: str | None = None
        self.sesion_uso = 0.0
        self.cookie = COOKIE_PREFIJO + secrets.token_hex(6)
        self.csrf: str | None = None
        self.candado = threading.Lock()
        self.apagada_por_inactividad = False
        self._parar = threading.Event()
        self.httpd, self.al_azar = _enlazar()
        self.httpd.pantalla = self
        self.direccion, self.puerto = self.httpd.server_address[0], self.httpd.server_address[1]
        self.anfitrion = f"{self.direccion}:{self.puerto}"
        self.origen = f"http://{self.anfitrion}"

    @property
    def url(self) -> str:
        """URL con el token de un solo uso. Solo se imprime en la terminal."""
        return f"{self.origen}/entrar?t={self.token}"

    # ------------------------------------------------------------------ ciclo de vida
    def servir(self) -> None:
        vigilante = threading.Thread(target=self._vigilar, daemon=True)
        vigilante.start()
        try:
            self.httpd.serve_forever(poll_interval=min(0.5, self.intervalo))
        finally:
            self._parar.set()
            self.httpd.server_close()

    def cerrar(self) -> None:
        if not self._parar.is_set():
            self._parar.set()
            self.httpd.shutdown()

    def _vigilar(self) -> None:
        while not self._parar.wait(self.intervalo):
            if self.reloj() - self.ultimo > self.minutos * 60:
                self.apagada_por_inactividad = True
                self._parar.set()
                self.httpd.shutdown()
                return

    def tocar(self) -> None:
        self.ultimo = self.reloj()

    # ------------------------------------------------------------------ sesión
    def gastar_token(self, token: str) -> str | None:
        """Cambia el token de la URL por una cookie nueva. Sirve una sola vez y caduca a los 2 minutos."""
        with self.candado:
            vigente = not self.token_usado and self.reloj() - self.inicio <= TOKEN_SEGUNDOS
            if not (vigente and hmac.compare_digest(token.encode(), self.token.encode())):
                return None
            self.token_usado = True
            self.sesion, self.csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
            self.sesion_uso = self.reloj()
            return self.sesion

    def sesion_valida(self, valor: str | None) -> bool:
        """Cookie correcta y usada hace menos de 15 minutos; cada uso válido la renueva."""
        if not (self.sesion and valor and hmac.compare_digest(valor.encode(), self.sesion.encode())):
            return False
        if self.reloj() - self.sesion_uso > SESION_SEGUNDOS:
            return False
        self.sesion_uso = self.reloj()
        return True

    def galleta(self) -> str:
        return f"{self.cookie}={self.sesion}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESION_SEGUNDOS}"

    def csrf_valido(self, valor: str | None) -> bool:
        return bool(self.csrf and valor and hmac.compare_digest(valor.encode(), self.csrf.encode()))

    # ------------------------------------------------------------------ datos
    def arreglos(self) -> tuple[list[dict], int]:
        """Arreglos del resultado. Las rutas se validan UNA sola vez, en `pendientes.reunir` con `seguro.resolver_en_raiz`
        (la misma validación del CLI y del MCP): lo que sale de la raíz, usa `..`, enlaces o caracteres de control ni se
        lee: solo se cuenta. La numeración es la misma que `arreglar pendientes`."""
        hallazgos = [{"regla": str(h.get("regla", "")), "archivo": str(h["archivo"])}
                     for h in self.resultado.get("hallazgos", []) if h.get("archivo")]
        todos = _pend.reunir({"hallazgos": hallazgos}, base_extra=str(self.raiz), solo_base=True)
        items = [it for it in todos if not it.get("rechazado")]
        return items, len(todos) - len(items)

    def registro_problema(self) -> str | None:
        """None si el registro se puede usar. Si `.pqc` (o un tramo) es un enlace, o el registro no es un archivo normal
        o no es JSON, la pantalla no escribe nada (todo pasa por `seguro.py`)."""
        reg = Path(self.registro)
        try:
            preparar_carpeta(reg.parent)
            if reg.is_symlink():
                raise EscrituraInsegura("el registro es un enlace simbólico / the log is a symbolic link")
            _ap._leer_registro(reg)
            return None
        except (OSError, ValueError) as e:
            return _detalle(e, self.idioma)

    def _entradas(self, ruta: Path) -> list[dict]:
        clave = str(ruta.resolve())
        return [e for e in _ap._leer_registro(Path(self.registro)) if e.get("archivo") == clave]

    def situacion(self, it: dict) -> dict:
        """Qué se puede hacer con un arreglo: aprobar/rechazar (pendiente), deshacer (aplicado) o nada."""
        s = {"huella": None, "rechazado": False, "aplicado": False, "copia": None}
        if it["ruta"] is None:
            return s
        entradas = self._entradas(it["ruta"])
        if it["estado"] == "pendiente":
            s["huella"] = _sha(it["propuesta"].nuevo)
        ultimo = next((e for e in reversed(entradas) if e.get("modo") in (None, "rechazado")), None)
        if ultimo is not None and ultimo.get("modo") == "rechazado" and ultimo.get("sha256_despues") == s["huella"]:
            s["rechazado"] = True
        s["aplicado"] = ultimo is not None and ultimo.get("modo") is None and not ultimo.get("deshecho")
        copia = next((e for e in reversed(entradas) if e.get("modo") == "copia"), None)
        if copia is not None and s["huella"]:
            s["copia"] = "misma" if copia.get("sha256_despues") == s["huella"] else "otra"
        return s

    # ------------------------------------------------------------------ acciones
    def accion(self, ruta_http: str, campos: dict[str, str]) -> tuple[int, str]:
        idi = self.idioma
        try:
            n = int(campos.get("id", ""))
        except ValueError:
            return 400, _t(idi, "Petición inválida.", "Invalid request.")
        with self.candado:
            problema = self.registro_problema()
            if problema is not None:
                return 409, _t(idi, f"No hice nada: el registro de arreglos no es seguro ({problema}).",
                               f"I did nothing: the fix log is not safe ({problema}).")
            items, _ = self.arreglos()
            it = next((x for x in items if x["n"] == n), None)
            if it is None or it["ruta"] is None:
                return 404, _t(idi, f"No existe el arreglo {n}.", f"Fix {n} does not exist.")
            s = self.situacion(it)
            nombre = it["archivo"]
            if ruta_http == "/deshacer":
                if not s["aplicado"]:
                    return 409, _t(idi, f"No hay nada que deshacer en {nombre}.", f"There is nothing to undo in {nombre}.")
                try:
                    respaldo = _ap.deshacer(it["ruta"], self.registro, False)
                except _ap.RespaldoInseguro as e:   # S-04: registro o respaldo manipulado
                    return 409, _t(idi, f"No deshice nada: el respaldo o el registro de {nombre} no son confiables "
                                        f"({_detalle(e, idi)}). Revísalo a mano.",
                                   f"I undid nothing: the backup or the log for {nombre} cannot be trusted "
                                   f"({_detalle(e, idi)}). Check it by hand.")
                except (RuntimeError, FileNotFoundError):
                    return 409, _t(idi, f"No deshice nada: {nombre} cambió después del arreglo o falta el respaldo. "
                                        f"Revísalo y, si de verdad quieres volver atrás, usa en la terminal: "
                                        f"pqc-scan arreglar pendientes --deshacer {n} --forzar",
                                   f"I undid nothing: {nombre} changed after the fix or the backup is missing. "
                                   f"Check it and, if you really want to go back, run in the terminal: "
                                   f"pqc-scan arreglar pendientes --deshacer {n} --forzar")
                return 200, _t(idi, f"Listo: {nombre} volvió a como estaba (respaldo {respaldo.name}). Recarga tú el servidor.",
                               f"Done: {nombre} is back as it was (backup {respaldo.name}). Reload the server yourself.")
            if it["estado"] != "pendiente" or s["huella"] is None:
                return 409, _t(idi, f"El arreglo {n} no tiene cambios pendientes; no hice nada.",
                               f"Fix {n} has no pending changes; I did nothing.")
            if not hmac.compare_digest(campos.get("huella", "").encode(), s["huella"].encode()):
                return 409, _t(idi, f"No hice nada: la propuesta de {nombre} cambió desde que la viste. Mírala otra vez.",
                               f"I did nothing: the proposal for {nombre} changed since you saw it. Look at it again.")
            if s["rechazado"]:
                return 409, _t(idi, f"Ya rechazaste este arreglo de {nombre}; no hice nada.",
                               f"You already rejected this fix for {nombre}; I did nothing.")
            if ruta_http == "/rechazar":
                try:
                    _pend.rechazar(it, self.registro)
                except (OSError, ValueError) as e:
                    return 409, _t(idi, f"No anoté nada: {_detalle(e, idi)}", f"I noted nothing: {_detalle(e, idi)}")
                return 200, _t(idi, f"Rechazado: {nombre} no se tocó. Quedó anotado en {self.registro}.",
                               f"Rejected: {nombre} was not touched. It was noted in {self.registro}.")
            if s["copia"] == "otra":
                return 409, _t(idi, f"No apliqué nada: lo que probaste en copia para {nombre} no es lo que se aplicaría. "
                                    "Vuelve a probarlo en copia.",
                               f"I applied nothing: what you tested on a copy for {nombre} is not what would be applied. "
                               "Test it on a copy again.")
            try:
                problema, respaldo = _pend.aplicar_aprobado(it, self.registro)
            except (RutaNoPermitida, EscrituraInsegura) as e:
                return 409, _t(idi, f"No apliqué nada: {_detalle(e, idi)}", f"I applied nothing: {_detalle(e, idi)}")
            if problema is not None:
                return 409, _t(idi, f"No apliqué nada: {nombre} cambió desde que viste el diff. Míralo otra vez.",
                               f"I applied nothing: {nombre} changed since you saw the diff. Look at it again.")
            return 200, _t(idi, f"Aplicado: {nombre}. Respaldo: {respaldo.name}. Recarga tú el servicio (no lo hago yo); "
                                "puedes deshacerlo aquí mismo.",
                           f"Applied: {nombre}. Backup: {respaldo.name}. Reload the service yourself (I do not); "
                           "you can undo it right here.")

    # ------------------------------------------------------------------ página
    def pagina(self, aviso: str = "", error: bool = False) -> tuple[str, str]:
        idi = self.idioma
        with self.candado:
            problema = self.registro_problema()
            if problema is None:
                items, omitidos = self.arreglos()
            else:   # no se muestra nada que se pueda aprobar y no se anota ningún "propuesto"
                items, omitidos, error = [], 0, True
                aviso = _t(idi, f"No muestro arreglos: el registro de arreglos no es seguro ({problema}). No escribí nada.",
                           f"I show no fixes: the fix log is not safe ({problema}). I wrote nothing.")
            bloques, otros = [], []
            for it in items:
                s = self.situacion(it)
                if it["estado"] == "pendiente" and not s["rechazado"]:
                    p = it["propuesta"]
                    _pend._registrar_propuesto(it["ruta"], it["tipo"], p.cambios,
                                               p.nuevo.encode("utf-8", errors="surrogateescape"), self.registro)
                    bloques.append(self._bloque(it, s))
                else:
                    otros.append(self._fila(it, s))
        nonce = secrets.token_urlsafe(16)
        T = lambda es, en: _e(_t(idi, es, en))
        partes = [f"<!DOCTYPE html><html lang='{idi}'><head><meta charset='utf-8'>",
                  f"<title>{T('Aprobar arreglos', 'Approve fixes')} - pqc-scan</title>",
                  f"<style nonce='{nonce}'>{_ESTILO}</style></head><body><main>",
                  f"<h1>{T('Aprobar o rechazar arreglos', 'Approve or reject fixes')}</h1>",
                  "<p>" + T("Esta pantalla solo funciona en tu propia computadora (dirección local 127.x.x.x) y no manda nada a internet. "
                            "Aprobar escribe el cambio con respaldo, igual que `arreglar pendientes --aplicar N`; "
                            "rechazar solo lo anota. No recargo ningún servicio: eso lo haces tú.",
                            "This screen only works on your own computer (local address 127.x.x.x) and sends nothing to the internet. "
                            "Approving writes the change with a backup, the same as `arreglar pendientes --aplicar N`; "
                            "rejecting only notes it down. I do not reload any service: you do that.") + "</p>"]
        if aviso:
            partes.append(f"<p class='aviso {'error' if error else 'ok'}' role='status'>{_e(aviso)}</p>")
        partes.append(f"<h2>{T('Pendientes de aprobar', 'Waiting for approval')}</h2>")
        partes.extend(bloques or [f"<p>{T('No hay arreglos pendientes.', 'There are no pending fixes.')}</p>"])
        if otros:
            cols = (("N", "Archivo", "Tipo", "Estado", "Acción") if idi != "en" else ("N", "File", "Type", "Status", "Action"))
            partes.append(f"<h2>{T('Los demás', 'The rest')}</h2><table><caption>{T('Arreglos sin aprobación pendiente', 'Fixes with no approval pending')}</caption>"
                          "<thead><tr>" + "".join(f"<th scope='col'>{_e(c)}</th>" for c in cols) + "</tr></thead><tbody>"
                          + "".join(otros) + "</tbody></table>")
        if omitidos:
            partes.append("<p>" + T(f"{omitidos} archivo(s) no se muestran: están fuera de la carpeta, usan `..`, son enlaces simbólicos o tienen caracteres de control.",
                                    f"{omitidos} file(s) are not shown: they are outside the folder, use `..`, are symbolic links or have control characters.") + "</p>")
        partes.append("<p class='pie'>" + T(f"Se cierra sola tras {self.minutos} minutos sin uso. Para cerrarla antes: Ctrl+C en la terminal.",
                                            f"It closes by itself after {self.minutos} minutes without use. To close it sooner: Ctrl+C in the terminal.")
                      + "</p></main></body></html>")
        return "".join(partes), nonce

    def _formulario_html(self, accion: str, it: dict, huella: str | None, texto: str, clase: str) -> str:
        ocultos = f"<input type='hidden' name='id' value='{int(it['n'])}'><input type='hidden' name='csrf' value='{_e(self.csrf)}'>"
        if huella:
            ocultos += f"<input type='hidden' name='huella' value='{_e(huella)}'>"
        return (f"<form method='post' action='{accion}'>{ocultos}"
                f"<button type='submit' class='{clase}'>{_e(texto)}</button></form>")

    def _bloque(self, it: dict, s: dict) -> str:
        idi = self.idioma
        p = it["propuesta"]
        diff = _pend._diff(p, it["ruta"].name, idi).splitlines()
        total = len(diff)
        diff_txt = html.escape(controles("\n".join(diff[:MAX_LINEAS_DIFF]), permitidos="\n\t"))
        corte = ("<p>" + _e(_t(idi, f"Se muestran {MAX_LINEAS_DIFF} de {total} líneas del diff.",
                                f"Showing {MAX_LINEAS_DIFF} of {total} lines of the diff.")) + "</p>") if total > MAX_LINEAS_DIFF else ""
        cambios = "".join(f"<li>{_e(_msg(c, idi))}</li>" for c in p.cambios)
        avisos = "".join(f"<li>{_e(_msg(a, idi))}</li>" for a in p.avisos)
        copia = {"misma": _t(idi, "Probado en copia: sí, con esta misma propuesta.", "Tested on a copy: yes, with this same proposal."),
                 "otra": _t(idi, "Ojo: la copia que probaste es de otra propuesta; vuelve a probar en copia antes de aprobar.",
                            "Careful: the copy you tested is from another proposal; test on a copy again before approving."),
                 None: _t(idi, "Sin prueba en copia (recomendado: `arreglar pendientes --uno N --copia CARPETA`).",
                          "Not tested on a copy (recommended: `arreglar pendientes --uno N --copia FOLDER`).")}[s["copia"]]
        return (f"<section aria-labelledby='a{int(it['n'])}'><h3 id='a{int(it['n'])}'>{int(it['n'])}. <code>{_e(it['archivo'])}</code> "
                f"[{_e(it['tipo'])}]</h3><p>{_e(', '.join(it['reglas']))}</p><ul>{cambios}</ul>"
                + (f"<p>{_e(_t(idi, 'Avisos', 'Warnings'))}:</p><ul>{avisos}</ul>" if avisos else "")
                + f"<p>{_e(copia)}</p><pre>{diff_txt}</pre>{corte}<div class='acciones'>"
                + self._formulario_html("/aprobar", it, s["huella"], _t(idi, "Aprobar y aplicar", "Approve and apply"), "si")
                + self._formulario_html("/rechazar", it, s["huella"], _t(idi, "Rechazar", "Reject"), "no")
                + "</div></section>")

    def _fila(self, it: dict, s: dict) -> str:
        idi = self.idioma
        estados = {"rechazado": ("Rechazado", "Rejected"), "aplicado": ("Aplicado", "Applied"),
                   "al_dia": ("Al día", "Up to date"), "a_mano": ("A mano (solo guía)", "By hand (guide only)"),
                   "guia": ("Solo guía", "Guide only"), "sin_archivo": ("Sin archivo", "No file"),
                   "pendiente": ("Pendiente", "Pending")}
        clave = "rechazado" if s["rechazado"] else "aplicado" if s["aplicado"] else it["estado"]
        estado = _t(idi, *estados.get(clave, (clave, clave)))
        accion = (self._formulario_html("/deshacer", it, None, _t(idi, "Deshacer", "Undo"), "no") if s["aplicado"] else "—")
        return (f"<tr><td>{int(it['n'])}</td><td><code>{_e(it['archivo'])}</code></td><td>{_e(it['tipo'] or '?')}</td>"
                f"<td>{_e(estado)}</td><td>{accion}</td></tr>")


_ESTILO = ("body{font-family:system-ui,sans-serif;margin:0;background:#f6f7f9;color:#1d2433}main{max-width:60rem;margin:auto;padding:1rem}"
           "pre{background:#fff;border:1px solid #ccd;padding:.5rem;overflow:auto;max-height:30rem}"
           "section{background:#fff;border:1px solid #ccd;border-radius:6px;padding:.5rem 1rem;margin:1rem 0}"
           ".acciones{display:flex;gap:1rem}form{display:inline}button{font-size:1rem;padding:.4rem .9rem;border-radius:4px;border:1px solid #556}"
           "button.si{background:#1b6b3a;color:#fff}button.no{background:#fff;color:#1d2433}"
           ".aviso{padding:.5rem;border-radius:4px}.aviso.ok{background:#e3f4e8}.aviso.error{background:#fbe5e5}"
           "table{border-collapse:collapse;background:#fff}th,td{border:1px solid #ccd;padding:.3rem .5rem;text-align:left}.pie{color:#556}")


def _csp(nonce: str) -> str:
    return (f"default-src 'none'; style-src 'nonce-{nonce}'; img-src 'none'; base-uri 'none'; "
            "form-action 'self'; frame-ancestors 'none'")


class _Manejador(BaseHTTPRequestHandler):
    server_version = "pqc-scan"
    sys_version = ""
    timeout = 5

    def version_string(self):
        return "pqc-scan"

    def log_message(self, formato, *args):   # sin bitácora: la URL con el token nunca se escribe en ningún lado
        return

    # ------------------------------------------------------------------ respuestas
    def _responder(self, codigo: int, cuerpo: str = "", nonce: str | None = None, extra: dict | None = None) -> None:
        nonce = nonce or secrets.token_urlsafe(16)
        datos = cuerpo.encode("utf-8")
        self.send_response(codigo)
        cabeceras = {
            "Content-Type": "text/html; charset=utf-8", "Content-Length": str(len(datos)),
            "Content-Security-Policy": _csp(nonce), "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer", "Cache-Control": "no-store", "Cross-Origin-Opener-Policy": "same-origin",
            "Cross-Origin-Resource-Policy": "same-origin", "Connection": "close", **(extra or {})}
        for k, v in cabeceras.items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(datos)
        self.close_connection = True

    def _corto(self, codigo: int, es: str, en: str) -> None:
        texto = _e(_t(self.server.pantalla.idioma, es, en))
        self._responder(codigo, f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>{codigo}</title></head>"
                                f"<body><p>{texto}</p></body></html>")

    def _vaciar_cuerpo(self, largo: int) -> None:
        """Tras un 413: cierra la escritura (FIN) y lee lo que sobre del cuerpo, con tope de bytes (el doble de MAX_CUERPO)
        y de tiempo (2 s en total), para que el cierre no mande RST (macOS) y el navegador vea el 413 y no un reinicio.
        Los topes de conexiones y de tiempo de S-09 no cambian: esto ocurre dentro de la misma conexión y su hilo."""
        try:
            self.wfile.flush()
            self.connection.shutdown(_SHUT_WR)
            tope, limite = min(max(largo, 0), 2 * MAX_CUERPO), time.monotonic() + 2.0
            self.connection.settimeout(0.5)
            while tope > 0 and time.monotonic() < limite:
                trozo = self.rfile.read1(min(4096, tope))
                if not trozo:
                    break
                tope -= len(trozo)
        except (OSError, ValueError):
            pass

    def send_error(self, code, message=None, explain=None):   # errores de http.server con las mismas cabeceras
        self._responder(code, f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>{int(code)}</title></head>"
                              f"<body><p>{int(code)}</p></body></html>")

    def _host_ok(self) -> bool:
        return self.headers.get("Host") == self.server.pantalla.anfitrion and len(self.headers.get_all("Host") or []) == 1

    # ------------------------------------------------------------------ métodos
    def do_GET(self):
        pan = self.server.pantalla
        if not self._host_ok():
            return self._corto(403, "Prohibido.", "Forbidden.")
        ruta, _, consulta = self.path.partition("?")
        if ruta == "/entrar":
            token = ""
            for parte in consulta.split("&"):
                nombre, _, valor = parte.partition("=")
                if nombre == "t":
                    token = valor
            sesion = pan.gastar_token(token)
            if sesion is None:
                return self._corto(403, "Esta dirección ya se usó, caducó o no es válida. Vuelve a correr `pqc-scan app --aprobar`.",
                                   "This address was already used, expired or is not valid. Run `pqc-scan app --aprobar` again.")
            pan.tocar()
            return self._responder(303, "", extra={
                "Location": "/", "Set-Cookie": pan.galleta()})
        if ruta in ACCIONES:
            return self._corto(405, "Las acciones solo van por POST.", "Actions only go by POST.")
        if ruta != "/":
            return self._corto(404, "No existe.", "Not found.")
        if not pan.sesion_valida(_cookie(self.headers.get("Cookie"), pan.cookie)):
            return self._corto(401, "Abre la dirección que se imprimió en la terminal.",
                               "Open the address that was printed in the terminal.")
        pan.tocar()
        cuerpo, nonce = pan.pagina()
        self._responder(200, cuerpo, nonce, extra={"Set-Cookie": pan.galleta()})   # renueva la caducidad

    def do_POST(self):
        pan = self.server.pantalla
        if not self._host_ok():
            return self._corto(403, "Prohibido.", "Forbidden.")
        ruta = self.path
        if ruta not in ACCIONES:
            return self._corto(404, "No existe.", "Not found.")
        if self.headers.get("Origin") != pan.origen:   # S-05: sin Origin (o ajeno, o null) = 403
            return self._corto(403, "Origen ajeno o ausente.", "Foreign or missing origin.")
        if not pan.sesion_valida(_cookie(self.headers.get("Cookie"), pan.cookie)):
            return self._corto(403, "Sin sesión.", "No session.")
        tipo = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if tipo != "application/x-www-form-urlencoded":
            return self._corto(415, "Tipo de contenido no admitido.", "Unsupported content type.")
        try:
            largo = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return self._corto(411, "Falta el largo.", "Length required.")
        if largo < 0 or largo > MAX_CUERPO:
            self._corto(413, "Demasiado grande.", "Too large.")
            return self._vaciar_cuerpo(largo)
        try:
            campos = _formulario(self.rfile.read(largo).decode("ascii"))
        except (UnicodeError, ValueError):
            campos = None
        if campos is None:
            return self._corto(400, "Petición inválida.", "Invalid request.")
        if not pan.csrf_valido(campos.get("csrf")):
            return self._corto(403, "Formulario vencido o ajeno.", "Expired or foreign form.")
        pan.tocar()
        codigo, aviso = pan.accion(ruta, campos)
        cuerpo, nonce = pan.pagina(aviso, error=codigo != 200)
        self._responder(codigo, cuerpo, nonce, extra={"Set-Cookie": pan.galleta()})

    def _no_permitido(self):
        if not self._host_ok():
            return self._corto(403, "Prohibido.", "Forbidden.")
        self._responder(405, "", extra={"Allow": "GET, POST"})

    do_HEAD = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_TRACE = do_CONNECT = _no_permitido


def _cargar(args) -> dict:
    if args.resultados:
        datos = None
        for r in args.resultados:
            d = cargar_json_tope(r)
            if isinstance(d, dict) and d.get("herramienta") == "pqc-scan":
                datos = d
        if datos is None:
            raise ValueError("--resultados no trae un resultado de pqc-scan")
        return datos
    return _pend._cargar_resultado(None, args.historial)


def ejecutar(args) -> int:
    """`pqc-scan app --aprobar`: imprime la URL de un solo uso y atiende hasta Ctrl+C o `--minutos` sin uso."""
    if args.proyectos or args.zip is not None:
        raise ValueError("--aprobar no va con --proyectos ni con --zip")
    idi = args.idioma
    pan = Pantalla(args.raiz, _cargar(args), args.arreglos, idi, args.minutos)
    print(_t(idi, f"Pantalla para aprobar arreglos, solo en esta computadora ({pan.direccion}). Ábrela en tu navegador con esta "
                  "dirección; sirve UNA sola vez y caduca en 2 minutos (no la compartas):",
             f"Screen to approve fixes, only on this computer ({pan.direccion}). Open it in your browser with this address; "
             "it works ONCE and expires in 2 minutes (do not share it):"))
    print(f"  {pan.url}")
    if not pan.al_azar:
        print(_t(idi, "Aviso: tu sistema solo deja usar 127.0.0.1. Mientras esté abierta, no visites otras páginas locales "
                      "(127.0.0.1 con otro puerto) en este navegador.",
                 "Warning: your system only allows 127.0.0.1. While it is open, do not visit other local pages "
                 "(127.0.0.1 with another port) in this browser."))
    print(_t(idi, f"Se cierra sola tras {pan.minutos} minutos sin uso. Para cerrarla antes: Ctrl+C.",
             f"It closes by itself after {pan.minutos} minutes without use. To close it sooner: Ctrl+C."))
    sys.stdout.flush()
    try:
        pan.servir()
    except KeyboardInterrupt:
        pass
    print(_t(idi, "Pantalla cerrada.", "Screen closed."))
    return 0
