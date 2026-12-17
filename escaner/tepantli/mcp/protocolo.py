"""Servidor MCP (Model Context Protocol) mínimo por stdio, escrito desde cero.

Transporte: un mensaje JSON-RPC 2.0 por línea en stdin; las respuestas salen
por stdout, una por línea. Lo que no es protocolo (avisos, errores internos) va
a stderr, porque stdout es solo para mensajes MCP.

Dos épocas (ver VERSIONES_*): legacy con `initialize` y moderna 2026-07-28 con `server/discover` y `_meta` por petición.

Métodos que entiende: initialize (solo legacy), server/discover (solo moderna), ping (solo legacy), tools/list, tools/call, prompts/list, prompts/get, resources/list, resources/read y las
notificaciones (notifications/initialized, notifications/cancelled...), que
no llevan respuesta.

No usa la red: solo lee stdin y escribe stdout/stderr.
"""
from __future__ import annotations

from ..seguro import cargar_json_texto

import inspect
import json
import queue
import sys
import threading
from typing import Any, BinaryIO, Callable

from ..modelo import VERSION
from . import prompts as _prompts
from .control import Cancelada, Control

# Dos épocas del protocolo (especificación MCP, "Versioning and Compatibility", revisión 2026-07-28):
# - LEGACY: abre con `initialize` (2025-11-25 y anteriores). Se responde la versión pedida si la conocemos; si no, la más nueva nuestra.
# - MODERNA (2026-07-28): sin `initialize`; cada petición trae su versión y capacidades en `_meta`, y `server/discover` anuncia versiones.
# Somos un servidor de las dos épocas ("dual-era"): `initialize` elige la semántica legacy; una petición con
# `_meta["io.modelcontextprotocol/protocolVersion"]` (o `server/discover`) se sirve sin estado según la revisión nueva.
VERSIONES = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")   # legacy (como siempre)
VERSIONES_MODERNAS = ("2026-07-28",)
VERSIONES_TODAS = VERSIONES_MODERNAS + VERSIONES  # lo que anunciamos en server/discover y en UnsupportedProtocolVersion

K_VERSION = "io.modelcontextprotocol/protocolVersion"
K_CAPACIDADES = "io.modelcontextprotocol/clientCapabilities"
K_CLIENTE = "io.modelcontextprotocol/clientInfo"
K_SERVIDOR = "io.modelcontextprotocol/serverInfo"
# Resultados con ttlMs/cacheScope obligatorios (caching.mdx): ttl en ms y alcance. Lo estático por proceso dura una hora;
# lo que depende del proyecto (recursos) siempre está "vencido" (0).
CACHEABLES = {"server/discover": (3600000, "public"), "tools/list": (3600000, "public"),
              "prompts/list": (3600000, "public"), "resources/list": (0, "private"), "resources/read": (0, "private")}

ERROR_PARSEO = -32700
PETICION_INVALIDA = -32600
METODO_NO_EXISTE = -32601
PARAMETROS_INVALIDOS = -32602
ERROR_INTERNO = -32603
RECURSO_NO_EXISTE = -32002  # revisiones legacy; la 2026-07-28 lo reemplaza por -32602 y prohíbe emitir -32002
VERSION_NO_SOPORTADA = -32022  # UnsupportedProtocolVersionError (schema 2026-07-28)


class ErrorRPC(Exception):
    def __init__(self, codigo: int, mensaje: str, data: Any = None):
        super().__init__(mensaje)
        self.codigo = codigo
        self.mensaje = mensaje
        self.data = data


class Servidor:
    """Despacha mensajes JSON-RPC hacia las herramientas.

    `herramientas`: lista de dicts {name, description, inputSchema}.
    `llamar(nombre, argumentos) -> (dict_resultado, es_error)`.
    """

    def __init__(self, herramientas: list[dict], llamar: Callable[..., tuple[dict, bool]],
                 instrucciones: str = "", recursos: Any = None, solo_lectura: bool = False):
        self.herramientas = herramientas
        self.nombres = {h["name"] for h in herramientas}
        self.llamar = llamar
        self.instrucciones = instrucciones
        self.solo_lectura = solo_lectura
        self.recursos = recursos  # objeto con listar_recursos() y leer_recurso(uri) (o None)
        self.enviar: Callable[[dict], None] | None = None  # lo pone `correr`: avisos sin esperar la respuesta
        self._id_actual: Any = None          # id de la petición que se está atendiendo
        self._control: Control | None = None  # su control (cancelación y tiempo)
        self._cancelados: set = set()        # ids que el cliente canceló antes de que empezaran
        try:
            self._acepta_control = "control" in inspect.signature(llamar).parameters
        except (TypeError, ValueError):
            self._acepta_control = False

    # ------------------------------------------------------------ métodos
    def _initialize(self, params: dict) -> dict:
        pedida = params.get("protocolVersion")
        version = pedida if pedida in VERSIONES else VERSIONES[0]
        res = {
            "protocolVersion": version,
            "capabilities": self._capacidades(),
            "serverInfo": {"name": "pqc-scan", "title": "Tepantli (pqc-scan)", "version": VERSION},
        }
        if self.solo_lectura:
            res["serverInfo"]["title"] += " - solo lectura"
            res["serverInfo"]["readOnly"] = True
        if self.instrucciones:
            res["instructions"] = self.instrucciones
        return res

    def _capacidades(self) -> dict:
        c = {"tools": {"listChanged": False}, "prompts": {"listChanged": False}}
        if self.recursos is not None:
            c["resources"] = {"subscribe": False, "listChanged": False}
        return c

    def _recursos_leer(self, params: dict, moderna: bool = False) -> dict:
        uri = params.get("uri")
        if not isinstance(uri, str):
            raise ErrorRPC(PARAMETROS_INVALIDOS, "falta 'uri'")
        try:
            return {"contents": [self.recursos.leer_recurso(uri)]}
        except Exception as e:  # noqa: BLE001
            if type(e).__name__ == "RecursoNoExiste":
                # Legacy: -32002 "Resource not found". 2026-07-28: -32602 (SEP-2164; prohíbe emitir -32002).
                raise ErrorRPC(PARAMETROS_INVALIDOS if moderna else RECURSO_NO_EXISTE,
                               f"recurso desconocido: {uri}") from None
            raise

    def _progreso_para(self, params: dict):
        """Si el cliente mandó `_meta.progressToken`, devuelve una función que avisa el avance."""
        meta = params.get("_meta")
        token = meta.get("progressToken") if isinstance(meta, dict) else None
        if self.enviar is None or not isinstance(token, (str, int)) or isinstance(token, bool):
            return None
        estado = {"ultimo": 0}

        def avisar(hechos: int, total: int) -> None:
            paso = max(1, total // 20)  # como mucho ~20 avisos por escaneo
            if hechos != total and hechos % paso:
                return
            if hechos <= estado["ultimo"]:
                return
            estado["ultimo"] = hechos
            self.enviar({"jsonrpc": "2.0", "method": "notifications/progress",
                         "params": {"progressToken": token, "progress": hechos, "total": total,
                                    "message": f"Revisados {hechos} de {total} archivos"}})
        return avisar

    def _tools_call(self, params: dict) -> dict:
        nombre = params.get("name")
        argumentos = params.get("arguments") or {}
        if nombre not in self.nombres:
            raise ErrorRPC(PARAMETROS_INVALIDOS, f"herramienta desconocida: {nombre}")
        if not isinstance(argumentos, dict):
            raise ErrorRPC(PARAMETROS_INVALIDOS, "'arguments' debe ser un objeto")
        progreso = self._progreso_para(params) if nombre == "escanear" else None
        if self._id_actual is not None and self._id_actual in self._cancelados:
            raise Cancelada()
        kw: dict = {}
        if progreso:
            kw["progreso"] = progreso
        if self._acepta_control:
            self._control = kw["control"] = Control()
            if self._id_actual in self._cancelados:
                self._control.cancelar()
        datos, es_error = self.llamar(nombre, argumentos, **kw)
        if self._control is not None and self._control.cancelado.is_set():
            raise Cancelada()
        texto = json.dumps(datos, ensure_ascii=False, indent=2)
        if len(texto) > 20000:  # respuestas grandes: sin sangría, para no inflar el contexto de la IA
            texto = json.dumps(datos, ensure_ascii=False, separators=(",", ":"))
        res = {"content": [{"type": "text", "text": texto}], "isError": bool(es_error)}
        if not es_error:
            res["structuredContent"] = datos
        return res

    def _prompts_get(self, params: dict) -> dict:
        nombre = params.get("name")
        argumentos = params.get("arguments") or {}
        if not isinstance(argumentos, dict):
            raise ErrorRPC(PARAMETROS_INVALIDOS, "'arguments' debe ser un objeto")
        try:
            return _prompts.obtener(str(nombre), argumentos)
        except _prompts.PromptNoExiste:
            raise ErrorRPC(PARAMETROS_INVALIDOS, f"prompt desconocido: {nombre}") from None
        except ValueError as e:
            raise ErrorRPC(PARAMETROS_INVALIDOS, str(e)) from None

    # ------------------------------------------------------------ época moderna (2026-07-28)
    def _info_servidor(self) -> dict:
        info = {"name": "pqc-scan", "title": "Tepantli (pqc-scan)", "version": VERSION}
        if self.solo_lectura:
            info["title"] += " - solo lectura"
            info["readOnly"] = True
        return info

    def _validar_moderna(self, params: dict) -> None:
        """Campos por petición de `_meta` (basic/index.mdx, "Per-request protocol fields"): versión y capacidades son
        obligatorias (falta -> -32602); una versión que no hablamos -> UnsupportedProtocolVersionError (-32022)."""
        meta = params.get("_meta")
        if not isinstance(meta, dict) or not isinstance(meta.get(K_VERSION), str):
            raise ErrorRPC(PARAMETROS_INVALIDOS, f"falta _meta['{K_VERSION}'] (texto): la revisión 2026-07-28 la exige en cada petición")
        pedida = meta[K_VERSION]
        if pedida not in VERSIONES_MODERNAS:
            # Por confirmar: la especificación no dice qué hacer si una petición con `_meta` trae una versión legacy
            # (p. ej. 2025-11-25). Opción compatible: rechazar con la lista completa; ese cliente debe usar `initialize`.
            raise ErrorRPC(VERSION_NO_SOPORTADA, "Unsupported protocol version",
                           {"supported": list(VERSIONES_TODAS), "requested": pedida})
        if not isinstance(meta.get(K_CAPACIDADES), dict):
            raise ErrorRPC(PARAMETROS_INVALIDOS, f"falta _meta['{K_CAPACIDADES}'] (objeto, puede ir vacío)")
        if K_CLIENTE in meta and not isinstance(meta[K_CLIENTE], dict):
            raise ErrorRPC(PARAMETROS_INVALIDOS, f"_meta['{K_CLIENTE}'] debe ser un objeto con name y version")

    def _despachar_moderna(self, metodo: str, params: dict) -> dict:
        if metodo == "server/discover":
            res = {"supportedVersions": list(VERSIONES_TODAS), "capabilities": self._capacidades_modernas()}
            if self.instrucciones:
                res["instructions"] = self.instrucciones
                if self.solo_lectura:
                    res["instructions"] += " (servidor en modo SOLO LECTURA)"
        elif metodo == "tools/list":
            res = {"tools": self.herramientas}
        elif metodo == "prompts/list":
            res = {"prompts": _prompts.PROMPTS}
        elif metodo == "prompts/get":
            res = self._prompts_get(params)
        elif metodo == "resources/list" and self.recursos is not None:
            res = {"resources": self.recursos.listar_recursos()}
        elif metodo == "resources/read" and self.recursos is not None:
            res = self._recursos_leer(params, moderna=True)
        elif metodo == "tools/call":
            res = self._tools_call(params)
        else:  # `ping`, `logging/setLevel` y `resources/subscribe` ya no existen; `subscriptions/listen` no se ofrece (sin listChanged)
            raise ErrorRPC(METODO_NO_EXISTE, f"método no soportado: {metodo}")
        res = dict(res)
        res["resultType"] = "complete"
        meta_res = dict(res.get("_meta") or {})
        meta_res[K_SERVIDOR] = self._info_servidor()
        res["_meta"] = meta_res
        if metodo in CACHEABLES:
            res["ttlMs"], res["cacheScope"] = CACHEABLES[metodo]
        return res

    def _capacidades_modernas(self) -> dict:
        c = {"tools": {}, "prompts": {}}
        if self.recursos is not None:
            c["resources"] = {}
        return c

    def atender(self, mensaje: Any) -> dict | None:
        """Procesa un mensaje ya decodificado. Devuelve la respuesta o None (notificación)."""
        if not isinstance(mensaje, dict) or mensaje.get("jsonrpc") != "2.0":
            return _error(None, PETICION_INVALIDA, "se esperaba un objeto JSON-RPC 2.0")
        es_notificacion = "id" not in mensaje
        ident = mensaje.get("id")
        metodo = mensaje.get("method")
        if not isinstance(metodo, str):
            # Una respuesta del cliente (no pedimos nada) o basura: no se contesta.
            return None if es_notificacion or "result" in mensaje or "error" in mensaje else \
                _error(ident, PETICION_INVALIDA, "falta 'method'")
        params = mensaje.get("params") or {}
        if es_notificacion:
            if metodo == "notifications/cancelled":
                self.cancelar(params.get("requestId") if isinstance(params, dict) else None)
            return None  # initialized, cancelled, etc.: nada que responder
        self._id_actual = ident
        try:
            if not isinstance(params, dict):
                raise ErrorRPC(PARAMETROS_INVALIDOS, "'params' debe ser un objeto")
            meta = params.get("_meta")
            moderna = metodo != "initialize" and (metodo == "server/discover" or (isinstance(meta, dict) and K_VERSION in meta))
            if moderna:
                self._validar_moderna(params)
                resultado = self._despachar_moderna(metodo, params)
            elif metodo == "initialize":
                resultado = self._initialize(params)
            elif metodo == "ping":
                resultado = {}
            elif metodo == "tools/list":
                resultado = {"tools": self.herramientas}
            elif metodo == "prompts/list":
                resultado = {"prompts": _prompts.PROMPTS}
            elif metodo == "prompts/get":
                resultado = self._prompts_get(params)
            elif metodo == "resources/list" and self.recursos is not None:
                resultado = {"resources": self.recursos.listar_recursos()}
            elif metodo == "resources/read" and self.recursos is not None:
                resultado = self._recursos_leer(params)
            elif metodo == "tools/call":
                resultado = self._tools_call(params)
            else:
                raise ErrorRPC(METODO_NO_EXISTE, f"método no soportado: {metodo}")
        except Cancelada:
            return None  # la especificación pide no contestar una petición cancelada
        except ErrorRPC as e:
            return _error(ident, e.codigo, e.mensaje, e.data)
        except Exception as e:  # noqa: BLE001
            print(f"pqc-scan mcp: error interno: {e!r}", file=sys.stderr)
            return _error(ident, ERROR_INTERNO, "error interno del servidor")
        finally:
            self._id_actual = None
            self._control = None
            self._cancelados.discard(ident)
        return {"jsonrpc": "2.0", "id": ident, "result": resultado}

    def cancelar(self, ident: Any) -> None:
        """`notifications/cancelled`: para la petición en curso o recuerda que esa no debe empezar."""
        if ident is None or isinstance(ident, (dict, list)):
            return
        if self._control is not None and self._id_actual == ident:
            self._control.cancelar()
        elif len(self._cancelados) < 1000:
            self._cancelados.add(ident)

    def atender_linea(self, linea: bytes) -> list[dict]:
        linea = linea.strip()
        if not linea:
            return []
        try:
            mensaje = cargar_json_texto(linea, "mcp")
        except (UnicodeDecodeError, ValueError, RecursionError):  # R41 (F41-08): ValueError = JSONDecodeError + número de miles de dígitos
            return [_error(None, ERROR_PARSEO, "JSON inválido")]
        if isinstance(mensaje, list):  # lote (versiones 2025-03-26 y anteriores)
            if not mensaje:
                return [_error(None, PETICION_INVALIDA, "lote vacío")]
            return [r for r in (self.atender(m) for m in mensaje) if r is not None]
        r = self.atender(mensaje)
        return [r] if r is not None else []

    def correr(self, entrada: BinaryIO, salida: BinaryIO) -> None:
        """Lee hasta que el cliente cierre stdin.

        Un hilo lector separa los mensajes: así un `notifications/cancelled` se atiende mientras otra llamada
        (un escaneo largo) sigue corriendo. Las peticiones se procesan de a una, en orden.
        """
        def escribir(dato: dict) -> None:
            salida.write(json.dumps(dato, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n")
            salida.flush()
        self.enviar = escribir
        cola: queue.Queue = queue.Queue()

        def lector() -> None:
            try:
                for linea in entrada:
                    if b"notifications/cancelled" in linea:
                        try:
                            m = cargar_json_texto(linea, "mcp")
                            if isinstance(m, dict) and m.get("method") == "notifications/cancelled" and "id" not in m:
                                p = m.get("params")
                                self.cancelar(p.get("requestId") if isinstance(p, dict) else None)
                                continue
                        except (UnicodeDecodeError, ValueError, RecursionError):  # R41 (F41-08): ValueError = JSONDecodeError + número de miles de dígitos
                            pass
                    cola.put(linea)
            finally:
                cola.put(None)
        threading.Thread(target=lector, daemon=True).start()
        while True:
            linea = cola.get()
            if linea is None:
                break
            respuestas = self.atender_linea(linea)
            if not respuestas:
                continue
            datos = respuestas if len(respuestas) > 1 else respuestas[0]
            salida.write(json.dumps(datos, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n")
            salida.flush()


def _error(ident: Any, codigo: int, mensaje: str, data: Any = None) -> dict:
    e = {"code": codigo, "message": mensaje}
    if data is not None:
        e["data"] = data
    return {"jsonrpc": "2.0", "id": ident, "error": e}
