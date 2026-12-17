"""`pqc-scan arreglar pendientes`: de los hallazgos de configuración a los arreglos que ya existen.

Lee un resultado (`--resultados RES.json`) o el último del historial local (`--historial`), junta los
hallazgos de archivos de configuración (PQC-IAC-*, TLS de nginx/Apache/HAProxy/Caddy, SSH y PQC-CLOUD-*
en Terraform) y los lista numerados. Nada se aplica en lote ni sin número explícito:

  listar (defecto) -> --uno N (diff) -> [--copia CARPETA] -> --aplicar N -> --deshacer N

`--aplicar N` solo funciona si en esta misma sesión de trabajo (registro `.pqc/arreglos.json`) se mostró el
diff de ese N y el archivo no cambió desde entonces (se compara la huella SHA-256). Si cambió, hay que
pedir el diff otra vez. Todo es local; no usa red.
"""
from __future__ import annotations
from ..estado import crear_carpeta

import datetime as _dt
import difflib
import json
import os
from pathlib import Path

from . import aplicar as _ap
from ..seguro import cargar_json_tope, RutaNoEncontrada, RutaNoPermitida, escribir_atomico, limpio, objetivo_fuera_de_raiz, resolver_en_raiz
from .mensajes import traducir as _msg
from . import validar as _val
from .ssh import proponer_ssh, proponer_ssh_cliente
from .tls import adivinar_tipo, proponer

PREFIJOS = ("PQC-IAC-", "PQC-CLOUD-", "PQC-TLS-", "PQC-SSH-")
# R18.3: reglas de VPN que `arreglar` sabe corregir (ML-KEM en strongSwan, TLS mínimo/grupos/cifrados de OpenVPN)
DEP_ARREGLABLES = {"PQC-DEP-003"}   # R19.13: solo en manifiestos de C/C++ (vcpkg.json, conanfile, CMake, Meson)
# R22.1: reglas de dependencias en manifiestos de Python, Node y Java (`arreglar dependencias`): solo BouncyCastle jdk18on < 1.79 se
# cambia (pom.xml, build.gradle); PyPI/npm, Kyber y jdk15on son guía (estado a_mano): nunca se aplican solos.
# R23.4: NuGet y Cargo (PQC-DEP-021/022/023): BouncyCastle.Cryptography < 2.5.0 y rustls de una serie anterior a 0.23 con versión simple se
# cambian (fuente en project docs R19.19); rustls sin `aws_lc_rs`, Cargo.lock y versiones no simples son guía (a_mano).
DEP_MANIFIESTOS = {"PQC-DEP-001", "PQC-DEP-002", "PQC-DEP-004", "PQC-DEP-021", "PQC-DEP-022", "PQC-DEP-023"}
VPN_ARREGLABLES = {"PQC-VPN-001", "PQC-VPN-002", "PQC-VPN-003", "PQC-VPN-010", "PQC-VPN-012", "PQC-VPN-014"}
MALLA_ARREGLABLES = {"PQC-MALLA-012"}   # R20.3: `ecdhCurves` explícito sin híbrido (Istio, Consul)
NOMBRES_SSH = ("sshd_config",)
K8S_GUIA = {"PQC-K8S-001"}   # R25.7: kubeconfig con `insecure-skip-tls-verify: true` (viene de `red --desde`): solo guía, no se lee ni se edita
# R15.4: reglas de servicios que `arreglar` sabe corregir (PostgreSQL, Redis, Postfix main.cf, Dovecot, MariaDB `tls_version`): versión mínima de TLS
SVC_ARREGLABLES = {"PQC-SVC-003", "PQC-SVC-004", "PQC-SVC-011", "PQC-SVC-021", "PQC-SVC-041", "PQC-SVC-030",
                   "PQC-SVC-050", "PQC-SVC-051", "PQC-SVC-052"}   # R17.6: java.security


def _cargar_resultado(resultados: str | None, historial: str) -> dict:
    if resultados:
        return cargar_json_tope(resultados)
    from ..historial import cargar
    escaneos = [e for e in cargar(historial) if e.get("hallazgos")]
    if not escaneos:
        raise FileNotFoundError(f"no hay resultados en {historial}; usa --resultados RES.json")
    return escaneos[-1]


def _es_cpp(arch: str) -> bool:
    n = Path(arch).name.lower()
    return n in ("vcpkg.json", "conanfile.txt", "conanfile.py", "cmakelists.txt", "meson.build") or n.endswith(".cmake")


def _es_dep_manifiesto(arch: str) -> bool:
    from .deps import tipo_por_nombre
    return tipo_por_nombre(Path(arch).name) is not None


def _tipo(ruta: Path, regla: str, texto: str) -> str | None:
    n = ruta.name.lower()
    if n == "ssh_config" or ruta.parent.name.lower() == "ssh_config.d":
        return "ssh-cliente"
    if n in NOMBRES_SSH or regla.startswith("PQC-SSH-") and ruta.is_file():
        return "ssh"
    return adivinar_tipo(ruta, texto)


def _proponer(tipo: str, texto: str, ruta=None):
    if tipo == "ssh-cliente":
        return proponer_ssh_cliente(texto)
    return proponer_ssh(texto) if tipo == "ssh" else proponer(tipo, texto, ruta)


def es_arreglable(regla: str, arch: str) -> bool:
    """¿Este hallazgo entra a la lista de `arreglar pendientes`? (solo mira la regla y el nombre; no lee el archivo)"""
    return bool(regla.startswith(PREFIJOS) or regla in K8S_GUIA or regla in SVC_ARREGLABLES or regla in VPN_ARREGLABLES
                or regla in MALLA_ARREGLABLES
                or (regla in DEP_ARREGLABLES and _es_cpp(arch))
                or (regla in DEP_MANIFIESTOS and _es_dep_manifiesto(arch)))


def reunir(res: dict, base_extra: str | None = None, solo_base: bool = False) -> list[dict]:
    """Lista estable (ordenada por archivo) de elementos {n, archivo, ruta, tipo, reglas, estado, ...}."""
    # R27.9 (V-1): la raíz de validación es SIEMPRE la que indicó el usuario (`base_extra`, la raíz del MCP) o la carpeta
    # actual; nunca un valor del resultado o del historial. Si el `objetivo` del resultado es una carpeta que cae fuera
    # de esa raíz (realpath), el resultado no es de este proyecto: se rechaza entero, con aviso.
    base = Path(base_extra) if base_extra else Path(".")
    obj = res.get("objetivo")
    if objetivo_fuera_de_raiz(obj, base):
        import sys
        real_base = os.path.realpath(base)
        print(f"Aviso: rechazo este resultado: su objetivo ({limpio(obj)}) no está dentro de la carpeta de trabajo "
              f"({limpio(real_base)}). / Warning: I reject this result: its target ({limpio(obj)}) is not inside the "
              "working folder.", file=sys.stderr)
        return []
    bases = [base]
    porarchivo: dict[str, set[str]] = {}
    for h in res.get("hallazgos", []):
        regla, arch = h.get("regla", ""), h.get("archivo")
        if arch and es_arreglable(regla, arch):
            porarchivo.setdefault(arch, set()).add(regla)
    items = []
    for i, arch in enumerate(sorted(porarchivo), 1):
        # R27.9 (S-02): el `archivo` viene de un resultado o del historial (no confiable): MISMA validación que el
        # MCP y la pantalla de aprobar (`seguro.resolver_en_raiz`): sin `..`, sin absolutas fuera de la raíz,
        # sin enlaces en ningún componente, sin controles ni saltos de línea.
        ruta, raiz, rechazado = None, None, False
        for b in bases:
            try:
                ruta, _ = resolver_en_raiz(b.resolve(), Path(os.path.abspath(b)), arch, True)
                raiz = b.resolve()
                break
            except RutaNoPermitida:
                rechazado = True
            except RutaNoEncontrada:
                pass
        it = {"n": i, "archivo": limpio(arch) if (ruta is None and rechazado) else arch, "ruta": ruta, "raiz": raiz,
              "reglas": sorted(porarchivo[arch]),
              "tipo": None, "estado": "sin_archivo", "propuesta": None, "rechazado": ruta is None and rechazado}
        if K8S_GUIA & set(it["reglas"]):   # no se lee el archivo (trae tokens y llaves); la guía sale aunque no esté aquí
            from .k8s import proponer_kubeconfig
            it["tipo"], it["propuesta"], it["estado"] = "kubeconfig", proponer_kubeconfig(), "a_mano"
        elif ruta is not None:
            texto = ruta.read_bytes().decode("utf-8", errors="surrogateescape")
            it["tipo"] = _tipo(ruta, it["reglas"][0], texto)
            if it["tipo"] is None:
                it["estado"] = "guia"
            else:
                it["propuesta"] = _proponer(it["tipo"], texto, ruta)
                it["estado"] = ("pendiente" if it["propuesta"].hay_cambios else
                            "a_mano" if getattr(it["propuesta"], "a_mano", False) else "al_dia")
        items.append(it)
    return items


def _diff(p, nombre: str, idioma: str = "es") -> str:
    actual, propuesta = ("current", "proposed") if idioma == "en" else ("actual", "propuesta")
    return "".join(difflib.unified_diff(
        p.original.splitlines(keepends=True), p.nuevo.splitlines(keepends=True),
        fromfile=f"{nombre} ({actual})", tofile=f"{nombre} ({propuesta})"))


def _sha(ruta: Path) -> str:
    return _ap._sha(ruta.read_bytes())


def _elegir(items: list[dict], n: int) -> dict:
    it = next((x for x in items if x["n"] == n), None)
    if it is None:
        raise ValueError(f"no existe el arreglo {n}; mira la lista con `pqc-scan arreglar pendientes`")
    return it


def _comando(it: dict) -> str:
    if it["tipo"] == "ssh-cliente":
        return "ssh --cliente"
    return "ssh" if it["tipo"] == "ssh" else f"tls --tipo {it['tipo']}"


def _t(idi: str, es: str, en: str) -> str:
    return en if idi == "en" else es


def listar(items: list[dict], idi: str = "es") -> int:
    pend = [x for x in items if x["estado"] == "pendiente"]
    mano = [x for x in items if x["estado"] == "a_mano"]
    if not pend and mano:
        print(_t(idi, f"Hay {len(mano)} arreglo(s) que requieren decidir a mano (ver abajo); no hay cambios automáticos.",
                 f"There are {len(mano)} fix(es) that need a decision by hand (see below); there are no automatic changes."))
    elif not pend:
        print(_t(idi, "No hay arreglos pendientes.", "There are no pending fixes."))
    else:
        print(_t(idi, f"Arreglos pendientes: {len(pend)}", f"Pending fixes: {len(pend)}"))
    etiquetas = {"pendiente": "", "al_dia": _t(idi, " (ya está al día o aplicado)", " (already up to date or applied)"),
                 "a_mano": _t(idi, " (requiere decidir a mano (solo guía): mira `--uno N`; NO está al día)",
                              " (needs a decision by hand (guide only): see `--uno N`; it is NOT up to date)"),
                 "guia": _t(idi, " (solo guía: no reconozco el tipo de archivo)", " (guide only: I do not recognize the file type)"),
                 "sin_archivo": _t(idi, " (solo guía: el archivo no está en esta computadora)",
                                   " (guide only: the file is not on this computer)")}
    for it in items:
        cambios = (_t(idi, f", {len(it['propuesta'].cambios)} cambio(s)", f", {len(it['propuesta'].cambios)} change(s)")
                   if it["estado"] == "pendiente" else "")
        etiqueta = etiquetas[it["estado"]]
        if it.get("rechazado"):
            etiqueta = _t(idi, " (RECHAZADO: la ruta sale de la carpeta, tiene '..', enlaces o caracteres de control; no la toco)",
                          " (REJECTED: the path leaves the folder, has '..', links or control characters; I do not touch it)")
        print(f"  {it['n']}. [{it['tipo'] or '?'}] {it['archivo']}  ({', '.join(it['reglas'])}){cambios}{etiqueta}")
        if it["estado"] in ("guia", "sin_archivo"):
            print(_t(idi, "       Arréglalo con su guía de la regla (`pqc-scan explicar REGLA`) o a mano.",
                     "       Fix it with the rule's guide (`pqc-scan explicar RULE`) or by hand."))
    if pend:
        print()
        print(_t(idi, "Siguiente: mira un arreglo con `pqc-scan arreglar pendientes --uno N` (diff; no cambia nada).",
                 "Next: look at a fix with `pqc-scan arreglar pendientes --uno N` (diff; it changes nothing)."))
        print(_t(idi, "Aplicar es siempre uno por uno: `--aplicar N`, y solo después de haber visto su diff.",
                 "Applying is always one by one: `--aplicar N`, and only after seeing its diff."))
    return 0


def uno(it: dict, args) -> int:
    idi = getattr(args, "_idioma", "es")
    aviso = _t(idi, "Aviso", "Warning")
    if it["estado"] == "a_mano":
        print(_t(idi, f"Arreglo {it['n']}: {it['archivo']} requiere decidir a mano (no propongo un cambio automático).",
                 f"Fix {it['n']}: {it['archivo']} needs a decision by hand (I do not propose an automatic change)."))
        for a in it["propuesta"].avisos:
            print(f"{aviso}: {_msg(a, idi)}")
        return 0
    if it["estado"] != "pendiente":
        print(_t(idi, f"El arreglo {it['n']} no tiene cambios que proponer ({it['archivo']}).",
                 f"Fix {it['n']} has no changes to propose ({it['archivo']})."))
        return 0
    p, ruta = it["propuesta"], it["ruta"]
    print(_t(idi, f"Arreglo {it['n']}: {it['archivo']}  [{it['tipo']}]", f"Fix {it['n']}: {it['archivo']}  [{it['tipo']}]"))
    for c in p.cambios:
        print(f"  - {_msg(c, idi)}")
    print()
    print(_diff(p, ruta.name, idi), end="")
    print()
    for a in p.avisos:
        print(f"{aviso}: {_msg(a, idi)}")
    nuevo = p.nuevo.encode("utf-8", errors="surrogateescape")
    _registrar_propuesto(ruta, it["tipo"], p.cambios, nuevo, args.registro)
    print()
    if args.copia:
        destino_dir = Path(args.copia)
        crear_carpeta(destino_dir)
        destino = destino_dir / ruta.name
        if destino.resolve() == ruta.resolve():
            raise ValueError("la carpeta de la copia no puede ser la del original")
        escribir_atomico(destino, nuevo, 0o644)   # R27.9: sin seguir enlaces
        _ap.registrar_copia(ruta, destino, it["tipo"], p.cambios, nuevo, args.registro)
        estado, texto = _val.validar_copia(it["tipo"], destino, idi)
        print(_t(idi, f"Copia con el cambio: {destino}  (el original no se tocó)\nPrueba de la copia: {texto}.",
                 f"Copy with the change: {destino}  (the original was not touched)\nTest of the copy: {texto}."))
        if estado == "falla":
            return 1
    print(_t(idi, f"No cambié nada. Si estás de acuerdo: pqc-scan arreglar pendientes --aplicar {it['n']}",
             f"I changed nothing. If you agree: pqc-scan arreglar pendientes --aplicar {it['n']}"))
    return 0


def _registrar_propuesto(ruta: Path, tipo: str, cambios: list[str], nuevo: bytes, registro: str) -> None:
    reg = Path(registro)
    entradas = _ap._leer_registro(reg)
    clave = str(ruta.resolve())
    entradas = [e for e in entradas if not (e.get("modo") == "propuesto" and e.get("archivo") == clave)]
    entradas.append({
        "modo": "propuesto", "archivo": clave, "tipo": tipo, "cambios": cambios,
        "fecha": _dt.datetime.now().isoformat(timespec="seconds"),
        "sha256_antes": _sha(ruta), "sha256_despues": _ap._sha(nuevo),
        "deshecho": True,  # no hay nada que deshacer: solo es el diff que se mostró
    })
    try:
        _ap._guardar_registro(reg, entradas)
    except OSError as e:   # R27.9: `.pqc` es un enlace o sale de la raíz: no se anota; `--aplicar` pedirá ver el diff otra vez
        import sys
        print(f"Aviso: no pude anotar el diff en {registro}: {e} / Warning: I could not record the diff in {registro}: {e}",
              file=sys.stderr)


def revisar_propuesto(it: dict, registro: str) -> str | None:
    """None si se puede aplicar; "sin_diff" si no se vio el diff de este arreglo; "cambio" si el archivo
    (o la propuesta) cambió desde que se vio."""
    ruta = it["ruta"]
    clave = str(ruta.resolve())
    entradas = _ap._leer_registro(Path(registro))
    prop = next((e for e in reversed(entradas) if e.get("modo") == "propuesto" and e.get("archivo") == clave), None)
    if prop is None:
        return "sin_diff"
    nuevo = it["propuesta"].nuevo.encode("utf-8", errors="surrogateescape")
    if prop["sha256_antes"] != _sha(ruta) or prop["sha256_despues"] != _ap._sha(nuevo):
        return "cambio"
    return None


def aplicar_aprobado(it: dict, registro: str) -> tuple[str | None, Path | None]:
    """El ÚNICO camino de escritura de un arreglo aprobado (R27.4): lo usan `arreglar pendientes --aplicar N`
    y la pantalla local `app --aprobar`. Devuelve (problema, respaldo): problema None si se aplicó; "sin_diff"
    o "cambio" (ver `revisar_propuesto`) si no se tocó nada."""
    ruta, p = it["ruta"], it["propuesta"]
    problema = revisar_propuesto(it, registro)
    if problema is not None:
        return problema, None
    nuevo = p.nuevo.encode("utf-8", errors="surrogateescape")
    respaldo = _ap.aplicar(ruta, nuevo, it["tipo"], p.cambios, registro, raiz=it.get("raiz"))
    reg = Path(registro)
    clave = str(ruta.resolve())
    entradas = [e for e in _ap._leer_registro(reg)
                if not (e.get("modo") == "propuesto" and e.get("archivo") == clave)]  # el diff aprobado ya se usó
    _ap._guardar_registro(reg, entradas)
    return None, respaldo


def rechazar(it: dict, registro: str) -> None:
    """Pantalla `app --aprobar`: anota que el dueño rechazó ESTA propuesta (huella del cambio). No toca el original
    ni las copias; quita el "propuesto" para que `--aplicar N` vuelva a pedir el diff. Se revierte borrando la entrada."""
    ruta, p = it["ruta"], it["propuesta"]
    reg = Path(registro)
    clave = str(ruta.resolve())
    entradas = [e for e in _ap._leer_registro(reg)
                if not (e.get("modo") == "propuesto" and e.get("archivo") == clave)]
    entradas.append({
        "modo": "rechazado", "archivo": clave, "tipo": it["tipo"], "cambios": p.cambios,
        "fecha": _dt.datetime.now().isoformat(timespec="seconds"),
        "sha256_despues": _ap._sha(p.nuevo.encode("utf-8", errors="surrogateescape")),
        "deshecho": True,  # nada que deshacer: el original no cambió
    })
    _ap._guardar_registro(reg, entradas)


def aplicar_uno(it: dict, args) -> int:
    idi = getattr(args, "_idioma", "es")
    if it["estado"] != "pendiente":
        print(_t(idi, f"El arreglo {it['n']} no tiene cambios pendientes; no hice nada.",
                 f"Fix {it['n']} has no pending changes; I did nothing."))
        return 0
    problema, respaldo = aplicar_aprobado(it, args.registro)
    if problema == "sin_diff":
        print(_t(idi, f"No apliqué nada: antes tienes que ver el diff del arreglo {it['n']}: "
                 f"pqc-scan arreglar pendientes --uno {it['n']}",
                 f"I applied nothing: first you have to see the diff of fix {it['n']}: "
                 f"pqc-scan arreglar pendientes --uno {it['n']}"), file=_err())
        return 2
    if problema == "cambio":
        print(_t(idi, f"No apliqué nada: {it['archivo']} cambió desde que viste el diff. "
                 f"Míralo otra vez: pqc-scan arreglar pendientes --uno {it['n']}",
                 f"I applied nothing: {it['archivo']} changed since you saw the diff. "
                 f"Look at it again: pqc-scan arreglar pendientes --uno {it['n']}"), file=_err())
        return 2
    print(_t(idi, f"Aplicado el arreglo {it['n']}: {it['archivo']}. Respaldo: {respaldo.name}. Registro: {args.registro}",
             f"Applied fix {it['n']}: {it['archivo']}. Backup: {respaldo.name}. Log: {args.registro}"))
    print(_t(idi, f"Para volver atrás: pqc-scan arreglar pendientes --deshacer {it['n']}",
             f"To go back: pqc-scan arreglar pendientes --deshacer {it['n']}"))
    if it["tipo"] == "ssh-cliente":
        print(_t(idi, "No hay nada que recargar: el cliente lee el archivo en cada conexión. Prueba con `ssh -G HOST` y entrando a "
                 "tus servidores desde otra terminal; si alguno viejo falla, `--deshacer`.",
                 "There is nothing to reload: the client reads the file on every connection. Test with `ssh -G HOST` and by "
                 "logging in to your servers from another terminal; if an old one fails, `--deshacer`."))
    elif it["tipo"] == "ssh":
        print(_t(idi, "Recarga tú sshd (no lo recargo yo). NO cierres esta sesión SSH hasta entrar con otra nueva.",
                 "Reload sshd yourself (I do not). Do NOT close this SSH session until you can log in with a new one."))
    elif it["tipo"] == "terraform-aws":
        print(_t(idi, "Corre tú `terraform plan` y revisa antes de `terraform apply`; no lo hago yo.",
                 "Run `terraform plan` yourself and review before `terraform apply`; I do not do it."))
    elif it["tipo"] in ("postgresql", "redis", "postfix", "dovecot", "mariadb", "java", "strongswan", "openvpn", "cpp", "malla"):
        print(_t(idi, "Reinicia o recarga tú el servicio (no lo hago yo). Para comprobar, vuelve a escanear: `pqc-scan codigo CARPETA`.",
                 "Restart or reload the service yourself (I do not). To check, scan again: `pqc-scan codigo FOLDER`."))
    else:
        print(_t(idi, "Recarga tú el servidor (no lo recargo yo), p. ej. `nginx -s reload` o `systemctl reload ...`.",
                 "Reload the server yourself (I do not), e.g. `nginx -s reload` or `systemctl reload ...`."))
    return 0


def _err():
    import sys
    return sys.stderr


def deshacer_uno(it: dict, args) -> int:
    if it["ruta"] is None:
        raise FileNotFoundError(f"no encuentro {it['archivo']}")
    respaldo = _ap.deshacer(it["ruta"], args.registro, args.forzar)
    idi = getattr(args, "_idioma", "es")
    print(_t(idi, f"Listo: {it['archivo']} volvió a como estaba (respaldo {respaldo.name}).",
             f"Done: {it['archivo']} is back as it was (backup {respaldo.name})."))
    print(_t(idi, "Recarga el servidor (o corre `terraform plan`) otra vez.",
             "Reload the server (or run `terraform plan`) again."))
    return 0


def ejecutar(args) -> int:
    modos = [args.uno is not None, args.aplicar_n is not None, args.deshacer_n is not None]
    if sum(modos) > 1 or (args.listar and any(modos)):
        raise ValueError("usa solo una acción: --listar, --uno N, --aplicar N o --deshacer N")
    if args.copia and args.uno is None:
        raise ValueError("--copia va junto con --uno N")
    res = _cargar_resultado(args.resultados, args.historial)
    items = reunir(res)
    if args.uno is not None:
        return uno(_elegir(items, args.uno), args)
    if args.aplicar_n is not None:
        return aplicar_uno(_elegir(items, args.aplicar_n), args)
    if args.deshacer_n is not None:
        return deshacer_uno(_elegir(items, args.deshacer_n), args)
    return listar(items, getattr(args, "_idioma", "es"))


def registrar(asub) -> None:
    p = asub.add_parser("pendientes", help="Lista los arreglos de configuración pendientes y los aplica uno por uno",
                        description="Sin opciones solo lista. Nunca aplica en lote ni sin número: --uno N muestra el diff, "
                                    "--aplicar N lo aplica (solo si viste ese diff), --deshacer N lo revierte.")
    p.add_argument("--resultados", metavar="RES.json", help="resultado de pqc-scan (JSON)")
    p.add_argument("--historial", default=".pqc/historial", help="carpeta del historial local (usa el último escaneo)")
    p.add_argument("--listar", action="store_true", help="lista los arreglos (por defecto)")
    p.add_argument("--uno", type=int, metavar="N", help="muestra el diff del arreglo N (no cambia nada)")
    p.add_argument("--copia", metavar="CARPETA", help="con --uno: escribe además una copia con el cambio")
    p.add_argument("--aplicar", dest="aplicar_n", type=int, metavar="N", help="aplica el arreglo N (exige haber visto su diff)")
    p.add_argument("--deshacer", dest="deshacer_n", type=int, metavar="N", help="restaura el respaldo del arreglo N")
    p.add_argument("--forzar", action="store_true", help="con --deshacer: restaura aunque el archivo haya cambiado")
    p.add_argument("--registro", default=_ap.REGISTRO_DEFECTO, help="registro local de arreglos")
    p.set_defaults(ejecutar=ejecutar)
