"""Subcomandos `pqc-scan arreglar tls|ssh ARCHIVO [--aplicar|--copia CARPETA] [--verificar DOM]` y `arreglar certificado`.

Por defecto solo MUESTRA la propuesta como diff unificado: no cambia nada.
"""
from __future__ import annotations
from ..estado import crear_carpeta

import difflib
from pathlib import Path

from . import aplicar as _ap
from . import certificado as _cert
from . import verificar as _ver
from . import codigo as _cod
from . import iis as _iis
from . import pendientes as _pend
from . import recetas_cli as _recetas_cli
from . import plan as _plan_cambio
from . import simulador as _sim
from . import validar as _val
from .mensajes import traducir as _msg
from .ssh import guia_llaves_host, proponer_ssh, proponer_ssh_cliente
from .tls import TIPOS, adivinar_tipo, proponer
from .servicios import TIPOS_SERVICIO as SERVICIOS


def _idi(args) -> str:
    return getattr(args, "_idioma", "es")


def _t(args, es: str, en: str) -> str:
    """El texto fijo en el idioma pedido (el par ES/EN vive aquí, en la fuente)."""
    return en if _idi(args) == "en" else es


def _diff(p, nombre: str, idioma: str = "es") -> str:
    actual, propuesta = ("current", "proposed") if idioma == "en" else ("actual", "propuesta")
    return "".join(difflib.unified_diff(
        p.original.splitlines(keepends=True), p.nuevo.splitlines(keepends=True),
        fromfile=f"{nombre} ({actual})", tofile=f"{nombre} ({propuesta})"))


def _tls(args) -> int:
    return _flujo(args, "tls")


def _dependencias(args) -> int:
    """C/C++ (R19.13) y Python, Node y Java (R21.4): el tipo sale del nombre del archivo."""
    if not args.deshacer:
        texto = Path(args.archivo).read_bytes().decode("utf-8", errors="surrogateescape")
        args.tipo = adivinar_tipo(args.archivo, texto)
        if args.tipo not in ("cpp", "deps-python", "deps-node", "deps-java", "deps-nuget", "deps-cargo"):
            raise ValueError(f"no reconozco {args.archivo} como archivo de dependencias; usa vcpkg.json, conanfile.txt/py, CMakeLists.txt, meson.build, "
                             "requirements.txt, pyproject.toml, package.json, pom.xml, build.gradle(.kts), *.csproj, packages.config, Cargo.toml o Cargo.lock")
    return _flujo(args, "tls")


def _java(args) -> int:
    args.tipo = "java"
    return _flujo(args, "tls")


def _vpn(args) -> int:
    if args.tipo is None and not args.deshacer:
        texto = Path(args.archivo).read_bytes().decode("utf-8", errors="surrogateescape")
        args.tipo = adivinar_tipo(args.archivo, texto)
        if args.tipo not in ("strongswan", "openvpn"):
            raise ValueError(f"no reconozco {args.archivo} como archivo de strongSwan u OpenVPN; indícalo con --tipo (strongswan|openvpn)")
    return _flujo(args, "tls")


def _malla(args) -> int:
    args.tipo = "malla"
    return _flujo(args, "tls")


def _servicios(args) -> int:
    if args.tipo is None and not args.deshacer:
        texto = Path(args.archivo).read_bytes().decode("utf-8", errors="surrogateescape")
        args.tipo = adivinar_tipo(args.archivo, texto)
        if args.tipo not in SERVICIOS:
            raise ValueError(f"no reconozco {args.archivo} como archivo de un servicio; indícalo con --tipo ({'|'.join(SERVICIOS)})")
    return _flujo(args, "tls")


def _ssh(args) -> int:
    return _flujo(args, "ssh")


def _flujo(args, que: str) -> int:
    ruta = Path(args.archivo)
    if args.deshacer:
        respaldo = _ap.deshacer(ruta, args.registro, args.forzar)
        print(_t(args, f"Listo: {ruta} volvió a como estaba (respaldo {respaldo.name}).",
                 f"Done: {ruta} is back as it was (backup {respaldo.name})."))
        print(_t(args, "Recuerda recargar el servidor o correr `terraform plan` otra vez.",
                 "Remember to reload the server or run `terraform plan` again."))
        return 0

    if args.verificar and not (args.aplicar or args.copia):
        raise ValueError("--verificar va junto con --aplicar o --copia (comprueba el servidor ya cambiado)")
    if args.copia and args.aplicar:
        raise ValueError("--copia no toca el original; usa --copia o --aplicar, no los dos")

    datos = ruta.read_bytes()
    texto = datos.decode("utf-8", errors="surrogateescape")
    cliente = que == "ssh" and getattr(args, "cliente", False)
    if que == "ssh" and getattr(args, "llaves_host", False):
        print(_t(args, "Guía para rotar las llaves de host (no se ejecuta nada ni se cambia el archivo):",
                 "Guide to rotate the host keys (nothing is run and the file is not changed):"))
        for g in guia_llaves_host(texto, _idi(args)):
            print(f"  {g}")
        return 0
    if cliente and args.verificar:
        raise ValueError("--verificar lee un servidor SSH; no aplica a --cliente (usa `ssh -G HOST` para ver lo que usará tu cliente)")
    tipo = "ssh-cliente" if cliente else "ssh" if que == "ssh" else (args.tipo or adivinar_tipo(ruta, texto))
    if not tipo:
        raise ValueError(f"no sé qué tipo de archivo es {ruta}; indícalo con --tipo ({'|'.join(TIPOS)})")
    if tipo in SERVICIOS and args.verificar:
        raise ValueError("--verificar comprueba X25519MLKEM768 por red y no aplica a servicios (PostgreSQL, Redis, Postfix, Dovecot, MariaDB): vuelve a escanear con `pqc-scan codigo`")
    if que == "ssh":
        p = proponer_ssh_cliente(texto) if cliente else proponer_ssh(texto)
    elif tipo == "postgresql" and getattr(args, "min_tls", None):
        from .servicios import proponer_postgresql
        p = proponer_postgresql(texto, "TLSv" + args.min_tls)
    else:
        if getattr(args, "min_tls", None):
            raise ValueError("--min-tls solo aplica a PostgreSQL (--tipo postgresql)")
        p = proponer(tipo, texto, ruta)

    print(f"Tipo: {tipo}")
    if not p.hay_cambios:
        print(_t(args, "Nada que cambiar: ya está al día (o no hay nada que pueda arreglar solo).",
                 "Nothing to change: it is already up to date (or there is nothing I can fix on my own)."))
    else:
        print(_t(args, "Cambios propuestos:", "Proposed changes:"))
        for c in p.cambios:
            print(f"  - {_msg(c, _idi(args))}")
        print()
        print(_diff(p, ruta.name, _idi(args)), end="")
    if p.avisos:
        print()
        for a in p.avisos:
            print(f"{_t(args, 'Aviso', 'Warning')}: {_msg(a, _idi(args))}")

    if not p.hay_cambios:
        return 0
    if getattr(args, "clientes", None):
        print()
        _simular_antes_de_aprobar(args, tipo, texto, p.nuevo)
    if args.copia:
        return _en_copia(args, ruta, tipo, p, que)
    if not args.aplicar:
        print()
        print(_t(args, "No cambié nada. Para aplicar: agrega --aplicar (se guarda un respaldo y puedes usar --deshacer).",
                 "I changed nothing. To apply: add --aplicar (a backup is saved and you can use --deshacer)."))
        return 0

    respaldo = _ap.aplicar(ruta, p.nuevo.encode("utf-8", errors="surrogateescape"), tipo, p.cambios, args.registro)
    print()
    print(_t(args, f"Aplicado. Respaldo: {respaldo.name}. Registro: {args.registro}",
             f"Applied. Backup: {respaldo.name}. Log: {args.registro}"))
    print(_t(args, f"Para volver atrás: pqc-scan arreglar {que} {args.archivo} --deshacer",
             f"To go back: pqc-scan arreglar {que} {args.archivo} --deshacer"))
    if cliente:
        print(_t(args, "Prueba con `ssh -G HOST` y entrando a tus servidores desde otra terminal; si alguno viejo falla, `--deshacer`.",
                 "Test with `ssh -G HOST` and by logging in to your servers from another terminal; if an old one fails, `--deshacer`."))
        return 0
    if que == "ssh":
        print(_t(args, "Recarga tú sshd (no lo recargo yo): `systemctl reload sshd`. NO cierres esta sesión SSH hasta "
                 "entrar con otra nueva; si falla, `--deshacer` desde esta.",
                 "Reload sshd yourself (I do not): `systemctl reload sshd`. Do NOT close this SSH session until "
                 "you can log in with a new one; if it fails, `--deshacer` from this one."))
    elif tipo in SERVICIOS:
        print(_t(args, "Reinicia o recarga tú el servicio (no lo hago yo). Para comprobar, vuelve a escanear: `pqc-scan codigo CARPETA`.",
                 "Restart or reload the service yourself (I do not). To check, scan again: `pqc-scan codigo FOLDER`."))
        return 0
    else:
        print(_t(args, "Recarga tú el servidor (no lo recargo yo), p. ej. `nginx -s reload` o `systemctl reload ...`.",
                 "Reload the server yourself (I do not), e.g. `nginx -s reload` or `systemctl reload ...`."))
    if args.verificar:
        v = _ver.verificar_ssh(args.verificar) if que == "ssh" else _ver.verificar(args.verificar)
        _ap.anotar_verificacion(ruta, v, args.registro)
        print((_ver.explicar_ssh if que == "ssh" else _ver.explicar)(v, _idi(args)))
        print(_t(args, f"Resultado anotado en {args.registro}", f"Result noted in {args.registro}"))
        return 0 if v["resultado"] == "si" else 1
    if que == "ssh":
        print(_t(args, "Después comprueba desde otra sesión: "
                 "pqc-scan red SERVIDOR:22  (debe ofrecer mlkem768x25519-sha256 o sntrup761x25519-sha512@openssh.com).",
                 "Afterwards check from another session: "
                 "pqc-scan red SERVER:22  (it must offer mlkem768x25519-sha256 or sntrup761x25519-sha512@openssh.com)."))
        return 0
    print(_t(args, "Después comprueba que de verdad se negocia X25519MLKEM768: "
             f"pqc-scan arreglar {que} {args.archivo} --aplicar --verificar DOMINIO  (o: pqc-scan red DOMINIO)",
             "Afterwards check that X25519MLKEM768 is really negotiated: "
             f"pqc-scan arreglar {que} {args.archivo} --aplicar --verificar DOMAIN  (or: pqc-scan red DOMAIN)"))
    return 0


def _simular_antes_de_aprobar(args, tipo: str, original: str, nuevo: str) -> None:
    """O-062 #10: con `--clientes`, la tabla de quién pasa y quién falla con la propuesta (local, solo informa)."""
    if tipo not in ("nginx", "apache"):
        print(_t(args, "La simulación con --clientes por ahora lee nginx y Apache; para otro servidor usa `pqc-scan arreglar simular --perfil`.",
                 "The --clientes simulation reads nginx and Apache for now; for another server use `pqc-scan arreglar simular --perfil`."))
        return
    antes, _ = _sim.perfil_de_config(tipo, original, "actual")
    despues, _ = _sim.perfil_de_config(tipo, nuevo, "propuesta")
    clientes, meta = _sim.leer_clientes(args.clientes)
    if not clientes:
        print(_t(args, "La lista de --clientes no trae clientes: no se simuló nada.", "The --clientes list has no clients: nothing was simulated."))
        return
    print(_sim.explicar(_sim.simular(clientes, despues, antes), meta, _idi(args)))


def _en_copia(args, ruta: Path, tipo: str, p, que: str = "tls") -> int:
    destino_dir = Path(args.copia)
    crear_carpeta(destino_dir)
    destino = destino_dir / ruta.name
    if destino.resolve() == ruta.resolve():
        raise ValueError("la carpeta de la copia no puede ser la del original")
    nuevo = p.nuevo.encode("utf-8", errors="surrogateescape")
    destino.write_bytes(nuevo)
    _ap.registrar_copia(ruta, destino, tipo, p.cambios, nuevo, args.registro)
    print()
    print(_t(args, f"Copia con el cambio: {destino}  (el original no se tocó)",
             f"Copy with the change: {destino}  (the original was not touched)"))
    estado, texto = _val.validar_copia(tipo, destino, _idi(args))
    print(_t(args, f"Prueba de la copia: {texto}.", f"Test of the copy: {texto}."))
    if estado == "falla":
        return 1
    print(_t(args, "Siguiente: súbela a tu servidor de pruebas, recarga ahí y revisa. Flujo completo:",
             "Next: upload it to your test server, reload there and check. Full flow:"))
    print(_t(args, "  probar en copia -> diff -> aprobar -> aplicar -> verificar (ver escaner/tepantli/migracion/FLUJO.md)",
             "  test on a copy -> diff -> approve -> apply -> verify (see escaner/tepantli/migracion/FLUJO.md)"))
    if args.verificar:
        v = _ver.verificar_ssh(args.verificar) if que == "ssh" else _ver.verificar(args.verificar)
        _ap.anotar_verificacion(ruta, v, args.registro, copia=True)
        print((_ver.explicar_ssh if que == "ssh" else _ver.explicar)(v, _idi(args)))
        return 0 if v["resultado"] == "si" else 1
    return 0


def _certificado(args) -> int:
    _cert.imprimir(_cert.guia(args.archivo), _idi(args))
    return 0


def registrar(sub) -> None:
    a = sub.add_parser("arreglar", help="Propone (y si lo pides, aplica) arreglos postcuánticos")
    asub = a.add_subparsers(dest="que", required=True)
    t = asub.add_parser("tls", help="Configuración TLS: nginx, Apache, Caddy, HAProxy, Terraform AWS",
                        description="Sin --aplicar solo muestra la propuesta como diff; no cambia nada.")
    t.add_argument("archivo", metavar="ARCHIVO")
    t.add_argument("--tipo", choices=TIPOS, help="si no se indica, se adivina por el nombre y el contenido")
    g = t.add_mutually_exclusive_group()
    g.add_argument("--aplicar", action="store_true", help="escribe el cambio (guarda respaldo y registro)")
    g.add_argument("--deshacer", action="store_true", help="restaura el último respaldo")
    t.add_argument("--forzar", action="store_true", help="con --deshacer: restaura aunque el archivo haya cambiado")
    t.add_argument("--copia", metavar="CARPETA",
                   help="escribe el cambio en una copia dentro de CARPETA (para probar en un servidor de pruebas); no toca el original")
    t.add_argument("--verificar", metavar="DOMINIO[:PUERTO]",
                   help="tras --aplicar/--copia, comprueba por red (solo hacia ese objetivo) que se negocia X25519MLKEM768")
    t.add_argument("--registro", default=_ap.REGISTRO_DEFECTO, help="registro local de arreglos")
    t.add_argument("--clientes", metavar="LISTA",
                   help="antes de aprobar: simula con tu lista de clientes (registro de nginx o CSV) quién pasa y quién falla con la propuesta; solo nginx y Apache, local")
    t.add_argument("--min-tls", choices=("1.2", "1.3"), default=None,
                   help="solo PostgreSQL: versión mínima de TLS que se escribe en ssl_min_protocol_version (por defecto 1.2)")
    t.set_defaults(ejecutar=_tls)
    sv = asub.add_parser("servicios", help="Servicios: PostgreSQL, Redis, Postfix (main.cf), Dovecot y MariaDB: versión mínima de TLS",
                         description="Igual que `arreglar tls --tipo postgresql|redis|postfix|dovecot|mariadb`. Sin --aplicar solo muestra la propuesta como diff; no cambia nada.")
    sv.add_argument("archivo", metavar="ARCHIVO")
    sv.add_argument("--tipo", choices=SERVICIOS, help="si no se indica, se adivina por el nombre del archivo")
    gs = sv.add_mutually_exclusive_group()
    gs.add_argument("--aplicar", action="store_true", help="escribe el cambio (guarda respaldo y registro)")
    gs.add_argument("--deshacer", action="store_true", help="restaura el último respaldo")
    sv.add_argument("--forzar", action="store_true", help="con --deshacer: restaura aunque el archivo haya cambiado")
    sv.add_argument("--copia", metavar="CARPETA", help="escribe el cambio en una copia dentro de CARPETA; no toca el original")
    sv.add_argument("--registro", default=_ap.REGISTRO_DEFECTO, help="registro local de arreglos")
    sv.add_argument("--min-tls", choices=("1.2", "1.3"), default=None,
                    help="solo PostgreSQL: versión mínima de TLS que se escribe en ssl_min_protocol_version (por defecto 1.2)")
    sv.set_defaults(ejecutar=_servicios, verificar=None)
    dp = asub.add_parser("dependencias", help="Dependencias de C/C++, Python, Node, Java, NuGet y Cargo: sube OpenSSL a 3.5 (C/C++), BouncyCastle a 1.79 (Java), BouncyCastle.Cryptography a 2.5.0 (NuGet) y rustls a 0.23.22 (Cargo); lo demás es guía",
                         description="Igual que `arreglar tls --tipo cpp|deps-python|deps-node|deps-java|deps-nuget|deps-cargo`; el tipo se adivina por el nombre del archivo (vcpkg.json, conanfile.txt/py, "
                                     "CMakeLists.txt, meson.build, requirements.txt, pyproject.toml, package.json, pom.xml, build.gradle, *.csproj, packages.config, Cargo.toml). Sin --aplicar solo muestra "
                                     "la propuesta como diff; no cambia nada. Versiones exactas, FetchContent, SHA y toda librería sin versión mínima con fuente quedan como guía. "
                                     "No ejecuta pip, npm, mvn ni gradle.")
    dp.add_argument("archivo", metavar="ARCHIVO")
    gd = dp.add_mutually_exclusive_group()
    gd.add_argument("--aplicar", action="store_true", help="escribe el cambio (guarda respaldo y registro)")
    gd.add_argument("--deshacer", action="store_true", help="restaura el último respaldo")
    dp.add_argument("--forzar", action="store_true", help="con --deshacer: restaura aunque el archivo haya cambiado")
    dp.add_argument("--copia", metavar="CARPETA", help="escribe el cambio en una copia dentro de CARPETA; no toca el original")
    dp.add_argument("--registro", default=_ap.REGISTRO_DEFECTO, help="registro local de arreglos")
    dp.set_defaults(ejecutar=_dependencias, verificar=None, min_tls=None)
    jv = asub.add_parser("java", help="java.security: jdk.tls.disabledAlgorithms (TLSv1, TLSv1.1) y jdk.certpath.disabledAlgorithms (SHA1, RSA keySize < 2048)",
                         description="Igual que `arreglar tls --tipo java`. Sin --aplicar solo muestra la propuesta como diff; no cambia nada. "
                                     "Puede romper conexiones con sistemas viejos: pruébalo primero con --copia.")
    jv.add_argument("archivo", metavar="java.security")
    gj = jv.add_mutually_exclusive_group()
    gj.add_argument("--aplicar", action="store_true", help="escribe el cambio (guarda respaldo y registro)")
    gj.add_argument("--deshacer", action="store_true", help="restaura el último respaldo")
    jv.add_argument("--forzar", action="store_true", help="con --deshacer: restaura aunque el archivo haya cambiado")
    jv.add_argument("--copia", metavar="CARPETA", help="escribe el cambio en una copia dentro de CARPETA; no toca el original")
    jv.add_argument("--registro", default=_ap.REGISTRO_DEFECTO, help="registro local de arreglos")
    jv.set_defaults(ejecutar=_java, verificar=None, min_tls=None)
    vp = asub.add_parser("vpn", help="VPN: strongSwan (swanctl.conf: agrega ML-KEM a proposals) y OpenVPN (tls-version-min, tls-groups, cifrados débiles)",
                         description="Igual que `arreglar tls --tipo strongswan|openvpn`. Sin --aplicar solo muestra la propuesta como diff; no cambia nada. "
                                     "ipsec.conf queda como guía. Requiere strongSwan 6.0+ / OpenSSL 3.5+ en ambos extremos.")
    vp.add_argument("archivo", metavar="ARCHIVO")
    vp.add_argument("--tipo", choices=("strongswan", "openvpn"), help="si no se indica, se adivina por el nombre y el contenido")
    gv = vp.add_mutually_exclusive_group()
    gv.add_argument("--aplicar", action="store_true", help="escribe el cambio (guarda respaldo y registro)")
    gv.add_argument("--deshacer", action="store_true", help="restaura el último respaldo")
    vp.add_argument("--forzar", action="store_true", help="con --deshacer: restaura aunque el archivo haya cambiado")
    vp.add_argument("--copia", metavar="CARPETA", help="escribe el cambio en una copia dentro de CARPETA; no toca el original")
    vp.add_argument("--registro", default=_ap.REGISTRO_DEFECTO, help="registro local de arreglos")
    vp.set_defaults(ejecutar=_vpn, verificar=None, min_tls=None)
    ml = asub.add_parser("malla", help="Malla de servicios: agrega X25519MLKEM768 a `ecdhCurves` de Istio (meshConfig, Gateway) y de Consul (config entry mesh); Linkerd: solo guía",
                         description="Igual que `arreglar tls --tipo malla`. Sin --aplicar solo muestra la propuesta como diff; no cambia nada. "
                                     "Solo toca listas `ecdhCurves`/`ecdh_curves` de una línea o en bloque YAML; lo demás queda como guía. La malla la aplicas tú.")
    ml.add_argument("archivo", metavar="ARCHIVO")
    gm = ml.add_mutually_exclusive_group()
    gm.add_argument("--aplicar", action="store_true", help="escribe el cambio (guarda respaldo y registro)")
    gm.add_argument("--deshacer", action="store_true", help="restaura el último respaldo")
    ml.add_argument("--forzar", action="store_true", help="con --deshacer: restaura aunque el archivo haya cambiado")
    ml.add_argument("--copia", metavar="CARPETA", help="escribe el cambio en una copia dentro de CARPETA; no toca el original")
    ml.add_argument("--registro", default=_ap.REGISTRO_DEFECTO, help="registro local de arreglos")
    ml.set_defaults(ejecutar=_malla, verificar=None, min_tls=None)
    h = asub.add_parser("ssh", help="sshd_config: intercambio de llaves postcuántico (requiere OpenSSH 9.9 o más nuevo)",
                        description="Sin --aplicar solo muestra la propuesta como diff; no cambia nada. "
                                    "No cierres tu sesión SSH actual hasta probar otra.")
    h.add_argument("archivo", metavar="sshd_config")
    gh = h.add_mutually_exclusive_group()
    gh.add_argument("--aplicar", action="store_true", help="escribe el cambio (guarda respaldo y registro)")
    gh.add_argument("--deshacer", action="store_true", help="restaura el último respaldo")
    h.add_argument("--forzar", action="store_true", help="con --deshacer: restaura aunque el archivo haya cambiado")
    h.add_argument("--copia", metavar="CARPETA", help="escribe el cambio en una copia; no toca el original")
    h.add_argument("--verificar", metavar="HOST[:PUERTO]",
                   help="tras --aplicar/--copia, lee el saludo SSH de ese servidor (sin autenticarse) y mira si ofrece mlkem768x25519 o sntrup761x25519")
    h.add_argument("--registro", default=_ap.REGISTRO_DEFECTO, help="registro local de arreglos")
    h.add_argument("--cliente", action="store_true",
                   help="el archivo es un ssh_config de CLIENTE: KexAlgorithms con mlkem768x25519-sha256 primero y sin ssh-rsa/ssh-dss")
    h.add_argument("--llaves-host", dest="llaves_host", action="store_true",
                   help="solo muestra la guía para rotar las llaves de host del servidor (ssh-keygen -t ed25519); no cambia nada")
    h.set_defaults(ejecutar=_ssh, tipo=None)
    _pend.registrar(asub)
    _iis.registrar(asub)
    _cod.registrar(asub)
    _recetas_cli.registrar(asub)
    _plan_cambio.registrar(asub)
    _sim.registrar_en(asub)
    c = asub.add_parser("certificado", help="Guía para renovar un certificado (no genera ni toca llaves)",
                        description="Solo lee el certificado y explica qué hacer. No usa red ni toca llaves.")
    c.add_argument("archivo", metavar="ARCHIVO.pem")
    c.set_defaults(ejecutar=_certificado)
