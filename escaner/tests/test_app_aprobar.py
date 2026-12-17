"""R27.4: pantalla local `pqc-scan app --aprobar` (diseño project docs §5, condiciones del REVISOR).

Servidor real en una dirección 127.a.b.c al azar (S-05) y puerto al azar, con un cliente HTTP mínimo de sockets. Toda la prueba
corre con una guardia que solo deja conectar dentro de 127.0.0.0/8 y prohíbe resolver nombres (sin DNS).
"""
from __future__ import annotations

import ast
import ipaddress
import json
import pathlib
import re
import socket
import sys
import threading
import time

import pytest

from tepantli.app import servidor as S
from tepantli.cli import main
from tepantli.migracion import aplicar as _ap
from tepantli.migracion import pendientes as _pend

NGINX = "server {\n    listen 443 ssl;\n    ssl_certificate_key /k.key;\n    ssl_protocols TLSv1 TLSv1.2;\n}\n"
SSHD = "Port 22\nKexAlgorithms curve25519-sha256,diffie-hellman-group14-sha1\n"
LOOPBACK = ipaddress.ip_network("127.0.0.0/8")
CABECERAS_FIJAS = {"x-frame-options": "DENY", "x-content-type-options": "nosniff", "referrer-policy": "no-referrer",
                   "cache-control": "no-store", "cross-origin-opener-policy": "same-origin",
                   "cross-origin-resource-policy": "same-origin"}
CSP = re.compile(r"^default-src 'none'; style-src 'nonce-[A-Za-z0-9_-]+'; img-src 'none'; base-uri 'none'; "
                 r"form-action 'self'; frame-ancestors 'none'$")


def _h(regla, archivo):
    return {"regla": regla, "nivel": "amarillo", "categoria": "codigo", "algoritmo": "TLS", "archivo": archivo, "linea": 1}


@pytest.fixture(autouse=True)
def solo_loopback(monkeypatch):
    """Sin DNS y sin conexiones fuera de 127.0.0.0/8 (el servidor tampoco puede resolver su propio nombre)."""
    original = socket.socket.connect

    def conectar(self, direccion):
        if not (isinstance(direccion, tuple) and ipaddress.ip_address(direccion[0]) in LOOPBACK):
            raise AssertionError(f"conexión fuera de 127.0.0.0/8: {direccion!r}")
        return original(self, direccion)

    def sin_dns(*a, **k):
        raise AssertionError("se intentó resolver un nombre")
    monkeypatch.setattr(socket.socket, "connect", conectar)
    monkeypatch.setattr(socket.socket, "connect_ex", lambda *a, **k: (_ for _ in ()).throw(AssertionError("connect_ex")))
    for f in ("getaddrinfo", "gethostbyname", "gethostbyname_ex", "gethostbyaddr", "getfqdn", "create_connection"):
        monkeypatch.setattr(socket, f, sin_dns)
    from tepantli.migracion import verificar as _ver   # aprobar nunca corre --verificar
    monkeypatch.setattr(_ver, "verificar", sin_dns)
    monkeypatch.setattr(_ver, "verificar_ssh", sin_dns)


@pytest.fixture
def proyecto(tmp_path, monkeypatch):
    p = tmp_path / "proy"
    p.mkdir()
    monkeypatch.chdir(p)
    (p / "nginx.conf").write_text(NGINX)
    (p / "sshd_config").write_text(SSHD)
    res = {"herramienta": "pqc-scan", "tipo": "codigo", "objetivo": str(p),
           "hallazgos": [_h("PQC-TLS-002", "nginx.conf"), _h("PQC-SSH-001", "sshd_config"), _h("PQC-RSA-001", "app.py")]}
    (p / "res.json").write_text(json.dumps(res))
    return p


class Reloj:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def _arrancar(raiz, res=None, **k):
    k.setdefault("intervalo", 0.05)
    res = res if res is not None else json.loads((pathlib.Path(raiz) / "res.json").read_text())
    pan = S.Pantalla(raiz, res, str(pathlib.Path(raiz) / ".pqc" / "arreglos.json"), **k)
    hilo = threading.Thread(target=pan.servir, daemon=True)
    hilo.start()
    pan._hilo = hilo
    return pan


@pytest.fixture
def pantalla(proyecto):
    pan = _arrancar(proyecto)
    yield pan
    pan.cerrar()
    pan._hilo.join(5)


def pedir(pan, metodo, ruta, cabeceras=None, cuerpo=b"", host="correcto"):
    """Cliente HTTP/1.1 mínimo con sockets (Connection: close). Devuelve (código, {cabecera: [valores]}, cuerpo)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(10)
    s.connect((pan.direccion, pan.puerto))
    lineas = [f"{metodo} {ruta} HTTP/1.1"]
    if host is not None:
        lineas.append(f"Host: {pan.anfitrion if host == 'correcto' else host}")
    for k, v in (cabeceras or {}).items():
        lineas.append(f"{k}: {v}")
    if cuerpo or metodo == "POST":
        lineas.append(f"Content-Length: {len(cuerpo)}")
    lineas.append("Connection: close")
    s.sendall(("\r\n".join(lineas) + "\r\n\r\n").encode("latin-1") + cuerpo)
    datos = b""
    while True:
        trozo = s.recv(65536)
        if not trozo:
            break
        datos += trozo
    s.close()
    cabeza, _, resto = datos.partition(b"\r\n\r\n")
    primera, *demas = cabeza.decode("latin-1").split("\r\n")
    cab: dict[str, list[str]] = {}
    for l in demas:
        k, _, v = l.partition(":")
        cab.setdefault(k.strip().lower(), []).append(v.strip())
    return int(primera.split()[1]), cab, resto.decode("utf-8")


def entrar(pan):
    codigo, cab, _ = pedir(pan, "GET", pan.url[len(pan.origen):])
    assert codigo == 303
    return cab["set-cookie"][0].split(";")[0]


def ver(pan, cookie):
    codigo, _, cuerpo = pedir(pan, "GET", "/", {"Cookie": cookie})
    assert codigo == 200
    return cuerpo


def campos(cuerpo, accion, n):
    m = re.search(rf"<form method='post' action='{accion}'><input type='hidden' name='id' value='{n}'>"
                  r"<input type='hidden' name='csrf' value='([^']+)'>(?:<input type='hidden' name='huella' value='([0-9a-f]+)'>)?",
                  cuerpo)
    assert m, f"no hay formulario {accion} para {n}"
    return {"id": str(n), "csrf": m.group(1), **({"huella": m.group(2)} if m.group(2) else {})}


def postear(pan, accion, datos, cookie, origen="propio", tipo="application/x-www-form-urlencoded", extra=None):
    cab = {"Cookie": cookie, "Content-Type": tipo, **(extra or {})}
    if origen == "propio":
        cab["Origin"] = pan.origen
    elif origen is not None:
        cab["Origin"] = origen
    cuerpo = "&".join(f"{k}={v}" for k, v in datos.items()).encode() if isinstance(datos, dict) else datos
    return pedir(pan, "POST", accion, cab, cuerpo)


def _respaldos(p, nombre):
    return list(p.glob(nombre + ".pqc-respaldo-*"))


# ------------------------------------------------------------------ Host, sesión, token
@pytest.mark.parametrize("host", ["ejemplo.com", "localhost:{p}", "127.0.0.1:{p}", "127.0.0.1:1", "127.0.0.1", "{d}", "{d}:1", "[::1]:{p}", None, ""])
def test_host_malo_403(pantalla, host):
    cookie = entrar(pantalla)
    h = host.format(p=pantalla.puerto, d=pantalla.direccion) if host else host
    if h == f"127.0.0.1:{pantalla.puerto}" and pantalla.direccion == "127.0.0.1":
        # macOS (S-05, medido en CI real, R33): no deja usar 127.a.b.c propias; la pantalla vuelve a 127.0.0.1,
        # así que ese es su host legítimo y responde 200. En Linux y Windows sigue siendo un host malo (403).
        assert sys.platform == "darwin", "solo macOS puede quedarse en 127.0.0.1"
        assert pedir(pantalla, "GET", "/", {"Cookie": cookie}, host=h)[0] == 200
        return
    for metodo, ruta in (("GET", "/"), ("GET", pantalla.url[len(pantalla.origen):]), ("POST", "/aprobar")):
        codigo, _, cuerpo = pedir(pantalla, metodo, ruta, {"Cookie": cookie, "Origin": pantalla.origen}, host=h)
        assert codigo == 403 and "nginx" not in cuerpo


def test_sin_sesion_401_y_sin_token_no_hay_nada(pantalla):
    codigo, _, cuerpo = pedir(pantalla, "GET", "/")
    assert codigo == 401 and "nginx" not in cuerpo
    codigo, _, _ = pedir(pantalla, "GET", "/", {"Cookie": f"{pantalla.cookie}=inventada"})
    assert codigo == 401


def test_token_de_un_solo_uso_y_cookie_httponly_samesite(pantalla):
    ruta = pantalla.url[len(pantalla.origen):]
    codigo, cab, _ = pedir(pantalla, "GET", ruta)
    assert codigo == 303 and cab["location"] == ["/"]
    galleta = cab["set-cookie"][0]
    assert "HttpOnly" in galleta and "SameSite=Strict" in galleta and "Path=/" in galleta and "Domain" not in galleta
    valor = galleta.split(";")[0].split("=", 1)[1]
    assert valor != pantalla.token   # el token de la URL NO es la cookie
    assert pedir(pantalla, "GET", ruta)[0] == 403   # segundo uso
    assert ver(pantalla, galleta.split(";")[0])


def test_token_malo_o_caducado_403(proyecto):
    reloj = Reloj()
    pan = _arrancar(proyecto, reloj=reloj)
    try:
        assert pedir(pan, "GET", "/entrar?t=malo")[0] == 403
        assert pedir(pan, "GET", "/entrar")[0] == 403
        reloj.t += S.TOKEN_SEGUNDOS + 1
        assert pedir(pan, "GET", pan.url[len(pan.origen):])[0] == 403
    finally:
        pan.cerrar()


# ------------------------------------------------------------------ POST: cookie, Origin, CSRF, métodos
def test_post_sin_cookie_origen_ajeno_o_sin_csrf_403(pantalla, proyecto):
    antes = (proyecto / "nginx.conf").read_bytes()
    cookie = entrar(pantalla)
    datos = campos(ver(pantalla, cookie), "/aprobar", 1)
    assert postear(pantalla, "/aprobar", datos, "")[0] == 403                                   # sin cookie
    assert postear(pantalla, "/aprobar", datos, f"{pantalla.cookie}=otra")[0] == 403                    # cookie ajena
    assert postear(pantalla, "/aprobar", datos, cookie, origen="http://malo.example")[0] == 403  # Origin ajeno
    assert postear(pantalla, "/aprobar", datos, cookie, origen="null")[0] == 403
    assert postear(pantalla, "/aprobar", datos, cookie, origen=f"http://localhost:{pantalla.puerto}")[0] == 403
    assert postear(pantalla, "/aprobar", datos, cookie, origen=None)[0] == 403                   # sin Origin
    assert postear(pantalla, "/aprobar", datos, cookie, origen=None, extra={"Sec-Fetch-Site": "cross-site"})[0] == 403
    # S-05: sin Origin ya no basta un Sec-Fetch-Site inventado (curl con la cookie robada)
    assert postear(pantalla, "/aprobar", datos, cookie, origen=None, extra={"Sec-Fetch-Site": "same-origin"})[0] == 403
    assert postear(pantalla, "/aprobar", {**datos, "csrf": "malo"}, cookie)[0] == 403
    assert postear(pantalla, "/aprobar", {k: v for k, v in datos.items() if k != "csrf"}, cookie)[0] == 403
    assert pedir(pantalla, "GET", "/aprobar", {"Cookie": cookie})[0] == 405                     # GET a una acción
    for metodo in ("PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"):
        assert pedir(pantalla, metodo, "/aprobar", {"Cookie": cookie})[0] == 405
    assert (proyecto / "nginx.conf").read_bytes() == antes and not _respaldos(proyecto, "nginx.conf")
    # y con todo en regla sí se aplica
    assert postear(pantalla, "/aprobar", datos, cookie)[0] == 200
    assert (proyecto / "nginx.conf").read_bytes() != antes


def test_shut_wr_coincide_con_socket():
    """servidor.py no importa `socket` (test_privacidad); su constante debe valer lo mismo (SHUT_WR=1, SD_SEND=1 en Windows)."""
    assert S._SHUT_WR == socket.SHUT_WR == 1


def test_cuerpo_grande_tipo_malo_o_formulario_malo(pantalla, proyecto):
    cookie = entrar(pantalla)
    datos = campos(ver(pantalla, cookie), "/aprobar", 1)
    assert postear(pantalla, "/aprobar", b"x" * (S.MAX_CUERPO + 1), cookie)[0] == 413
    assert postear(pantalla, "/aprobar", json.dumps(datos).encode(), cookie, tipo="application/json")[0] == 415
    assert postear(pantalla, "/aprobar", datos, cookie, tipo="text/plain")[0] == 415
    assert postear(pantalla, "/aprobar", b"id=1&id=2&csrf=" + datos["csrf"].encode(), cookie)[0] == 400
    assert postear(pantalla, "/aprobar", b"ruta=/etc/passwd&csrf=" + datos["csrf"].encode(), cookie)[0] == 400
    assert postear(pantalla, "/aprobar", {**datos, "id": "99"}, cookie)[0] == 404
    assert not _respaldos(proyecto, "nginx.conf")


def test_cabeceras_y_sin_recursos_externos(pantalla):
    respuestas = [pedir(pantalla, "GET", "/"), pedir(pantalla, "GET", "/", host="malo.example"),
                  pedir(pantalla, "GET", "/no-existe"), pedir(pantalla, "GET", "/aprobar")]
    cookie = entrar(pantalla)
    respuestas.append(pedir(pantalla, "GET", "/", {"Cookie": cookie}))
    datos = campos(respuestas[-1][2], "/rechazar", 1)
    respuestas.append(postear(pantalla, "/rechazar", datos, cookie))
    for codigo, cab, cuerpo in respuestas:
        assert CSP.match(cab["content-security-policy"][0]), cab
        for k, v in CABECERAS_FIJAS.items():
            assert cab[k] == [v], k
        assert not [k for k in cab if k.startswith("access-control-")]
        assert not re.search(r"https?://|//[a-z]", cuerpo, re.I)
        assert "<script" not in cuerpo.lower() and "src=" not in cuerpo.lower() and "<link" not in cuerpo.lower()
        assert cab.get("server") == ["pqc-scan"]
    # el estilo propio lleva el nonce de su respuesta
    _, cab, cuerpo = respuestas[-2]
    nonce = re.search(r"'nonce-([^']+)'", cab["content-security-policy"][0]).group(1)
    assert f"<style nonce='{nonce}'>" in cuerpo


def test_enlace_solo_127_puerto_al_azar_sin_reusar(proyecto):
    a, b = _arrancar(proyecto), _arrancar(proyecto)
    try:
        for x in (a, b):
            if sys.platform == "darwin":   # macOS (S-05): vuelve a 127.0.0.1 con puerto al azar y avisa (R33, evidencia de CI real)
                assert not x.al_azar and x.httpd.server_address[0] == x.direccion == "127.0.0.1"
            else:                          # Linux y Windows: dirección 127.a.b.c propia (S-05)
                assert x.al_azar and x.httpd.server_address[0] == x.direccion != "127.0.0.1"
            assert ipaddress.ip_address(x.direccion) in LOOPBACK
        assert (a.direccion, a.puerto) != (b.direccion, b.puerto) and a.puerto > 0
        assert a.httpd.socket.getsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR) == 0
        assert a.url.startswith(f"http://{a.direccion}:{a.puerto}/entrar?t=")
    finally:
        a.cerrar()
        b.cerrar()
    from tepantli.cli import construir_parser
    sub = next(x for x in construir_parser()._actions if hasattr(x, "choices") and isinstance(x.choices, dict))
    banderas = {o for acc in sub.choices["app"]._actions for o in acc.option_strings}
    assert not banderas & {"--host", "--anfitrion", "--direccion", "--bind", "--puerto", "--abrir", "--navegador"}


# ------------------------------------------------------------------ aprobar = --aplicar
def _sin_variables(entradas, raiz):
    salida = []
    for e in entradas:
        e = {k: v for k, v in e.items() if k not in ("fecha", "respaldo")}
        e["archivo"] = str(pathlib.Path(e["archivo"]).relative_to(raiz))
        salida.append(e)
    return salida


def test_aprobar_es_lo_mismo_que_aplicar(tmp_path, monkeypatch, capsys):
    llamadas = []
    original = _pend.aplicar_aprobado
    monkeypatch.setattr(_pend, "aplicar_aprobado", lambda it, reg: llamadas.append(it["archivo"]) or original(it, reg))
    a, b = tmp_path / "a", tmp_path / "b"
    for p in (a, b):
        p.mkdir()
        (p / "nginx.conf").write_bytes(NGINX.encode())   # bytes: en Windows write_text pondría \r\n y los respaldos ya no serían NGINX
        (p / "res.json").write_text(json.dumps({"herramienta": "pqc-scan", "objetivo": str(p),
                                                "hallazgos": [_h("PQC-TLS-002", "nginx.conf")]}))
    monkeypatch.chdir(a)
    base = ["arreglar", "pendientes", "--resultados", "res.json"]
    assert main(base + ["--uno", "1"]) == 0 and main(base + ["--aplicar", "1"]) == 0
    capsys.readouterr()
    assert llamadas == ["nginx.conf"]
    monkeypatch.chdir(b)
    pan = _arrancar(b)
    try:
        cookie = entrar(pan)
        codigo, _, cuerpo = postear(pan, "/aprobar", campos(ver(pan, cookie), "/aprobar", 1), cookie)
    finally:
        pan.cerrar()
    assert codigo == 200 and "Aplicado" in cuerpo
    assert llamadas == ["nginx.conf", "nginx.conf"]
    assert (a / "nginx.conf").read_bytes() == (b / "nginx.conf").read_bytes() != NGINX.encode()
    assert len(_respaldos(a, "nginx.conf")) == len(_respaldos(b, "nginx.conf")) == 1
    assert _respaldos(b, "nginx.conf")[0].read_bytes() == NGINX.encode()
    reg_a = _ap._leer_registro(a / ".pqc" / "arreglos.json")
    reg_b = _ap._leer_registro(b / ".pqc" / "arreglos.json")
    assert _sin_variables(reg_a, a.resolve()) == _sin_variables(reg_b, b.resolve())
    assert reg_b[-1]["sha256_despues"] == _ap._sha((b / "nginx.conf").read_bytes())


def test_aprobar_lo_probado_en_copia(pantalla, proyecto, capsys):
    base = ["arreglar", "pendientes", "--resultados", "res.json"]
    assert main(base + ["--uno", "1", "--copia", "copia"]) in (0, 1)   # 1 si no hay nginx para validar la copia
    capsys.readouterr()
    cookie = entrar(pantalla)
    cuerpo = ver(pantalla, cookie)
    assert "Probado en copia: sí" in cuerpo
    assert postear(pantalla, "/aprobar", campos(cuerpo, "/aprobar", 1), cookie)[0] == 200
    assert (proyecto / "nginx.conf").read_bytes() == (proyecto / "copia" / "nginx.conf").read_bytes()


def test_copia_de_otra_propuesta_no_se_aplica(pantalla, proyecto, capsys):
    main(["arreglar", "pendientes", "--resultados", "res.json", "--uno", "1", "--copia", "copia"])
    capsys.readouterr()
    reg = proyecto / ".pqc" / "arreglos.json"
    entradas = _ap._leer_registro(reg)
    for e in entradas:
        if e.get("modo") == "copia":
            e["sha256_despues"] = "0" * 64
    _ap._guardar_registro(reg, entradas)
    cookie = entrar(pantalla)
    codigo, _, cuerpo = postear(pantalla, "/aprobar", campos(ver(pantalla, cookie), "/aprobar", 1), cookie)
    assert codigo == 409 and "copia" in cuerpo
    assert (proyecto / "nginx.conf").read_text() == NGINX and not _respaldos(proyecto, "nginx.conf")


def test_archivo_cambiado_entre_ver_y_aprobar_no_aplica(pantalla, proyecto):
    cookie = entrar(pantalla)
    datos = campos(ver(pantalla, cookie), "/aprobar", 1)
    cambiado = NGINX.replace("listen 443", "listen 8443")
    (proyecto / "nginx.conf").write_text(cambiado)
    codigo, _, _ = postear(pantalla, "/aprobar", datos, cookie)
    assert codigo == 409
    assert (proyecto / "nginx.conf").read_text() == cambiado and not _respaldos(proyecto, "nginx.conf")


def test_aprobar_sin_haber_visto_el_diff_no_aplica(pantalla, proyecto):
    cookie = entrar(pantalla)
    datos = campos(ver(pantalla, cookie), "/aprobar", 1)
    reg = proyecto / ".pqc" / "arreglos.json"   # alguien borra el "propuesto" (el diff visto)
    _ap._guardar_registro(reg, [e for e in _ap._leer_registro(reg) if e.get("modo") != "propuesto"])
    assert postear(pantalla, "/aprobar", datos, cookie)[0] == 409
    assert (proyecto / "nginx.conf").read_text() == NGINX


def test_segundo_aprobar_no_aplica_dos_veces(pantalla, proyecto):
    cookie = entrar(pantalla)
    datos = campos(ver(pantalla, cookie), "/aprobar", 1)
    assert postear(pantalla, "/aprobar", datos, cookie)[0] == 200
    despues = (proyecto / "nginx.conf").read_bytes()
    assert postear(pantalla, "/aprobar", datos, cookie)[0] == 409
    assert (proyecto / "nginx.conf").read_bytes() == despues and len(_respaldos(proyecto, "nginx.conf")) == 1


def test_deshacer_byte_a_byte_y_se_niega_si_cambio(pantalla, proyecto):
    original = (proyecto / "nginx.conf").read_bytes()
    cookie = entrar(pantalla)
    assert postear(pantalla, "/aprobar", campos(ver(pantalla, cookie), "/aprobar", 1), cookie)[0] == 200
    codigo, _, cuerpo = postear(pantalla, "/deshacer", campos(ver(pantalla, cookie), "/deshacer", 1), cookie)
    assert codigo == 200 and (proyecto / "nginx.conf").read_bytes() == original
    # otra vez: aplicar, cambiar a mano y deshacer -> se niega
    assert postear(pantalla, "/aprobar", campos(ver(pantalla, cookie), "/aprobar", 1), cookie)[0] == 200
    datos = campos(ver(pantalla, cookie), "/deshacer", 1)
    (proyecto / "nginx.conf").write_text("cambio a mano\n")
    codigo, _, cuerpo = postear(pantalla, "/deshacer", datos, cookie)
    assert codigo == 409 and "--forzar" in cuerpo
    assert (proyecto / "nginx.conf").read_text() == "cambio a mano\n"


def test_rechazar_solo_anota(pantalla, proyecto, capsys):
    main(["arreglar", "pendientes", "--resultados", "res.json", "--uno", "2", "--copia", "copia"])
    capsys.readouterr()
    copia = (proyecto / "copia" / "sshd_config").read_bytes()
    cookie = entrar(pantalla)
    codigo, _, cuerpo = postear(pantalla, "/rechazar", campos(ver(pantalla, cookie), "/rechazar", 2), cookie)
    assert codigo == 200 and "Rechazado" in cuerpo
    assert (proyecto / "sshd_config").read_text() == SSHD and (proyecto / "copia" / "sshd_config").read_bytes() == copia
    assert not _respaldos(proyecto, "sshd_config")
    ultimo = [e for e in _ap._leer_registro(proyecto / ".pqc" / "arreglos.json") if e["archivo"].endswith("sshd_config")][-1]
    assert ultimo["modo"] == "rechazado" and ultimo["archivo"].endswith("sshd_config") and ultimo["deshecho"] is True
    cuerpo = ver(pantalla, cookie)
    assert "action='/aprobar'><input type='hidden' name='id' value='2'>" not in cuerpo   # ya no se ofrece
    # el panel del dueño lo muestra como rechazado
    from tepantli.historial import etapas
    res = json.loads((proyecto / "res.json").read_text())
    estados = {d["archivo"]: d["estado"] for d in etapas.datos_pendientes([res], _ap._leer_registro(proyecto / ".pqc" / "arreglos.json"))}
    assert estados["sshd_config"] == "rechazado"


# ------------------------------------------------------------------ repos hostiles
@pytest.mark.skipif(sys.platform == "win32", reason="usa nombres de carpeta con <, >, comillas y salto de línea (imposibles en NTFS) y enlaces simbólicos (piden privilegios en Windows)")
def test_nombres_hostiles_escapados_o_fuera(tmp_path, monkeypatch):
    raiz = tmp_path / "proy"
    fuera = tmp_path / "fuera"
    raiz.mkdir()
    fuera.mkdir()
    (fuera / "nginx.conf").write_text(NGINX.replace("/k.key", "/SECRETO_FUERA.key"))
    hostiles = ["<script>alert(1)<", "\"><img src=x onerror=alert(1)>", "bidi‮txt", "salto\nde-linea"]
    hallazgos = []
    for h in hostiles:
        (raiz / h).mkdir()
        (raiz / h / "nginx.conf").write_text(NGINX)
        hallazgos.append(_h("PQC-TLS-002", f"{h}/nginx.conf"))
    (raiz / "enlace").symlink_to(fuera, target_is_directory=True)
    (raiz / "enlace.conf").symlink_to(fuera / "nginx.conf")
    hallazgos += [_h("PQC-TLS-002", "../fuera/nginx.conf"), _h("PQC-TLS-002", "enlace/nginx.conf"),
                  _h("PQC-TLS-002", "enlace.conf"), _h("PQC-TLS-002", str(fuera / "nginx.conf"))]
    monkeypatch.chdir(raiz)
    leidos = []
    original = pathlib.Path.read_bytes
    monkeypatch.setattr(pathlib.Path, "read_bytes", lambda self: leidos.append(str(self)) or original(self))
    pan = _arrancar(raiz, {"herramienta": "pqc-scan", "objetivo": str(raiz), "hallazgos": hallazgos})
    try:
        cookie = entrar(pan)
        cuerpo = ver(pan, cookie)
    finally:
        pan.cerrar()
    assert "<script>alert" not in cuerpo and "<img" not in cuerpo and "onerror=alert(1)>" not in cuerpo
    assert "&lt;script&gt;alert(1)&lt;" in cuerpo and "&quot;&gt;&lt;img" in cuerpo
    # R27.9: rutas con bidi o saltos de línea ya las rechaza `seguro.resolver_en_raiz` (no se listan ni se leen)
    assert "\u202e" not in cuerpo and "bidi" not in cuerpo and "salto" not in cuerpo
    assert "SECRETO_FUERA" not in cuerpo and "fuera/nginx.conf" not in cuerpo
    assert "enlace.conf" not in cuerpo and "enlace/" not in cuerpo
    assert "6 archivo(s) no se muestran" in cuerpo
    assert not [r for r in leidos if "fuera" in r], leidos   # lo de fuera ni se lee


# ------------------------------------------------------------------ apagado por inactividad
def test_se_apaga_tras_minutos_sin_uso_y_suelta_el_puerto(proyecto):
    reloj = Reloj()
    pan = _arrancar(proyecto, reloj=reloj, minutos=1, intervalo=0.02)
    puerto = pan.puerto
    time.sleep(0.1)
    reloj.t += 59
    time.sleep(0.2)
    assert pan._hilo.is_alive()
    reloj.t += 2
    pan._hilo.join(5)
    assert not pan._hilo.is_alive() and pan.apagada_por_inactividad
    libre = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    libre.bind((pan.direccion, puerto))   # el puerto quedó libre
    libre.close()


def test_cada_peticion_valida_reinicia_el_reloj(proyecto):
    reloj = Reloj()
    pan = _arrancar(proyecto, reloj=reloj, minutos=1, intervalo=0.02)
    try:
        cookie = entrar(pan)
        reloj.t += 50
        ver(pan, cookie)
        reloj.t += 50
        pedir(pan, "GET", "/", host="malo.example")   # una petición inválida NO lo mantiene vivo
        time.sleep(0.2)
        assert pan._hilo.is_alive()
        reloj.t += 11
        pan._hilo.join(5)
        assert not pan._hilo.is_alive()
    finally:
        pan.cerrar()


def test_minutos_fuera_de_rango(proyecto, capsys):
    for m in ("0", "61"):
        assert main(["app", "--aprobar", "--resultados", "res.json", "--minutos", m]) != 0
    assert "--minutos" in capsys.readouterr().err


# ------------------------------------------------------------------ la URL solo en la terminal
def test_la_url_solo_se_imprime_en_la_terminal(proyecto, monkeypatch, capsys, tmp_path):
    vistas = []
    monkeypatch.setattr(S.Pantalla, "servir", lambda self: vistas.append(self) or self.httpd.server_close())
    assert main(["app", "--aprobar", "--resultados", "res.json"]) == 0
    salida = capsys.readouterr()
    pan = vistas[0]
    assert pan.url in salida.out and pan.token not in salida.err
    assert pan.direccion in salida.out and "localhost" not in salida.out
    if pan.al_azar:
        assert "Aviso" not in salida.out
    else:   # macOS (S-05): vuelve a 127.0.0.1 y lo dice con un aviso (R33)
        assert sys.platform == "darwin" and pan.direccion == "127.0.0.1" and "Aviso: tu sistema solo deja usar 127.0.0.1" in salida.out
    for f in tmp_path.rglob("*"):
        if f.is_file():
            assert pan.token.encode() not in f.read_bytes(), f


def test_cli_en_ingles(proyecto, monkeypatch, capsys):
    monkeypatch.setattr(S.Pantalla, "servir", lambda self: self.httpd.server_close())
    assert main(["app", "--aprobar", "--resultados", "res.json", "--idioma", "en"]) == 0
    out = capsys.readouterr().out
    assert "Screen to approve fixes" in out and "Pantalla" not in out


# ------------------------------------------------------------------ ES/EN
def test_pagina_en_ingles(proyecto):
    pan = _arrancar(proyecto, idioma="en")
    try:
        cookie = entrar(pan)
        cuerpo = ver(pan, cookie)
        codigo, _, rechazo = postear(pan, "/rechazar", campos(cuerpo, "/rechazar", 1), cookie)
    finally:
        pan.cerrar()
    assert "<html lang='en'>" in cuerpo and "Approve and apply" in cuerpo and "Reject" in cuerpo
    assert "Aprobar" not in cuerpo and "Rechazar" not in cuerpo and "pantalla" not in cuerpo.lower()
    assert codigo == 200 and "Rejected:" in rechazo


def test_textos_en_pares_y_sin_promesas():
    fuente = (pathlib.Path(S.__file__)).read_text(encoding="utf-8")
    arbol = ast.parse(fuente)
    pares = [n for n in ast.walk(arbol) if isinstance(n, ast.Call) and getattr(n.func, "id", "") in ("_t", "T")]
    assert len(pares) > 20
    for n in pares:
        textos = n.args[1:] if n.func.id == "_t" else n.args
        if any(isinstance(t, ast.Starred) for t in textos) or all(isinstance(t, ast.Name) for t in textos):
            continue   # pares (es, en) de una tabla o de `_corto`: se revisan abajo
        assert len(textos) == 2 and all(isinstance(t, (ast.Constant, ast.JoinedStr)) for t in textos), ast.dump(n)[:200]
        assert ast.dump(textos[0]) != ast.dump(textos[1])
    tablas = [n for n in ast.walk(arbol) if isinstance(n, ast.Tuple) and len(n.elts) == 2
              and all(isinstance(e, ast.Constant) and isinstance(e.value, str) for e in n.elts)
              and n.elts[0].value[:1].isupper()]
    assert all(t.elts[0].value != t.elts[1].value for t in tablas if t.elts[0].value not in ("N",))
    corto = [n for n in ast.walk(arbol) if isinstance(n, ast.Call) and getattr(n.func, "attr", "") == "_corto"]
    assert corto and all(len(n.args) == 3 and n.args[1].value != n.args[2].value for n in corto)
    bajo = fuente.lower()
    for palabra in ("certificado", "cumple", "garantiza", "guarantee", "certified", "precio", "price", "suscrip", "cobro"):
        assert palabra not in bajo, palabra


# ------------------------------------------------------------------ S-05 y S-09 (revisión de seguridad, semana 51)
def test_s05_cookie_propia_del_host_con_nombre_al_azar_y_caducidad(proyecto):
    a, b = _arrancar(proyecto), _arrancar(proyecto)
    try:
        galleta_a = pedir(a, "GET", a.url[len(a.origen):])[1]["set-cookie"][0]
        galleta_b = pedir(b, "GET", b.url[len(b.origen):])[1]["set-cookie"][0]
        assert a.cookie != b.cookie and a.cookie.startswith(S.COOKIE_PREFIJO) and len(a.cookie) > len(S.COOKIE_PREFIJO) + 8
        assert galleta_a.startswith(a.cookie + "=") and galleta_b.startswith(b.cookie + "=")
        assert f"Max-Age={S.SESION_SEGUNDOS}" in galleta_a and "Domain" not in galleta_a
        # cada pantalla en su propio host: la cookie de una no sirve en la otra
        # (en macOS las dos pantallas comparten 127.0.0.1: el nombre de cookie al azar es lo único que las separa; S-05, R33)
        if sys.platform != "darwin":
            assert a.direccion != b.direccion
        assert pedir(b, "GET", "/", {"Cookie": galleta_a.split(";")[0]})[0] == 401
        if sys.platform != "darwin":
            assert pedir(a, "GET", "/", host=f"{b.direccion}:{a.puerto}")[0] == 403
    finally:
        a.cerrar()
        b.cerrar()


def test_s05_la_sesion_caduca_sin_uso_y_se_renueva_con_uso(proyecto):
    reloj = Reloj()
    pan = _arrancar(proyecto, reloj=reloj, minutos=60)
    try:
        cookie = entrar(pan)
        for _ in range(3):   # 14 min entre usos: se renueva cada vez (42 min en total)
            reloj.t += S.SESION_SEGUNDOS - 60
            codigo, cab, _ = pedir(pan, "GET", "/", {"Cookie": cookie})
            assert codigo == 200 and f"Max-Age={S.SESION_SEGUNDOS}" in cab["set-cookie"][0]
        reloj.t += S.SESION_SEGUNDOS + 1
        assert pedir(pan, "GET", "/", {"Cookie": cookie})[0] == 401
        datos = {"id": "1", "csrf": pan.csrf, "huella": "0" * 64}
        assert postear(pan, "/aprobar", datos, cookie)[0] == 403
    finally:
        pan.cerrar()
    assert (proyecto / "nginx.conf").read_text() == NGINX


def test_s05_cookie_robada_sin_origin_no_deshace(pantalla, proyecto):
    """Guion del informe (paso 5): con la cookie, sin Origin y con Sec-Fetch-Site falso -> antes 200; ahora 403."""
    cookie = entrar(pantalla)
    assert postear(pantalla, "/aprobar", campos(ver(pantalla, cookie), "/aprobar", 1), cookie)[0] == 200
    aplicado = (proyecto / "nginx.conf").read_bytes()
    datos = campos(ver(pantalla, cookie), "/deshacer", 1)
    for extra in ({"Sec-Fetch-Site": "same-origin"}, {}, {"Sec-Fetch-Site": "none"}):
        assert postear(pantalla, "/deshacer", datos, cookie, origen=None, extra=extra)[0] == 403
    assert (proyecto / "nginx.conf").read_bytes() == aplicado


def test_s05_sin_otra_direccion_vuelve_a_127_0_0_1_y_avisa(proyecto, monkeypatch, capsys):
    """macOS solo tiene 127.0.0.1: si 127.a.b.c no se puede enlazar, se usa 127.0.0.1 con las demás defensas y se avisa."""
    original = S._Servidor.server_bind

    def como_macos(self):
        if self.server_address[0] != "127.0.0.1":
            raise OSError(49, "Can't assign requested address")
        return original(self)
    monkeypatch.setattr(S._Servidor, "server_bind", como_macos)
    pan = _arrancar(proyecto)
    try:
        assert not pan.al_azar and pan.direccion == "127.0.0.1"
        cookie = entrar(pan)
        assert ver(pan, cookie)
        assert pedir(pan, "GET", "/", {"Cookie": cookie}, host=f"localhost:{pan.puerto}")[0] == 403
    finally:
        pan.cerrar()
    monkeypatch.setattr(S.Pantalla, "servir", lambda self: self.httpd.server_close())
    assert main(["app", "--aprobar", "--resultados", "res.json"]) == 0
    out = capsys.readouterr().out
    assert "Aviso: tu sistema solo deja usar 127.0.0.1" in out and "http://127.0.0.1:" in out


def test_s09_tope_de_conexiones_simultaneas(pantalla):
    abiertas = []
    try:
        for _ in range(S.MAX_CONEXIONES):   # conexiones lentas que no mandan nada
            c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            c.settimeout(10)
            c.connect((pantalla.direccion, pantalla.puerto))
            abiertas.append(c)
        time.sleep(0.3)
        extra = socket.socket(socket.AF_INET, socket.SOCK_STREAM)   # la siguiente se cierra sin atenderla
        extra.settimeout(10)
        extra.connect((pantalla.direccion, pantalla.puerto))
        try:
            extra.sendall(f"GET / HTTP/1.1\r\nHost: {pantalla.anfitrion}\r\n\r\n".encode())
            recibido = extra.recv(1024)
        except (ConnectionError, TimeoutError):   # Windows cierra con ConnectionAbortedError (WinError 10053)
            recibido = b""
        extra.close()
        assert recibido == b""
    finally:
        for c in abiertas:
            c.close()
    time.sleep(0.3)   # al cerrarse las lentas se libera el cupo
    assert pedir(pantalla, "GET", "/")[0] == 401


def test_s09_tope_de_cuerpo_y_de_espera():
    assert S.MAX_CUERPO == 16 * 1024 and S._Manejador.timeout <= 5 and S.MAX_CONEXIONES <= 32


# ------------------------------------------------------------------ R27.9 (S-01, S-04) en la pantalla
def test_registro_manipulado_deshacer_responde_error_y_no_toca_nada(pantalla, proyecto):
    """S-04: alguien cambia el registro para que «Deshacer» restaure un archivo que no es nuestro respaldo."""
    cookie = entrar(pantalla)
    assert postear(pantalla, "/aprobar", campos(ver(pantalla, cookie), "/aprobar", 1), cookie)[0] == 200
    aplicado = (proyecto / "nginx.conf").read_bytes()
    (proyecto / "id_ed25519").write_text("-----BEGIN OPENSSH PRIVATE KEY----- falsa\n")
    datos = campos(ver(pantalla, cookie), "/deshacer", 1)
    reg = proyecto / ".pqc" / "arreglos.json"
    for cambio in ({"respaldo": str(proyecto / "id_ed25519")},          # no es un respaldo nuestro
                   {"sha256_antes": "0" * 64}):                          # huella que no coincide
        entradas = _ap._leer_registro(reg)
        aplicada = next(e for e in reversed(entradas) if e.get("modo") is None)
        original = dict(aplicada)
        aplicada.update(cambio)
        _ap._guardar_registro(reg, entradas)
        codigo, _, cuerpo = postear(pantalla, "/deshacer", datos, cookie)
        assert codigo == 409 and "no son confiables" in cuerpo and "Rechazo el respaldo" in cuerpo
        assert "I reject" not in cuerpo   # solo la mitad en español
        assert (proyecto / "nginx.conf").read_bytes() == aplicado
        aplicada.clear()
        aplicada.update(original)
        _ap._guardar_registro(reg, entradas)
    assert postear(pantalla, "/deshacer", datos, cookie)[0] == 200   # con el registro sano sí deshace
    assert (proyecto / "nginx.conf").read_text() == NGINX


def test_registro_manipulado_en_ingles(proyecto):
    pan = _arrancar(proyecto, idioma="en")
    try:
        cookie = entrar(pan)
        assert postear(pan, "/aprobar", campos(ver(pan, cookie), "/aprobar", 1), cookie)[0] == 200
        reg = proyecto / ".pqc" / "arreglos.json"
        entradas = _ap._leer_registro(reg)
        next(e for e in reversed(entradas) if e.get("modo") is None)["respaldo"] = str(proyecto / "sshd_config")
        _ap._guardar_registro(reg, entradas)
        codigo, _, cuerpo = postear(pan, "/deshacer", campos(ver(pan, cookie), "/deshacer", 1), cookie)
    finally:
        pan.cerrar()
    assert codigo == 409 and "cannot be trusted" in cuerpo and "I reject the backup" in cuerpo and "Rechazo" not in cuerpo


def test_pqc_como_enlace_la_pantalla_no_escribe(tmp_path, monkeypatch):
    """S-01: `.pqc` del repo es un enlace hacia fuera: la pantalla no escribe nada (ni el «propuesto», ni aprobar ni rechazar)."""
    raiz, fuera = tmp_path / "proy", tmp_path / "fuera"
    raiz.mkdir()
    fuera.mkdir()
    (raiz / "nginx.conf").write_text(NGINX)
    (raiz / ".pqc").symlink_to(fuera, target_is_directory=True)
    res = {"herramienta": "pqc-scan", "objetivo": str(raiz), "hallazgos": [_h("PQC-TLS-002", "nginx.conf")]}
    monkeypatch.chdir(raiz)
    pan = _arrancar(raiz, res)
    try:
        cookie = entrar(pan)
        codigo, _, cuerpo = pedir(pan, "GET", "/", {"Cookie": cookie})
        assert codigo == 200 and "no es seguro" in cuerpo and "action='/aprobar'" not in cuerpo
        datos = {"id": "1", "csrf": pan.csrf, "huella": _ap._sha(b"x")}
        for accion in ("/aprobar", "/rechazar", "/deshacer"):
            codigo, _, cuerpo = postear(pan, accion, datos, cookie)
            assert codigo == 409 and "no es seguro" in cuerpo, accion
    finally:
        pan.cerrar()
    assert list(fuera.iterdir()) == []
    assert (raiz / "nginx.conf").read_text() == NGINX and not _respaldos(raiz, "nginx.conf")
