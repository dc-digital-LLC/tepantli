"""R26.1: `pqc-scan imagen ARCHIVO.tar` (docker save y OCI en tar), sin Docker, sin red y sin ejecutar nada.

Las imágenes se arman aquí mismo con `tarfile`: nada se baja ni se construye con Docker.
"""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import tarfile

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from tepantli.cli import main
from tepantli.codigo.imagen import ImagenInvalida, escanear_imagen

NGINX_VIEJO = b"""server {
    listen 443 ssl;
    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
    ssl_certificate /etc/nginx/cert.pem;
}
"""


@pytest.fixture(scope="module")
def llave_pem() -> bytes:
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                           serialization.NoEncryption())


def _capa(entradas: list[tuple]) -> bytes:
    """Arma una capa: (nombre, bytes) archivo; (nombre, None) carpeta; (nombre, ("sym"|"lnk", destino)) enlace."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for nombre, datos in entradas:
            ti = tarfile.TarInfo(nombre)
            if datos is None:
                ti.type = tarfile.DIRTYPE
                t.addfile(ti)
            elif isinstance(datos, tuple):
                ti.type = tarfile.SYMTYPE if datos[0] == "sym" else tarfile.LNKTYPE
                ti.linkname = datos[1]
                t.addfile(ti)
            else:
                ti.size = len(datos)
                t.addfile(ti, io.BytesIO(datos))
    return buf.getvalue()


def _escribe_tar(ruta, archivos: dict[str, bytes]) -> None:
    with tarfile.open(ruta, "w") as t:
        for nombre, datos in archivos.items():
            ti = tarfile.TarInfo(nombre)
            ti.size = len(datos)
            t.addfile(ti, io.BytesIO(datos))


def docker_save(ruta, capas: list[bytes]) -> None:
    archivos, nombres = {}, []
    for i, c in enumerate(capas):
        nombres.append(f"capa{i}/layer.tar")
        archivos[nombres[-1]] = c
    archivos["config.json"] = b"{}"
    archivos["manifest.json"] = json.dumps([{"Config": "config.json", "RepoTags": ["prueba:1"], "Layers": nombres}]).encode()
    _escribe_tar(ruta, archivos)


def oci(ruta, capas: list[bytes]) -> None:
    archivos = {"oci-layout": b'{"imageLayoutVersion": "1.0.0"}'}

    def blob(datos: bytes) -> str:
        d = hashlib.sha256(datos).hexdigest()
        archivos[f"blobs/sha256/{d}"] = datos
        return "sha256:" + d
    descriptores = []
    for c in capas:
        gz = gzip.compress(c)
        descriptores.append({"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": blob(gz), "size": len(gz)})
    config = blob(b"{}")
    manifiesto = json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
                             "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": config, "size": 2},
                             "layers": descriptores}).encode()
    archivos["index.json"] = json.dumps({"schemaVersion": 2, "manifests": [
        {"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": blob(manifiesto), "size": len(manifiesto)}]}).encode()
    _escribe_tar(ruta, archivos)


def _cuerpo(llave: bytes) -> list[str]:
    return [l for l in llave.decode().splitlines() if l and not l.startswith("-----")]


@pytest.mark.parametrize("armar", [docker_save, oci], ids=["docker-save", "oci"])
def test_nginx_viejo_y_llave_rsa_con_ruta_interna_y_sin_contenido(armar, tmp_path, llave_pem, monkeypatch, capsys):
    ruta = tmp_path / "imagen.tar"
    armar(ruta, [_capa([("etc", None), ("etc/nginx", None), ("./etc/nginx/nginx.conf", NGINX_VIEJO)]),
                 _capa([("etc/ssl/private/servidor.key", llave_pem)])])
    hs = escanear_imagen(ruta)
    archivos = {h.archivo for h in hs}
    assert "imagen.tar:/etc/nginx/nginx.conf" in archivos
    assert "imagen.tar:/etc/ssl/private/servidor.key" in archivos
    assert any(h.archivo.endswith("nginx.conf") and h.nivel in ("rojo", "amarillo") for h in hs)
    assert any(h.archivo.endswith("servidor.key") and "RSA" in h.algoritmo for h in hs)
    # por la CLI, con JSON: ni el cuerpo de la llave ni la carpeta temporal
    salida = tmp_path / "r.json"
    monkeypatch.delenv("PQC_IDIOMA", raising=False)
    rc = main(["imagen", str(ruta), "--json", str(salida)])
    impreso = capsys.readouterr().out
    assert rc == 1
    texto = salida.read_text(encoding="utf-8") + impreso
    for linea in _cuerpo(llave_pem):
        assert linea not in texto
    assert "pqc-imagen-" not in texto
    assert "imagen.tar:/etc/nginx/nginx.conf" in texto
    datos = json.loads(salida.read_text(encoding="utf-8"))
    assert datos["tipo"] == "codigo" and "fragmento" not in json.dumps(datos)


def test_whiteout_borra_archivo_de_capa_anterior(tmp_path, llave_pem):
    ruta = tmp_path / "imagen.tar"
    docker_save(ruta, [_capa([("etc/nginx/nginx.conf", NGINX_VIEJO), ("etc/ssl/vieja.key", llave_pem)]),
                       _capa([("etc/nginx/.wh.nginx.conf", b""), ("etc/ssl/.wh..wh..opq", b"")])])
    hs = escanear_imagen(ruta)
    assert [h for h in hs if h.regla != "PQC-INFO-IMAGEN"] == []


def test_whiteout_no_borra_lo_de_su_propia_capa(tmp_path):
    ruta = tmp_path / "imagen.tar"
    # el opaco va después del archivo dentro del tar, pero se aplica antes (OCI layer.md)
    oci(ruta, [_capa([("etc/nginx/viejo.conf", NGINX_VIEJO)]),
               _capa([("etc/nginx/nginx.conf", NGINX_VIEJO), ("etc/nginx/.wh..wh..opq", b"")])])
    archivos = {h.archivo for h in escanear_imagen(ruta)}
    assert "imagen.tar:/etc/nginx/nginx.conf" in archivos
    assert "imagen.tar:/etc/nginx/viejo.conf" not in archivos


def test_capa_de_arriba_reemplaza_archivo(tmp_path):
    ruta = tmp_path / "imagen.tar"
    # O-076: sin grupo ML-KEM visible (PQC-IAC-003) ahora es rojo «alto»; la capa buena lo declara
    bueno = b"server {\n    ssl_protocols TLSv1.3;\n    ssl_ecdh_curve X25519MLKEM768:X25519;\n}\n"
    docker_save(ruta, [_capa([("etc/nginx/nginx.conf", NGINX_VIEJO)]), _capa([("etc/nginx/nginx.conf", bueno)])])
    hs = escanear_imagen(ruta)
    assert not [h for h in hs if h.nivel == "rojo"], [h.regla for h in hs]
    vieja = escanear_imagen(_solo_vieja(tmp_path))
    assert any(h.nivel == "rojo" for h in vieja)   # la misma prueba sin la capa de arriba sí da rojo


def _solo_vieja(tmp_path):
    ruta = tmp_path / "vieja.tar"
    docker_save(ruta, [_capa([("etc/nginx/nginx.conf", NGINX_VIEJO)])])
    return ruta


def test_rutas_peligrosas_enlaces_y_archivo_enorme_se_rechazan_con_aviso(tmp_path, llave_pem):
    ruta = tmp_path / "imagen.tar"
    fuera = tmp_path / "fuera.conf"
    docker_save(ruta, [_capa([
        ("../fuera.conf", NGINX_VIEJO),
        ("/etc/absoluta.conf", NGINX_VIEJO),
        ("etc/nginx/enlace.conf", ("sym", "/etc/shadow")),
        ("etc/nginx/duro.conf", ("lnk", "etc/passwd")),
        ("etc/enorme.conf", b"# x\n" * (300 * 1024)),
    ])])
    hs = escanear_imagen(ruta, max_bytes=64 * 1024)
    assert not fuera.exists()
    motivos = {h.evidencia.get("motivo") for h in hs if h.regla == "PQC-INFO-IMAGEN"}
    assert {"salida", "absoluta", "simbolico", "duro"} <= motivos
    grandes = [h for h in hs if h.regla == "PQC-INFO-TAMANO"]
    assert [h.archivo for h in grandes] == ["imagen.tar:/etc/enorme.conf"]
    assert all(h.nivel == "verde" for h in hs)   # nada de lo rechazado se leyó ni se revisó
    textos = " ".join(h.explicacion_es + h.explicacion_en for h in hs)
    assert "/etc/nginx/enlace.conf" in textos and "TLSv1" not in textos


def test_topes_de_total_y_de_numero_de_archivos(tmp_path):
    ruta = tmp_path / "imagen.tar"
    docker_save(ruta, [_capa([(f"etc/app/{i}.conf", NGINX_VIEJO) for i in range(30)])])
    hs = escanear_imagen(ruta, max_archivos=10)
    assert any(h.evidencia.get("motivo") == "tope_archivos" for h in hs)
    assert len({h.archivo for h in hs if h.regla != "PQC-INFO-IMAGEN"}) <= 10
    hs = escanear_imagen(ruta, max_total=len(NGINX_VIEJO) * 3)
    aviso = [h for h in hs if h.evidencia.get("motivo") == "tope_total"]
    assert aviso and aviso[0].evidencia["cuantos"] == 27


def test_capa_zstd_se_avisa(tmp_path):
    ruta = tmp_path / "imagen.tar"
    docker_save(ruta, [b"\x28\xb5\x2f\xfd" + b"\x00" * 64, _capa([("etc/nginx/nginx.conf", NGINX_VIEJO)])])
    hs = escanear_imagen(ruta)
    assert any(h.evidencia.get("motivo") == "capa_ilegible" for h in hs)
    assert any(h.archivo == "imagen.tar:/etc/nginx/nginx.conf" for h in hs)


def test_no_es_imagen(tmp_path):
    ruta = tmp_path / "x.tar"
    _escribe_tar(ruta, {"hola.txt": b"hola"})
    with pytest.raises(ImagenInvalida):
        escanear_imagen(ruta)
    otro = tmp_path / "no.tar"
    otro.write_bytes(b"no soy tar")
    with pytest.raises(ImagenInvalida):
        escanear_imagen(otro)


def test_manifest_con_capa_fuera_del_tar_no_se_lee(tmp_path):
    ruta = tmp_path / "imagen.tar"
    (tmp_path / "secreto").mkdir()
    (tmp_path / "secreto" / "layer.tar").write_bytes(_capa([("etc/nginx/nginx.conf", NGINX_VIEJO)]))
    _escribe_tar(ruta, {"manifest.json": json.dumps([{"Layers": ["../secreto/layer.tar"]}]).encode()})
    hs = escanear_imagen(ruta)
    assert [h.evidencia.get("motivo") for h in hs] == ["capa_ilegible"]


def test_cli_en_ingles(tmp_path, monkeypatch, capsys):
    ruta = tmp_path / "imagen.tar"
    docker_save(ruta, [_capa([("etc/nginx/nginx.conf", NGINX_VIEJO), ("etc/x", ("sym", "/y"))])])
    monkeypatch.delenv("PQC_IDIOMA", raising=False)
    rc = main(["--idioma", "en", "imagen", str(ruta)])
    out = capsys.readouterr().out
    assert rc == 1 and "Traffic light" in out and "symbolic link(s) were not followed" in out
    assert not os.path.exists(tmp_path / "etc")


# ------------------------------------------------------------------ R27.7: bombas de descompresión, tiempo y red
def _capa_bomba(mb: int) -> bytes:
    """Capa gzip pequeña que al descomprimirse pesa `mb` MB (un archivo de ceros que el escáner no leería)."""
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", compresslevel=9) as gz, tarfile.open(fileobj=gz, mode="w|") as t:
        ti = tarfile.TarInfo("var/relleno.bin")
        ti.size = mb * 1024 * 1024
        t.addfile(ti, io.BytesIO(b"\0" * ti.size))
    return buf.getvalue()


def _motivos(hs):
    return {h.evidencia.get("motivo") for h in hs if h.regla == "PQC-INFO-IMAGEN"}


def test_bomba_de_capa_se_corta_con_aviso_y_poca_memoria(tmp_path):
    import tracemalloc
    bomba = _capa_bomba(40)
    assert len(bomba) < 1024 * 1024
    ruta = tmp_path / "imagen.tar"
    docker_save(ruta, [bomba, _capa([("etc/nginx/nginx.conf", NGINX_VIEJO)])])
    tracemalloc.start()
    hs = escanear_imagen(ruta, max_capa=4 * 1024 * 1024)
    pico = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert pico < 24 * 1024 * 1024
    assert "tope_capa" in _motivos(hs)
    aviso = next(h for h in hs if h.evidencia.get("motivo") == "tope_capa")
    assert "--max-mb-capa" in aviso.explicacion_es and "--max-mb-capa" in aviso.explicacion_en
    # las demás capas se siguen revisando
    assert any(h.archivo == "imagen.tar:/etc/nginx/nginx.conf" for h in hs)


def test_tope_total_descomprimido_para_la_lectura(tmp_path):
    ruta = tmp_path / "imagen.tar"
    docker_save(ruta, [_capa_bomba(3), _capa_bomba(3), _capa([("etc/nginx/nginx.conf", NGINX_VIEJO)])])
    hs = escanear_imagen(ruta, max_descomp=4 * 1024 * 1024)
    assert "tope_descomp" in _motivos(hs)
    assert not any(h.archivo == "imagen.tar:/etc/nginx/nginx.conf" for h in hs)


def test_tope_de_tiempo_con_reloj_simulado(tmp_path, monkeypatch):
    from tepantli.codigo import imagen as M
    ruta = tmp_path / "imagen.tar"
    docker_save(ruta, [_capa([(f"etc/app/{i}.conf", NGINX_VIEJO) for i in range(5)]), _capa([("etc/nginx/nginx.conf", NGINX_VIEJO)])])
    hora = [0.0]

    def reloj():
        hora[0] += 10.0       # cada consulta del reloj "pasa" 10 segundos
        return hora[0]
    monkeypatch.setattr(M, "_reloj", reloj)
    hs = escanear_imagen(ruta, max_segundos=30)
    aviso = [h for h in hs if h.evidencia.get("motivo") == "tope_tiempo"]
    assert aviso and "--max-segundos" in aviso[0].explicacion_en and "--max-segundos" in aviso[0].explicacion_es


def test_la_carpeta_temporal_se_borra_tras_un_corte(tmp_path, monkeypatch):
    import tempfile
    temporal = tmp_path / "tmp"
    temporal.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(temporal))
    ruta = tmp_path / "imagen.tar"
    docker_save(ruta, [_capa([("etc/nginx/nginx.conf", NGINX_VIEJO)]), _capa_bomba(8)])
    hs = escanear_imagen(ruta, max_capa=1024 * 1024)
    assert "tope_capa" in _motivos(hs)
    assert list(temporal.iterdir()) == []


def test_cli_opciones_de_topes_validan(tmp_path, capsys):
    ruta = tmp_path / "imagen.tar"
    docker_save(ruta, [_capa([("etc/nginx/nginx.conf", NGINX_VIEJO)])])
    assert main(["imagen", str(ruta), "--max-segundos", "5", "--max-mb-capa", "10", "--max-mb-descomprimido", "20"]) in (0, 1)
    assert main(["imagen", str(ruta), "--max-segundos", "0"]) != 0


@pytest.mark.parametrize("armar", [docker_save, oci], ids=["docker-save", "oci"])
def test_imagen_no_usa_red_ni_procesos(armar, tmp_path, monkeypatch, capsys):
    import socket
    import subprocess

    def prohibido(*a, **k):
        raise AssertionError("`imagen` no debe usar red ni lanzar procesos")
    ruta = tmp_path / "imagen.tar"
    armar(ruta, [_capa([("etc/nginx/nginx.conf", NGINX_VIEJO)])])
    monkeypatch.setattr(socket.socket, "connect", prohibido)
    monkeypatch.setattr(socket, "getaddrinfo", prohibido)
    monkeypatch.setattr(subprocess, "Popen", prohibido)
    hs = escanear_imagen(ruta)
    assert any(h.archivo == "imagen.tar:/etc/nginx/nginx.conf" for h in hs)
    main(["imagen", str(ruta)])


# ------------------------------------------------------------------ R29.2: encabezados tar gigantes (S-07)
def _encabezado_gigante(tipo: bytes, mb: int) -> bytes:
    """Encabezado GNU 'L'/'K', PAX 'x'/'g' o Solaris 'X' que declara `mb` MB de datos, seguido de `mb` MB de ceros (comprime a casi nada)."""
    ti = tarfile.TarInfo("././@LongLink" if tipo in (b"L", b"K") else "PaxHeader/x")
    ti.type, ti.size = tipo, mb * 1024 * 1024
    return ti.tobuf(tarfile.GNU_FORMAT)


def _gz_con_encabezado(tipo: bytes, mb: int) -> bytes:
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", compresslevel=9) as gz:
        gz.write(_encabezado_gigante(tipo, mb))
        for _ in range(mb):
            gz.write(b"\0" * 1024 * 1024)
    return buf.getvalue()


def _mide(f):
    import tracemalloc
    tracemalloc.start()
    try:
        r = f()
        return r, tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


@pytest.mark.parametrize("tipo", [b"L", b"K", b"x", b"g", b"X"])
def test_capa_con_encabezado_gigante_se_salta_con_aviso_y_poca_memoria(tmp_path, tipo):
    capa = _gz_con_encabezado(tipo, 200)
    assert len(capa) < 1024 * 1024
    ruta = tmp_path / "imagen.tar"
    docker_save(ruta, [capa, _capa([("etc/nginx/nginx.conf", NGINX_VIEJO)])])
    hs, pico = _mide(lambda: escanear_imagen(ruta))
    assert pico < 50 * 1024 * 1024
    assert "tope_encabezado" in _motivos(hs)
    aviso = next(h for h in hs if h.evidencia.get("motivo") == "tope_encabezado")
    assert "1024 KB" in aviso.explicacion_es and "1024 KB" in aviso.explicacion_en and "layer" in aviso.explicacion_en
    assert any(h.archivo == "imagen.tar:/etc/nginx/nginx.conf" for h in hs)      # las demás capas siguen


def test_capa_sin_comprimir_con_encabezado_gigante_tambien_se_salta(tmp_path):
    ruta = tmp_path / "imagen.tar"
    docker_save(ruta, [_encabezado_gigante(b"L", 2000) + b"\0" * 1024, _capa([("etc/nginx/nginx.conf", NGINX_VIEJO)])])
    hs, pico = _mide(lambda: escanear_imagen(ruta))
    assert pico < 50 * 1024 * 1024 and "tope_encabezado" in _motivos(hs)


@pytest.mark.parametrize("tipo", [b"L", b"x", b"X"])
@pytest.mark.parametrize("comprimido", [False, True])
def test_tar_de_afuera_con_encabezado_gigante_se_rechaza_sin_gastar_memoria(tmp_path, tipo, comprimido):
    ruta = tmp_path / "imagen.tar"
    datos = _encabezado_gigante(tipo, 200) + (b"\0" * 1024 * 1024) * 200
    ruta.write_bytes(gzip.compress(datos, 9) if comprimido else datos)
    _, pico = _mide(lambda: pytest.raises(ImagenInvalida, escanear_imagen, ruta))
    assert pico < 50 * 1024 * 1024
    with pytest.raises(ImagenInvalida) as e:
        escanear_imagen(ruta)
    assert "KB" in str(e.value) and "header" in str(e.value)


def test_encabezados_normales_largos_no_cambian_el_resultado(tmp_path):
    largo = "etc/" + "d" * 150 + "/" + "e" * 150 + "/nginx.conf"          # GNU 'L' legítimo
    ti = tarfile.TarInfo("etc/pax/ñandú.conf")
    ti.pax_headers = {"comment": "x" * 5000}                              # PAX 'x' legítimo
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as t:
        ti.size = len(NGINX_VIEJO)
        t.addfile(ti, io.BytesIO(NGINX_VIEJO))
    capa_pax = buf.getvalue()
    capa_gnu = _capa([(largo, NGINX_VIEJO)])
    ruta = tmp_path / "imagen.tar"
    docker_save(ruta, [capa_gnu, capa_pax])
    hs = escanear_imagen(ruta)
    assert "tope_encabezado" not in _motivos(hs)
    archivos = {h.archivo for h in hs}
    assert f"imagen.tar:/{largo}" in archivos and "imagen.tar:/etc/pax/ñandú.conf" in archivos


# ------------------------------------------------------------------ R34 (S52-01, S52-02): el corte va dentro de tarfile
def _registro_pax(clave: str, valor: str) -> bytes:
    cuerpo = f" {clave}={valor}\n"
    n = len(cuerpo) + 1
    while len(str(n)) + len(cuerpo) != n:
        n += 1
    return f"{n}{cuerpo}".encode()


def _bloque(nombre: str, tipo: bytes, size: int) -> bytes:
    ti = tarfile.TarInfo(nombre)
    ti.type, ti.size = tipo, size
    return ti.tobuf(tarfile.GNU_FORMAT)


def _capa_x_solaris_valida(mb: int) -> bytes:
    """S52-01: encabezado Solaris 'X' con un registro PAX `comment=` VÁLIDO de `mb` MB (tarfile lo leería y lo aceptaría)."""
    largo = mb * 1024 * 1024
    cabeza = f"{largo} comment=".encode()
    relleno = largo - len(cabeza) - 1
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", compresslevel=9) as gz:
        gz.write(_bloque("PaxHeader/x", b"X", largo) + cabeza)
        trozo = b"a" * (1024 * 1024)
        while relleno >= len(trozo):
            gz.write(trozo)
            relleno -= len(trozo)
        gz.write(b"a" * relleno + b"\n" + b"\0" * ((-largo) % 512) + b"\0" * 1024)
    return buf.getvalue()


def _capa_desfase_pax_global(mb: int) -> bytes:
    """S52-02: PAX global `size=512` + 'x' sin `size` + archivo de 0 bytes (tarfile le aplica 512) + bloque que un lector
    aparte tomaría por encabezado + 'L' de `mb` MB que para tarfile SÍ es encabezado."""
    g, x = _registro_pax("size", "512"), _registro_pax("comment", "a")
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", compresslevel=9) as gz:
        gz.write(_bloque("g", b"g", len(g)) + g.ljust(512, b"\0"))
        gz.write(_bloque("x", b"x", len(x)) + x.ljust(512, b"\0"))
        gz.write(_bloque("cero", b"0", 0) + _bloque("falso", b"0", 512))
        gz.write(_bloque("././@LongLink", b"L", mb * 1024 * 1024))
        for _ in range(mb):
            gz.write(b"a" * (1024 * 1024))
        gz.write(b"\0" * 1024)
    return buf.getvalue()


def _capa_sparse_extendida(mb: int) -> bytes:
    """GNU sparse 'S' con `mb` MB de bloques extendidos (21 pares cada uno): tarfile los junta todos en una lista."""
    cab = bytearray(_bloque("ralo", tarfile.GNUTYPE_SPARSE, 0))
    cab[482] = 1                                                          # isextended
    cab[148:156] = b" " * 8
    cab[148:156] = b"%06o\0 " % sum(cab)
    bloque = bytearray(512)
    for i in range(21):
        bloque[i * 24:i * 24 + 24] = b"%011o\0%011o\0" % (1000 + i, 1000)
    bloque[504] = 1
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", compresslevel=9) as gz:
        gz.write(bytes(cab))
        for _ in range(mb * 2048):
            gz.write(bytes(bloque))
        gz.write(b"\0" * 1536)
    return buf.getvalue()


@pytest.mark.parametrize("hacer", [_capa_x_solaris_valida, _capa_desfase_pax_global, _capa_sparse_extendida],
                         ids=["S52-01-X", "S52-02-g", "sparse"])
def test_encabezados_que_rodeaban_al_vigia_se_cortan_con_poca_memoria(tmp_path, hacer):
    capa = hacer(64)
    assert len(capa) < 1024 * 1024
    ruta = tmp_path / "imagen.tar"
    docker_save(ruta, [capa, _capa([("etc/nginx/nginx.conf", NGINX_VIEJO)])])
    hs, pico = _mide(lambda: escanear_imagen(ruta))
    assert pico < 32 * 1024 * 1024                    # antes: más que el tamaño declarado (64 MB o más)
    assert "tope_encabezado" in _motivos(hs) and "capa_ilegible" not in _motivos(hs)
    assert any(h.archivo == "imagen.tar:/etc/nginx/nginx.conf" for h in hs)      # las demás capas siguen


def test_tar_de_afuera_con_desfase_pax_global_se_rechaza(tmp_path):
    ruta = tmp_path / "imagen.tar"
    ruta.write_bytes(gzip.decompress(_capa_desfase_pax_global(64)))
    _, pico = _mide(lambda: pytest.raises(ImagenInvalida, escanear_imagen, ruta))
    assert pico < 32 * 1024 * 1024
    with pytest.raises(ImagenInvalida) as e:
        escanear_imagen(ruta)
    assert "1024 KB" in str(e.value) and "header" in str(e.value)


def test_pax_global_legitimo_y_sparse_chico_no_cambian(tmp_path):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT, pax_headers={"comment": "g" * 3000}) as t:
        ti = tarfile.TarInfo("etc/nginx/nginx.conf")
        ti.size = len(NGINX_VIEJO)
        t.addfile(ti, io.BytesIO(NGINX_VIEJO))
    ruta = tmp_path / "imagen.tar"
    docker_save(ruta, [_capa_sparse_extendida(0), buf.getvalue()])
    hs = escanear_imagen(ruta)
    assert "tope_encabezado" not in _motivos(hs) and "capa_ilegible" not in _motivos(hs)
    assert any(h.archivo == "imagen.tar:/etc/nginx/nginx.conf" for h in hs)


def test_sin_resourcewarning_de_scandir(tmp_path, monkeypatch):
    """R33.1: el iterador de `os.scandir` se cierra con `with`. Sin cerrar, el aviso sale por `sys.unraisablehook`."""
    import gc
    import sys
    import warnings
    vistos = []
    monkeypatch.setattr(sys, "unraisablehook", vistos.append)
    ruta = tmp_path / "imagen.tar"
    docker_save(ruta, [_capa([("etc/nginx/nginx.conf", NGINX_VIEJO)])])
    with warnings.catch_warnings():
        warnings.simplefilter("error", ResourceWarning)
        hs = escanear_imagen(ruta)
        gc.collect()
    assert not [u for u in vistos if isinstance(u.exc_value, ResourceWarning)]
    assert any(h.archivo == "imagen.tar:/etc/nginx/nginx.conf" for h in hs)
