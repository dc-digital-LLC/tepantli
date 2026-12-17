"""DNSSEC en archivos (R19.36): zonas, salida de dnssec-keygen y named.conf. Sin red."""
from pathlib import Path

import pytest

from tepantli import dnssec_algoritmos as tabla
from tepantli.codigo import dnssec, escaner
from tepantli.red import dns as red_dns

CLAVE = "AwEAAcF" + "x" * 80


def rev(texto, rel="db.ejemplo.mx"):
    hs, cub = dnssec.revisar(texto, rel)
    return {(h.regla, h.linea): h for h in hs}, hs


def reglas(texto, rel="db.ejemplo.mx"):
    return [h.regla for h in dnssec.revisar(texto, rel)[0]]


@pytest.mark.parametrize("alg,regla,nivel", [
    (5, "PQC-DNSSEC-001", "rojo"), (7, "PQC-DNSSEC-001", "rojo"), (1, "PQC-DNSSEC-001", "rojo"),
    (8, "PQC-DNSSEC-002", "amarillo"), (10, "PQC-DNSSEC-002", "amarillo"),
    (13, "PQC-DNSSEC-003", "amarillo"), (14, "PQC-DNSSEC-003", "amarillo"),
    (15, "PQC-DNSSEC-004", "amarillo"), (16, "PQC-DNSSEC-004", "amarillo"),
    (18, "PQC-DNSSEC-005", "verde"),
])
def test_dnskey_por_numero(alg, regla, nivel):
    hs = dnssec.revisar(f"ejemplo.mx. 3600 IN DNSKEY 257 3 {alg} {CLAVE}\n", "db.ejemplo.mx")[0]
    assert [(h.regla, h.nivel) for h in hs] == [(regla, nivel)]
    assert CLAVE not in hs[0].fragmento and "llave omitida" in hs[0].fragmento      # no se guarda la llave
    assert hs[0].evidencia["algoritmo_numero"] == alg


def test_nombre_en_vez_de_numero_y_aviso_sin_estandar_pq():
    hs = dnssec.revisar("ejemplo.mx. IN DNSKEY 256 3 ECDSAP256SHA256 " + CLAVE + "\n", "ejemplo.zone")[0]
    assert hs[0].regla == "PQC-DNSSEC-003"
    assert "no hay un algoritmo DNSSEC postcuántico estándar" in hs[0].explicacion_es.replace("Todavía ", "")
    assert "MLDSA44" in hs[0].explicacion_es


def test_ds_cds_digest_sha1_y_algoritmo():
    r, hs = rev("ejemplo.mx. IN DS 12345 13 1 AABBCC\nejemplo.mx. IN DS 12345 13 2 AABBCC\n")
    assert sorted(h.regla for h in hs) == ["PQC-DNSSEC-003", "PQC-DNSSEC-007"]
    assert [h.nivel for h in hs if h.regla == "PQC-DNSSEC-007"] == ["amarillo"]


def test_rrsig_se_avisa_una_vez_por_algoritmo():
    z = "".join(f"h{i}.ejemplo.mx. 300 IN RRSIG A 13 3 300 20300101000000 20250101000000 1234 ejemplo.mx. QUJD\n" for i in range(50))
    hs = dnssec.revisar(z, "db.ejemplo.mx.signed")[0]
    assert len(hs) == 1 and hs[0].regla == "PQC-DNSSEC-003" and hs[0].evidencia["apariciones"] == 50


def test_dnskey_multilinea_con_parentesis():
    z = "ejemplo.mx. IN DNSKEY 257 3 8 (\n    " + CLAVE + "\n    " + CLAVE + " )\n"
    hs = dnssec.revisar(z, "db.ejemplo.mx")[0]
    assert [h.regla for h in hs] == ["PQC-DNSSEC-002"] and hs[0].linea == 1


def test_comentarios_y_ignorar():
    z = "; ejemplo.mx. IN DNSKEY 257 3 5 " + CLAVE + "\nejemplo.mx. IN DNSKEY 257 3 5 " + CLAVE + " ; pqc-scan: ignorar\n"
    assert dnssec.revisar(z, "db.ejemplo.mx")[0] == []


def test_llave_de_dnssec_keygen_por_contenido_y_por_nombre():
    rel = "Kejemplo.mx.+013+26160.key"
    assert dnssec.es_archivo_dnssec(rel)
    hs = dnssec.revisar("; This is a zone-signing key, keyid 26160, for ejemplo.mx.\nejemplo.mx. IN DNSKEY 256 3 13 " + CLAVE + "\n", rel)[0]
    assert [h.regla for h in hs] == ["PQC-DNSSEC-003"]
    hs = dnssec.revisar("ejemplo.mx. IN DNSKEY 257 3 18 " + CLAVE + "\n", "Kejemplo.mx.+018+00001.key")[0]
    assert [h.regla for h in hs] == ["PQC-DNSSEC-005"]


def test_numero_desconocido_es_por_confirmar():
    hs = dnssec.revisar("ejemplo.mx. IN DNSKEY 257 3 99 " + CLAVE + "\n", "db.ejemplo.mx")[0]
    assert [(h.regla, h.nivel) for h in hs] == [("PQC-DNSSEC-006", "amarillo")] and "por confirmar" in hs[0].explicacion_es


def test_tlsa_solo_informativo():
    hs = dnssec.revisar("_443._tcp.www.ejemplo.mx. IN TLSA 3 1 1 " + "AB" * 32 + "\n_25._tcp.mx.ejemplo.mx. IN TLSA 2 0 2 " + "CD" * 64 + "\n", "ejemplo.zone")[0]
    assert [(h.regla, h.nivel) for h in hs] == [("PQC-DNSSEC-010", "verde")] * 2
    assert "DANE-EE" in hs[0].explicacion_es and "SubjectPublicKeyInfo" in hs[0].explicacion_es and "SHA-256" in hs[0].explicacion_es
    assert (hs[1].evidencia["uso"], hs[1].evidencia["selector"], hs[1].evidencia["coincidencia"]) == (2, 0, 2)


def test_zona_sin_dnssec_o_archivo_ajeno_no_dice_nada():
    assert reglas("ejemplo.mx. IN A 192.0.2.1\nejemplo.mx. IN MX 10 mx.ejemplo.mx.\n") == []
    assert reglas("ejemplo.mx. IN DNSKEY 257 3 5 " + CLAVE, "README.txt") == []


# ------------------------------------------------------------------ named.conf
BIND = '''options { directory "/var/cache/bind"; };
dnssec-policy "mia" {
    keys {
        ksk lifetime unlimited algorithm rsasha1 2048;
        zsk lifetime 90d algorithm ecdsap256sha256;
    };
};
dnssec-policy "corta" { keys { csk lifetime unlimited algorithm rsasha256 1024; }; };
dnssec-policy "pq" { keys { csk lifetime unlimited algorithm mldsa44; }; };
dnssec-policy "ed" { keys { csk lifetime unlimited algorithm 15; }; };
zone "ejemplo.mx" { type primary; file "db.ejemplo.mx"; dnssec-policy default; inline-signing yes; };
zone "viejo.mx" { type primary; file "db.viejo.mx"; auto-dnssec maintain; };
'''


def test_named_conf_politicas_y_auto_dnssec():
    r, hs = rev(BIND, "named.conf.local")
    por_linea = {h.linea: (h.regla, h.nivel) for h in hs}
    assert por_linea[4] == ("PQC-DNSSEC-020", "rojo")           # rsasha1
    assert por_linea[5] == ("PQC-DNSSEC-021", "amarillo")       # ecdsap256sha256
    assert por_linea[8] == ("PQC-DNSSEC-020", "rojo")           # RSA de 1024 bits
    assert por_linea[9] == ("PQC-DNSSEC-022", "verde")          # mldsa44
    assert por_linea[10] == ("PQC-DNSSEC-021", "amarillo")      # ed25519 (15)
    assert por_linea[11] == ("PQC-DNSSEC-023", "amarillo")      # policy default
    assert por_linea[12] == ("PQC-DNSSEC-030", "amarillo")      # auto-dnssec
    assert "ECDSAP256SHA256" in [h for h in hs if h.linea == 11][0].explicacion_es
    assert "dnssec-policy" in [h for h in hs if h.linea == 12][0].arreglo_es


def test_named_conf_bueno_y_comentarios():
    ok = 'dnssec-policy "mia" { keys { csk lifetime unlimited algorithm ecdsap256sha256; }; };\n'
    assert reglas(ok, "named.conf") == ["PQC-DNSSEC-021"]
    com = '// auto-dnssec maintain;\n/* dnssec-policy default; */\n# dnssec-policy "x" { keys { csk algorithm rsasha1; }; };\n'
    assert reglas(com, "named.conf") == []
    assert reglas("dnssec-policy none;\n", "named.conf") == []


def test_politica_default_definida_en_el_mismo_archivo_no_se_marca_por_defecto():
    t = 'dnssec-policy "default" { keys { csk lifetime unlimited algorithm ed25519; }; };\nzone "a" { dnssec-policy default; };\n'
    assert reglas(t, "named.conf") == ["PQC-DNSSEC-021"]


# ------------------------------------------------------------------ motor completo
def test_el_escaner_de_carpetas_lo_encuentra(tmp_path):
    (tmp_path / "db.ejemplo.mx").write_text("ejemplo.mx. IN DNSKEY 257 3 7 " + CLAVE + "\n_443._tcp.ejemplo.mx. IN TLSA 3 1 1 AB\n")
    (tmp_path / "ejemplo.zone").write_text("ejemplo.mx. IN DS 1 13 2 AA\n")
    (tmp_path / "Kejemplo.mx.+008+00001.key").write_text("ejemplo.mx. IN DNSKEY 256 3 8 " + CLAVE + "\n")
    (tmp_path / "named.conf.options").write_text("auto-dnssec maintain;\n")
    hs = escaner.escanear_directorio(tmp_path) if hasattr(escaner, "escanear_directorio") else None
    if hs is None:
        hs = []
        for p in sorted(tmp_path.iterdir()):
            hs += escaner.escanear_archivo(p, p.name)
    por = {(h.archivo, h.regla) for h in hs if h.regla.startswith("PQC-DNSSEC")}
    assert ("db.ejemplo.mx", "PQC-DNSSEC-001") in por and ("db.ejemplo.mx", "PQC-DNSSEC-010") in por
    assert ("ejemplo.zone", "PQC-DNSSEC-003") in por
    assert ("Kejemplo.mx.+008+00001.key", "PQC-DNSSEC-002") in por
    assert ("named.conf.options", "PQC-DNSSEC-030") in por
    assert not any(CLAVE in (h.fragmento or "") for h in hs)


def test_red_y_archivos_dan_el_mismo_nivel_para_cada_numero():
    """R19.43: una sola tabla (`dnssec_algoritmos`); `red` y archivos no pueden contradecirse en ningún número 0-255."""
    for n in range(256):
        hs_red = red_dns.hallazgos_dnssec("ejemplo.mx", {"dnskey": [{"alg": n, "bits": None, "ksk": True}], "ds": []})
        assert len(hs_red) == 1, n
        hs_arch = dnssec.revisar(f"ejemplo.mx. IN DNSKEY 257 3 {n} {CLAVE}\n", "db.ejemplo.mx")[0]
        assert len(hs_arch) == 1, n
        assert hs_red[0].nivel == hs_arch[0].nivel == tabla.nivel(n), (n, hs_red[0].nivel, hs_arch[0].nivel)


def test_18_verde_experimental_y_19_amarillo_por_confirmar_en_los_dos():
    assert tabla.buscar(18).nivel == "verde" and "BIND 9" in tabla.buscar(18).fuente and "experimental" in tabla.buscar(18).fuente
    assert tabla.buscar(19).nivel == "amarillo" and tabla.buscar(19).familia == "por_confirmar" and "por confirmar" in tabla.buscar(19).fuente
    r = red_dns.hallazgos_dnssec("ejemplo.mx", {"dnskey": [{"alg": 19, "bits": None, "ksk": True}], "ds": []})[0]
    a = dnssec.revisar(f"ejemplo.mx. IN DNSKEY 257 3 19 {CLAVE}\n", "db.ejemplo.mx")[0][0]
    assert (r.regla, r.nivel) == ("PQC-DNS-007", "amarillo") and (a.regla, a.nivel) == ("PQC-DNSSEC-006", "amarillo")
    r = red_dns.hallazgos_dnssec("ejemplo.mx", {"dnskey": [{"alg": 18, "bits": None, "ksk": True}], "ds": []})[0]
    assert (r.regla, r.nivel) == ("PQC-DNS-006", "verde") and "BIND 9" in r.explicacion_es


def test_ninguna_otra_tabla_de_algoritmos_en_red_ni_archivos():
    """Los números 18 y 19 solo se definen en `dnssec_algoritmos.py`."""
    import re
    raiz = Path(dnssec.__file__).parent.parent
    for f in (raiz / "red" / "dns.py", raiz / "codigo" / "dnssec.py"):
        assert not re.search(r"\b19:\s*\(?\s*\"MTLMLDSA44\"", f.read_text()), f
