"""O-059 (R35): política editable, etiquetas, sistemas e insignia SVG local."""
import datetime as dt
import json
import xml.dom.minidom

import pytest

from tepantli import politica, yaml_min
from tepantli.cli import main
from tepantli.codigo import insignia
from tepantli.modelo import Hallazgo, Resultado

HOY = dt.date(2026, 12, 17)


def _h(fam, alg, nivel="rojo", tam=None, archivo="a.py", contexto="produccion"):
    ev = {"familia": fam}
    if tam:
        ev["tamano"] = tam
    return Hallazgo(regla="PQC-X", nivel=nivel, categoria="codigo", algoritmo=alg, explicacion_es="e", arreglo_es="a",
                    archivo=archivo, evidencia=ev, contexto=contexto)


# --- lector YAML ---------------------------------------------------------------------
def test_yaml_subconjunto():
    d = yaml_min.leer("# c\nversion: 1\nx: 'a # b'  # nota\nl: [a, \"b,c\", 3]\nm:\n  - familia: RSA\n    rol: TI\n  - familia: ECC\nf: true\nn:\n")
    assert d == {"version": 1, "x": "a # b", "l": ["a", "b,c", 3],
                 "m": [{"familia": "RSA", "rol": "TI"}, {"familia": "ECC"}], "f": True, "n": None}


@pytest.mark.parametrize("malo", ["a: &x 1", "a: 1\na: 2", "a:\n\t- 1", "a: |\n  x", "a: {b: 1}", "- x", "a: 'x", "a: !!str 1", "---\na: 1\n---\nb: 2"])
def test_yaml_rechaza_lo_no_soportado(malo):
    with pytest.raises(yaml_min.YamlInvalido):
        yaml_min.leer(malo)


def test_yaml_vacio_y_fechas_como_texto():
    assert yaml_min.leer("") == {} and yaml_min.leer("f: 2030-12-31") == {"f": "2030-12-31"}


# --- política --------------------------------------------------------------------------
def _pol(texto="", norma=None, tmp=None):
    ruta = None
    if texto:
        ruta = tmp / "tepantli-politica.yml"
        ruta.write_text(texto, encoding="utf-8")
    return politica.cargar_politica(ruta, norma=norma)


def test_sin_archivo_ni_norma_no_hay_politica(tmp_path):
    assert politica.cargar_politica(None, tmp_path) is None


def test_clasifica_debil_hoy_y_debil_cuantica(tmp_path):
    p = _pol("minimos:\n  rsa_bits: 3072\n", tmp=tmp_path)
    assert politica.clasificar(_h("SHA1", "SHA-1"), p) == "debil_hoy"
    assert politica.clasificar(_h("RSA", "RSA-1024", tam=1024), p) == "debil_hoy"
    assert politica.clasificar(_h("RSA", "RSA-2048", tam=2048), p) == "debil_hoy"      # bajo el mínimo de la política
    assert politica.clasificar(_h("RSA", "RSA-4096", tam=4096), p) == "debil_cuantica"
    assert politica.clasificar(_h("ECC", "ECC P-256"), p) == "debil_cuantica"
    assert politica.clasificar(_h("TLS", "TLS 1.0"), p) == "debil_hoy"
    assert politica.clasificar(_h("TLS", "TLS 1.2", nivel="amarillo"), p) is None
    assert politica.clasificar(_h("PQ", "ML-KEM", nivel="verde"), p) is None


def test_plantilla_nist_avisa_y_no_promete_cumplimiento(tmp_path):
    p = _pol(norma="nist-ir-8547")
    hs, r = politica.aplicar([_h("RSA", "RSA-4096", tam=4096)], p, hoy=dt.date(2030, 6, 1), avisar_meses=12)
    pol = [h for h in hs if h.regla.startswith("PQC-POL")]
    assert [h.regla for h in pol] == ["PQC-POL-001"] and pol[0].nivel == "amarillo"
    assert r["guia"] is True and "no" in r["aviso_es"] and "not" in r["aviso_en"]
    assert hs[0].evidencia["politica"]["plazo"] == "2030-12-31"


def test_lejos_del_plazo_no_avisa_y_vencido_es_rojo_solo_con_fallar_ya():
    p = politica.cargar_politica(None, norma="nist-ir-8547")
    lejos, _ = politica.aplicar([_h("RSA", "RSA-4096", tam=4096)], p, hoy=HOY, avisar_meses=12)
    assert not [h for h in lejos if h.regla.startswith("PQC-POL")]
    tarde = dt.date(2031, 3, 1)
    a, _ = politica.aplicar([_h("RSA", "RSA-4096", tam=4096)], p, hoy=tarde)
    b, _ = politica.aplicar([_h("RSA", "RSA-4096", tam=4096)], p, hoy=tarde, fallar_ya=True)
    assert [(h.regla, h.nivel) for h in a if h.regla.startswith("PQC-POL")] == [("PQC-POL-002", "amarillo")]
    assert [(h.regla, h.nivel) for h in b if h.regla.startswith("PQC-POL")] == [("PQC-POL-002", "rojo")]


def test_migrando_con_rol_y_fecha_propia(tmp_path):
    p = _pol("migrando:\n  - familia: ECC\n    rol: Dirección de TI\n    fecha: 2027-03-01\n", tmp=tmp_path)
    hs, _ = politica.aplicar([_h("ECC", "ECC P-256")], p, hoy=HOY, avisar_meses=6)
    nuevo = [h for h in hs if h.regla == "PQC-POL-001"][0]
    assert nuevo.evidencia["rol"] == "Dirección de TI" and "Dirección de TI" in nuevo.explicacion_es
    assert hs[0].evidencia["politica"]["en_migracion"] is True


def test_fallar_ya_cuenta_minimo_de_politica_como_rojo(tmp_path):
    p = _pol("minimos:\n  rsa_bits: 3072\n", tmp=tmp_path)
    hs, _ = politica.aplicar([_h("RSA", "RSA-2048", nivel="amarillo", tam=2048)], p, hoy=HOY, fallar_ya=True)
    assert any(h.regla == "PQC-POL-003" and h.nivel == "rojo" for h in hs)
    hs2, _ = politica.aplicar([_h("RSA", "RSA-2048", nivel="amarillo", tam=2048)], p, hoy=HOY)
    assert not any(h.regla == "PQC-POL-003" for h in hs2)


def test_lo_de_pruebas_no_dispara_plazos():
    p = politica.cargar_politica(None, norma="cnsa-2.0")
    hs, _ = politica.aplicar([_h("RSA", "RSA-4096", tam=4096, contexto="prueba")], p, hoy=dt.date(2031, 1, 1))
    assert not any(h.regla.startswith("PQC-POL") for h in hs)


@pytest.mark.parametrize("texto", ["plantilla: inventada\n", "minimos:\n  tls: '0.9'\n", "migrando:\n  - familia: RSA\n    fecha: mañana\n",
                                   "migrando:\n  - familia: RSA\n    rol: juan@example.com\n", "otra: 1\n", "avisar_meses: -1\n"])
def test_politica_invalida_se_rechaza(tmp_path, texto):
    with pytest.raises(politica.PoliticaInvalida):
        _pol(texto, tmp=tmp_path)


def test_politica_en_enlace_simbolico_no_se_sigue(tmp_path):
    real = tmp_path / "otro.yml"
    real.write_text("plantilla: nist-ir-8547\n")
    (tmp_path / "tepantli-politica.yml").symlink_to(real)
    assert politica.cargar_politica(None, tmp_path) is None


# --- etiquetas y sistemas ---------------------------------------------------------------
def test_etiquetas():
    assert politica.parsear_etiquetas(["env=produccion", "Owner=Finanzas"]) == {"env": "produccion", "owner": "Finanzas"}
    for mala in ["sin_igual", "=x", "A B=1", "owner=ana@example.com"]:
        with pytest.raises(politica.PoliticaInvalida):
            politica.parsear_etiquetas([mala])


def test_sistemas_por_ruta_y_validacion(tmp_path):
    f = tmp_path / "s.yml"
    f.write_text("sistemas:\n  - ruta: pagos/\n    criticidad: 5\n    exposicion: internet\n    rol: Finanzas\n"
                 "  - ruta: pagos/viejo/*.py\n    criticidad: 2\n    area: Legado\n")
    s = politica.cargar_sistemas(f)
    hs = [_h("RSA", "RSA", archivo="pagos/a.py"), _h("RSA", "RSA", archivo="pagos/viejo/b.py"), _h("RSA", "RSA", archivo="otro/c.py")]
    assert politica.aplicar_sistemas(hs, s) == 2
    assert hs[0].evidencia["sistema"] == {"criticidad": 5, "exposicion": "internet", "rol": "Finanzas"}
    assert hs[1].evidencia["sistema"]["criticidad"] == 2 and "sistema" not in hs[2].evidencia
    for malo in ["sistemas:\n  - ruta: x\n    criticidad: 9\n", "sistemas:\n  - ruta: x\n    exposicion: luna\n",
                 "sistemas:\n  - ruta: ../x\n", "sistemas:\n  - ruta: x\n    nombre: ana@example.com\n", "sistemas:\n  - criticidad: 1\n"]:
        f.write_text(malo)
        with pytest.raises(politica.PoliticaInvalida):
            politica.cargar_sistemas(f)


# --- insignia ---------------------------------------------------------------------------
def test_insignia_letras_y_svg_valido():
    def res(*niveles):
        return Resultado(tipo="codigo", objetivo=".", hallazgos=[_h("RSA", "RSA", nivel=n) for n in niveles])
    # Misma letra A–E del reporte del dueño (O-057). Solo código: «sin evidencia» de red, nunca mejor que B.
    from tepantli.reportes.resumen import resumen_dueno
    for r in (res(), res("amarillo"), res("rojo"), res(*["rojo"] * 5)):
        assert insignia.letra_y_rojos(r)[0] == resumen_dueno([r.a_dict()])["letra"]["letra"]
    assert insignia.letra_y_rojos(res())[0] in "AB"
    assert insignia.letra_y_rojos(res("rojo"))[:2][1] == 1
    assert insignia.letra_y_rojos(res("rojo"))[0] in "CDE"
    s = insignia.svg(res("amarillo"))
    xml.dom.minidom.parseString(s)
    l = insignia.letra_y_rojos(res("amarillo"))[0]
    assert f"{l} · 0 rojos" in s and "http" not in s.replace("http://www.w3.org/2000/svg", "") and "<script" not in s
    assert f"{l} · 0 red" in insignia.svg(res("amarillo"), "en")


def test_insignia_pruebas_cuentan_como_mucho_amarillo():
    r = Resultado(tipo="codigo", objetivo=".", hallazgos=[_h("RSA", "RSA", contexto="prueba")])
    letra, rojos, _ = insignia.letra_y_rojos(r)
    assert rojos == 0   # lo de pruebas nunca cuenta como rojo en la insignia
    from tepantli.reportes.resumen import resumen_dueno
    assert letra == resumen_dueno([r.a_dict()])["letra"]["letra"]


# --- de punta a punta por la CLI ----------------------------------------------------------
def test_cli_codigo_completo(tmp_path, capsys):
    (tmp_path / "pagos").mkdir()
    (tmp_path / "pagos" / "a.py").write_text("from Crypto.PublicKey import RSA\nk = RSA.generate(4096)\nimport hashlib\nhashlib.sha1(b'x')\n")
    (tmp_path / "tepantli-politica.yml").write_text("plantilla: cnsa-2.0\nminimos:\n  rsa_bits: 3072\n")   # nombra RSA: no debe escanearse
    (tmp_path / "tepantli-sistemas.yml").write_text("sistemas:\n  - ruta: pagos/\n    criticidad: 5\n    rol: Finanzas\n")
    out = tmp_path.parent / (tmp_path.name + "-out"); out.mkdir()
    cod = main(["codigo", str(tmp_path), "--etiqueta", "env=produccion", "--etiqueta", "owner=finanzas",
                "--insignia", str(out / "i.svg"), "--json", str(out / "o.json"), "--cbom", str(out / "c.json"),
                "--formato", "sarif", "--salida", str(out / "s.sarif"), "--avisar-meses", "100"])
    capsys.readouterr()
    d = json.loads((out / "o.json").read_text())
    assert d["etiquetas"] == {"env": "produccion", "owner": "finanzas"} and d["politica"]["plantilla"] == "cnsa-2.0"
    assert not any(h.get("archivo", "").startswith("tepantli-") for h in d["hallazgos"])
    rsa = [h for h in d["hallazgos"] if h["regla"].startswith("PQC-RSA")][0]
    assert rsa["evidencia"]["sistema"]["rol"] == "Finanzas" and rsa["evidencia"]["politica"]["clase"] == "debil_cuantica"
    assert any(h["regla"] == "PQC-POL-001" for h in d["hallazgos"])
    assert (out / "i.svg").read_text().startswith("<svg") and cod == 1
    assert json.loads((out / "s.sarif").read_text())["runs"][0]["properties"]["pqcEtiquetas"]["env"] == "produccion"
    props = json.loads((out / "c.json").read_text())["metadata"]["properties"]
    assert {"name": "pqc-scan:etiqueta:env", "value": "produccion"} in props


def test_cli_avisar_meses_sin_politica_es_error(tmp_path, capsys):
    (tmp_path / "a.py").write_text("x = 1\n")
    assert main(["codigo", str(tmp_path), "--avisar-meses", "6"]) == 2
    assert "--norma" in capsys.readouterr().err


def test_cli_fallar_ya_hace_fallar_con_plazo_vencido(tmp_path, capsys):
    (tmp_path / "a.py").write_text("from Crypto.PublicKey import RSA\nk = RSA.generate(4096)\n")
    (tmp_path / "tepantli-politica.yml").write_text("migrando:\n  - familia: RSA\n    rol: TI\n    fecha: 2020-01-01\n")
    assert main(["codigo", str(tmp_path), "--fallar-ya"]) == 1


def test_cbom_con_politica_de_nube_no_choca_con_la_clase_de_la_politica(tmp_path):
    """El nombre de la política del balanceador (nube) va en `politica_nube`; `politica` es solo la clase de tepantli-politica.yml."""
    import json
    from tepantli import cli
    (tmp_path / "alb.tf").write_text('resource "aws_lb_listener" "x" {\n  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"\n}\n', encoding="utf-8")
    salida = tmp_path / "c.cdx.json"
    p = cli.construir_parser()
    a = p.parse_args(["codigo", str(tmp_path), "--cbom", str(salida)])
    a.ejecutar(a)
    assert json.loads(salida.read_text(encoding="utf-8"))["components"]
