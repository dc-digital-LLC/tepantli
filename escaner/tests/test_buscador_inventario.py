import json
import re
import shutil
import subprocess

import pytest

from tepantli.historial.panel import generar

SECRETO = "SECRETO_DE_CODIGO_777"


def _h(regla, nivel, archivo, alg, contexto=None, objetivo=None):
    h = {"regla": regla, "nivel": nivel, "categoria": "codigo", "algoritmo": alg, "linea": 7,
         "explicacion_es": "Usa " + alg, "arreglo_es": "Cambia a ML-KEM.", "explicacion_en": "Uses " + alg,
         "arreglo_en": "Switch to ML-KEM.", "fragmento": f"k = rsa.generate()  # {SECRETO}"}
    if archivo:
        h["archivo"] = archivo
    if objetivo:
        h["objetivo"] = objetivo
    if contexto:
        h["contexto"] = contexto
    return h


ESC = [{"herramienta": "pqc-scan", "tipo": "codigo", "objetivo": "repo", "fecha": "2026-12-01T10:00:00+00:00",
        "hallazgos": [_h("PQC-RSA-001", "rojo", "src/pagos/a.py", "RSA-2048"),
                      _h("PQC-MD5-001", "amarillo", "tests/t.py", "MD5", "prueba"),
                      _h("PQC-ECC-001", "amarillo", "docs/ej.py", "ECDSA P-256", "ejemplo"),
                      _h("PQC-TLS-012", "amarillo", None, "TLS 1.2", objetivo="ejemplo.mx:443"),
                      _h("PQC-OK-001", "verde", "main.py", "ML-KEM-768")]}]


def _datos(t):
    m = re.search(r"<script type='application/json' id='inv-datos'[^>]*>(.*?)</script>", t, re.S)
    from tepantli.historial.etapas import descomprimir
    return descomprimir(json.loads(m.group(1).replace("\\u003c", "<").replace("\\u003e", ">").replace("\\u0026", "&")))


@pytest.mark.parametrize("idioma", ["es", "en"])
def test_controles_y_filtros_combinables(idioma):
    t = generar(ESC, hoy="2026-12-11", idioma=idioma)
    for i in ("inv-q", "inv-nivel", "inv-contexto", "inv-regla", "inv-carpeta", "inv-algoritmo", "inv-csv", "inv-limpiar"):
        assert f"id='{i}'" in t
        if i not in ("inv-csv", "inv-limpiar"):
            assert f"<label for='{i}'>" in t           # cada campo con su etiqueta
    assert "id='inv-cuenta' role='status' aria-live='polite'" in t
    # sin JS la tabla completa sigue visible: los controles nacen ocultos y solo el JS los muestra
    assert "id='inv-controles' class='buscador' hidden" in t and "ctl.hidden=false" in t
    assert t.count("<tr data-nivel=") == 5
    d = _datos(t)
    assert len(d) == 5
    assert {x["contexto"] for x in d} == {"produccion", "prueba", "ejemplo"}
    assert {x["carpeta"] for x in d} >= {"src", "tests", "docs"} and any(x["carpeta"].startswith("(") for x in d)
    assert "Escape" in t   # teclado: Esc limpia la búsqueda


def test_csv_sin_codigo_ni_red():
    t = generar(ESC, hoy="2026-12-11")
    assert SECRETO not in t                       # el fragmento de código nunca llega al HTML
    d = _datos(t)
    assert set(d[0]) == {"regla", "nivel", "nivel_txt", "algoritmo", "archivo", "linea", "contexto", "carpeta", "arreglo", "familia",
                         "familia_cod", "categoria", "explicacion", "dueno", "quien"}
    assert "Descargar hallazgos (CSV)" in t and "Blob" in t and "data:text/csv" in t
    for p in ("fetch(", "XMLHttpRequest", "sendBeacon", "WebSocket", "EventSource", "<link", "src=", "@import",
              "http://", "https://"):
        assert p not in t, p
    # protección contra fórmulas en Excel
    assert "/^[=+\\-@\\t\\r]/" in t


def test_en_ingles():
    t = generar(ESC, hoy="2026-12-11", idioma="en")
    assert "Download findings (CSV)" in t and "Showing {n} of {total} findings" in t and "Clear filters" in t
    for w in ("Descargar", "Buscar", "Limpiar", "Mostrando"):
        assert w not in t
    assert "data-cols=" in t and "Rule" in t


def test_sin_datos():
    t = generar([], hoy="2026-12-11")
    assert "id='inv-controles'" not in t and "Todavía no hay datos" in t


def test_escapado():
    mal = "</script><b>x"
    esc = [{"herramienta": "pqc-scan", "tipo": "codigo", "objetivo": "r", "fecha": "2026-12-01T10:00:00+00:00",
            "hallazgos": [_h("PQC-X-001", "rojo", mal, mal)]}]
    t = generar(esc, hoy="2026-12-11")
    assert mal not in t
    assert t.count("</script>") == len(re.findall(r"<script", t))


@pytest.mark.skipif(shutil.which("node") is None, reason="sin node: solo se revisa la sintaxis si está instalado")
def test_sintaxis_js(tmp_path):
    t = generar(ESC, hoy="2026-12-11")
    js = next(x for x in re.findall(r"<script>(.*?)</script>", t, re.S) if "inv-datos" in x)
    f = tmp_path / "p.js"
    f.write_text(js, encoding="utf-8")
    r = subprocess.run(["node", "--check", str(f)], capture_output=True, text=True, encoding="utf-8")
    assert r.returncode == 0, r.stderr


SHIM = r"""
const els = {};
function El(id){ this.id=id; this.value=''; this.hidden=true; this.disabled=false; this.style={}; this.textContent=''; this.attrs={}; this.l={}; this.className='';
  this.children=[]; this.firstChild=null;
  this.appendChild=c=>{this.children.push(c); this.firstChild=this.children[0]; return c}; this.removeChild=c=>{this.children=this.children.filter(x=>x!==c); this.firstChild=this.children[0]||null; return c};
  this.addEventListener=(t,f)=>{(this.l[t]=this.l[t]||[]).push(f)}; this.setAttribute=(k,v)=>{this.attrs[k]=v}; this.getAttribute=k=>this.attrs[k];
  this.removeAttribute=k=>{delete this.attrs[k]}; this.click=()=>{(this.l.click||[]).forEach(f=>f({}))}; }
['inv-q','inv-nivel','inv-contexto','inv-regla','inv-carpeta','inv-familia','inv-algoritmo','inv-limpiar','inv-csv','inv-cuenta','inv-controles','inv-paginas','inv-pagina','inv-ant','inv-sig','inv-truncado'].forEach(i=>els[i]=new El(i));
const datos = new El('inv-datos'); datos.textContent = JSON.stringify(RAW); datos.attrs['data-cuenta']='{n}/{total}'; datos.attrs['data-pagina']='P{p}/{t}'; datos.attrs['data-pagina-tam']=String(TAM);
datos.attrs['data-cols']=JSON.stringify(['Regla','Nivel','Algoritmo','Archivo','Línea','Contexto','Arreglo','Familia']); els['inv-datos']=datos;
const tbody = new El('tbody');
const bt = ['todos','rojo','amarillo','verde'].map(k=>{const b=new El('b'+k); b.attrs['data-filtro']=k; return b;});
let descargado=null;
global.Blob = function(parts,opt){ this.parts=parts; };
global.URL = {createObjectURL: b=>{descargado=b.parts[0]; return 'blob:x';}};
global.location = {hash:''};
global.window = {addEventListener(){}};
const body = new El('body'); body.appendChild=()=>{}; body.removeChild=()=>{};
global.document = { body, getElementById:id=>els[id]||null,
  querySelector: s=> s==='#tabla-inventario tbody'?tbody:null,
  querySelectorAll: s=> s==='.filtro'?bt : [],
  createElement:()=>{const a=new El('x'); a.click=()=>{}; return a;}, createTextNode:t=>({textContent:t}) };
eval(CODIGO);
const sal = {};
const vis = ()=>tbody.children.length;
const cuenta = ()=>els['inv-cuenta'].textContent;
sal.inicial = [vis(), cuenta(), els['inv-controles'].hidden, els['inv-paginas'].hidden, els['inv-truncado'].hidden];
els['inv-contexto'].value='prueba'; els['inv-contexto'].l.change.forEach(f=>f()); sal.prueba=cuenta();
els['inv-contexto'].value=''; els['inv-q'].value='RSA pagos'; els['inv-q'].l.input.forEach(f=>f()); sal.busqueda=cuenta();
els['inv-q'].value=''; els['inv-nivel'].value='amarillo'; els['inv-carpeta'].value='docs'; els['inv-nivel'].l.change.forEach(f=>f()); sal.combinado=cuenta();
els['inv-csv'].click(); sal.csv=descargado;
els['inv-limpiar'].click(); sal.limpio=cuenta();
sal.pagina = els['inv-pagina'].textContent;
console.log(JSON.stringify(sal));
"""


@pytest.mark.skipif(shutil.which("node") is None, reason="sin node")
def test_comportamiento_con_node(tmp_path):
    t = generar(ESC, hoy="2026-12-11")
    js = next(x for x in re.findall(r"<script>(.*?)</script>", t, re.S) if "inv-datos" in x)
    raw = json.loads(re.search(r"id='inv-datos'[^>]*>(.*?)</script>", t, re.S).group(1).replace("\\u003c", "<").replace("\\u003e", ">").replace("\\u0026", "&"))
    (tmp_path / "t.js").write_text("const RAW=" + json.dumps(raw) + ";const TAM=100;const CODIGO=" + json.dumps(js) + ";" + SHIM,
                                   encoding="utf-8")
    r = subprocess.run(["node", str(tmp_path / "t.js")], capture_output=True, text=True, encoding="utf-8")
    assert r.returncode == 0, r.stderr
    s = json.loads(r.stdout)
    assert s["inicial"] == [5, "5/5", False, False, True]
    assert s["prueba"] == "1/5" and s["busqueda"] == "1/5" and s["combinado"] == "1/5" and s["limpio"] == "5/5"
    assert s["pagina"] == "P1/1"
    csv = s["csv"]
    assert csv.startswith("﻿\"Regla\",\"Nivel\"")
    assert "PQC-ECC-001" in csv and "docs/ej.py" in csv and "Cambia a ML-KEM." in csv and "PQC-RSA-001" not in csv
    assert SECRETO not in csv and csv.count("\r\n") == 2   # combinado: solo 1 fila visible + encabezado
