"""Genera el panel: un solo archivo HTML, sin internet, para abrir en el navegador.

Muestra el semáforo general, la gráfica de riesgo mes a mes y los hallazgos
más recientes con su explicación y arreglo en español.
"""
from __future__ import annotations

import html
import json
import pathlib

import datetime as _dt

from ..reportes import guia_dueno as _guia
from ..reportes import imprimir as _imprimir
from . import estado_actual, normalizar, por_mes
from . import etapas as ET
from . import tendencia as TD
from . import tarjetas as TJ
from . import regreso as RG
from .textos import para, pie, aviso

# Colores del semáforo con contraste WCAG AA (texto 4.5:1; figuras 3:1) sobre el fondo claro y el oscuro.
COLOR = {"rojo": "#b3261e", "amarillo": "#7a5200", "verde": "#1b6e34"}
COLOR_OSCURO = {"rojo": "#ff8a80", "amarillo": "#f2c14e", "verde": "#6fd391"}
FONDO = {"claro": "#fafaf7", "oscuro": "#1b1b19"}
ICONO = {"rojo": "▲", "amarillo": "◆", "verde": "●"}   # forma distinta además del color y del texto
TEXTO = {
    "rojo": "Hay criptografía vieja que hay que cambiar.",
    "amarillo": "Vas bien, pero hay cosas que planear.",
    "verde": "Todo lo revisado ya está protegido.",
}


def _grafica(meses: list[dict], L: dict | None = None) -> str:
    L = L or para("es")
    if not meses:
        return f"<p class='vacio'>{html.escape(L['grafica_vacio'])}</p>"
    w, h, m = 640, 240, 40
    maximo = max(1, max(x["riesgo"] for x in meses))
    paso = (w - 2 * m) / max(1, len(meses) - 1) if len(meses) > 1 else 0
    pts = []
    for i, x in enumerate(meses):
        px = m + i * paso if len(meses) > 1 else w / 2
        py = h - m - (x["riesgo"] / maximo) * (h - 2 * m)
        pts.append((px, py, x))
    linea = " ".join(f"{px:.1f},{py:.1f}" for px, py, _ in pts)
    partes = [f"<svg viewBox='0 0 {w} {h}' role='img' aria-label='{html.escape(L['grafica_aria'])}'>",
              f"<line x1='{m}' y1='{h-m}' x2='{w-m}' y2='{h-m}' class='eje'/>",
              f"<polyline points='{linea}' class='linea'/>"]
    for px, py, x in pts:
        titulo = html.escape(L["grafica_punto"].format(mes=x["mes"], r=x["riesgo"], ro=x["rojo"], am=x["amarillo"]))
        partes.append(f"<circle cx='{px:.1f}' cy='{py:.1f}' r='5' class='punto'><title>{titulo}</title></circle>")
        partes.append(f"<text x='{px:.1f}' y='{h-m+18}' text-anchor='middle'>{x['mes']}</text>")
        partes.append(f"<text x='{px:.1f}' y='{py-10:.1f}' text-anchor='middle' class='valor'>{x['riesgo']}</text>")
    partes.append("</svg>")
    return "".join(partes)


# Buscador del lado del navegador: sin fetch ni recursos externos.
_JS = r"""
(function(){
var datos=JSON.parse(document.getElementById('asis-datos').textContent);
var SUGERENCIAS=document.getElementById('asis-datos').getAttribute('data-sugerencias');
var ABR={q:'que',k:'que',ke:'que',qe:'que',xq:'porque',pq:'porque',x:'por',d:'de',pa:'para',toy:'estoy',tamos:'estamos',ta:'esta',mlkem:'ml-kem',kyber:'ml-kem',sha1:'sha-1',cuantico:'cuantica'};
function norm(t){t=(t||'').normalize('NFD').replace(/[̀-ͯ]/g,'').toLowerCase();
 t=t.replace(/ml kem/g,'mlkem').replace(/e\.firma/g,'efirma').replace(/[^a-z0-9\- ]+/g,' ');
 return t.split(/\s+/).filter(Boolean).map(function(p){p=p.replace(/(.)\1{2,}/g,'$1');return ABR[p]||p;}).join(' ');}
function parecida(a,b){if(a===b)return true;if(a.length<5||b.length<5)return false;return a.slice(0,5)===b.slice(0,5);}
function tiene(toks,frase){var f=frase.split(' ');for(var i=0;i+f.length<=toks.length;i++){var ok=true;for(var j=0;j<f.length;j++){if(!parecida(toks[i+j],f[j])){ok=false;break;}}if(ok)return true;}return false;}
function puntaje(toks,d){if(d.requiere.length&&!d.requiere.some(function(r){return tiene(toks,r);}))return 0;
 var s=0;d.claves.forEach(function(c){if(tiene(toks,c[0]))s+=c[1];});if(d.requiere.length)s+=2;return s;}
function el(tag,cls,txt){var e=document.createElement(tag);if(cls)e.className=cls;if(txt!=null)e.textContent=txt;return e;}
function mostrar(){var q=document.getElementById('asis-pregunta').value;var caja=document.getElementById('asis-respuesta');caja.textContent='';
 if(!q.trim())return;var toks=norm(q).split(' ');var mejor=null,ms=0;
 datos.forEach(function(d){var s=puntaje(toks,d);if(s>ms){ms=s;mejor=d;}});
 if(!mejor||ms<1.5){caja.appendChild(el('p','resp','No entendí la pregunta, o eso no lo revisé todavía. Prueba con: '+SUGERENCIAS+'.'));return;}
 caja.appendChild(el('p','asis-q','Pregunta parecida: '+mejor.pregunta));
 caja.appendChild(el('p','resp',mejor.texto));
 if(mejor.borrador){caja.appendChild(el('p','de-donde','Borrador de correo (no se ha enviado; tú lo revisas y lo mandas):'));caja.appendChild(el('pre','borrador',mejor.borrador));}
 caja.appendChild(el('p','de-donde',(mejor.fuentes.length+(mejor.mas||0))?'De dónde sale:':'De dónde sale: no hay hallazgos que citar.'));
 var ul=el('ul','fuentes');mejor.fuentes.slice(0,8).forEach(function(f){var li=el('li');li.appendChild(el('code',null,f.texto));ul.appendChild(li);});
 var tot=mejor.fuentes.length+(mejor.mas||0);if(tot>8)ul.appendChild(el('li',null,'… y '+(tot-8)+' más'));caja.appendChild(ul);}
document.getElementById('asis-boton').addEventListener('click',mostrar);
document.getElementById('asis-pregunta').addEventListener('keydown',function(e){if(e.key==='Enter')mostrar();});
})();
"""


def _datos_asistente(escaneos: list[dict], excepciones: dict | None = None,
                     seguimiento: dict | None = None, hoy: str | None = None) -> list[dict]:
    """Respuestas precalculadas a las preguntas frecuentes + palabras para el buscador del navegador."""
    from ..asistente import entender as E
    from ..asistente.motor import PREGUNTAS_FRECUENTES, Asistente

    asis = Asistente(escaneos, excepciones, seguimiento, hoy)
    datos = []
    for pregunta in PREGUNTAS_FRECUENTES:
        r = asis.responder(pregunta)
        claves = [[E.normalizar(f), peso] for f, peso in E.FRASES.get(r.intencion, [])]
        requiere = []
        if r.intencion == E.GLOSARIO:
            for t in E.terminos_en(pregunta):
                requiere += [E.normalizar(f) for f in E.TERMINOS[t]]
            claves = [[E.normalizar(f), 2] for f in E.PREGUNTAS_QUE_ES]
        if r.intencion == E.CUANDO:
            requiere = []
        for tema in E.temas_en(pregunta):
            requiere += [E.normalizar(f) for f in E.TEMAS[tema]]
        for t in E.terminos_en(pregunta):
            if r.intencion != E.GLOSARIO:
                claves += [[E.normalizar(f), 1] for f in E.TERMINOS[t]]
        for palabra in ("pac", "facturacion", "efirma", "sat", "cfdi"):
            if palabra in E.normalizar(pregunta):
                requiere += ["pac", "facturacion", "efirma", "sat", "cfdi", "factura", "facturas"]
                break
        d = r.a_dict()
        d["claves"] = claves
        d["requiere"] = sorted(set(requiere) - {"https"})
        datos.append(d)
    return datos


def seccion_asistente(escaneos: list[dict], excepciones: dict | None = None,
                       seguimiento: dict | None = None, hoy: str | None = None) -> str:
    datos = _datos_asistente(escaneos, excepciones, seguimiento, hoy)
    bloques = []
    for d in datos:
        fuentes = d["fuentes"]
        lis = "".join(f"<li><code>{html.escape(f['texto'])}</code></li>" for f in fuentes[:8])
        if len(fuentes) > 8:
            lis += f"<li>… y {len(fuentes) - 8} más</li>"
        fuentes_html = (f"<p class='de-donde'>De dónde sale:</p><ul class='fuentes'>{lis}</ul>" if lis
                        else "<p class='de-donde'>De dónde sale: no hay hallazgos que citar.</p>")
        borrador = (f"<p class='de-donde'>Borrador de correo (no se ha enviado; tú lo revisas y lo mandas):</p>"
                    f"<pre class='borrador'>{html.escape(d['borrador'])}</pre>" if d.get("borrador") else "")
        bloques.append(f"<details><summary>{html.escape(d['pregunta'])}</summary>"
                       f"<p class='resp'>{html.escape(d['texto'])}</p>{borrador}{fuentes_html}</details>")
    sugerencias = html.escape(", ".join(d["pregunta"] for d in datos[:4]), quote=True)
    # En el JSON solo van las 8 primeras fuentes de cada respuesta (y cuántas más hay): con 10 000 hallazgos no se repite todo
    ligero = [{**d, "fuentes": d["fuentes"][:8], "mas": max(0, len(d["fuentes"]) - 8)} for d in datos]
    crudo = json.dumps(ligero, ensure_ascii=False, separators=(",", ":")).replace("<", "\\u003c").replace(">", "\\u003e")
    return f"""<h2>Pregúntale al asistente</h2>
<p class="sub">Contesta solo con lo que encontró tu escaneo y te dice de dónde sale cada cosa. Funciona sin internet: nada sale de tu computadora.</p>
<div class="asistente">
<label for="asis-pregunta">Escribe tu pregunta</label>
<div class="asis-fila"><input id="asis-pregunta" type="search" autocomplete="off" placeholder="por ejemplo: ¿estoy seguro?"><button id="asis-boton" type="button" aria-controls="asis-respuesta">Preguntar</button></div>
<div id="asis-respuesta" aria-live="polite"></div>
</div>
<noscript><p class="vacio">El buscador necesita JavaScript; abajo están todas las respuestas.</p></noscript>
<div class="faq">{''.join(bloques)}</div>
<script type="application/json" id="asis-datos" data-sugerencias="{sugerencias}">{crudo}</script>
<script>{_JS}</script>"""


def seccion_asistente_i(escaneos, excepciones=None, seguimiento=None, hoy=None, idioma="es", plan=None) -> str:
    """Asistente del dueño en el idioma pedido (en español con buscador; en inglés, preguntas ya contestadas)."""
    if idioma != "en":
        return seccion_asistente(escaneos, excepciones, seguimiento, hoy)
    from ..asistente import en as AEN
    escaneos = [normalizar(x) for x in escaneos]
    d = ET.datos_plan(estado_actual(escaneos), excepciones, plan, escaneos, "en")
    return AEN.seccion_html(AEN.responder(escaneos, d, seguimiento, hoy))


def _seccion_proveedores(escaneos: list[dict], seguimiento: dict | None, hoy: str | None, idioma: str = "es") -> str:
    from .. import seguimiento as SEG
    provs = SEG.proveedores_de_escaneos(escaneos)
    fs = SEG.filas(provs, seguimiento, hoy)
    return SEG.seccion_html(fs, idioma)


def _css(general: str) -> str:
    """Estilos del panel (también los usan las páginas de `pqc-scan app`)."""
    return f""":root{{--fondo:#fafaf7;--texto:#1d1d1b;--suave:#5c5c57;--linea:#e4e2dc;--rojo:{COLOR["rojo"]};--amarillo:{COLOR["amarillo"]};--verde:{COLOR["verde"]};--azul:#2a5bc0}}
@media (prefers-color-scheme:dark){{:root{{--fondo:#1b1b19;--texto:#ecebe6;--suave:#a3a29c;--linea:#34332f;--rojo:{COLOR_OSCURO["rojo"]};--amarillo:{COLOR_OSCURO["amarillo"]};--verde:{COLOR_OSCURO["verde"]};--azul:#8ab4ff}}}}
body{{font-family:system-ui,sans-serif;background:var(--fondo);color:var(--texto);max-width:960px;margin:2rem auto;padding:0 1rem}}
h1{{font-size:1.4rem;margin:0 0 .25rem}} .sub{{color:var(--suave);margin:0 0 1.5rem}}
.semaforo{{display:flex;gap:1rem;align-items:center;padding:1rem 1.25rem;border:1px solid var(--linea);border-radius:12px;margin-bottom:1.5rem}}
.luz{{width:44px;height:44px;border-radius:50%;background:var(--{general});color:var(--fondo);display:flex;align-items:center;justify-content:center;font-size:1.3rem;flex:none}}
.semaforo b{{font-size:1.15rem;text-transform:capitalize;color:var(--{general})}}
h2{{font-size:1.05rem;margin:1.5rem 0 .5rem}}
svg{{width:100%;height:auto}} svg text{{fill:var(--suave);font-size:12px}} svg .valor{{fill:var(--texto)}}
.eje{{stroke:var(--linea)}} .linea{{fill:none;stroke:var(--azul);stroke-width:2.5}} .punto{{fill:var(--azul)}}
table{{width:100%;border-collapse:collapse;font-size:.9rem}} th,td{{text-align:left;padding:.5rem;border-bottom:1px solid var(--linea);vertical-align:top}}
.bola{{display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:6px}}
.asistente{{border:1px solid var(--linea);border-radius:12px;padding:1rem 1.25rem;margin-bottom:1rem}}
.asis-fila{{display:flex;gap:.5rem;margin:.4rem 0}} .asis-fila input{{flex:1;padding:.5rem;font:inherit;border:1px solid var(--linea);border-radius:8px;background:transparent;color:inherit}}
.asis-fila button{{padding:.5rem 1rem;font:inherit;border:0;border-radius:8px;background:#2a5bc0;color:#fff;cursor:pointer}}
.resp{{white-space:pre-line}} .asis-q,.de-donde{{color:var(--suave);font-size:.85rem;margin:.5rem 0 .25rem}}
.fuentes{{font-size:.8rem;margin:0;padding-left:1.2rem}} .borrador{{white-space:pre-wrap;border:1px dashed var(--linea);padding:.75rem;font-size:.85rem}}
details{{border-bottom:1px solid var(--linea);padding:.5rem 0}} summary{{cursor:pointer;font-weight:600}}
.bola.b-rojo{{background:var(--rojo)}} .bola.b-amarillo{{background:var(--amarillo)}} .bola.b-verde{{background:var(--verde)}}
.saltar{{position:absolute;left:-999px;top:0;background:var(--texto);color:var(--fondo);padding:.6rem 1rem;z-index:10}} .saltar:focus{{left:0}}
a:focus-visible,button:focus-visible,input:focus-visible,summary:focus-visible,[tabindex]:focus-visible{{outline:3px solid var(--azul);outline-offset:2px}}
main:focus{{outline:none}} a{{color:var(--azul)}}
@media print{{:root{{--fondo:#fff;--texto:#000;--suave:#333;--linea:#999;--rojo:#b3261e;--amarillo:#7a5200;--verde:#1b6e34;--azul:#000}}
body{{max-width:none;margin:0;padding:0;font-size:11pt}} .saltar,.tabs,.filtros,.asistente,.asis-fila,noscript,.mosca-campos,a.volver{{display:none!important}}
tr,.semaforo,.mosca,details{{break-inside:avoid}} h2,h3{{break-after:avoid}} thead{{display:table-header-group}}
details>*{{display:block}} .etapa{{break-inside:auto}} svg{{max-height:8cm}}
a[href^="http"]::after{{content:" (" attr(href) ")";font-size:.8em}}}}
{ET.CSS}
{TD.CSS}
{TJ.CSS}
{RG.CSS}
.aviso-historial{{border:2px solid var(--amarillo);border-radius:12px;padding:.5rem 1.25rem;margin-bottom:1.5rem}} .aviso-historial p{{margin:.25rem 0}}
.vacio{{color:var(--suave)}} footer{{color:var(--suave);font-size:.8rem;margin:2rem 0}}
"""


_AVISO_HIST = {
    "es": {"ign": "Parte del historial se ignoró ({n} escaneos): tenían enlace, fecha futura u objetivo de otra carpeta.",
           "git": "El historial puede venir de otra parte: revisa que `.pqc/` esté en `.gitignore`.",
           "ajeno": "Este historial ya estaba en la carpeta y no lo generó esta computadora: revísalo antes de confiar en él.",
           "rot": "Aviso del historial"},
    "en": {"ign": "Part of the history was ignored ({n} scans): they had a link, a future date or a target in another folder.",
           "git": "The history may come from elsewhere: check that `.pqc/` is in `.gitignore`.",
           "ajeno": "This history was already in the folder and was not created by this computer: review it before trusting it.",
           "rot": "History notice"},
}


def franja_historial(avisos: dict | None, idioma: str = "es") -> str:
    """R30: franja con texto visible (no solo color) si `historial.cargar` descartó escaneos o el historial pudo venir
    del repo. Vacía si no hay problemas. Sin JS. No cambia semáforo ni números."""
    if not avisos or not (avisos.get("ignorados") or avisos.get("git") or avisos.get("ajeno")):
        return ""
    T = _AVISO_HIST["en" if idioma == "en" else "es"]
    li = []
    if avisos.get("ignorados"):
        li.append(T["ign"].format(n=int(avisos["ignorados"])))
    if avisos.get("git"):
        li.append(T["git"])
    if avisos.get("ajeno"):
        li.append(T["ajeno"])
    items = "".join(f"<li>{html.escape(t)}</li>" for t in li)
    return (f'<section class="aviso-historial" role="note" aria-label="{html.escape(T["rot"], quote=True)}">'
            f'<p><b>{html.escape(T["rot"])}</b></p><ul>{items}</ul></section>')



def seccion_guia(idioma: str = "es") -> str:
    """«¿Qué significa esto?»: la guía del dueño dentro del panel (R44, O-094), sin red."""
    return _guia.seccion(idioma)


def _saltar(L: dict) -> str:
    return f"<a class='saltar' href='#contenido'>{html.escape(L['saltar'])}</a>"


def _enlaces(enlaces: list[tuple[str, str]] | None, idioma: str = "es") -> str:
    if not enlaces:
        return ""
    lis = "".join(f"<li><a href='{html.escape(h, quote=True)}'>{html.escape(t)}</a></li>" for t, h in enlaces)
    return f"<h2>{html.escape(para(idioma)['enlaces'])}</h2><ul class='enlaces'>{lis}</ul>"


def pagina_simple(titulo: str, cuerpo: str, general: str = "verde", volver: str | None = "index.html",
                  idioma: str = "es", marca: str = "") -> str:
    """Página con los mismos estilos que el panel (para el asistente y el reporte técnico)."""
    L = para(idioma)
    v = f"<p><a class='volver' href='{html.escape(volver, quote=True)}'>{html.escape(L['volver'])}</a></p>" if volver else ""
    doc = (f"<!DOCTYPE html>\n<html lang=\"{L['lang']}\"><head><meta charset=\"utf-8\">"
            f"<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            f"<title>{html.escape(titulo)}</title><style>\n{_css(general)}\n</style></head><body>{_saltar(L)}{v}"
            f"<main id=\"contenido\" tabindex=\"-1\">{marca}<h1>{html.escape(titulo)}</h1>{cuerpo}</main>"
            f"<footer>{html.escape(pie(idioma))}</footer></body></html>\n")
    return _imprimir.preparar(doc, titulo, None, idioma)


def generar(escaneos: list[dict], excepciones: dict | None = None, seguimiento: dict | None = None,
            hoy: str | None = None, plan: dict | None = None, arreglos: list[dict] | None = None,
            enlaces: list[tuple[str, str]] | None = None, historial: list[dict] | None = None,
            idioma: str = "es", pendientes: str = "", avisos_historial: dict | None = None,
            versiones: dict | None = None, marca: str = "") -> str:
    L = para(idioma)
    escaneos = [normalizar(x) for x in escaneos]
    try:
        hoy_f = _dt.date.fromisoformat(hoy) if hoy else _dt.date.today()
    except ValueError:
        hoy_f = _dt.date.today()
    actuales = estado_actual(escaneos)
    niveles = [e["resumen"]["semaforo"] for e in actuales] or ["verde"]
    general = "rojo" if "rojo" in niveles else "amarillo" if "amarillo" in niveles else "verde"
    if not actuales:
        general_txt = L["sem_sin_datos"]
    else:
        general_txt = L["sem_" + general]
    ultimo = max((e["fecha"] for e in actuales), default="—")
    datos_p = ET.datos_plan(actuales, excepciones, plan,
                            escaneos if historial is None else [normalizar(x) for x in historial], idioma)
    doc = f"""<!DOCTYPE html>
<html lang="{L['lang']}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(L['titulo_html'])}</title>
<style>
{_css(general)}
</style></head><body>
{_saltar(L)}<main id="contenido" tabindex="-1">
{marca}<h1>{html.escape(L['titulo_panel'])}</h1>
<p class="sub">{html.escape(L['ultimo'].format(fecha=ultimo, n=len(actuales)))}</p>
{TJ.tres_tarjetas(escaneos, seguimiento, idioma, versiones)}
<div class="semaforo" role="status"><div class="luz" aria-hidden="true">{ICONO[general]}</div><div><b>{html.escape(L['nivel'][general].capitalize())}</b><br>{html.escape(general_txt)}</div></div>
{TJ.tarjeta_salud(escaneos, hoy_f, idioma)}
{franja_historial(avisos_historial, idioma)}
{RG.seccion_html(escaneos, idioma)}
{RG.seccion_cambios_html(escaneos, idioma)}
<h2>{html.escape(L['grafica_titulo'])}</h2>
{_grafica(por_mes(escaneos), L)}
<h2>{html.escape(L['tend_titulo_h'])}</h2>
{TD.grafica(TD.puntos([(escaneos, seguimiento)]), idioma)}
{pendientes}
{seccion_guia(idioma)}
{_enlaces(enlaces, idioma)}
{ET.seccion_etapas(actuales, arreglos, datos_p, hoy_f, _seccion_proveedores(escaneos, seguimiento, hoy, idioma), idioma,
                  ET.datos_pendientes(escaneos, arreglos))}
{seccion_asistente_i(escaneos, excepciones, seguimiento, hoy, idioma, plan)}
</main>
<footer>{html.escape(pie(idioma))}</footer>
</body></html>
"""
    return _imprimir.preparar(doc, L["titulo_panel"], None if ultimo == "—" else ultimo[:10], idioma)


def escribir(escaneos: list[dict], salida: str | pathlib.Path, excepciones: dict | None = None,
             seguimiento: dict | None = None, hoy: str | None = None, plan: dict | None = None,
             arreglos: list[dict] | None = None, idioma: str = "es",
             avisos_historial: dict | None = None) -> pathlib.Path:
    salida = pathlib.Path(salida)
    salida.write_text(generar(escaneos, excepciones, seguimiento, hoy, plan, arreglos, idioma=idioma,
                              avisos_historial=avisos_historial), encoding="utf-8")
    return salida
