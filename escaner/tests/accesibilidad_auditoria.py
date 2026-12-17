"""Auditoría de accesibilidad con solo la librería estándar (html.parser). Devuelve una lista de problemas en texto."""
from __future__ import annotations

import re
from html.parser import HTMLParser

VOID = {"meta", "link", "br", "hr", "img", "input", "path", "circle", "rect", "line", "polyline", "polygon", "col", "source", "stop", "use"}
LIGAS_VAGAS = {"aquí", "aqui", "here", "click aquí", "clic aquí", "haz clic aquí", "click here", "ver", "más", "mas", "link", "liga", "enlace", "this link", "read more", "leer más", "ver más"}
PALABRAS_NIVEL = re.compile(r"\b(rojo|amarillo|verde|red|yellow|green|alto|medio|bajo|high|medium|low|atender|planear|planificar|listo|bien|handle|plan|fine)\b", re.I)
CLASES_LUZ = re.compile(r"(^|[-_ ])(bola|luz|dot|b-rojo|b-amarillo|b-verde)($|[-_ ])")
CLASES_NIVEL = {"rojo", "amarillo", "verde", "red", "yellow", "green", "high", "medium", "low", "b-rojo", "b-amarillo", "b-verde", "s-rojo", "s-amarillo", "s-verde"}


class Nodo:
    def __init__(self, tag, attrs, padre):
        self.tag, self.attrs, self.padre, self.hijos, self.partes = tag, dict(attrs), padre, [], []

    def texto(self) -> str:
        return " ".join(re.sub(r"\s+", " ", "".join(self._t())).split())

    def _t(self):
        for p in self.partes:
            yield p if isinstance(p, str) else "".join(p._t())

    def clases(self) -> set[str]:
        return set((self.attrs.get("class") or "").split())


class Arbol(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.raiz = Nodo("#raiz", [], None)
        self.actual = self.raiz
        self.todos: list[Nodo] = []
        self.estilos: list[str] = []
        self._en_estilo = False

    def handle_starttag(self, tag, attrs):
        n = Nodo(tag, attrs, self.actual)
        self.actual.hijos.append(n)
        self.actual.partes.append(n)
        self.todos.append(n)
        if tag not in VOID:
            self.actual = n
        if tag == "style":
            self._en_estilo = True
            self.estilos.append("")

    def handle_startendtag(self, tag, attrs):
        n = Nodo(tag, attrs, self.actual)
        self.actual.hijos.append(n)
        self.todos.append(n)

    def handle_endtag(self, tag):
        if tag == "style":
            self._en_estilo = False
        n = self.actual
        while n is not None and n.tag != tag:
            n = n.padre
        if n is not None and n.padre is not None:
            self.actual = n.padre

    def handle_data(self, d):
        if self._en_estilo:
            self.estilos[-1] += d
        elif self.actual.tag not in ("script", "style"):
            self.actual.partes.append(d)


def analizar(t: str) -> Arbol:
    a = Arbol()
    a.feed(t)
    a.close()
    return a


# ------------------------------------------------------------------ contraste
def _hex(c: str):
    c = c.strip().lower()
    n = {"white": "#ffffff", "black": "#000000"}
    c = n.get(c, c)
    m = re.fullmatch(r"#([0-9a-f]{3}|[0-9a-f]{6})", c)
    if not m:
        return None
    h = m.group(1)
    if len(h) == 3:
        h = "".join(x * 2 for x in h)
    return tuple(int(h[i:i + 2], 16) for i in (0, 2, 4))


def luminancia(rgb) -> float:
    def f(v):
        v /= 255
        return v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4
    r, g, b = (f(x) for x in rgb)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contraste(a, b) -> float:
    la, lb = sorted((luminancia(a), luminancia(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


def _bloques(css: str):
    """(contexto, selector, cuerpo). contexto: 'base', 'oscuro' o 'omitir' (print, @page)."""
    css = re.sub(r"/\*.*?\*/", "", css, flags=re.S)
    out = []

    def recorre(s, ctx):
        i = 0
        while i < len(s):
            j = s.find("{", i)
            if j < 0:
                break
            sel = s[i:j].strip()
            prof, k = 1, j + 1
            while k < len(s) and prof:
                prof += {"{": 1, "}": -1}.get(s[k], 0)
                k += 1
            cuerpo = s[j + 1:k - 1]
            if sel.startswith("@media"):
                if "prefers-color-scheme:dark" in sel.replace(" ", ""):
                    recorre(cuerpo, "oscuro")
                elif "print" in sel:
                    recorre(cuerpo, "omitir")
                else:
                    recorre(cuerpo, ctx)
            elif sel.startswith("@"):
                pass
            else:
                out.append((ctx, sel, cuerpo))
            i = k

    recorre(css, "base")
    return out


def _decls(cuerpo: str) -> dict:
    d = {}
    for m in re.finditer(r"([-a-z]+)\s*:\s*([^;]+)", cuerpo):
        d[m.group(1).strip()] = m.group(2).strip()
    return d


def _resuelve(v: str, vars_: dict):
    m = re.fullmatch(r"var\((--[-a-z0-9]+)\)", v.strip())
    if m:
        v = vars_.get(m.group(1), "")
    return _hex(v)


def problemas_contraste(css: str, minimo: float = 4.5) -> list[str]:
    bl = _bloques(css)
    prob = []
    for tema in ("base", "oscuro"):
        vars_: dict = {}
        for ctx, sel, cuerpo in bl:
            if sel.strip() == ":root" and (ctx == "base" or (tema == "oscuro" and ctx == "oscuro")):
                for k, v in _decls(cuerpo).items():
                    if k.startswith("--"):
                        vars_[k] = v
        reglas = [(sel, _decls(c)) for ctx, sel, c in bl if ctx in ("base", tema if tema == "oscuro" else "base") and sel.strip() != ":root"]
        fondo_body = None
        for sel, d in reglas:
            if sel.strip() == "body" or sel.strip() == "html,body":
                fondo_body = _resuelve(d.get("background", d.get("background-color", "")), vars_) or fondo_body
        fondo_body = fondo_body or (255, 255, 255)
        # fondos de tarjeta: reglas con fondo sólido y sin color propio, que no son círculos/indicadores
        tarjetas = []
        for sel, d in reglas:
            bg = _resuelve(d.get("background", d.get("background-color", "")), vars_)
            if bg and "color" not in d and re.search(r"card|\.p\b|\.p\s|asistente|th\b", sel) and bg != fondo_body:
                tarjetas.append(bg)
        for sel, d in reglas:
            fg = _resuelve(d.get("color", d.get("fill", "")) if ("color" in d or ("fill" in d and "text" in sel)) else "", vars_)
            if not fg:
                continue
            bg = _resuelve(d.get("background", d.get("background-color", "")), vars_)
            if bg and bg == fg:
                continue  # figura de un solo color (indicador), no texto
            fondos = [bg] if bg else [fondo_body] + tarjetas
            for f in fondos:
                if f is None:
                    continue
                c = contraste(fg, f)
                if c < minimo:
                    prob.append(f"contraste {c:.2f}:1 < {minimo} en '{sel}' (tema {tema})")
        # colores de texto declarados dentro de atributos style="" se revisan aparte
    return sorted(set(prob))


# ------------------------------------------------------------------ resto
def problemas(t: str, lang_esperado: str, *, contraste_css: bool = True) -> list[str]:
    a = analizar(t)
    p: list[str] = []
    html = next((n for n in a.todos if n.tag == "html"), None)
    if html is None or html.attrs.get("lang") != lang_esperado:
        p.append(f"lang debe ser {lang_esperado!r} (es {html.attrs.get('lang') if html else None!r})")
    if not any(n.tag == "title" and n.texto() for n in a.todos):
        p.append("falta <title>")
    niveles = [int(n.tag[1]) for n in a.todos if re.fullmatch(r"h[1-6]", n.tag)]
    if niveles.count(1) != 1:
        p.append(f"debe haber un solo h1 (hay {niveles.count(1)})")
    prev = 0
    for n in niveles:
        if n > prev + 1:
            p.append(f"salto de encabezados h{prev} -> h{n}")
        prev = n
    for n in a.todos:
        if n.tag == "img" and "alt" not in n.attrs:
            p.append("img sin alt")
        if n.tag == "svg" and n.attrs.get("aria-hidden") != "true":
            titulo = any(h.tag == "title" and h.texto() for h in n.hijos)
            if not (titulo or n.attrs.get("aria-label") or n.attrs.get("aria-labelledby")):
                p.append("svg sin title ni aria-label")
        if n.tag == "a":
            txt = (n.texto() or n.attrs.get("aria-label", "")).strip().lower().strip(".:")
            if not txt:
                p.append(f"liga sin texto ({n.attrs.get('href')})")
            elif txt in LIGAS_VAGAS:
                p.append(f"liga con texto vago {txt!r} ({n.attrs.get('href')})")
        if n.tag == "button" and not (n.texto() or n.attrs.get("aria-label")):
            p.append("botón sin texto")
        if n.tag in ("input", "select", "textarea") and n.attrs.get("type", "text") not in ("hidden", "submit", "button", "reset"):
            ident = n.attrs.get("id")
            con_label = ident and any(l.tag == "label" and l.attrs.get("for") == ident for l in a.todos)
            envuelto, q = False, n.padre
            while q is not None:
                if q.tag == "label":
                    envuelto = True
                q = q.padre
            if not (con_label or envuelto or n.attrs.get("aria-label") or n.attrs.get("aria-labelledby")):
                p.append(f"campo {n.tag} sin label ({ident or n.attrs.get('name')})")
        if n.tag == "form" and False:
            pass
        # semáforo: el color no puede ser lo único
        cl = n.clases()
        if cl and any(CLASES_LUZ.search(c) for c in cl) and n.tag in ("span", "div", "i", "b", "td"):
            if not (n.texto() or n.attrs.get("aria-label") or n.attrs.get("title") or n.attrs.get("role") == "img"):
                if n.attrs.get("aria-hidden") == "true" or True:
                    padre = n.padre
                    if not (padre and PALABRAS_NIVEL.search(padre.texto())):
                        p.append(f"indicador de color sin texto ni icono ({' '.join(sorted(cl))})")
    if contraste_css:
        for css in a.estilos:
            p.extend(problemas_contraste(css))
        for n in a.todos:
            st = n.attrs.get("style") or ""
            m = re.search(r"(?<![-a-z])color:\s*(#[0-9a-fA-F]{3,6})", st)
            if m:
                fondo = _hex(re.search(r"background(?:-color)?:\s*(#[0-9a-fA-F]{3,6})", st).group(1)) if re.search(r"background(?:-color)?:\s*#", st) else (255, 255, 255)
                if contraste(_hex(m.group(1)), fondo) < 4.5:
                    p.append(f"contraste bajo en style=\"{st}\"")
    return p
