"""Genera las guías cortas para el dueño (R20.4): 6 casos, ES y EN, a partir de datos/proveedores-mx.json.

Uso: python pagina/generar_guias.py   (desde la raíz del repositorio). Solo usa la biblioteca estándar.
Las preguntas para el proveedor salen TAL CUAL de `pregunta_sugerida` / `pregunta_sugerida_en`. Lo que no está
confirmado en project docs ni en los datos se escribe como «por confirmar» / «to be confirmed».
"""
from __future__ import annotations

import html
import json
import pathlib

RAIZ = pathlib.Path(__file__).resolve().parents[1]
PAGINA = RAIZ / "pagina"
DATOS = json.loads((RAIZ / "escaner" / "tepantli" / "datos" / "proveedores-mx.json").read_text(encoding="utf-8"))
PROV = {p["id"]: p for p in DATOS["proveedores"]}
ACTUALIZADO = DATOS["actualizado"]

# (id del caso) -> (página ES, página EN)
PAGINAS = {
    "windows": ("guia-windows.html", "guide-windows.html"),
    "google": ("guia-google-workspace.html", "guide-google-workspace.html"),
    "microsoft": ("guia-microsoft-365.html", "guide-microsoft-365.html"),
    "celulares": ("guia-celulares.html", "guide-phones.html"),
    "banco": ("guia-banco.html", "guide-bank.html"),
    "efirma": ("guia-efirma.html", "guide-efirma.html"),
}
TITULOS = {
    "windows": ("Si tu empresa usa Windows", "If your company uses Windows"),
    "google": ("Si tu empresa usa Google Workspace", "If your company uses Google Workspace"),
    "microsoft": ("Si tu empresa usa Microsoft 365", "If your company uses Microsoft 365"),
    "celulares": ("Si tu empresa usa iPhone y Android", "If your company uses iPhone and Android"),
    "banco": ("Si tu empresa trabaja con un banco mexicano", "If your company works with a Mexican bank"),
    "efirma": ("Si facturas con e.firma", "If you invoice with the e.firma"),
}
ESTADO = {
    "es": {"desconocido": "sin fuente pública encontrada", "en_camino": "hay señales públicas, sin un servicio confirmado",
           "listo": "servicio confirmado"},
    "en": {"desconocido": "no public source found", "en_camino": "public signs, no confirmed service",
           "listo": "confirmed service"},
}
E = lambda x: html.escape(str(x), quote=True)  # noqa: E731


def preg(pid: str, i: str) -> str:
    p = PROV[pid]
    return p["pregunta_sugerida" if i == "es" else "pregunta_sugerida_en"]


def cita(pid: str, i: str) -> str:
    """La pregunta tal cual, en un bloque que se puede copiar."""
    return f'<blockquote class="card" data-proveedor="{E(pid)}">{E(preg(pid, i))}</blockquote>'


def detalles(ids: list[str], i: str) -> str:
    out = []
    for pid in ids:
        p = PROV[pid]
        out.append(f"<details><summary>{E(p['nombre'])}</summary><p>{E(ESTADO[i][p['estado_pq']])}.</p>{cita(pid, i)}</details>")
    return "".join(out)


def lista(items: list[str]) -> str:
    return "<ul>" + "".join(f"<li>{x}</li>" for x in items) + "</ul>"


def p(x: str) -> str:
    return f"<p>{x}</p>"


C = lambda x: f"<code>{E(x)}</code>"  # noqa: E731

H2 = {"es": ("Qué revisar", "Qué pedirle al proveedor", "Qué hace pqc-scan por ti", "Lo que falta por confirmar"),
      "en": ("What to check", "What to ask the provider", "What pqc-scan does for you", "What is still to be confirmed")}


def contenido(caso: str, i: str) -> dict:
    es = i == "es"
    datos_al = (f"Datos de proveedores al {ACTUALIZADO}." if es else f"Provider data as of {ACTUALIZADO}.")
    if caso == "windows":
        lead = ("Qué revisar y qué pedir, en palabras sencillas." if es else "What to check and what to ask, in plain words.")
        revisar = [
            ("Windows 11 24H2 o posterior y Windows Server 2025 ya saben usar el intercambio de llaves híbrido postcuántico (X25519MLKEM768) en TLS, pero viene apagado por defecto y solo funciona con TLS 1.3."
             if es else
             "Windows 11 24H2 or later and Windows Server 2025 already know how to use the post-quantum hybrid key exchange (X25519MLKEM768) in TLS, but it ships turned off and only works with TLS 1.3."),
            ("Se enciende con la política de grupo o con comandos de PowerShell que corre tu encargado de sistemas; no se enciende solo."
             if es else "It is turned on with a group policy or PowerShell commands that your systems administrator runs; it does not turn on by itself."),
            ("Anota qué equipos y servidores tienen esas versiones de Windows y cuáles no."
             if es else "Write down which computers and servers have those Windows versions and which do not."),
        ]
        pedir = [
            p("Pídele a tu encargado de sistemas o a tu empresa de soporte, por escrito: «¿Qué servidores tienen Windows 11 24H2 o posterior o Windows Server 2025, quién decide encender el intercambio híbrido y lo probamos antes en un servidor de pruebas?» Esta pregunta es nuestra, no viene de la base de proveedores."
              if es else
              "Ask your systems administrator or your support company, in writing: “Which servers have Windows 11 24H2 or later or Windows Server 2025, who decides to turn on the hybrid exchange, and do we test it on a test server before?” This question is ours; it does not come from the provider data."),
            p("Si tus servidores están en Azure, usa esta pregunta de nuestra base de proveedores:" if es else
              "If your servers are in Azure, use this question from our provider data:"),
            cita("azure", i), p(datos_al),
        ]
        hace = [
            f"{C('pqc-scan arreglar iis')}: " + ("una guía de texto para IIS y Windows; no toca el registro ni IIS." if es else "a text guide for IIS and Windows; it does not touch the registry or IIS."),
            f"{C('pqc-scan red SERVIDOR:443')}: " + ("revisa desde afuera si un servidor tuyo ya ofrece el grupo híbrido." if es else "checks from the outside whether one of your servers already offers the hybrid group."),
            f"{C('pqc-scan codigo .')}: " + ("lee archivos .reg de Schannel y avisa de protocolos viejos (reglas PQC-SCH-*)." if es else "reads Schannel .reg files and warns about old protocols (rules PQC-SCH-*)."),
            ("Nunca cambia nada solo: muestra y tú decides." if es else "It never changes anything on its own: it shows and you decide."),
        ]
        falta = [
            ("Qué actualizaciones de 2026 hacen falta exactamente: por confirmar (las páginas de Microsoft no coinciden en el número)."
             if es else "Exactly which 2026 updates are needed: to be confirmed (Microsoft's pages do not agree on the number)."),
            ("Otras versiones de Windows: por confirmar; no hay una fuente confirmada." if es else "Other Windows versions: to be confirmed; there is no confirmed source."),
        ]
    elif caso == "google":
        lead = ("Qué revisar y qué pedir, en palabras sencillas." if es else "What to check and what to ask, in plain words.")
        revisar = [
            ("Google dice que google.com y *.googleapis.com ya usan ML-KEM en modo híbrido (hoja de ruta de Google Cloud)."
             if es else "Google says that google.com and *.googleapis.com already use ML-KEM in hybrid mode (Google Cloud roadmap)."),
            ("Para Gmail no hay confirmación: lo que leímos de Google sobre el cifrado de Gmail no menciona grupos postcuánticos."
             if es else "For Gmail there is no confirmation: what we read from Google about Gmail encryption does not mention post-quantum groups."),
            ("Google lista, sin fecha, habilitar la criptografía postcuántica para el cifrado del lado del cliente (CSE) y los administradores externos de llaves (EKM) de Workspace."
             if es else "Google lists, with no date, enabling post-quantum cryptography for Workspace client-side encryption (CSE) and external key managers (EKM)."),
        ]
        pedir = [p("Escríbele a Google (o a tu distribuidor de Workspace) con esta pregunta de nuestra base de proveedores:" if es else
                   "Write to Google (or to your Workspace reseller) with this question from our provider data:"),
                 cita("google-workspace", i), p(datos_al)]
        hace = [
            f"{C('pqc-scan dominio TUDOMINIO.com --correo')}: " + ("revisa los servidores de correo de tu dominio (solo EHLO y STARTTLS, máximo 3) y dice si ofrecen el intercambio híbrido." if es else "checks your domain's mail servers (EHLO and STARTTLS only, at most 3) and says whether they offer the hybrid exchange."),
            f"{C('pqc-scan guia-proveedores')}: " + ("la guía imprimible de qué preguntar a cada tipo de proveedor." if es else "the printable guide to what to ask each type of provider."),
            f"{C('pqc-scan seguimiento listar')}: " + ("anota quién contestó y quién no." if es else "tracks who answered and who did not."),
            ("Solo revisa dominios tuyos o con permiso de su dueño." if es else "It only checks domains that are yours or that you have permission to check."),
        ]
        falta = [
            ("Si Gmail ofrece hoy el intercambio híbrido: por confirmar." if es else "Whether Gmail offers the hybrid exchange today: to be confirmed."),
            ("La fecha del cifrado del lado del cliente con criptografía postcuántica: por confirmar." if es else "The date of client-side encryption with post-quantum cryptography: to be confirmed."),
        ]
    elif caso == "microsoft":
        lead = ("Qué revisar y qué pedir, en palabras sencillas." if es else "What to check and what to ask, in plain words.")
        revisar = [
            ("Microsoft dice que Windows ya tiene intercambio de llaves híbrido postcuántico en TLS (Windows 11 24H2 o posterior y Windows Server 2025) y que su meta es pasar productos y servicios a criptografía postcuántica para 2029."
             if es else "Microsoft says Windows already has post-quantum hybrid key exchange in TLS (Windows 11 24H2 or later and Windows Server 2025) and that its goal is to move products and services to post-quantum cryptography by 2029."),
            ("Para el correo de Microsoft 365 (Exchange Online) no hay confirmación: la página oficial de Exchange Online sobre TLS no menciona criptografía postcuántica."
             if es else "For Microsoft 365 mail (Exchange Online) there is no confirmation: the official Exchange Online TLS page does not mention post-quantum cryptography."),
        ]
        pedir = [p("Escríbele a Microsoft (o a tu distribuidor de Microsoft 365) con esta pregunta de nuestra base de proveedores:" if es else
                   "Write to Microsoft (or to your Microsoft 365 reseller) with this question from our provider data:"),
                 cita("microsoft-365", i), p(datos_al)]
        hace = [
            f"{C('pqc-scan dominio TUDOMINIO.com --correo')}: " + ("revisa los servidores de correo de tu dominio (solo EHLO y STARTTLS, máximo 3) y dice si ofrecen el intercambio híbrido." if es else "checks your domain's mail servers (EHLO and STARTTLS only, at most 3) and says whether they offer the hybrid exchange."),
            f"{C('pqc-scan guia-proveedores')}: " + ("la guía imprimible de qué preguntar a cada tipo de proveedor." if es else "the printable guide to what to ask each type of provider."),
            f"{C('pqc-scan seguimiento listar')}: " + ("anota quién contestó y quién no." if es else "tracks who answered and who did not."),
            ("Si también usas Windows en tus servidores, mira la guía de Windows." if es else "If you also use Windows on your servers, see the Windows guide."),
        ]
        falta = [
            ("Si Exchange Online ofrece hoy el intercambio híbrido: por confirmar." if es else "Whether Exchange Online offers the hybrid exchange today: to be confirmed."),
            ("La fecha prevista para el correo de Microsoft 365: por confirmar." if es else "The expected date for Microsoft 365 mail: to be confirmed."),
        ]
    elif caso == "celulares":
        lead = ("Qué revisar y qué pedir, en palabras sencillas." if es else "What to check and what to ask, in plain words.")
        revisar = [
            ("iPhone: iOS 26 o posterior trae ML-KEM en CryptoKit (MLKEM768 y MLKEM1024, y firmas ML-DSA), la biblioteca de Apple para que las apps lo usen."
             if es else "iPhone: iOS 26 or later ships ML-KEM in CryptoKit (MLKEM768 and MLKEM1024, and ML-DSA signatures), Apple's library for apps to use."),
            ("Eso es para lo que programan las apps. Si el iPhone ya negocia el intercambio híbrido al navegar o al hablar con tus servidores: por confirmar."
             if es else "That is for what apps program. Whether the iPhone already negotiates the hybrid exchange when browsing or talking to your servers: to be confirmed."),
            ("Android: no encontramos una fuente confirmada de ML-KEM en Android: por confirmar."
             if es else "Android: we did not find a confirmed source for ML-KEM on Android: to be confirmed."),
            ("Si tu empresa tiene una app propia, lo que cuenta es lo que hace su código y su servidor." if es else "If your company has its own app, what counts is what its code and its server do."),
        ]
        pedir = [
            p("No hay una empresa de celulares en nuestra base de proveedores de México; esta pregunta es nuestra. Pídesela por escrito a quien programa o administra tu app o tus celulares: «¿Nuestra app usa CryptoKit con ML-KEM en iOS 26 o posterior? ¿Qué le falta al servidor al que se conecta para aceptar el intercambio híbrido?»"
              if es else
              "There is no phone company in our Mexican provider data; this question is ours. Ask it in writing to whoever programs or manages your app or your phones: “Does our app use CryptoKit with ML-KEM on iOS 26 or later? What does the server it connects to need in order to accept the hybrid exchange?”"),
            p("Para el servidor de la app, usa la guía de tu nube o de Windows." if es else "For the app's server, use the guide for your cloud or for Windows."),
        ]
        hace = [
            f"{C('pqc-scan codigo .')}: " + ("lee tu app: Android (configuración de seguridad de red y manifiesto), iOS (Info.plist y excepciones de ATS), Swift con CryptoKit y Dart/Flutter." if es else "reads your app: Android (network security configuration and manifest), iOS (Info.plist and ATS exceptions), Swift with CryptoKit and Dart/Flutter."),
            ("Marca en verde el uso de ML-KEM y ML-DSA de CryptoKit y en rojo el tráfico sin cifrar o los protocolos viejos." if es else "It marks CryptoKit's ML-KEM and ML-DSA use in green and unencrypted traffic or old protocols in red."),
            ("Solo mira tu código; nunca lo sube a ningún lado." if es else "It only looks at your code; it never uploads it anywhere."),
        ]
        falta = [
            ("Si el iPhone ya usa el intercambio híbrido por su cuenta: por confirmar." if es else "Whether the iPhone already uses the hybrid exchange on its own: to be confirmed."),
            ("Todo lo de ML-KEM en Android: por confirmar." if es else "Everything about ML-KEM on Android: to be confirmed."),
        ]
    elif caso == "banco":
        lead = ("Tu banco decide cómo protege tu banca en línea; tú puedes preguntar." if es else "Your bank decides how it protects your online banking; you can ask.")
        bancos = [pid for pid, x in PROV.items() if x["tipo"] == "banco"]
        revisar = [
            ("Hasta nuestra última revisión, la mayoría de los bancos de la base no tiene una fuente pública sobre criptografía postcuántica; algunos muestran señales públicas, sin un servicio confirmado."
             if es else "As of our last review, most banks in the data have no public source on post-quantum cryptography; some show public signs, with no confirmed service."),
            ("No hay una obligación postcuántica publicada para los bancos en lo que revisamos." if es else "There is no post-quantum obligation published for banks in what we reviewed."),
            ("Anota qué banco usas para nómina, pagos y facturación y si tienes una conexión directa (API)." if es else "Write down which bank you use for payroll, payments and invoicing and whether you have a direct connection (API)."),
        ]
        pedir = [p("Elige tu banco y manda su pregunta por escrito; anota la fecha y la respuesta:" if es else
                   "Pick your bank and send its question in writing; note the date and the answer:"),
                 detalles(bancos, i), p(datos_al)]
        hace = [
            f"{C('pqc-scan proveedores RUTA')}: " + ("busca en tu carpeta qué bancos y proveedores menciona tu código, sin internet." if es else "looks in your folder for which banks and providers your code mentions, with no internet."),
            f"{C('pqc-scan guia-proveedores')}: " + ("la guía imprimible con qué preguntar y qué respuesta es buena, dudosa o mala." if es else "the printable guide with what to ask and which answer is good, doubtful or bad."),
            f"{C('pqc-scan correos')}: " + ("borradores de correo que nunca se envían solos." if es else "email drafts that are never sent on their own."),
        ]
        falta = [
            ("Si tu banco ya ofrece el intercambio híbrido en su banca en línea o su API: por confirmar." if es else "Whether your bank already offers the hybrid exchange in its online banking or API: to be confirmed."),
            ("Cualquier fecha o plan de tu banco: por confirmar hasta que lo diga por escrito." if es else "Any date or plan from your bank: to be confirmed until it says so in writing."),
        ]
    else:  # efirma
        lead = ("La e.firma y el sello de tus facturas los define el SAT, no tú." if es else "The e.firma and the seal on your invoices are defined by the SAT, not by you.")
        pacs = [pid for pid, x in PROV.items() if x["tipo"] == "pac"]
        revisar = [
            ("Dato oficial (DOF 2015 y 2016): la normativa del SAT usa hoy RSA con SHA-256. El cambio lo decide el SAT."
             if es else "Official data (DOF 2015 and 2016): the SAT rules use RSA with SHA-256 today. The SAT decides the change."),
            ("No encontramos una obligación postcuántica publicada por el SAT en nuestra última revisión." if es else "We did not find a post-quantum obligation published by the SAT in our last review."),
            ("Tu PAC (quien timbra tus facturas) también depende de lo que el SAT decida; pídele a tu contador que confirme que sigue en la lista oficial." if es else "Your PAC (the company that stamps your invoices) also depends on what the SAT decides; ask your accountant to confirm it is still on the official list."),
        ]
        pedir = [p("Al SAT (para seguir sus avisos oficiales):" if es else "To the SAT (to follow its official notices):"), cita("sat", i),
                 p("A tu PAC; elige el tuyo:" if es else "To your PAC; pick yours:"), detalles(pacs, i), p(datos_al)]
        hace = [
            f"{C('pqc-scan proveedores RUTA')}: " + ("detecta si tu código menciona al SAT, CFDI o un PAC, sin internet." if es else "detects whether your code mentions the SAT, CFDI or a PAC, with no internet."),
            f"{C('pqc-scan guia-proveedores')}: " + ("la guía imprimible con las preguntas para el SAT y los PAC." if es else "the printable guide with the questions for the SAT and the PACs."),
            f"{C('pqc-scan seguimiento listar')}: " + ("anota quién contestó y quién no." if es else "tracks who answered and who did not."),
            ("No cambia tu e.firma ni tus facturas: eso depende del SAT." if es else "It does not change your e.firma or your invoices: that depends on the SAT."),
        ]
        falta = [
            ("El tamaño exacto de la llave de la e.firma que el SAT emite hoy: por confirmar." if es else "The exact size of the e.firma key the SAT issues today: to be confirmed."),
            ("Un plan postcuántico del SAT: no hay fuente; por confirmar." if es else "A post-quantum plan from the SAT: there is no source; to be confirmed."),
        ]
    return {"lead": lead, "secciones": [(H2[i][0], lista(revisar)), (H2[i][1], "".join(pedir)),
                                         (H2[i][2], lista(hace)), (H2[i][3], lista(falta))]}


def pagina(caso: str, i: str) -> str:
    es = i == "es"
    plantilla = (PAGINA / ("que-pedirle-al-programador.html" if es else "en/what-to-ask-your-developer.html")).read_text(encoding="utf-8")
    css = plantilla[plantilla.index("<style>"): plantilla.index("</style>") + 8]
    c = contenido(caso, i)
    titulo = TITULOS[caso][0 if es else 1]
    mio = PAGINAS[caso][0 if es else 1]
    par = ("en/" + PAGINAS[caso][1]) if es else ("../" + PAGINAS[caso][0])
    otras = " · ".join(f'<a href="{PAGINAS[k][0 if es else 1]}">{E(TITULOS[k][0 if es else 1])}</a>' for k in PAGINAS if k != caso)
    desc = ("Guía corta para el dueño: qué revisar, qué pedirle al proveedor y qué hace pqc-scan por ti." if es else
            "Short guide for the owner: what to check, what to ask the provider and what pqc-scan does for you.")
    aviso = ("Inventario y plan de migración; no es una certificación ni garantía de cumplimiento legal." if es else
             "Inventory and migration plan; not a certification or a guarantee of legal compliance.")
    cuerpo = "".join(f'<section id="s{n}"><h2>{E(h)}</h2>{x}</section>' for n, (h, x) in enumerate(c["secciones"], 1))
    return (f'<!DOCTYPE html>\n<html lang="{i}">\n<head>\n<meta charset="utf-8">\n'
            '<meta name="viewport" content="width=device-width,initial-scale=1">\n<meta name="color-scheme" content="light dark">\n'
            f'<title>{E(titulo)} | Tepantli</title>\n<meta name="description" content="{E(desc)}">\n{css}\n</head>\n<body>\n'
            f'<a class="skip" href="#main">{"Saltar al contenido" if es else "Skip to content"}</a>\n'
            f'<header><nav aria-label="{"Navegación" if es else "Navigation"}"><a href="index.html">Tepantli</a>'
            f'<a href="{par}" hreflang="{"en" if es else "es"}">{"English" if es else "Español"}</a></nav></header>\n'
            f'<main id="main">\n<section style="border:0"><h1>{E(titulo)}</h1><p class="lead">{E(c["lead"])} '
            f'{"Tu código nunca sale de tu computadora." if es else "Your code never leaves your computer."}</p></section>\n'
            f'{cuerpo}\n<section id="aviso"><p>{"Otras guías" if es else "Other guides"}: {otras}</p>'
            f'<p class="aviso card">{E(aviso)}</p></section>\n</main>\n'
            f'<footer><p>{"Borrador local, sin cookies, sin analítica y sin recursos externos." if es else "Local draft, no cookies, no analytics and no external resources."}</p></footer>\n'
            '</body>\n</html>\n'), mio


def main() -> None:
    for caso in PAGINAS:
        for i in ("es", "en"):
            t, nombre = pagina(caso, i)
            destino = PAGINA / nombre if i == "es" else PAGINA / "en" / nombre
            destino.write_text(t, encoding="utf-8")


if __name__ == "__main__":
    main()
