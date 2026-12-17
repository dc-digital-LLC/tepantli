"""Textos en inglés del resumen para el dueño (`pqc-scan resumen --idioma en`).

Mismo contenido que el catálogo en español de `resumen.py`, familia por familia, sin siglas sin explicar
y sin palabras de promesa. Solo texto: el cálculo y las fechas vienen de `plan.py`.
"""
from __future__ import annotations

from . import textos as _tx

AVISO = _tx.AVISO["resumen"]["en"]

MESES = _tx.MESES["en"]

DIF = {"fácil": "easy", "mediano": "medium", "difícil": "hard"}

ETIQ = {"rojo": "RED", "amarillo": "YELLOW", "verde": "GREEN"}

ROTULOS = {
    "titulo": "Owner summary", "semaforo": "Overall status", "top3": "The 3 most important problems",
    "principales": "Main problems", "que_pasa": "What is happening", "importa": "Why it matters",
    "hacer": "What to do", "quien": "Who does it", "dificil": "Difficulty", "donde": "Where",
    "cuando": _tx.ROTULO_CUANDO["en"], "de_quien": "Who it depends on", "proveedor": "Depends on a provider",
    "proveedor_txt": "You and your team cannot solve these yourselves; they do not count against your status, "
                     "but they need follow-up.",
    "otros": "Other lower-priority items", "who": "Who",
    "fecha": "Scan date: {f}.", "y_mas": "and {n} more", "lineas": "{c} lines",
    "prov_titulo": "Your providers",
    "prov_nota": "Status from public sources. \"Unknown\" means we did not find a source that says.",
    "prov_cols": ("Provider", "Type", "Status", "Why it matters", "Public source"),
    "sin_fuente": "No public source", "depende_prov": " (depends on a provider)",
    "ext": "An external provider", "default_titulo": "Owner summary",
}

TIPOS = {"pac": "e-invoicing (PAC)", "banco": "bank", "erp": "business software", "hosting": "hosting",
         "correo": "email", "nube": "cloud", "gobierno": "government", "pagos": "payments", "otro": "other"}

PROV_IMPORTA = {
    "listo": "It says it is ready; confirm that its connection with you already uses the new key exchange.",
    "ligado": ("Your company uses old cryptography in the connection with this provider; if it does not "
               "update, that point stays exposed and you cannot fix it alone."),
    "otro": ("We did not see old cryptography on your side tied to it, but you should know its plan because "
             "you depend on this service."),
}

HACER_PROVEEDOR = ("Nothing to do on your side for now: ask the provider for its date and plan to move to the new "
                   "protection (or, if it is an authority such as the SAT, watch its official announcements) and "
                   "write down the answer. When it changes, this is updated.")


def temas(n: int, n_lugares: int = 0) -> str:
    """«10 topics (13 places in the code)»: same unit in every document."""
    t = "1 topic" if n == 1 else f"{n} topics"
    return f"{t} ({lugares(n_lugares)} in the code)" if n_lugares else t


def revisado(t: dict) -> str:
    return (f"{temas(t['problemas'], t['hallazgos'])} were reviewed. The places, by level: "
            f"{t['rojo']} red, {t['amarillo']} yellow, {t['verde']} green.")


def frase(sem: str, n_problemas: int, hay_proveedor: bool, lugares: int = 0) -> str:
    extra = " There is also one item that depends on a provider, explained below." if hay_proveedor else ""
    n = temas(n_problemas, lugares)
    if sem == "verde":
        return "Your business is fine for now: we found no old protection that needs attention." + extra
    if sem == "amarillo":
        return f"Your business is yellow: nothing urgent, but some things are worth planning ({n} in total)." + extra
    return ("Your business is red: there is old protection that a quantum computer could break. "
            f"It is not an emergency today; there are {n} and we show you the 3 most important.") + extra


CATALOGO: dict[str, dict] = {
    "NUBE": dict(
        titulo="Your site's cloud connection has no protection against quantum computers",
        que_pasa=("The entrance to your site on AWS (the load balancer) uses a security policy that does not "
                  "yet include protection against quantum computers."),
        importa=("Someone can record your customers' traffic today and open it in a few years, once those "
                 "computers exist. It is the door the whole public sees, so it goes first."),
        hacer=("In the AWS configuration, change the security policy of that entrance to one that includes "
               "post-quantum protection (the ones with \"PQ\" in the name). It is a one-line change; test it "
               "first in a test environment."),
        quien="The technical team", dificultad="medium"),
    "RSA": dict(
        titulo="RSA digital lock",
        que_pasa=("Your system uses the RSA digital lock (a way to protect information and sign documents) "
                  "in {lugares}."),
        importa=("A quantum computer could open or forge it in the future. What is protected with it today "
                 "could be read later."),
        hacer=("Decide with the team which use is real (protecting data or signing) and change it to the new "
               "lock approved by the US government (ML-KEM to protect, ML-DSA to sign) when your tools allow it. "
               "Meanwhile, write down where it is."),
        quien="The technical team", dificultad="hard"),
    "ECC": dict(
        titulo="Elliptic-curve digital lock",
        que_pasa=("Your system uses an \"elliptic curve\" digital lock (another very common way to protect "
                  "information) in {lugares}."),
        importa="A quantum computer could break it in the future.",
        hacer=("Change it to the new lock approved by the US government (ML-KEM to protect, ML-DSA to sign), "
               "or to a combined version of the old and the new."),
        quien="The technical team", dificultad="medium"),
    "DH": dict(
        titulo="Old key exchange (Diffie-Hellman)",
        que_pasa="Your system uses an old method to agree on secret keys (Diffie-Hellman) in {lugares}.",
        importa="A quantum computer could break it; the short-key versions can already be attacked today.",
        hacer="Change it to the new approved method (ML-KEM), or to a combined version of the old and the new.",
        quien="The technical team", dificultad="medium"),
    "DSA": dict(
        titulo="Old digital signature (DSA)",
        que_pasa="Your system uses an old digital signature called DSA in {lugares}.",
        importa="It is deprecated and a quantum computer could forge it.",
        hacer="Change it to the new approved signature (ML-DSA).",
        quien="The technical team", dificultad="medium"),
    "SHA1": dict(
        titulo="Weak fingerprint (SHA-1)",
        que_pasa=("Your system uses SHA-1, a method to take the \"fingerprint\" of a file or data, in {lugares}. "
                  "It is already broken: two different pieces of data can be made with the same fingerprint."),
        importa="If it is used to trust something (signatures, passwords), an attacker could fool the system.",
        hacer=("Change it to SHA-256 or stronger. If it is only used to recognize files and not for security, "
               "it is low urgency; the team marks it as reviewed."),
        quien="The technical team", dificultad="easy"),
    "MD5": dict(
        titulo="Weak fingerprint (MD5) in {lugares}",
        que_pasa=("Your system uses MD5, an old method to take the \"fingerprint\" of data or a file, in "
                  "{lugares}. It is already broken: two different pieces of data can be made with the same "
                  "fingerprint."),
        importa=("If it is only a fingerprint to recognize files or invoices, the risk is low. If someone trusts "
                 "it for security, it would be a problem."),
        hacer=("The team reviews each place: if it is only to recognize data, it marks it as reviewed; if it is "
               "for security, it changes it to SHA-256 (a current, strong method)."),
        quien="The technical team", dificultad="easy"),
    "OSSL": dict(
        titulo="Internal tests with an RSA lock",
        que_pasa=("Some test scripts create RSA digital credentials (the traditional digital lock) in {lugares}. "
                  "By the file name they look like internal trials only; the team must confirm it."),
        importa="If they really are only trials, they do not affect your customers, but they should use the new one.",
        hacer="Change the scripts so they also test with the new approved signature (ML-DSA) when your tool allows it.",
        quien="The technical team", dificultad="easy"),
    "PEM": dict(
        titulo="Digital credentials stored without review",
        que_pasa=("There are files with digital credentials or keys stored in {lugares}, and from the outside "
                  "we cannot see which type of lock they use."),
        importa="If they were of the old type (RSA or elliptic curves), they would need to be changed later.",
        hacer="Review them with the Tepantli tool and confirm they are not real private keys.",
        quien="The technical team", dificultad="easy"),
    "SSH": dict(
        titulo="Remote access to servers with old keys",
        que_pasa="There are old-type remote access keys (SSH) in {lugares}.",
        importa="Whoever has access to a server controls it; old keys could be broken in the future.",
        hacer="Create new-type keys and turn on the combined key exchange on the servers.",
        quien="The technical team", dificultad="easy"),
    "JWT": dict(
        titulo="User sessions signed with an old lock",
        que_pasa="The \"passes\" that keep your users' session open (JWT) are signed with RSA or curves in {lugares}.",
        importa="Whoever forges the signature could enter as any user.",
        hacer="Change the signature type when your tool allows it; meanwhile, shorten how long they last.",
        quien="The technical team", dificultad="medium"),
    "TLS": dict(
        titulo="Secure connection of a public server without quantum protection",
        que_pasa=("A server the public connects to uses a version of secure connection (TLS) that has no "
                  "protection against quantum computers, in {lugares}."),
        importa="Someone can record that communication today and open it in the future. It is what the public sees most.",
        hacer=("Update the server to use the new combined connection (technically, X25519MLKEM768) and remove old versions. "
               "If the server belongs to a hosting provider, ask the provider."),
        quien="The team or its hosting provider", dificultad="medium"),
    "CERT": dict(
        titulo="A server's digital credential about to expire or with an old lock",
        que_pasa="A server's digital credential (the one that proves your site is yours) has a problem in {lugares}.",
        importa="If it expires, your site stops opening for customers; if it uses an old lock, it will need to be replaced.",
        hacer="Renew it before it expires and ask for the new one with the updated lock.",
        quien="The team or its hosting provider", dificultad="easy"),
    "ALERTA": dict(
        titulo="New scan alert",
        que_pasa="The scan flagged a new alert in {lugares}.",
        importa="It is something that changed since the last review.",
        hacer="Review the alert details with the technical team.",
        quien="The technical team", dificultad="medium"),
    "DEP": dict(
        titulo="Third-party programs with old protection",
        que_pasa="Your system uses outside programs (libraries) with old protection in {lugares}.",
        importa="Until they are updated, they inherit the risk of the old protection.",
        hacer="Update those programs to a version with protection against quantum computers (post-quantum).",
        quien="The technical team", dificultad="medium"),
    "PQ": dict(
        titulo="Incomplete new (post-quantum) protection",
        que_pasa="A use of new protection that is incomplete was found in {lugares}.",
        importa="It can give a false sense of security.",
        hacer="Review it with the technical team.",
        quien="The technical team", dificultad="medium"),
    "SIM": dict(
        titulo="Data encrypted with old methods",
        que_pasa=("Your system encrypts information with old methods (such as DES, 3DES, RC4, Blowfish or ECB mode) "
                  "in {lugares}."),
        importa=("Several of them can already be broken today, without quantum computers: whoever gets that "
                 "encrypted data could read it."),
        hacer=("Replace them with AES-256 in GCM mode, the current method, which is considered sufficient against "
               "quantum computers too, and re-encrypt the data already stored."),
        quien="The technical team", dificultad="medium"),
}
# Network findings (tepantli/red): servers the owner typed. Who fixes it: hosting, IT or mail provider.
CATALOGO.update({
    "CORREO": dict(
        titulo="Domain email with incomplete protection",
        que_pasa=("Your domain's email is not well protected between servers: the connection is not encrypted, or the "
                  "public notices that say how it must be received are missing (or it could not be checked), in {lugares}."),
        importa=("Mail sent to you could be read or altered on the way, or someone could pretend to be your domain. "
                 "What is recorded today could also be opened in a few years."),
        hacer=("Ask your email provider to turn on encryption between servers and to publish the domain's notices. "
               "If the mail server is your own, your IT team does it."),
        quien="Your email provider or your IT team", dificultad="medium"),
    "DNS": dict(
        titulo="Domain protection (DNSSEC) incomplete or with an old lock",
        que_pasa="Your domain's protection (DNSSEC) is missing, uses an old lock or could not be checked, in {lugares}.",
        importa=("Someone could forge the answers that say where your domain leads, and a quantum computer could "
                 "forge today's signatures."),
        hacer=("Ask whoever manages your domain (your domain or hosting provider) to turn on DNSSEC or switch to a "
               "current algorithm, and watch for when it offers post-quantum signatures."),
        quien="Your domain or hosting provider", dificultad="medium"),
    "WEB": dict(
        titulo="Website without the instruction to always use a secure connection",
        que_pasa="Your site does not tell the browser to always use HTTPS, or it could not be checked, in {lugares}.",
        importa="When your site is visited, someone on the way could force the unencrypted version.",
        hacer="Turn on the required-HTTPS instruction in the site settings; your hosting provider usually has an option for it.",
        quien="Your hosting provider or your IT team", dificultad="easy"),
    "HIST": dict(
        titulo="Your domain got worse since the previous scan",
        que_pasa="Something in your domain's protection went backwards since the previous scan, in {lugares}.",
        importa="There is more risk than before; it is usually a configuration change or a digital credential that expired.",
        hacer="Check what changed since the previous scan and undo or correct it.",
        quien="Your IT team", dificultad="easy"),
    "K8S": dict(
        titulo="Kubernetes configuration that does not check the cluster's identity",
        que_pasa="Your Kubernetes configuration (kubeconfig) does not check who it is talking to, in {lugares}.",
        importa="Someone in the middle could impersonate the cluster and see or change what you send it.",
        hacer="Remove the option that turns the check off and use the cluster's credential; if it is only local development, write it down.",
        quien="Your IT team", dificultad="easy"),
    "RED": dict(
        titulo="A server could not be reached",
        que_pasa="The scanner could not connect to a server you typed, in {lugares}.",
        importa="Without a connection it is unknown whether that server is protected.",
        hacer="Confirm that the name and port are right and that the server is on; if it stays the same, ask your hosting provider.",
        quien="Your IT team or your hosting provider", dificultad="easy"),
    "CAP": dict(
        titulo="Incomplete network capture",
        que_pasa="The network capture that was checked is incomplete or has no complete secure connection, in {lugares}.",
        importa="What it contained cannot be checked properly.",
        hacer="Capture the traffic again, in full, from the start of the connection.",
        quien="Your IT team", dificultad="easy"),
})

CATALOGO["EXC"] = dict(
    titulo="An approved exception expires or has expired", que_pasa="{explicacion}",
    importa="An expired exception stops hiding the item: it counts again in the traffic light.",
    hacer="{arreglo}", quien="Whoever approved the exception", dificultad="easy")

GENERICO = dict(
    titulo="Old protection", que_pasa="{explicacion}", importa="It may stop being safe against quantum computers.",
    hacer="{arreglo}", quien="The technical team", dificultad="medium")


def lugares(n: int) -> str:
    return "1 place" if n == 1 else f"{n} places"


def cuando(fecha_mes: str, fecha_objetivo: str, fecha_reporte: str, proveedor: bool) -> str:
    c = _tx.CUANDO["en"]
    if proveedor:
        return c["proveedor"].format(meta=fecha_mes)
    if str(fecha_objetivo)[:10] <= str(fecha_reporte)[:10]:
        return c["ahora"]
    return c["antes"].format(meta=fecha_mes)
