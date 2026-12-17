"""R21.1: Scala, Groovy (y Jenkinsfile) y Clojure con las reglas JCA/BouncyCastle de Java y su propia sintaxis."""
from __future__ import annotations

import pytest

from tepantli.codigo import lenguajes as L
from tepantli.codigo.dependencias import es_manifiesto, escanear_manifiesto
from tepantli.codigo.escaner import escanear_ruta, escanear_texto, tipo_archivo


def algs(texto: str, archivo: str) -> set[str]:
    return {h.algoritmo for h in escanear_texto(texto, archivo) if h.nivel in ("rojo", "amarillo")}


def rojos(texto: str, archivo: str):
    return [h for h in escanear_texto(texto, archivo) if h.nivel == "rojo"]


# (archivo, código, algoritmo esperado)
MALOS = [
    ("a.scala", 'val k = KeyPairGenerator.getInstance("RSA")\nk.initialize(1024)', "RSA-1024"),
    ("a.scala", 'val k = KeyPairGenerator.getInstance("EC")', "ECC"),
    ("a.scala", 'val k = KeyPairGenerator.getInstance("DSA")', "DSA"),
    ("a.scala", 'val k = KeyAgreement.getInstance("DH")', "DH"),
    ("a.scala", 'val k = KeyAgreement.getInstance("ECDH")', "ECDH"),
    ("a.scala", 'val m = MessageDigest.getInstance("MD5")', "MD5"),
    ("a.scala", 'val m = MessageDigest.getInstance("SHA-1")', "SHA-1"),
    ("a.scala", 'val c = Cipher.getInstance("DES/CBC/PKCS5Padding")', "DES"),
    ("a.scala", 'val c = SSLContext.getInstance("TLSv1")', "TLS 1.0"),
    ("a.scala", 'val g = new RSAKeyPairGenerator()', "RSA"),
    ("a.sc", 'val m = MessageDigest.getInstance("MD5")', "MD5"),
    ("a.groovy", "def k = KeyPairGenerator.getInstance 'RSA'\nk.initialize 1024", "RSA-1024"),
    ("a.groovy", "def k = KeyPairGenerator.getInstance 'EC'", "ECC"),
    ("a.groovy", 'def m = MessageDigest.getInstance "MD5"', "MD5"),
    ("a.groovy", "def c = SSLContext.getInstance('TLSv1.1')", "TLS 1.1"),
    ("a.groovy", 'def s = Signature.getInstance("SHA1withRSA")', "SHA-1"),
    ("build.gradle", "task t { doLast { KeyPairGenerator.getInstance 'DSA' } }", "DSA"),
    ("Jenkinsfile", "def m = MessageDigest.getInstance('MD5')", "MD5"),
    ("Jenkinsfile", "pipeline { stages { stage('k') { steps { sh 'openssl genrsa 1024' } } } }", "RSA-1024"),
    ("a.clj", '(KeyPairGenerator/getInstance "RSA")', "RSA"),
    ("a.clj", '(def g (KeyPairGenerator/getInstance "RSA"))\n(.initialize g 1024)', "RSA-1024"),
    ("a.clj", '(.initialize g (RSAKeyGenParameterSpec. 1024 RSAKeyGenParameterSpec/F4))', "RSA-1024"),
    ("a.clj", '(KeyPairGenerator/getInstance "EC")', "ECC"),
    ("a.clj", '(KeyAgreement/getInstance "DH")', "DH"),
    ("a.clj", '(MessageDigest/getInstance "MD5")', "MD5"),
    ("a.clj", '(Signature/getInstance "SHA1withRSA")', "SHA-1"),
    ("a.clj", '(javax.crypto.Cipher/getInstance "DES/CBC/PKCS5Padding")', "DES"),
    ("a.clj", '(SSLContext/getInstance "TLSv1")', "TLS 1.0"),
    ("a.cljs", '(.createHash crypto "md5")', "MD5"),
    ("a.cljc", '(MessageDigest/getInstance "MD5")', "MD5"),
    ("a.clj", '(SHA1Digest.)', "SHA-1"),
]

BUENOS = [
    ("a.scala", '// KeyPairGenerator.getInstance("RSA")\nval x = 1'),
    ("a.scala", '/* MessageDigest.getInstance("MD5") */\nval x = 1'),
    ("a.scala", 'val m = MessageDigest.getInstance("SHA-256")'),
    ("a.scala", 'val c = Cipher.getInstance("AES/GCM/NoPadding")'),
    ("a.groovy", "// def k = KeyPairGenerator.getInstance 'EC'\ndef x = 1"),
    ("a.groovy", "def m = MessageDigest.getInstance 'SHA-512'"),
    ("a.gradle", "/* getInstance 'RSA' */\ndef y = 2"),
    ("Jenkinsfile", "// sh 'openssl genrsa 1024'\npipeline { agent any }"),
    ("Jenkinsfile", "pipeline { steps { sh '''\n# openssl genrsa 1024\nmake\n''' } }"),
    ("a.clj", '; (KeyPairGenerator/getInstance "RSA")\n(def x 1)'),
    ("a.clj", '(def x 1) ; (MessageDigest/getInstance "MD5")'),
    ("a.clj", '#_(MessageDigest/getInstance "MD5")\n(def x 1)'),
    ("a.clj", '#_(\n  (MessageDigest/getInstance "MD5")\n)\n(def x 1)'),
    ("a.clj", '(MessageDigest/getInstance "SHA-256")'),
    ("a.edn", '{:a 1} ; "RSA"'),
]

VERDES = [
    ("a.scala", 'val k = KEM.getInstance("ML-KEM")'),
    ("a.groovy", "def k = KeyPairGenerator.getInstance 'ML-DSA'"),
    ("a.clj", '(KeyPairGenerator/getInstance "ML-KEM")'),
]


@pytest.mark.parametrize("archivo,codigo,alg", MALOS)
def test_malos(archivo, codigo, alg):
    assert alg in algs(codigo, archivo), [(h.regla, h.algoritmo) for h in escanear_texto(codigo, archivo)]


@pytest.mark.parametrize("archivo,codigo", BUENOS)
def test_buenos(archivo, codigo):
    assert not rojos(codigo, archivo), [(h.regla, h.linea, h.algoritmo) for h in escanear_texto(codigo, archivo)]


@pytest.mark.parametrize("archivo,codigo", VERDES)
def test_verdes(archivo, codigo):
    hs = escanear_texto(codigo, archivo)
    assert hs and all(h.nivel == "verde" for h in hs)


def test_lenguaje_y_tipo_por_extension():
    for nombre, leng in [("a.scala", "scala"), ("a.sc", "scala"), ("build.sbt", "scala"), ("a.groovy", "groovy"),
                         ("build.gradle", "groovy"), ("Jenkinsfile", "groovy"), ("a.clj", "clojure"),
                         ("a.cljs", "clojure"), ("a.cljc", "clojure"), ("a.edn", "clojure")]:
        assert L.lenguaje_de(nombre) == leng, nombre
        assert tipo_archivo(nombre) is not None, nombre


def test_regla_propia_ec_con_sintaxis():
    for arch, cod in [("a.groovy", "KeyPairGenerator.getInstance 'EC'"), ("a.clj", '(KeyPairGenerator/getInstance "EC")')]:
        hs = [h for h in escanear_texto(cod, arch) if h.regla == "PQC-JVM-001"]
        assert len(hs) == 1 and hs[0].nivel == "rojo"


def test_clojure_cadena_con_punto_y_coma_no_es_comentario():
    # el `;` dentro de la cadena no corta la línea: el "RSA" de después sí cuenta
    assert "RSA" in algs('(def s ["a;b" (KeyPairGenerator/getInstance "RSA")])', "a.clj")
    # y un `;` dentro de una cadena no esconde nada hacia atrás
    assert "MD5" in algs('(MessageDigest/getInstance "MD5") ; nota', "a.clj")


def test_clojure_sin_comentarios_conserva_lineas():
    t = '(a) ; x\n#_(b\n c)\n(d "e;f")\n'
    sal = L.sin_comentarios(t, "clojure")
    assert len(sal) == len(t.splitlines())
    assert sal[3].strip() == '(d "e;f")'
    assert "b" not in "".join(sal[1:3])


# ------------------------------------------------------------- dependencias
DEP_MALAS = [
    ("build.gradle", "dependencies {\n  implementation 'org.bouncycastle:bcprov-jdk15on:1.70'\n}"),
    ("build.gradle", "dependencies {\n  compile group: 'org.bouncycastle', name: 'bcprov-jdk15on', version: '1.70'\n}"),
    ("dependencias.gradle", "dependencies { implementation 'org.bouncycastle:bcprov-jdk15on:1.70' }"),
    ("build.gradle", "dependencies { implementation 'org.bouncycastle:bcprov-jdk18on:1.70' }"),
    ("build.sbt", 'libraryDependencies += "org.bouncycastle" % "bcprov-jdk15on" % "1.70"'),
    ("build.sbt", 'libraryDependencies ++= Seq("org.bouncycastle" % "bcprov-jdk18on" % "1.70")'),
    ("build.sbt", 'libraryDependencies += "com.jcraft" % "jsch" % "0.1.55"'),
    ("project.clj", '(defproject x "1"\n  :dependencies [[org.clojure/clojure "1.11.1"]\n                 [org.bouncycastle/bcprov-jdk15on "1.70"]])'),
    ("project.clj", '(defproject x "1"\n  :dependencies [[org.bouncycastle/bcprov-jdk18on "1.70"]])'),
    ("deps.edn", '{:deps {org.bouncycastle/bcprov-jdk15on {:mvn/version "1.70"}}}'),
    ("deps.edn", '{:deps {org.bouncycastle/bcprov-jdk18on {:mvn/version "1.70"}}}'),
]

DEP_BUENAS = [
    ("build.gradle", "dependencies { implementation 'org.bouncycastle:bcprov-jdk18on:1.79' }"),
    ("build.gradle", "dependencies {\n  // implementation 'org.bouncycastle:bcprov-jdk15on:1.70'\n}"),
    ("build.gradle", "/*\n implementation 'org.bouncycastle:bcprov-jdk15on:1.70'\n*/\ndependencies { }"),
    ("build.sbt", 'libraryDependencies += "org.scalatest" %% "scalatest" % "3.2.0" % Test'),
    ("build.sbt", '// libraryDependencies += "org.bouncycastle" % "bcprov-jdk15on" % "1.70"'),
    ("project.clj", '(defproject x "1"\n  :dependencies [[org.clojure/clojure "1.11.1"]])'),
    ("project.clj", '(defproject x "1"\n  ;; [org.bouncycastle/bcprov-jdk15on "1.70"]\n  :dependencies [])'),
    ("deps.edn", '{:deps {org.clojure/clojure {:mvn/version "1.11.1"}}}'),
]


@pytest.mark.parametrize("nombre,texto", DEP_MALAS)
def test_dependencias_malas(nombre, texto):
    assert es_manifiesto(nombre)
    assert escanear_manifiesto(nombre, texto, nombre), nombre


@pytest.mark.parametrize("nombre,texto", DEP_BUENAS)
def test_dependencias_buenas(nombre, texto):
    assert not escanear_manifiesto(nombre, texto, nombre)


def test_dependencia_nombra_el_paquete():
    h = escanear_manifiesto("deps.edn", '{:deps {org.bouncycastle/bcprov-jdk15on {:mvn/version "1.70"}}}', "deps.edn")[0]
    assert h.evidencia["paquete"] == "org.bouncycastle:bcprov-jdk15on" and h.evidencia["version"] == "1.70"


def test_manifiesto_tambien_se_lee_como_codigo(tmp_path):
    (tmp_path / "build.gradle").write_text(
        "dependencies { implementation 'org.bouncycastle:bcprov-jdk15on:1.70' }\n"
        "task t { doLast { KeyPairGenerator.getInstance 'RSA' } }\n", encoding="utf-8")
    (tmp_path / "deps.edn").write_text('{:deps {}}\n; (KeyPairGenerator/getInstance "RSA")\n', encoding="utf-8")
    hs = escanear_ruta(tmp_path)
    cats = {(h.archivo, h.categoria) for h in hs}
    assert ("build.gradle", "dependencia") in cats
    assert any(h.archivo == "build.gradle" and h.categoria != "dependencia" and h.nivel == "rojo" for h in hs)
    assert not [h for h in hs if h.archivo == "deps.edn"]


def test_archivos_clojure_se_escanean(tmp_path):
    (tmp_path / "core.clj").write_text('(MessageDigest/getInstance "MD5")\n', encoding="utf-8")
    (tmp_path / "web.cljs").write_text('(def x 1)\n', encoding="utf-8")
    hs = escanear_ruta(tmp_path)
    assert [h.archivo for h in hs if h.nivel == "rojo"] == ["core.clj"]
