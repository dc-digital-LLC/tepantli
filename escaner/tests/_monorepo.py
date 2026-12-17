"""Genera un monorepo sintético (código inventado, determinista) para medir la velocidad de `pqc-scan codigo` (R19.33).

Mezcla varios lenguajes, manifiestos, binarios, archivos enormes y carpetas que el escáner se salta
(node_modules, .git, vendor, target). El contenido es relleno con algunas líneas de criptografía vieja."""
from __future__ import annotations

import random
from pathlib import Path

RELLENO = [
    "const resultado = calcular(entrada, opciones);",
    "if (cuenta > limite) { registrar('limite superado'); }",
    "for (let i = 0; i < elementos.length; i++) { total += elementos[i].valor; }",
    "def procesar(self, pedido):  # arma el pedido y lo guarda",
    "    return self.repositorio.guardar(pedido)",
    "public static int sumar(int a, int b) { return a + b; }",
    "func (s *Servicio) Obtener(id string) (*Item, error) {",
    "let mut cuenta = HashMap::new(); // cuenta de palabras",
    "// TODO: revisar el manejo de errores en esta parte del servicio",
    "var cliente = new HttpClient(); cliente.Timeout = TimeSpan.FromSeconds(30);",
    "$resultado = array_map(fn($x) => $x * 2, $lista);",
    "puts 'hola'.upcase if usuario.activo?",
    "let hash = SHA256.hash(data: datos)",
    "val lista = items.filter { it.activo }.map { it.nombre }",
    "int main(int argc, char **argv) { return run(argc, argv); }",
]
CRIPTO = {
    ".py": "from Crypto.PublicKey import RSA\nclave = RSA.generate(2048)\n",
    ".js": "const k = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });\n",
    ".java": 'KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); g.initialize(2048);\n',
    ".go": "k, _ := rsa.GenerateKey(rand.Reader, 2048)\n",
    ".rs": "let k = p256::ecdsa::SigningKey::random(&mut rng);\n",
    ".cs": "var r = RSA.Create(2048);\n",
    ".php": "openssl_pkey_new(['private_key_bits' => 2048]);\n",
    ".rb": "k = OpenSSL::PKey::RSA.new(2048)\n",
    ".swift": "let k = P256.Signing.PrivateKey()\n",
    ".kt": 'val g = KeyPairGenerator.getInstance("EC", "AndroidKeyStore")\n',
    ".c": "RSA *r = RSA_generate_key(2048, 65537, NULL, NULL);\n",
    ".ts": "const h = createHash('md5');\n",
}
EXTS = list(CRIPTO)
OPENSSL_TXT = {"Dockerfile": "FROM ubuntu:22.04\nENV OPENSSL_VERSION=1.1.1w\n", "nginx.conf": "ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\n"}


def _relleno(rnd: random.Random, lineas: int) -> str:
    return "\n".join(rnd.choice(RELLENO) for _ in range(lineas)) + "\n"


def generar(raiz: Path, archivos: int = 50_000, semilla: int = 7) -> dict:
    """Crea ~`archivos` archivos bajo `raiz`. Devuelve un resumen de lo creado."""
    rnd = random.Random(semilla)
    raiz = Path(raiz)
    resumen = {"codigo": 0, "manifiestos": 0, "binarios": 0, "enormes": 0, "saltados": 0}
    n_codigo, n_man, n_bin, n_salt = int(archivos * .60), int(archivos * .04), int(archivos * .06), int(archivos * .30)
    n_enorme = max(2, archivos // 10_000)
    for i in range(n_codigo):
        ext = EXTS[i % len(EXTS)]
        d = raiz / "servicios" / f"s{i // 400:03d}" / f"m{(i // 20) % 20:02d}"
        d.mkdir(parents=True, exist_ok=True)
        cuerpo = _relleno(rnd, rnd.randint(20, 80))
        if i % 17 == 0:
            cuerpo += CRIPTO[ext]
        (d / f"archivo{i}{ext}").write_text(cuerpo)
        resumen["codigo"] += 1
    manifs = [("package.json", '{"name":"x","dependencies":{"node-rsa":"^1.0.0","left-pad":"1.0.0"}}\n'),
              ("go.mod", "module x\nrequire golang.org/x/crypto v0.1.0\n"),
              ("requirements.txt", "pycryptodome==3.9.0\nrequests==2.0.0\n"),
              ("Cargo.toml", '[dependencies]\nrsa = "0.9"\nrustls = "0.21"\n'),
              ("pom.xml", "<project><dependencies><dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk15on</artifactId><version>1.60</version></dependency></dependencies></project>\n"),
              ("CMakeLists.txt", "find_package(OpenSSL 1.1.1 REQUIRED)\n"),
              ("Dockerfile", OPENSSL_TXT["Dockerfile"]), ("nginx.conf", OPENSSL_TXT["nginx.conf"])]
    for i in range(n_man):
        nombre, texto = manifs[i % len(manifs)]
        d = raiz / "paquetes" / f"p{i // 50:03d}" / f"q{i % 50:02d}"
        d.mkdir(parents=True, exist_ok=True)
        (d / nombre).write_text(texto)
        resumen["manifiestos"] += 1
    for i in range(n_bin):
        d = raiz / "recursos" / f"r{i // 100:03d}"
        d.mkdir(parents=True, exist_ok=True)
        ext = (".png", ".jar", ".so", ".class", ".bin", ".ttf")[i % 6]
        (d / f"recurso{i}{ext}").write_bytes(b"\x89PNG\x00\x00" + bytes(rnd.getrandbits(8) for _ in range(300)))
        resumen["binarios"] += 1
    for i in range(n_enorme):   # más grandes que el tope por defecto (2 MB): deben saltarse con aviso
        d = raiz / "datos"
        d.mkdir(parents=True, exist_ok=True)
        (d / f"enorme{i}.js").write_bytes(b"var x = 1;\n" * (200_000))
        resumen["enormes"] += 1
    carpetas = ("node_modules", ".git", "vendor", "target")
    for i in range(n_salt):
        d = raiz / "servicios" / f"s{i % 50:03d}" / carpetas[i % 4] / f"dep{i // 200}"
        d.mkdir(parents=True, exist_ok=True)
        (d / f"x{i}{EXTS[i % len(EXTS)]}").write_text(CRIPTO[EXTS[i % len(EXTS)]] + _relleno(rnd, 5))
        resumen["saltados"] += 1
    return resumen
