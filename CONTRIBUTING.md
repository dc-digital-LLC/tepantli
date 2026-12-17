# Cómo contribuir a Tepantli

Gracias por querer ayudar. Este proyecto ayuda a las empresas a pasar de la criptografía vieja (RSA, curvas elípticas) a la postcuántica de NIST (ML-KEM, ML-DSA, SLH-DSA). Todo se escribe desde cero o con código de licencia permitida. Al final de este archivo está la versión en inglés.

## 1. Cómo proponer una regla nueva

Las reglas viven en `escaner/tepantli/codigo/reglas.py`. Cada regla tiene:

- un **id estable** (por ejemplo `PQC-RSA-001`) que nunca cambia entre versiones;
- un nivel: `rojo`, `amarillo` o `verde`;
- un patrón, una explicación y un arreglo, en español y en inglés.

Para proponerla, abre un issue con la plantilla "Regla nueva" y, si puedes, manda el PR con **pruebas** en `escaner/tests/test_codigo.py`: al menos 2 casos que **sí** deben marcarse y 2 casos que **no** deben marcarse.

Ejemplo bueno (marca solo la sigla con bordes propios):

```python
# Sí debe marcar
"cifrado = SHA256withRSA(llave)"
"createRSAKey(2048)"
# No debe marcar
"resultado = parsearsa(texto)"   # "rsa" dentro de otra palabra
"# nota: el RSA se retiró"       # el escáner ya ignora lo que no es uso real si la regla lo indica
```

Ejemplo malo (patrón sin bordes, genera falsos positivos):

```python
re.compile(r"rsa")   # marca "parsearsa", "universal", etc.
```

Reglas de una buena regla:

1. Evita falsos positivos: usa los bordes (`INI`, `FIN_MIN`, `FIN_NUM`) de `reglas.py`.
2. La explicación es corta y en palabras sencillas; el arreglo dice qué usar (por ejemplo ML-KEM, de preferencia híbrido).
3. No se hacen promesas de seguridad absoluta.

## 2. Cómo correr las pruebas

```
cd escaner
PYTHONPATH=. python -m pytest -q
```

Todas las pruebas deben pasar antes de pedir revisión.

## 3. Licencias

- Solo se acepta código con licencia **MIT, Apache-2.0, BSD o CC0**.
- **No** se copia nada AGPL o GPL ni de productos de pago. Se puede estudiar lo público, pero se escribe desde cero.
- Antes de meter cualquier pieza ajena: confirma la licencia en su archivo `LICENSE`, anótala en documentación del proyecto (project docs), agrégala a `THIRD_PARTY_NOTICES.md` y conserva el aviso del autor en el encabezado del archivo copiado.
- Si no estás seguro de la licencia, no lo uses.

## 4. Regla de privacidad

**"Tu código nunca sale de tu computadora."**

- Ninguna contribución puede mandar datos, código, resultados ni llaves a internet.
- El escáner no usa la red salvo el comando explícito `pqc-scan red`, y nunca manda nada a una IA de afuera sin que el usuario lo active.
- Si algún día hay estadísticas de uso: apagadas por defecto y anónimas.
- La prueba `escaner/tests/test_privacidad.py` vigila esto. Un PR que la rompa no se acepta.

## 5. Lo que no se acepta en los textos

No se aceptan textos (README, reportes, páginas, mensajes del escáner) que prometan "certificación" ni "cumplimiento" legal. Un reporte nuestro es una ayuda técnica, no una garantía. Tampoco se ponen cifras comerciales en código ni documentos.

## 6. Cómo mandar un PR

1. Haz una rama y cambia solo lo necesario.
2. Escribe un resumen sencillo de qué cambia y por qué.
3. Corre las pruebas.
4. Un revisor lo lee antes de fusionarlo. Nadie fusiona su propio PR.

Al participar aceptas el `CODIGO_DE_CONDUCTA.md`.

---

# Contributing to Tepantli (English)

This project helps companies move from old cryptography (RSA, elliptic curves) to NIST post-quantum cryptography (ML-KEM, ML-DSA, SLH-DSA). Everything is written from scratch or taken from permitted licenses.

## 1. Proposing a new rule

Rules live in `escaner/tepantli/codigo/reglas.py`. Each rule has a **stable id** (e.g. `PQC-RSA-001`) that never changes, a level (`rojo`/`amarillo`/`verde`), a pattern, and an explanation and fix in Spanish and English. Open an issue with the "Regla nueva" template and, ideally, a PR with **tests** in `escaner/tests/test_codigo.py`: at least 2 cases that must match and 2 that must not.

Good: a pattern with word boundaries (`SHA256withRSA` and `createRSAKey` match; `parsearsa` does not). Bad: a bare `rsa` pattern that matches inside unrelated words.

## 2. Running tests

```
cd escaner
PYTHONPATH=. python -m pytest -q
```

## 3. Licenses

Only **MIT, Apache-2.0, BSD or CC0** code. Never copy AGPL/GPL or paid-product code. Before adding anything third-party: confirm its `LICENSE`, record it in documentación del proyecto (project docs) and `THIRD_PARTY_NOTICES.md`, and keep the author's notice in the file header.

## 4. Privacy rule

"Your code never leaves your computer." No contribution may send data, code, results or keys to the internet. The scanner uses the network only for the explicit `pqc-scan red` command and never sends anything to an outside AI unless the user turns it on. `escaner/tests/test_privacidad.py` enforces this; a PR that breaks it is rejected.

## 5. No promises in text

We do not accept text that promises "certification" or legal compliance. Commercial terms do not belong in code or documents.

## 6. Pull requests

Small focused branch, plain-language summary, passing tests, and a review before merging. Nobody merges their own PR. By taking part you accept `CODIGO_DE_CONDUCTA.md`.
