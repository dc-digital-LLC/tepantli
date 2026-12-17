# Evidencia para su auditor

> Esto es evidencia, no un certificado; confírmelo con su auditor. No afirma que su empresa satisfaga ninguna norma: muestra lo que el escáner encontró en lo que se escaneó.

Fecha del paquete: 2026-12-15T13:00:00+00:00

## Escaneos incluidos

- tienda (demo) (codigo, 2026-12-15T12:00:00+00:00): 14 hallazgos

Hallazgos: 11 rojos, 3 amarillos, 0 verdes (14).

## Por tipo de riesgo

- Vulnerable ante cuántica: 7
- Débil hoy (sin cuántica): 2
- Otro aviso o revisión: 5

## Normas y qué aporta este paquete

| Norma | Qué pide | Qué aporta este paquete | Qué falta (lo pone la empresa) | Fuente |
|---|---|---|---|---|
| PCI DSS v4.0 / v4.0.1 — req. 12.3.3 | Documentar y revisar al menos cada 12 meses las suites y protocolos criptográficos en uso: inventario al día (con propósito y dónde se usan), vigilar si siguen siendo viables y una estrategia escrita para responder a cambios. Práctica recomendada hasta el 31 de marzo de 2025; después, requisito. | El inventario: qué algoritmo y dónde (archivo y línea, o servidor). | El propósito de cada uso, la revisión cada 12 meses, la vigilancia y la estrategia escrita: los pone la empresa. | por confirmar |
| ISO/IEC 27001:2022 — Anexo A 8.24 «Uso de criptografía» / Annex A 8.24 «Use of cryptography» | Definir y aplicar reglas para el uso eficaz de la criptografía, incluida la gestión de llaves. | Dónde se usa criptografía y cuál es vieja: insumo para revisar las reglas internas. | La política de criptografía y la gestión de llaves (custodia, rotación, accesos) de la empresa. | por confirmar |
| NIST IR 8547 — Transition to Post-Quantum Cryptography Standards | Calendario para dejar los algoritmos vulnerables ante cuántica. Versión final del 27-oct-2026: RSA, ECDSA, EdDSA, DH y ECDH de cualquier tamaño aprobado quedan «deprecated» (obsoletos) después de 2030 y «disallowed» (no permitidos) después de 2035; no trae día exacto. | Cuáles hallazgos usan algoritmos vulnerables ante cuántica y cuáles ya no aparecen después del arreglo. | Las fechas internas de la empresa y lo que no se escaneó. | por confirmar |
| NSA CNSA 2.0 (Commercial National Security Algorithm Suite 2.0) | Solo para sistemas de seguridad nacional de EUA y sus proveedores: ML-KEM-1024, ML-DSA-87, AES-256 y SHA-384/512. Fechas publicadas: firma de software solo con CNSA 2.0 hacia 2030; navegadores, servidores y nube hacia 2033; todos esos sistemas resistentes a cuántica hacia 2035 (por confirmar en la hoja de la NSA). | Qué algoritmo de CNSA 2.0 sería el reemplazo de referencia de cada hallazgo. | Saber si su empresa vende a sistemas de seguridad nacional de EUA (si no, es solo una referencia). | por confirmar |

## Antes y después del arreglo

7 de 14 hallazgos ya no aparecen en el escaneo posterior; 7 siguen.

## Lo que este paquete NO cubre

- Procesos, políticas y personas: solo vemos archivos y servidores que se escanearon.
- Lo que no se escaneó (otros repositorios, servidores, equipos o proveedores) no tiene evidencia aquí.
- El propósito de cada uso de criptografía, la revisión cada 12 meses y la estrategia escrita que pide PCI DSS 12.3.3.
- La gestión de llaves: custodia, rotación, quién tiene acceso, respaldos.
- Módulos de hardware (HSM), terminales de pago y tarjetas.
- La validación FIPS 140-3 de los módulos criptográficos.
- Requisitos legales o contractuales de su empresa en México, EUA u otro país.
- La opinión de su auditor (QSA en PCI, auditor de ISO 27001): este paquete no la sustituye.

## Firma del manifiesto

Firmado con Ed25519 (de la librería cryptography). Ed25519 NO es postcuántica: liboqs no estaba instalado en esta computadora.

- Algoritmo: Ed25519
- Biblioteca: cryptography
- Huella de la llave pública: `sha256:78ffec4e6af9ec4c89ac4c630095ba8f4dbe8c030daf91e5fba7848f3e9703a1`
- Llave de un solo uso (no se guardó): compare la huella por otro medio con quien le dio el paquete.
- Para revisar huellas y firma, sin red: `pqc-scan verificar CARPETA`.

## Archivos del paquete

- `evidencia.json`
- `evidencia.csv`
- `evidence.csv`
- `RESUMEN.es.md`
- `SUMMARY.en.md`
- `MANIFIESTO.sha256`
- `MANIFIESTO.firma.json`

Privacidad: Generado en su computadora. No incluye código ni llaves: solo regla, algoritmo y ubicación.

> Esto es evidencia, no un certificado; confírmelo con su auditor. No afirma que su empresa satisfaga ninguna norma: muestra lo que el escáner encontró en lo que se escaneó.
