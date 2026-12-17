# Tepantli para Windows: guía de 5 pasos

Prototipo (ronda 34). Todavía no se ha probado en una Windows real. No está firmado.

**Tu código nunca sale de tu computadora.** Esta app no usa internet, no se actualiza sola y no manda estadísticas.

## Los 5 pasos

1. **Descomprime** el archivo `Tepantli-windows-amd64.zip` (clic derecho, "Extraer todo"). Sale una carpeta `Tepantli`. **Descomprime dentro de tu carpeta de usuario (Descargas o Documentos), no en la raíz del disco (C:) ni en carpetas compartidas**: así nadie más en esa computadora puede cambiar los archivos de la app. No hace falta instalar Python ni nada más.
2. **Arrastra la carpeta que quieres revisar** (la de tu sistema o tu código) y suéltala encima de `Tepantli.bat`. Si Windows avisa "Windows protegió tu PC" o "editor desconocido", es porque la app todavía no está firmada: elige "Más información" y luego "Ejecutar de todos modos" (solo si bajaste el zip de nuestra página).
3. **Espera** unos segundos. Tepantli solo lee los archivos; no cambia nada. Guarda el resultado en una carpeta `.pqc` dentro de la carpeta que revisaste.
4. **Mira tu semáforo.** Se abre el panel en tu navegador (verde, amarillo o rojo), con una frase sencilla y qué hacer con cada hallazgo. El panel son archivos de tu computadora; no es una página de internet.
5. **Aprueba arreglos (cuando haya).** Arrastra la misma carpeta encima de `Tepantli-aprobar.bat`. Se abre la pantalla para aprobar o rechazar arreglos en una dirección local (127.x.x.x) que solo existe en tu computadora. Esa dirección sirve una sola vez y caduca en 2 minutos: no la compartas. La pantalla se cierra sola tras 10 minutos sin uso.

## Qué no hace

- No sube tu código ni tus resultados a ningún lado.
- No busca actualizaciones: para una versión nueva, bajas otro zip.
- El reporte es un inventario y un plan; no es una certificación ni una garantía de cumplimiento legal.

Si algo falla, Tepantli deja el detalle en `ultimo-error.txt`, dentro de la carpeta `Tepantli`.

Licencias: `LICENSE` y `NOTICE` (Tepantli, Apache-2.0) y `THIRD_PARTY_NOTICES.txt` (Python, PSF; cryptography, Apache-2.0 o BSD-3-Clause; cffi y pycparser).

English: see `README.txt`.
