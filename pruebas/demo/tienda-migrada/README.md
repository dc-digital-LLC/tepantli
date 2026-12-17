# Tiendita en línea, ya migrada (EJEMPLO INVENTADO)

Tercera demo de Tepantli (O-090): la misma tienda de `../tienda/` (antes) y `../tienda-avance/` (a medio migrar), ahora
con el código arreglado. Todo el código fue escrito para la demo; no es de ningún cliente real.

Migrado:
- `app/pagos.py`: la llave que firma los recibos es ML-DSA-65 (antes RSA-2048); la huella es SHA-256.
- `infra/nginx.conf`: TLS 1.3 con el grupo híbrido X25519MLKEM768.
- `infra/alb.tf`: política TLS de la nube con `-PQ-` (ML-KEM).
- `infra/sshd_config`: solo intercambio híbrido `mlkem768x25519-sha256`.
- `web/`: sin node-forge (solo el módulo `crypto` de Node).

Lo que NO se migró, y por qué (sale en amarillo, a la vista):
- La llave de host SSH sigue siendo Ed25519. La híbrida `ssh-mldsa44-ed25519` necesita OpenSSH 10.6 en el servidor y en
  los clientes que se conectan; hasta entonces, lo que viaja ya está protegido por el intercambio híbrido, pero la
  identidad del servidor no.

Red y servidores: se escanearon en 127.0.0.1 con `../red-migrada/medir.py` (TLS real con OpenSSL 3.5 y una CA de prueba
ML-DSA-65; SSH con un saludo de prueba que anuncia los algoritmos de `infra/sshd_config`, no OpenSSH). Las muestras usan el
resultado guardado `../red-migrada/red-laboratorio.json`. Letra: B (20 puntos).

## English

Third Tepantli demo: the same made-up shop, now migrated. Done: ML-DSA-65 receipt signing key (was RSA-2048), TLS 1.3 with
X25519MLKEM768, cloud TLS policy with `-PQ-`, SSH key exchange `mlkem768x25519-sha256` only, no node-forge.
Not migrated (shown as yellow): the SSH host key is still Ed25519; the hybrid `ssh-mldsa44-ed25519` needs OpenSSH 10.6 on
the server and on the clients. Network and servers were scanned on 127.0.0.1 with `../red-migrada/medir.py` (real TLS with
OpenSSL 3.5 and a test ML-DSA-65 CA; SSH with a test greeting, not OpenSSH); the samples use the saved result
`../red-migrada/red-laboratorio.json`. Grade: B (20 points).
