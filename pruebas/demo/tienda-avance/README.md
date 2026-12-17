# Tiendita en línea, a medio migrar (EJEMPLO INVENTADO)

Segunda demo de Tepantli: la misma tienda de `../tienda/`, pero con parte del trabajo ya hecho. Sirve para enseñar
el avance junto a la demo del «antes». Todo el código fue escrito para la demo; no es de ningún cliente real.

Ya migrado: TLS del servidor (X25519MLKEM768), SSH (mlkem768x25519-sha256), política TLS de la nube y la huella de recibos.
Pendiente: la llave RSA de la tienda (tiene arreglo guiado), la llave de host SSH Ed25519 (la llave de host híbrida ssh-mldsa44-ed25519 llega en OpenSSH 10.6 y este servidor todavía usa Ed25519; sale en rojo y en amarillo, a la vista) y un programa de terceros que no controlamos.
Solo se escaneó el código: la red y los servidores reales NO se escanearon, y la letra lo dice.

This is the same demo shop, half migrated. The code is made up for the demo. Done: server TLS, SSH, cloud TLS policy,
receipt hashing. Pending: the shop RSA key (guided fix available), the SSH Ed25519 host key (the hybrid host key ssh-mldsa44-ed25519 arrives in OpenSSH 10.6 and this server still uses Ed25519; shown as red and yellow, nothing hidden) and a third-party package. Only code was scanned.
