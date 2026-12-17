// Sesiones de la tiendita (EJEMPLO ya migrado): sin node-forge y sin firmas de curva elíptica propias.
// Solo huellas SHA-256 con el módulo crypto que ya trae Node.
const crypto = require("crypto");

function huella(datos) {
  return crypto.createHash("sha256").update(datos).digest("hex");
}

module.exports = { huella };
