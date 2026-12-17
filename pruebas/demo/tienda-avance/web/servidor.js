// Sesiones de la tiendita (EJEMPLO a medio migrar): sin firmas de curva elíptica propias; lo pendiente es node-forge.
const crypto = require("crypto");

function huella(datos) {
  return crypto.createHash("sha256").update(datos).digest("hex");
}

module.exports = { huella };
