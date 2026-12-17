// Firma de sesiones de la tiendita (EJEMPLO: curva elíptica a propósito).
const crypto = require("crypto");

const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });

function firmarSesion(datos) {
  const firma = crypto.createSign("SHA256");
  firma.update(datos);
  return firma.sign(privateKey, "hex"); // ECDSA P-256
}

module.exports = { firmarSesion, publicKey };
