package ejemplo;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;

/** Firma de reportes del contratista (EJEMPLO: RSA a propósito). */
public class Firmas {
    public static byte[] firmar(byte[] datos) throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(2048);
        KeyPair par = gen.generateKeyPair();
        Signature firma = Signature.getInstance("SHA256withRSA");
        firma.initSign(par.getPrivate());
        firma.update(datos);
        return firma.sign();
    }
}
