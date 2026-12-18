package gov.example.records;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import java.security.Key;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import org.bouncycastle.crypto.generators.RSAKeyPairGenerator;
import org.bouncycastle.crypto.signers.ECDSASigner;

public class CryptoService {

    KeyPair rsaKeys() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA"); // expect: RSA
        kpg.initialize(3072);
        return kpg.generateKeyPair();
    }

    KeyPair ecKeys() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC"); // expect: EC
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        return kpg.generateKeyPair();
    }

    byte[] sign(PrivateKey key, byte[] data) throws Exception {
        Signature s = Signature.getInstance("SHA256withECDSA"); // expect: ECDSA
        s.initSign(key);
        s.update(data);
        return s.sign();
    }

    byte[] encrypt(PublicKey key, byte[] data) throws Exception {
        Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding"); // expect: RSA
        c.init(Cipher.ENCRYPT_MODE, key);
        return c.doFinal(data);
    }

    byte[] seal(Key key, byte[] data) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding"); // expect: AES
        c.init(Cipher.ENCRYPT_MODE, key);
        return c.doFinal(data);
    }

    byte[] agree(PrivateKey mine, PublicKey theirs) throws Exception {
        KeyAgreement ka = KeyAgreement.getInstance("ECDH"); // expect: ECDH
        ka.init(mine);
        ka.doPhase(theirs, true);
        return ka.generateSecret();
    }

    KeyPair postQuantum() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-KEM-768"); // expect: ML-KEM-768
        return kpg.generateKeyPair();
    }

    byte[] legacy(byte[] data) throws Exception {
        Cipher c = Cipher.getInstance("DESede/CBC/PKCS5Padding"); // expect: 3DES
        MessageDigest md = MessageDigest.getInstance("SHA-1"); // expect: SHA-1
        return md.digest(c.doFinal(data));
    }

    Cipher fromVariable() throws Exception {
        String transformation = "RSA/ECB/PKCS1Padding";
        // Known gap: the algorithm reaches getInstance through a variable.
        return Cipher.getInstance(transformation); // expect: RSA
    }

    String token(Key key) {
        return Jwts.builder().signWith(key, SignatureAlgorithm.RS256).compact(); // expect: RSA
    }

    void lightweight() {
        RSAKeyPairGenerator gen = new RSAKeyPairGenerator(); // expect: RSA
        ECDSASigner signer = new ECDSASigner(); // expect: ECDSA
    }

    // Cipher.getInstance("RC4") lives in a comment and is not reported.
}
