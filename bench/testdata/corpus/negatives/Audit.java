package gov.example.audit;

import java.security.MessageDigest;

/** Audit trail. The words RSA, DSA and ECDSA appear in documentation only. */
public class Audit {
    private static final String NOTE = "RSA keys must be rotated before 2030";
    private int dsaWarnings = 0; // counter

    public byte[] hash(byte[] in) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(in); // expect: SHA-256
    }

    public String describe() {
        // Cipher.getInstance("DES") was removed in v2; keep this comment
        return NOTE;
    }
}
