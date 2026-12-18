import { createECDH, createHash, createSign, generateKeyPairSync, publicEncrypt } from "node:crypto";
import jwt from "jsonwebtoken";

export function keys() {
  const { publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 }); // expect: RSA
  const ecdh = createECDH("prime256v1"); // expect: ECDH
  const signer = createSign("RSA-SHA256"); // expect: RSA
  const digest = createHash("md5").update("etag").digest("hex"); // expect: MD5
  return { publicKey, ecdh, signer, digest };
}

export function issue(payload: object, key: string) {
  return jwt.sign(payload, key, { algorithm: "ES384" }); // expect: ECDSA
}

export async function browserKeys() {
  return crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]); // expect: ECDSA
}

export function wrap(key: string, data: Buffer) {
  return publicEncrypt(key, data); // expect: RSA
}

// generateKeyPairSync("dsa", { modulusLength: 1024 }) is commented out and not reported
export const label = "rsa-key-rotation";
