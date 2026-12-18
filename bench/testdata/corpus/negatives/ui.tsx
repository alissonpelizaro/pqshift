// Settings page copy. None of these lines perform cryptography.
export const copy = {
  title: "Key rotation",
  help: "Legacy RSA and ECDSA keys will be rotated to ML-DSA in Q3.",
  md5Warning: "Checksums shown as MD5 are for display only",
};

export function KeyBadge({ kind }: { kind: string }) {
  const isRsa = kind === "rsa"; // UI branch, not a key
  return isRsa ? "RSA (legacy)" : kind.toUpperCase();
}
