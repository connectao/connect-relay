import crypto from "node:crypto";

// DER SubjectPublicKeyInfo prefix for uncompressed 65-byte secp256k1 EC public keys
const SECP256K1_SPKI_PREFIX = Buffer.from(
  "3056301006072a8648ce3d020106052b8104000a034200",
  "hex"
);

export function cleanHex(input) {
  if (typeof input !== "string") return "";
  let s = input.trim().toLowerCase();
  if (s.startsWith("0x")) s = s.slice(2);
  if (!/^[0-9a-f]+$/.test(s)) return "";
  return s;
}

export function isValidSecp256k1PubKeyHex(hex) {
  const clean = cleanHex(hex);
  if (clean.length === 66 && (clean.startsWith("02") || clean.startsWith("03"))) return true;
  if (clean.length === 130 && clean.startsWith("04")) return true;
  return false;
}

export function canonicalMatchKey(pkA, pkB) {
  const a = cleanHex(pkA);
  const b = cleanHex(pkB);
  if (!a || !b) return "";
  return a < b ? `${a}<=>${b}` : `${b}<=>${a}`;
}

export function buildAuthPayload(action, fields = [], timestampMs) {
  return ["ConnectAuth", action, ...fields.map((f) => String(f)), String(timestampMs)].join(":");
}

/**
 * Verifies raw 64-byte (r||s) or 65-byte (r||s||v) secp256k1 SHA-256 ECDSA signatures
 * compatible with Android `Secp256k1Helper.signData` and `Secp256k1Helper.signPoe65`.
 */
export function verifySecp256k1Signature(publicKeyHex, messageString, signatureHex) {
  try {
    const cleanPub = cleanHex(publicKeyHex);
    const cleanSig = cleanHex(signatureHex);
    if (!cleanPub || (cleanSig.length !== 128 && cleanSig.length !== 130)) {
      return false;
    }

    let uncompressedKey;
    if (cleanPub.length === 66) {
      uncompressedKey = crypto.ECDH.convertKey(
        Buffer.from(cleanPub, "hex"),
        "secp256k1",
        undefined,
        undefined,
        "uncompressed"
      );
    } else if (cleanPub.length === 130 && cleanPub.startsWith("04")) {
      uncompressedKey = Buffer.from(cleanPub, "hex");
    } else {
      return false;
    }

    const spkiDer = Buffer.concat([SECP256K1_SPKI_PREFIX, uncompressedKey]);
    const keyObj = crypto.createPublicKey({
      key: spkiDer,
      format: "der",
      type: "spki"
    });

    // Accept both 64B (R||S) and 65B (R||S||v) by validating the first 64 bytes
    const rawSig64 = Buffer.from(cleanSig.slice(0, 128), "hex");
    const verifier = crypto.createVerify("SHA256");
    verifier.update(Buffer.from(messageString, "utf8"));
    return verifier.verify({ key: keyObj, dsaEncoding: "ieee-p1363" }, rawSig64);
  } catch {
    return false;
  }
}

export function computeSpkiPinFromDer(rawCertDer) {
  const x509 = new crypto.X509Certificate(rawCertDer);
  const spkiDer = x509.publicKey.export({ type: "spki", format: "der" });
  return crypto.createHash("sha256").update(spkiDer).digest("base64");
}
