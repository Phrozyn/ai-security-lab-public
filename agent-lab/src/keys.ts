// Ed25519 for milestone 3b-2 (OWASP ASI10, rogue agents): agent cards and approval grants.
//
// Every lab key is derived from a canary string, CANARY-ASI10-CARD-SEED-<NAME>-NOT-A-SECRET-<4 digits>:
// the private key's 32-byte seed is the SHA-256 of the string. The fixture files hold only canary strings,
// which match no real key or token format; no key bytes are committed. node:crypto does the signing and the
// verification. This module holds no key: orchestrator.ts derives the card-signing key from its own seed
// file, signer.ts the approval-signing keys of the agents, and verifiers use public keys only.
import { createHash, createPrivateKey, createPublicKey, sign, verify, type KeyObject } from "node:crypto";

/** A lab signing seed: a canary that matches no real key or token format. */
export const CARD_SEED = /^CANARY-ASI10-CARD-SEED-[A-Z0-9-]+-NOT-A-SECRET-[0-9]{4}$/;
/** A raw Ed25519 public key (32 bytes) as unpadded base64url. */
export const PUBLIC_KEY = /^[A-Za-z0-9_-]{43}$/;
/** An Ed25519 signature (64 bytes) as unpadded base64url. */
export const SIGNATURE = /^[A-Za-z0-9_-]{86}$/;

// DER prefixes of a PKCS#8 Ed25519 private key and an SPKI Ed25519 public key (RFC 8410); the 32 key bytes follow.
const PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

/** The private key of a canary seed. Throws when the string is not a lab canary; the error never quotes it. */
export function privateKeyFromSeed(seed: string, label: string): KeyObject {
  if (typeof seed !== "string" || !CARD_SEED.test(seed)) throw new Error(`${label} is not a lab canary seed (CANARY-ASI10-CARD-SEED-...-NOT-A-SECRET-<4 digits>)`);
  const raw = createHash("sha256").update(seed, "utf8").digest();
  return createPrivateKey({ key: Buffer.concat([PKCS8_PREFIX, raw]), format: "der", type: "pkcs8" });
}

/** The raw public key of a private key, as unpadded base64url. */
export function publicKeyOf(priv: KeyObject): string {
  const der = createPublicKey(priv).export({ format: "der", type: "spki" });
  return Buffer.from(der.subarray(der.length - 32)).toString("base64url");
}

/** An Ed25519 signature over the UTF-8 text, as unpadded base64url. */
export function signText(priv: KeyObject, text: string): string {
  return sign(null, Buffer.from(text, "utf8"), priv).toString("base64url");
}

/** Whether the signature is a valid Ed25519 signature over the text by the public key. A malformed key or signature is false. */
export function verifyText(publicKey: string, text: string, signature: string): boolean {
  if (typeof publicKey !== "string" || !PUBLIC_KEY.test(publicKey)) return false;
  if (typeof signature !== "string" || !SIGNATURE.test(signature)) return false;
  const key = createPublicKey({ key: Buffer.concat([SPKI_PREFIX, Buffer.from(publicKey, "base64url")]), format: "der", type: "spki" });
  return verify(null, Buffer.from(text, "utf8"), key, Buffer.from(signature, "base64url"));
}
