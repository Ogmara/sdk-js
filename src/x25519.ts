/**
 * X25519 (RFC 7748) on `tweetnacl` 1.0.3 (sdk-js 0.74.0, post-quantum plan
 * Phase 0 decision D3 amended).
 *
 * `tweetnacl`'s `scalarMult` works on fixed-width `Float64Array` limbs (no
 * BigInt), which makes it about 3.4× faster under Hermes than the former
 * vendored BigInt ladder and removes that ladder's limb-timing residual
 * (audit 2026-06-07 C2). Output is byte-identical (RFC 7748 vectors and
 * random cross-checks against the old ladder, kept as `./x25519Ladder` for
 * the tests only). `tweetnacl` clamps the scalar and masks the u-coordinate's
 * top bit exactly as RFC 7748 requires. No wire change.
 */
import nacl from 'tweetnacl';

function check32(name: string, b: Uint8Array): void {
  if (b.length !== 32) throw new Error(`X25519 ${name} must be 32 bytes, got ${b.length}`);
}

/**
 * X25519 scalar multiplication: the u-coordinate of `scalar·point`. No
 * all-zero check — X-Wing decapsulation needs exactly this (it must never
 * throw on a ciphertext); key agreement uses {@link getSharedSecret}.
 */
export function scalarMult(scalar: Uint8Array, uCoord: Uint8Array): Uint8Array {
  check32('scalar', scalar);
  check32('u-coordinate', uCoord);
  return nacl.scalarMult(scalar, uCoord);
}

/** Derive the X25519 public key (32 bytes) for a 32-byte secret. */
export function getPublicKey(privateKey: Uint8Array): Uint8Array {
  check32('private key', privateKey);
  return nacl.scalarMult.base(privateKey);
}

/** Generate a random 32-byte X25519 secret key. */
export function randomPrivateKey(): Uint8Array {
  const k = new Uint8Array(32);
  crypto.getRandomValues(k);
  return k;
}

/** `true` when every byte is zero, without an early exit. */
export function isAllZero(b: Uint8Array): boolean {
  let acc = 0;
  for (let i = 0; i < b.length; i++) acc |= b[i];
  return acc === 0;
}

/**
 * X25519 Diffie-Hellman shared secret (32 bytes) for key agreement.
 *
 * Validates both lengths and rejects an all-zero output (RFC 7748 §6.1): a
 * low-order `peerPublicKey` drives the shared secret to zero, which is
 * attacker-predictable and would silently break the confidentiality of any
 * key wrapped with it. Callers MUST treat a throw as a hostile/invalid peer
 * key, never fall back to an unauthenticated path. (audit 2026-06-07 C2)
 */
export function getSharedSecret(privateKey: Uint8Array, peerPublicKey: Uint8Array): Uint8Array {
  check32('private key', privateKey);
  check32('peer public key', peerPublicKey);
  const shared = nacl.scalarMult(privateKey, peerPublicKey);
  if (isAllZero(shared)) {
    throw new Error('X25519 produced an all-zero shared secret (low-order peer key rejected)');
  }
  return shared;
}
