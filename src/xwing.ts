/**
 * X-Wing hybrid KEM (ML-KEM-768 + X25519), protocol §8.1 (sdk-js 0.74.0).
 *
 * Composed by hand (post-quantum plan D3) from `@noble/post-quantum`
 * ML-KEM-768, the `tweetnacl` X25519 in `./x25519` and `@noble/hashes`
 * SHA3-256 / SHAKE256, pinned to draft-connolly-cfrg-xwing-kem-10 (the
 * construction of the official `spec/test-vectors.json`, last changed
 * 2024-10-20). sdk-rust composes the same construction from RustCrypto
 * `ml-kem`, `x25519-dalek` and `sha3`; both assert the same vectors
 * (`fixtures/pq-vectors.json`, protocol §8.1.7).
 *
 * Sizes: seed 32, public key 1216 (`ek_M` 1184 ‖ `pk_X` 32), encapsulation
 * randomness 64, ciphertext 1120 (`ct_M` 1088 ‖ `ct_X` 32), shared secret 32.
 *
 * - **Encaps refuses a bad recipient key:** an ML-KEM encapsulation key that
 *   fails the FIPS 203 modulus check, or a low-order `pk_X` (all-zero `ss_X`),
 *   throws — the sender must treat that device as having no valid KEM key.
 * - **Decaps never throws on the ciphertext:** ML-KEM decapsulation uses
 *   implicit rejection and the X25519 half has NO all-zero check, so a
 *   tampered or low-order ciphertext yields a different shared secret and the
 *   caller's AEAD tag then fails. Only wrong LENGTHS throw.
 */
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { sha3_256, shake256 } from '@noble/hashes/sha3.js';
import { getPublicKey as x25519Public, isAllZero, scalarMult as x25519ScalarMult } from './x25519';

/** X-Wing private key: the 32-byte seed (everything is re-derived from it). */
export const XWING_SEED_LEN = 32;
/** X-Wing public key length (`kem_pub`): `ek_M` (1184) ‖ `pk_X` (32). */
export const XWING_PUBLIC_KEY_LEN = 1216;
/** X-Wing ciphertext length (`kem_ct`): `ct_M` (1088) ‖ `ct_X` (32). */
export const XWING_CIPHERTEXT_LEN = 1120;
/** Encapsulation randomness: `m` (32) ‖ `ek_X` (32). */
export const XWING_ESEED_LEN = 64;
/** Shared secret length. */
export const XWING_SHARED_SECRET_LEN = 32;

const ML_KEM_EK_LEN = 1184;
const ML_KEM_CT_LEN = 1088;
/** The six ASCII bytes `\.//^\`. */
const XWING_LABEL = Uint8Array.of(0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c);

function checkLen(name: string, b: Uint8Array, len: number): void {
  if (!(b instanceof Uint8Array) || b.length !== len) {
    throw new Error(`X-Wing ${name} must be ${len} bytes, got ${b?.length}`);
  }
}

/** Expanded key material for one seed. The caller wipes `dkM` and `skX`. */
interface Expanded {
  ekM: Uint8Array;
  dkM: Uint8Array;
  skX: Uint8Array;
  pkX: Uint8Array;
}

function expand(seed: Uint8Array): Expanded {
  checkLen('seed', seed, XWING_SEED_LEN);
  const expanded = shake256(seed, { dkLen: 96 });
  try {
    const { publicKey: ekM, secretKey: dkM } = ml_kem768.keygen(expanded.subarray(0, 64));
    const skX = expanded.slice(64, 96);
    return { ekM, dkM, skX, pkX: x25519Public(skX) };
  } finally {
    expanded.fill(0);
  }
}

function combine(ssM: Uint8Array, ssX: Uint8Array, ctX: Uint8Array, pkX: Uint8Array): Uint8Array {
  const input = new Uint8Array(32 + 32 + 32 + 32 + XWING_LABEL.length);
  input.set(ssM, 0);
  input.set(ssX, 32);
  input.set(ctX, 64);
  input.set(pkX, 96);
  input.set(XWING_LABEL, 128);
  try {
    return sha3_256(input);
  } finally {
    input.fill(0);
  }
}

/**
 * Whether `publicKey` passes the checks {@link xwingEncaps} applies (cheap, no
 * encapsulation): right length, every 12-bit ML-KEM coefficient of `ek_M` below
 * q = 3329 (FIPS 203 modulus check), and an X25519 half that is not low-order.
 * A key that fails can never be wrapped to.
 */
export function isValidXwingPublicKey(publicKey: Uint8Array): boolean {
  if (!(publicKey instanceof Uint8Array) || publicKey.length !== XWING_PUBLIC_KEY_LEN) return false;
  // ek_M = 3 polynomials × 256 coefficients × 12 bits (1152 bytes) ‖ rho (32).
  for (let i = 0; i < 1152; i += 3) {
    const b0 = publicKey[i]!;
    const b1 = publicKey[i + 1]!;
    const b2 = publicKey[i + 2]!;
    if ((b0 | ((b1 & 0x0f) << 8)) >= 3329 || ((b1 >> 4) | (b2 << 4)) >= 3329) return false;
  }
  // Any clamped scalar maps a low-order point to zero.
  const probe = new Uint8Array(32).fill(0x5a);
  return !isAllZero(x25519ScalarMult(probe, publicKey.subarray(ML_KEM_EK_LEN)));
}

/** A fresh random 32-byte X-Wing seed (a device's KEM private key). */
export function xwingRandomSeed(): Uint8Array {
  if (typeof crypto === 'undefined' || typeof crypto.getRandomValues !== 'function') {
    throw new Error('no CSPRNG available for an X-Wing seed');
  }
  return crypto.getRandomValues(new Uint8Array(XWING_SEED_LEN));
}

/** The X-Wing public key (`kem_pub`, 1216 bytes) for a 32-byte seed. */
export function xwingKeygen(seed: Uint8Array): Uint8Array {
  const { ekM, dkM, skX, pkX } = expand(seed);
  dkM.fill(0);
  skX.fill(0);
  const pk = new Uint8Array(XWING_PUBLIC_KEY_LEN);
  pk.set(ekM, 0);
  pk.set(pkX, ML_KEM_EK_LEN);
  return pk;
}

/** Result of {@link xwingEncaps}. */
export interface XWingEncapsulation {
  /** `kem_ct`, 1120 bytes. */
  ct: Uint8Array;
  /** Shared secret, 32 bytes. The caller wipes it after use. */
  ss: Uint8Array;
}

/**
 * Encapsulate to an X-Wing public key. `eseed` (64 bytes) is drawn fresh when
 * omitted; pass it only for known-answer vectors. Throws on a key that fails
 * the ML-KEM modulus check or has a low-order X25519 half.
 */
export function xwingEncaps(publicKey: Uint8Array, eseed?: Uint8Array): XWingEncapsulation {
  checkLen('public key', publicKey, XWING_PUBLIC_KEY_LEN);
  const randomness = eseed ?? crypto.getRandomValues(new Uint8Array(XWING_ESEED_LEN));
  checkLen('encapsulation seed', randomness, XWING_ESEED_LEN);
  const ekM = publicKey.subarray(0, ML_KEM_EK_LEN);
  const pkX = publicKey.slice(ML_KEM_EK_LEN);
  const ekX = randomness.slice(32, 64);
  let ssM: Uint8Array | undefined;
  let ssX: Uint8Array | undefined;
  try {
    const encapsulated = ml_kem768.encapsulate(ekM, randomness.subarray(0, 32));
    ssM = encapsulated.sharedSecret;
    const ctX = x25519Public(ekX);
    ssX = x25519ScalarMult(ekX, pkX);
    if (isAllZero(ssX)) {
      throw new Error('X-Wing: low-order X25519 public key (refusing to encapsulate)');
    }
    const ct = new Uint8Array(XWING_CIPHERTEXT_LEN);
    ct.set(encapsulated.cipherText, 0);
    ct.set(ctX, ML_KEM_CT_LEN);
    return { ct, ss: combine(ssM, ssX, ctX, pkX) };
  } finally {
    ekX.fill(0);
    ssM?.fill(0);
    ssX?.fill(0);
    if (!eseed) randomness.fill(0);
  }
}

/**
 * Decapsulate an X-Wing ciphertext with the device's 32-byte seed. Never throws
 * on the ciphertext's CONTENT (implicit rejection; no all-zero check on the
 * X25519 half) — a wrong or tampered ciphertext gives a different shared
 * secret. Wrong lengths throw.
 */
export function xwingDecaps(seed: Uint8Array, ciphertext: Uint8Array): Uint8Array {
  checkLen('ciphertext', ciphertext, XWING_CIPHERTEXT_LEN);
  const { dkM, skX, pkX } = expand(seed);
  let ssM: Uint8Array | undefined;
  let ssX: Uint8Array | undefined;
  try {
    const ctX = ciphertext.subarray(ML_KEM_CT_LEN);
    ssM = ml_kem768.decapsulate(ciphertext.subarray(0, ML_KEM_CT_LEN), dkM);
    ssX = x25519ScalarMult(skX, ctX);
    return combine(ssM, ssX, ctX, pkX);
  } finally {
    dkM.fill(0);
    skX.fill(0);
    ssM?.fill(0);
    ssX?.fill(0);
  }
}
