/**
 * `PQ_KEM_ACTIVATION_MS` (protocol §8.1.6, sdk-js 0.74.0): the instant from
 * which nodes refuse classic (v1) key wraps. Compiled into every client and
 * node release, never taken from a node: a node whose `/health`
 * `pq_kem_activation_ms` differs from this client's value is a mismatch, and
 * the client refuses to wrap on it.
 *
 * - mainnet `0`: hybrid-only from launch.
 * - testnet `1799366400000` = 2027-01-08T00:00:00Z (sdk-js 0.75.0, plan
 *   Phase 7). Before 0.75.0 testnet was unset (`null`).
 */
import { keccak_256 } from '@noble/hashes/sha3.js';
import type { Health } from './types';

/** Per-network activation instant (unix ms); `null` = unset (never active). */
export const PQ_KEM_ACTIVATION_MS: Readonly<Record<'mainnet' | 'testnet', number | null>> = {
  mainnet: 0,
  testnet: 1_799_366_400_000,
};

/**
 * This client's activation instant for `network`. An unknown network is
 * treated as already active (`0`): fail closed, never wrap classic there.
 */
export function pqKemActivationMs(network: string | undefined): number | null {
  if (network === 'mainnet' || network === 'testnet') return PQ_KEM_ACTIVATION_MS[network];
  return 0;
}

/**
 * Whether a key envelope signed at `envelopeTs` (unix ms) on `network` must be
 * hybrid — i.e. a device without a verified KEM key gets no wrap ("device
 * needs update").
 */
export function pqRequiredAt(network: string | undefined, envelopeTs: number): boolean {
  const a = pqKemActivationMs(network);
  return a !== null && envelopeTs >= a;
}

/**
 * Whether `health` (the node's `/health`) carries the same activation value as
 * this client for `network`. `false` = refuse to wrap on this node and show
 * "node/client mismatch"; never adopt the node's value.
 */
export function pqActivationMatches(health: Pick<Health, 'pq_kem_activation_ms'>, network: string): boolean {
  const mine = pqKemActivationMs(network);
  const theirs = health.pq_kem_activation_ms;
  if (mine === null) return theirs === undefined || theirs === null;
  return theirs === mine;
}

/**
 * Whether a key established at `keyTs` predates the post-quantum activation on
 * `network` (protocol §8.1.6 "Rotate after activation", sdk-js 0.75.0). A key
 * without a `key_ts` (legacy, or unknown) counts as pre-activation. Always
 * `false` where the activation is `0` (mainnet: every key is established after
 * activation, no rotation) or unset.
 */
export function keyPredatesPqActivation(network: string | undefined, keyTs: number | null | undefined): boolean {
  const a = pqKemActivationMs(network);
  if (a === null || a === 0) return false;
  if (typeof keyTs !== 'number' || !Number.isSafeInteger(keyTs) || keyTs < 0) return true;
  return keyTs < a;
}

/** Upper bound (exclusive) of the activation-rotation stagger, ms. */
export const PQ_ROTATION_STAGGER_MAX_MS = 600_000;

/**
 * The stagger before a private-channel activation rotation triggered by
 * opening the channel or by background work (05-clients §8.4 5b, protocol
 * §8.1.6): `u64_be(Keccak-256(key_scope ‖ wallet)[0..8]) mod 600 000` ms, with
 * `wallet` the bech32 address as UTF-8 bytes. A rotation triggered by the user
 * SENDING does not wait; DM rotations are never staggered.
 */
export function pqRotationStaggerMs(keyScope: Uint8Array, wallet: string): number {
  const w = new TextEncoder().encode(wallet);
  const buf = new Uint8Array(keyScope.length + w.length);
  buf.set(keyScope, 0);
  buf.set(w, keyScope.length);
  const h = keccak_256(buf);
  let v = 0n;
  for (let i = 0; i < 8; i++) v = (v << 8n) | BigInt(h[i]!);
  return Number(v % BigInt(PQ_ROTATION_STAGGER_MAX_MS));
}
