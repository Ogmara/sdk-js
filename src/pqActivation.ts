/**
 * `PQ_KEM_ACTIVATION_MS` (protocol §8.1.6, sdk-js 0.74.0): the instant from
 * which nodes refuse classic (v1) key wraps. Compiled into every client and
 * node release, never taken from a node: a node whose `/health`
 * `pq_kem_activation_ms` differs from this client's value is a mismatch, and
 * the client refuses to wrap on it.
 *
 * - mainnet `0`: hybrid-only from launch.
 * - testnet unset (`null`) until the fleet and clients switch (plan Phase 7);
 *   nodes then omit the `/health` field.
 */
import type { Health } from './types';

/** Per-network activation instant (unix ms); `null` = unset (never active). */
export const PQ_KEM_ACTIVATION_MS: Readonly<Record<'mainnet' | 'testnet', number | null>> = {
  mainnet: 0,
  testnet: null,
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
