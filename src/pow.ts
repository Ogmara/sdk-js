/**
 * Proof-of-Work solver for anti-spam challenges.
 *
 * When a wallet is unknown to the node, the node returns a 429 response
 * with a PoW challenge. The client must find a nonce such that
 * SHA-256(prefix + nonce) has the required number of leading zero bits.
 *
 * Typical difficulty: 20 bits ≈ ~1M hashes on average: under a second to a few
 * seconds with a JIT compiler, tens of seconds on a phone without one (React
 * Native's Hermes). This is a one-time cost per wallet and node — once solved,
 * the wallet is "known" there and future messages are accepted without PoW.
 *
 * The hash loop is a dedicated SHA-256 (0.77.1): the node's 64-character prefix
 * fills exactly one block, so its state is computed once and each attempt costs
 * one block instead of two, without allocating. That is about five times faster
 * without a JIT than hashing `prefix + nonce` anew each time.
 */

import { sha256 } from '@noble/hashes/sha2.js';

/** A PoW challenge issued by the node. */
export interface PowChallenge {
  challenge_id: string;
  prefix: string;
  difficulty: number;
  expires_at: number;
}

/** A PoW solution to submit back to the node. */
export interface PowSolution {
  challenge_id: string;
  address: string;
  nonce: number;
}

/** Result of a PoW solve attempt. */
export interface PowResult {
  /** The nonce that satisfies the difficulty requirement. */
  nonce: number;
  /** Total hashes computed to find the solution. */
  hashes: number;
  /** Time taken in milliseconds. */
  elapsed_ms: number;
}

/** Options for {@link solveChallengeAsync}. */
export interface PowSolveOptions {
  /** Stops the solve: the promise rejects with a {@link PowAbortedError}. */
  signal?: AbortSignal;
  /** Milliseconds to pause after a slice, asked each time (default 0): lets a more urgent solve go first. */
  pauseMs?: () => number;
}

/** The solve was stopped through its `signal`. */
export class PowAbortedError extends Error {
  constructor() {
    super('proof of work stopped');
    this.name = 'PowAbortedError';
  }
}

/** Highest difficulty a node can be configured to ask for (l2-node config). */
const MAX_DIFFICULTY = 32;
/** Nonces tried at most (difficulty 32 needs about this many on average). */
const MAX_NONCE = 0xffffffff;
/** Work between two pauses of the async solver, in milliseconds. */
const SLICE_MS = 12;
/**
 * The same in a hidden browser tab: browsers run its timers about once a second
 * there, so short slices would outlast the challenge, and nothing is on screen.
 */
const HIDDEN_SLICE_MS = 250;
const tabHidden = (): boolean =>
  (globalThis as { document?: { hidden?: boolean } }).document?.hidden === true;
/** Hashes between two looks at the clock (1-5 ms on a phone). */
const CLOCK_EVERY = 64;
/** Hashes between two `onProgress` calls. */
const PROGRESS_EVERY = 50_000;

// SHA-256 constants (FIPS 180-4 §4.2.2, §5.3.3). pow.test.ts checks the result
// against @noble/hashes.
const K = new Int32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);
const IV = new Int32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

/** One SHA-256 block: `out = compress(state, W[0..15])`. `W` (64 words) is overwritten. */
function compress(state: Int32Array, W: Int32Array, out: Int32Array): void {
  for (let i = 16; i < 64; i++) {
    const x = W[i - 15];
    const y = W[i - 2];
    W[i] = (W[i - 16] + W[i - 7]
      + (((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3))
      + (((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10))) | 0;
  }
  let a = state[0], b = state[1], c = state[2], d = state[3];
  let e = state[4], f = state[5], g = state[6], h = state[7];
  for (let i = 0; i < 64; i++) {
    const t = (h
      + (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7)))
      + (g ^ (e & (f ^ g))) + K[i] + W[i]) | 0;
    const u = ((((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10)))
      + ((a & b) | (c & (a | b)))) | 0;
    h = g; g = f; f = e; e = (d + t) | 0;
    d = c; c = b; b = a; a = (t + u) | 0;
  }
  out[0] = (state[0] + a) | 0; out[1] = (state[1] + b) | 0;
  out[2] = (state[2] + c) | 0; out[3] = (state[3] + d) | 0;
  out[4] = (state[4] + e) | 0; out[5] = (state[5] + f) | 0;
  out[6] = (state[6] + g) | 0; out[7] = (state[7] + h) | 0;
}

/**
 * Returns `nonce → the first 32 bits of SHA-256(prefix + nonce)`, the nonce as
 * 8 little-endian bytes (Rust's `to_le_bytes`). The difficulty is at most 32,
 * so those bits decide.
 */
function firstWordHasher(prefix: Uint8Array): (nonce: number) => number {
  if (prefix.length === 0 || prefix.length % 64 !== 0) {
    // Not what our nodes send (64 hex characters): correct, only slower.
    const buf = new Uint8Array(prefix.length + 8);
    buf.set(prefix, 0);
    const view = new DataView(buf.buffer);
    return (nonce) => {
      view.setUint32(prefix.length, nonce, true);
      const h = sha256(buf);
      return (h[0] << 24) | (h[1] << 16) | (h[2] << 8) | h[3];
    };
  }
  const W = new Int32Array(64);
  const state = IV.slice();
  const view = new DataView(prefix.buffer, prefix.byteOffset, prefix.length);
  for (let off = 0; off < prefix.length; off += 64) {
    for (let i = 0; i < 16; i++) W[i] = view.getInt32(off + i * 4);
    compress(state, W, state);
  }
  const bitLength = (prefix.length + 8) * 8;
  const out = new Int32Array(8);
  return (nonce) => {
    // The last block: nonce (LE, high half always 0), the padding bit, the length.
    W[0] = ((nonce & 0xff) << 24) | ((nonce & 0xff00) << 8) | ((nonce >>> 8) & 0xff00) | (nonce >>> 24);
    W[1] = 0;
    W[2] = 0x80000000;
    for (let i = 3; i < 15; i++) W[i] = 0;
    W[15] = bitLength;
    compress(state, W, out);
    return out[0];
  };
}

/** Checks the challenge and returns the test for one nonce. */
function nonceTest(challenge: PowChallenge): (nonce: number) => boolean {
  const { prefix, difficulty } = challenge;
  // The node's answer is untrusted: a value no node can be set to would only
  // keep the device busy without end.
  if (typeof prefix !== 'string' || prefix.length > 1024
    || !Number.isInteger(difficulty) || difficulty < 0 || difficulty > MAX_DIFFICULTY) {
    throw new Error(`unusable proof-of-work challenge (difficulty ${String(difficulty).slice(0, 20)})`);
  }
  const first = firstWordHasher(new TextEncoder().encode(prefix));
  if (difficulty === 0) return () => true;
  const shift = 32 - difficulty;
  return (nonce) => (first(nonce) >>> shift) === 0;
}

const exhausted = (difficulty: number) =>
  new Error(`PoW solve exceeded max iterations (difficulty ${difficulty} may be too high)`);

/**
 * Solve a PoW challenge by finding a nonce that produces the required
 * number of leading zero bits in SHA-256(prefix + nonce).
 *
 * Blocks until it is solved; use {@link solveChallengeAsync} where anything
 * else has to run meanwhile.
 *
 * @param challenge - The challenge from the node
 * @param onProgress - Optional callback with (hashes_so_far) for UI updates
 * @returns The nonce, hash count, and elapsed time
 */
export function solveChallenge(
  challenge: PowChallenge,
  onProgress?: (hashes: number) => void,
): PowResult {
  const solves = nonceTest(challenge);
  const start = Date.now();
  for (let nonce = 0; nonce <= MAX_NONCE; nonce++) {
    if (solves(nonce)) return { nonce, hashes: nonce + 1, elapsed_ms: Date.now() - start };
    if (onProgress && (nonce + 1) % PROGRESS_EVERY === 0) onProgress(nonce + 1);
  }
  throw exhausted(challenge.difficulty);
}

/**
 * {@link solveChallenge} in slices of about 12 ms with a pause after each, so
 * the UI and network answers are handled in between. The slice is measured in
 * time, not hashes: a fixed number of hashes that is short on a computer held
 * a phone's JavaScript thread for seconds (up to 0.77.0).
 */
export async function solveChallengeAsync(
  challenge: PowChallenge,
  onProgress?: (hashes: number) => void,
  options: PowSolveOptions = {},
): Promise<PowResult> {
  const { signal, pauseMs } = options;
  const solves = nonceTest(challenge);
  const start = Date.now();
  let nonce = 0;
  let nextProgress = PROGRESS_EVERY;

  while (true) {
    if (signal?.aborted) throw new PowAbortedError();
    const sliceMs = tabHidden() ? HIDDEN_SLICE_MS : SLICE_MS;
    const sliceStart = Date.now();
    let spent = 0;
    // `spent < 0`: the clock was set back; end the slice rather than run on.
    while (spent >= 0 && spent < sliceMs) {
      for (let i = 0; i < CLOCK_EVERY; i++) {
        if (solves(nonce)) return { nonce, hashes: nonce + 1, elapsed_ms: Date.now() - start };
        if (++nonce > MAX_NONCE) throw exhausted(challenge.difficulty);
      }
      spent = Date.now() - sliceStart;
    }
    if (nonce >= nextProgress) {
      onProgress?.(nonce);
      nextProgress = nonce + PROGRESS_EVERY;
    }
    await new Promise((r) => setTimeout(r, pauseMs?.() ?? 0));
  }
}
