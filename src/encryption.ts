/**
 * Device encryption keys (E2E P0, protocol §2.4).
 *
 * Each device holds an X25519 *encryption* keypair, distinct from its Ed25519
 * signing key and from the wallet key. The wallet authorizes the binding by
 * signing a canonical claim string (browser/K5 wallets can only `signMessage`),
 * so senders can later wrap message keys to every device of a recipient
 * (multi-device E2E). This module generates the device keypair, normalizes
 * wallet signatures across wallet encodings, and builds the WALLET-authored
 * `DeviceEncBinding` / `DeviceEncRevoke` envelopes the L2 node verifies.
 */
import { getPublicKey as x25519GetPublicKey, randomPrivateKey as x25519Random } from './x25519';
import { XWING_PUBLIC_KEY_LEN, isValidXwingPublicKey, xwingKeygen, xwingRandomSeed } from './xwing';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { encode } from '@msgpack/msgpack';
import { MessageType, MSG_TYPE_NAME, PROTOCOL_VERSION } from './types';

// --- small helpers ---------------------------------------------------------

const toHex = (b: Uint8Array): string =>
  Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

function hexToBytes(h: string): Uint8Array {
  const clean = h.toLowerCase();
  // Validate BEFORE parsing: `parseInt('zz',16)` returns NaN → silently writes
  // 0, yielding a *different* key/signature instead of an error — dangerous in
  // a wallet/identity context (audit 2026-06-07 W4).
  if (clean.length % 2 !== 0 || !/^[0-9a-f]*$/.test(clean)) {
    throw new Error('invalid hex string');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function base64ToBinary(s: string): string {
  if (typeof atob === 'function') return atob(s);
  // Node fallback (atob exists in Node 16+, but be defensive)
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const B: any = (globalThis as any).Buffer;
  if (B) return B.from(s, 'base64').toString('binary');
  throw new Error('no base64 decoder available');
}

// --- device encryption keypair --------------------------------------------

/** A device X25519 encryption keypair. The private key never leaves the device. */
export interface DeviceEncKeypair {
  /** 32-byte X25519 secret key. Persist in the device vault; never transmit. */
  privateKey: Uint8Array;
  /** 32-byte X25519 public key, hex-encoded. Bound to the wallet and published. */
  publicKeyHex: string;
}

/** Generate a fresh device X25519 encryption keypair. */
export function generateDeviceEncKeypair(): DeviceEncKeypair {
  const privateKey = x25519Random();
  return { privateKey, publicKeyHex: toHex(x25519GetPublicKey(privateKey)) };
}

/** Recover the public key hex from a stored 32-byte X25519 secret key. */
export function encPublicKeyHex(privateKey: Uint8Array): string {
  return toHex(x25519GetPublicKey(privateKey));
}

// --- device KEM key (X-Wing, protocol §2.4 "Device KEM key", sdk-js 0.74.0) ---

/** `kem_alg` of an X-Wing-768 device KEM key (protocol §2.4). */
export const KEM_ALG_XWING = 1;
/** Hex length of an X-Wing `kem_pub` (1216 bytes). */
export const KEM_PUB_HEX_LEN = XWING_PUBLIC_KEY_LEN * 2;

/** A device's X-Wing KEM key. The seed never leaves the device. */
export interface DeviceKemKey {
  /** 32-byte X-Wing seed (the KEM private key). Persist per (account, device) in the device vault; never transmit, never put in the key vault. */
  seed: Uint8Array;
  /** 1216-byte X-Wing public key, lowercase hex (2432 chars). Published with a v2 binding. */
  kemPubHex: string;
}

/**
 * Generate a fresh device KEM key: a random 32-byte X-Wing seed per
 * (account, device), never reused across accounts (§2.4 multi-account rule).
 */
export function generateDeviceKemKey(): DeviceKemKey {
  const seed = xwingRandomSeed();
  return { seed, kemPubHex: toHex(xwingKeygen(seed)) };
}

/** Recover the `kem_pub` hex from a stored 32-byte X-Wing seed. */
export function kemPublicKeyHex(seed: Uint8Array): string {
  return toHex(xwingKeygen(seed));
}

function kemPubBytes(kemPubHex: string): Uint8Array {
  if (kemPubHex.length !== KEM_PUB_HEX_LEN) {
    throw new Error(`kem_pub must be ${KEM_PUB_HEX_LEN} hex chars, got ${kemPubHex.length}`);
  }
  return hexToBytes(kemPubHex);
}

// --- wallet signature normalization ----------------------------------------

/**
 * Normalize a wallet `signMessage` return into the raw 64 Ed25519 signature
 * bytes. The Klever Extension returns 128-char hex; K5 returns base64-of-hex
 * (double-encoded); a local {@link WalletSigner} returns raw bytes. Downstream
 * code MUST use these canonical bytes, never the wallet's string form, so any
 * signature-derived value (e.g. the future key-vault key) reproduces identically
 * across devices and wallets. See `feedback_klever_signmessage_encoding`.
 */
export function normalizeWalletSig(sig: string | Uint8Array): Uint8Array {
  if (sig instanceof Uint8Array) {
    if (sig.length !== 64) throw new Error(`expected 64 signature bytes, got ${sig.length}`);
    return sig;
  }
  // 1. raw 128-char hex — Klever Extension
  if (/^[0-9a-fA-F]{128}$/.test(sig)) return hexToBytes(sig);
  // 2. base64 wrapping
  let bin: string | null = null;
  try {
    bin = base64ToBinary(sig);
  } catch {
    bin = null;
  }
  if (bin !== null) {
    // 2a. base64 of the raw 64 signature bytes
    if (bin.length === 64) {
      const b = new Uint8Array(64);
      for (let i = 0; i < 64; i++) b[i] = bin.charCodeAt(i);
      return b;
    }
    // 2b. base64 of an ASCII hex string — K5 (double-encoded)
    if (/^[0-9a-fA-F]{128}$/.test(bin)) return hexToBytes(bin);
  }
  throw new Error('could not interpret wallet signature');
}

// --- bech32 address → pubkey (for msg_id) ----------------------------------

const BECH32_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const BECH32_GENERATOR = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

/** BIP-173 checksum accumulator. */
function bech32Polymod(values: readonly number[]): number {
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) {
      if ((top >>> i) & 1) chk ^= BECH32_GENERATOR[i];
    }
  }
  return chk >>> 0;
}

/** Expand the human-readable part as the BIP-173 checksum requires. */
function bech32HrpExpand(hrp: string): number[] {
  const high: number[] = [];
  const low: number[] = [];
  for (let i = 0; i < hrp.length; i++) {
    const c = hrp.charCodeAt(i);
    high.push(c >>> 5);
    low.push(c & 31);
  }
  return [...high, 0, ...low];
}

/**
 * Decode a bech32 address (`klv1…`/`ogd1…`) to its 32-byte Ed25519 public key.
 *
 * Verifies the HRP (exactly `klv` or `ogd`), the BIP-173 checksum, and a
 * 32-byte result. Previously
 * this decoded bech32 *characters* positionally without checking either —
 * a single mistyped character in the data portion silently produced a
 * different, still-32-byte "valid-looking" key instead of throwing (audit
 * 2026-08). `sc_queries.ts` used to re-check the length half of this locally
 * because the length wasn't guaranteed here; that workaround is now
 * redundant since this throws on the same condition.
 */
export function addressToPubkey(address: string): Uint8Array {
  const sep = address.lastIndexOf('1');
  if (sep < 1 || sep + 7 > address.length) throw new Error('not a bech32 address');
  const hrp = address.slice(0, sep);
  // Exact HRP, like the node's `address_to_pubkey_bytes`: only a wallet
  // (`klv`) or a device (`ogd`) key is an Ogmara identity. Lowercase only.
  if (hrp !== 'klv' && hrp !== 'ogd') throw new Error(`unsupported address prefix '${hrp}'`);
  const values: number[] = [];
  for (const c of address.slice(sep + 1)) {
    const v = BECH32_CHARSET.indexOf(c);
    if (v === -1) throw new Error('invalid bech32 character');
    values.push(v);
  }
  if (bech32Polymod([...bech32HrpExpand(hrp), ...values]) !== 1) {
    throw new Error('invalid bech32 checksum');
  }
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const v of values.slice(0, -6)) { // strip 6-word checksum
    value = (value << 5) | v;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((value >> bits) & 0xff);
    }
  }
  if (out.length !== 32) {
    throw new Error(`invalid klv address: decoded to ${out.length} bytes, expected 32`);
  }
  return new Uint8Array(out);
}

// --- canonical claim strings (must match l2-node verify) -------------------

/**
 * Canonical claim the WALLET signs to bind a device encryption key (§2.4).
 * `network` binds the claim to a single Klever network (audit 2026-08-16 C1
 * follow-up — this signature is the sole authority and never covers a
 * msg_id, so it needs its own network binding).
 */
export function encBindClaim(
  encPubHex: string,
  deviceIdHex: string,
  wallet: string,
  timestamp: number,
  network: string,
): string {
  return `ogmara-enc-bind:${network}:${encPubHex.toLowerCase()}:${deviceIdHex.toLowerCase()}:${wallet}:${timestamp}`;
}

/**
 * Canonical v2 claim (§2.4, sdk-js 0.74.0) the WALLET signs to bind a device
 * encryption key TOGETHER with its X-Wing KEM key. `kem_pub` enters as the
 * lowercase hex of Keccak-256 over its 1216 decoded bytes (never the hex
 * text). A binding with a KEM key is verified only against this string, one
 * without only against {@link encBindClaim}; there is no fallback.
 */
export function encBindClaimV2(
  encPubHex: string,
  deviceIdHex: string,
  kemAlg: number,
  kemPubHex: string,
  wallet: string,
  timestamp: number,
  network: string,
): string {
  const kemHash = toHex(keccak_256(kemPubBytes(kemPubHex)));
  return `ogmara-enc-bind-v2:${network}:${encPubHex.toLowerCase()}:${deviceIdHex.toLowerCase()}:${kemAlg}:${kemHash}:${wallet}:${timestamp}`;
}

/** Canonical claim the WALLET signs to revoke a device encryption key (§2.4). See {@link encBindClaim} for `network`. */
export function encRevokeClaim(
  encPubHex: string,
  wallet: string,
  timestamp: number,
  network: string,
): string {
  return `ogmara-enc-revoke:${network}:${encPubHex.toLowerCase()}:${wallet}:${timestamp}`;
}

// --- wallet-authored envelope builders -------------------------------------

/**
 * Asks the wallet to sign an arbitrary string (the canonical claim). Returns the
 * wallet's signature — hex / base64-of-hex / raw bytes are all accepted (see
 * {@link normalizeWalletSig}). Wire `window.kleverWeb.signMessage` /
 * `window.klever.signMessage`, or a local `WalletSigner.signKleverMessage`.
 */
export type WalletSignFn = (claim: string) => Promise<string | Uint8Array>;

/**
 * Compute a message ID (protocol v2, audit 2026-08-16 C1):
 * `Keccak-256(networkLen(1) + network + author_pubkey + payload + timestamp_bytes)`.
 * Mirrors `WalletSigner.computeMsgId` (auth.ts) and `crypto::compute_msg_id`
 * in the node — must never drift apart.
 */
function computeMsgIdForAuthor(
  network: string,
  authorPubkey: Uint8Array,
  payload: Uint8Array,
  timestamp: number,
): Uint8Array {
  const networkBytes = new TextEncoder().encode(network);
  const tsBytes = new Uint8Array(8);
  new DataView(tsBytes.buffer).setBigUint64(0, BigInt(timestamp));
  const data = new Uint8Array(1 + networkBytes.length + 32 + payload.length + 8);
  let offset = 0;
  data[offset++] = networkBytes.length;
  data.set(networkBytes, offset); offset += networkBytes.length;
  data.set(authorPubkey, offset); offset += 32;
  data.set(payload, offset); offset += payload.length;
  data.set(tsBytes, offset);
  return keccak_256(data);
}

async function buildEncEnvelope(
  msgType: number,
  walletAddress: string,
  payloadObj: Record<string, unknown>,
  claim: string,
  walletSign: WalletSignFn,
  timestamp: number,
  network: string,
): Promise<Uint8Array> {
  const payloadBytes = new Uint8Array(encode(payloadObj));
  // The envelope is WALLET-authored: author = wallet, msg_id is keyed to the
  // wallet's pubkey, and the signature is the wallet's Klever-message signature
  // over the canonical claim (the node re-derives and verifies it).
  const msgId = computeMsgIdForAuthor(
    network,
    addressToPubkey(walletAddress),
    payloadBytes,
    timestamp,
  );
  const signature = normalizeWalletSig(await walletSign(claim));
  const envelope = {
    version: PROTOCOL_VERSION,
    msg_type: MSG_TYPE_NAME[msgType],
    msg_id: msgId,
    author: walletAddress,
    timestamp,
    lamport_ts: 0,
    payload: payloadBytes,
    signature,
    relay_path: [] as string[],
  };
  return new Uint8Array(encode(envelope));
}

export interface DeviceEncBindingParams {
  /** Wallet address (`klv1…`) that authorizes and authors the binding. */
  walletAddress: string;
  /** Device X25519 encryption public key, hex (32 bytes). */
  encPubHex: string;
  /** Device Ed25519 signing public key, hex (32 bytes) — the device id. */
  deviceIdHex: string;
  /** Asks the wallet to `signMessage` the canonical claim. */
  walletSign: WalletSignFn;
  /**
   * Target node's Klever network ("testnet"/"mainnet"), e.g. from
   * `OgmaraClient`'s cached `/health` response. Binds the envelope's msg_id
   * to that network (audit 2026-08-16 C1) — required since this builder has
   * no client/signer object to resolve it from.
   */
  network: string;
  /** Defaults to `Date.now()`. Must equal the envelope timestamp the node sees. */
  timestamp?: number;
  /**
   * The device's X-Wing `kem_pub` (hex, 2432 chars; sdk-js 0.74.0). When set the
   * binding is v2 (`kem_alg = 1`, the v2 claim). Publish v2 only to a node whose
   * `/health` lists `pq_kem_v1`; an older node rejects it. Never bind a second,
   * different `kem_pub` to an `enc_pub` that already has one — a new KEM key
   * needs a new `enc_pub` (§2.4).
   */
  kemPubHex?: string;
}

/** Build a wallet-authored `DeviceEncBinding` (0x36) envelope (MessagePack bytes). */
export async function buildDeviceEncBinding(p: DeviceEncBindingParams): Promise<Uint8Array> {
  const ts = p.timestamp ?? Date.now();
  const encPub = p.encPubHex.toLowerCase();
  const deviceId = p.deviceIdHex.toLowerCase();
  if (p.kemPubHex === undefined) {
    const claim = encBindClaim(encPub, deviceId, p.walletAddress, ts, p.network);
    return buildEncEnvelope(
      MessageType.DeviceEncBinding,
      p.walletAddress,
      { device_id: deviceId, enc_pub: encPub },
      claim,
      p.walletSign,
      ts,
      p.network,
    );
  }
  const kemPub = p.kemPubHex.toLowerCase();
  // Never bind a key nobody could encapsulate to: once bound, that enc_pub's
  // KEM key would stay unusable (recovering needs a new enc_pub, §2.4).
  if (!isValidXwingPublicKey(kemPubBytes(kemPub))) throw new Error('kem_pub is not a valid X-Wing public key');
  const claim = encBindClaimV2(encPub, deviceId, KEM_ALG_XWING, kemPub, p.walletAddress, ts, p.network);
  return buildEncEnvelope(
    MessageType.DeviceEncBinding,
    p.walletAddress,
    // `kem_alg` / `kem_pub` after the v1 fields (the node's struct order).
    { device_id: deviceId, enc_pub: encPub, kem_alg: KEM_ALG_XWING, kem_pub: kemPub },
    claim,
    p.walletSign,
    ts,
    p.network,
  );
}

export interface DeviceEncRevokeParams {
  walletAddress: string;
  encPubHex: string;
  walletSign: WalletSignFn;
  /** See {@link DeviceEncBindingParams.network}. */
  network: string;
  timestamp?: number;
}

/** Build a wallet-authored `DeviceEncRevoke` (0x37) envelope (MessagePack bytes). */
export async function buildDeviceEncRevoke(p: DeviceEncRevokeParams): Promise<Uint8Array> {
  const ts = p.timestamp ?? Date.now();
  const encPub = p.encPubHex.toLowerCase();
  const claim = encRevokeClaim(encPub, p.walletAddress, ts, p.network);
  return buildEncEnvelope(
    MessageType.DeviceEncRevoke,
    p.walletAddress,
    { enc_pub: encPub },
    claim,
    p.walletSign,
    ts,
    p.network,
  );
}
