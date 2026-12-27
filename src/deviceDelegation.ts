/**
 * The device's half of an on-chain `delegateDevice` (contract 0.13.0, spec 02
 * §4.3): the device signs that it wants to be linked to one wallet, the wallet
 * passes that signature to the contract. Without it any registered wallet could
 * claim a device key that belongs to somebody else and is not linked yet.
 *
 * Not needed for the usual link, which costs nothing: `registerDevice` with
 * both signatures ({@link buildDeviceClaim}).
 */
import * as ed from '@noble/ed25519';
import type { WalletSigner } from './auth';
import { addressToPubkey } from './encryption';

const DOMAIN = 'ogmara-device-delegation-v1:';
const CODE_RE = /^ogmara-link\.v1\.([0-9a-f]{64})\.([1-9]\d{0,11})\.([0-9a-f]{128})$/;

/** How long the contract takes a device's signature, in seconds. */
export const DEVICE_PROOF_MAX_AGE_SECS = 3600;
/** How far ahead of the chain's clock `signedAt` may be, in seconds. */
export const DEVICE_PROOF_MAX_AHEAD_SECS = 300;
/** Every permission. Nodes link no device whose delegation is narrower. */
export const DEVICE_PERMISSIONS_ALL = 0x07;

/** What the device agrees to. */
export interface DeviceDelegationTerms {
  /** The Ogmara contract (`klv1…`): binds the proof to one network. */
  contract: string;
  /** The wallet (`klv1…`) that will send the transaction. */
  wallet: string;
  /** Default {@link DEVICE_PERMISSIONS_ALL}. */
  permissions?: number;
  /** Unix seconds; default 0 = never. Nodes link no device whose delegation expires. */
  expiresAt?: number;
}

/** A device's signed agreement: the arguments `delegateDevice` needs from it. */
export interface DeviceDelegationProof {
  /** Lowercase hex, 64 characters. */
  devicePubkeyHex: string;
  /** Unix seconds. */
  signedAt: number;
  /** Lowercase hex, 128 characters. */
  signatureHex: string;
}

const toHex = (b: Uint8Array): string => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const fromHex = (h: string): Uint8Array => Uint8Array.from(h.match(/../g) ?? [], (x) => parseInt(x, 16));

function u64(n: number, name: string): Uint8Array {
  if (!Number.isSafeInteger(n) || n < 0) throw new Error(`${name} must be a non-negative integer`);
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(n));
  return out;
}

/** The exact bytes the device signs (the contract's `delegation_message`). */
export function buildDeviceDelegationMessage(
  terms: DeviceDelegationTerms, devicePubkeyHex: string, signedAt: number,
): Uint8Array {
  if (!/^[0-9a-f]{64}$/.test(devicePubkeyHex)) throw new Error('device key must be 64 lowercase hex characters');
  const permissions = terms.permissions ?? DEVICE_PERMISSIONS_ALL;
  if (!Number.isInteger(permissions) || permissions < 1 || permissions > DEVICE_PERMISSIONS_ALL) {
    throw new Error('permissions must be 1 to 7');
  }
  const parts = [
    new TextEncoder().encode(DOMAIN), addressToPubkey(terms.contract), addressToPubkey(terms.wallet),
    fromHex(devicePubkeyHex), Uint8Array.of(permissions), u64(terms.expiresAt ?? 0, 'expiresAt'), u64(signedAt, 'signedAt'),
  ];
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

/**
 * Sign with the DEVICE's key that it wants to be linked to `terms.wallet`.
 * Good for {@link DEVICE_PROOF_MAX_AGE_SECS} from `signedAt` (default: now).
 */
export async function signDeviceDelegation(
  device: WalletSigner, terms: DeviceDelegationTerms, signedAt = Math.floor(Date.now() / 1000),
): Promise<DeviceDelegationProof> {
  const devicePubkeyHex = device.publicKeyHex.toLowerCase();
  const message = buildDeviceDelegationMessage(terms, devicePubkeyHex, signedAt);
  return { devicePubkeyHex, signedAt, signatureHex: toHex(await device.signRawHash(message)) };
}

/** Whether the contract would take `proof` for these terms right now. */
export async function verifyDeviceDelegation(
  proof: DeviceDelegationProof, terms: DeviceDelegationTerms, nowSecs = Math.floor(Date.now() / 1000),
): Promise<'ok' | 'expired' | 'invalid'> {
  try {
    const message = buildDeviceDelegationMessage(terms, proof.devicePubkeyHex, proof.signedAt);
    if (!/^[0-9a-f]{128}$/.test(proof.signatureHex)) return 'invalid';
    if (!(await ed.verifyAsync(fromHex(proof.signatureHex), message, fromHex(proof.devicePubkeyHex)))) return 'invalid';
  } catch {
    return 'invalid';
  }
  const inTime = proof.signedAt <= nowSecs + DEVICE_PROOF_MAX_AHEAD_SECS && nowSecs <= proof.signedAt + DEVICE_PROOF_MAX_AGE_SECS;
  return inTime ? 'ok' : 'expired';
}

/** The proof as text a person can copy from the device to the wallet's app. Not a secret: it only works for that wallet. */
export function encodeDeviceLinkCode(proof: DeviceDelegationProof): string {
  return `ogmara-link.v1.${proof.devicePubkeyHex}.${proof.signedAt}.${proof.signatureHex}`;
}

/** Read a link code, or `null`. Check it with {@link verifyDeviceDelegation}. */
export function decodeDeviceLinkCode(code: string): DeviceDelegationProof | null {
  const m = CODE_RE.exec(code.trim());
  return m ? { devicePubkeyHex: m[1]!, signedAt: Number(m[2]), signatureHex: m[3]! } : null;
}
