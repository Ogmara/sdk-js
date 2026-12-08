/**
 * Key vault v2 (protocol §2.5.1, sdk-js 0.74.0): the keyring sealed under a
 * random 32-byte **vault root key (VRK)**, which is itself sealed in up to 16
 * **slots** — one per unlocking path. Any one slot opens the vault, so the
 * vault survives the loss of any other path, including a change of the
 * wallet's signature scheme (Klever #239).
 *
 *   header          = msgpack({ v: 2, slots: [{ kind, id, nonce, wrapped_vrk }] })
 *   wrapped_vrk     = XChaCha20-Poly1305(KEK, nonce, VRK,
 *                       aad = "ogmara-vault-slot-v2" ‖ kind ‖ id)            // 48 bytes
 *   body_key        = HKDF-SHA256(VRK, salt = "", info = "ogmara-keyvault-v2-body")
 *   encrypted_vault = XChaCha20-Poly1305(body_key, nonce, msgpack(keyring),
 *                       aad = "ogmara-keyvault-v2" ‖ Keccak-256(header))
 *
 * Slot kinds: 1 SIG_ED25519 (KEK from the SAME `signMessage("ogmara-keyvault-v1")`
 * signature that derives the v1 backup key — one wallet prompt opens both),
 * 2 RECOVERY_CODE (KEK from a 160-bit code shown once to the user), 3 / 4
 * reserved. Unknown and reserved slots are kept verbatim on every re-seal and
 * never used to open.
 *
 * This module is the cryptography and the wire format only. The adopt-first /
 * never-overwrite / first-mint policy (protocol §2.5.1 "When a first VRK may be
 * minted", 05-clients §8.5.1) is the caller's.
 */
import { decode, encode } from '@msgpack/msgpack';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { AEAD_NONCE_LEN, KEY_LEN, aeadDecrypt, aeadEncrypt, hkdfSha256 } from './crypto';
import { normalizeWalletSig } from './encryption';
import { deriveVaultBackupKey, keyringToPlaintext, type VaultKeyring } from './keyVault';

/** `format_version` of a v2 vault record (0x3A). */
export const VAULT_V2_FORMAT_VERSION = 2;
/** Slot kind: the wallet's Ed25519 signature of `"ogmara-keyvault-v1"`. */
export const VAULT_SLOT_SIG_ED25519 = 1;
/** Slot kind: a 160-bit recovery code. */
export const VAULT_SLOT_RECOVERY_CODE = 2;
/** Slot kind RESERVED: the VRK X-Wing-wrapped to a device (device link). */
export const VAULT_SLOT_DEVICE_KEM = 3;
/** Slot kind RESERVED: post-quantum built-in wallets. */
export const VAULT_SLOT_WALLET_SECRET = 4;
/** Most slots a header may carry. */
export const VAULT_V2_MAX_SLOTS = 16;
/** Most bytes of a header (the node's `MAX_KEY_VAULT_V2_HEADER`). */
export const VAULT_V2_MAX_HEADER_BYTES = 64 * 1024;

const enc = new TextEncoder();
const SLOT_AAD_LABEL = enc.encode('ogmara-vault-slot-v2');
const BODY_AAD_LABEL = enc.encode('ogmara-keyvault-v2');
const BODY_KEY_INFO = enc.encode('ogmara-keyvault-v2-body');
const KEK_INFO = enc.encode('ogmara-vault-kek-v2');
const SIG_KEK_SALT = enc.encode('ogmara-keyvault-v2-sig');
const RECOVERY_KEK_SALT = enc.encode('ogmara-keyvault-v2-recovery');
const RECOVERY_CHECKSUM_LABEL = enc.encode('ogmara-recovery-code-v1');
const WRAPPED_VRK_LEN = KEY_LEN + 16;
const SLOT_FIELDS = new Set(['kind', 'id', 'nonce', 'wrapped_vrk']);

/** One slot of a v2 header. */
export interface VaultV2Slot {
  kind: number;
  /** 1..=32 bytes, meaning per kind (SIG: the wallet pubkey; RECOVERY_CODE: 16 random bytes). */
  id: Uint8Array;
  nonce: Uint8Array;
  /** The VRK sealed under this slot's KEK: exactly 48 bytes. */
  wrappedVrk: Uint8Array;
}

/** A v2 header. */
export interface VaultV2Header {
  v: 2;
  slots: VaultV2Slot[];
}

/** A v2 vault ready to publish (`KeyVaultSyncV2`, 0x3A). */
export interface KeyVaultV2SyncData {
  /** The encoded header, carried verbatim (it is bound into the body's AAD). */
  header: Uint8Array;
  nonce: Uint8Array;
  encrypted_vault: Uint8Array;
  format_version: number;
  /** Write time (ms), the node's last-write-wins key. Defaults to now. */
  updated_at?: number;
}

/** `GET /api/v1/key-vault-v2` 200 body. */
export interface KeyVaultV2Response {
  header: number[] | Uint8Array;
  nonce: number[] | Uint8Array;
  encrypted_vault: number[] | Uint8Array;
  format_version: number;
}

function randomBytes(n: number): Uint8Array {
  if (typeof crypto === 'undefined' || typeof crypto.getRandomValues !== 'function') {
    throw new Error('no CSPRNG available');
  }
  return crypto.getRandomValues(new Uint8Array(n));
}

/** Bytes from a typed array or a JSON byte array; null for anything else (a malformed response). */
function asBytes(v: unknown): Uint8Array | null {
  if (v instanceof Uint8Array) return v;
  if (Array.isArray(v) && v.every((x) => Number.isInteger(x) && x >= 0 && x <= 255)) return Uint8Array.from(v as number[]);
  return null;
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

// --- KEKs ------------------------------------------------------------------------------

/** Both vault keys from ONE wallet signature of `"ogmara-keyvault-v1"`. */
export interface VaultKeysFromSig {
  /** The v1 backup key (`deriveVaultBackupKey`). */
  v1Bk: Uint8Array;
  /** The v2 SIG_ED25519 slot KEK. */
  v2SigKek: Uint8Array;
}

/**
 * Derive the v1 backup key AND the v2 SIG slot KEK from the same signature
 * (one wallet prompt opens both vaults). The signature must already be
 * verified against the connected wallet (protocol §2.5, "Signature
 * verification (MUST)").
 */
export function deriveVaultKeksFromSig(walletSig: string | Uint8Array): VaultKeysFromSig {
  const sig = normalizeWalletSig(walletSig);
  try {
    return {
      v1Bk: deriveVaultBackupKey(sig),
      v2SigKek: hkdfSha256(sig, SIG_KEK_SALT, KEK_INFO, KEY_LEN),
    };
  } finally {
    // A string input was decoded into a fresh copy: wipe it. Bytes the caller
    // passed are the caller's.
    if (typeof walletSig === 'string') sig.fill(0);
  }
}

/** The RECOVERY_CODE slot KEK for the 20 code bytes (never the checksum). */
export function recoveryCodeKek(codeBytes: Uint8Array): Uint8Array {
  if (codeBytes.length !== 20) throw new Error('recovery code must be 20 bytes');
  return hkdfSha256(codeBytes, RECOVERY_KEK_SALT, KEK_INFO, KEY_LEN);
}

// --- Recovery code ------------------------------------------------------------------------

const CROCKFORD = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

function bitsToCrockford(bytes: Uint8Array, bitCount: number): string {
  let out = '';
  for (let i = 0; i < bitCount; i += 5) {
    let v = 0;
    for (let b = 0; b < 5; b++) {
      const bit = i + b;
      v = (v << 1) | ((bytes[bit >> 3]! >> (7 - (bit & 7))) & 1);
    }
    out += CROCKFORD[v];
  }
  return out;
}

function crockfordToBits(s: string, bitCount: number): Uint8Array {
  const out = new Uint8Array(Math.ceil(bitCount / 8));
  for (let c = 0; c < s.length; c++) {
    const v = CROCKFORD.indexOf(s[c]!);
    for (let b = 0; b < 5; b++) {
      const bit = c * 5 + b;
      if (bit >= bitCount) break;
      if ((v >> (4 - b)) & 1) out[bit >> 3]! |= 1 << (7 - (bit & 7));
    }
  }
  return out;
}

function recoveryChecksum(codeBytes: Uint8Array): string {
  const digest = sha256(concat(RECOVERY_CHECKSUM_LABEL, codeBytes));
  return bitsToCrockford(digest, 20);
}

/**
 * Display form of a recovery code: 9 groups of 4 Crockford-base32 characters
 * separated by `-` — 8 groups encode the 160 code bits, the 9th a 20-bit
 * checksum (the first 20 bits of SHA-256("ogmara-recovery-code-v1" ‖ code)).
 */
export function formatRecoveryCode(codeBytes: Uint8Array): string {
  if (codeBytes.length !== 20) throw new Error('recovery code must be 20 bytes');
  const all = bitsToCrockford(codeBytes, 160) + recoveryChecksum(codeBytes);
  return all.match(/.{4}/g)!.join('-');
}

/** A fresh recovery code: 160 random bits and its display form. */
export function generateRecoveryCode(): { codeBytes: Uint8Array; display: string } {
  const codeBytes = randomBytes(20);
  return { codeBytes, display: formatRecoveryCode(codeBytes) };
}

/** Result of {@link parseRecoveryCode}. */
export type RecoveryCodeParse =
  | { ok: true; codeBytes: Uint8Array }
  /** Not 36 Crockford characters (after normalisation): show "check the code". */
  | { ok: false; reason: 'format' }
  /** Well-formed but the checksum group does not match: a typo, show "check the code". */
  | { ok: false; reason: 'checksum' };

/**
 * Parse a recovery code as typed: case-insensitive, spaces and hyphens
 * ignored, `O`→`0`, `I`/`L`→`1`. The checksum is verified here, BEFORE any
 * slot is tried, so a typo is reported as a typo — never as a wrong code or
 * an unreadable vault.
 */
export function parseRecoveryCode(input: string): RecoveryCodeParse {
  const s = input
    .toUpperCase()
    .replace(/[\s-]/g, '')
    .replace(/O/g, '0')
    .replace(/[IL]/g, '1');
  if (s.length !== 36 || [...s].some((c) => !CROCKFORD.includes(c))) return { ok: false, reason: 'format' };
  const codeBytes = crockfordToBits(s.slice(0, 32), 160);
  if (recoveryChecksum(codeBytes) !== s.slice(32)) return { ok: false, reason: 'checksum' };
  return { ok: true, codeBytes };
}

// --- Slots ------------------------------------------------------------------------------

/** A fresh random vault root key. */
export function newVaultRootKey(): Uint8Array {
  return randomBytes(KEY_LEN);
}

function slotAad(kind: number, id: Uint8Array): Uint8Array {
  return concat(SLOT_AAD_LABEL, Uint8Array.of(kind), id);
}

function checkSlotShape(kind: number, id: Uint8Array): void {
  if (!Number.isInteger(kind) || kind < 0 || kind > 255) throw new Error('slot kind must be a byte');
  if (id.length < 1 || id.length > 32) throw new Error('slot id must be 1..=32 bytes');
}

/** Seal `vrk` into a new slot under `kek` (fresh nonce). */
export function sealVaultSlot(kek: Uint8Array, kind: number, id: Uint8Array, vrk: Uint8Array): VaultV2Slot {
  checkSlotShape(kind, id);
  if (vrk.length !== KEY_LEN) throw new Error('VRK must be 32 bytes');
  const nonce = randomBytes(AEAD_NONCE_LEN);
  return { kind, id: id.slice(), nonce, wrappedVrk: aeadEncrypt(kek, nonce, vrk, slotAad(kind, id)) };
}

/** Open one slot with `kek`; throws when it does not open. */
export function openVaultSlot(kek: Uint8Array, slot: VaultV2Slot): Uint8Array {
  const vrk = aeadDecrypt(kek, slot.nonce, slot.wrappedVrk, slotAad(slot.kind, slot.id));
  if (vrk.length !== KEY_LEN) throw new Error('slot opened to a wrong-length VRK');
  return vrk;
}

/** The SIG_ED25519 slot for the wallet's 32-byte Ed25519 public key. */
export function sealSigSlot(v2SigKek: Uint8Array, walletPubkey: Uint8Array, vrk: Uint8Array): VaultV2Slot {
  if (walletPubkey.length !== 32) throw new Error('wallet public key must be 32 bytes');
  return sealVaultSlot(v2SigKek, VAULT_SLOT_SIG_ED25519, walletPubkey, vrk);
}

/** A RECOVERY_CODE slot with a fresh random 16-byte id. */
export function sealRecoverySlot(codeBytes: Uint8Array, vrk: Uint8Array): VaultV2Slot {
  const kek = recoveryCodeKek(codeBytes);
  try {
    return sealVaultSlot(kek, VAULT_SLOT_RECOVERY_CODE, randomBytes(16), vrk);
  } finally {
    kek.fill(0);
  }
}

// --- Header ------------------------------------------------------------------------------

/** Encode a header (MessagePack map, named fields, bytes as `bin`). Validates its bounds. */
export function encodeVaultV2Header(header: VaultV2Header): Uint8Array {
  const problem = headerProblem(header.v, header.slots);
  if (problem) throw new Error(`invalid vault v2 header: ${problem}`);
  const bytes = new Uint8Array(
    encode({
      v: 2,
      slots: header.slots.map((s) => ({ kind: s.kind, id: s.id, nonce: s.nonce, wrapped_vrk: s.wrappedVrk })),
    }),
  );
  if (bytes.length > VAULT_V2_MAX_HEADER_BYTES) throw new Error('vault v2 header too large');
  return bytes;
}

function headerProblem(v: unknown, slots: VaultV2Slot[]): string | null {
  if (v !== 2) return `version ${String(v)}`;
  if (slots.length < 1 || slots.length > VAULT_V2_MAX_SLOTS) return `${slots.length} slots`;
  const seen = new Set<string>();
  for (const s of slots) {
    if (!Number.isInteger(s.kind) || s.kind < 0 || s.kind > 255) return 'slot kind';
    if (s.id.length < 1 || s.id.length > 32) return 'slot id length';
    if (s.nonce.length !== AEAD_NONCE_LEN) return 'slot nonce length';
    if (s.wrappedVrk.length !== WRAPPED_VRK_LEN) return 'wrapped_vrk length';
    const k = `${s.kind}:${Array.from(s.id).join(',')}`;
    if (seen.has(k)) return 'duplicate (kind, id)';
    seen.add(k);
  }
  return null;
}

/** Result of {@link decodeVaultV2Header}. */
export type VaultV2HeaderDecode =
  | { ok: true; header: VaultV2Header }
  /** Not parseable, out of bounds, or a newer version: the client is `blocked:needs_update`. */
  | { ok: false; reason: string };

/**
 * Decode a header with the client-side bounds of protocol §2.5.1. Anything
 * outside them — including `v > 2` — is `needs_update`: never treat it as
 * `unreadable`, never offer Replace.
 */
export function decodeVaultV2Header(bytes: Uint8Array): VaultV2HeaderDecode {
  if (bytes.length > VAULT_V2_MAX_HEADER_BYTES) return { ok: false, reason: 'header too large' };
  let raw: unknown;
  try {
    raw = decode(bytes);
  } catch {
    return { ok: false, reason: 'header does not parse' };
  }
  if (!raw || typeof raw !== 'object' || Array.isArray(raw) || raw instanceof Uint8Array) {
    return { ok: false, reason: 'header is not a map' };
  }
  const obj = raw as Record<string, unknown>;
  // Unknown fields would be dropped on a re-seal, breaking them for the newer
  // client that wrote them: refuse (needs_update) instead of stripping.
  if (Object.keys(obj).some((k) => k !== 'v' && k !== 'slots')) return { ok: false, reason: 'unknown header field' };
  if (!Array.isArray(obj.slots)) return { ok: false, reason: 'slots is not an array' };
  const slots: VaultV2Slot[] = [];
  for (const s of obj.slots as unknown[]) {
    if (!s || typeof s !== 'object' || Array.isArray(s) || s instanceof Uint8Array) {
      return { ok: false, reason: 'slot is not a map' };
    }
    const slot = s as Record<string, unknown>;
    if (Object.keys(slot).some((k) => !SLOT_FIELDS.has(k))) return { ok: false, reason: 'unknown slot field' };
    if (
      typeof slot.kind !== 'number' ||
      !(slot.id instanceof Uint8Array) ||
      !(slot.nonce instanceof Uint8Array) ||
      !(slot.wrapped_vrk instanceof Uint8Array)
    ) {
      return { ok: false, reason: 'slot field types' };
    }
    slots.push({ kind: slot.kind, id: slot.id, nonce: slot.nonce, wrappedVrk: slot.wrapped_vrk });
  }
  const problem = headerProblem(obj.v, slots);
  if (problem) return { ok: false, reason: problem };
  return { ok: true, header: { v: 2, slots } };
}

// --- Body -------------------------------------------------------------------------------

function bodyKey(vrk: Uint8Array): Uint8Array {
  return hkdfSha256(vrk, new Uint8Array(0), BODY_KEY_INFO, KEY_LEN);
}

function bodyAad(headerBytes: Uint8Array): Uint8Array {
  return concat(BODY_AAD_LABEL, keccak_256(headerBytes));
}

/**
 * Seal a keyring under `vrk` with `header` (encoded here and bound into the
 * body's AAD). Pass EVERY slot of the remote header you re-seal — unknown and
 * reserved kinds included — plus your own changes; a slot is dropped only by
 * the publish that explicitly removes it.
 *
 * For re-seals under the SAME VRK (the one `openKeyVaultV2` returned); a new
 * VRK gets its header from {@link mintVaultV2Header}. `unlock` is how THIS
 * device opens the vault (as for {@link openKeyVaultV2}): sealing throws unless
 * a slot it can use opens to `vrk` and none opens to another VRK.
 */
export function sealKeyVaultV2(
  vrk: Uint8Array,
  header: VaultV2Header,
  keyring: VaultKeyring,
  unlock: VaultV2Unlock,
  updatedAt: number = Date.now(),
): KeyVaultV2SyncData {
  if (vrk.length !== KEY_LEN) throw new Error('VRK must be 32 bytes');
  const headerBytes = encodeVaultV2Header(header);
  if (!slotOpensTo(header, unlock, vrk)) {
    throw new Error('no slot this device can use opens to the VRK being sealed');
  }
  const key = bodyKey(vrk);
  try {
    const nonce = randomBytes(AEAD_NONCE_LEN);
    const encrypted_vault = aeadEncrypt(key, nonce, keyringToPlaintext(keyring), bodyAad(headerBytes));
    return {
      header: headerBytes,
      nonce,
      encrypted_vault,
      format_version: VAULT_V2_FORMAT_VERSION,
      updated_at: Math.trunc(updatedAt),
    };
  } finally {
    key.fill(0);
  }
}

/** Unlocking material for {@link openKeyVaultV2}. */
export interface VaultV2Unlock {
  /** The SIG slot KEK (`deriveVaultKeksFromSig`) and the wallet's 32-byte public key (the slot id). */
  sig?: { kek: Uint8Array; walletPubkey: Uint8Array };
  /** A parsed recovery code's 20 bytes (`parseRecoveryCode`). */
  recoveryCode?: Uint8Array;
}

/** The (slot, KEK) pairs `unlock` can try, SIG first. The caller wipes `recoveryKek`. */
function usableSlots(
  header: VaultV2Header,
  unlock: VaultV2Unlock,
): { attempts: Array<{ kek: Uint8Array; slot: VaultV2Slot }>; recoveryKek: Uint8Array | null } {
  const attempts: Array<{ kek: Uint8Array; slot: VaultV2Slot }> = [];
  for (const slot of header.slots) {
    if (slot.kind === VAULT_SLOT_SIG_ED25519 && unlock.sig && bytesEqual(slot.id, unlock.sig.walletPubkey)) {
      attempts.push({ kek: unlock.sig.kek, slot });
    }
  }
  let recoveryKek: Uint8Array | null = null;
  if (unlock.recoveryCode && unlock.recoveryCode.length === 20) {
    recoveryKek = recoveryCodeKek(unlock.recoveryCode);
    for (const slot of header.slots) {
      if (slot.kind === VAULT_SLOT_RECOVERY_CODE) attempts.push({ kek: recoveryKek, slot });
    }
  }
  return { attempts, recoveryKek };
}

/**
 * At least one slot `unlock` can use opens to `vrk`, and NONE opens to a
 * different VRK (a slot left over from before a new-VRK mint would otherwise
 * be kept as a dead unlocking path, e.g. a recovery code that silently stops
 * working).
 */
function slotOpensTo(header: VaultV2Header, unlock: VaultV2Unlock, vrk: Uint8Array): boolean {
  const { attempts, recoveryKek } = usableSlots(header, unlock);
  let opens = false;
  try {
    for (const a of attempts) {
      let got: Uint8Array;
      try {
        got = openVaultSlot(a.kek, a.slot);
      } catch {
        continue; // not ours (e.g. a recovery slot for another code)
      }
      const same = bytesEqual(got, vrk);
      got.fill(0);
      if (!same) return false;
      opens = true;
    }
    return opens;
  } finally {
    recoveryKek?.fill(0);
  }
}

/**
 * The header for a NEW vault root key (first mint, or a mint after the
 * remote vault became unreadable): only the SIG slot and, optionally, one
 * fresh recovery-code slot — every older slot wraps the old VRK and is dropped
 * (protocol §2.5.1). Throws when `remoteHeader` carries a slot kind other than
 * SIG / RECOVERY_CODE: those belong to another client and a new VRK would
 * strand them — that mint is `blocked:needs_update`.
 */
export function mintVaultV2Header(
  sigSlot: VaultV2Slot,
  recoverySlot: VaultV2Slot | undefined,
  /**
   * The remote header as re-read just before this mint, or `null` only when
   * the node confirmed there is no v2 vault (first mint). Required, so a
   * Replace / code-change mint can't skip the unknown-kind check.
   */
  remoteHeader: VaultV2Header | null,
): VaultV2Header {
  if (sigSlot.kind !== VAULT_SLOT_SIG_ED25519) throw new Error('sigSlot must be a SIG_ED25519 slot');
  if (recoverySlot && recoverySlot.kind !== VAULT_SLOT_RECOVERY_CODE) throw new Error('recoverySlot must be a RECOVERY_CODE slot');
  if (remoteHeader?.slots.some((s) => s.kind !== VAULT_SLOT_SIG_ED25519 && s.kind !== VAULT_SLOT_RECOVERY_CODE)) {
    throw new Error('remote vault has slot kinds this client does not know: a new VRK would strand them (needs update)');
  }
  return { v: 2, slots: recoverySlot ? [sigSlot, recoverySlot] : [sigSlot] };
}

/** Result of {@link openKeyVaultV2}. */
export type VaultV2Open =
  | {
      status: 'opened';
      /** The adopted VRK (keep in memory for the session; zero it when done). */
      vrk: Uint8Array;
      keyring: VaultKeyring;
      /** The decoded header — re-seal with ALL of its slots. */
      header: VaultV2Header;
      /** Which slot kind opened it. */
      openedWith: number;
    }
  /**
   * No slot this device can use opens it (or the body fails): `blocked:unreadable`.
   * Never publish over it. `header` is the decoded remote header — pass it to
   * {@link mintVaultV2Header} for a Replace, never `null`.
   */
  | { status: 'unreadable'; header: VaultV2Header }
  /** Header or format outside this client's bounds: `blocked:needs_update`. Never publish, never offer Replace. */
  | { status: 'needs_update'; reason: string };

/**
 * Open a v2 vault from the node: header bounds first (`needs_update`), then
 * the slots this device can use (SIG, then recovery-code slots), then the
 * body under the VRK the first opening slot yields.
 */
export function openKeyVaultV2(data: KeyVaultV2SyncData | KeyVaultV2Response, unlock: VaultV2Unlock): VaultV2Open {
  if (data.format_version !== VAULT_V2_FORMAT_VERSION) {
    return { status: 'needs_update', reason: `format_version ${data.format_version}` };
  }
  const headerBytes = asBytes(data.header);
  if (!headerBytes) return { status: 'needs_update', reason: 'header is not bytes' };
  const decoded = decodeVaultV2Header(headerBytes);
  if (!decoded.ok) return { status: 'needs_update', reason: decoded.reason };
  const nonce = asBytes(data.nonce);
  const ciphertext = asBytes(data.encrypted_vault);
  if (!nonce || !ciphertext) return { status: 'needs_update', reason: 'payload fields are not bytes' };
  if (nonce.length !== AEAD_NONCE_LEN) return { status: 'needs_update', reason: 'nonce length' };

  // A recovery code that is not 20 bytes opens nothing (never throws).
  const { attempts, recoveryKek } = usableSlots(decoded.header, unlock);
  try {
    // Every usable slot is tried: one stale slot (an older VRK) must not hide
    // a good one, so a body that fails under one slot's VRK moves on.
    for (const a of attempts) {
      let vrk: Uint8Array;
      try {
        vrk = openVaultSlot(a.kek, a.slot);
      } catch {
        continue;
      }
      const key = bodyKey(vrk);
      try {
        let plaintext: Uint8Array;
        try {
          plaintext = aeadDecrypt(key, nonce, ciphertext, bodyAad(headerBytes));
        } catch {
          vrk.fill(0);
          continue;
        }
        // The body authenticated under the VRK, so one of the user's own
        // clients wrote it: anything this client does not understand is a
        // newer format (needs_update), never `unreadable`, and never decoded
        // lossily — a re-seal would drop it.
        const keyring = strictKeyring(plaintext);
        if (!keyring) {
          vrk.fill(0);
          return { status: 'needs_update', reason: 'body format' };
        }
        return { status: 'opened', vrk, keyring, header: decoded.header, openedWith: a.slot.kind };
      } finally {
        key.fill(0);
      }
    }
    return { status: 'unreadable', header: decoded.header };
  } finally {
    recoveryKek?.fill(0);
  }
}

/**
 * Decode a v2 body only if it is exactly `{ conv?, chan? }` of string → 32-byte
 * `bin` maps; null otherwise. No renaming or dropping (v2 bodies are always
 * written by {@link keyringToPlaintext}, which never emits `__proto__`).
 */
function strictKeyring(plaintext: Uint8Array): VaultKeyring | null {
  let raw: unknown;
  try {
    raw = decode(plaintext);
  } catch {
    return null;
  }
  if (!raw || typeof raw !== 'object' || Array.isArray(raw) || raw instanceof Uint8Array) return null;
  const obj = raw as Record<string, unknown>;
  if (Object.keys(obj).some((k) => k !== 'conv' && k !== 'chan')) return null;
  const out: VaultKeyring = { conv: Object.create(null), chan: Object.create(null) };
  for (const part of ['conv', 'chan'] as const) {
    const m = obj[part];
    if (m === undefined) continue;
    if (!m || typeof m !== 'object' || Array.isArray(m) || m instanceof Uint8Array) return null;
    for (const [name, key] of Object.entries(m as Record<string, unknown>)) {
      if (!(key instanceof Uint8Array) || key.length !== KEY_LEN) return null;
      out[part][name] = key;
    }
  }
  return out;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i]! ^ b[i]!;
  return d === 0;
}

/**
 * Union of two decrypted keyrings (e.g. the v1 and v2 vaults, protocol §2.5.1
 * "Read both, merge, write v2"). On an entry name present in both with
 * DIFFERENT bytes the `primary` value is kept and the name is reported in
 * `conflicts`. Channel keys should still be imported through
 * `ChannelKeyring.importFromVault` (once per keyring), which applies the
 * `chan` entry-name rules (alternates, node-served keys); this union is for
 * the raw record (`conv` entries are per author and epoch, so they do not
 * conflict in practice).
 */
export function mergeVaultKeyrings(
  primary: VaultKeyring,
  secondary: VaultKeyring,
): { keyring: VaultKeyring; conflicts: string[] } {
  const conflicts: string[] = [];
  // The result owns copies of every key: a caller wiping either input after
  // the merge must not zero the merged keyring it is about to seal. Built on
  // a null-prototype object so no entry name can touch the prototype.
  const mergeMap = (a: Record<string, Uint8Array>, b: Record<string, Uint8Array>, prefix: string) => {
    const out: Record<string, Uint8Array> = Object.create(null);
    for (const [name, key] of Object.entries(a)) out[name] = key.slice();
    for (const [name, key] of Object.entries(b)) {
      const mine = Object.prototype.hasOwnProperty.call(out, name) ? out[name] : undefined;
      if (mine === undefined) out[name] = key.slice();
      else if (!bytesEqual(mine, key)) conflicts.push(`${prefix}:${name}`);
    }
    return out;
  };
  return {
    keyring: { conv: mergeMap(primary.conv, secondary.conv, 'conv'), chan: mergeMap(primary.chan, secondary.chan, 'chan') },
    conflicts,
  };
}
