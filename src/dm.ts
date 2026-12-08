/**
 * Direct Message E2E encryption (P1, protocol §8.2). A DM conversation is a
 * **two-member group**: a random 32-byte `conv_key` per epoch, delivered to each
 * participant device via `ChannelKeyEnvelope` (0x61, ECIES-wrapped, §8.1), and used
 * to XChaCha20-Poly1305-encrypt each message's content. Mirrors sdk-rust `dm.rs`.
 *
 * The node relays/stores opaque ciphertext + wrapped keys it cannot decrypt.
 */
import { encode, decode } from '@msgpack/msgpack';
import {
  aeadEncrypt,
  aeadDecrypt,
  wrapKey,
  unwrapKey,
  wrapKeyV2,
  unwrapKeyV2,
  KEY_LEN,
  WRAP_ALG_XWING,
  type WrappedKey,
  type WrappedKeyV2,
} from './crypto';
import { isValidXwingPublicKey } from './xwing';
import { pqRequiredAt } from './pqActivation';
import { buildEnvelope, computeConversationId, computeChannelScope, validateButtons } from './envelope';
import { computeKeyCommitment, isValidKeyCommitment } from './channelKeyCommit';
import { MessageType, type ButtonRow } from './types';
import { mediaToWire, mediaFromWire, mediaToWireAttachment, type MediaDescriptor } from './media';
import type { WalletSigner } from './auth';

/** Scope discriminant for a {@link ChannelKeyEnvelopeParams} (matches node `key_scope_kind`). */
export const KeyScopeKind = { DM: 0, Channel: 1 } as const;

function u64be(n: number): Uint8Array {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(n));
  return b;
}

function requireCsprng(): Crypto {
  if (typeof crypto === 'undefined' || typeof crypto.getRandomValues !== 'function') {
    throw new Error('no CSPRNG available');
  }
  return crypto;
}

/**
 * AEAD associated data binding DM content to its conversation + epoch:
 * `conversation_id(32) || epoch_be8` (spec §8.2.2). Identical in sdk-rust.
 */
export function dmContentAad(conversationId: Uint8Array, epoch: number): Uint8Array {
  const aad = new Uint8Array(conversationId.length + 8);
  aad.set(conversationId, 0);
  aad.set(u64be(epoch), conversationId.length);
  return aad;
}

/** Generate a random 32-byte conversation key. Throws if no CSPRNG is available. */
export function randomConvKey(): Uint8Array {
  return requireCsprng().getRandomValues(new Uint8Array(KEY_LEN));
}

/** Decrypted DM body. `replyTo` + `media` ride inside the ciphertext (not leaked to the node). */
export interface DmPlaintext {
  text: string;
  /** 32-byte parent msg_id, if this is a reply. */
  replyTo?: Uint8Array;
  /** Encrypted-media descriptors (P5 / spec 04 §9.2) — per-file keys live here. */
  media?: MediaDescriptor[];
}

/** Encrypted DM content for the `DirectMessage` payload. */
export interface EncryptedDmContent {
  /** XChaCha20-Poly1305 ciphertext (`ct || tag`). */
  content: Uint8Array;
  /** 24-byte AEAD nonce. */
  nonce: Uint8Array;
}

/**
 * Encrypt a DM body under `convKey`. The wire plaintext is
 * `msgpack({ text, reply_to? })`, AEAD-sealed with `aad = conversation_id || epoch`.
 */
export function encryptDmContent(
  convKey: Uint8Array,
  conversationId: Uint8Array,
  epoch: number,
  pt: DmPlaintext,
): EncryptedDmContent {
  const nonce = requireCsprng().getRandomValues(new Uint8Array(24));
  const blob = encode({
    text: pt.text,
    reply_to: pt.replyTo ?? null,
    media: pt.media && pt.media.length ? pt.media.map(mediaToWire) : null,
  });
  const content = aeadEncrypt(convKey, nonce, blob, dmContentAad(conversationId, epoch));
  return { content, nonce };
}

/** Decrypt a DM body produced by {@link encryptDmContent}. Throws on auth failure. */
export function decryptDmContent(
  convKey: Uint8Array,
  conversationId: Uint8Array,
  epoch: number,
  content: Uint8Array,
  nonce: Uint8Array,
): DmPlaintext {
  const blob = aeadDecrypt(convKey, nonce, content, dmContentAad(conversationId, epoch));
  const obj = decode(blob) as {
    text: string;
    reply_to?: Uint8Array | null;
    media?: Array<Record<string, unknown>> | null;
  };
  return {
    text: obj.text,
    replyTo: obj.reply_to ?? undefined,
    media: obj.media && obj.media.length ? obj.media.map(mediaFromWire) : undefined,
  };
}

/** Wrap a `conv_key` to a recipient device enc pubkey (ECIES). DM salt = conversation_id. */
export function wrapConvKey(
  convKey: Uint8Array,
  recipientEncPub: Uint8Array,
  conversationId: Uint8Array,
): WrappedKey {
  return wrapKey(convKey, recipientEncPub, conversationId);
}

/** Unwrap a `conv_key` with this device's enc privkey. DM salt = conversation_id. */
export function unwrapConvKey(
  wrapped: WrappedKey,
  deviceEncPriv: Uint8Array,
  conversationId: Uint8Array,
): Uint8Array {
  return unwrapKey(wrapped, deviceEncPriv, conversationId);
}

/** A recipient device for {@link wrapKeyForDevice}. */
export interface WrapRecipient {
  /** The device's X25519 `enc_pub` (32 bytes): the classic (v1) wrap target. */
  encPub: Uint8Array;
  /**
   * The device's X-Wing `kem_pub` (1216 bytes) — ONLY one verified with
   * `verifyEncKeyKem` (status `bound`). When present the wrap is v2.
   */
  kemPub?: Uint8Array;
}

/** Where a wrap goes (bound into a v2 wrap key; v1 uses `keyScope` only). */
export interface WrapTarget {
  /** 32-byte key scope: `conversation_id` (DM) or `computeChannelScope(id)`. */
  keyScope: Uint8Array;
  /** `KeyScopeKind.DM` (0) or `KeyScopeKind.Channel` (1). */
  scopeKind: number;
  /** The envelope's epoch. */
  epoch: number;
  /** Recipient device id, hex (64 chars). */
  deviceId: string;
}

/**
 * Raised by {@link wrapKeyForDevice} when only a classic wrap is possible but
 * `pqRequired` is set (protocol §8.1.6: from activation a device without a
 * verified KEM key receives no new keys — show "device needs update").
 */
export class DeviceNeedsUpdateError extends Error {
  constructor(public readonly deviceId: string) {
    super(`device ${deviceId} has no verified KEM key (needs update)`);
    this.name = 'DeviceNeedsUpdateError';
  }
}

/**
 * Raised by {@link wrapKeyForDevice} when the recipient's `kemPub` cannot be
 * encapsulated to (fails the ML-KEM modulus check or has a low-order X25519
 * half). Treat the device like one that needs an update: skip it, never retry
 * and never fall back to a classic wrap.
 */
export class InvalidKemKeyError extends Error {
  constructor(public readonly deviceId: string) {
    super(`device ${deviceId} has an invalid KEM key`);
    this.name = 'InvalidKemKeyError';
  }
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

function deviceIdBytes(deviceIdHex: string): Uint8Array {
  if (!/^[0-9a-fA-F]{64}$/.test(deviceIdHex)) throw new Error('device id must be 64 hex chars');
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = parseInt(deviceIdHex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/**
 * Wrap `key` for one device (sdk-js 0.74.0, protocol §8.1): hybrid v2 when the
 * recipient has a verified `kemPub`, classic v1 otherwise — unless
 * `pqRequired` (from `PQ_KEM_ACTIVATION_MS`, or a channel whose epoch is
 * hybrid-only), which throws {@link DeviceNeedsUpdateError} instead of
 * wrapping classic. A v2 wrap binds the epoch, scope kind and target device
 * into the wrap key.
 */
export function wrapKeyForDevice(
  key: Uint8Array,
  recipient: WrapRecipient,
  target: WrapTarget,
  opts: { pqRequired: boolean },
): WrappedKey | WrappedKeyV2 {
  if (recipient.kemPub) {
    const binding = {
      keyScope: target.keyScope,
      scopeKind: target.scopeKind,
      epoch: target.epoch,
      deviceId: deviceIdBytes(target.deviceId),
    };
    if (!isValidXwingPublicKey(recipient.kemPub)) throw new InvalidKemKeyError(target.deviceId);
    return wrapKeyV2(key, recipient.kemPub, binding);
  }
  if (opts.pqRequired) throw new DeviceNeedsUpdateError(target.deviceId);
  return wrapKey(key, recipient.encPub, target.keyScope);
}

/** This device's unwrap secrets. */
export interface DeviceUnwrapKeys {
  /** X25519 `enc_pub` secret (classic wraps). */
  encPriv: Uint8Array;
  /** X-Wing seed (hybrid wraps); absent on a device without a KEM key. */
  kemSeed?: Uint8Array;
}

/**
 * Unwrap one wrap addressed to this device, dispatching on `wrapAlg` (absent
 * = classic v1, 1 = X-Wing v2). Throws on any failure, on an unknown
 * `wrapAlg`, and on a v2 wrap when this device has no `kemSeed`. **Never falls
 * back** from one algorithm to the other (protocol §8.1).
 */
export function unwrapKeyForDevice(
  wrap: { ephPub: Uint8Array; nonce: Uint8Array; wrapped: Uint8Array; wrapAlg?: number | null; kemCt?: Uint8Array | null },
  keys: DeviceUnwrapKeys,
  target: WrapTarget,
): Uint8Array {
  if (wrap.wrapAlg === undefined || wrap.wrapAlg === null) {
    if (wrap.kemCt) throw new Error('kem_ct without wrap_alg');
    return unwrapKey({ ephPub: wrap.ephPub, nonce: wrap.nonce, wrapped: wrap.wrapped }, keys.encPriv, target.keyScope);
  }
  if (wrap.wrapAlg !== WRAP_ALG_XWING) throw new Error(`unsupported wrap_alg ${wrap.wrapAlg}`);
  if (!wrap.kemCt) throw new Error('wrap_alg 1 without kem_ct');
  if (!keys.kemSeed) throw new Error('hybrid wrap but this device has no KEM key');
  return unwrapKeyV2({ kemCt: wrap.kemCt, nonce: wrap.nonce, wrapped: wrap.wrapped }, keys.kemSeed, {
    keyScope: target.keyScope,
    scopeKind: target.scopeKind,
    epoch: target.epoch,
    deviceId: deviceIdBytes(target.deviceId),
  });
}

function isWrapV2(w: WrappedKey | WrappedKeyV2): w is WrappedKeyV2 {
  return (w as WrappedKeyV2).kemCt !== undefined;
}

/** Fields shared by both scopes of {@link ChannelKeyEnvelopeParams}. */
interface KeyEnvelopeParamsBase {
  /** 32-byte key scope — `conversation_id` for DMs, `computeChannelScope(id)` for channels. */
  keyScope: Uint8Array;
  /** Epoch this key belongs to. */
  epoch: number;
  /** Recipient wallet (`klv1…`) this key is wrapped for. */
  target: string;
  /** Recipient device id — hex of the device Ed25519 signing pubkey. */
  deviceId: string;
  /**
   * The wrapped key: classic from {@link wrapConvKey}, or either kind from
   * {@link wrapKeyForDevice} (a v2 wrap MUST have been made for exactly this
   * envelope's scope, epoch and device).
   */
  wrapped: WrappedKey | WrappedKeyV2;
}

/**
 * The PQ gate input every key-envelope builder REQUIRES (sdk-js 0.74.0), so a
 * caller that does not decide it fails to compile instead of at runtime:
 *
 * - `network`: this client's CONFIGURED Klever network ("testnet" /
 *   "mainnet") — never the `network` a node reports in `/health` (a hostile
 *   mainnet node could otherwise claim "testnet" and harvest classic wraps).
 *   The gate is then {@link pqRequiredAt}(network, now); unknown = on.
 * - `pqRequired`: decide it explicitly; overrides `network`.
 *
 * With the gate on, a device without a verified KEM key gets no wrap
 * ({@link DeviceNeedsUpdateError}). A plain-JS caller that passes neither gets
 * the gate ON (fail closed). NEVER pass `await client.getNetwork()` here: that
 * value comes from the node's `/health` (set `ClientConfig.expectedNetwork`
 * and pass the same configured value).
 *
 * A DM `keyTs` later than this device's clock is refused (as the node refuses
 * `key_ts > envelope timestamp`): show it and retry later, never in a loop.
 */
export type PqGate = { network: string; pqRequired?: boolean } | { network?: string; pqRequired: boolean };

/** DM scope (`scopeKind: KeyScopeKind.DM`): no commitment. */
export interface DmKeyEnvelopeParams extends KeyEnvelopeParamsBase {
  scopeKind: typeof KeyScopeKind.DM;
  /** The other participant (for the node's participant-binding check). */
  peer?: string;
  channelId?: undefined;
  keyCommitment?: undefined;
  /**
   * The `conv_key`'s establishment time (ms), chosen once by its author and the
   * same in every wrap of that key (protocol §8.1, "DM `key_ts`"). REQUIRED
   * (sdk-js 0.74.0+) for every DM wrap, classic or hybrid.
   */
  keyTs: number;
}

/**
 * Channel scope (`scopeKind: KeyScopeKind.Channel`): `keyCommitment` and
 * `keyTs` are REQUIRED (l2-node 0.143.0+ refuses a channel key envelope
 * without them at any non-legacy epoch). Prefer
 * {@link buildChannelEpochKeyEnvelope}, which computes the commitment.
 */
export interface ChannelScopeKeyEnvelopeParams extends KeyEnvelopeParamsBase {
  scopeKind: typeof KeyScopeKind.Channel;
  /** The channel id. */
  channelId: number;
  peer?: undefined;
  /** `computeKeyCommitment(scope, epoch, keyTs, key)` — 32 bytes, non-zero. */
  keyCommitment: Uint8Array;
  /**
   * The per-key constant establishment timestamp (ms) — the first half of the
   * arbitration rank. Every wrap of the same key MUST carry the same value
   * (persist it together with the key), and it must not be later than the
   * envelope's own timestamp.
   */
  keyTs: number;
}

/**
 * Parameters for a per-device {@link buildChannelKeyEnvelope} — a union
 * discriminated on `scopeKind`, so a channel-scope call without
 * `keyCommitment` / `keyTs` fails to type-check.
 */
export type ChannelKeyEnvelopeParams = (DmKeyEnvelopeParams | ChannelScopeKeyEnvelopeParams) & PqGate;

/**
 * Build a signed `ChannelKeyEnvelope` (0x61) delivering one wrapped key to one
 * device. Publish via the generic message endpoint (`POST /api/v1/messages`).
 */
export async function buildChannelKeyEnvelope(
  signer: WalletSigner,
  p: ChannelKeyEnvelopeParams,
): Promise<Uint8Array> {
  const payload: Record<string, unknown> = {
    key_scope: p.keyScope,
    scope_kind: p.scopeKind,
    epoch: p.epoch,
    target: p.target,
    device_id: p.deviceId.toLowerCase(),
    peer: p.peer ?? null,
    channel_id: p.channelId ?? null,
    // A hybrid wrap carries an all-zero `eph_pub` (a pre-0.156 node then
    // refuses it instead of storing a stripped copy; protocol §8.1).
    eph_pub: isWrapV2(p.wrapped) ? new Uint8Array(32) : p.wrapped.ephPub,
    nonce: p.wrapped.nonce,
    wrapped: p.wrapped.wrapped,
  };
  const keyTsOk = (ts: number | undefined): ts is number => ts !== undefined && Number.isSafeInteger(ts) && ts > 0;
  if (p.scopeKind === KeyScopeKind.Channel) {
    // STRICT policy (l2-node 0.143.0): a commitment-less channel envelope is
    // only accepted at a legacy epoch; never build one. Validated here with
    // the node's own rules so a bad value fails before signing.
    if (!isValidKeyCommitment(p.keyCommitment)) {
      throw new Error('channel key envelope requires a 32-byte non-zero keyCommitment');
    }
    if (p.keyTs === undefined || !Number.isSafeInteger(p.keyTs) || p.keyTs <= 0) {
      throw new Error('channel key envelope requires keyTs (positive safe integer ms)');
    }
    // The node requires key_ts <= envelope.timestamp; buildEnvelope stamps
    // Date.now() after this check, so a future keyTs would be refused.
    if (p.keyTs > Date.now()) throw new Error('keyTs must not be in the future');
    // Appended at the END (msgpack map keys; the node's struct appends them
    // last so array-form pre-0.143 envelopes still decode). `key_ts` is an
    // integer — msgpack encodes a safe integer as uint, never a float.
    payload.key_commitment = p.keyCommitment;
    payload.key_ts = p.keyTs;
  } else {
    if (p.keyCommitment !== undefined) throw new Error('keyCommitment is channel-scope only');
    // Every DM wrap carries its key's constant `key_ts` (protocol §8.1 / §8.2.3):
    // the activation-rotation rule and re-wraps depend on it.
    if (p.keyTs === undefined) throw new Error('a DM key envelope requires keyTs');
    if (!keyTsOk(p.keyTs)) throw new Error('DM keyTs must be a positive safe integer (ms)');
    if (p.keyTs > Date.now()) throw new Error('keyTs must not be in the future');
    payload.key_ts = p.keyTs;
  }
  if (!isWrapV2(p.wrapped) && (p.pqRequired ?? pqRequiredAt(p.network, Date.now()))) {
    // From activation (always on mainnet; on an unknown or unconfigured
    // network) a classic wrap is never built: the device needs an update.
    throw new DeviceNeedsUpdateError(p.deviceId);
  }
  if (isWrapV2(p.wrapped)) {
    // A v2 wrap key binds scope, scope kind, epoch and device: one made for
    // another envelope could never be opened, so refuse to publish it.
    const b = p.wrapped.binding;
    if (!b) throw new Error('hybrid wrap without its binding (make it with wrapKeyForDevice / wrapKeyV2)');
    if (
      (!bytesEqual(b.keyScope, p.keyScope) ||
        b.scopeKind !== p.scopeKind ||
        BigInt(b.epoch) !== BigInt(p.epoch) ||
        !bytesEqual(b.deviceId, deviceIdBytes(p.deviceId)))
    ) {
      throw new Error('hybrid wrap was made for a different scope, epoch or device');
    }
    // After `key_commitment` / `key_ts` (the node's struct order).
    payload.wrap_alg = WRAP_ALG_XWING;
    payload.kem_ct = p.wrapped.kemCt;
  }
  return buildEnvelope(signer, MessageType.ChannelKeyEnvelope, payload);
}

/** The fields of {@link ChannelEpochKeyEnvelopeParams} besides the {@link PqGate}. */
export interface ChannelEpochKeyEnvelopeFields {
  /** The channel id (scope = `computeChannelScope(channelId)`). */
  channelId: number;
  /** Key epoch (>= 1). */
  epoch: number;
  /** The 32-byte channel epoch key. Not retained or modified. */
  key: Uint8Array;
  /** The key's establishment timestamp (ms) — identical for every wrap of this key. */
  keyTs: number;
  /** Recipient wallet (`klv1…`). */
  target: string;
  /** Recipient device id (hex of the device Ed25519 signing pubkey). */
  deviceId: string;
  /** Recipient device's X25519 enc pubkey (32 bytes). */
  encPub: Uint8Array;
  /**
   * Recipient device's X-Wing `kem_pub` (1216 bytes), verified with
   * `verifyEncKeyKem` — when given, the wrap is hybrid v2 (sdk-js 0.74.0).
   */
  kemPub?: Uint8Array;
}

/** Parameters for {@link buildChannelEpochKeyEnvelope}: the fields plus the required {@link PqGate}. */
export type ChannelEpochKeyEnvelopeParams = ChannelEpochKeyEnvelopeFields & PqGate;

/**
 * Build a signed channel-scope `ChannelKeyEnvelope` (0x61) for one device,
 * wrapping `key` hybrid (v2) to `kemPub` when given, else classic to `encPub`
 * (salt = channel scope) — classic only while the {@link PqGate} is off,
 * otherwise {@link DeviceNeedsUpdateError} — and computing the key
 * commitment internally, so the commitment can never disagree with the key.
 * Publish with `OgmaraClient.publishChannelKeyEnvelope`.
 */
export async function buildChannelEpochKeyEnvelope(
  signer: WalletSigner,
  p: ChannelEpochKeyEnvelopeParams,
): Promise<Uint8Array> {
  if (!Number.isSafeInteger(p.epoch) || p.epoch < 1) throw new Error('channel key epoch must be >= 1');
  if (!(p.key instanceof Uint8Array) || p.key.length !== KEY_LEN) throw new Error('channel key must be 32 bytes');
  // Defence in depth (audit r45 B1): an all-zero key is never a real key —
  // it is what a wiped buffer looks like. Never publish it.
  if (p.key.every((b) => b === 0)) throw new Error('refusing to wrap an all-zero channel key');
  if (!(p.encPub instanceof Uint8Array) || p.encPub.length !== 32) throw new Error('encPub must be 32 bytes');
  const scope = computeChannelScope(p.channelId);
  const pqRequired = p.pqRequired ?? pqRequiredAt(p.network, Date.now());
  return buildChannelKeyEnvelope(signer, {
    pqRequired,
    keyScope: scope,
    scopeKind: KeyScopeKind.Channel,
    epoch: p.epoch,
    target: p.target,
    deviceId: p.deviceId,
    channelId: p.channelId,
    wrapped: wrapKeyForDevice(
      p.key,
      { encPub: p.encPub, kemPub: p.kemPub },
      { keyScope: scope, scopeKind: KeyScopeKind.Channel, epoch: p.epoch, deviceId: p.deviceId },
      { pqRequired },
    ),
    keyCommitment: computeKeyCommitment(scope, p.epoch, p.keyTs, p.key),
    keyTs: p.keyTs,
  });
}

/** Parameters for {@link buildEncryptedDirectMessage}. */
export interface EncryptedDmParams {
  recipient: string;
  /** The conversation key for `epoch` (established + cached by the caller). */
  convKey: Uint8Array;
  epoch: number;
  text: string;
  /** Hex msg_id of the parent message — encrypted inside the body, not leaked. */
  replyTo?: string;
  /**
   * Encrypted-media descriptors (P5). Each file must already be encrypted +
   * uploaded ({@link encryptFile} → `uploadMedia(..., { encrypted: true })`); the
   * per-file keys ride inside the ciphertext and a stripped `{ cid, size }` goes
   * on the wire (spec 04 §9).
   */
  media?: MediaDescriptor[];
}

/**
 * Build a signed, encrypted `DirectMessage` (0x05). `reply_to` rides inside the
 * ciphertext (spec §8.2.2); the plaintext payload field is left null so the node
 * learns nothing beyond conversation + timing.
 */
export async function buildEncryptedDirectMessage(
  signer: WalletSigner,
  p: EncryptedDmParams,
): Promise<Uint8Array> {
  const senderWallet = signer.walletAddress ?? signer.address;
  const conversationId = computeConversationId(senderWallet, p.recipient);
  const replyToBytes = p.replyTo ? hexToBytes32(p.replyTo) : undefined;
  const { content, nonce } = encryptDmContent(p.convKey, conversationId, p.epoch, {
    text: p.text,
    replyTo: replyToBytes,
    media: p.media,
  });
  const payload = {
    recipient: p.recipient,
    conversation_id: conversationId,
    content,
    nonce,
    key_epoch: p.epoch,
    reply_to: null,
    // Stripped on-wire attachments (spec 04 §9.3) — node lifecycle only; the real
    // descriptors (mime/filename/keys) live encrypted inside `content`.
    attachments: (p.media ?? []).map(mediaToWireAttachment),
  };
  return buildEnvelope(signer, MessageType.DirectMessage, payload);
}

/** Parameters for {@link buildEncryptedDmEdit}. */
export interface EncryptedDmEditParams {
  recipient: string;
  /** Hex msg_id (32-byte) of the original DM being edited. */
  msgId: string;
  /** The conversation key for `epoch` (same key the original body uses). */
  convKey: Uint8Array;
  epoch: number;
  /** The new plaintext content. */
  content: string;
}

/**
 * Build a signed, encrypted `DirectMessageEdit` (0x06). The new content is sealed
 * under `conv_key` exactly like a DM body (`aad = conversation_id || epoch`) and
 * carried in `enc_content`/`enc_nonce`; the node projects it onto the original DM
 * so the edited message decrypts identically to a never-edited one. The legacy
 * plaintext `content` String is sent empty — DM edits never leak content to the node.
 */
export async function buildEncryptedDmEdit(
  signer: WalletSigner,
  p: EncryptedDmEditParams,
): Promise<Uint8Array> {
  if (p.epoch < 1) throw new Error('DM edit requires key_epoch >= 1 (epoch 0 is legacy plaintext)');
  const senderWallet = signer.walletAddress ?? signer.address;
  const conversationId = computeConversationId(senderWallet, p.recipient);
  const { content, nonce } = encryptDmContent(p.convKey, conversationId, p.epoch, {
    text: p.content,
  });
  const payload = {
    target_id: hexToBytes32(p.msgId),
    recipient: p.recipient, // lets the node route the edit to the recipient's DM topic
    channel_id: null,
    content: '', // unused plaintext placeholder for DM edits
    edited_at: Date.now(),
    enc_content: content,
    enc_nonce: nonce,
    key_epoch: p.epoch,
  };
  return buildEnvelope(signer, MessageType.DirectMessageEdit, payload);
}

function hexToBytes32(h: string): Uint8Array {
  const clean = h.toLowerCase();
  if (clean.length !== 64 || !/^[0-9a-f]+$/.test(clean)) throw new Error('reply_to must be 32-byte hex');
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

const CHANNEL_CONTENT_RATING: Record<string, number> = {
  general: 0, teen: 1, mature: 2, explicit: 3,
};

/** Parameters for {@link buildEncryptedChannelMessage}. */
export interface EncryptedChannelMessageParams {
  channelId: number;
  /** The channel epoch key (established + cached by the caller). */
  convKey: Uint8Array;
  epoch: number;
  text: string;
  /** Hex msg_id of the parent — stays PLAINTEXT (the node's thread index needs it). */
  replyTo?: string;
  /** Mentioned addresses — stay PLAINTEXT (the node generates notifications). */
  mentions?: string[];
  contentRating?: 'general' | 'teen' | 'mature' | 'explicit';
  /**
   * Encrypted-media descriptors (P5 / spec 04 §9). Each file is encrypted with its
   * own key BEFORE upload ({@link encryptFile} → `uploadMedia(..., { encrypted: true })`);
   * the keys ride inside `enc_content` and only a stripped `{ cid, size }` reaches the
   * wire. Used for BOTH private and public encrypted channels — public media is
   * encrypted too (anti-bulk-readout; spec 04 §9). Preferred over `attachments`.
   */
  media?: MediaDescriptor[];
  /**
   * Legacy PLAINTEXT attachment metadata (IPFS CID, mime, size) — retained for
   * callers that intentionally attach unencrypted media to an encrypted channel.
   * New code should use {@link media} so the file bytes are encrypted too.
   */
  attachments?: Array<{
    cid: string;
    mime_type: string;
    size_bytes: number;
    filename?: string;
    thumbnail_cid?: string;
  }>;
  /**
   * <= `BUTTON_LIMITS.MAX_ROWS`. Validated locally before signing (protocol
   * §3.3). Stays PLAINTEXT even though `text` is encrypted — same treatment
   * as `mentions`/`reply_to` above — so do not put secrets in a button
   * `label`/`command`; anyone who can see this envelope's metadata sees them.
   */
  buttons?: ButtonRow[];
  /** Set by a caller building an encrypted button press. See `ChatMessageData.viaButton`. */
  viaButton?: boolean;
}

/**
 * Build a signed, encrypted `ChatMessage` (0x01) for a private channel. Only the
 * TEXT is sealed — under the channel epoch key with `aad = channel_scope || epoch`
 * (same scheme as a DM body) — and carried in `enc_content`/`enc_nonce`/`key_epoch`;
 * the plaintext `content` is empty. Per spec §3.3 `mentions`/`reply_to`/
 * `content_rating` stay plaintext so the node keeps doing notifications, threading,
 * and rating filters.
 */
export async function buildEncryptedChannelMessage(
  signer: WalletSigner,
  p: EncryptedChannelMessageParams,
): Promise<Uint8Array> {
  if (p.epoch < 1) throw new Error('channel message requires key_epoch >= 1');
  if (p.buttons) validateButtons(p.buttons);
  const scope = computeChannelScope(p.channelId);
  const { content, nonce } = encryptDmContent(p.convKey, scope, p.epoch, {
    text: p.text,
    media: p.media,
  });
  // Wire attachments: stripped entries for encrypted media (spec 04 §9.3) plus any
  // intentionally-plaintext legacy attachments. Encrypted-media keys/mime/filename
  // are NOT here — they ride inside enc_content.
  const wireAttachments = [
    ...(p.media ?? []).map(mediaToWireAttachment).map((a) => ({
      cid: a.cid,
      mime_type: a.mime_type,
      size_bytes: a.size_bytes,
      filename: null,
      thumbnail_cid: null,
    })),
    ...(p.attachments ?? []).map((a) => ({
      cid: a.cid,
      mime_type: a.mime_type,
      size_bytes: a.size_bytes,
      filename: a.filename ?? null,
      thumbnail_cid: a.thumbnail_cid ?? null,
    })),
  ];
  const payload = {
    channel_id: p.channelId,
    content: '', // text rides in enc_content
    content_rating: CHANNEL_CONTENT_RATING[p.contentRating ?? 'general'] ?? 0,
    reply_to: p.replyTo ? hexToBytes32(p.replyTo) : null,
    mentions: p.mentions ?? [],
    attachments: wireAttachments,
    enc_content: content,
    enc_nonce: nonce,
    key_epoch: p.epoch,
    // Field-for-field the same shape `envelope.ts`'s `serializeButtonRow`
    // produces (inlined here rather than imported, matching how
    // `wireAttachments` above inlines rather than calling the sibling
    // `serializeAttachment` helper).
    buttons: (p.buttons ?? []).map((row) => ({
      buttons: row.buttons.map((b) => ({ label: b.label, command: b.command })),
    })),
    via_button: p.viaButton ?? false,
  };
  return buildEnvelope(signer, MessageType.ChatMessage, payload);
}

/** Parameters for {@link buildEncryptedChannelEdit}. */
export interface EncryptedChannelEditParams {
  channelId: number;
  /** Hex msg_id (32-byte) of the original channel message being edited. */
  msgId: string;
  /** The channel epoch key for `epoch` (same key the original body uses). */
  convKey: Uint8Array;
  epoch: number;
  /** The new plaintext text. */
  text: string;
  /**
   * Encrypted-media descriptors to carry forward. `enc_content` is REPLACED
   * WHOLESALE by the node's projection (protocol §3.7), and a file's
   * decryption key/real mime/filename live ONLY inside the ciphertext
   * (`buildEncryptedChannelMessage`'s doc comment) — the plaintext
   * `attachments` stub the node preserves has none of that. So editing an
   * encrypted message's TEXT while silently omitting media that message
   * already carries would permanently strand those files: still listed,
   * never again decryptable, by anyone, including the author. Pass the SAME
   * descriptors the original message carries (already in hand from
   * decrypting it) to keep them readable; pass new ones if the edit also
   * changes the attached media.
   */
  media?: MediaDescriptor[];
  /**
   * `undefined` = leave the button row unchanged; `[]` = clear it; a
   * non-empty array = replace it wholesale — THIS is the in-place-menu-edit
   * mechanism a bot uses to swap a card's button row on press (spec §3.7).
   */
  buttons?: ButtonRow[];
}

/**
 * Build a signed, encrypted `ChatEdit` (0x02) against an already-encrypted
 * channel message (l2-node 0.133.0+). The new text is sealed under
 * `convKey` exactly like the channel message body (`aad = channel_scope ||
 * epoch`) and carried in `enc_content`/`enc_nonce`; the node projects it
 * onto the original message so the edited message decrypts identically to
 * a never-edited one. The legacy plaintext `content` string is sent empty
 * — `validate_chat_edit`'s encrypted branch (l2-node) requires it.
 *
 * The node cross-checks this edit's encrypted-or-plaintext shape against
 * the ORIGINAL message's own shape and rejects a mismatch outright — do
 * not call this against a message that was sent PLAINTEXT (use
 * {@link buildChatEdit} for that instead); there is no way to flip a
 * message's encryption status via an edit.
 */
export async function buildEncryptedChannelEdit(
  signer: WalletSigner,
  p: EncryptedChannelEditParams,
): Promise<Uint8Array> {
  if (p.epoch < 1) throw new Error('channel edit requires key_epoch >= 1 (epoch 0 is legacy plaintext)');
  if (p.buttons !== undefined) validateButtons(p.buttons);
  const scope = computeChannelScope(p.channelId);
  const { content, nonce } = encryptDmContent(p.convKey, scope, p.epoch, {
    text: p.text,
    media: p.media,
  });
  const payload: Record<string, unknown> = {
    target_id: hexToBytes32(p.msgId),
    channel_id: p.channelId,
    content: '', // text rides in enc_content
    edited_at: Date.now(),
    enc_content: content,
    enc_nonce: nonce,
    key_epoch: p.epoch,
  };
  // `undefined` (key omitted) means UNCHANGED on the node (EditPayload.buttons
  // is `Option<Vec<ButtonRow>>`); `[]` explicitly CLEARS the row; a non-empty
  // array REPLACES it wholesale — mirrors `chatEditPayload`'s plaintext
  // sibling in envelope.ts. Do not collapse these into `?? []`.
  if (p.buttons !== undefined) {
    payload.buttons = p.buttons.map((row) => ({
      buttons: row.buttons.map((b) => ({ label: b.label, command: b.command })),
    }));
  }
  return buildEnvelope(signer, MessageType.ChatEdit, payload);
}
