/**
 * Envelope builder — constructs signed MessagePack-serialized envelopes
 * for the Ogmara L2 node protocol.
 *
 * The L2 node expects all write endpoints to receive raw MessagePack bytes
 * of a signed Envelope struct. This module handles:
 * 1. Payload serialization (typed payload → MessagePack bytes)
 * 2. msg_id computation (Keccak-256)
 * 3. Ed25519 signing (Ogmara protocol format)
 * 4. Full envelope serialization (MessagePack bytes)
 *
 * Per protocol spec section 3.1.
 */

import { encode } from '@msgpack/msgpack';
import { keccak_256 } from '@noble/hashes/sha3.js';
import type { WalletSigner } from './auth';
import {
  PROTOCOL_VERSION,
  MessageType,
  MSG_TYPE_NAME,
  BOT_LIMITS,
  BUTTON_LIMITS,
  type BotDescriptor,
  type Attachment,
  type ButtonRow,
  type ContentRating,
  type ChatMessageData,
  type NewsPostData,
  type ProfileUpdateData,
  type ReactionPayload,
  type NewsRepostPayload,
  type NewsCommentData,
  type DirectMessageData,
  type ChannelCreateData,
  type ChannelUpdateData,
  type ChannelMuteData,
  type ChannelUnmuteData,
  type ChatEditData,
  type ChatDeleteData,
  type ChatReactionData,
  type DirectMessageEditData,
  type DirectMessageDeleteData,
  type DirectMessageReactionData,
  type NewsEditData,
  type NewsDeleteData,
  type SettingsSyncData,
  type KeyVaultSyncData,
  type ReportData,
  type CounterVoteData,
  type BuildInviteOptions,
  type ChannelJoinOptions,
} from './types';
import {
  MAX_INVITE_ENVELOPE_BYTES,
  MAX_INVITER_GRANT_BYTES,
  MAX_INVITE_TTL_MS,
  assertInviteBytes,
} from './invite';

// `MSG_TYPE_NAME` (numeric msg_type → Rust variant NAME) is derived from the
// `MessageType` enum in `./types` so it can never drift out of sync. See there.

// --- Content rating / visibility numeric mappings ---

const CONTENT_RATING_MAP: Record<ContentRating, number> = {
  general: 0,
  teen: 1,
  mature: 2,
  explicit: 3,
};

const VISIBILITY_PUBLIC = 0;

// --- Hex helpers ---

function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error(`Invalid hex string: ${hex.slice(0, 20)}`);
  }
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    bytes[i / 2] = parseInt(hex.substring(i, i + 2), 16);
  }
  return bytes;
}

// --- Conversation ID ---

/**
 * Compute a deterministic DM conversation ID from two Klever addresses.
 *
 * Sorts the addresses lexicographically and hashes with Keccak-256.
 * Produces identical output to the Rust `compute_conversation_id`.
 */
export function computeConversationId(addrA: string, addrB: string): Uint8Array {
  const [first, second] = addrA <= addrB ? [addrA, addrB] : [addrB, addrA];
  return keccak_256(new TextEncoder().encode(first + second));
}

/**
 * Compute the deterministic 32-byte key scope for an encrypted channel (P2 OECK):
 * `keccak256("ogmara-channel-scope-v1" || channel_id_be8)`. Domain-separated from
 * DM `conversation_id` scopes. Produces identical output to the Rust
 * `compute_channel_scope`.
 */
export function computeChannelScope(channelId: number): Uint8Array {
  const tag = new TextEncoder().encode('ogmara-channel-scope-v1');
  const buf = new Uint8Array(tag.length + 8);
  buf.set(tag, 0);
  new DataView(buf.buffer).setBigUint64(tag.length, BigInt(channelId));
  return keccak_256(buf);
}

// --- Payload serializers ---
// Each returns a plain object matching the Rust struct field names exactly.
// The object is then MessagePack-encoded by buildEnvelope().

/** Extract @klv1... addresses from text content (auto-mention detection). */
function extractMentions(content: string): string[] {
  const matches = content.match(/@(klv1[a-z0-9]{58})/g);
  if (!matches) return [];
  return [...new Set(matches.map((m) => m.slice(1)))];
}

function chatMessagePayload(data: ChatMessageData): Record<string, unknown> {
  // Auto-extract @klv1... mentions from content if not explicitly provided
  const mentions = data.mentions ?? extractMentions(data.content);
  if (data.buttons) validateButtons(data.buttons);
  return {
    channel_id: data.channelId,
    content: data.content,
    content_rating: CONTENT_RATING_MAP[data.contentRating ?? 'general'],
    reply_to: data.replyTo ? hexToBytes(data.replyTo) : null,
    mentions,
    attachments: (data.attachments ?? []).map(serializeAttachment),
    buttons: (data.buttons ?? []).map(serializeButtonRow),
    via_button: data.viaButton ?? false,
  };
}

function newsPostPayload(data: NewsPostData): Record<string, unknown> {
  return {
    title: data.title,
    content: data.content,
    content_rating: CONTENT_RATING_MAP[data.contentRating ?? 'general'],
    tags: data.tags ?? [],
    attachments: (data.attachments ?? []).map(serializeAttachment),
    visibility: VISIBILITY_PUBLIC,
  };
}

function newsCommentPayload(data: NewsCommentData): Record<string, unknown> {
  const mentions = data.mentions ?? extractMentions(data.content);
  return {
    post_id: hexToBytes(data.postId),
    content: data.content,
    reply_to: data.replyTo ? hexToBytes(data.replyTo) : null,
    mentions,
    attachments: (data.attachments ?? []).map(serializeAttachment),
  };
}

/**
 * UTF-8 byte length — what the node actually measures.
 *
 * The node's caps are byte counts (`String::len()` in Rust). A JS `.length` is
 * UTF-16 code units, so `'描'.repeat(128)` is 128 by `.length` but **384 bytes**.
 * Validating with `.length` therefore passed CJK, Cyrillic and emoji
 * descriptions that the node then rejected — undercutting the whole point of a
 * local check for precisely the non-ASCII authors the "not an ASCII allowlist"
 * rule exists to protect. Fixed in 0.57.1.
 */
function utf8Len(s: string): number {
  return new TextEncoder().encode(s).length;
}

/**
 * Mirror of the node's control- and bidi-codepoint rejection.
 *
 * `U+200C` ZWNJ and `U+200D` ZWJ are deliberately PERMITTED despite sitting
 * inside the `U+200B`–`U+200F` block a naive range would sweep up: ZWJ is
 * required for emoji sequences and ZWNJ for correct Persian and Indic
 * orthography, and neither can reorder surrounding text.
 */
const FORBIDDEN_DESCRIPTOR_CHARS =
  /[\u0000-\u001F\u007F-\u009F\u061C\u200B\u200E\u200F\u2028\u2029\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF\uFFF9-\uFFFB]|[\u{E0000}-\u{E007F}]/u;

/**
 * Validate a bot descriptor against the node's caps BEFORE signing.
 *
 * The node rejects the whole envelope on any violation, so catching it here
 * turns an opaque HTTP rejection into a useful local error for the bot author.
 * Deliberately mirrors `l2-node/src/messages/validation.rs`; if the caps ever
 * diverge, the node is authoritative.
 *
 * **Pre-send convenience only, never a security boundary.** The node
 * re-validates everything and is authoritative regardless of what this
 * function decides. It also says nothing about content a *receiving* client
 * should trust — it rejects invisible/reordering codepoints only, never
 * `<`, `>`, `&`, quotes or markdown, so a receiving client must still render
 * every field here as plain text (see each field's own doc comment).
 */
export function validateBotDescriptor(bot: BotDescriptor): void {
  if (bot.handle != null) {
    if (utf8Len(bot.handle) < BOT_LIMITS.MIN_HANDLE || utf8Len(bot.handle) > BOT_LIMITS.MAX_HANDLE) {
      throw new Error(
        `bot handle must be ${BOT_LIMITS.MIN_HANDLE}-${BOT_LIMITS.MAX_HANDLE} characters`,
      );
    }
    if (!/^[A-Za-z0-9_]+$/.test(bot.handle)) {
      throw new Error('bot handle must match ^[A-Za-z0-9_]+$ (ASCII only)');
    }
  }
  if (bot.commands == null) return;
  if (bot.commands.length > BOT_LIMITS.MAX_COMMANDS) {
    throw new Error(`too many bot commands (max ${BOT_LIMITS.MAX_COMMANDS})`);
  }
  for (const cmd of bot.commands) {
    if (!cmd.name || utf8Len(cmd.name) > BOT_LIMITS.MAX_COMMAND_NAME) {
      throw new Error(`bot command name must be 1-${BOT_LIMITS.MAX_COMMAND_NAME} characters`);
    }
    // Lowercase on the wire. Consumers match case-insensitively, but declaring
    // `/Dom` is refused so `/Dom` and `/dom` can never be two commands.
    if (!/^[a-z0-9_]+$/.test(cmd.name)) {
      throw new Error(
        `bot command name "${cmd.name}" must match ^[a-z0-9_]+$ (lowercase, no leading "/")`,
      );
    }
    if (!cmd.description || utf8Len(cmd.description) > BOT_LIMITS.MAX_COMMAND_DESCRIPTION) {
      throw new Error(
        `bot command description must be 1-${BOT_LIMITS.MAX_COMMAND_DESCRIPTION} UTF-8 bytes ` +
          `(non-ASCII text costs more than one byte per character)`,
      );
    }
    if (FORBIDDEN_DESCRIPTOR_CHARS.test(cmd.description)) {
      throw new Error(
        `bot command description contains a control or bidirectional codepoint`,
      );
    }
    if (cmd.args_hint != null) {
      if (utf8Len(cmd.args_hint) > BOT_LIMITS.MAX_ARGS_HINT) {
        throw new Error(
          `bot command args_hint must be at most ${BOT_LIMITS.MAX_ARGS_HINT} UTF-8 bytes`,
        );
      }
      if (FORBIDDEN_DESCRIPTOR_CHARS.test(cmd.args_hint)) {
        throw new Error(`bot command args_hint contains a control or bidirectional codepoint`);
      }
    }
  }
}

/**
 * Validate a message's button rows against the node's caps BEFORE signing.
 *
 * Same "catch it locally rather than let the node reject an opaque HTTP
 * call" rationale as `validateBotDescriptor`. Mirrors
 * `l2-node/src/messages/validation.rs::validate_buttons` — order matters:
 * row count, then per-row count + per-field charset/length within the loop,
 * then the cross-row total (the binding constraint, not `MAX_ROWS *
 * MAX_PER_ROW`) after it, exactly as the node checks it.
 *
 * **Pre-send convenience only, never a security boundary** — same caveat as
 * `validateBotDescriptor`. The node re-validates and is authoritative. This
 * only rejects invisible/reordering codepoints, never `<`, `>`, `&`, quotes
 * or markdown — a *receiving* client must still render `label`/`command` as
 * plain text (see `MessageButton`'s field docs), and must not treat a
 * button's `label` as a trustworthy description of what its `command`
 * actually does.
 */
export function validateButtons(rows: ButtonRow[]): void {
  if (rows.length > BUTTON_LIMITS.MAX_ROWS) {
    throw new Error(`too many button rows (max ${BUTTON_LIMITS.MAX_ROWS})`);
  }
  let total = 0;
  for (const row of rows) {
    if (row.buttons.length === 0) {
      throw new Error('button row must not be empty');
    }
    if (row.buttons.length > BUTTON_LIMITS.MAX_PER_ROW) {
      throw new Error(`too many buttons in a row (max ${BUTTON_LIMITS.MAX_PER_ROW})`);
    }
    for (const button of row.buttons) {
      total += 1;
      if (!button.label || utf8Len(button.label) > BUTTON_LIMITS.MAX_LABEL) {
        throw new Error(`button label must be 1-${BUTTON_LIMITS.MAX_LABEL} UTF-8 bytes`);
      }
      if (FORBIDDEN_DESCRIPTOR_CHARS.test(button.label)) {
        throw new Error('button label contains a control or bidirectional codepoint');
      }
      if (!button.command || utf8Len(button.command) > BUTTON_LIMITS.MAX_COMMAND) {
        throw new Error(`button command must be 1-${BUTTON_LIMITS.MAX_COMMAND} UTF-8 bytes`);
      }
      if (FORBIDDEN_DESCRIPTOR_CHARS.test(button.command)) {
        throw new Error('button command contains a control or bidirectional codepoint');
      }
    }
  }
  if (total > BUTTON_LIMITS.MAX_TOTAL) {
    throw new Error(`too many buttons (max ${BUTTON_LIMITS.MAX_TOTAL})`);
  }
}

function serializeButtonRow(row: ButtonRow): Record<string, unknown> {
  return { buttons: row.buttons.map((b) => ({ label: b.label, command: b.command })) };
}

function botDescriptorPayload(bot: BotDescriptor): Record<string, unknown> {
  validateBotDescriptor(bot);
  return {
    is_bot: bot.is_bot,
    handle: bot.handle ?? null,
    // `null` means "leave the stored list alone"; `[]` clears it. Do not
    // collapse these — `?? null` preserves an explicit empty array.
    commands:
      bot.commands == null
        ? null
        : bot.commands.map((c) => ({
            name: c.name,
            description: c.description,
            args_hint: c.args_hint ?? null,
          })),
  };
}

function profileUpdatePayload(data: ProfileUpdateData): Record<string, unknown> {
  return {
    display_name: data.display_name ?? null,
    avatar_cid: data.avatar_cid ?? null,
    bio: data.bio ?? null,
    // Absent means UNCHANGED on the node, so a plain display-name edit from an
    // ordinary client never clobbers a bot's descriptor.
    bot: data.bot == null ? null : botDescriptorPayload(data.bot),
  };
}

function followPayload(target: string): Record<string, unknown> {
  return { target };
}

function reactionPayload(data: ReactionPayload): Record<string, unknown> {
  return {
    target_id: hexToBytes(data.target_id),
    channel_id: data.channel_id ?? null,
    emoji: data.emoji,
    remove: data.remove,
  };
}

function repostPayload(data: NewsRepostPayload): Record<string, unknown> {
  return {
    original_id: hexToBytes(data.original_id),
    original_author: data.original_author,
    comment: data.comment ?? null,
  };
}

function directMessagePayload(
  data: DirectMessageData,
  signer: WalletSigner,
): Record<string, unknown> {
  const senderAddress = signer.walletAddress ?? signer.address;
  const conversationId = computeConversationId(senderAddress, data.recipient);
  // DEPRECATED plaintext path — DMs are E2E-encrypted (spec §8.2). Use
  // `buildEncryptedDirectMessage` (dm.ts). The 24-byte nonce matches the node's
  // XChaCha20 `[u8;24]` wire format so this stays decodable during the transition.
  if (typeof crypto === 'undefined' || !crypto.getRandomValues) {
    throw new Error('no CSPRNG available for DM nonce');
  }
  const nonce = crypto.getRandomValues(new Uint8Array(24));
  return {
    recipient: data.recipient,
    conversation_id: conversationId,
    content: new TextEncoder().encode(data.content),
    nonce,
    key_epoch: 0,
    reply_to: data.replyTo ? hexToBytes(data.replyTo) : null,
    attachments: (data.attachments ?? []).map(serializeAttachment),
  };
}

function serializeAttachment(a: Attachment): Record<string, unknown> {
  return {
    cid: a.cid,
    mime_type: a.mime_type,
    size_bytes: a.size_bytes,
    filename: a.filename ?? null,
    thumbnail_cid: a.thumbnail_cid ?? null,
  };
}

// --- Channel admin payload serializers ---

function channelCreatePayload(data: ChannelCreateData): Record<string, unknown> {
  return {
    channel_id: data.channelId,
    slug: data.slug,
    channel_type: data.channelType ?? 0,
    display_name: data.displayName ?? null,
    description: data.description ?? null,
    content_rating: 0,
    moderation: {
      admins: [],
      rules: data.rules ?? null,
    },
    // P4: null → node applies type-based defaults (Private always encrypted).
    encryption_enabled: data.encryptionEnabled ?? null,
    history_visibility: data.historyVisibility ?? null,
    // Security fix (l2-node 0.139.0): null for Public/ReadPublic (SC-assigned
    // ids are never derived) or for an advanced caller who set channelId
    // directly without going through createChannel's derivation.
    id_derivation_ts: data.idDerivationTs ?? null,
  };
}

function channelUpdatePayload(data: ChannelUpdateData): Record<string, unknown> {
  return {
    channel_id: data.channelId,
    display_name: data.displayName ?? null,
    description: data.description ?? null,
    content_rating: null,
    moderation: data.rules !== undefined ? { admins: [], rules: data.rules } : null,
    logo_cid: data.logoCid ?? null,
    banner_cid: data.bannerCid ?? null,
    website_url: data.websiteUrl ?? null,
    tags: data.tags ?? null,
    channel_type: data.channelType ?? null,
    threads_enabled: data.threadsEnabled ?? null,
  };
}

function channelMutePayload(data: ChannelMuteData): Record<string, unknown> {
  return {
    channel_id: data.channelId,
    target_user: data.targetUser,
    duration_secs: data.durationSecs ?? 0,
    reason: data.reason ?? null,
  };
}

function channelUnmutePayload(data: ChannelUnmuteData): Record<string, unknown> {
  return {
    channel_id: data.channelId,
    target_user: data.targetUser,
  };
}

function channelJoinPayload(channelId: number, invite?: Uint8Array): Record<string, unknown> {
  // `invite` is OMITTED when absent — never encoded as null. The node's
  // `Option<Vec<u8>>` + `#[serde(default)]` accepts a missing key, and older
  // nodes (which ignore unknown map keys) keep working unchanged.
  const payload: Record<string, unknown> = { channel_id: channelId };
  if (invite !== undefined) payload.invite = invite;
  return payload;
}

function channelLeavePayload(channelId: number): Record<string, unknown> {
  return { channel_id: channelId };
}

function channelDeletePayload(channelId: number): Record<string, unknown> {
  return { channel_id: channelId };
}

interface AddModeratorData {
  channelId: number;
  targetUser: string;
  permissions: {
    can_mute: boolean;
    can_kick: boolean;
    can_ban: boolean;
    can_pin: boolean;
    can_edit_info: boolean;
    can_delete_msgs: boolean;
  };
}

function addModeratorPayload(data: AddModeratorData): Record<string, unknown> {
  return {
    channel_id: data.channelId,
    target_user: data.targetUser,
    permissions: data.permissions,
  };
}

function removeModeratorPayload(channelId: number, targetUser: string): Record<string, unknown> {
  return { channel_id: channelId, target_user: targetUser };
}

function kickPayload(channelId: number, targetUser: string, reason?: string): Record<string, unknown> {
  return { channel_id: channelId, target_user: targetUser, reason: reason ?? null };
}

function banPayload(channelId: number, targetUser: string, reason?: string, durationSecs = 0): Record<string, unknown> {
  return { channel_id: channelId, target_user: targetUser, reason: reason ?? null, duration_secs: durationSecs };
}

function unbanPayload(channelId: number, targetUser: string): Record<string, unknown> {
  return { channel_id: channelId, target_user: targetUser };
}

function pinPayload(channelId: number, msgId: string): Record<string, unknown> {
  return { channel_id: channelId, msg_id: hexToBytes(msgId) };
}

function invitePayload(
  channelId: number,
  targetUser: string,
  anchorNode?: string,
  options?: BuildInviteOptions,
): Record<string, unknown> {
  // `anchor_node` keeps its historical explicit-null encoding. The two
  // l2-node 0.140.0 fields are OMITTED when undefined, never null.
  const payload: Record<string, unknown> = {
    channel_id: channelId,
    target_user: targetUser,
    anchor_node: anchorNode ?? null,
  };
  if (options?.expiresAt !== undefined) payload.expires_at = options.expiresAt;
  if (options?.inviterGrant !== undefined) payload.inviter_grant = options.inviterGrant;
  return payload;
}

// --- Core envelope builder ---

/**
 * Build a signed, MessagePack-serialized envelope ready to send to the L2 node.
 *
 * @param signer - WalletSigner with private key
 * @param msgType - MessageType value (u8)
 * @param payloadObj - Plain JS object matching the Rust payload struct field names
 * @param lamportTs - Lamport clock value (0 if not tracking)
 * @returns MessagePack-serialized envelope bytes
 */
export async function buildEnvelope(
  signer: WalletSigner,
  msgType: number,
  payloadObj: Record<string, unknown>,
  lamportTs = 0,
): Promise<Uint8Array> {
  // 1. Serialize payload to MessagePack
  const payloadBytes = encode(payloadObj);

  // 2. Compute timestamp and msg_id
  const timestamp = Date.now();
  const msgId = await signer.computeMsgId(new Uint8Array(payloadBytes), timestamp);

  // 3. Sign the envelope
  const signature = await signer.signEnvelope(
    PROTOCOL_VERSION,
    msgType,
    msgId,
    timestamp,
    new Uint8Array(payloadBytes),
  );

  // 4. Build the full envelope object with binary fields.
  // msg_type must be the Rust variant NAME string (not the numeric discriminant)
  // because rmp-serde deserializes C-like enums from variant names.
  const msgTypeName = MSG_TYPE_NAME[msgType];
  if (!msgTypeName) throw new Error(`Unknown message type: ${msgType}`);

  const envelope = {
    version: PROTOCOL_VERSION,
    msg_type: msgTypeName,
    msg_id: msgId,
    author: signer.signingAddress,
    timestamp,
    lamport_ts: lamportTs,
    payload: new Uint8Array(payloadBytes),
    signature,
    relay_path: [],
  };

  // 5. Serialize the entire envelope to MessagePack
  return new Uint8Array(encode(envelope));
}

// --- High-level builders (one per SDK write method) ---

export async function buildChatMessage(signer: WalletSigner, data: ChatMessageData): Promise<Uint8Array> {
  return buildEnvelope(signer, MessageType.ChatMessage, chatMessagePayload(data));
}

export async function buildNewsPost(signer: WalletSigner, data: NewsPostData): Promise<Uint8Array> {
  return buildEnvelope(signer, MessageType.NewsPost, newsPostPayload(data));
}

export async function buildNewsComment(signer: WalletSigner, data: NewsCommentData): Promise<Uint8Array> {
  return buildEnvelope(signer, MessageType.NewsComment, newsCommentPayload(data));
}

export async function buildProfileUpdate(signer: WalletSigner, data: ProfileUpdateData): Promise<Uint8Array> {
  return buildEnvelope(signer, MessageType.ProfileUpdate, profileUpdatePayload(data));
}

export async function buildFollow(signer: WalletSigner, target: string): Promise<Uint8Array> {
  return buildEnvelope(signer, MessageType.Follow, followPayload(target));
}

export async function buildUnfollow(signer: WalletSigner, target: string): Promise<Uint8Array> {
  return buildEnvelope(signer, MessageType.Unfollow, followPayload(target));
}

/**
 * Build a `DeviceRevocation` (0x32) envelope. `devicePubKeyHex` is the
 * 64-char hex Ed25519 public key of the device to revoke (NOT its `ogd1…`
 * address). Standard envelope signing — `signer` can be the wallet itself or
 * any OTHER device already delegated to it (identity.resolve maps either to
 * the wallet, matching the REST `DELETE /api/v1/devices/{addr}` "any sibling
 * device can revoke" model). Unlike that REST endpoint, submitting this via
 * `POST /api/v1/messages` propagates network-wide (audit final pre-mainnet
 * C3 — see `OgmaraClient.revokeDevice`).
 */
export async function buildDeviceRevocation(
  signer: WalletSigner,
  devicePubKeyHex: string,
): Promise<Uint8Array> {
  return buildEnvelope(signer, MessageType.DeviceRevocation, {
    device_pub_key: devicePubKeyHex.toLowerCase(),
  });
}

export async function buildReaction(signer: WalletSigner, data: ReactionPayload): Promise<Uint8Array> {
  return buildEnvelope(signer, MessageType.NewsReaction, reactionPayload(data));
}

export async function buildRepost(signer: WalletSigner, data: NewsRepostPayload): Promise<Uint8Array> {
  return buildEnvelope(signer, MessageType.NewsRepost, repostPayload(data));
}

export async function buildDirectMessage(signer: WalletSigner, data: DirectMessageData): Promise<Uint8Array> {
  return buildEnvelope(signer, MessageType.DirectMessage, directMessagePayload(data, signer));
}

// Channel admin builders

/**
 * Build a signed `ChannelJoin` envelope. For a Private channel (l2-node
 * 0.140.0+) pass `options.invite` — the raw signed `ChannelInvite` envelope
 * naming this wallet, exactly as received (≤ {@link MAX_INVITE_ENVELOPE_BYTES}
 * bytes). It is carried as msgpack `bin` and omitted entirely when absent.
 */
export async function buildChannelJoin(
  signer: WalletSigner,
  channelId: number,
  options?: ChannelJoinOptions,
): Promise<Uint8Array> {
  const invite = options?.invite;
  if (invite !== undefined) assertInviteBytes(invite);
  return buildEnvelope(signer, MessageType.ChannelJoin, channelJoinPayload(channelId, invite));
}

export async function buildChannelLeave(signer: WalletSigner, channelId: number): Promise<Uint8Array> {
  return buildEnvelope(signer, MessageType.ChannelLeave, channelLeavePayload(channelId));
}

/**
 * Build a signed `ChannelDelete` envelope (creator only). Unlike the REST
 * `DELETE /channels/:id` (local to one node), this is gossiped + reconcile-indexed
 * by the node so the deletion (tombstone) propagates to every node that discovered
 * the channel — preventing the channel from resurrecting on other nodes.
 */
export async function buildChannelDelete(signer: WalletSigner, channelId: number): Promise<Uint8Array> {
  return buildEnvelope(signer, MessageType.ChannelDelete, channelDeletePayload(channelId));
}

export async function buildAddModerator(signer: WalletSigner, data: AddModeratorData): Promise<Uint8Array> {
  return buildEnvelope(signer, MessageType.ChannelAddModerator, addModeratorPayload(data));
}

export async function buildRemoveModerator(signer: WalletSigner, channelId: number, target: string): Promise<Uint8Array> {
  return buildEnvelope(signer, MessageType.ChannelRemoveModerator, removeModeratorPayload(channelId, target));
}

export async function buildKick(signer: WalletSigner, channelId: number, target: string, reason?: string): Promise<Uint8Array> {
  return buildEnvelope(signer, MessageType.ChannelKick, kickPayload(channelId, target, reason));
}

export async function buildBan(signer: WalletSigner, channelId: number, target: string, reason?: string, durationSecs?: number): Promise<Uint8Array> {
  return buildEnvelope(signer, MessageType.ChannelBan, banPayload(channelId, target, reason, durationSecs));
}

export async function buildUnban(signer: WalletSigner, channelId: number, target: string): Promise<Uint8Array> {
  return buildEnvelope(signer, MessageType.ChannelUnban, unbanPayload(channelId, target));
}

export async function buildPin(signer: WalletSigner, channelId: number, msgId: string): Promise<Uint8Array> {
  return buildEnvelope(signer, MessageType.ChannelPinMessage, pinPayload(channelId, msgId));
}

export async function buildUnpin(signer: WalletSigner, channelId: number, msgId: string): Promise<Uint8Array> {
  return buildEnvelope(signer, MessageType.ChannelUnpinMessage, pinPayload(channelId, msgId));
}

/**
 * Build a signed `ChannelInvite` envelope.
 *
 * Signature: `buildInvite(signer, channelId, target, anchorNode?, options?)`.
 * The host-node hint may be given EITHER positionally (`anchorNode`, the
 * original form, kept for backward compatibility) OR as `options.anchorNode`
 * (the form spec 05 §8.4 shows, e.g.
 * `buildInvite(signer, id, target, undefined, { anchorNode, expiresAt })`);
 * passing both with different values throws.
 *
 * `options` (l2-node 0.140.0+ private join gate; `expiresAt`/`inviterGrant`
 * are omitted from the payload when undefined):
 * - `anchorNode` — alternative to the positional argument (see above).
 * - `expiresAt` — explicit expiry, unix ms. Must be an integer in the future
 *   and no more than {@link MAX_INVITE_TTL_MS} ahead (the node requires
 *   `timestamp < expires_at <= timestamp + 14 days`). The upper bound holds
 *   because this check reads `now_check = Date.now()` first and
 *   `buildEnvelope` then takes the envelope timestamp with `Date.now()`
 *   (before signing), so `timestamp >= now_check` and
 *   `expiresAt <= now_check + 14d <= timestamp + 14d`. Without it the node
 *   applies a 7-day default.
 * - `inviterGrant` — raw creator-signed `ChannelAddModerator` envelope naming
 *   the inviter (≤ {@link MAX_INVITER_GRANT_BYTES} bytes). Required for an
 *   invite by a moderator to be accepted by nodes that do not (yet) know
 *   that moderator; omit when the inviter is the creator.
 *
 * Throws if the resulting envelope exceeds {@link MAX_INVITE_ENVELOPE_BYTES}
 * (it could never be attached to a join).
 */
export async function buildInvite(
  signer: WalletSigner,
  channelId: number,
  target: string,
  anchorNode?: string,
  options?: BuildInviteOptions,
): Promise<Uint8Array> {
  if (options?.expiresAt !== undefined) {
    const exp = options.expiresAt;
    const now = Date.now();
    if (!Number.isSafeInteger(exp) || exp <= now) {
      throw new RangeError('invite expiresAt must be an integer unix-ms timestamp in the future');
    }
    if (exp > now + MAX_INVITE_TTL_MS) {
      throw new RangeError(`invite expiresAt is more than ${MAX_INVITE_TTL_MS} ms ahead (14-day maximum)`);
    }
  }
  if (options?.inviterGrant !== undefined) {
    const g = options.inviterGrant;
    if (!(g instanceof Uint8Array) || g.length === 0) throw new TypeError('inviterGrant must be a non-empty Uint8Array');
    if (g.length > MAX_INVITER_GRANT_BYTES) {
      throw new RangeError(`inviterGrant too large (${g.length} bytes, limit ${MAX_INVITER_GRANT_BYTES})`);
    }
  }
  if (anchorNode !== undefined && options?.anchorNode !== undefined && anchorNode !== options.anchorNode) {
    throw new Error('buildInvite: anchorNode given twice with different values');
  }
  const envelope = await buildEnvelope(
    signer,
    MessageType.ChannelInvite,
    invitePayload(channelId, target, anchorNode ?? options?.anchorNode, options),
  );
  if (envelope.length > MAX_INVITE_ENVELOPE_BYTES) {
    throw new RangeError(`invite envelope too large (${envelope.length} bytes, limit ${MAX_INVITE_ENVELOPE_BYTES})`);
  }
  return envelope;
}

export async function buildChannelCreate(signer: WalletSigner, data: ChannelCreateData): Promise<Uint8Array> {
  // Security fix (l2-node 0.139.0): this is the ONE place that enforces
  // "a Private create always carries a derivation" before signing — if
  // `OgmaraClient.createChannel` (the normal, sole derivation site) was
  // bypassed (direct `buildChannelCreate` call, offline/CLI signing),
  // fail loudly here rather than let the node reject it after a wasted
  // round-trip, or worse, silently get accepted by a legacy/misconfigured
  // node with `require_private_id_derivation = false`.
  if (data.channelType === 2) {
    if (data.channelId === undefined || data.idDerivationTs === undefined) {
      throw new Error(
        'Private channel create requires both channelId and idDerivationTs — use ' +
          'OgmaraClient.createChannel (or derivePrivateChannelId) rather than building this envelope directly.',
      );
    }
  } else if (data.channelId === undefined) {
    throw new Error('channelId is required for Public/ReadPublic channel create.');
  }
  return buildEnvelope(signer, MessageType.ChannelCreate, channelCreatePayload(data));
}

export async function buildChannelUpdate(signer: WalletSigner, data: ChannelUpdateData): Promise<Uint8Array> {
  return buildEnvelope(signer, MessageType.ChannelUpdate, channelUpdatePayload(data));
}

export async function buildChannelMute(signer: WalletSigner, data: ChannelMuteData): Promise<Uint8Array> {
  return buildEnvelope(signer, MessageType.ChannelMute, channelMutePayload(data));
}

/** Reverses a ChannelMute (l2-node 0.93.0+, audit W30). */
export async function buildChannelUnmute(signer: WalletSigner, data: ChannelUnmuteData): Promise<Uint8Array> {
  return buildEnvelope(signer, MessageType.ChannelUnmute, channelUnmutePayload(data));
}

// --- v0.11.0 message action builders ---

function chatEditPayload(data: ChatEditData): Record<string, unknown> {
  const payload: Record<string, unknown> = {
    target_id: hexToBytes(data.msgId),
    channel_id: data.channelId,
    content: data.content,
    edited_at: Date.now(),
  };
  // `undefined` (key omitted) means UNCHANGED on the node (EditPayload.buttons
  // is `Option<Vec<ButtonRow>>`, `#[serde(default)]`); `[]` explicitly CLEARS
  // the row; a non-empty array REPLACES it wholesale. Do not collapse these —
  // only set the key when the caller actually passed something.
  if (data.buttons !== undefined) {
    validateButtons(data.buttons);
    payload.buttons = data.buttons.map(serializeButtonRow);
  }
  return payload;
}

function chatDeletePayload(data: ChatDeleteData): Record<string, unknown> {
  return {
    target_id: hexToBytes(data.msgId),
    channel_id: data.channelId,
  };
}

function chatReactionPayload(data: ChatReactionData): Record<string, unknown> {
  return {
    target_id: hexToBytes(data.msgId),
    channel_id: data.channelId,
    emoji: data.emoji,
    remove: data.remove,
  };
}

function dmEditPayload(data: DirectMessageEditData, signer: WalletSigner): Record<string, unknown> {
  const senderAddress = signer.walletAddress ?? signer.address;
  const conversationId = computeConversationId(senderAddress, data.recipient);
  // Fail closed like every other nonce in the SDK: never fall back to a
  // fixed all-zero nonce when no CSPRNG is available.
  if (typeof crypto === 'undefined' || typeof crypto.getRandomValues !== 'function') {
    throw new Error('no CSPRNG available');
  }
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  return {
    target_id: hexToBytes(data.msgId),
    recipient: data.recipient,
    conversation_id: conversationId,
    content: new TextEncoder().encode(data.content),
    edited_at: Date.now(),
    nonce,
    key_epoch: 0,
  };
}

function dmDeletePayload(data: DirectMessageDeleteData, signer: WalletSigner): Record<string, unknown> {
  const senderAddress = signer.walletAddress ?? signer.address;
  const conversationId = computeConversationId(senderAddress, data.recipient);
  return {
    target_id: hexToBytes(data.msgId),
    recipient: data.recipient,
    conversation_id: conversationId,
  };
}

function dmReactionPayload(data: DirectMessageReactionData, signer: WalletSigner): Record<string, unknown> {
  const senderAddress = signer.walletAddress ?? signer.address;
  const conversationId = computeConversationId(senderAddress, data.recipient);
  return {
    target_id: hexToBytes(data.msgId),
    recipient: data.recipient,
    conversation_id: conversationId,
    emoji: data.emoji,
    remove: data.remove,
  };
}

function newsEditPayload(data: NewsEditData): Record<string, unknown> {
  // Per L2 protocol §3.7 (v0.37+): every field override is OPTIONAL and
  // preserved on the original payload when absent. Emitting `null` or
  // `[]` for an omitted field would, under the v0.37 read-time projection,
  // be treated as `Some(...)` → wholesale replace → wipe the original.
  // So `title`, `tags`, and `attachments` are all gated on `!== undefined`
  // identically; only the always-applied fields are unconditional.
  const out: Record<string, unknown> = {
    target_id: hexToBytes(data.msgId),
    content: data.content,
    edited_at: Date.now(),
  };
  if (data.title !== undefined) {
    out.title = data.title;
  }
  if (data.tags !== undefined) {
    out.tags = data.tags;
  }
  if (data.attachments !== undefined) {
    out.attachments = data.attachments.map(serializeAttachment);
  }
  return out;
}

function newsDeletePayload(data: NewsDeleteData): Record<string, unknown> {
  return {
    target_id: hexToBytes(data.msgId),
  };
}

function settingsSyncPayload(data: SettingsSyncData): Record<string, unknown> {
  return {
    encrypted_settings: data.encrypted_settings,
    nonce: data.nonce,
    key_epoch: data.key_epoch,
    // Cleartext LWW key for the node (0.125.0+). Default to "now" so a build
    // that forgets to pass it still orders after any older stored copy.
    updated_at: Math.trunc(data.updated_at ?? Date.now()),
  };
}

function keyVaultSyncPayload(data: KeyVaultSyncData): Record<string, unknown> {
  return {
    encrypted_vault: data.encrypted_vault,
    nonce: data.nonce,
    format_version: data.format_version,
    updated_at: Math.trunc(data.updated_at ?? Date.now()),
  };
}

/** Map SDK category strings to Rust ReportReason enum variant names. */
const REPORT_REASON_MAP: Record<string, string> = {
  spam: 'Spam',
  scam: 'Scam',
  harassment: 'Harassment',
  illegal: 'IllegalContent',
  impersonation: 'Impersonation',
  misrated: 'MisratedContent',
  other: 'Other',
};

function reportPayload(data: ReportData): Record<string, unknown> {
  return {
    target_type: 'Message', // ReportTarget enum variant
    target_id: hexToBytes(data.targetId),
    reason: REPORT_REASON_MAP[data.category] || 'Other',
    details: data.details?.slice(0, 256) || null,
  };
}

function counterVotePayload(data: CounterVoteData): Record<string, unknown> {
  return {
    target_id: hexToBytes(data.reportId),
  };
}

export async function buildChatEdit(signer: WalletSigner, data: ChatEditData): Promise<Uint8Array> {
  return buildEnvelope(signer, MessageType.ChatEdit, chatEditPayload(data));
}

export async function buildChatDelete(signer: WalletSigner, data: ChatDeleteData): Promise<Uint8Array> {
  return buildEnvelope(signer, MessageType.ChatDelete, chatDeletePayload(data));
}

export async function buildChatReaction(signer: WalletSigner, data: ChatReactionData): Promise<Uint8Array> {
  return buildEnvelope(signer, MessageType.ChatReaction, chatReactionPayload(data));
}

/**
 * @deprecated Sends a plaintext DM edit, which l2-node 0.70.0+ rejects (DM edits
 * must be E2E-encrypted). Use `buildEncryptedDmEdit` (dm.ts) with the conv_key.
 */
export async function buildDmEdit(signer: WalletSigner, data: DirectMessageEditData): Promise<Uint8Array> {
  return buildEnvelope(signer, MessageType.DirectMessageEdit, dmEditPayload(data, signer));
}

export async function buildDmDelete(signer: WalletSigner, data: DirectMessageDeleteData): Promise<Uint8Array> {
  return buildEnvelope(signer, MessageType.DirectMessageDelete, dmDeletePayload(data, signer));
}

export async function buildDmReaction(signer: WalletSigner, data: DirectMessageReactionData): Promise<Uint8Array> {
  return buildEnvelope(signer, MessageType.DirectMessageReaction, dmReactionPayload(data, signer));
}

export async function buildNewsEdit(signer: WalletSigner, data: NewsEditData): Promise<Uint8Array> {
  return buildEnvelope(signer, MessageType.NewsEdit, newsEditPayload(data));
}

export async function buildNewsDelete(signer: WalletSigner, data: NewsDeleteData): Promise<Uint8Array> {
  return buildEnvelope(signer, MessageType.NewsDelete, newsDeletePayload(data));
}

export async function buildSettingsSync(signer: WalletSigner, data: SettingsSyncData): Promise<Uint8Array> {
  return buildEnvelope(signer, MessageType.SettingsSync, settingsSyncPayload(data));
}

/** Build a `KeyVaultSync` (0x38) envelope carrying the wallet-encrypted key-recovery
 *  vault (E2E P3). Device-signed like any other message; the node resolves author →
 *  wallet and stores it per-wallet (LWW). */
export async function buildKeyVaultSync(signer: WalletSigner, data: KeyVaultSyncData): Promise<Uint8Array> {
  return buildEnvelope(signer, MessageType.KeyVaultSync, keyVaultSyncPayload(data));
}

export async function buildReport(signer: WalletSigner, data: ReportData): Promise<Uint8Array> {
  return buildEnvelope(signer, MessageType.Report, reportPayload(data));
}

export async function buildCounterVote(signer: WalletSigner, data: CounterVoteData): Promise<Uint8Array> {
  return buildEnvelope(signer, MessageType.CounterVote, counterVotePayload(data));
}

/**
 * Build a `DeletionRequest` (0x50) envelope (protocol §3.13, spec 08-compliance
 * §3.5 — right-to-erasure). `deleteType` MUST be the Rust variant NAME string,
 * NOT a number: rmp-serde's default wire encoding for a unit enum IS the
 * variant name, but it ALSO accepts a plain integer on decode as the 0-based
 * DECLARATION-ORDER index — which does NOT match `DeletionType`'s explicit
 * `#[repr(u8)]` discriminants (`SingleMessage = 0x01` but serde index 0;
 * `AllUserContent = 0x02` but serde index 1). Sending the numeric discriminant
 * would silently decode as the WRONG variant (delete-one-message could decode
 * as delete-everything). Always send the string.
 */
export async function buildDeletionRequest(
  signer: WalletSigner,
  deleteType: 'SingleMessage' | 'AllUserContent',
  targetMsgIdHex?: string,
): Promise<Uint8Array> {
  return buildEnvelope(signer, MessageType.DeletionRequest, {
    delete_type: deleteType,
    target_id: targetMsgIdHex ? hexToBytes(targetMsgIdHex) : null,
  });
}
