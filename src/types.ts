/**
 * Shared types for the Ogmara SDK.
 *
 * These types mirror the L2 node API responses and protocol spec definitions.
 */

/** A registered Ogmara user. */
export interface User {
  address: string;
  public_key: string;
  registered_at: number;
  display_name?: string;
  avatar_cid?: string;
  bio?: string;
}

/** A single hit from `GET /api/v1/users/search` (mention autocomplete). */
export interface UserSearchHit {
  /** Resolved klever wallet address (always `klv1...`). */
  address: string;
  /** Display name as the user set it (with original casing); `null` if unset. */
  display_name: string | null;
  /** IPFS CID of the user's avatar; `null` if unset. */
  avatar_cid: string | null;
  /** `true` when the user is on-chain registered (`registered_at > 0`). */
  verified: boolean;
  /**
   * `true` when the wallet has self-declared itself automated (protocol §3.11).
   *
   * Orthogonal to `verified` and must never be merged into one badge:
   * `verified` means "paid to register on-chain" and is a trust signal;
   * `is_bot` is free, self-declared and purely informational. Render the Bot
   * badge for EVERY self-declared bot, verified or not — an unverified bot is
   * precisely the one a user most needs labelled.
   */
  is_bot: boolean;
  /**
   * The bot's self-declared `@handle`, or `null`. Not unique, not identity.
   * **Untrusted — render as plain text.**
   */
  bot_handle: string | null;
}

// --- Bot self-declaration (protocol §3.11) ---

/** Hard caps the node enforces on a bot descriptor. Validate before signing. */
export const BOT_LIMITS = {
  MAX_COMMANDS: 32,
  MAX_COMMAND_NAME: 32,
  MAX_COMMAND_DESCRIPTION: 128,
  MAX_ARGS_HINT: 64,
  MIN_HANDLE: 3,
  MAX_HANDLE: 32,
} as const;

/** One advertised bot command. */
export interface BotCommand {
  /**
   * Lowercase on the wire (`^[a-z0-9_]+$`), no leading `/`.
   *
   * Consumers match case-INSENSITIVELY — mobile keyboards autocapitalise the
   * first character of an empty composer, so `/C KLV` is what a user actually
   * types.
   */
  name: string;
  /**
   * Human-readable. Full Unicode: CJK, Cyrillic, emoji (including ZWJ
   * sequences) and Persian/Indic text all render. Only control and
   * bidirectional codepoints are rejected — this is not an ASCII allowlist.
   *
   * **UNTRUSTED — render as plain text, never as HTML or markdown.** This is
   * self-declared by an arbitrary wallet and gossiped network-wide. The node
   * rejects only *invisible and text-reordering* codepoints; it does NOT strip
   * `<`, `>`, `&`, quotes or markdown syntax, so `<img src=x onerror=…>` passes
   * validation cleanly. It then lands in a list your users are about to click.
   *
   * Length is capped in **UTF-8 bytes**, not characters — a CJK character costs
   * three.
   */
  description: string;
  /**
   * e.g. `"<symbol> [days]"`. Same rules as `description`: **untrusted, render
   * as plain text**, capped in UTF-8 bytes.
   */
  args_hint?: string | null;
}

/** A wallet's self-declared bot identity. */
export interface BotDescriptor {
  /** `false` CLEARS the stored handle and command list. */
  is_bot: boolean;
  /**
   * Display convenience for `/cmd@handle` disambiguation. ASCII-only
   * (`^[A-Za-z0-9_]+$`), NOT unique, NOT enforced, NOT identity — the wallet
   * address is identity. **Untrusted — render as plain text.**
   *
   * Unlike `commands`, `null` and `undefined` both mean **UNCHANGED**. There is
   * no way to clear only the handle: the node inserts it when present and has no
   * clear branch. Use `clearBotIdentity()` to reset the whole descriptor.
   */
  handle?: string | null;
  /**
   * `undefined`/`null` leaves the stored list UNCHANGED; `[]` clears it. These
   * are different requests and must not be collapsed.
   */
  commands?: BotCommand[] | null;
}

/** One bot in a channel, as returned by `getChannelBots`. */
export interface ChannelBot {
  address: string;
  display_name: string | null;
  avatar_cid: string | null;
  verified: boolean;
  bot_handle: string | null;
  commands: BotCommand[];
}

/** GET /api/v1/channels/:channelId/bots */
export interface ChannelBotsResponse {
  bots: ChannelBot[];
  /** Number of entries in THIS response — not a channel-wide bot count. */
  total: number;
  /** The node stopped scanning members early; the list may be incomplete. */
  scan_capped: boolean;
  /** More bots qualified than the node returns in one response. */
  result_capped: boolean;
}

/** Response shape for `GET /api/v1/users/search`. */
export interface UserSearchResponse {
  users: UserSearchHit[];
}

/** A channel in the Ogmara network. */
export interface Channel {
  channel_id: number;
  slug: string;
  creator: string;
  /**
   * Runtime channel type (L2-mutable). The L2 node may flip a channel between
   * `Public` (0) and `ReadPublic` (1) at runtime via `ChannelUpdate`. The
   * on-chain immutable type is the directory-listing type only — clients
   * should treat this field as authoritative for posting policy.
   * 0 = Public, 1 = ReadPublic (broadcast), 2 = Private.
   */
  channel_type: number;
  created_at: number;
  display_name?: string;
  description?: string;
  member_count?: number;
  /**
   * P2d rotation: lowest channel key-epoch a client may encrypt under (PRIVATE
   * channels). The node raises it on every member removal (kick/ban/leave) to
   * `current_max_epoch + 1`, so a removed member's keys all fall below it. Clients
   * re-key to ≥ this and refuse to send under a below-floor (compromised) epoch.
   * Absent/0 = no rotation has happened.
   */
  key_epoch_floor?: number;
  /**
   * P4 OECK: whether message content is E2E-encrypted in this channel. Private
   * channels are always encrypted; new Public/ReadPublic channels are created
   * encrypted (forced on). Absent/false on legacy plaintext channels (dual-read).
   * Authoritative for the client's encrypt-on-send / decrypt-on-render decision.
   */
  encryption_enabled?: boolean;
  /** P4 D3 history visibility: 0 = ForwardOnly, 1 = FullHistory. */
  history_visibility?: number;
  /** IPFS CID of the channel logo image (enriched by the node). */
  logo_cid?: string;
  /**
   * When `true`, the channel renders in threaded mode (top-level posts with
   * grouped replies). When `false` or undefined, the channel is single-post.
   * L2-mutable via `ChannelUpdate`.
   */
  threads_enabled?: boolean;
}

/** A message envelope as returned by the API. */
export interface Envelope {
  version: number;
  msg_type: number;
  msg_id: string;
  author: string;
  timestamp: number;
  lamport_ts: number;
  // l2-node's Envelope declares `payload`/`signature` as `Vec<u8>`, which
  // serde_json serializes as a JSON array of byte values, not a base64
  // string — verified against `l2-node/src/messages/envelope.rs` and every
  // REST/WS read path (routes.rs, notifications/engine.rs), none of which
  // apply a base64 encoding. Every client (web/desktop's `decodePayload`,
  // mobile's `decodeChatMessage`/`decodeNewsPost`) already treats these as
  // byte arrays at runtime, working around the previously-wrong `string`
  // declaration here.
  payload: number[];
  signature: number[];
  relay_path: string[];

  // --- Node-enriched read fields (audit 2026-06-07 B4.1) ---
  // The node decorates envelopes returned by its read APIs / WS stream with
  // these extra fields; they are NOT part of the signed wire envelope, so all
  // are optional. They match the node's enriched JSON output.
  /** Channel the message belongs to (chat envelopes). */
  channel_id?: number;
  /** Target message id for reaction/edit/delete envelopes. */
  target_msg_id?: string;
  /** Reaction emoji (reaction envelopes). */
  emoji?: string;
  /** Reaction removal flag (reaction envelopes). */
  remove?: boolean;
  /** Aggregated chat reactions: emoji → count. */
  reactions?: Record<string, number>;
  /** Aggregated news reactions: emoji → count. */
  reaction_counts?: Record<string, number>;
  /** Number of reposts of this news post (news feed/detail/user-posts endpoints). */
  repost_count?: number;
  /** Number of comments on this news post (news feed/detail/user-posts endpoints). */
  comment_count?: number;
  /** Tombstone marker — the referenced message was deleted. */
  deleted?: boolean;
  /** Edit marker — the message was edited. */
  edited?: boolean;

  // --- NewsComment enrichment (list_news only) ---
  /** hex msg_id of the post this comment targets. */
  parent_post_id?: string;
  /** Resolved wallet address of the parent post's author, if visible to the caller. */
  parent_author?: string;
  /** Parent post's title, if it has one and is visible to the caller. */
  parent_title?: string;

  // --- NewsRepost enrichment (list_news, get_news_post, get_user_posts) ---
  /** hex msg_id of the reposted post (decoded from the repost's own payload). */
  original_id?: string;
  /** Optional quote-repost text carried in the repost's own payload. */
  repost_comment?: string;
  /**
   * Whether the original post could be resolved and is visible to the
   * caller. `false` means the original was deleted, unreadable, or not
   * visible (e.g. a Followers-only post) — render a "post unavailable"
   * fallback rather than an empty card in that case.
   */
  original_available?: boolean;
  /** Resolved wallet address of the original post's author. */
  original_author?: string;
  /** Original post's title, if it has one. */
  original_title?: string;
  /** Original post's body content. */
  original_content?: string;
  /** Whether the original post has since been deleted. */
  original_deleted?: boolean;
  /** First attachment of the original post, for a quote-card thumbnail. */
  original_attachment?: {
    cid: string;
    mime_type: string;
    thumbnail_cid?: string;
  };
}

/** Media attachment reference. */
export interface Attachment {
  cid: string;
  mime_type: string;
  size_bytes: number;
  filename?: string;
  thumbnail_cid?: string;
}

/** Voluntary content rating. */
export type ContentRating = 'general' | 'teen' | 'mature' | 'explicit';

// --- Message buttons (protocol §3.3, l2-node 0.131+) ---

/** Hard caps the node enforces on a message's buttons. Validate before signing. */
export const BUTTON_LIMITS = {
  MAX_ROWS: 10,
  MAX_PER_ROW: 8,
  /** Across ALL rows combined — the binding constraint, not MAX_ROWS * MAX_PER_ROW. */
  MAX_TOTAL: 40,
  MAX_LABEL: 24,
  MAX_COMMAND: 256,
} as const;

/** One interactive button attached to a message. */
export interface MessageButton {
  /**
   * Human-readable. Full Unicode (control/bidi codepoints rejected, not an
   * ASCII allowlist), capped in UTF-8 bytes. **Untrusted — render as plain
   * text**, same as `BotCommand.description`.
   */
  label: string;
  /**
   * Sent VERBATIM as the pressed message's `content` — see `pressButton()`.
   * Convention, not node-enforced: SHOULD start with `/` to be
   * `parseCommand()`-compatible. **Untrusted — the node validates only
   * length and charset, not shell/HTML safety.**
   *
   * **Independent of `label`, and signed under the PRESSER's wallet on tap
   * with no confirmation.** A button reading "📈 Show chart" can carry
   * `command: "/ban someone"` — the presser never sees `command` unless the
   * UI they're using chooses to surface it. Any client rendering buttons
   * should treat `command` as attacker-controlled content, not as something
   * validated to match its `label`.
   */
  command: string;
}

/** A row of buttons rendered together under a message. */
export interface ButtonRow {
  /** <= `BUTTON_LIMITS.MAX_PER_ROW`. */
  buttons: MessageButton[];
}

/** Chat message data for sending. */
export interface ChatMessageData {
  channelId: number;
  content: string;
  contentRating?: ContentRating;
  replyTo?: string;
  mentions?: string[];
  attachments?: Attachment[];
  /** <= `BUTTON_LIMITS.MAX_ROWS`. Validated before signing — see `validateButtons`. */
  buttons?: ButtonRow[];
  /**
   * Set by `pressButton()` — marks this message as a button press so
   * compliant clients suppress it from the default chat feed (protocol
   * §3.3). Client-rendering hint ONLY, never a security boundary; ordinary
   * callers of `sendMessage` should leave this unset.
   */
  viaButton?: boolean;
}

/** News post data for sending. */
export interface NewsPostData {
  title: string;
  content: string;
  contentRating?: ContentRating;
  tags?: string[];
  attachments?: Attachment[];
}

/** News comment data for sending (reply to a news post). */
export interface NewsCommentData {
  postId: string;       // hex msg_id of parent NewsPost
  content: string;
  replyTo?: string;     // hex msg_id of parent comment (for threading)
  mentions?: string[];
  attachments?: Attachment[];
}

/** Direct message data for sending. */
export interface DirectMessageData {
  /** Recipient's klv1... wallet address. */
  recipient: string;
  /** Message content (plaintext for MVP). */
  content: string;
  /** Hex msg_id of parent message (for replies). */
  replyTo?: string;
  /** File/media attachments. */
  attachments?: Attachment[];
}

/** DM conversation summary. */
export interface DmConversation {
  conversation_id: string;
  peer: string;
  last_message_at: number;
  last_message_preview: string;
  unread_count: number;
}

/** Health check response. */
/**
 * Everything needed to build a `register` transaction, from
 * `GET /api/v1/registration/info` (l2-node 0.126.0+, smart-contract 0.10.0+).
 *
 * **Field types are deliberately asymmetric — the usual mistake is treating
 * them uniformly.** `registration_fee` is a decimal STRING of raw KLV units
 * (6 decimals); parse it with `BigInt`, never `Number`. `node_fee_share_bps`
 * is a plain number. Every fee field is `null` when the node has no contract
 * configured.
 */
export interface RegistrationInfo {
  /**
   * Fee in raw KLV units as a decimal string, e.g. `"100000000"` = 100 KLV.
   * `"0"` means registration is currently free. **`null` means UNKNOWN, not
   * free** — the node has no contract configured, and a client that pins its
   * own contract address may still face a fee. Never build a zero-value
   * transaction off a `null`.
   */
  registration_fee: string | null;
  /** Display-ready KLV amount, trailing zeros trimmed (`"100"`, `"50.5"`).
   *  For rendering only — never do arithmetic on it. */
  registration_fee_klv: string | null;
  /** Share routed to the referring node, in basis points (0-8000). */
  node_fee_share_bps: number | null;
  /**
   * The node operator's Klever wallet — pass it as `register`'s optional
   * second argument so this operator is credited their share. `null` when
   * the node has anchoring disabled: register with NO node argument and the
   * whole fee goes to the protocol treasury.
   */
  operator_address: string | null;
  /**
   * The contract this node is reading. **Cross-check only — do not build a
   * transaction against it.** Clients must pin their own contract address;
   * a malicious operator could otherwise serve their own and redirect the fee.
   */
  contract_address: string | null;
  /** `"testnet"` or `"mainnet"`. */
  network: string;
  /** `false` when the node has no contract configured, in which case every
   *  fee field above is `null` and the fee is unknown rather than zero. */
  contract_configured: boolean;
}

export interface Health {
  status: string;
  version: string;
  peers: number;
  /**
   * Whether this node can currently accept media uploads and serve media
   * — i.e. an IPFS backend is configured AND reachable (l2-node 0.48.7+).
   * A node may be configured-but-offline (the Kubo daemon isn't running,
   * e.g. a text-only deployment), so this is a live capability signal,
   * not a static flag. Clients should disable the attach/upload UI and
   * tell the user to switch to a media-capable node when this is `false`,
   * and render a friendly "hosted on another node" placeholder for images
   * that fail to load. Older nodes omit the field → `undefined`, which
   * clients should treat as "unknown" and assume available (preserves
   * prior behavior). Read it via `client.health()`.
   */
  media_uploads?: boolean;
  /**
   * Largest file the node takes, in bytes, as its owner set it (l2-node 0.166.0).
   * Older nodes omit it. Use `maxUploadFileBytes(health)`, which covers both.
   */
  max_upload_bytes?: number;
  /**
   * This node's Ogmara `node_id` (anchorer identity). Used to bind auth
   * signatures to a specific node (audit 2026-06-07 host-binding). Older
   * nodes (pre-host-binding) omit it → `undefined`.
   */
  node_id?: string;
  /**
   * Klever network name ("testnet" / "mainnet"). The other half of the
   * auth binding. Older nodes omit it → `undefined`.
   */
  network?: string;
  /**
   * Protocol features this node supports (l2-node 0.143.0+), e.g.
   * `"key_commitment_v1"` (node-arbitrated channel key epochs). Older nodes
   * omit it → treat as `[]`. l2-node 0.156.0+ adds `"pq_kem_v1"` (hybrid
   * bindings / wraps, dm-sync revision 2) and `"key_vault_v2"` (0x3A).
   */
  features?: string[];
  /**
   * l2-node 0.156.0+, diagnostic only: the node's compiled
   * `PQ_KEM_ACTIVATION_MS`, omitted while the network's value is unset. A
   * client whose own compiled value differs refuses to wrap on that node
   * ("node/client mismatch"); it never adopts the node's value.
   */
  pq_kem_activation_ms?: number;
}

/** `/health` feature: hybrid (X-Wing) bindings and wraps, dm-sync revision 2 (l2-node 0.156.0+). */
export const FEATURE_PQ_KEM_V1 = 'pq_kem_v1';
/** `/health` feature: key vault v2 (0x3A, `GET /api/v1/key-vault-v2`; l2-node 0.156.0+). */
export const FEATURE_KEY_VAULT_V2 = 'key_vault_v2';

/** Whether a `/health` response advertises `feature` (an absent list = none). */
export function nodeSupports(health: Pick<Health, 'features'> | null | undefined, feature: string): boolean {
  return Array.isArray(health?.features) && health!.features!.includes(feature);
}

/** Anchor verification status for a network node. */
export interface AnchorStatus {
  verified: boolean;
  level: 'active' | 'verified' | 'none';
  last_anchor_age_seconds?: number;
  anchoring_since?: number;
  /** Number of anchors of this node. */
  total_anchors?: number;
}

/** Self anchor status reported by a node in /network/stats. */
export interface SelfAnchorStatus {
  is_anchorer: boolean;
  last_anchor_height?: number;
  last_anchor_age_seconds?: number;
  total_anchors: number;
  anchoring_since?: number;
}

/** Network stats response. */
export interface NetworkStats {
  node_id: string;
  /** Klever network name ("testnet" / "mainnet"). */
  network?: string;
  peers: number;
  total_messages: number;
  total_channels: number;
  total_users: number;
  uptime_seconds: number;
  protocol_version: number;
  anchor_status?: SelfAnchorStatus;
}

/** Channels list response. */
export interface ChannelsResponse {
  channels: Channel[];
  total: number;
  page: number;
  /** Pass as `after` for the next page; `null` at the end, missing before l2-node 0.169.0. */
  next_after?: number | null;
}

/** Options of `listChannels` (l2-node 0.169.0+; older nodes ignore them). */
export interface ListChannelsOptions {
  /** Channels after this ID: the `next_after` of the previous answer. Better than `page`. */
  after?: number;
  /** Case-insensitive part of the slug or the display name, at most 128 bytes. */
  q?: string;
}

/** Messages response with pagination cursor. */
export interface MessagesResponse {
  /** Always oldest-first, in every mode. */
  messages: Envelope[];
  /**
   * Legacy flag, unchanged byte for byte: "the page is full" in the direction
   * the node scanned — OLDER history for the newest page and `before`, NEWER
   * messages for `after`. In `around` mode it equals `has_more_before` when
   * the target was found; an unresolved `around` falls back to the newest
   * page and carries that page's legacy value. Prefer the two exact flags
   * below on l2-node 0.150.0+.
   */
  has_more: boolean;
  /**
   * EXACT (l2-node 0.150.0+): an indexed message of this channel exists
   * older than `messages[0]`. Always `true` in `after` mode (the cursor row is
   * older). Absent on older nodes — fall back to `has_more`.
   */
  has_more_before?: boolean;
  /**
   * EXACT (l2-node 0.150.0+): an indexed message of this channel exists
   * newer than the last returned row. Always `true` in `before` mode (the
   * cursor row is newer); `false` on the newest page, including an
   * unresolved cursor's fallback. Drives "jump to present" after a permalink
   * jump: when it goes `false` the window has merged with the live tail.
   * Absent on older nodes.
   */
  has_more_after?: boolean;
  /**
   * Present ONLY when `around` was sent (l2-node 0.150.0+). `true`: the
   * window is centred on the target. `false`: the msg_id is malformed,
   * unknown, or not indexed in THIS channel (indistinguishable by design) and
   * the response is the newest page instead — show "this message isn't on
   * your current node", not "not found". `undefined` with `around` sent means
   * a pre-0.150.0 node that ignored the cursor (newest page served).
   */
  target_found?: boolean;
  /** Unix ms timestamp of the user's last read position (only present when authenticated). */
  last_read_ts?: number;
}

/**
 * Options form of {@link OgmaraClient.getChannelMessages} (sdk-js 0.71.0+).
 *
 * Cursors are 64-char hex msg_ids (validated client-side, sent lower-case).
 * Precedence matches the node: `around` > `after` > `before`; only the
 * winning cursor is sent. With no cursor the newest page is returned.
 */
export interface ChannelMessagesOptions {
  /**
   * Page size, default 50. The node clamps to 0..100 for the newest page,
   * `before` and `after`, and to 1..100 for `around` (the target counts
   * toward the limit).
   */
  limit?: number;
  /** Return messages strictly OLDER than this msg_id (scroll up). */
  before?: string;
  /** Return messages strictly NEWER than this msg_id (scroll down / incremental). */
  after?: string;
  /**
   * Permalink jump (l2-node 0.150.0+): a window of `L = clamp(limit,1,100)`
   * rows — `ceil((L-1)/2)` older, the target, `floor((L-1)/2)` newer —
   * ascending. Check {@link MessagesResponse.target_found}. Older nodes
   * ignore it and return the newest page with `target_found` absent.
   */
  around?: string;
}

/** News list response. */
export interface NewsResponse {
  posts: Envelope[];
  total: number;
  page: number;
  /**
   * True when the node's raw index scan filled the requested `limit`, i.e.
   * another page very likely exists in the cursor direction. Measured before
   * the node's follower-visibility filter, so it can be conservatively `true`
   * on the final page. Absent on l2-node < 0.123.0. (l2-node 0.123.0+)
   */
  has_more?: boolean;
}

/**
 * Options for {@link OgmaraClient.listNews}. Pass instead of the positional
 * `(page, limit, tag)` args to use cursor pagination (l2-node 0.123.0+).
 */
export interface NewsFeedOptions {
  /** Legacy; echoed by the node but does not paginate. Prefer `before`/`after`. */
  page?: number;
  limit?: number;
  /** Single-hashtag filter. Normalize with {@link normalizeHashtag} first. */
  tag?: string;
  /**
   * OR-set hashtag filter (l2-node 0.124.0+): posts carrying ANY of these
   * tags, counted once. Each is normalized + deduped client-side and the list
   * is capped at 50. Wins over `tag` if both are given. Ignored by nodes
   * older than 0.124.0 (they only read `tag`).
   */
  tags?: string[];
  /** Hex `msg_id` cursor — return posts strictly OLDER than this one. */
  before?: string;
  /** Hex `msg_id` cursor — return posts strictly NEWER than this one. Wins over `before`. */
  after?: string;
}

/** One trending hashtag from {@link OgmaraClient.getHotTopics}. */
export interface HotTopic {
  hashtag: string;
  /**
   * Network-wide estimate of distinct posts carrying the tag in the window
   * (HyperLogLog union across contributing nodes, ~±2%, after a median trim).
   */
  count: number;
}

/** Response of {@link OgmaraClient.getHotTopics}. */
export interface HotTopicsResponse {
  /**
   * `'network'` once this node has folded enough peer digests to call the
   * list network-wide; `'local'` for a freshly-joined / partitioned /
   * mesh-disabled node still serving only its own counts (show a muted
   * "network view warming up" hint), or when the endpoint is unavailable.
   */
  scope: 'network' | 'local';
  /** Sorted by `count` descending, ties by `hashtag` ascending. */
  topics: HotTopic[];
}

/** Options for {@link OgmaraClient.getHotTopics}. */
export interface HotTopicsOptions {
  /** Only `'24h'` is supported by l2-node 0.124.0. */
  window?: '24h';
  /** Default 20, node-capped at 100. */
  limit?: number;
}

/** Media upload response. */
export interface UploadResult {
  cid: string;
  size: number;
  thumbnail_cid?: string;
}

/** Network node info for failover. */
export interface NodeInfo {
  node_id: string;
  /** libp2p PeerId; missing for a node that is not connected right now. */
  peer_id?: string;
  api_endpoint?: string;
  channels?: number[];
  user_count?: number;
  last_seen?: number;
  anchor_status?: AnchorStatus;
}

/**
 * Spec 13 §10.8 attestation taxonomy. Describes how a node makes itself
 * discoverable. Orthogonal to the existing `source` discovery tier used
 * inside the L2 node's peer book; here we only care about what the
 * NODE attests, not how the CLIENT learned about it.
 */
export type Attestation = 'on-chain' | 'gossip' | 'both';

/**
 * Spec 03 §4.1 — lightweight self-description endpoint
 * (`GET /api/v1/network/identity`, l2-node 0.48.0+). Used by the
 * Reachable probe in consumer-side UIs to verify that a `public_url`
 * advertised via presence gossip actually resolves to the same
 * libp2p PeerId that signed the gossip record.
 */
export interface NetworkIdentity {
  peer_id: string;
  network_id: string;
  version: string;
  public_url: string | null;
  presence_broadcasting: boolean;
}

/**
 * Spec 13 §10.2 / §10.6 — single presence record as exposed by
 * `GET /api/v1/network/presence`. The L2 node enriches each row with
 * `verified_on_chain` / `anchored` / `last_anchor_at` by cross-
 * referencing the local SC view cache.
 */
export interface PresenceRecord {
  peer_id: string;
  public_url: string | null;
  version: string;
  timestamp: number;
  ttl_secs: number;
  first_heard: number;
  last_heard: number;
  expires_at: number;
  verified_on_chain: boolean;
  anchored: boolean;
  last_anchor_at: number | null;
}

/**
 * Response shape of `GET /api/v1/network/presence`. Returns
 * `records: []` and `broadcasting: false` on nodes with presence
 * disabled — call sites should still be able to consume the
 * response without special-casing.
 */
export interface PresenceResponse {
  self_peer_id: string;
  broadcasting: boolean;
  cache_size: number;
  cache_cap: number;
  records: PresenceRecord[];
}

/**
 * Spec 5 §1.1 — merged client-side view of a network node.
 *
 * Built by `OgmaraClient.getKnownNodes()` by joining the SC-derived
 * `/network/nodes` response with the off-chain `/network/presence`
 * response by libp2p PeerId.
 *
 * Apps that want the +10 reachability contribution to `trust_score`
 * call `OgmaraClient.markReachable(peerId)` after a successful
 * probe; the next `getKnownNodes()` call (or in-process recompute)
 * incorporates the timestamp. Without a probe, scores top out at 90.
 */
export interface KnownNode {
  /** libp2p PeerId (12D3KooW... base58). */
  peer_id: string;
  /** Public REST endpoint, or null if SC has no metadata AND there's no presence record. */
  url: string | null;
  /** Discovery taxonomy — spec 13 §10.8. */
  attestation: Attestation;
  /** Whether the node anchored within the last 7 days. */
  anchoring: boolean;
  /** Anchor age in seconds, if known. */
  anchor_age_seconds?: number;
  /** Unix ms of the most recent successful reachability probe (consumer-set). */
  reachable_probe_at?: number;
  /** Unix ms (timestamp × 1000) of the gossip record's signing time, if presence-attested. */
  presence_timestamp_ms?: number;
  /** 0..100, computed via `computeTrustScore` from the fields above. */
  trust_score: number;
}

/** WebSocket event types from the server. */
export type WsEvent =
  | { type: 'message'; envelope: Envelope }
  | { type: 'dm'; envelope: Envelope }
  | { type: 'notification'; mention: Record<string, unknown> }
  | { type: 'presence'; channel_id: string; online: string[] }
  // Private-channel membership change (member-targeted): an existing member's
  // client wraps the channel epoch key to a new joiner (reliable key delivery),
  // and a kicked/banned member learns it lost access. action: join|leave|kick|ban.
  | { type: 'channel_members_changed'; channel_id: number; action: string; member: string; key_epoch_floor?: number }
  // The channel was deleted by its creator. Sent to every member's node (host or
  // federated) that captured a member list at delete time — clients should drop
  // it from their local joined-channels list and bounce out of its view.
  | { type: 'channel_deleted'; channel_id: number }
  // Your cross-device settings blob was rewritten by another of your devices
  // (l2-node 0.124.0+). Payload-free — the blob is E2E-encrypted. Re-fetch
  // `GET /api/v1/settings` and re-apply your synced objects (channelOrg,
  // hiddenDms, topicGroups) under their last-writer-wins merge.
  | { type: 'settings_changed' }
  // A bot's self-declared command list changed (l2-node 0.127.0+). Payload is
  // just the wallet — it is a nudge. Re-fetch
  // `GET /api/v1/channels/{id}/bots` for any channel you currently have open
  // and refresh the `/`-autocomplete. The node suppresses this when the
  // descriptor did not actually change, so a bot restarting does not emit one.
  | { type: 'bot_commands_changed'; address: string }
  | { type: 'error'; code: number; message: string };

/** SDK client configuration. */
export interface ClientConfig {
  /** Primary node URL (e.g., "https://node.ogmara.org"). */
  nodeUrl: string;
  /** Request timeout in milliseconds (default: 30000). */
  timeout?: number;
  /**
   * The Klever network this client is configured for ("testnet" /
   * "mainnet"). When set, a node whose `/health` reports another network is
   * refused before anything is signed for it (sdk-js 0.74.0). Pass the same
   * value as `network` to the key-envelope builders: the PQ gate must never
   * take its network from a node.
   */
  expectedNetwork?: string;
  /**
   * Sign only for the node with this ID (sdk-js 0.78.0). Replaces the check
   * against the on-chain registry. Needed for a registered node reached under a
   * host name it did not publish.
   */
  expectedNodeId?: string;
}

/**
 * Current Ogmara envelope protocol version (spec 3.1).
 *
 * Bumped 1 -> 2 for the audit 2026-08-16 C1 fix: signed envelope preimages
 * now fold in the target network_id (see `WalletSigner.signEnvelope`/
 * `computeMsgId` in `auth.ts`). Mirrors `PROTOCOL_VERSION` in the node
 * (l2-node `messages/envelope.rs`) — must never drift apart; the node
 * hard-rejects any other version.
 */
export const PROTOCOL_VERSION = 2;

/** Message type identifiers (protocol spec 3.2). */
export const MessageType = {
  ChatMessage: 0x01,
  ChatEdit: 0x02,
  ChatDelete: 0x03,
  ChatReaction: 0x04,
  DirectMessage: 0x05,
  DirectMessageEdit: 0x06,
  DirectMessageDelete: 0x07,
  DirectMessageReaction: 0x08,
  ChannelCreate: 0x10,
  ChannelUpdate: 0x11,
  ChannelJoin: 0x12,
  ChannelLeave: 0x13,
  NewsPost: 0x20,
  NewsEdit: 0x21,
  NewsDelete: 0x22,
  NewsComment: 0x23,
  ProfileUpdate: 0x30,
  DeviceDelegation: 0x31,
  DeviceRevocation: 0x32,
  SettingsSync: 0x33,
  Report: 0x40,
  CounterVote: 0x41,
  ChannelMute: 0x42,
  ChannelUnmute: 0x43,
  Follow: 0x34,
  Unfollow: 0x35,
  DeviceEncBinding: 0x36,
  DeviceEncRevoke: 0x37,
  // E2E key-recovery vault (P3 / protocol §2.5)
  KeyVaultSync: 0x38,
  // Key vault v2: random root key + slots (protocol §2.5.1, l2-node 0.156.0+)
  KeyVaultSyncV2: 0x3A,
  DeletionRequest: 0x50,
  // E2E per-device key delivery (DMs + channels) — spec 8.1.1 / 8.2
  ChannelKeyEnvelope: 0x61,
  // Channel Administration
  ChannelAddModerator: 0x14,
  ChannelRemoveModerator: 0x15,
  ChannelKick: 0x16,
  ChannelBan: 0x17,
  ChannelUnban: 0x18,
  ChannelPinMessage: 0x19,
  ChannelUnpinMessage: 0x1a,
  ChannelInvite: 0x1b,
  ChannelDelete: 0x1c,
  // News Engagement
  NewsReaction: 0x24,
  NewsRepost: 0x25,
} as const;

/**
 * Reverse map: numeric `msg_type` → Rust enum variant NAME string.
 *
 * rmp-serde deserializes C-like enums from their variant NAME (string), not the
 * discriminant integer, so an envelope's `msg_type` must be the name. This map is
 * DERIVED from {@link MessageType} so it can never drift out of sync with the enum
 * — adding a new type here is automatic. (A hand-maintained copy previously omitted
 * `KeyVaultSync`, which silently broke every P3 vault backup with "Unknown message
 * type: 56".) Single source of truth for both `envelope.ts` and `encryption.ts`.
 */
export const MSG_TYPE_NAME: Record<number, string> = Object.fromEntries(
  Object.entries(MessageType).map(([name, value]) => [value, name]),
);

/**
 * The global-news message types, as numeric `msg_type` values.
 *
 * DERIVED from {@link MessageType} so a new news type can't be forgotten here.
 */
export const NEWS_MSG_TYPES: ReadonlySet<number> = new Set([
  MessageType.NewsPost,
  MessageType.NewsEdit,
  MessageType.NewsDelete,
  MessageType.NewsComment,
  MessageType.NewsReaction,
  MessageType.NewsRepost,
]);

/**
 * Whether a WS/REST envelope belongs to the global news feed.
 *
 * Accepts BOTH representations of `msg_type`, which is the whole reason this
 * helper exists: the signed wire envelope carries the numeric discriminant, but
 * the node's enriched read/WS JSON serializes the Rust enum by variant NAME, so
 * the same logical field arrives as `0x20` in one place and `"NewsPost"` in
 * another. {@link Envelope} types it as `number`, which is only half true —
 * comparing it against a number alone silently never matches a WS frame.
 *
 * Use this rather than hand-rolling the check per client; getting it wrong fails
 * closed and silently (the live update just never fires).
 */
export function isNewsEnvelope(envelope: unknown): boolean {
  if (!envelope || typeof envelope !== 'object') return false;
  const t = (envelope as { msg_type?: unknown }).msg_type;
  if (typeof t === 'number') return NEWS_MSG_TYPES.has(t);
  if (typeof t === 'string') {
    const code = (MessageType as Record<string, number>)[t];
    return typeof code === 'number' && NEWS_MSG_TYPES.has(code);
  }
  return false;
}

/** Follow payload. */
export interface FollowPayload {
  target: string;
}

/** Unfollow payload. */
export interface UnfollowPayload {
  target: string;
}

/** Follower/following list response. */
export interface FollowerListResponse {
  followers?: string[];
  following?: string[];
  total: number;
  page: number;
}

/** Personal feed response. */
export interface FeedResponse {
  posts: Envelope[];
  total: number;
  page: number;
  /** See {@link NewsResponse.has_more}. Absent on l2-node < 0.123.0. */
  has_more?: boolean;
}

/** Pagination options. */
export interface PaginationOptions {
  page?: number;
  limit?: number;
}

/** News post detail response (GET /api/v1/news/:msg_id). */
export interface NewsPostResponse {
  post: Envelope;
  comments: Envelope[];
}

/** Profile update data for PUT /api/v1/profile. */
export interface ProfileUpdateData {
  display_name?: string;
  avatar_cid?: string;
  bio?: string;
  /**
   * Self-declared bot identity (protocol §3.11).
   *
   * Omitting it means UNCHANGED — never "clear" — so an ordinary display-name
   * edit cannot wipe a bot's command list. Clear explicitly with
   * `is_bot: false`.
   */
  bot?: BotDescriptor;
}

/** DM conversations list response. */
export interface DmConversationsResponse {
  conversations: DmConversation[];
  total: number;
}

/** DM messages response. */
export interface DmMessagesResponse {
  messages: Envelope[];
  has_more: boolean;
}

/** Notification from the L2 node. */
export interface Notification {
  type: 'mention' | 'dm' | 'follow' | 'reply' | 'channel_invite';
  msg_id?: string;
  channel_id?: string;
  /**
   * Display name of the channel, present on `channel_invite` (l2-node
   * 0.128.0+) so a consumer can log/show which channel without a second
   * fetch. Not populated on other notification types today.
   *
   * Typed `| null` alongside `?:` because the node's notification JSON
   * splices an `Option<String>` straight into `serde_json::json!`, which
   * serializes `None` as JSON `null` rather than omitting the key — a
   * consumer checking only `!== undefined` will let a real wire `null`
   * through. This is the NORMAL case, not an edge case, whenever the
   * channel is one the node has no local record for (e.g. the invitee's own
   * node hasn't federated it yet — exactly the case `anchor_node` below
   * exists to resolve).
   */
  channel_name?: string | null;
  /**
   * Host node API endpoint for the invited channel, present on
   * `channel_invite` when the inviter's client set it (l2-node 0.130.0+,
   * cross-node invite delivery fix) — a private channel is host-node-scoped,
   * so a consumer whose own node has never heard of it can pass this
   * straight to `federateChannel` before joining. Absent when the inviter's
   * own node URL wasn't a public `https://` address, or on older nodes.
   * Also typed `| null` for the same reason as `channel_name` above.
   */
  anchor_node?: string | null;
  /**
   * Standard base64 of the raw, signed `ChannelInvite` envelope, present on
   * `channel_invite` (l2-node 0.140.0+, private join gate). Attach the decoded
   * bytes, unchanged, to `joinChannel(id, { invite })` /
   * `federateChannel(id, host, { invite })` — a Private channel join is
   * rejected without it. Use `findPendingInvite` / `selectPendingInvite`
   * rather than reading this by hand.
   *
   * The node omits the key when it has no envelope; `| null` is kept
   * defensively (see `channel_name`), and `getNotifications` normalizes a
   * wire `null` to an absent key.
   */
  invite_envelope?: string | null;
  /**
   * Effective expiry of that invite (unix ms), as computed by the node —
   * a display hint only; the signed envelope is authoritative. Same
   * omit-when-absent / null-normalized rules as `invite_envelope`.
   */
  invite_expires_at?: number | null;
  from: string;
  timestamp: number;
  preview?: string;
}

/** Options for `OgmaraClient.inviteUser`. */
export interface InviteUserOptions {
  /**
   * Invite validity in ms. Default 7 days (`DEFAULT_INVITE_TTL_MS`); must be
   * an integer between `MIN_INVITE_TTL_MS` (1 min) and `MAX_INVITE_TTL_MS`
   * (14 days).
   */
  ttlMs?: number;
}

/** Result of `OgmaraClient.inviteUser`. */
export interface InviteUserResult {
  /**
   * Raw signed `ChannelInvite` envelope — the invitee needs these exact
   * bytes to join. Feed to `buildPrivateChannelInviteUrl` for a personal link.
   */
  inviteEnvelope: Uint8Array;
  /** Explicit expiry signed into the invite (unix ms). */
  expiresAt: number;
  /**
   * Whether a creator-signed moderator grant was bundled. Always false for
   * the channel creator (not needed). False for a moderator only when the
   * node has no grant endpoint / no grant on record (404) — such an invite is
   * accepted only by nodes that already list the inviter as a moderator.
   */
  inviterGrantAttached: boolean;
}

/** Options for `buildInvite`. Both fields are omitted from the payload when undefined. */
export interface BuildInviteOptions {
  /**
   * Host node URL hint (`anchor_node`). Equivalent to `buildInvite`'s
   * positional `anchorNode` argument (spec 05 §8.4 form); passing both with
   * different values throws.
   */
  anchorNode?: string;
  /** Explicit expiry (unix ms). Must be in the future and at most 14 days ahead. */
  expiresAt?: number;
  /**
   * Raw creator-signed `ChannelAddModerator` envelope naming the inviter
   * (≤ 1024 bytes). Omit when the inviter is the channel creator.
   */
  inviterGrant?: Uint8Array;
}

/** Options for `buildChannelJoin` / `OgmaraClient.joinChannel`. */
export interface ChannelJoinOptions {
  /**
   * Raw signed `ChannelInvite` envelope (≤ 2048 bytes), exactly as received.
   * Required by l2-node 0.140.0+ to join a Private channel; ignored for
   * Public/ReadPublic channels.
   */
  invite?: Uint8Array;
}

/** Options for `OgmaraClient.federateChannel`. */
export interface FederateChannelOptions {
  /**
   * Raw signed `ChannelInvite` envelope (≤ 2048 bytes). Required by l2-node
   * 0.140.0+ unless the caller is already a member or the creator. Sent as
   * standard base64 in the JSON body's `invite` field.
   */
  invite?: Uint8Array;
}

/** Notifications list response. */
export interface NotificationsResponse {
  notifications: Notification[];
}

/** Channel creation data for POST /api/v1/channels. */
export interface ChannelCreateData {
  /**
   * SC-assigned sequential channel ID for Public/ReadPublic. Omit for
   * Private (`channelType === 2`) — `OgmaraClient.createChannel` derives
   * it (and `idDerivationTs`) via `derivePrivateChannelId`, the one
   * canonical derivation site (`docs/specs/05-clients.md`
   * §private-channel-creation). Required for Public/ReadPublic.
   */
  channelId?: number;
  /**
   * Private-channel-only, set automatically by `createChannel` when it
   * derives `channelId` — the millisecond timestamp used as the third
   * input of the derivation. l2-node (0.139.0+) verifies this against
   * the claimed `channelId`; omitting it on a Private create is only
   * accepted by nodes that already know the channel (legacy backfill),
   * never on first sight. Setting this directly (bypassing
   * `createChannel`'s derivation) is for advanced/offline signing only —
   * it MUST be the exact timestamp that was hashed into `channelId`.
   */
  idDerivationTs?: number;
  /** Unique slug (matches SC), max 64 chars. */
  slug: string;
  /** Channel type: 0 = Public, 1 = ReadPublic, 2 = Private. */
  channelType?: number;
  /** Human-readable name, max 64 chars. */
  displayName?: string;
  /** Channel description, max 256 chars. */
  description?: string;
  /** Human-readable moderation rules. */
  rules?: string;
  /**
   * P4: E2E-encrypt this channel's message content. Private channels are always
   * encrypted regardless; for new Public/ReadPublic channels updated clients send
   * `true` (encryption forced on). Omit on legacy plaintext channels.
   */
  encryptionEnabled?: boolean;
  /** P4 D3 history visibility: 0 = ForwardOnly, 1 = FullHistory. */
  historyVisibility?: number;
}

/** Channel update data for modifying channel info. */
export interface ChannelUpdateData {
  channelId: number;
  displayName?: string;
  description?: string;
  logoCid?: string;
  bannerCid?: string;
  websiteUrl?: string;
  tags?: string[];
  rules?: string;
  /**
   * Flip the runtime channel type. Only `Public` (0) ⇄ `ReadPublic` (1) is
   * accepted; the L2 node rejects flips to/from `Private` (2). Omit to leave
   * the type unchanged.
   */
  channelType?: number;
  /**
   * Toggle threaded posting mode. Affects rendering and pagination only —
   * past messages remain readable in either mode. Omit to leave unchanged.
   */
  threadsEnabled?: boolean;
}

/** Channel mute data for muting a user. */
export interface ChannelMuteData {
  channelId: number;
  targetUser: string;
  /** Duration in seconds (0 = permanent). */
  durationSecs?: number;
  reason?: string;
}

/** Channel unmute data for reversing a mute (l2-node 0.93.0+, audit W30). */
export interface ChannelUnmuteData {
  channelId: number;
  targetUser: string;
}

/** Channel creation response. */
export interface ChannelCreateResponse {
  ok: true;
  channel_id: number;
}

/** User profile response (GET /api/v1/users/:address). */
export interface UserProfileResponse {
  user: User;
  post_count: number;
  channel_count: number;
  follower_count: number;
  following_count: number;
}

/** User posts response (GET /api/v1/users/:address/posts). */
export interface UserPostsResponse {
  posts: Envelope[];
  total: number;
  page: number;
}

/** Moderation reports response (GET /api/v1/moderation/reports). */
export interface ModerationReportsResponse {
  reports: Envelope[];
  counter_votes: Envelope[];
  current_score: number;
  auto_flags: string[];
}

/** Moderation user trust response (GET /api/v1/moderation/user/:address). */
export interface ModerationUserResponse {
  reports_against: number;
  reports_confirmed: number;
  counter_votes_received: number;
  reporter_reputation: number;
  overall_trust_score: number;
}

/** Account export response. */
export interface AccountExportResponse {
  profile: User;
  messages: Envelope[];
  posts: Envelope[];
  dms: Envelope[];
  channels: number[];
}

// --- News Engagement types ---

/** Reaction info for a specific emoji. */
export interface ReactionInfo {
  count: number;
  user_reacted?: boolean;
}

/** News reactions response. */
export interface NewsReactionsResponse {
  reactions: Record<string, ReactionInfo>;
}

/** Reaction payload for sending. */
export interface ReactionPayload {
  target_id: string;
  channel_id?: number;
  emoji: string;
  remove: boolean;
}

/** News repost payload for sending. */
export interface NewsRepostPayload {
  original_id: string;
  original_author: string;
  comment?: string;
}

/** Reposts list response. */
export interface RepostsResponse {
  reposters: string[];
  total: number;
}

/** Bookmarks list response. */
export interface BookmarksResponse {
  bookmarks: Envelope[];
  total: number;
}

// --- Channel Administration types ---

/** Moderator permissions. */
export interface ModeratorPermissions {
  can_mute: boolean;
  can_kick: boolean;
  can_ban: boolean;
  can_pin: boolean;
  can_edit_info: boolean;
  can_delete_msgs: boolean;
}

/** Channel member info. */
export interface ChannelMember {
  address: string;
  role: 'creator' | 'moderator' | 'member';
  joined_at: number;
  permissions?: ModeratorPermissions;
}

/** Channel members response. */
export interface ChannelMembersResponse {
  members: ChannelMember[];
  total: number;
}

/** Channel pins response. */
export interface ChannelPinsResponse {
  pinned_messages: Envelope[];
}

/** Channel bans response. */
export interface ChannelBansResponse {
  bans: {
    address: string;
    reason?: string;
    duration_secs?: number;
    banned_at?: number;
    banned_by?: string;
  }[];
}

// --- Device Identity ---

/** Request body for device registration. */
export interface RegisterDeviceRequest {
  device_pubkey_hex: string;
  wallet_address: string;
  wallet_signature: string;
  timestamp: number;
  /**
   * Device proof-of-possession: the device key's Ed25519 signature (Klever
   * message format, hex) over the SAME claim string the wallet signed. Sent
   * by `registerDevice`; the node verifies wallet + device signatures and,
   * when both pass, gossips a free, unforgeable dual-signed delegation
   * (P-0, node 0.49.0+).
   */
  device_signature?: string;
}

/** Response from device registration. */
export interface RegisterDeviceResponse {
  ok: boolean;
  device_address: string;
  wallet_address: string;
}

/** A registered device in the list response. */
export interface DeviceInfo {
  device_address: string;
  device_pubkey_hex: string;
  registered_at: number;
}

/** Response from listing devices. */
export interface ListDevicesResponse {
  wallet_address: string;
  devices: DeviceInfo[];
  total: number;
}

/** Response from device revocation. */
export interface RevokeDeviceResponse {
  ok: boolean;
  device_address: string;
}

/** A device encryption-key directory record (E2E P0, protocol §2.4). */
export interface DeviceEncKeyRecord {
  /** Device X25519 encryption public key, hex (32 bytes). */
  enc_pub: string;
  /** Device Ed25519 signing public key, hex (32 bytes). */
  device_id: string;
  /** Unix ms when the binding was authorized. */
  created_at: number;
  /** Signed timestamp of the binding (the `{ts}` of the bind claim). */
  ts?: number;
  /** Always false in served rows (tombstones are not served). */
  revoked?: boolean;
  /**
   * l2-node 0.142.0+: `true` when the row carries the wallet's
   * `wallet_signature` over
   * `ogmara-enc-bind:{network}:{enc_pub}:{device_id}:{wallet}:{ts}` — verify it
   * with `verifyEncKeyBinding` before wrapping a key to it. `false` = bound
   * before 0.142.0 (no signature retained); absent = an older node.
   */
  bound?: boolean;
  /** Standard base64, 64 bytes; present only when `bound` is true. */
  wallet_signature?: string;
  /**
   * l2-node 0.156.0+: which claim string `wallet_signature` covers — 1 =
   * `ogmara-enc-bind:…`, 2 = `ogmara-enc-bind-v2:…` (then `kem_alg`/`kem_pub`
   * are that binding's). Absent = an older node (v1).
   */
  claim_version?: number;
  /** l2-node 0.156.0+: the device's KEM algorithm (1 = X-Wing-768). */
  kem_alg?: number;
  /** l2-node 0.156.0+: the device's X-Wing public key, hex (2432 chars). */
  kem_pub?: string;
  /** l2-node 0.156.0+: envelope timestamp of the v2 binding that set `kem_*`. */
  kem_ts?: number;
  /** l2-node 0.156.0+: wallet signature (std base64, 64 bytes) over the v2 claim at `kem_ts`. */
  kem_wallet_signature?: string;
  /**
   * l2-node 0.156.0+: `true` when the node verified the KEM key's v2 binding for
   * this row's `device_id`. Verify it yourself with `verifyEncKeyKem` before
   * wrapping to `kem_pub`.
   */
  kem_bound?: boolean;
}

/**
 * A device-claim object served in `member-proofs` `device_claims` (l2-node
 * 0.142.0, plan §6). Built ONLY from stored dual-signed `DeviceDelegation`
 * envelopes. UNVERIFIED as received — see `verifyDeviceClaimObject`.
 */
export interface DeviceClaimObject {
  /** `ogd1…` address of the device. */
  device_address: string;
  /** 64 lowercase hex chars — the device's Ed25519 public key. */
  device_pubkey: string;
  /** The `klv1…` wallet that delegated the device. */
  wallet: string;
  /** ≤ 4 newest delegations, each signed by the wallet AND the device. */
  delegations: { timestamp: number; wallet_signature: string; device_signature: string }[];
  /** ≤ 4 newest raw `DeviceRevocation` envelopes naming the device (standard base64). */
  revocations: string[];
}

/** One member's entry in a `member-proofs` response. */
export interface MemberProofEntry {
  address: string;
  /** Whether the node holds a membership row for the address. */
  member: boolean;
  basis: 'creator' | 'invite' | 'legacy' | 'unavailable';
  /** Why `unavailable`: `not_member`, `no_join`, `oversized_evidence` or `truncated`. */
  reason: string | null;
  /** Standard base64 raw newest `ChannelJoin`. */
  join: string | null;
  /** ≤ 16 newest Kick/Ban envelopes targeting the address (standard base64). */
  removals: string[];
  /** Resolved author of the join's embedded invite (a hint — the verifier resolves it itself). */
  inviter: string | null;
}

/**
 * Response of `POST /api/v1/channels/{id}/member-proofs` (l2-node 0.142.0).
 * Every envelope is raw, signed evidence the client re-verifies with
 * `verifyPrivateMemberProof` — the node vouches for nothing.
 */
export interface MemberProofsResponse {
  channel_id: number;
  /** The node's creator hint (not trusted — the verifier derives it from `channel_create`). */
  creator: string | null;
  /** Standard base64 raw `ChannelCreate`. */
  channel_create: string | null;
  /** True when the evidence budget ran out; members from that point are `unavailable`/`truncated`. */
  truncated: boolean;
  members: MemberProofEntry[];
  /** Creator-signed `ChannelAddModerator` envelopes per moderator (≤ 4 newest). */
  moderator_grants: Record<string, string[]>;
  /** `ChannelRemoveModerator` envelopes per inviter (≤ 16 newest). */
  moderator_removals: Record<string, string[]>;
  /** Device-claim objects keyed by device address. */
  device_claims: Record<string, DeviceClaimObject>;
}

/** Response from `GET /api/v1/users/{address}/enc-keys`. */
export interface EncKeysResponse {
  address: string;
  keys: DeviceEncKeyRecord[];
}

/** A stored per-device wrapped key envelope (E2E P1, spec §8.1.1 / 8.2). */
export interface KeyEnvelopeRecord {
  /** ECIES ephemeral X25519 pubkey, hex. */
  eph_pub: string;
  /** AEAD nonce, hex (24 bytes). */
  nonce: string;
  /** ECIES-wrapped key bytes, hex (48 bytes). */
  wrapped: string;
  /** l2-node 0.156.0+: `1` for a hybrid X-Wing wrap (then `eph_pub` is all zero); absent = classic. */
  wrap_alg?: number | null;
  /** l2-node 0.156.0+: X-Wing ciphertext, hex (2240 chars), for `wrap_alg: 1`. */
  kem_ct?: string | null;
  epoch: number;
  scope_kind: number;
  /** Wallet that published the envelope. */
  author: string;
  timestamp: number;
  /** Channel scope, l2-node 0.143.0+: the key commitment (hex, 32 bytes). Absent on legacy rows. */
  key_commitment?: string | null;
  /** Channel scope, l2-node 0.143.0+: the per-key establishment timestamp (ms). */
  key_ts?: number | null;
  /** l2-node 0.143.0+: msg_id (hex) of the stored 0x61 envelope. */
  msg_id?: string | null;
  /**
   * `?proof=1` only (l2-node 0.143.0+): the raw signed 0x61 envelope (standard
   * base64), so the recipient can verify the AUTHOR instead of trusting the
   * node — see `verifyChannelKeyWrap`.
   */
  signed_envelope?: string | null;
  /** `?proof=1` only: the device claim when the envelope was signed by a device key (else null). */
  device_claim?: DeviceClaimObject | null;
}

/** Arbitration state of one `(channel scope, epoch)` on a node (l2-node 0.143.0+). */
export type KeyCommitmentState = 'none' | 'legacy' | 'arbitrated';

/**
 * Response of `GET /api/v1/channels/{id}/key-commitment?epoch=N` (l2-node
 * 0.143.0+, member-only). Validated by `OgmaraClient.getKeyCommitment`.
 */
export interface KeyCommitmentInfo {
  channel_id: number;
  epoch: number;
  state: KeyCommitmentState;
  /** Winning commitment (hex) — present when `state === 'arbitrated'`. */
  key_commitment?: string;
  key_ts?: number;
  /** Resolved wallet of the winner's publisher. */
  author?: string;
  /** msg_id (hex) of the winning envelope the node recorded. */
  msg_id?: string;
  /** Node-clock ms when the current winner was recorded. */
  recorded_at?: number;
  /** True once `recorded_at + finality_ms` has passed: the winner can no longer be superseded on this node. */
  final: boolean;
  /** The node's finality horizon (120000). */
  finality_ms: number;
}

/** The winner carried by a 409 `key_commitment_conflict` body. */
export interface KeyCommitmentWinner {
  key_commitment: string;
  key_ts: number;
  author: string;
  msg_id: string;
  final: boolean;
}

/** Result of `OgmaraClient.publishChannelKeyEnvelope`. */
export interface PublishChannelKeyResult {
  /**
   * `stored` — new row; `already_present` — the slot already held a wrap of
   * the SAME commitment (first-write-wins per device); `duplicate` — the exact
   * envelope (msg_id) already exists (plain-text 409). `stored` and
   * `already_present` are success. `duplicate` is NOT proof of a stored wrap:
   * a superseded loser's envelope stays in the node's message store after its
   * wrap is deleted — confirm with `getKeyCommitment` (still our commitment)
   * and, for our own slot, `verifyChannelKeyWrap` (`establishEpochKey` does).
   * A pre-0.143 node that omits `key_status` reports `stored`.
   */
  status: 'stored' | 'already_present' | 'duplicate';
  /** msg_id (hex) from the node, when it returned one. */
  msgId?: string;
}

/** Response from `GET /api/v1/keys/{key_scope}`. */
export interface KeyEnvelopeResponse {
  key_scope: string;
  epoch: number | null;
  envelope: KeyEnvelopeRecord | null;
}

// --- v0.11.0 Message Action types ---

/** Chat message edit data. */
export interface ChatEditData {
  channelId: number;
  msgId: string;   // hex msg_id of original message
  content: string; // new content
  /**
   * The button lifecycle mechanism (protocol §3.7): `undefined` leaves the
   * stored button row UNCHANGED; `[]` explicitly CLEARS it; a non-empty array
   * REPLACES it wholesale. This is how a bot disables/replaces buttons after
   * use, or swaps in a sub-menu in place — there is no protocol-level expiry.
   */
  buttons?: ButtonRow[];
}

/** Chat message delete data. */
export interface ChatDeleteData {
  channelId: number;
  msgId: string; // hex msg_id of message to delete
}

/** Chat message reaction data. */
export interface ChatReactionData {
  channelId: number;
  msgId: string; // hex msg_id of target message
  emoji: string;
  remove: boolean;
}

/** DM delete data. */
export interface DirectMessageDeleteData {
  recipient: string;
  msgId: string;
}

/** DM reaction data. */
export interface DirectMessageReactionData {
  recipient: string;
  msgId: string;
  emoji: string;
  remove: boolean;
}

/** News edit data. */
export interface NewsEditData {
  msgId: string;
  title?: string;
  content: string;
  tags?: string[];
  /**
   * Attachments to include with the edited post. The L2 node replaces
   * the stored post payload with the contents of the edit envelope, so
   * callers MUST pass the full list of attachments they want the
   * post to keep (typically: the original attachments unchanged, or a
   * modified list). Omitting this field is interpreted as "no
   * attachments" and the post's existing attachments will be lost.
   */
  attachments?: Attachment[];
}

/** News delete data. */
export interface NewsDeleteData {
  msgId: string;
}

/** Settings sync data for cross-device settings. */
export interface SettingsSyncData {
  /** AES-256-GCM ciphertext (raw bytes). */
  encrypted_settings: Uint8Array;
  /** AES-GCM nonce (12 bytes). */
  nonce: Uint8Array;
  /** Encryption key epoch. */
  key_epoch: number;
  /**
   * Content "last edited at" — ms epoch, cleartext. The max `updatedAt` across
   * the synced objects inside the (encrypted) blob. The L2 node uses it as the
   * last-writer-wins key when the same wallet's blob arrives from two devices or
   * via the profile-topic gossip relay (l2-node 0.125.0+). Omit → the node
   * falls back to the signed envelope timestamp; always set it when you can, so
   * re-uploading an older copy to seed a fresh node can't roll newer content
   * back.
   */
  updated_at?: number;
}

/** Report data for moderation. */
export interface ReportData {
  targetId: string;
  /** Free-text details (max 256 chars). */
  details: string;
  /** Report reason category — maps to L2 node ReportReason enum. */
  category: 'spam' | 'scam' | 'harassment' | 'illegal' | 'impersonation' | 'misrated' | 'other';
}

/** Counter-vote data against a moderation report. */
export interface CounterVoteData {
  reportId: string;
  reason?: string;
}

/** Settings sync response (GET). */
export interface SettingsSyncResponse {
  encrypted_settings: number[];
  nonce: number[];
  key_epoch: number;
}

/**
 * Key-recovery vault payload (E2E P3). The `encrypted_vault` is XChaCha20-Poly1305
 * ciphertext of `msgpack(keyring)`, sealed under a wallet-derived backup key the
 * node never holds. See {@link sealKeyVault} / {@link buildKeyVaultSync}.
 */
export interface KeyVaultSyncData {
  /** XChaCha20-Poly1305 ciphertext (raw bytes). */
  encrypted_vault: Uint8Array;
  /** XChaCha20-Poly1305 nonce (24 bytes). */
  nonce: Uint8Array;
  /** Vault payload format version (currently 1). */
  format_version: number;
  /**
   * Write time — ms epoch, cleartext. The L2 node's last-writer-wins key across
   * devices and the profile-topic gossip relay (l2-node 0.125.0+). Omit → the
   * node falls back to the signed envelope timestamp.
   */
  updated_at?: number;
}

/** Key-recovery vault response (GET /api/v1/key-vault). */
export interface KeyVaultResponse {
  encrypted_vault: number[];
  nonce: number[];
  format_version: number;
}

/** Extended channel detail response (with admin data). */
export interface ChannelDetailResponse {
  channel: Channel & {
    logo_cid?: string;
    banner_cid?: string;
    website_url?: string;
    tags?: string[];
    moderator_count?: number;
  };
  moderators?: string[];
  pinned_messages?: Envelope[];
  message_count?: number;
  member_count?: number;
}
