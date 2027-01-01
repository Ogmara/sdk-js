/**
 * Ogmara API client — HTTP client for all L2 node REST endpoints.
 *
 * Supports both public (no auth) and authenticated (Klever wallet signature)
 * endpoints. Handles node failover via discovered node lists.
 *
 * @example
 * ```ts
 * import { OgmaraClient } from '@ogmara/sdk';
 *
 * const client = new OgmaraClient({ nodeUrl: 'http://localhost:41721' });
 * const health = await client.health();
 * console.log(`Node v${health.version}, ${health.peers} peers`);
 *
 * const channels = await client.listChannels();
 * channels.channels.forEach(ch => console.log(`#${ch.channel_id} ${ch.slug}`));
 * ```
 */

import { stripBlobMetadata } from './mediaMetadata';
import { uploadTimeoutMs } from './uploadLimit';
import { assertNodeBinding, type WalletSigner, type AuthHeaders, type NodeBinding } from './auth';
import type { PowChallenge, PowResult } from './pow';
import type { StateProof, StateProofQuery } from './stateProof';
import { stateRecordKey } from './stateProof';
import { solveChallengeAsync } from './pow';
import { addressToPubkey } from './encryption';
import { normalizeHashtag, validateNodeUrl } from './utils';
import { HEALTH_PATH, httpsUpgrade, nodeFetch } from './nodeFetch';
import { NodeBindingSource, NodeMismatchError, checkNodeIdentity } from './nodeIdentity';
import { normalizeMsgId } from './permalink';
import { derivePrivateChannelId } from './channelId';
import {
  DEFAULT_INVITE_TTL_MS,
  MAX_INVITE_TTL_MS,
  MIN_INVITE_TTL_MS,
  MAX_INVITER_GRANT_BYTES,
  assertInviteBytes,
  base64ToBytes,
  bytesToBase64,
  decodeChannelInvite,
  isPlausibleModeratorGrant,
  selectPendingInvite,
  type PendingInvite,
} from './invite';
import {
  buildChatMessage,
  buildNewsPost,
  buildNewsComment,
  buildProfileUpdate,
  buildFollow,
  buildUnfollow,
  buildReaction,
  buildRepost,
  buildAddModerator,
  buildRemoveModerator,
  buildKick,
  buildBan,
  buildUnban,
  buildPin,
  buildUnpin,
  buildInvite,
  buildChannelCreate,
  buildChannelUpdate,
  buildChannelJoin,
  buildChannelLeave,
  buildChannelDelete,
  buildChannelMute,
  buildChannelUnmute,
  buildChatEdit,
  buildChatDelete,
  buildChatReaction,
  buildDmDelete,
  buildDmReaction,
  buildNewsEdit,
  buildNewsDelete,
  buildSettingsSync,
  buildKeyVaultSync,
  buildKeyVaultSyncV2,
  buildReport,
  buildCounterVote,
  buildDeviceRevocation,
  buildDeletionRequest,
} from './envelope';
import type {
  Health,
  RegistrationInfo,
  NetworkStats,
  Channel,
  NewsCommentData,
  ChannelsResponse,
  ListChannelsOptions,
  MessagesResponse,
  ChannelMessagesOptions,
  NewsResponse,
  NewsFeedOptions,
  HotTopicsOptions,
  HotTopicsResponse,
  ClientConfig,
  NodeInfo,
  FollowerListResponse,
  FeedResponse,
  PaginationOptions,
  NewsPostResponse,
  UploadResult,
  ProfileUpdateData,
  ChatMessageData,
  NewsPostData,
  Attachment,
  ButtonRow,
  DmConversationsResponse,
  DmMessagesResponse,
  Notification,
  NotificationsResponse,
  ChannelCreateResponse,
  UserProfileResponse,
  UserPostsResponse,
  UserSearchResponse,
  AccountExportResponse,
  ModerationReportsResponse,
  ModerationUserResponse,
  NewsReactionsResponse,
  RepostsResponse,
  BookmarksResponse,
  ChannelMembersResponse,
  ChannelBotsResponse,
  BotDescriptor,
  ChannelPinsResponse,
  ChannelBansResponse,
  ChannelDetailResponse,
  ModeratorPermissions,
  ChannelCreateData,
  ChannelUpdateData,
  ChannelMuteData,
  ChannelUnmuteData,
  RegisterDeviceRequest,
  RegisterDeviceResponse,
  RevokeDeviceResponse,
  ListDevicesResponse,
  EncKeysResponse,
  KeyEnvelopeResponse,
  ChatEditData,
  ChatDeleteData,
  ChatReactionData,
  DirectMessageDeleteData,
  DirectMessageReactionData,
  NewsEditData,
  NewsDeleteData,
  SettingsSyncData,
  SettingsSyncResponse,
  KeyVaultSyncData,
  KeyVaultResponse,
  ReportData,
  CounterVoteData,
  NetworkIdentity,
  PresenceRecord,
  PresenceResponse,
  KnownNode,
  InviteUserOptions,
  InviteUserResult,
  ChannelJoinOptions,
  FederateChannelOptions,
  MemberProofsResponse,
  KeyCommitmentInfo,
  PublishChannelKeyResult,
} from './types';
import type { KeyVaultV2Response, KeyVaultV2SyncData } from './keyVaultV2';
import {
  classifyKeyEnvelopeResponse,
  parseKeyCommitmentInfo,
  KeyEnvelopeRejectedError,
  KeyEnvelopeTransientError,
} from './channelKeyCommit';
import {
  MemberProofsError,
  MAX_MEMBER_PROOF_ADDRESSES,
  MAX_MEMBER_PROOFS_RESPONSE_BYTES,
} from './privateChannelProof';

/**
 * Spec 5 §1.1 trust score derivation (locked in spec 13 §10.8 /
 * planning doc §4.2). Returns an integer in [0, 100].
 *
 * Contributions:
 *  - +50 if `attestation` includes "on-chain" (i.e., `on-chain` or `both`)
 *  - +30 if the node anchored within the last 7 days (`anchoring === true`)
 *  - +10 if `attestation === "both"` (cross-source consistency bonus)
 *  - +10 if `reachable_probe_at` is set and within the last 24 hours
 *
 * The function is pure and exported separately so callers can
 * re-score nodes after an external reachability probe lands
 * without re-fetching the whole list.
 */
export function computeTrustScore(node: KnownNode): number {
  let s = 0;
  if (node.attestation === 'on-chain' || node.attestation === 'both') s += 50;
  if (node.anchoring) s += 30;
  if (node.attestation === 'both') s += 10;
  if (
    typeof node.reachable_probe_at === 'number' &&
    Date.now() - node.reachable_probe_at < 86_400_000
  ) {
    s += 10;
  }
  return Math.min(100, s);
}

/**
 * Hard ceiling on any single HTTP response body this client reads, to bound
 * memory use against a large (malicious, compromised, or merely buggy) node
 * response. `resp.json()`/`resp.text()` called directly have no such cap and
 * will buffer an arbitrarily large body — a slow drip within the request
 * timeout, or a fast response on localhost/LAN, before ever returning
 * control to caller code (audit 2026-08 finding 4). Generous: real
 * responses are KB-sized; even a large media/post list stays well under 1 MB.
 */
export const MAX_RESPONSE_BYTES = 100 * 1024 * 1024; // 100 MB

/**
 * Read a `Response` body as text with the {@link MAX_RESPONSE_BYTES} cap.
 *
 * Rejects immediately on a `Content-Length` that already declares more than
 * the cap. Where the runtime exposes a streaming `Response.body` (browser,
 * Tauri — React Native's fetch does not always), reads incrementally and
 * aborts as soon as the cap is crossed, so the cap holds even against a
 * chunked response with no (or an understated) `Content-Length`. Falls back
 * to a single bounded `resp.text()` read plus a post-hoc length check
 * otherwise — still caught, just after one full read rather than mid-stream.
 */
export async function boundedText(resp: Response, maxBytes: number = MAX_RESPONSE_BYTES): Promise<string> {
  const declaredLen = resp.headers.get('content-length');
  if (declaredLen && Number(declaredLen) > maxBytes) {
    throw new Error(`response too large (${declaredLen} bytes, limit ${maxBytes})`);
  }
  const body = resp.body as ReadableStream<Uint8Array> | null;
  if (body && typeof body.getReader === 'function') {
    const reader = body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new Error(`response too large (exceeds ${maxBytes}-byte limit)`);
      }
      chunks.push(value);
    }
    const combined = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      combined.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return new TextDecoder().decode(combined);
  }
  const text = await resp.text();
  if (text.length > maxBytes) {
    throw new Error(`response too large (${text.length} bytes, limit ${maxBytes})`);
  }
  return text;
}

/**
 * Parse a `Response` body as JSON, subject to the same {@link boundedText} cap
 * (`maxBytes`, default {@link MAX_RESPONSE_BYTES}).
 */
export async function boundedJson(resp: Response, maxBytes: number = MAX_RESPONSE_BYTES): Promise<any> {
  const text = await boundedText(resp, maxBytes);
  return text ? JSON.parse(text) : undefined;
}

/** The account a request was made for: `epoch` tells whether it is still the one in use. */
interface RequestOrigin { epoch: number; account: string }

/** Longest time spent on one proof-of-work challenge. */
const MAX_POW_MS = 10 * 60_000;
/** Puzzles solved between two account changes: an account needs one or two (its device, its wallet). */
const MAX_POW_PER_ACCOUNT = 8;
/** How often one request is repeated after a proof of work: its device, its wallet, a late refusal. */
const MAX_POW_TRIES = 3;
const POW_AGAIN = 'API error (429): the node keeps asking for proof of work';

/** Ogmara SDK client for the L2 node REST API. */
export class OgmaraClient {
  private nodeUrl: string;
  private timeout: number;
  private signer?: WalletSigner;
  private knownNodes: string[] = [];

  /** The node auth signatures are meant for (audit 2026-06-07 host-binding). */
  private readonly nodeBinding: NodeBindingSource;
  private readonly expectedNodeId?: string;

  /** Addresses this node has accepted a proof of work for through this client. */
  private readonly powDone = new Set<string>();
  /** One-time guard for the getHotTopics-on-old-node warning. */
  private hotTopicsUnsupportedLogged = false;

  /**
   * Running PoW solves by the address the node named, shared across concurrent writes so
   * a burst of requests collapses to ONE challenge/solve instead of issuing many pending
   * challenges (the node takes 3 per address, then answers 503). A solve goes on after
   * an account change: dropping it would leave its challenge pending on the node, and
   * three of those keep the account from writing until they expire.
   */
  private readonly powRunning = new Map<string, { promise: Promise<void>; account: string }>();
  /** Counts account changes on this client (see {@link withSigner}). */
  private signerEpoch = 0;
  /** Puzzles solved since the last account change (bounded by {@link MAX_POW_PER_ACCOUNT}). */
  private powSolved = 0;

  /** Optional callback invoked during PoW solving with progress (hashes computed). */
  onPowProgress?: (hashes: number) => void;

  /** Optional callback invoked when PoW solving starts (for UI loading indicators). */
  onPowStart?: () => void;

  /** Optional callback invoked when PoW solving completes. */
  onPowComplete?: (elapsed_ms: number) => void;

  constructor(config: ClientConfig) {
    this.nodeUrl = config.nodeUrl.replace(/\/$/, ''); // strip trailing slash
    this.timeout = config.timeout ?? 30000;
    this.expectedNodeId = config.expectedNodeId;
    this.nodeBinding = new NodeBindingSource({
      nodeUrl: this.nodeUrl,
      expectedNetwork: config.expectedNetwork,
      expectedNodeId: config.expectedNodeId,
      // Every signed request waits for this answer, so its address is settled before
      // the first write: a redirected POST would arrive as a GET.
      health: () => {
        const asked = this.nodeUrl;
        return this.getAbsolute<Health>(`${asked}${HEALTH_PATH}`, (resp) => { this.nodeUrl = httpsUpgrade(asked, resp) ?? asked; });
      },
    });
  }

  /** Set the wallet signer for authenticated endpoints. */
  withSigner(signer: WalletSigner): this {
    const prev = this.signer;
    this.signer = signer;
    if (!prev || prev.address !== signer.address || prev.walletAddress !== signer.walletAddress) {
      // Requests under way belong to the previous account (assertSameAccount).
      this.signerEpoch++;
      this.powSolved = 0;
    }
    // Wire lazy network resolution (audit 2026-08-16 C1): envelope building
    // happens before any auth header is signed, so the signer resolves its
    // own network on first use via this callback rather than requiring every
    // caller to await node discovery up front. `getNodeBinding()` caches, so
    // this is a no-op fetch after the first call.
    signer.networkProvider = () => this.getNodeBinding().then((b) => b.network);
    return this;
  }

  /** Get the signer's address (if configured). */
  get address(): string | undefined {
    return this.signer?.address;
  }

  // --- Public endpoints ---

  /** GET /api/v1/health */
  async health(): Promise<Health> {
    return this.get('/api/v1/health');
  }

  /**
   * {@link health}, and an error if the node may not be used: it names the ID of
   * another node. For choosing a node; nothing is signed for such a node anyway.
   * A slow or missing registry delays it by 1.5 s at most. Then only what was known
   * against the node in the last ten minutes counts.
   *
   * @throws NodeMismatchError
   */
  async checkedHealth(): Promise<Health> {
    const health = await this.getAbsolute<Health>(`${this.nodeUrl}/api/v1/health`);
    const { node_id: id, network } = health;
    if (id !== undefined || network !== undefined) assertNodeBinding({ nodeId: id, network });
    if (this.expectedNodeId !== undefined) {
      if (id !== this.expectedNodeId) throw new NodeMismatchError(this.nodeUrl, id ?? '', this.expectedNodeId);
    } else if (id && network) {
      const { status, hosts } = await checkNodeIdentity(this.nodeUrl, id, network, 1_500);
      if (status === 'mismatch') throw new NodeMismatchError(this.nodeUrl, id, hosts);
    }
    return health;
  }

  /**
   * GET /api/v1/registration/info
   *
   * The live registration fee, the node/treasury split, and the operator
   * address to credit. Read this before building a `register` transaction —
   * the fee is governance-controlled and changes with no client release.
   *
   * Older nodes (pre-0.126.0) do not have this route and will 404; treat that
   * the same as `contract_configured: false` — the fee is unknown, so let the
   * transaction itself surface the real amount rather than assuming zero.
   */
  async registrationInfo(): Promise<RegistrationInfo> {
    return this.get('/api/v1/registration/info');
  }

  /**
   * GET /api/v1/state/proof (l2-node 0.148.0+, anchored root v4) — inclusion
   * proof that an on-chain user registration, channel or device delegation
   * is part of the state root sealed at an anchor height. Not trusted until
   * verified with `verifyStateProofOnChain` (or `verifyStateProof` against a
   * root you got from the chain). 404 `no_checkpoint` (nothing sealed at
   * that height) or `not_in_checkpoint`; 503 `busy` (retry shortly). Public.
   */
  async getStateProof(query: StateProofQuery): Promise<StateProof> {
    stateRecordKey(query); // validates the query (safe-integer channel id)
    const params = new URLSearchParams({ subtree: query.subtree });
    if ('address' in query) params.set('address', query.address);
    if ('channelId' in query) params.set('channel_id', String(query.channelId));
    if ('deviceKey' in query) params.set('device_key', query.deviceKey);
    if (query.height !== undefined) params.set('height', String(query.height));
    return this.get(`/api/v1/state/proof?${params.toString()}`);
  }

  /** GET /api/v1/network/stats */
  async networkStats(): Promise<NetworkStats> {
    return this.get('/api/v1/network/stats');
  }

  /** GET /api/v1/channels */
  async listChannels(
    page = 1, limit = 20, sort?: 'recent' | 'popular', options: ListChannelsOptions = {},
  ): Promise<ChannelsResponse> {
    let path = `/api/v1/channels?page=${page}&limit=${limit}`;
    if (sort) path += `&sort=${sort}`;
    if (options.after !== undefined) path += `&after=${options.after}`;
    if (options.q) path += `&q=${encodeURIComponent(options.q)}`;
    return this.get(path);
  }

  /** GET /api/v1/channels/:channelId */
  async getChannel(channelId: number): Promise<{ channel: Channel; member_count: number; message_count: number }> {
    return this.get(`/api/v1/channels/${channelId}`);
  }

  /** GET /api/v1/channels/by-slug/:slug — resolve a channel by slug.
   *  Returns the channel metadata (incl. `channel_id`), or null if the node
   *  doesn't know it yet (404). Lets the web learn a freshly-created channel's
   *  SC-assigned id by polling the node — no direct Klever RPC call (CORS). */
  async getChannelBySlug(slug: string): Promise<{ channel_id: number } & Record<string, unknown> | null> {
    try {
      return await this.get(`/api/v1/channels/by-slug/${encodeURIComponent(slug)}`);
    } catch (e: any) {
      if (typeof e?.message === 'string' && e.message.includes('404')) return null;
      throw e;
    }
  }

  /**
   * GET /api/v1/channels/:channelId/messages — a page of channel messages,
   * always oldest-first.
   *
   * Preferred form (sdk-js 0.71.0+): `getChannelMessages(id, { limit, before,
   * after, around })`. Cursors are 64-hex msg_ids, validated here (throws
   * `RangeError` on a malformed one) and sent lower-case. Precedence matches
   * the node — `around` > `after` > `before` — and only the winning cursor is
   * sent. `around` (l2-node 0.150.0+) returns a window centred on a message
   * for permalink jumps; check `target_found` and `has_more_before` /
   * `has_more_after` on the response ({@link MessagesResponse}).
   *
   * In the options form an empty-string or `null` cursor is NOT "no cursor":
   * it throws `RangeError` like any malformed id — omit the key (or pass
   * `undefined`) instead.
   *
   * Back-compat positional form `(channelId, limit = 50, before?, after?)`:
   * unchanged — no client-side validation, `after` wins over `before`.
   */
  async getChannelMessages(channelId: number, options: ChannelMessagesOptions): Promise<MessagesResponse>;
  async getChannelMessages(
    channelId: number,
    limit?: number,
    before?: string,
    after?: string,
  ): Promise<MessagesResponse>;
  async getChannelMessages(
    channelId: number,
    limitOrOptions: number | ChannelMessagesOptions = 50,
    before?: string,
    after?: string,
  ): Promise<MessagesResponse> {
    if (typeof limitOrOptions !== 'object' || limitOrOptions === null) {
      // Legacy positional path — kept byte-for-byte identical.
      const limit = limitOrOptions ?? 50;
      let path = `/api/v1/channels/${channelId}/messages?limit=${limit}`;
      if (after) path += `&after=${encodeURIComponent(after)}`;
      else if (before) path += `&before=${encodeURIComponent(before)}`;
      return this.get(path);
    }
    const o = limitOrOptions;
    const limit = o.limit ?? 50;
    if (!Number.isSafeInteger(limit) || limit < 0) {
      throw new RangeError('limit must be a non-negative integer');
    }
    const cursor = (name: 'around' | 'after' | 'before'): string | undefined => {
      const v = o[name];
      if (v === undefined) return undefined;
      const id = normalizeMsgId(v);
      if (!id) throw new RangeError(`${name} must be a 64-char hex msg_id`);
      return id;
    };
    // Validate every supplied cursor (a malformed one is a caller bug even
    // when it would lose on precedence), then send only the winner.
    const around = cursor('around');
    const afterId = cursor('after');
    const beforeId = cursor('before');
    let path = `/api/v1/channels/${channelId}/messages?limit=${limit}`;
    if (around) path += `&around=${around}`;
    else if (afterId) path += `&after=${afterId}`;
    else if (beforeId) path += `&before=${beforeId}`;
    return this.get(path);
  }

  /** POST /api/v1/channels/:channelId/read — mark channel as read. */
  async markChannelRead(channelId: number): Promise<void> {
    if (!this.signer) throw new Error('Signer required');
    await this.postJson(`/api/v1/channels/${channelId}/read`, {});
  }

  /**
   * GET /api/v1/channels/unread — get unread counts per channel.
   *
   * `unread[channelId]` is the count of unread messages (excluding own).
   * `mentions[channelId]` is the subset of those that @-mention the viewer
   * (resolved through device delegation). The `mentions` field is optional —
   * older nodes that don't set it return `undefined`, in which case clients
   * should treat it as "no mention info available" rather than zero.
   */
  async getUnreadCounts(): Promise<{
    unread: Record<string, number>;
    mentions?: Record<string, number>;
  }> {
    if (!this.signer) throw new Error('Signer required');
    return this.getAuthenticated('/api/v1/channels/unread');
  }

  /**
   * GET /api/v1/news — the global news feed, newest first.
   *
   * Back-compat positional form: `listNews(page, limit, tag)`. Preferred form:
   * pass a {@link NewsFeedOptions} object as the first argument to use cursor
   * pagination — `{ before }` for the page strictly older than a post,
   * `{ after }` for the page strictly newer (l2-node 0.123.0+). `after` wins if
   * both are set. The response's `has_more` says whether to keep paging.
   *
   * `{ tag }` filters to one hashtag; `{ tags }` is an OR-set (l2-node
   * 0.124.0+, capped at 50, wins over `tag`). Both are normalized to canonical
   * form ({@link normalizeHashtag}) client-side, so `tag: 'Klever'` matches
   * indexed `klever`.
   */
  async listNews(
    pageOrOptions: number | NewsFeedOptions = 1,
    limit = 20,
    tag?: string,
  ): Promise<NewsResponse> {
    const o: NewsFeedOptions =
      typeof pageOrOptions === 'object'
        ? pageOrOptions
        : { page: pageOrOptions, limit, tag };
    let path = `/api/v1/news?page=${o.page ?? 1}&limit=${o.limit ?? 20}`;
    const tagsList = (o.tags ?? [])
      .map((t) => normalizeHashtag(t))
      .filter((t): t is string => t !== null);
    const uniqueTags = Array.from(new Set(tagsList)).slice(0, 50);
    if (uniqueTags.length > 0) {
      path += `&tags=${encodeURIComponent(uniqueTags.join(','))}`;
    } else if (o.tag) {
      const n = normalizeHashtag(o.tag);
      if (n) path += `&tag=${encodeURIComponent(n)}`;
    }
    if (o.after) path += `&after=${encodeURIComponent(o.after)}`;
    else if (o.before) path += `&before=${encodeURIComponent(o.before)}`;
    return this.get(path);
  }

  /**
   * GET /api/v1/news/hot-topics — trending news hashtags across the network
   * over a rolling 24h window, with usage counts (l2-node 0.124.0+).
   *
   * Counts are network-wide distinct-post estimates folded from peer node
   * digests. A node too old to expose the endpoint (404) degrades to
   * `{ scope: 'local', topics: [] }` (logged once) rather than throwing — a
   * News Feed can safely call this against any node and hide the section when
   * it comes back empty. Cache the result ~60s (matches the node's own
   * server-side cache); do not poll faster.
   */
  async getHotTopics(options?: HotTopicsOptions): Promise<HotTopicsResponse> {
    const window = options?.window ?? '24h';
    const limit = options?.limit ?? 20;
    try {
      return await this.get<HotTopicsResponse>(
        `/api/v1/news/hot-topics?window=${encodeURIComponent(window)}&limit=${limit}`,
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (msg.includes('404')) {
        if (!this.hotTopicsUnsupportedLogged) {
          this.hotTopicsUnsupportedLogged = true;
          console.warn(
            '[ogmara] getHotTopics: node does not expose /api/v1/news/hot-topics ' +
              '(needs l2-node 0.124.0+) — returning an empty local result.',
          );
        }
        return { scope: 'local', topics: [] };
      }
      throw err;
    }
  }

  /** GET /api/v1/network/nodes */
  async listNodes(page = 1, limit = 20): Promise<{ nodes: NodeInfo[]; total: number }> {
    return this.get(`/api/v1/network/nodes?page=${page}&limit=${limit}`);
  }

  /**
   * GET /api/v1/network/identity (l2-node 0.48.0+, spec 03 §4.1).
   *
   * Lightweight self-description used by the Reachable probe in consumer
   * UIs (spec 13 §10.9). Optionally targets a different node via
   * `url` — useful when verifying that a presence-gossip claim's
   * `public_url` actually resolves to the claimed PeerId. Without
   * `url`, queries the configured home node.
   */
  async getNetworkIdentity(url?: string): Promise<NetworkIdentity> {
    if (url) {
      const stripped = url.replace(/\/+$/, '');
      return this.getAbsolute<NetworkIdentity>(`${stripped}/api/v1/network/identity`);
    }
    return this.get<NetworkIdentity>('/api/v1/network/identity');
  }

  /**
   * GET /api/v1/network/presence (l2-node 0.48.0+, spec 13 §10.6).
   *
   * Returns the home node's cached presence-gossip records. Each row
   * is enriched server-side with `verified_on_chain` / `anchored` /
   * `last_anchor_at`. Returns an empty `records` array when the node
   * has presence disabled.
   */
  async getPresenceRecords(): Promise<PresenceResponse> {
    return this.get<PresenceResponse>('/api/v1/network/presence');
  }

  /**
   * GET /api/v1/network/presence/:peer_id (l2-node 0.48.0+).
   *
   * Returns the single cached record for `peerId`, or `null` if the
   * node hasn't cached one (TTL-evicted, never received, or presence
   * disabled).
   */
  async getPresenceRecord(peerId: string): Promise<PresenceRecord | null> {
    try {
      return await this.get<PresenceRecord>(
        `/api/v1/network/presence/${encodeURIComponent(peerId)}`,
      );
    } catch (e) {
      if (e instanceof Error && /\b404\b/.test(e.message)) return null;
      throw e;
    }
  }

  /**
   * Spec 5 §1.1 — merged client-side view of all known nodes.
   *
   * Joins the SC-derived `/network/nodes` response with the off-chain
   * `/network/presence` cache by libp2p PeerId. Each result carries:
   *  - `attestation`     — `on-chain` / `gossip` / `both` (spec 13 §10.8).
   *  - `anchoring`       — true if the node anchored within the last 7 days.
   *  - `trust_score`     — 0..100, computed via {@link computeTrustScore}.
   *
   * Results are sorted by `trust_score` desc as a sensible default for
   * failover selection. Apps building their own UI may resort by
   * latency, version, or any other field.
   *
   * @param probeCache Optional map of `peerId -> unix ms of last
   *   successful reachability probe`. Apps that maintain their own
   *   probe state pass it here so the +10 reachability contribution
   *   lands in `trust_score`. Without it, scores top out at 90.
   */
  async getKnownNodes(
    probeCache?: Record<string, number>,
  ): Promise<KnownNode[]> {
    const scResp = await this.listNodes(1, 256).catch(() => ({
      nodes: [] as NodeInfo[],
      total: 0,
    }));
    const presenceResp = await this.getPresenceRecords().catch<PresenceResponse>(() => ({
      self_peer_id: '',
      broadcasting: false,
      cache_size: 0,
      cache_cap: 4096,
      records: [],
    }));

    const merged = new Map<string, KnownNode>();
    // Other nodes chose these: one spelling, so that a URL is what it looks like.
    const cleanUrl = (url?: string | null) => (url ? validateNodeUrl(url, { allowPrivateHosts: true }) : null);

    // Seed with SC view first — SC is the trust root, so its URL wins
    // on conflict (matches the website's spec 9 §3.2.2 merge rule).
    for (const n of scResp.nodes) {
      if (!n.node_id) continue;
      const anchoring =
        n.anchor_status?.level === 'active' ||
        n.anchor_status?.level === 'verified';
      const age = n.anchor_status?.last_anchor_age_seconds;
      // Presence records are keyed by PeerId, never by node ID.
      const key = n.peer_id || n.node_id;
      // `/network/nodes` also lists peers that are merely connected. Only an
      // anchor proves a registration here.
      const registered = anchoring || (n.anchor_status?.total_anchors ?? 0) > 0;
      merged.set(key, {
        peer_id: key,
        url: cleanUrl(n.api_endpoint),
        attestation: registered ? 'on-chain' : 'gossip',
        anchoring,
        anchor_age_seconds: typeof age === 'number' ? age : undefined,
        reachable_probe_at: probeCache?.[key],
        trust_score: 0, // computed below
      });
    }

    // Layer presence records on top.
    for (const rec of presenceResp.records) {
      if (!rec.peer_id) continue;
      const existing = merged.get(rec.peer_id);
      if (existing) {
        if (rec.verified_on_chain || existing.attestation === 'on-chain') existing.attestation = 'both';
        existing.presence_timestamp_ms = rec.timestamp * 1000;
        // SC URL wins on conflict, but if SC had no URL, fall back to
        // the presence URL so callers see something.
        existing.url ??= cleanUrl(rec.public_url);
      } else {
        merged.set(rec.peer_id, {
          peer_id: rec.peer_id,
          url: cleanUrl(rec.public_url),
          attestation: rec.verified_on_chain ? 'both' : 'gossip',
          anchoring: rec.anchored,
          anchor_age_seconds:
            rec.last_anchor_at != null
              ? Math.max(0, Math.floor(Date.now() / 1000) - rec.last_anchor_at)
              : undefined,
          presence_timestamp_ms: rec.timestamp * 1000,
          reachable_probe_at: probeCache?.[rec.peer_id],
          trust_score: 0,
        });
      }
    }

    // Compute scores and sort desc.
    const out: KnownNode[] = [];
    for (const node of merged.values()) {
      node.trust_score = computeTrustScore(node);
      out.push(node);
    }
    out.sort((a, b) => b.trust_score - a.trust_score);
    return out;
  }

  /** GET /api/v1/news/:msgId — single news post with comments. */
  async getNewsPost(msgId: string): Promise<NewsPostResponse> {
    return this.get(`/api/v1/news/${encodeURIComponent(msgId)}`);
  }

  /** GET /api/v1/users/:address — full user profile with counts. */
  async getUserProfile(address: string): Promise<UserProfileResponse> {
    return this.get(`/api/v1/users/${encodeURIComponent(address)}`);
  }

  /**
   * GET /api/v1/users/search — `@`-mention autocomplete.
   *
   * Case-insensitive prefix search on `display_name`. When `q` looks like
   * a `klv1...` prefix the L2 node also matches addresses, so users can
   * complete `@klv1abc` even if no display name is set.
   *
   * `limit` is clamped server-side to 1..=50 (default 20). `q` is required
   * and capped at 64 chars after trim — empty/whitespace returns 400.
   *
   * No authentication required (display names are public profile data).
   * Pairs with `l2-node` v0.32.0+; older nodes return 404.
   */
  async searchUsers(q: string, limit = 20): Promise<UserSearchResponse> {
    const params = new URLSearchParams({ q, limit: String(limit) });
    return this.get(`/api/v1/users/search?${params.toString()}`);
  }

  /** GET /api/v1/users/:address/posts */
  async getUserPosts(address: string, options?: PaginationOptions): Promise<UserPostsResponse> {
    const page = options?.page ?? 1;
    const limit = options?.limit ?? 20;
    return this.get(`/api/v1/users/${encodeURIComponent(address)}/posts?page=${page}&limit=${limit}`);
  }

  /** GET /api/v1/moderation/reports — get reports for a target message/user. */
  async getModerationReports(target: string): Promise<ModerationReportsResponse> {
    return this.get(`/api/v1/moderation/reports?target=${encodeURIComponent(target)}`);
  }

  /** GET /api/v1/moderation/user/:address — get moderation trust info for a user. */
  async getModerationUser(address: string): Promise<ModerationUserResponse> {
    return this.get(`/api/v1/moderation/user/${encodeURIComponent(address)}`);
  }

  /** Build the URL for fetching media by IPFS CID (GET /api/v1/media/:cid). */
  getMediaUrl(cid: string): string {
    return `${this.nodeUrl}/api/v1/media/${encodeURIComponent(cid)}`;
  }

  /** GET /api/v1/users/:address/followers */
  async getFollowers(address: string, options?: PaginationOptions): Promise<FollowerListResponse> {
    const page = options?.page ?? 1;
    const limit = options?.limit ?? 50;
    return this.get(`/api/v1/users/${encodeURIComponent(address)}/followers?page=${page}&limit=${limit}`);
  }

  /** GET /api/v1/users/:address/following */
  async getFollowing(address: string, options?: PaginationOptions): Promise<FollowerListResponse> {
    const page = options?.page ?? 1;
    const limit = options?.limit ?? 50;
    return this.get(`/api/v1/users/${encodeURIComponent(address)}/following?page=${page}&limit=${limit}`);
  }

  // --- News Engagement (public) ---

  /** GET /api/v1/news/:msgId/reactions */
  async getNewsReactions(msgId: string): Promise<NewsReactionsResponse> {
    return this.get(`/api/v1/news/${encodeURIComponent(msgId)}/reactions`);
  }

  /** GET /api/v1/news/:msgId/reposts */
  async getNewsReposts(msgId: string, options?: PaginationOptions): Promise<RepostsResponse> {
    const page = options?.page ?? 1;
    const limit = options?.limit ?? 20;
    return this.get(`/api/v1/news/${encodeURIComponent(msgId)}/reposts?page=${page}&limit=${limit}`);
  }

  // --- Channel Administration (public) ---

  /** GET /api/v1/channels/:channelId (extended with admin data) */
  async getChannelDetail(channelId: number): Promise<ChannelDetailResponse> {
    return this.get(`/api/v1/channels/${channelId}`);
  }

  /** GET /api/v1/channels/:channelId/members */
  async getChannelMembers(channelId: number, options?: PaginationOptions): Promise<ChannelMembersResponse> {
    const page = options?.page ?? 1;
    const limit = options?.limit ?? 50;
    return this.get(`/api/v1/channels/${channelId}/members?page=${page}&limit=${limit}`);
  }

  /**
   * GET /api/v1/channels/:channelId/bots
   *
   * The bots in a channel and the commands they answer to — the data source for
   * the `/`-command autocomplete. Reuses the same access rule as `/members`, so
   * a non-member of a private channel gets a 404.
   *
   * Check `scan_capped` / `result_capped`: the node bounds both the member scan
   * and the response, and a capped list is not the whole picture.
   */
  async getChannelBots(channelId: number): Promise<ChannelBotsResponse> {
    return this.get(`/api/v1/channels/${channelId}/bots`);
  }

  /** GET /api/v1/channels/:channelId/pins */
  async getChannelPins(channelId: number): Promise<ChannelPinsResponse> {
    return this.get(`/api/v1/channels/${channelId}/pins`);
  }

  /** GET /api/v1/channels/:channelId/bans */
  async getChannelBans(channelId: number): Promise<ChannelBansResponse> {
    return this.get(`/api/v1/channels/${channelId}/bans`);
  }

  // --- Authenticated endpoints ---

  /** POST /api/v1/messages — send a signed chat message envelope. */
  async sendMessage(
    channelId: number,
    content: string,
    options?: {
      replyTo?: string;
      mentions?: string[];
      attachments?: Attachment[];
      /** <= `BUTTON_LIMITS.MAX_ROWS`. Validated locally before signing. */
      buttons?: ButtonRow[];
    },
  ): Promise<{ msg_id: string }> {
    if (!this.signer) throw new Error('Signer required for authenticated endpoints');
    const data: ChatMessageData = {
      channelId,
      content,
      replyTo: options?.replyTo,
      mentions: options?.mentions,
      attachments: options?.attachments,
      buttons: options?.buttons,
    };
    const envelope = await buildChatMessage(this.signer, data);
    return this.postEnvelope('/api/v1/messages', envelope);
  }

  /**
   * POST /api/v1/messages — press a button attached to another message.
   *
   * Sends an ORDINARY signed `ChatMessage` — deliberately not a new message
   * type (protocol §3.3) — whose `content` is the button's literal `command`,
   * `mentions` addresses the origin message's author, and `reply_to` points
   * back at the origin message. Sets `via_button: true`, which compliant
   * clients use to suppress this message from the default chat feed; it
   * carries no server-side authority.
   *
   * **The caller MUST supply `origin` fresh from the message it is currently
   * rendering, never a cached copy** — this is what stops a stale/deleted
   * origin from producing an orphaned send (protocol §3.3).
   *
   * **`command` is attacker-controlled and is signed under the PRESSING
   * user's own wallet, sight-unseen.** Any wallet may attach buttons
   * (protocol §3.3 — not gated on `is_bot`), and a button's visible `label`
   * and its actual `command` are independent strings: a button labelled
   * "📈 Show chart" can carry `command: "/ban someone"`. There is no
   * confirmation step — the call signs and sends immediately on the
   * rendering client's say-so — so the UI that invokes this method is the
   * only place a user ever has a chance to see what they're about to sign.
   * **Callers building a button UI SHOULD surface the literal `command`**
   * (e.g. a tooltip or long-press reveal), especially for messages from an
   * author the user does not already trust — this is materially different
   * from a typed command, which the sender authored and read themselves.
   *
   * **Plaintext only, like {@link OgmaraClient.sendMessage}.** In an
   * `encryption_enabled` channel the node HARD-REJECTS a plaintext
   * `ChatMessage` (`channel_encryption_required`) — this method always
   * builds one, so pressing a button in a private/encrypted channel fails.
   * For an encrypted channel, build the press manually with
   * {@link buildEncryptedChannelMessage} (`text: command, replyTo:
   * origin.msgId, mentions: [origin.author], viaButton: true`) and send it
   * via {@link OgmaraClient.sendMessageEnvelope}.
   */
  async pressButton(
    origin: { channelId: number; msgId: string; author: string },
    command: string,
  ): Promise<{ msg_id: string }> {
    if (!this.signer) throw new Error('Signer required for authenticated endpoints');
    const data: ChatMessageData = {
      channelId: origin.channelId,
      content: command,
      mentions: [origin.author],
      replyTo: origin.msgId,
      viaButton: true,
    };
    const envelope = await buildChatMessage(this.signer, data);
    return this.postEnvelope('/api/v1/messages', envelope);
  }

  /**
   * POST /api/v1/messages — send a pre-built message envelope (e.g. an encrypted
   * private-channel ChatMessage from `buildEncryptedChannelMessage`). The caller
   * is responsible for constructing + signing the envelope.
   */
  async sendMessageEnvelope(envelope: Uint8Array): Promise<{ msg_id: string }> {
    if (!this.signer) throw new Error('Signer required for authenticated endpoints');
    return this.postEnvelope('/api/v1/messages', envelope);
  }

  /** POST /api/v1/dm/:address — send an encrypted DM.
   *  Note: DM encryption is handled by the caller. The encryptedPayload
   *  is the pre-built envelope bytes (MessagePack). */
  async sendDm(recipient: string, envelopeBytes: Uint8Array): Promise<{ msg_id: string }> {
    if (!this.signer) throw new Error('Signer required for authenticated endpoints');
    return this.postEnvelope(
      `/api/v1/dm/${encodeURIComponent(recipient)}`,
      envelopeBytes,
    );
  }

  /** POST /api/v1/users/:address/follow — follow a user. */
  async follow(target: string): Promise<void> {
    if (!this.signer) throw new Error('Signer required');
    const envelope = await buildFollow(this.signer, target);
    await this.postEnvelope(`/api/v1/users/${encodeURIComponent(target)}/follow`, envelope);
  }

  /** DELETE /api/v1/users/:address/follow — unfollow a user. */
  async unfollow(target: string): Promise<void> {
    if (!this.signer) throw new Error('Signer required');
    const envelope = await buildUnfollow(this.signer, target);
    await this.deleteEnvelope(`/api/v1/users/${encodeURIComponent(target)}/follow`, envelope);
  }

  /**
   * GET /api/v1/feed — personal news feed (posts from followed users).
   *
   * `before` / `after` are hex `msg_id` cursors (older / newer page), same
   * semantics as {@link listNews} (l2-node 0.123.0+); `after` wins if both are
   * set. A numeric `before` is accepted for source compatibility but no longer
   * paginates — older nodes ignored it too.
   */
  async getFeed(
    options?: PaginationOptions & { before?: string | number; after?: string },
  ): Promise<FeedResponse> {
    if (!this.signer) throw new Error('Signer required');
    const page = options?.page ?? 1;
    const limit = options?.limit ?? 20;
    let path = `/api/v1/feed?page=${page}&limit=${limit}`;
    if (options?.after) path += `&after=${encodeURIComponent(options.after)}`;
    else if (options?.before !== undefined)
      path += `&before=${encodeURIComponent(String(options.before))}`;
    return this.getAuthenticated(path);
  }

  /** POST /api/v1/channels — create a new channel.
   *  Public/ReadPublic: requires an on-chain SC call first to get the
   *  channel_id (pass it as `data.channelId`).
   *  Private: `channelId` is derived HERE (the sole derivation site —
   *  see `derivePrivateChannelId`) when omitted, using the resolved
   *  wallet identity (`signer.walletAddress ?? signer.address`), never
   *  the signer's own signing/device address — l2-node (0.139.0+)
   *  verifies this derivation using the same resolved-wallet identity. */
  async createChannel(data: ChannelCreateData): Promise<ChannelCreateResponse> {
    if (!this.signer) throw new Error('Signer required');
    let createData = data;
    if (data.channelType === 2 && data.channelId === undefined) {
      const creatorWallet = this.signer.walletAddress ?? this.signer.address;
      const { channelId, idDerivationTs } = derivePrivateChannelId(creatorWallet, data.slug);
      createData = { ...data, channelId, idDerivationTs };
    }
    const envelope = await buildChannelCreate(this.signer, createData);
    const resp = await this.postEnvelope<ChannelCreateResponse>('/api/v1/channels', envelope);
    // Any other 200 (a list, a web page) is no confirmation, and the ID is the signed one.
    if (resp?.ok !== true) throw new Error('The node did not confirm the channel');
    return { ...resp, channel_id: createData.channelId! };
  }

  /** POST /api/v1/messages — update channel info (owner/moderator with can_edit_info). */
  async updateChannel(data: ChannelUpdateData): Promise<void> {
    if (!this.signer) throw new Error('Signer required');
    const envelope = await buildChannelUpdate(this.signer, data);
    await this.postEnvelope('/api/v1/messages', envelope);
  }

  /**
   * POST /api/v1/messages — join a channel.
   *
   * Joining a PRIVATE channel requires `options.invite` (l2-node 0.140.0+):
   * the raw signed `ChannelInvite` envelope naming this wallet, e.g. from
   * {@link OgmaraClient.findPendingInvite} or a personal invite link
   * (`decodeInviteFromUrl`). Public/ReadPublic joins need nothing.
   *
   * When an invite is given it is pre-checked locally (decodes as a
   * `ChannelInvite` for this channel, bound to this wallet) and the call
   * throws on a mismatch instead of sending a join the node would reject.
   * Expiry and the inviter's authority are left to the node.
   */
  async joinChannel(channelId: number, options?: ChannelJoinOptions): Promise<void> {
    const signer = this.signer;
    if (!signer) throw new Error('Signer required');
    if (options?.invite !== undefined) this.precheckInvite(channelId, options.invite, signer);
    const envelope = await buildChannelJoin(signer, channelId, options);
    this.assertSameSigner(signer);
    await this.postEnvelope('/api/v1/messages', envelope);
  }

  /**
   * POST /api/v1/channels/:id/federate — replicate a PRIVATE channel hosted on
   * another node to THIS (the caller's home) node. The node fetches the channel
   * record from `hostUrl`, records the caller's membership, and subscribes to the
   * channel's gossip topic, so the channel's encrypted messages + keys flow here
   * live without the member switching nodes. `hostUrl` comes from the invite link.
   * Authenticated.
   *
   * l2-node 0.140.0+ answers 403 unless the caller is already a member/creator
   * or `options.invite` carries a valid invite naming this wallet; send the
   * same invite to the subsequent `joinChannel`. The invite goes on the wire
   * as standard base64 in the JSON body (`{ host_url, invite? }`), omitted
   * when absent. Same local pre-check as `joinChannel`.
   */
  async federateChannel(
    channelId: number,
    hostUrl: string,
    options?: FederateChannelOptions,
  ): Promise<{ federated: boolean; channel_id: number }> {
    const signer = this.signer;
    if (!signer) throw new Error('Signer required');
    const body: { host_url: string; invite?: string } = { host_url: hostUrl };
    if (options?.invite !== undefined) {
      this.precheckInvite(channelId, options.invite, signer);
      body.invite = bytesToBase64(options.invite);
    }
    // The node binds the federated membership (and the pchansync claim the
    // auth headers carry) to the caller's wallet: the request is signed with
    // the signer CAPTURED above (whose invite was pre-checked), and aborted if
    // the client's account changed at any point before it is sent — including
    // during the node-binding / header-signing awaits inside postJson.
    this.assertSameSigner(signer);
    return this.postJson(`/api/v1/channels/${channelId}/federate`, body, signer);
  }

  /**
   * Find a usable invite to Private channel `channelId` for this client's
   * wallet among its `channel_invite` notifications (needs l2-node 0.140.0+,
   * which attaches `invite_envelope`). Returns null when none qualifies.
   *
   * One request: `type=channel_invite`, the node's maximum page (200),
   * bounded below by `now - MAX_INVITE_TTL_MS` — anything older is expired
   * anyway. Filtering is done by {@link selectPendingInvite} with a client
   * expiry margin TIGHTER than the node's. The result is UNVERIFIED (the node
   * verifies on join); a wallet switch during the request returns null.
   */
  async findPendingInvite(channelId: number): Promise<PendingInvite | null> {
    const signer = this.signer;
    if (!signer) throw new Error('Signer required');
    const wallet = signer.walletAddress ?? signer.address;
    const since = Date.now() - MAX_INVITE_TTL_MS - 60 * 60 * 1000;
    const resp = await this.getNotifications(since, 200, 'channel_invite');
    if (this.signer !== signer) return null;
    return selectPendingInvite(resp?.notifications ?? [], { channelId, wallet });
  }

  /** POST /api/v1/messages — leave a channel. */
  async leaveChannel(channelId: number): Promise<void> {
    if (!this.signer) throw new Error('Signer required');
    const envelope = await buildChannelLeave(this.signer, channelId);
    await this.postEnvelope('/api/v1/messages', envelope);
  }

  /**
   * POST /api/v1/channels/:channelId/mute/:address — mute a user in a
   * channel (moderator action). Previously posted to the generic
   * /api/v1/messages endpoint; switched to the dedicated endpoint for
   * parity with banUser/unbanUser (l2-node 0.93.0+, audit W30) — not a
   * correctness fix on its own, since the node's generic path already
   * gossips a ChannelMute once it has a bridge-topic mapping, which l2-node
   * 0.93.0 also added.
   */
  async muteUser(data: ChannelMuteData): Promise<void> {
    if (!this.signer) throw new Error('Signer required');
    const envelope = await buildChannelMute(this.signer, data);
    await this.postEnvelope(
      `/api/v1/channels/${data.channelId}/mute/${encodeURIComponent(data.targetUser)}`,
      envelope,
    );
  }

  /**
   * DELETE /api/v1/channels/:channelId/mute/:address — unmute a user in a
   * channel (moderator action). Reverses muteUser (l2-node 0.93.0+, audit
   * W30) — a permanent mute (durationSecs: 0) had no way back before this.
   */
  async unmuteUser(data: ChannelUnmuteData): Promise<void> {
    if (!this.signer) throw new Error('Signer required');
    const envelope = await buildChannelUnmute(this.signer, data);
    await this.deleteEnvelope(
      `/api/v1/channels/${data.channelId}/mute/${encodeURIComponent(data.targetUser)}`,
      envelope,
    );
  }

  /**
   * Delete a channel (creator only).
   *
   * Sends a signed `ChannelDelete` message (POST /api/v1/messages), which the
   * node gossips + reconcile-indexes so the deletion propagates to every node
   * that discovered the channel — the channel won't resurrect on other nodes.
   * (The legacy `DELETE /api/v1/channels/:id` endpoint only deletes locally.)
   */
  async deleteChannel(channelId: number): Promise<{ ok: boolean }> {
    if (!this.signer) throw new Error('Signer required');
    const envelope = await buildChannelDelete(this.signer, channelId);
    await this.postEnvelope('/api/v1/messages', envelope);
    return { ok: true };
  }

  /**
   * POST /api/v1/media/upload — upload media to IPFS via the node.
   *
   * Pass `{ encrypted: true }` for an opaque E2E-encrypted blob (P5 / spec 04 §9.4):
   * the node skips its MIME allowlist (which rejects `application/octet-stream`) and
   * stores the ciphertext as-is. Encrypt with {@link encryptFile} first.
   *
   * Photos and videos lose their private metadata (place, time, device) before they
   * leave the device, see {@link stripMediaMetadata}. The `size` in the result is the
   * size of the cleaned file. With `encrypted: true` the SDK only sees ciphertext, so
   * call `stripMediaMetadata` yourself before encrypting.
   *
   * @throws MediaMetadataError when a photo or video can't be cleaned; nothing is sent.
   */
  async uploadMedia(
    file: Blob,
    filename?: string,
    opts?: { encrypted?: boolean },
  ): Promise<UploadResult> {
    if (!this.signer) throw new Error('Signer required');

    const body = opts?.encrypted ? file : await stripBlobMetadata(file);
    const formData = new FormData();
    formData.append('file', body, filename ?? (file as Partial<File>).name);
    if (opts?.encrypted) formData.append('encrypted', '1');

    const headers = await this.authHeaders('POST', '/api/v1/media/upload');
    const url = `${this.nodeUrl}/api/v1/media/upload`;
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), uploadTimeoutMs(body.size, this.timeout));

    try {
      const resp = await this.fetchNode(url, {
        method: 'POST',
        headers: { ...headers }, // no content-type — FormData sets it with boundary
        body: formData,
        signal: controller.signal,
        cache: 'no-store',
      });
      if (!resp.ok) {
        const text = await boundedText(resp).catch(() => '');
        throw new Error(`API error (${resp.status}): ${text.slice(0, 200)}`);
      }
      return boundedJson(resp);
    } finally {
      clearTimeout(timeoutId);
    }
  }

  /** PUT /api/v1/profile — update the authenticated user's profile. */
  async updateProfile(data: ProfileUpdateData): Promise<void> {
    if (!this.signer) throw new Error('Signer required');
    const envelope = await buildProfileUpdate(this.signer, data);
    await this.putEnvelope('/api/v1/profile', envelope);
  }

  /**
   * Declare this wallet a bot and publish the commands it answers to
   * (protocol §3.11).
   *
   * Self-declared and permissionless — no registration, no fee, no allowlist.
   * It is a hint for clients and grants no capability: no node treats a bot
   * differently for having set it.
   *
   * **Call this unconditionally on every start, and do not track what you last
   * published.** That local state desyncs from what a node actually holds —
   * after a node wipe, on a fresh node, or on a dropped gossip message — and
   * leaves your commands invisible because the bot believes it already
   * advertised them. The node compares content and suppresses the broadcast
   * when nothing changed, so republishing costs nothing.
   *
   * Caps are validated locally before signing, so a bad descriptor throws here
   * rather than coming back as an opaque rejection.
   */
  async setBotCommands(descriptor: Omit<BotDescriptor, 'is_bot'>): Promise<void> {
    // Pick fields explicitly rather than spreading.
    //
    // `Omit<BotDescriptor, 'is_bot'>` is COMPILE-TIME ONLY: TypeScript's
    // excess-property check fires on fresh object literals, not on a variable,
    // so `setBotCommands(someDescriptor)` type-checks even when that object
    // carries `is_bot`. The previous form was `{ is_bot: true, ...descriptor }`,
    // where the spread came last and the caller's value won — and on the node
    // `is_bot: false` is the explicit CLEAR branch. So a bot keeping one config
    // object around and calling the method literally named "set commands" could
    // wipe its own handle and command list. Fixed in 0.57.1.
    //
    // KEEP THIS FIELD LIST IN SYNC WITH `BotDescriptor`. Explicit picking is the
    // opposite failure mode of the spread it replaced: a spread forwards a field
    // the caller should not control, an explicit pick silently drops a field they
    // should. Today the type is exactly {is_bot, handle, commands}; if it grows,
    // add the field here too.
    await this.updateProfile({
      bot: { is_bot: true, handle: descriptor.handle, commands: descriptor.commands },
    });
  }

  /**
   * Un-declare this wallet as a bot, clearing its handle and command list.
   *
   * This is the explicit clear. Simply omitting `bot` from a profile update
   * means "unchanged", which is why an ordinary display-name edit cannot wipe a
   * bot's commands by accident.
   */
  async clearBotIdentity(): Promise<void> {
    await this.updateProfile({ bot: { is_bot: false, handle: null, commands: [] } });
  }

  /** GET /api/v1/dm/conversations — list DM conversations. */
  async getDmConversations(options?: PaginationOptions): Promise<DmConversationsResponse> {
    if (!this.signer) throw new Error('Signer required');
    const page = options?.page ?? 1;
    const limit = options?.limit ?? 20;
    return this.getAuthenticated(`/api/v1/dm/conversations?page=${page}&limit=${limit}`);
  }

  /** GET /api/v1/dm/:address/messages — retrieve DM messages with a user. */
  async getDmMessages(address: string, limit = 50, before?: string, after?: string): Promise<DmMessagesResponse> {
    if (!this.signer) throw new Error('Signer required');
    let path = `/api/v1/dm/${encodeURIComponent(address)}/messages?limit=${limit}`;
    if (after) path += `&after=${encodeURIComponent(after)}`;
    else if (before) path += `&before=${encodeURIComponent(before)}`;
    return this.getAuthenticated(path);
  }

  /** POST /api/v1/dm/:address/read — mark DM conversation as read. */
  async markDmRead(address: string): Promise<{ ok: boolean }> {
    if (!this.signer) throw new Error('Signer required');
    return this.postJson(`/api/v1/dm/${encodeURIComponent(address)}/read`, {});
  }

  /** GET /api/v1/dm/unread — get unread counts per DM conversation. */
  async getDmUnread(): Promise<{ unread: Record<string, number> }> {
    if (!this.signer) throw new Error('Signer required');
    return this.getAuthenticated('/api/v1/dm/unread');
  }

  /**
   * GET /api/v1/notifications — fetch notifications for the authenticated user.
   *
   * `type` (l2-node 0.128.0+) filters to one notification type. Without it,
   * every type shares the same `limit`-sized page, newest first — for a
   * consumer that only cares about one rare type (e.g. `channel_invite`) on
   * a wallet where another type is frequent (a mention fires on every
   * command invocation for an answering bot), the rare type can be silently
   * pushed out of an untyped page. Passing `type` has the node widen its own
   * internal scan instead, so the type you asked for isn't starved out by
   * one you didn't.
   */
  async getNotifications(
    since?: number,
    limit = 50,
    type?: Notification['type'],
  ): Promise<NotificationsResponse> {
    if (!this.signer) throw new Error('Signer required');
    let path = `/api/v1/notifications?limit=${limit}`;
    if (since !== undefined) path += `&since=${since}`;
    if (type !== undefined) path += `&type=${encodeURIComponent(type)}`;
    const resp = await this.getAuthenticated<NotificationsResponse>(path);
    // Normalize the l2-node 0.140.0 invite fields at the wire boundary: a
    // `null` (or any non-conforming value) becomes an absent key, so a
    // consumer's `!== undefined` check can't let a wire null through.
    for (const n of Array.isArray(resp?.notifications) ? resp.notifications : []) {
      if (!n || typeof n !== 'object') continue;
      if ('invite_envelope' in n && typeof n.invite_envelope !== 'string') delete n.invite_envelope;
      if (
        'invite_expires_at' in n &&
        !(typeof n.invite_expires_at === 'number' && Number.isSafeInteger(n.invite_expires_at))
      ) {
        delete n.invite_expires_at;
      }
    }
    return resp;
  }

  /** POST /api/v1/messages — post a news article (signed envelope). */
  async postNews(
    title: string,
    content: string,
    options?: { tags?: string[]; attachments?: Attachment[] },
  ): Promise<{ msg_id: string }> {
    if (!this.signer) throw new Error('Signer required');
    const data: NewsPostData = {
      title,
      content,
      tags: options?.tags,
      attachments: options?.attachments,
    };
    const envelope = await buildNewsPost(this.signer, data);
    return this.postEnvelope('/api/v1/messages', envelope);
  }

  /** POST /api/v1/messages — post a comment on a news article (signed envelope). */
  async postComment(
    postId: string,
    content: string,
    options?: { replyTo?: string; mentions?: string[]; attachments?: Attachment[] },
  ): Promise<{ msg_id: string }> {
    if (!this.signer) throw new Error('Signer required');
    const data: NewsCommentData = {
      postId,
      content,
      replyTo: options?.replyTo,
      mentions: options?.mentions,
      attachments: options?.attachments,
    };
    const envelope = await buildNewsComment(this.signer, data);
    return this.postEnvelope('/api/v1/messages', envelope);
  }

  /** GET /api/v1/account/export — export all user data. */
  async exportAccount(): Promise<AccountExportResponse> {
    if (!this.signer) throw new Error('Signer required');
    return this.getAuthenticated('/api/v1/account/export');
  }

  // --- News Engagement (authenticated) ---

  /** POST /api/v1/news/:msgId/react — react to a news post. */
  async reactToNews(msgId: string, emoji: string, remove = false): Promise<void> {
    if (!this.signer) throw new Error('Signer required');
    const envelope = await buildReaction(this.signer, { target_id: msgId, emoji, remove });
    await this.postEnvelope(`/api/v1/news/${encodeURIComponent(msgId)}/react`, envelope);
  }

  /** POST /api/v1/news/:msgId/repost — repost a news post. */
  async repostNews(msgId: string, originalAuthor: string, comment?: string): Promise<{ msg_id: string }> {
    if (!this.signer) throw new Error('Signer required');
    const envelope = await buildRepost(this.signer, { original_id: msgId, original_author: originalAuthor, comment });
    return this.postEnvelope(`/api/v1/news/${encodeURIComponent(msgId)}/repost`, envelope);
  }

  // --- Bookmarks (authenticated) ---

  /** GET /api/v1/bookmarks — list saved posts. */
  async listBookmarks(options?: PaginationOptions): Promise<BookmarksResponse> {
    if (!this.signer) throw new Error('Signer required');
    const page = options?.page ?? 1;
    const limit = options?.limit ?? 20;
    return this.getAuthenticated(`/api/v1/bookmarks?page=${page}&limit=${limit}`);
  }

  /** POST /api/v1/bookmarks/:msgId — save a post (no envelope needed). */
  async saveBookmark(msgId: string): Promise<void> {
    if (!this.signer) throw new Error('Signer required');
    const path = `/api/v1/bookmarks/${encodeURIComponent(msgId)}`;
    const headers = await this.authHeaders('POST', path);
    const url = `${this.nodeUrl}${path}`;
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), this.timeout);
    try {
      const resp = await this.fetchNode(url, {
        method: 'POST',
        headers: { ...headers },
        signal: controller.signal,
        cache: 'no-store',
      });
      if (!resp.ok) {
        const text = await boundedText(resp).catch(() => '');
        throw new Error(`API error (${resp.status}): ${text.slice(0, 200)}`);
      }
    } finally {
      clearTimeout(timeoutId);
    }
  }

  /** DELETE /api/v1/bookmarks/:msgId — unsave a post. */
  async removeBookmark(msgId: string): Promise<void> {
    if (!this.signer) throw new Error('Signer required');
    const headers = await this.authHeaders('DELETE', `/api/v1/bookmarks/${encodeURIComponent(msgId)}`);
    const url = `${this.nodeUrl}/api/v1/bookmarks/${encodeURIComponent(msgId)}`;
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), this.timeout);
    try {
      const resp = await this.fetchNode(url, {
        method: 'DELETE',
        headers: { ...headers },
        signal: controller.signal,
        cache: 'no-store',
      });
      if (!resp.ok) {
        const text = await boundedText(resp).catch(() => '');
        throw new Error(`API error (${resp.status}): ${text.slice(0, 200)}`);
      }
    } finally {
      clearTimeout(timeoutId);
    }
  }

  // --- Channel Administration (authenticated) ---

  /**
   * POST /api/v1/channels/:channelId/moderators — add moderator.
   *
   * `permissions` defaults to the standard full moderator set when omitted
   * (audit 2026-06-07 B4.1 — the "promote to moderator" UI has no per-permission
   * picker); pass an explicit set to grant a narrower role.
   */
  async addModerator(
    channelId: number,
    targetUser: string,
    permissions?: ModeratorPermissions,
  ): Promise<void> {
    if (!this.signer) throw new Error('Signer required');
    const perms: ModeratorPermissions = permissions ?? {
      can_mute: true,
      can_kick: true,
      can_ban: true,
      can_pin: true,
      can_edit_info: true,
      can_delete_msgs: true,
    };
    const envelope = await buildAddModerator(this.signer, { channelId, targetUser, permissions: perms });
    await this.postEnvelope(`/api/v1/channels/${channelId}/moderators`, envelope);
  }

  /** DELETE /api/v1/channels/:channelId/moderators/:address — remove moderator. */
  async removeModerator(channelId: number, address: string): Promise<void> {
    if (!this.signer) throw new Error('Signer required');
    const envelope = await buildRemoveModerator(this.signer, channelId, address);
    await this.deleteEnvelope(`/api/v1/channels/${channelId}/moderators/${encodeURIComponent(address)}`, envelope);
  }

  /** POST /api/v1/channels/:channelId/kick/:address — kick user. */
  async kickUser(channelId: number, address: string, reason?: string): Promise<void> {
    if (!this.signer) throw new Error('Signer required');
    const envelope = await buildKick(this.signer, channelId, address, reason);
    await this.postEnvelope(`/api/v1/channels/${channelId}/kick/${encodeURIComponent(address)}`, envelope);
  }

  /** POST /api/v1/channels/:channelId/ban/:address — ban user. */
  async banUser(channelId: number, address: string, reason?: string, durationSecs?: number): Promise<void> {
    if (!this.signer) throw new Error('Signer required');
    const envelope = await buildBan(this.signer, channelId, address, reason, durationSecs);
    await this.postEnvelope(`/api/v1/channels/${channelId}/ban/${encodeURIComponent(address)}`, envelope);
  }

  /** DELETE /api/v1/channels/:channelId/ban/:address — unban user. */
  async unbanUser(channelId: number, address: string): Promise<void> {
    if (!this.signer) throw new Error('Signer required');
    const envelope = await buildUnban(this.signer, channelId, address);
    await this.deleteEnvelope(`/api/v1/channels/${channelId}/ban/${encodeURIComponent(address)}`, envelope);
  }

  /** POST /api/v1/channels/:channelId/pin/:msgId — pin message. */
  async pinMessage(channelId: number, msgId: string): Promise<void> {
    if (!this.signer) throw new Error('Signer required');
    const envelope = await buildPin(this.signer, channelId, msgId);
    await this.postEnvelope(`/api/v1/channels/${channelId}/pin/${encodeURIComponent(msgId)}`, envelope);
  }

  /** DELETE /api/v1/channels/:channelId/pin/:msgId — unpin message. */
  async unpinMessage(channelId: number, msgId: string): Promise<void> {
    if (!this.signer) throw new Error('Signer required');
    const envelope = await buildUnpin(this.signer, channelId, msgId);
    await this.deleteEnvelope(`/api/v1/channels/${channelId}/pin/${encodeURIComponent(msgId)}`, envelope);
  }

  /**
   * POST /api/v1/channels/:channelId/invite/:address — invite user to private channel.
   *
   * Carries this node's URL as `anchor_node` so the invitee's own home node
   * — which may never have heard of this channel, since private channels are
   * host-node-scoped — can `federateChannel` before the invitee tries to
   * join (cross-node invite delivery fix, l2-node §2.4/§8.1.1-adjacent).
   * Only sent when `this.nodeUrl` is `https://`: the receiving node's
   * `federate_channel` SSRF guard requires https and a publicly-routable
   * host, so a local/dev `http://localhost:…` node would only ever produce
   * an unusable value — omitting it there is exactly today's behavior
   * (invite still works, just without auto-federate) rather than a new
   * failure mode.
   *
   * Private join gate (l2-node 0.140.0+): the invite carries an explicit
   * `expires_at` (`options.ttlMs`, default 7 days, 1 min – 14 days), and when
   * the caller is not the channel creator the creator-signed moderator grant
   * is fetched ({@link OgmaraClient.getModeratorGrant}) and bundled. Returns
   * the raw signed envelope so the inviter can also hand it over as a
   * personal link (`buildPrivateChannelInviteUrl`) — it is bound to
   * `address` and useless to anyone else. Older callers that ignore the
   * return value are unaffected.
   *
   * Throws if the channel's creator is unknown on this node, if `ttlMs` is
   * out of range, or if the account changes while the call is in flight.
   */
  async inviteUser(channelId: number, address: string, options?: InviteUserOptions): Promise<InviteUserResult> {
    const signer = this.signer;
    if (!signer) throw new Error('Signer required');
    const ttlMs = options?.ttlMs ?? DEFAULT_INVITE_TTL_MS;
    if (!Number.isSafeInteger(ttlMs) || ttlMs < MIN_INVITE_TTL_MS || ttlMs > MAX_INVITE_TTL_MS) {
      throw new RangeError(
        `ttlMs must be an integer between ${MIN_INVITE_TTL_MS} and ${MAX_INVITE_TTL_MS} (got ${ttlMs})`,
      );
    }
    const wallet = signer.walletAddress ?? signer.address;
    const anchorNode = this.nodeUrl.startsWith('https://') ? this.nodeUrl : undefined;

    // A moderator (anyone but the creator) bundles the creator-signed grant
    // so nodes that never saw the promotion can still verify its authority.
    const detail = await this.getChannel(channelId);
    this.assertSameSigner(signer);
    const creator = detail?.channel?.creator;
    if (typeof creator !== 'string' || creator.length === 0) {
      throw new Error(`channel ${channelId}: creator unknown on this node — cannot build an invite`);
    }
    let inviterGrant: Uint8Array | undefined;
    if (creator !== wallet) {
      const grant = await this.getModeratorGrant(channelId);
      this.assertSameSigner(signer);
      if (grant) {
        if (!isPlausibleModeratorGrant(grant, channelId, wallet)) {
          throw new Error('node returned a moderator grant that does not name this wallet for this channel');
        }
        inviterGrant = grant;
      }
    }

    // `expiresAt` is fixed just before `buildInvite`. `buildEnvelope` then
    // takes the envelope timestamp with `Date.now()` (before signing), so
    // timestamp >= this `Date.now()` and `expiresAt = now + ttlMs <=
    // timestamp + 14d` holds for any ttlMs ≤ the max; `timestamp <
    // expiresAt` holds because ttlMs ≥ MIN_INVITE_TTL_MS dwarfs the few ms
    // in between.
    const expiresAt = Date.now() + ttlMs;
    const envelope = await buildInvite(signer, channelId, address, anchorNode, { expiresAt, inviterGrant });
    this.assertSameSigner(signer);
    await this.postEnvelope(`/api/v1/channels/${channelId}/invite/${encodeURIComponent(address)}`, envelope);
    return { inviteEnvelope: envelope, expiresAt, inviterGrantAttached: inviterGrant !== undefined };
  }

  /**
   * GET /api/v1/channels/:channelId/moderators/:address/grant (l2-node
   * 0.140.0+, authenticated, caller must be `address`) — the creator-signed
   * `ChannelAddModerator` envelope that made THIS wallet a moderator of
   * `channelId`, as raw bytes. Returns null on 404 (not a moderator, no grant
   * on record, or an older node without the endpoint); other errors throw.
   * Rejects a grant over {@link MAX_INVITER_GRANT_BYTES} or non-base64 data.
   */
  async getModeratorGrant(channelId: number): Promise<Uint8Array | null> {
    const signer = this.signer;
    if (!signer) throw new Error('Signer required');
    const wallet = signer.walletAddress ?? signer.address;
    let resp: { grant_envelope?: unknown } | undefined;
    try {
      resp = await this.getAuthenticated<{ grant_envelope?: unknown }>(
        `/api/v1/channels/${channelId}/moderators/${encodeURIComponent(wallet)}/grant`,
      );
    } catch (e: unknown) {
      if (e instanceof Error && /^API error \(404\)/.test(e.message)) return null;
      throw e;
    }
    const b64 = resp?.grant_envelope;
    if (typeof b64 !== 'string' || b64.length === 0) return null;
    if (b64.length > Math.ceil(MAX_INVITER_GRANT_BYTES / 3) * 4) {
      throw new Error(`moderator grant too large (limit ${MAX_INVITER_GRANT_BYTES} bytes)`);
    }
    const bytes = base64ToBytes(b64);
    if (!bytes || bytes.length === 0) throw new Error('moderator grant is not valid base64');
    return bytes;
  }

  /**
   * Local pre-check of an invite before attaching it to a join/federate:
   * size cap, decodes as a `ChannelInvite`, same channel, bound to this
   * signer's wallet. NOT a security check — the node verifies everything.
   */
  private precheckInvite(channelId: number, invite: Uint8Array, signer: WalletSigner): void {
    assertInviteBytes(invite);
    const inv = decodeChannelInvite(invite);
    if (!inv) throw new Error('invite is not a valid ChannelInvite envelope');
    if (inv.channelId !== channelId) throw new Error('invite is for a different channel');
    const wallet = signer.walletAddress ?? signer.address;
    if (inv.targetUser !== wallet) throw new Error('invite is addressed to a different account');
  }

  /**
   * Throws if `withSigner` swapped the signer while an await was pending —
   * a write must never go out under (or on behalf of) a different account
   * than the one that started the operation.
   */
  private assertSameSigner(signer: WalletSigner): void {
    if (this.signer !== signer) throw new Error('account changed during the operation; aborted');
  }

  // --- v0.11.0 Message Actions ---

  /**
   * POST /api/v1/messages — edit a chat message (own, within 30 min).
   *
   * `options.buttons` is the button lifecycle mechanism (protocol §3.7):
   * omit it to leave the button row unchanged, pass `[]` to clear it, or
   * pass a new row to replace it wholesale — e.g. a bot swapping in a
   * sub-menu in place, or disabling a row after it's been used. There is no
   * protocol-level expiry.
   *
   * **Plaintext only, like {@link OgmaraClient.sendMessage}** — same
   * constraint as {@link OgmaraClient.pressButton}. The node cross-checks an
   * edit's encrypted-or-plaintext shape against the ORIGINAL message's own
   * shape and rejects a mismatch (l2-node 0.133.0+); editing an encrypted
   * channel message's text requires {@link buildEncryptedChannelEdit} (`text`,
   * `convKey`, `epoch`, optional `buttons`) sent via
   * {@link OgmaraClient.sendMessageEnvelope} instead.
   */
  async editMessage(
    channelId: number,
    msgId: string,
    content: string,
    options?: { buttons?: ButtonRow[] },
  ): Promise<void> {
    if (!this.signer) throw new Error('Signer required');
    const envelope = await buildChatEdit(this.signer, {
      channelId,
      msgId,
      content,
      buttons: options?.buttons,
    });
    await this.postEnvelope('/api/v1/messages', envelope);
  }

  /** POST /api/v1/messages — delete a chat message (own). */
  async deleteMessage(channelId: number, msgId: string): Promise<void> {
    if (!this.signer) throw new Error('Signer required');
    const envelope = await buildChatDelete(this.signer, { channelId, msgId });
    await this.postEnvelope('/api/v1/messages', envelope);
  }

  /** POST /api/v1/messages — react to a chat message. */
  async reactToMessage(channelId: number, msgId: string, emoji: string, remove = false): Promise<void> {
    if (!this.signer) throw new Error('Signer required');
    const envelope = await buildChatReaction(this.signer, { channelId, msgId, emoji, remove });
    await this.postEnvelope('/api/v1/messages', envelope);
  }

  /** POST /api/v1/messages — delete a DM (own). */
  async deleteDm(recipient: string, msgId: string): Promise<void> {
    if (!this.signer) throw new Error('Signer required');
    const envelope = await buildDmDelete(this.signer, { recipient, msgId });
    await this.postEnvelope(`/api/v1/dm/${encodeURIComponent(recipient)}`, envelope);
  }

  /** POST /api/v1/messages — react to a DM. */
  async reactToDm(recipient: string, msgId: string, emoji: string, remove = false): Promise<void> {
    if (!this.signer) throw new Error('Signer required');
    const envelope = await buildDmReaction(this.signer, { recipient, msgId, emoji, remove });
    await this.postEnvelope(`/api/v1/dm/${encodeURIComponent(recipient)}`, envelope);
  }

  /**
   * POST /api/v1/messages — edit a news post (own, within 30 min, registered).
   *
   * `attachments` MUST be supplied with the full list the post should
   * keep after the edit — the server overwrites the stored payload with
   * the edit envelope, so omitting it drops every attachment.
   */
  async editNews(
    msgId: string,
    content: string,
    options?: { title?: string; tags?: string[]; attachments?: Attachment[] },
  ): Promise<void> {
    if (!this.signer) throw new Error('Signer required');
    const envelope = await buildNewsEdit(this.signer, {
      msgId,
      content,
      title: options?.title,
      tags: options?.tags,
      attachments: options?.attachments,
    });
    await this.postEnvelope('/api/v1/messages', envelope);
  }

  /** POST /api/v1/messages — delete a news post (own). */
  async deleteNews(msgId: string): Promise<void> {
    if (!this.signer) throw new Error('Signer required');
    const envelope = await buildNewsDelete(this.signer, { msgId });
    await this.postEnvelope('/api/v1/messages', envelope);
  }

  /** POST /api/v1/messages — sync encrypted settings to L2 node. */
  async syncSettings(data: SettingsSyncData): Promise<void> {
    if (!this.signer) throw new Error('Signer required');
    const envelope = await buildSettingsSync(this.signer, data);
    await this.postEnvelope('/api/v1/messages', envelope);
  }

  /** GET /api/v1/settings — retrieve synced settings. */
  async getSettings(): Promise<SettingsSyncResponse | null> {
    if (!this.signer) throw new Error('Signer required');
    try {
      return await this.getAuthenticated<SettingsSyncResponse>('/api/v1/settings');
    } catch {
      return null;
    }
  }

  /** POST /api/v1/messages — publish the wallet-encrypted E2E key-recovery vault (P3). */
  async syncKeyVault(data: KeyVaultSyncData): Promise<void> {
    if (!this.signer) throw new Error('Signer required');
    const envelope = await buildKeyVaultSync(this.signer, data);
    await this.postEnvelope('/api/v1/messages', envelope);
  }

  /** GET /api/v1/key-vault — retrieve the caller's encrypted key-recovery vault.
   *  Returns `null` ONLY for a genuine 404 (no vault published yet); a transient
   *  error (network/5xx/auth) is rethrown so the caller can retry rather than treat
   *  it as "no vault" and overwrite the remote copy. */
  async getKeyVault(): Promise<KeyVaultResponse | null> {
    if (!this.signer) throw new Error('Signer required');
    try {
      return await this.getAuthenticated<KeyVaultResponse>('/api/v1/key-vault');
    } catch (e) {
      // Only the route's own 404 ("no key vault found") is an empty vault;
      // any other 404 (a proxy page, a node without the route) is an error —
      // the first-mint rule reads "v1 verifiably empty" from this.
      if (e instanceof Error && /^API error \(404\): no key vault found$/.test(e.message)) return null;
      throw e;
    }
  }

  /**
   * POST /api/v1/messages — publish a sealed key vault v2 (`KeyVaultSyncV2`,
   * 0x3A; sdk-js 0.74.0). Only to a node whose `/health` lists `key_vault_v2`
   * (`nodeSupports(await client.health(), FEATURE_KEY_VAULT_V2)`); after
   * publishing, read it back with {@link getKeyVaultV2} and open it before
   * publishing v1 (protocol §2.5.1 "Read both, merge, write v2").
   */
  async syncKeyVaultV2(data: KeyVaultV2SyncData): Promise<void> {
    if (!this.signer) throw new Error('Signer required');
    const envelope = await buildKeyVaultSyncV2(this.signer, data);
    await this.postEnvelope('/api/v1/messages', envelope);
  }

  /**
   * GET /api/v1/key-vault-v2 (l2-node 0.156.0+). `found` with the record, or
   * `not_found` with the node's ADVISORY `dmSyncHead` (`complete` /
   * `incomplete` / `unknown` — never a mint input, protocol §2.5.1). A
   * transient error (network, 5xx, auth) is rethrown: never treat it as "no
   * vault".
   */
  async getKeyVaultV2(): Promise<
    | { status: 'found'; vault: KeyVaultV2Response }
    | { status: 'not_found'; dmSyncHead: 'complete' | 'incomplete' | 'unknown' }
  > {
    if (!this.signer) throw new Error('Signer required');
    try {
      const vault = await this.getAuthenticated<KeyVaultV2Response>('/api/v1/key-vault-v2');
      return { status: 'found', vault };
    } catch (e) {
      const m = e instanceof Error ? /^API error \(404\): (.*)$/s.exec(e.message) : null;
      if (!m) throw e;
      // Only the route's own body (`{"error":"not_found","dm_sync_head":…}`)
      // means "no v2 vault". Any other 404 — a node without the route, a
      // proxy page — is an error, never an empty vault (protocol §2.5.1).
      let body: { error?: unknown; dm_sync_head?: unknown } | null;
      try {
        const parsed: unknown = JSON.parse(m[1]!);
        body = parsed && typeof parsed === 'object' ? (parsed as { error?: unknown; dm_sync_head?: unknown }) : null;
      } catch {
        body = null;
      }
      if (!body || body.error !== 'not_found' || !('dm_sync_head' in body)) throw e;
      const head =
        body.dm_sync_head === 'complete' || body.dm_sync_head === 'incomplete' ? body.dm_sync_head : 'unknown';
      return { status: 'not_found', dmSyncHead: head };
    }
  }

  /** POST /api/v1/messages — report content for moderation. */
  async reportMessage(targetId: string, details: string, category: ReportData['category']): Promise<void> {
    if (!this.signer) throw new Error('Signer required');
    const envelope = await buildReport(this.signer, { targetId, details, category });
    await this.postEnvelope('/api/v1/messages', envelope);
  }

  /** POST /api/v1/messages — counter-vote against a moderation report. */
  async counterVote(reportId: string, reason?: string): Promise<void> {
    if (!this.signer) throw new Error('Signer required');
    const envelope = await buildCounterVote(this.signer, { reportId, reason });
    await this.postEnvelope('/api/v1/messages', envelope);
  }

  /**
   * POST /api/v1/messages — request deletion of a single message
   * (right-to-erasure, spec 08-compliance §3.5). Only the message's own
   * author can request this — the node's apply arm deletes purely by
   * `resolved_author`, so this can never target someone else's content.
   */
  async deleteMessageRequest(msgIdHex: string): Promise<void> {
    if (!this.signer) throw new Error('Signer required');
    const envelope = await buildDeletionRequest(this.signer, 'SingleMessage', msgIdHex);
    await this.postEnvelope('/api/v1/messages', envelope);
  }

  /**
   * POST /api/v1/messages — ask all nodes to delete the wallet's account data
   * (spec 08-compliance §3.5). **Irreversible**: ask the user first. Needs a
   * wallet registered on-chain; that registration stays.
   *
   * Despite its name, this does NOT delete all content. Nodes delete the
   * wallet's news posts, its synced settings and **the encrypted backup of its
   * message keys**: without another copy of those keys, old encrypted messages
   * can never be read again on a new device.
   *
   * Everything else stays: chat messages, direct messages, comments and
   * reposts (call {@link deleteMessageRequest} for each of them), the profile,
   * linked devices, reactions, follows, bookmarks and channel memberships. A
   * node that misses the request keeps the data.
   */
  async deleteAllContentRequest(): Promise<void> {
    if (!this.signer) throw new Error('Signer required');
    const envelope = await buildDeletionRequest(this.signer, 'AllUserContent');
    await this.postEnvelope('/api/v1/messages', envelope);
  }

  // --- Device Identity Management ---

  /**
   * Register a device key under a wallet.
   *
   * Submits a wallet-signed claim that binds the device key to the wallet.
   * The claim must be signed by the wallet (via extension or K5).
   *
   * The device key automatically co-signs the SAME claim string as a
   * **proof-of-possession** (P-0 dual-signed delegation, node 0.49.0+). With
   * both signatures the node can gossip a delegation that every peer verifies
   * itself (the wallet authorizes the binding; the device proves it holds the
   * key), so the device→wallet mapping reaches all nodes for **free** — no
   * on-chain transaction — and is unforgeable: impersonating a wallet needs
   * the wallet key, hijacking a device needs the device key.
   *
   * @param walletSignatureHex - Hex-encoded wallet signature over the claim string
   * @param walletAddress - The wallet's klv1... address
   * @param timestamp - The timestamp used in the claim string
   */
  async registerDevice(
    walletSignatureHex: string,
    walletAddress: string,
    timestamp: number,
  ): Promise<RegisterDeviceResponse> {
    if (!this.signer) throw new Error('Signer required');

    // Reconstruct the EXACT canonical claim the wallet signed (lowercase
    // device pubkey, network-bound — see buildDeviceClaim, audit 2026-08-16
    // C1 follow-up) and co-sign it with the device key.
    const network = await this.getNetwork();
    const devicePubkeyHex = this.signer.publicKeyHex.toLowerCase();
    const claimString = `ogmara-device-claim:${network}:${devicePubkeyHex}:${walletAddress}:${timestamp}`;
    const deviceSigBytes = await this.signer.signKleverMessage(
      new TextEncoder().encode(claimString),
    );
    const deviceSignatureHex = Array.from(deviceSigBytes, (b) =>
      b.toString(16).padStart(2, '0'),
    ).join('');

    const result = await this.postJson<RegisterDeviceResponse>('/api/v1/devices/register', {
      device_pubkey_hex: this.signer.publicKeyHex,
      wallet_address: walletAddress,
      wallet_signature: walletSignatureHex,
      timestamp,
      device_signature: deviceSignatureHex,
    } satisfies RegisterDeviceRequest);
    // Auto-set walletAddress on the signer after successful registration
    if (result.ok) {
      this.signer.walletAddress = walletAddress;
    }
    return result;
  }

  /**
   * Revoke a device registration. Only the owning wallet (or a sibling
   * device already delegated to it) can revoke.
   *
   * Submits a signed `DeviceRevocation` envelope via `POST /api/v1/messages`
   * instead of the legacy `DELETE /api/v1/devices/{addr}` REST endpoint —
   * that endpoint authorizes via REST auth headers only (no signed envelope),
   * so it can't be gossiped and left every OTHER node trusting a revoked
   * device until a slow independent catch-up (audit final pre-mainnet C3).
   * The envelope path applies locally AND propagates network-wide.
   */
  async revokeDevice(deviceAddress: string): Promise<RevokeDeviceResponse> {
    if (!this.signer) throw new Error('Signer required');
    const devicePubKeyHex = Array.from(addressToPubkey(deviceAddress), (b) =>
      b.toString(16).padStart(2, '0'),
    ).join('');
    const envelope = await buildDeviceRevocation(this.signer, devicePubKeyHex);
    await this.postEnvelope('/api/v1/messages', envelope);
    return { ok: true, device_address: deviceAddress };
  }

  /** List all devices registered to the authenticated wallet. */
  async listDevices(): Promise<ListDevicesResponse> {
    return this.getAuthenticated<ListDevicesResponse>('/api/v1/devices');
  }

  /**
   * Fetch a wallet's active device encryption keys (E2E P0, protocol §2.4).
   * Public X25519 key material — used by a sender to wrap message keys to each
   * of a recipient's devices.
   */
  async getEncKeys(address: string): Promise<EncKeysResponse> {
    return this.getAuthenticated<EncKeysResponse>(
      `/api/v1/users/${encodeURIComponent(address)}/enc-keys`,
    );
  }

  /**
   * POST /api/v1/channels/{id}/member-proofs (l2-node 0.142.0+) — the raw,
   * signed evidence behind each listed wallet's membership of PRIVATE channel
   * `channelId`, for client-side verification ("verify before cover", see
   * `verifyPrivateMemberProof` / `filterVerifiedMembers`). Nothing in the
   * response is trusted until verified.
   *
   * Addresses are deduplicated and sent in chunks of ≤ 100, SEQUENTIALLY (the
   * node allows one build per wallet in flight); one response per chunk, in
   * order. Throws {@link MemberProofsError} on any non-2xx (403 non-member or
   * unknown channel, 400 not private / bad address, 404 node older than
   * 0.142.0, 429 per-wallet limit or a build in flight, 503 node busy — the
   * last two `retryable`) or a malformed response; callers fail CLOSED.
   * Authenticated.
   */
  async getMemberProofs(channelId: number, addresses: readonly string[]): Promise<MemberProofsResponse[]> {
    if (!Number.isSafeInteger(channelId) || channelId <= 0) {
      throw new MemberProofsError(400, 'channelId must be a positive safe integer');
    }
    const unique = [...new Set(addresses)];
    if (unique.length === 0) return [];
    const out: MemberProofsResponse[] = [];
    for (let i = 0; i < unique.length; i += MAX_MEMBER_PROOF_ADDRESSES) {
      out.push(await this.postMemberProofs(channelId, unique.slice(i, i + MAX_MEMBER_PROOF_ADDRESSES)));
    }
    return out;
  }

  private async postMemberProofs(channelId: number, addresses: string[], powTries = 0): Promise<MemberProofsResponse> {
    const origin = this.requestOrigin();
    if (!this.signer) throw new Error('Signer required');
    const path = `/api/v1/channels/${channelId}/member-proofs`;
    const headers = await this.authHeaders('POST', path);
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), this.timeout);
    let resp: Response;
    try {
      try {
        resp = await this.fetchNode(`${this.nodeUrl}${path}`, {
          method: 'POST',
          headers: { ...headers, 'content-type': 'application/json' },
          body: JSON.stringify({ addresses }),
          signal: controller.signal,
          cache: 'no-store',
        });
      } catch (e) {
        throw new MemberProofsError(0, `member-proofs request failed: ${e instanceof Error ? e.message : String(e)}`);
      }
      if (resp.status === 429 && powTries < MAX_POW_TRIES) {
        const body = await boundedJson(resp).catch(() => null);
        if (body?.error === 'pow_required' && body?.challenge) {
          await this.ensurePowSolved(body.challenge as PowChallenge, body.address, origin);
          return this.postMemberProofs(channelId, addresses, powTries + 1);
        }
        throw new MemberProofsError(429, 'member-proofs rate limited');
      }
      if (!resp.ok) {
        const text = await boundedText(resp).catch(() => '');
        throw new MemberProofsError(resp.status, `member-proofs API error (${resp.status}): ${text.slice(0, 200)}`);
      }
      // The node's own evidence budget is ~2 MiB per response; 8 MiB bounds a
      // hostile or broken node long before JSON.parse / base64 work starts.
      let body: any;
      try {
        body = await boundedJson(resp, MAX_MEMBER_PROOFS_RESPONSE_BYTES);
      } catch (e) {
        const tooLarge = e instanceof Error && /too large/.test(e.message);
        throw new MemberProofsError(
          0,
          tooLarge
            ? `member-proofs: response too large (limit ${MAX_MEMBER_PROOFS_RESPONSE_BYTES} bytes)`
            : 'member-proofs: malformed response',
        );
      }
      if (!body || typeof body !== 'object' || !Array.isArray(body.members)) {
        throw new MemberProofsError(0, 'member-proofs: malformed response');
      }
      return body as MemberProofsResponse;
    } finally {
      clearTimeout(timeoutId);
    }
  }

  /**
   * Publish a wallet-authored `DeviceEncBinding`/`DeviceEncRevoke` envelope
   * (build it with `buildDeviceEncBinding` / `buildDeviceEncRevoke`). The
   * envelope's wallet signature is the authority; the HTTP request is
   * device-authenticated like any other.
   */
  async publishEncKeyEnvelope(walletAddress: string, envelopeBytes: Uint8Array): Promise<unknown> {
    return this.postEnvelope(
      `/api/v1/users/${encodeURIComponent(walletAddress)}/enc-keys`,
      envelopeBytes,
    );
  }

  /**
   * Publish a signed `ChannelKeyEnvelope` (0x61) — a per-device wrapped epoch key
   * for a DM (build it with `buildChannelKeyEnvelope`). Routed through the
   * generic message-ingestion path.
   *
   * @deprecated for CHANNEL scope: use {@link publishChannelKeyEnvelope}, which
   * maps the l2-node 0.143.0 arbitration answers (409 conflict, 429
   * `retry_after_ms`, 400 codes, the duplicate 409) to typed results. This
   * method stays for DM scope.
   */
  async publishKeyEnvelope(envelopeBytes: Uint8Array): Promise<unknown> {
    return this.postEnvelope('/api/v1/messages', envelopeBytes);
  }

  /**
   * Publish a signed CHANNEL-scope `ChannelKeyEnvelope` (0x61) built with
   * `buildChannelEpochKeyEnvelope` (l2-node 0.143.0+ arbitration), with a typed
   * outcome instead of an opaque body:
   *  - resolves `{status: 'stored' | 'already_present'}` (node `key_status`), or
   *    `{status: 'duplicate'}` for the plain-text 409 "message already exists"
   *    — the exact envelope is in the node's message store. NOT proof the wrap
   *    exists: a superseded loser's envelope stays there after its wrap is
   *    deleted, so confirm the commitment is still ours (`getKeyCommitment`)
   *    before treating it as success (`establishEpochKey` does);
   *  - throws `KeyCommitmentConflictError` (JSON 409 `key_commitment_conflict`:
   *    another key won this epoch — abandon ours and adopt the winner),
   *    `KeyEnvelopeRateLimitedError` (429; wait `retryAfterMs`, retry the SAME
   *    key), `KeyEnvelopeRejectedError` (400 etc.; permanent for this
   *    envelope) or `KeyEnvelopeTransientError` (network, timeout, 5xx — the
   *    envelope MAY have landed; retry the SAME key).
   * A PoW challenge is solved and the request repeated, as everywhere else.
   */
  async publishChannelKeyEnvelope(envelopeBytes: Uint8Array, powTries = 0): Promise<PublishChannelKeyResult> {
    const origin = this.requestOrigin();
    if (!this.signer) throw new Error('Signer required');
    await this.awaitRunningPow(origin);
    const path = '/api/v1/messages';
    const headers = await this.authHeaders('POST', path);
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), this.timeout);
    try {
      let resp: Response;
      try {
        resp = await this.fetchNode(`${this.nodeUrl}${path}`, {
          method: 'POST',
          headers: { ...headers, 'content-type': 'application/octet-stream' },
          body: envelopeBytes.buffer.slice(envelopeBytes.byteOffset, envelopeBytes.byteOffset + envelopeBytes.byteLength) as ArrayBuffer,
          signal: controller.signal,
          cache: 'no-store',
        });
      } catch (e) {
        throw new KeyEnvelopeTransientError(0, `key envelope request failed: ${e instanceof Error ? e.message : String(e)}`);
      }
      let text = '';
      try {
        text = await boundedText(resp, 64 * 1024);
      } catch (e) {
        if (resp.ok) throw new KeyEnvelopeTransientError(resp.status, 'key envelope: unreadable success body');
        text = '';
      }
      if (resp.ok) {
        let body: any = null;
        try { body = text ? JSON.parse(text) : null; } catch { body = null; }
        const ks = body?.key_status;
        const status: PublishChannelKeyResult['status'] = ks === 'already_present' ? 'already_present' : 'stored';
        const msgId = typeof body?.msg_id === 'string' ? body.msg_id : undefined;
        return msgId ? { status, msgId } : { status };
      }
      if (resp.status === 429 && powTries < MAX_POW_TRIES) {
        let body: any = null;
        try { body = text ? JSON.parse(text) : null; } catch { body = null; }
        if (body?.error === 'pow_required' && body?.challenge) {
          await this.ensurePowSolved(body.challenge as PowChallenge, body.address, origin);
          return this.publishChannelKeyEnvelope(envelopeBytes, powTries + 1);
        }
      }
      const out = classifyKeyEnvelopeResponse(resp.status, text);
      if (out === 'duplicate') return { status: 'duplicate' };
      throw out;
    } finally {
      clearTimeout(timeoutId);
    }
  }

  /**
   * `GET /api/v1/channels/{id}/key-commitment?epoch=N` (l2-node 0.143.0+,
   * authenticated, member-only — private AND public encrypted channels): this
   * node's arbitration state for the channel's epoch (`epoch` omitted =
   * highest known). The body is validated
   * (safe integers, 32-byte non-zero commitment); a malformed body throws.
   * Non-2xx throws (404 = not a member, unknown channel, or a pre-0.143 node).
   */
  async getKeyCommitment(channelId: number, epoch?: number): Promise<KeyCommitmentInfo> {
    if (!Number.isSafeInteger(channelId) || channelId <= 0) throw new Error('channelId must be a positive safe integer');
    if (epoch !== undefined && (!Number.isSafeInteger(epoch) || epoch < 0)) {
      throw new Error('epoch must be a non-negative safe integer');
    }
    const q = epoch !== undefined ? `?epoch=${epoch}` : '';
    const body = await this.getAuthenticated<unknown>(`/api/v1/channels/${channelId}/key-commitment${q}`);
    const info = parseKeyCommitmentInfo(body);
    if (!info || info.channel_id !== channelId || (epoch !== undefined && info.epoch !== epoch)) {
      throw new KeyEnvelopeRejectedError(0, 'malformed key-commitment response');
    }
    return info;
  }

  /**
   * Fetch THIS wallet's per-device wrapped key envelope for a `keyScope` (a DM
   * `conversation_id` hex, or a channel scope). Returns the latest epoch unless one
   * is given. `deviceId` is the caller's device id (hex). The node only ever serves
   * envelopes wrapped for the authenticated wallet, and the blob is ECIES-sealed to
   * a device enc key the caller must hold to unwrap.
   *
   * `{ proof: true }` (l2-node 0.143.0+) also returns the raw signed envelope
   * and, for a device signer, its device claim, so the AUTHOR can be verified
   * with `verifyChannelKeyWrap` instead of trusting the node. For a channel
   * scope pass `author = ''` (channel keys are stored author-agnostically).
   */
  async getKeyEnvelope(
    keyScopeHex: string,
    deviceId: string,
    author?: string,
    epoch?: number,
    options: { proof?: boolean } = {},
  ): Promise<KeyEnvelopeResponse> {
    const params = new URLSearchParams({ device_id: deviceId });
    if (author !== undefined) params.set('author', author);
    if (epoch !== undefined) params.set('epoch', String(epoch));
    if (options.proof) params.set('proof', '1');
    return this.getAuthenticated<KeyEnvelopeResponse>(
      `/api/v1/keys/${encodeURIComponent(keyScopeHex)}?${params.toString()}`,
    );
  }

  /**
   * Highest epoch of `author`'s key wrapped to ANY of this wallet's devices in a
   * `keyScope` — including revoked or no longer listed devices (`null` = none).
   * Pick a fresh DM epoch above it so it never lands on an epoch one of your
   * own devices already used (protocol §8.2.3). `author` defaults to the own
   * wallet. l2-node 0.157.0+ (`/health` feature `key_max_epoch_v1`); an older
   * node throws {@link KeyMaxEpochUnsupportedError}, any other failure throws
   * as usual — never read a failure as "no key".
   */
  async getKeyMaxEpoch(keyScopeHex: string, author?: string): Promise<number | null> {
    const params = new URLSearchParams();
    if (author) params.set('author', author);
    const qs = params.toString();
    let body: { max_epoch?: unknown };
    try {
      body = await this.getAuthenticated<{ max_epoch?: unknown }>(
        `/api/v1/keys/${encodeURIComponent(keyScopeHex)}/max-epoch${qs ? `?${qs}` : ''}`,
      );
    } catch (e) {
      if (e instanceof Error && /^API error \(404\)/.test(e.message)) throw new KeyMaxEpochUnsupportedError();
      throw e;
    }
    const m = body?.max_epoch;
    if (m === null || m === undefined) return null;
    if (typeof m !== 'number' || !Number.isSafeInteger(m) || m < 0) {
      throw new Error('malformed key max-epoch response');
    }
    return m;
  }

  /** Discover nodes from the current home node for failover. */
  async discoverNodes(): Promise<void> {
    const resp = await this.listNodes();
    this.knownNodes = resp.nodes
      .map((n) => n.api_endpoint)
      .filter((url): url is string => !!url && url.length > 0);
  }

  /**
   * Resolve (and cache) this client's target Klever network ("testnet"/
   * "mainnet"), from `/health`. Needed by envelope builders that don't take
   * a `WalletSigner` — e.g. `buildDeviceEncBinding`/`buildDeviceEncRevoke`
   * (`@ogmara/sdk`'s `encryption.ts`), whose `network` parameter binds the
   * envelope's msg_id to this network (audit 2026-08-16 C1).
   */
  async getNetwork(): Promise<string> {
    return (await this.getNodeBinding()).network;
  }

  /**
   * The network and node auth signatures are meant for, from `/health` and
   * checked against the on-chain registry (`checkNodeIdentity`).
   *
   * @throws NetworkMismatchError / NodeMismatchError for a node nothing may be
   *   signed for.
   */
  async getNodeBinding(): Promise<NodeBinding> {
    return this.nodeBinding.get();
  }

  // --- Internal helpers ---

  /** `nodeFetch`, and after a refused login the node is asked again who it is. */
  private async fetchNode(url: string, init?: RequestInit): Promise<Response> {
    const resp = await nodeFetch(url, init);
    if (resp.status === 401) this.nodeBinding.loginRefused();
    return resp;
  }

  /**
   * Sign auth headers for `method path`, binding to this node's identity
   * (audit 2026-06-07 host-binding). Public so callers that must issue the
   * request themselves — e.g. a Tauri/native fetch for large bodies, or a
   * multipart upload — can obtain correctly host-bound, nonce'd headers
   * without reaching into the signer. The `path` should be the request path
   * (query string is stripped before signing, matching the node verifier).
   */
  async authHeaders(method: string, path: string): Promise<AuthHeaders> {
    if (!this.signer) throw new Error('Signer required');
    const binding = await this.getNodeBinding();
    return this.signer.signRequest(method, path, binding);
  }

  private async getAuthenticated<T>(path: string, powTries = 0): Promise<T> {
    const origin = this.requestOrigin();
    if (!this.signer) throw new Error('Signer required');
    const headers = await this.authHeaders('GET', path);
    const url = `${this.nodeUrl}${path}`;
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), this.timeout);

    try {
      // `cache: 'no-store'`: the browser/webview's HTTP cache keys a GET
      // response by URL only, blind to the auth headers that determine WHO
      // this response is for. Two different signed identities requesting the
      // exact same path (e.g. `GET /api/v1/channels?page=1&limit=50` right
      // after a multi-account switch) would otherwise let the second caller
      // silently receive the FIRST caller's real response straight from
      // cache — including private data they were never authorized to see —
      // with no network round trip and no re-validation against the new auth
      // headers. Every authenticated endpoint MUST bypass this cache; the
      // server, not the local HTTP cache, is the only thing allowed to
      // decide what a given signed identity can see. See project memory:
      // cross-account leak, 2026-09-05 (HTTP-cache root cause).
      const resp = await this.fetchNode(url, { headers: { ...headers }, signal: controller.signal, cache: 'no-store' });

      // Handle PoW challenge: auto-solve and retry once
      if (resp.status === 429) {
        await this.solvePowRefusal(resp, origin, powTries);
        return this.getAuthenticated(path, powTries + 1);
      }

      if (!resp.ok) {
        const text = await boundedText(resp).catch(() => '');
        throw new Error(`API error (${resp.status}): ${text.slice(0, 200)}`);
      }
      return boundedJson(resp);
    } finally {
      clearTimeout(timeoutId);
    }
  }

  private async get<T>(path: string, powTries = 0): Promise<T> {
    const origin = this.requestOrigin();
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), this.timeout);

    try {
      // Send auth headers when available (for optional-auth endpoints like
      // channels list). This is best-effort: if the node binding can't be
      // fetched (e.g. an old node without node_id in /health), proceed
      // unauthenticated rather than failing the public read.
      let headers: Record<string, string> = {};
      if (this.signer) {
        try {
          headers = { ...await this.authHeaders('GET', path) };
        } catch (e) {
          // A busy node is no reason to ask unsigned: the answer would silently lack
          // what only this wallet may see (private channels in the list).
          if (e instanceof Error && e.message.startsWith('API error (429)')) throw e;
          // Not the node it claims to be: its answers are not to be trusted either.
          if (e instanceof NodeMismatchError) throw e;
          headers = {};
        }
      }
      // Read only now: loading the binding may have moved the address to https.
      const url = `${this.nodeUrl}${path}`;
      // `cache: 'no-store'` — see the identical comment in `getAuthenticated`
      // above. This is the MORE dangerous of the two paths: `get()` is used
      // by "optional-auth" endpoints like `listChannels()` that behave
      // differently per caller (a private channel is included only for an
      // authenticated member) — this is the exact call whose cached
      // response, replayed across a multi-account switch with no re-fetch,
      // handed a brand-new account another account's private channel list.
      const resp = await this.fetchNode(url, { headers, signal: controller.signal, cache: 'no-store' });

      // Handle PoW challenge: auto-solve and retry once
      if (resp.status === 429) {
        await this.solvePowRefusal(resp, origin, powTries);
        return this.get(path, powTries + 1);
      }

      if (!resp.ok) {
        const text = await boundedText(resp).catch(() => '');
        throw new Error(`API error (${resp.status}): ${text.slice(0, 200)}`);
      }
      return boundedJson(resp);
    } finally {
      clearTimeout(timeoutId);
    }
  }

  /**
   * Like `get`, but takes a fully-qualified URL instead of a path so
   * the caller can target a node other than `this.nodeUrl`. Used by
   * `getNetworkIdentity(url?)` for the consumer-side reachability
   * probe in spec 13 §10.9.
   *
   * No auth headers, no PoW retry — probes are public read-only and
   * shouldn't burn the caller's PoW budget on a target node.
   */
  private async getAbsolute<T>(url: string, onAnswer?: (resp: Response) => void): Promise<T> {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), this.timeout);
    try {
      const resp = await this.fetchNode(url, { signal: controller.signal, cache: 'no-store' });
      if (!resp.ok) {
        const text = await boundedText(resp).catch(() => '');
        throw new Error(`API error (${resp.status}): ${text.slice(0, 200)}`);
      }
      onAnswer?.(resp);
      return boundedJson(resp);
    } finally {
      clearTimeout(timeoutId);
    }
  }

  /** POST with envelope bytes (MessagePack binary body). */
  private async postEnvelope<T>(path: string, envelopeBytes: Uint8Array, powTries = 0): Promise<T> {
    const origin = this.requestOrigin();
    if (!this.signer) throw new Error('Signer required');

    // If a PoW solve is already underway, wait for it before sending so we don't
    // issue another pending challenge in parallel (the node caps pending challenges
    // → 503). Once verified, this is a no-op and writes run fully in parallel.
    await this.awaitRunningPow(origin);

    const headers = await this.authHeaders('POST', path);
    const url = `${this.nodeUrl}${path}`;
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), this.timeout);

    try {
      const resp = await this.fetchNode(url, {
        method: 'POST',
        headers: {
          ...headers,
          'content-type': 'application/octet-stream',
        },
        body: envelopeBytes.buffer.slice(envelopeBytes.byteOffset, envelopeBytes.byteOffset + envelopeBytes.byteLength) as ArrayBuffer,
        signal: controller.signal,
        cache: 'no-store',
      });

      // Handle PoW challenge: auto-solve and retry once
      if (resp.status === 429) {
        await this.solvePowRefusal(resp, origin, powTries);
        return this.postEnvelope(path, envelopeBytes, powTries + 1);
      }

      if (!resp.ok) {
        const text = await boundedText(resp).catch(() => '');
        throw new Error(`API error (${resp.status}): ${text.slice(0, 200)}`);
      }
      return boundedJson(resp);
    } finally {
      clearTimeout(timeoutId);
    }
  }

  /** PUT with envelope bytes (MessagePack binary body). */
  private async putEnvelope(path: string, envelopeBytes: Uint8Array, powTries = 0): Promise<void> {
    const origin = this.requestOrigin();
    if (!this.signer) throw new Error('Signer required');
    await this.awaitRunningPow(origin);
    const headers = await this.authHeaders('PUT', path);
    const url = `${this.nodeUrl}${path}`;
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), this.timeout);

    try {
      const resp = await this.fetchNode(url, {
        method: 'PUT',
        headers: { ...headers, 'content-type': 'application/octet-stream' },
        body: envelopeBytes.buffer.slice(envelopeBytes.byteOffset, envelopeBytes.byteOffset + envelopeBytes.byteLength) as ArrayBuffer,
        signal: controller.signal,
        cache: 'no-store',
      });

      // Handle PoW challenge: auto-solve and retry once
      if (resp.status === 429) {
        await this.solvePowRefusal(resp, origin, powTries);
        return this.putEnvelope(path, envelopeBytes, powTries + 1);
      }

      if (!resp.ok) {
        const text = await boundedText(resp).catch(() => '');
        throw new Error(`API error (${resp.status}): ${text.slice(0, 200)}`);
      }
    } finally {
      clearTimeout(timeoutId);
    }
  }

  /** DELETE with envelope bytes (MessagePack binary body). */
  private async deleteEnvelope(path: string, envelopeBytes: Uint8Array, powTries = 0): Promise<void> {
    const origin = this.requestOrigin();
    if (!this.signer) throw new Error('Signer required');
    await this.awaitRunningPow(origin);
    const headers = await this.authHeaders('DELETE', path);
    const url = `${this.nodeUrl}${path}`;
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), this.timeout);

    try {
      const resp = await this.fetchNode(url, {
        method: 'DELETE',
        headers: { ...headers, 'content-type': 'application/octet-stream' },
        body: envelopeBytes.buffer.slice(envelopeBytes.byteOffset, envelopeBytes.byteOffset + envelopeBytes.byteLength) as ArrayBuffer,
        signal: controller.signal,
        cache: 'no-store',
      });

      // Handle PoW challenge: auto-solve and retry once
      if (resp.status === 429) {
        await this.solvePowRefusal(resp, origin, powTries);
        return this.deleteEnvelope(path, envelopeBytes, powTries + 1);
      }

      if (!resp.ok) {
        const text = await boundedText(resp).catch(() => '');
        throw new Error(`API error (${resp.status}): ${text.slice(0, 200)}`);
      }
    } finally {
      clearTimeout(timeoutId);
    }
  }

  /**
   * POST with JSON body (for non-envelope endpoints like device registration).
   * With `signer`, the request is signed by THAT signer (not whatever
   * `this.signer` is by then) and aborted if the client's signer changed
   * during the await for the headers.
   */
  private async postJson<T>(path: string, body: Record<string, unknown>, signer?: WalletSigner, powTries = 0): Promise<T> {
    const origin = this.requestOrigin();
    const s = signer ?? this.signer;
    if (!s) throw new Error('Signer required');
    const binding = await this.getNodeBinding();
    const headers = await s.signRequest('POST', path, binding);
    if (signer) this.assertSameSigner(signer);
    const url = `${this.nodeUrl}${path}`;
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), this.timeout);

    try {
      const resp = await this.fetchNode(url, {
        method: 'POST',
        headers: { ...headers, 'content-type': 'application/json' },
        body: JSON.stringify(body),
        signal: controller.signal,
        cache: 'no-store',
      });

      // Handle PoW challenge: auto-solve and retry once
      if (resp.status === 429) {
        await this.solvePowRefusal(resp, origin, powTries);
        return this.postJson(path, body, signer, powTries + 1);
      }

      if (!resp.ok) {
        const text = await boundedText(resp).catch(() => '');
        throw new Error(`API error (${resp.status}): ${text.slice(0, 200)}`);
      }
      return boundedJson(resp);
    } finally {
      clearTimeout(timeoutId);
    }
  }

  /** Throws when {@link withSigner} set another account since `epoch` was read. */
  private assertSameAccount(epoch: number): void {
    if (this.signerEpoch !== epoch) throw new Error('account changed during the operation; aborted');
  }

  /** The account a request is made for: signing key plus the wallet it acts for. */
  private static powAccount(signer: WalletSigner | undefined): string {
    return `${signer?.address ?? ''}|${signer?.walletAddress ?? ''}`;
  }

  /** Who a request is made for; read at its START, before any await. */
  private requestOrigin(): RequestOrigin {
    return { epoch: this.signerEpoch, account: OgmaraClient.powAccount(this.signer) };
  }

  /**
   * Before a write: wait for a solve this account already runs, so the write does
   * not get a challenge of its own. A failed solve is ignored, the write reports its
   * own error; but it never goes on under another account than the one that started it.
   */
  private async awaitRunningPow(origin: RequestOrigin): Promise<void> {
    const account = OgmaraClient.powAccount(this.signer);
    const running = [...this.powRunning.values()].filter((r) => r.account === account);
    if (running.length === 0) return;
    await Promise.allSettled(running.map((r) => r.promise));
    this.assertSameAccount(origin.epoch);
  }

  /**
   * A 429: solves the puzzle it carries (the caller then repeats the request), else throws
   * the API error. `tries` = how often this request was repeated already.
   */
  private async solvePowRefusal(resp: Response, origin: RequestOrigin, tries: number): Promise<void> {
    const text = await boundedText(resp).catch(() => '');
    let body: any = null;
    try { body = JSON.parse(text); } catch { body = null; }
    if (body?.error !== 'pow_required' || !body?.challenge) {
      throw new Error(`API error (429): ${text.slice(0, 200)}`);
    }
    if (tries >= MAX_POW_TRIES) throw new Error(POW_AGAIN);
    await this.ensurePowSolved(body.challenge as PowChallenge, body.address, origin);
  }

  /**
   * Make the account ready to repeat a refused request. One solve runs per account at
   * a time, whatever addresses the node names: everyone else awaits it. A request is
   * only repeated for the account it was made for (`origin`). The caller bounds its
   * repeats, so returning without a solve cannot loop.
   */
  private async ensurePowSolved(challenge: PowChallenge, resolvedAddress: string | undefined, origin: RequestOrigin): Promise<void> {
    const named = typeof resolvedAddress === 'string' && resolvedAddress ? resolvedAddress : null;
    if (this.signerEpoch !== origin.epoch) {
      // The refusal arrived after an account change. The request is given up, but its
      // challenge is solved in the background: left alone it stays pending on the node,
      // and three of those keep that account from writing until they expire.
      if (named && !this.powDone.has(named)) {
        this.runPow(challenge, named, origin.account).catch(() => { /* the next write gets a new one */ });
      }
      this.assertSameAccount(origin.epoch);
    }
    const signer = this.signer;
    if (!signer) throw new Error('Signer required');
    // The address from the node's 429 is the exact author it issued the challenge
    // for. It can change for one signer: a device is asked as `ogd1…` first and as
    // its wallet once it is linked, and then needs a second solution.
    const address = named ?? (signer.walletAddress || signer.address);
    // A refusal sent before the solution arrived: just repeat the request.
    if (this.powDone.has(address)) return;
    try {
      await this.runPow(challenge, address, OgmaraClient.powAccount(signer));
    } finally {
      this.assertSameAccount(origin.epoch);
    }
  }

  /** The solve running for this address or account, else a new one for `challenge`. */
  private async runPow(challenge: PowChallenge, address: string, account: string): Promise<void> {
    const running = this.powRunning.get(address)
      ?? [...this.powRunning.values()].find((r) => r.account === account);
    if (running) return running.promise;
    if (this.powSolved >= MAX_POW_PER_ACCOUNT) throw new Error(POW_AGAIN);
    const promise = this.solvePow(challenge, address, account)
      .finally(() => { this.powRunning.delete(address); });
    this.powRunning.set(address, { promise, account });
    return promise;
  }

  /** Solve a challenge and submit the solution for `address`. */
  private async solvePow(challenge: PowChallenge, address: string, account: string): Promise<void> {
    this.onPowStart?.();

    // A hostile or misconfigured node can ask for days of work on a phone; our
    // nodes' challenges expire after 5 minutes.
    const abort = new AbortController();
    const limit = setTimeout(() => abort.abort(), MAX_POW_MS);
    let result: PowResult;
    try {
      result = await solveChallengeAsync(challenge, this.onPowProgress, {
        signal: abort.signal,
        // The account in use goes first; one that was left goes on slowly meanwhile.
        pauseMs: () => {
          const current = OgmaraClient.powAccount(this.signer);
          return account !== current && [...this.powRunning.values()].some((r) => r.account === current) ? 100 : 0;
        },
      });
    } finally {
      clearTimeout(limit);
    }

    this.onPowComplete?.(result.elapsed_ms);

    const solution = { challenge_id: challenge.challenge_id, address, nonce: result.nonce };

    const url = `${this.nodeUrl}/api/v1/pow/verify`;
    // Bounded: every write of this account waits for the answer.
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), this.timeout);
    try {
      const resp = await this.fetchNode(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(solution),
        signal: controller.signal,
        cache: 'no-store',
      });
      if (!resp.ok) {
        const text = await boundedText(resp).catch(() => '');
        throw new Error(`PoW verification failed (${resp.status}): ${text.slice(0, 200)}`);
      }
      const body = await boundedJson(resp);
      if (!body.ok) {
        throw new Error(`PoW verification rejected: ${body.error ?? 'unknown'}`);
      }
    } finally {
      clearTimeout(timeoutId);
    }

    this.powDone.add(address);
    // The limit is for the account in use; a solve finished for another one is not its.
    if (account === OgmaraClient.powAccount(this.signer)) this.powSolved++;
  }
}

/** The node predates `GET /keys/{scope}/max-epoch` (l2-node < 0.157.0). */
export class KeyMaxEpochUnsupportedError extends Error {
  constructor() {
    super('node does not support key max-epoch (l2-node 0.157.0+)');
    this.name = 'KeyMaxEpochUnsupportedError';
  }
}
