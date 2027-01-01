# Changelog

All notable changes to the Ogmara JS/TS SDK will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.81.0] - 2027-01-01

### Fixed

- **Writes to a node saved with `http://` no longer get lost.** Many nodes redirect http to https, and that turns a POST
  into a GET. The node never saw the write, and `createChannel()` took the list of channels for a success and returned no
  channel ID. The client now uses the https address of the same host as soon as the node's `/health` redirects there.
- Live updates (`subscribe`) work with such an address too. They were refused for good. A node that can only be reached
  over http is still refused.
- Login headers go out over https from the first request on, if the node redirects there.
- `createChannel()` fails when the node does not confirm the channel. The returned `channel_id` is the one that was
  signed, not what the node says.

### Added

- `SlugField`: the slug field of a "create channel" form without any UI framework. It suggests a slug from the display
  name, checks it with the lookup you pass in, and finds a free one. Parts of it on their own: `suggestSlug`,
  `slugProblem`, `cleanSlugInput`, `slugVariant`, `fallbackSlug`, and `newPrivateSlug` for private channels.
- `listChannels(page, limit, sort, { q, after })` and `next_after` in the answer (l2-node 0.169.0): search by slug or
  name, and pages that do not skip channels.
- `NodeRedirectError`: thrown when any other redirect answers a write. Such a write may not have been handled.
  This includes 307/308 redirects to another host, which worked before: use the node's real address instead.

## [0.80.0] - 2026-12-29

### Added

- `maxUploadFileBytes(health)`: the largest file the node takes, from its `health()` answer. The node's owner sets it
  (`max_upload_bytes`, l2-node 0.166.0). For older nodes it is just under 10 MiB.

### Fixed

- `uploadMedia()` gives large files more time: `timeout` plus one second per 64 KiB, at most 15 minutes more. It gave up
  after 30 seconds by default, whatever the size.

## [0.79.1] - 2026-12-29

### Security

- **More camera subtitles are recognised:** coordinates in degrees and minutes (`52°31'12"`, `N52° 31.205`), with a
  decimal comma (`lat=52,520008`), and recording times without separators (`20240501 143721`). 0.79.0 leaves them in
  MP4 and MOV files. Lines such as "Bake at 350° 45' until golden" stay.
- Unknown boxes and text one level deeper in MP4, MOV and HEIC files are removed too.

## [0.79.0] - 2026-12-29

### Security

- **Photos and videos lose their private metadata before the upload.** Nodes store files unchanged, so the place, time
  and camera in a photo were readable by everyone. `uploadMedia()` now removes them. Pixels, colour profile, animation
  and orientation stay the same, nothing is recompressed.
  - Cleaned: JPEG, PNG, WebP, GIF, JPEG XL, HEIC, AVIF, MP4 and MOV. Title and artist tags of M4A files go too.
  - Subtitles, chapters, 360° projection and HDR gain maps stay. A subtitle track is removed only when it holds camera
    data (coordinates or recording times), as drones write it. Time code tracks are removed.
  - Not removed: data that a camera wrote into the video stream itself (except notes in H.264 and H.265), and previews
    inside HEIC and AVIF. iPhone photos in Apple's own HDR format may lose the HDR effect.
  - **Refused:** TIFF, camera raw, JPEG 2000, JPEG XR, PSD, and damaged photos or videos. `uploadMedia()` throws
    `MediaMetadataError` (`code: 'MEDIA_METADATA_NOT_REMOVABLE'`) and sends nothing.
  - Not cleaned: every other type, for example WebM, AVI, MP3, PDF and SVG.
  - Files uploaded earlier keep their metadata.
- **Encrypted uploads: call `stripMediaMetadata(bytes)` before `encryptFile()`.** The SDK can't do it afterwards.

### Added

- `stripMediaMetadata()`, `stripBlobMetadata()`, `MediaMetadataError`, `MEDIA_METADATA_ERROR_CODE`.

### Changed

- The `size` in the answer of `uploadMedia()` can be smaller than the file you passed in. Use it for `size_bytes`.

## [0.78.1] - 2026-12-29

### Fixed

- The description of `deleteAllContentRequest()` promised to delete all content of a wallet. Nodes delete only its news
  posts, synced settings and the encrypted backup of its message keys. Chat messages, direct messages, comments and
  reposts stay; request their deletion one by one with `deleteMessageRequest()`. The profile, linked devices, reactions,
  follows, bookmarks and channel memberships stay too. The code has not changed.

## [0.78.0] - 2026-12-29

### Security

- **A node can no longer obtain a login for another node.** Logins are signed for one node ID, and the SDK took that ID
  from the node itself. A hostile node could name another node and use the login there as the user. REST client and
  WebSocket now check the ID in the on-chain registry before signing and throw `NodeMismatchError` if it belongs to a
  registered node with other host names. The WebSocket calls `onError` and tries again later, still without a login.
  - Still possible: naming a node that is not registered, is paused, is registered without an address, or anchors with a
    separate wallet. The registry does not reveal the IDs or hosts of those.
  - Local and LAN addresses are not checked. If the Klever RPC can't be read and nothing is known against the
    node from the last ten minutes, the login goes ahead and the check is repeated later.
  - A client that signs now also contacts `node.mainnet.klever.org` or `node.testnet.klever.org`.
  - **If you reach a registered node under a host name it did not publish,** set the new `expectedNodeId`.
- A `node_id` or `network` that is not a plain word is refused: `["<id>"]` in the node's JSON passed comparisons and was
  signed as `<id>`.
- `pingNode()` and `discoverAndPingNodes()` treat a node that names another node's ID as unreachable. URLs that nodes list
  for others are passed on in their normalised spelling.
- A host caught with a foreign ID stays refused for 10 minutes, also when Klever can't be read or it names another ID.
  Only an ID the registry lists for that host is accepted at once.
- A Klever answer whose body never arrives now ends with the time limit. Empty answers are errors.
- Addresses from the registry: names that are really IP addresses (`/dns4/127.0.0.1`, `0x7f.1`), IPv4 addresses with
  leading zeros, more local IPv6 forms and names without a dot no longer become an `endpoint`.

### Added

- `expectedNodeId` in `ClientConfig` and `WsOptions`: sign only for this node, without asking the registry.
- `OgmaraClient.checkedHealth()`: `health()` that rejects a node naming another node's ID. Use it to choose a node.
- `OgmaraClient.getNodeBinding()`, `checkNodeIdentity()`, `nodeIdOf()`, `NodeMismatchError`.
- `NodeInfo.peer_id` and `AnchorStatus.total_anchors`, which nodes already send.

### Changed

- `validateNodeUrl()` without `allowPrivateHosts` also refuses names without a dot and names ending in `.arpa`.
- `getKnownNodes()` returns normalised URLs, and none for an invalid one.
- The WebSocket asks `/health` again after every disconnect.
- After a refused login (401) the client asks the node again who it is, at most every 10 seconds.

### Fixed

- `getKnownNodes()` listed a node twice when it was in both the node list and the presence records. Nodes that are only
  connected no longer count as registered on-chain.

## [0.77.2] - 2026-12-27

Documentation only, no code changes.

### Changed

- **The README is much shorter** and covers what a new user needs: install, first calls, live updates and links.
  The sections on channel key epochs and the channel keyring moved unchanged to `docs/channel-keys.md`.

### Removed

- The README no longer describes the embeddable widget: it is not part of the npm package and its download address
  does not exist yet. The source stays in `src/widget.ts`.

## [0.77.1] - 2026-12-27

### Added

- `solveChallengeAsync` takes `options.signal` (an `AbortSignal`; it then rejects with `PowAbortedError`) and
  `options.pauseMs`, the pause after each slice of work.

### Fixed

- **The proof of work for a new wallet blocked an app without a JIT compiler for minutes** (React Native).
  The solver paused only every 50,000 hashes, which is several seconds on a phone, so every network answer waited.
  It now pauses about every 12 ms.
- **The solver is about five times faster without a JIT compiler.** The fixed part of the input is hashed once.
- **After an account change on the same client, the new account's puzzle was not solved** when the previous
  account had solved one: its writes were refused. The same happened to a device linked to its wallet later.
  Solutions now count for the address the node named.
- A write that waited for the previous account's puzzle fails instead of being sent under the new account. That
  puzzle is still finished in the background, so the account can write at once when it is used again.
- Publishing a channel key and reading member proofs are repeated up to three times after a puzzle, like all other
  requests. One try was too few when a device was linked to its wallet at that moment.
- A challenge no node can be set to is refused, one that takes more than 10 minutes is given up, and sending the
  solution has a time limit. Before, all writes could wait without end.
- A 429 answer that is not a puzzle keeps the node's text in the error.

## [0.77.0] - 2026-12-27

### Added

- **The device's signature for an on-chain link.** From contract 0.13.0 on, `delegateDevice` needs the
  device's own signature. `signDeviceDelegation` makes it, `verifyDeviceDelegation` checks it before a
  wallet pays for the transaction, and `encodeDeviceLinkCode` / `decodeDeviceLinkCode` turn it
  into a code a person can copy to the wallet's app. The usual link through a node (`registerDevice`) is unchanged.

## [0.76.0] - 2026-12-26

### Added

- **A busy node is asked again.** When a node's per-IP limit refuses a request (429, plain
  text), the client waits and repeats it, up to three times within about 7 s and within the
  request's own time limit. The node refuses such a request before handling it, so this is
  safe for writes too. JSON 429 answers (proof of work, per-wallet limits) are returned as
  before.

### Fixed

- **Requests sent at the same moment asked for the node's identity once each.** Before the
  first `/health` answer, every signed request sent its own: about 20 at an app start, which
  used up the node's per-IP allowance. They now share one.
- `pingNode` and `discoverAndPingNodes` ask a busy node again before they report it as unreachable. The
  time returned is that of one request, without the waits.
- A signed client no longer falls back to an unsigned read because the node is busy: the
  channel list could silently lack private channels. The 429 is returned instead.

## [0.75.0] - 2026-12-16

### Changed

- **Testnet post-quantum activation set: `PQ_KEM_ACTIVATION_MS.testnet` =
  `1799366400000` (2027-01-08T00:00:00Z)** (protocol §8.1.6, plan Phase 7). From
  that instant classic key wraps are refused on testnet (`pqRequiredAt`), and
  `pqActivationMatches` requires a testnet node to report the same value
  (l2-node 0.157.0+); a node without it is a mismatch. Mainnet is unchanged (0).

### Added

- `keyPredatesPqActivation(network, keyTs)` — whether a key established at
  `keyTs` predates the activation (no `key_ts` = pre-activation); always `false`
  where the activation is 0 or unset.
- `pqRotationStaggerMs(keyScope, wallet)` and `PQ_ROTATION_STAGGER_MAX_MS` — the
  spec's `u64_be(Keccak-256(key_scope ‖ wallet)[0..8]) mod 600 000` stagger for
  private-channel activation rotations triggered by opening a channel or by
  background work.
- `OgmaraClient.getKeyMaxEpoch(keyScope, author?)` and
  `KeyMaxEpochUnsupportedError` — `GET /keys/{scope}/max-epoch` (l2-node
  0.157.0+): the highest epoch of the own key over all own devices, including
  ones the directory no longer lists. A node without the endpoint throws
  `KeyMaxEpochUnsupportedError`; any other failure throws as usual (never read
  as "no key"), and a malformed value is refused.

### Fixed

- Tests that build classic testnet wraps pin the clock before the activation,
  so they keep passing after 2027-01-08.

### Security

- Dev dependency (test tooling only, not in the published package): vite 8.4.4
  via vitest (GHSA-p4f5-76q4-ffq7, dev server RCE when exposed to the network),
  `npm audit fix`.

## [0.74.0] - 2026-12-07

Post-quantum hybrid key wrapping and key vault v2 (protocol §2.4, §2.5.1,
§4.1.7, §8.1; post-quantum plan Phase 4). Works against **l2-node 0.156.0+**
(`/health` features `pq_kem_v1`, `key_vault_v2`); older nodes refuse hybrid
wraps and 0x3A. Classic wraps, v1 bindings and the v1 vault stay
byte-identical, but building a key envelope now needs the client's configured
`network` (or `pqRequired`) and, for DMs, `keyTs` — see Security and Changed.

### Added

- **X-Wing hybrid KEM** (ML-KEM-768 + X25519, draft-connolly-cfrg-xwing-kem-10):
  `xwingKeygen`, `xwingEncaps`, `xwingDecaps`, `xwingRandomSeed` and the size
  constants. Encaps refuses a recipient key that fails the ML-KEM modulus check
  or has a low-order X25519 half; decaps never throws on ciphertext content.
- **Wrap v2:** `wrapKeyV2`, `wrapKeyV2With`, `unwrapKeyV2`, `WRAP_ALG_XWING`.
  The wrap key binds the key scope, scope kind, epoch and target device.
- **Device KEM key and binding v2:** `generateDeviceKemKey`, `kemPublicKeyHex`,
  `encBindClaimV2`, `KEM_ALG_XWING`; `buildDeviceEncBinding` takes an optional
  `kemPubHex` and then signs the v2 claim. `verifyEncKeyKem` checks a
  directory row's KEM key (a correctly signed key that cannot be encapsulated
  to is `invalid`); `verifyEncKeyBinding` understands `claim_version` 2.
- **Per-device wrapping:** `wrapKeyForDevice` (hybrid when the recipient has a
  verified `kemPub`; `pqRequired` throws `DeviceNeedsUpdateError` instead of
  wrapping classic) and `unwrapKeyForDevice` (dispatches on `wrap_alg`, never
  falls back). A `kemPub` that fails the ML-KEM modulus check or has a
  low-order X25519 half throws `InvalidKemKeyError` (`isValidXwingPublicKey`),
  and `establishEpochKey` reports both errors as rejected targets
  (`device_needs_update`, `invalid_kem_key`) instead of retrying them.
  `buildChannelKeyEnvelope` refuses a hybrid wrap made for another scope,
  epoch or device, and emits `wrap_alg` / `kem_ct` and an
  all-zero `eph_pub` for a hybrid wrap; `buildChannelEpochKeyEnvelope` takes
  `kemPub` / `pqRequired`; `verifyChannelKeyWrap` takes `kemSeed` and checks
  `wrap_alg` / `kem_ct` against the signed payload.
- **Key vault v2** (`KeyVaultSyncV2`, 0x3A): random vault root key in up to 16
  slots. `deriveVaultKeksFromSig` derives the v1 backup key and the v2 SIG slot
  key from one wallet signature; recovery codes (`generateRecoveryCode`,
  `formatRecoveryCode`, `parseRecoveryCode` with checksum, case, space, hyphen
  and O/I/L tolerance); `sealKeyVaultV2` / `openKeyVaultV2` (an out-of-bounds
  header — including one with fields this client does not know — is
  `needs_update`, never `unreadable`; every usable slot is tried, so a stale
  slot never hides a good one); `sealKeyVaultV2` takes this device's unlock
  material and refuses to seal a VRK none of its usable slots opens to;
  `mergeVaultKeyrings` (returns copies, safe to wipe the inputs);
  `buildKeyVaultSyncV2`; client `syncKeyVaultV2` / `getKeyVaultV2`. The
  first-mint policy (protocol §2.5.1, decision D34) is the app's.
  `getKeyVaultV2` treats only the route's own 404 body as "no v2 vault"; its
  `dmSyncHead` is advisory and never a reason to mint.
- `PQ_KEM_ACTIVATION_MS` (mainnet `0`, testnet unset), `pqRequiredAt`,
  `pqActivationMatches(health, network)`, `PqGate`, `mintVaultV2Header` (the
  header for a new vault root key: SIG + new recovery slot only; refuses a
  remote header with slot kinds it does not know),
  `ClientConfig.expectedNetwork` and `WsOptions.expectedNetwork` (a node
  reporting another network is refused with `NetworkMismatchError` before
  anything is signed for it; the WebSocket subscription then closes for good
  and calls `onError`).
- `nodeSupports(health, feature)`, `FEATURE_PQ_KEM_V1`, `FEATURE_KEY_VAULT_V2`,
  `Health.pq_kem_activation_ms`; new fields on `DeviceEncKeyRecord`
  (`claim_version`, `kem_*`) and `KeyEnvelopeRecord` (`wrap_alg`, `kem_ct`).
- `keyringToPlaintext` / `keyringFromPlaintext` (the vault plaintext, shared
  by v1 and v2).
- Known-answer vectors `fixtures/pq-vectors.json` (protocol §8.1.7; the same
  file as l2-node's `tests/fixtures/pq/vectors.json`), generated by
  `scripts/gen-pq-vectors.mjs`, plus an independently computed Klever-message
  signature vector (OpenSSL) for the vault claim.

### Changed

- **Every DM key envelope requires `keyTs`** (classic and hybrid; protocol
  §8.1 / §8.2.3): the key's constant establishment time, the same in every wrap
  of that key. `DmKeyEnvelopeParams.keyTs` is no longer optional.
- `verifyEncKeyBinding` returns `invalid` (`v2_not_bound`) for a
  `claim_version: 2` row the node no longer marks bound (its KEM key was
  retired by a revoke), instead of the legacy `unbound`.
- **X25519 now runs on `tweetnacl` 1.0.3** (exact pin) instead of the vendored
  BigInt ladder, about 3× faster; outputs are byte-identical (RFC 7748 vectors
  and a random cross-check against the old ladder, kept as a test oracle in
  `x25519Ladder.ts`). `getSharedSecret` still refuses an all-zero result.
- **New runtime dependency `@noble/post-quantum` 0.7.1** (exact pin; no
  advisories, verified provenance, installed without scripts). React Native
  apps must add `@noble/post-quantum` and `tweetnacl` to their single-copy
  module list.
- `verifyEnvelopeBytes` refuses an envelope with a present `sig_alg` /
  `signer_pk` (any value in the map form, any 10th / 11th element in the array
  form) as `unsupported_sig_alg`, like l2-node 0.156.0; an explicit `nil` in
  the map form reads as absent. The SDK never emits these fields.

### Security

- **The PQ gate never takes its network from a node.** Key-envelope builders
  take the client's CONFIGURED `network` (or an explicit `pqRequired`); when
  neither is given the gate is ON. A classic wrap is refused
  (`DeviceNeedsUpdateError`) on mainnet, on an unknown network and when no
  network is given — otherwise a hostile mainnet node reporting "testnet" in
  `/health` could have collected classic-only wraps. **Breaking (compile
  time):** `buildChannelEpochKeyEnvelope` / `buildChannelKeyEnvelope` params
  now REQUIRE `network` (the configured one) or `pqRequired` (type `PqGate`),
  and `wrapKeyForDevice` requires `{ pqRequired }`, so a caller that does not
  decide the gate fails to compile instead of failing at runtime.
- Vault v2 is never decoded lossily: a body (once it authenticates) or header
  with fields this client does not know is `needs_update`, so a re-seal can't
  drop a newer client's data. `sealKeyVaultV2` also refuses when a usable slot
  opens to a different VRK (a recovery code that would silently stop working).
- `getKeyVault` (v1) treats only the route's own 404 (`no key vault found`) as
  "no vault"; any other 404 is an error. The first-mint rule reads "v1
  verifiably empty" from it.
- `verifyEncKeyKem`'s `bound` verdict names the `deviceId` / `encPub` it was
  verified for; `buildDeviceEncBinding` refuses a `kemPubHex` that is not a
  valid X-Wing key; a hybrid wrap without its binding is refused by the
  builder; `verifyEnvelopeBytes` treats the index keys 9 / 10 like
  `sig_alg` / `signer_pk` (non-nil = refused, nil = absent, as the node does).
  `openKeyVaultV2` returns `needs_update` instead of throwing on a response
  whose fields are not bytes (or whose nonce has the wrong length), and its
  `unreadable` result carries the decoded remote header for a Replace mint.

### Removed

- **BREAKING:** the deprecated plaintext DM edit — `buildDmEdit`,
  `OgmaraClient.editDm` and the `DirectMessageEditData` type. Nodes since
  0.70.0 reject plaintext DM edits; use `buildEncryptedDmEdit` with the
  conv_key and post it with `sendDm`. No Ogmara client used it.

## [0.73.0] - 2026-12-03

### Changed

- **`@noble/hashes` 1.8.0 → 2.4.0 and `@noble/ciphers` → 2.4.0**, pinned exactly
  (runtime crypto dependencies; no advisory — alignment with `@noble/post-quantum`
  for the planned hybrid key wrapping). Published tarballs verified: SLSA
  provenance, no install scripts, lockfile integrity matches the registry.
  Known-answer checks show PBKDF2, HKDF, AES-GCM, SHA-512 and Keccak-256 outputs
  byte-identical to 1.8.0; 2.x throws on string input instead of hashing it.
  Imports use the `.js` subpaths (`sha256` → `sha2.js`). The exact pins are
  deliberate: a consumer that pins a different 2.x patch gets a second copy.
- `engines.node` is now `^20.19.0 || >=22.12.0`: the CJS build `require()`s the
  ESM-only noble packages, which Node allows without a flag only from those
  versions (Node 21.x and 22.0–22.11 fail with `ERR_REQUIRE_ESM`).

### Fixed

- The DM edit payload nonce no longer falls back to an all-zero value when no
  CSPRNG is available; it throws like every other nonce in the SDK.

## [0.72.0] - 2026-11-22

Anchor-verification rules for smart-contract 0.12.0 / l2-node 0.154.0
(spec 03 state proofs, spec 12 §2.9a). **Needs SC 0.12.0** — against an
older contract `getFinalCanonicalAnchor` / `verifyStateProofOnChain` throw
(the tenure view does not exist), i.e. fail closed.

### Security

- **`getFinalCanonicalAnchor` applies the full verifier rules.** It used to
  return any canonical root of a non-escalated height. Now it returns a
  root only when:
  - the height is a DAILY boundary (multiple of 21 600 blocks) at or below
    the Klever node's chain tip — the only heights every honest anchoring
    interval submits; at other boundaries three colluding nodes could
    canonicalize a forged root nobody contests;
  - a non-escalated root has SETTLED (≥ 2 700 blocks, ~3 h, behind the
    tip) — a front-run root is canonical until honest nodes contest it;
  - an escalated height's contest has closed with a winner (never the
    provisional answer, nothing for a disputed height);
  - the root has at least 3 TENURED votes (`getEligibleAgreementCount`) —
    roots canonicalized by fresh nodes or planted before SC 0.12.0 have
    none — holding at least 2/3 of all tenured votes at the height
    (`getTenuredVotesAt`), so honest dissent keeps a front-run root
    untrusted while an honest node is offline.
  `verifyStateProofOnChain` inherits all of this; proofs at other heights
  now report `not_canonical`. Request the node's default proof height (its
  newest settled daily checkpoint). Trusted is not yet immutable: until the
  height is 21 600 blocks behind the tip (or its contest has closed) a
  tenured contest can still replace an uncontested root, so do not cache a
  verdict as permanent before then. On a freshly launched network nothing
  verifies for the first 7 days (no anchorer has tenure yet).
- A malformed (non-hex) root on-chain now yields `null` instead of
  throwing; only RPC/contract errors throw. An oversized tenured-vote total
  counts as maximal dissent (as in l2-node) instead of decoding to 0, and
  a tenured count above u32 counts as 0.

### Added

- `getEligibleAgreementCount(network, height, root)`,
  `getTenuredVotesAt(network, height)`, and the constants
  `TRUST_BOUNDARY_BLOCKS` (21 600), `ANCHOR_SETTLE_BLOCKS` (2 700),
  `TRUSTED_TENURED_VOTES` (3), `TRUSTED_TENURED_SHARE` (`{ num: 2, den: 3 }`).

### Changed

- `getEscalatedCanonical` docs: the SC view now also answers for a closed
  contest without a `resolveTiebreak` call, and stays empty for a disputed
  height.

## [0.71.0] - 2026-11-20

### Added

- **Message permalinks — SDK part** (permalink plan §5.5; `around` needs
  l2-node 0.150.0+).
  - `getChannelMessages(channelId, { limit?, before?, after?, around? })`:
    options-object overload. Cursors must be 64-hex msg_ids (`RangeError`
    otherwise, before any request) and are sent lower-case; precedence
    matches the node (`around` > `after` > `before`) and only the winning
    cursor is sent. An empty-string or `null` cursor throws too — omit the
    key instead. `around` returns a window centred on the target. The
    positional `(channelId, limit, before, after)` form is unchanged byte for
    byte, including its lack of validation.
  - `MessagesResponse`: optional `has_more_before`, `has_more_after` (exact,
    every mode) and `target_found` (only with `around`; `false` = not on this
    node, newest page served). `has_more` keeps its legacy per-mode meaning.
  - `ChannelMessagesOptions` type.
  - `buildPermalink(target, { native?, base? })` / `parsePermalink(url,
    { extraBases?, allowNative? })` / `PermalinkTarget` (`chat`, `news` with
    optional comment `c=`, `join` with optional `node` / `inv`) /
    `normalizeMsgId`, `PERMALINK_BASE`, `PERMALINK_NATIVE_PREFIX`. One
    shared implementation of the frozen formats
    `https://ogmara.org/app/#/chat/<id>?msg=<hex>`, `#/news/<hex>[?c=<hex>]`,
    `#/join/<id>[?node=…&inv=…]` and their `ogmara://` forms, replacing the
    per-client regexes. No DM permalink (by design).

### Security

- `parsePermalink` is a strict, `URL`-free parser for hostile input: exact
  base-prefix match (scheme/host case-insensitive, never `endsWith`), so
  look-alike hosts, userinfo, non-default ports, `http:` and other paths are
  rejected; ids are validated after per-segment decoding (an encoded `/`
  cannot forge a segment); channel ids must be canonical decimal safe
  integers (no silent rounding above 2^53); repeated query keys, bad
  `node` / `inv` values, control characters and inputs over 8 KiB are
  rejected. Identifiers stay in the URL fragment, which is never sent to a
  server or link-preview crawler.
- `node=` host hints (permalink `join` targets) must be printable ASCII
  with no `@` in the authority: IDN homographs, bidi overrides, lone
  surrogates and userinfo spoofs (`https://ogmara.org@evil.com`) are
  rejected by `parsePermalink` and make `buildPermalink` return `null`
  (it never throws on a bad target). The hint stays UNTRUSTED: run
  `validateNodeUrl()` before any fetch, show only its host, never
  auto-switch nodes. New export `isPermalinkNodeUrl`.
- `buildPrivateChannelInviteUrl` uses the same check, so it can no longer
  emit a `node=` the parser rejects; an unacceptable host hint is omitted,
  as non-http(s) ones already were.

## [0.70.0] - 2026-11-18

### Changed

- **State proofs verify anchored state root v4 (l2-node 0.148.0+).** The
  anchored root now covers only the node's chain mirror, so nodes that saw
  the same chain anchor the same root and heights actually go canonical.
  - Three subtrees (`STATE_SUBTREES` = users, channels, delegations), domain
    `ogmara-state-root-v4`. `channel_members` is gone from
    `StateProofQuery` — memberships are gossip state, authenticated by
    signatures, not anchored.
  - Records: users `{address, public_key}` (exists exactly for on-chain
    registered wallets), channels `{channel_id, creator, slug}`, delegations
    `{created_at, device_key, expires_at, permissions, revoked_at, user}` —
    check `revoked_at` / `expires_at` before trusting a delegation.
  - `stateRecordKey` returns the mirror keys (`u` + address, `c` + u64 BE
    id, `d` + address + 0x00 + device key); the identity check reads the
    new field names.
  - **Breaking:** `stateRecordLeaf(value)` takes the value only (every leaf
    is `hashStateLeaf(value)`). v3 proofs (0.147.x nodes) no longer verify;
    no v3 root ever became canonical.

### Security

- **`picomatch` ReDoS (GHSA-fc5q-39xc-vjpf) — no fix available, build
  tooling only.** Every release up to 4.0.7 is affected and 4.0.7 is the
  newest published version, so neither an upgrade nor a pin clears it;
  `npm audit`'s suggested "fix" is a major vitest downgrade that does not
  help. It reaches the tree only through dev dependencies (`tsup`,
  `vitest`/`vite` via `tinyglobby`/`fdir`) and is not in the published
  package. Clears when picomatch ships a patched release (> 4.0.7).
- **Release and CI audit gate: hard fail on published dependencies only**
  (`npm audit --omit=dev`, which reports 0 vulnerabilities); the full audit
  still runs and is reported but no longer blocks, so a dev-tooling advisory
  without any fix cannot hold back a release.

## [0.69.0] - 2026-11-14

### Added

- **State inclusion proofs (l2-node 0.147.0+).** `OgmaraClient.getStateProof`
  fetches `GET /api/v1/state/proof` for a user, channel, delegation or
  channel-membership record. `verifyStateProofOnChain(proof, query, network)`
  checks it against the canonical root on-chain; `verifyStateProof(proof,
  { stateRoot, query, minBlockHeight? })` does the same against a root you
  already have. The node is not trusted: the verifier requires the proof to
  be about exactly the queried record (key rebuilt from the query, and the
  identity fields inside the value for users, channels and delegations,
  whose leaves hash only the value), binds a requested height, recomputes
  the leaf, rebuilds the subtree root from the index-driven sibling path and
  frames the four subtree `(count, root)` pairs into the state root. The
  verdict returns the proven record parsed. Known-answer vectors from the
  node pin both implementations together. Lower-level helpers:
  `stateRecordKey`, `hashStateLeaf`, `stateRecordLeaf`, `stateRootFromPath`,
  `frameStateRoot`, `STATE_SUBTREES`.
- `getFinalCanonicalAnchor(network, height)`: the canonical state root for a
  height, or `null`. For an escalated height it returns only the
  materialized resolution (`getEscalatedCanonical`), never the provisional
  tiebreak preview, and it re-checks escalation after reading the root.
  An error from the escalation view propagates (fails closed) rather than
  reading as "not escalated". Queries with a channel id outside the safe
  integer range are rejected.
  Documented limit: with the deployed SC a past canonical height can still
  be contested by newly registered anchorers, so the answer is "canonical
  now", not permanent.

## [0.68.0] - 2026-11-04

One shared channel KEYRING for web, desktop and mobile. Each client had its
own key cache and vault mapping (web `ChannelKeyCache`, desktop
`ChannelKeyStore`, mobile `ChannelKeyring`), and every audit round found a new
way one of them could lose a key or let a hostile node's key win. This release
replaces all three with one implementation, pinned by a regression test per
finding and by a seeded differential property test. Additive only; the
key-vault format is unchanged.

### Added

- **`src/channelKeyring.ts`** — `ChannelKeyring`, keyed `${scopeHex}:${epoch}`.
  Three checks are kept apart (never confuse them):
  - *pair-consistent* (`verified`): the pair `(keyTs, commitment)` re-hashes to
    the key (the keyring re-hashes it). A hostile node can compute such a
    pair for ANY key of its own, with any `keyTs` — so this alone is nothing;
  - *author-verified* (`source: 'establish' | 'wrap'`): our own key, or a wrap
    whose author and membership the client verified (`verifyChannelKeyWrap`).
    `fetch`, `legacy` and `vault` keys are not;
  - *final* (`final`): the node reported the pair as the epoch's final winner.
  - **Trusted** = author-verified AND pair-consistent AND not provisional;
    only trusted keys are sent under or count as evidence.
- `put(scope, epoch, key, {source, pair?, verified?, final?, provisional?,
  generation?})` → `'stored' | 'promoted' | 'conflict' | 'refused' | 'stale' |
  'invalid'`. Keys and pairs are COPIED (caller buffers are never kept or
  zeroed).
- Primary order: trusted+final > trusted > provisional > own / vault >
  node-served. A strictly better key promotes itself (the old primary stays
  as an alternate); among equal ranks the FIRST SEEN key stays. So a second
  trusted key replaces the first only when the node reports it FINAL and the
  first is not.
- `markVerified(scope, epoch, key, pair, {final?, generation?})` re-hashes the
  pair; for a `fetch` / `legacy` / `vault` key it returns
  `'needs_author_proof'` and changes nothing. The flow for those is: run
  `verifyChannelKeyWrap`, then `put` the same bytes with `source: 'wrap'`.
  A recorded pair is only replaced by a FINAL one.
- A provisional key is finalised ONLY by an author source (`establish` /
  `wrap`) with `provisional: false` or `verified` + `final`; a `fetch` or
  `vault` copy of the same bytes never finalises it, even claiming `final`.
  A vault copy makes it exportable.
- **Caller responsibilities:** pass `source: 'wrap'` only after
  `verifyChannelKeyWrap` verified the wrap's author and membership, and
  `final` only for the pair the node reports as the epoch's final winner.
  Residual by design: a malicious MEMBER can author a verified wrap and a
  hostile node can call it final — that key then outranks our own non-final
  key (ours stays held and decrypts); between two final keys the first seen
  stays, since no tie-break can be trusted when `final` can be claimed for
  both.
- Caps, none of which ever drops a protected key (own, author-verified,
  provisional, restored from or written to the vault):
  - 4 alternates per epoch (`MAX_ALTS_PER_EPOCH`): beyond it the NEWEST
    unprotected (node-served, never backed up) key is shed, so a flood cannot
    push out the first node key seen; node-served keys we back up stay
    ≤ 1 + 4 per epoch over any number of sessions. A commitment-less
    node-served key at an occupied epoch is refused.
  - ABOVE the scope's highest trusted epoch: 512 UNTRUSTED epochs
    (`MAX_UNTRUSTED_EPOCHS_PER_SCOPE`, the node's own per-scope row cap) —
    epochs holding only node-served or vault keys, restored ones included
    (never evicted), so a hostile node cannot grow that part across sessions.
  - AT OR BELOW it: restored history does not count (so after a restart one
    re-verified own-slot wrap of the latest epoch frees it), but node-served
    epochs NEW in this session are limited to 64 per scope per session
    (`MAX_SESSION_HISTORY_EPOCHS_PER_SCOPE`): a reader's legacy history still
    accumulates, at most that much per session, never in one burst.
  - Beyond either cap the oldest all-unprotected counted epoch is evicted,
    else the new epoch is `'refused'`. Until the first re-verification after
    a restart nothing is trusted, so everything is "above" and a reader with
    more than 512 restored epochs gets `'refused'` for new node-served epochs
    until then.
  - 4096 epochs per scope (`MAX_EPOCHS_PER_SCOPE`), absolute: a new
    node-served epoch is refused beyond it (a memory bound; own and restored
    keys are never refused or evicted for it).
  - **Node-served keys are never protected by being backed up.** A key a
    node served that no author source vouched for (`entriesAt(...).
    nodeServed`) is backed up under its own name class `S:E#ns<n>` and comes
    back node-served after a restore: it stays sheddable at every cap and in
    every export. Re-`put` it with `source: 'wrap'` after
    `verifyChannelKeyWrap` to protect it. Older clients keep `#ns` names
    verbatim (unknown name); losing those copies is acceptable — the node can
    serve them again.
  - **Vault byte budget** (`maxVaultBytes`, default
    `VAULT_CHAN_SOFT_LIMIT_BYTES` = 1.5 MiB of the node's 2 MiB sealed-vault
    limit, l2-node `MAX_KEY_VAULT_SIZE`; `estimateVaultChanBytes` gives the
    estimate). Protected keys and unknown entries always go in; if they alone
    exceed the budget the export throws `ChannelKeyringError(
    'vault_too_large')` — never a silent shrink; clients MUST surface it (and
    can offer `pruneUnverified`). Node-served keys go in only while the WHOLE
    record stays within a quarter of the budget (`NODE_SERVED_VAULT_SHARE`),
    so junk can never take more than 1/4 and the user's keys always keep at
    least 3/4, across any number of sessions. Kept first: backed-up node
    history (highest epoch first — the oldest is shed), then this session's
    node keys (earliest first — the newest is shed). `#pri` copies only while
    the whole record stays within half the budget.
  - **Malicious member** (another member's verified wraps — refuse-only, the
    caps NEVER evict anything): a new epoch above the highest FINAL epoch is
    refused once 512 epochs there (`MAX_MEMBER_EPOCHS_PER_SCOPE`) may be
    another member's (no own / final / provisional key in them, not only node
    keys) — after a restart restored keys of unknown provenance count as
    "maybe member" for this count, so the bound holds across sessions, but
    they are never evicted for it; at or below the final epoch at most 64 new
    member epochs per session; at most 4 maybe-member keys per epoch. Ours are
    never member-capped: `establish` keys, provisional keys, and wraps put
    with the new `ownSlot: true` (the wrap's verified author is our own
    wallet). Residual: a hostile MEMBER can make further member wraps in that
    channel be refused (`'refused'`), never delete a key of ours.
- Views: `keysAt`, `entriesAt` (copies with `verified`, `authorVerified`,
  `trusted`, `final`, `provisional`, `exportable`, `persisted`, `nodeServed`,
  `own`, `restored`, `primary`),
  `holds`, `epochs`, `latest`, `latestBounded(scope, maxEpoch)`,
  `latestVerified(scope, {maxEpoch?, finalOnly?})`,
  `bestForSend(scope, {maxEpoch?, finalOnly?, allowUnverified?})`, `clear()`.
- `exportForVault(generation?)`: the UNION of every held exportable key and
  every uninterpretable vault entry, collision-free by construction, in
  CANONICAL order per slot — `S:E`, `S:E#pri` (a COPY of the primary value),
  `S:E#alt<n>` ascending, `S:E#ovf<n>` ascending — with uninterpretable
  entries LAST. `#pri` copies are a transitional safety for older clients:
  written only for each scope's 16 highest epochs (`PRI_COPIES_PER_SCOPE`,
  at most 512 in total — old mobile keeps only 1024 unknown entries) and
  only while the whole record stays within half the byte budget. New alternates are numbered from `#alt5`
  (`FIRST_WRITTEN_ALT_INDEX`) up to `MAX_ALT_INDEX` = 64, then `#ovf`.
  Why: older clients keep 4 alternates and rewrite `S:E` and `#alt1..#alt4`
  on their own export. One with room reads our aliases and renumbers them
  (values kept). One whose OWN slot for that epoch is full keeps ours
  verbatim under their names — `#alt5+` and `#pri` are names it never
  rewrites, and the one name it does overwrite, `S:E`, is backed by the
  `#pri` copy where one is written (residual: at an epoch without a `#pri`
  copy, an old client whose own slot there is full overwrites that value in
  ITS backup; ours keeps it). Tested against copies of the current desktop, mobile and web
  code, with and without a full slot. The primary name is only given to an
  own / author-verified key or a vault key read under that name (never a
  node-served one, never one served in this session, never one whose
  assigned name is an alias). Names stay stable once assigned, except that
  `#alt1..#alt4` and `~<n>` read from older vaults are re-homed to `#alt5+`
  on the first export. Throws `ChannelKeyringError('stale')` for an outdated
  generation.
- `importFromVault(chan, generation?)`: accepts `S:E`, `S:E#pri`,
  `S:E#alt<n>` (n ≤ 999), `S:E#ovf<n>` and the older mobile `S:E~<n>`; any
  other name is kept VERBATIM (up to 8192, `MAX_OPAQUE_VAULT_ENTRIES`; a
  second value under the same unknown name is kept as `<name>#dup<n>`; an
  own `__proto__` name becomes `%proto_NN`, and importing the same bytes
  again reuses that entry). `import(export(x))` re-exports `x` exactly.
- **Two-step export** — `prepareExport(generation?)` returns `{chan,
  commitToken}` with NO side effect; `commitExport(commitToken,
  generation?)` marks the exported keys persisted (and pins their names) —
  call it only after the sealed vault was published. A failed publish leaves
  every key as it was. `exportForVault` stays prepare + commit at once
  (harmless now that persisting protects no node-served key; the two-step
  form is recommended). Tokens are single-use and refused after `clear()`.
- **`pruneUnverified({keepLatestPerScope?, dryRun?, classes?, scopes?,
  includeRestoredPrimaries?, generation?})`** → `{removedCount, removedBytes,
  byClass: {nodeServed, restoredAlternates, memberWraps, restoredPrimaries,
  ownAlternatesAtRisk}}`: the escape hatch for `vault_too_large`. Outside
  each scope's latest N (default 16) epochs, only in `scopes` if given (e.g.
  the one channel a hostile member flooded), it removes the selected
  `classes`. DEFAULT `['nodeServed']` — the zero-risk path (keys a node
  served that no author vouched for). On request: `restoredAlternates`
  (restored from `#alt` / `~` names; MAY be the user's own key that another
  key outranked — reported as `ownAlternatesAtRisk`, warn before
  confirming), `memberWraps` (other members' non-final wraps of this
  session), `restoredPrimaries` (restored primary-name keys and client-put
  `vault` keys once backed up — most likely the user's own history; last
  resort, also via `includeRestoredPrimaries`). Never own keys
  (`establish`, `ownSlot` wraps), final wraps, provisional keys, a
  client-put `vault` key never backed up, or unknown entries. Removed keys
  are remembered for the session and skipped by `importFromVault`, so
  "prune → re-import the remote vault → seal" yields a smaller vault (the
  next successful backup removes them remotely); `clear()` forgets. Clients
  MUST show a `dryRun` and get explicit confirmation.
- **`bestForSendLegacy(scope, {isLegacyEpoch, maxEpoch?})`** — for
  pre-arbitration (commitment-less) channels only. Returns a key only when
  the scope holds NOTHING but commitment-less keys a node served this
  session (no own / author-sourced, provisional or restored key, no key with
  a commitment anywhere in the scope): the highest in-range epoch
  `isLegacyEpoch` accepts. `isLegacyEpoch` must not come from the serving
  node alone — derive it from data the node cannot forge (the channel's
  arbitration activation recorded locally, pinned creator data predating key
  commitments) and never assume it after a restart.
- **Put option `ownSlot`** (with `source: 'wrap'`): the wrap's verified
  author is our own wallet — the key is ours and never member-capped.
  REQUIRED for every wrap from our own slot that we authored (see Migration).
- **Put option `maxEpoch`**: ceiling for keys that are not ours (clients pass
  node highest + 256); node-served keys and other members' wraps (final or
  not) above it are `'refused'`; own keys never.
- **`importFromVault(chan, generation?, {maxEpoch?})`** (third parameter,
  type `ChannelKeyImportOptions`): restored keys of unknown provenance ABOVE
  the ceiling cannot be ours and are classed `memberWraps` for
  `pruneUnverified` (still imported, never dropped).
- A FINAL member wrap (node-arbitrated, pair-verified) is exempt from the
  member caps — bounded only by `MAX_EPOCHS_PER_SCOPE` — so a member flood
  can never stop the channel's real key from arriving.
- **`opaqueCount`**, **`heldEpochCount`** getters (cheap emptiness check).
- **`acceptFetchedEnvelope(requestedEpoch, envelopeEpoch)`** — a node-served
  key envelope is only accepted for the epoch the client asked for. Clients
  MUST check it before `put(..., {source: 'fetch' | 'legacy'})`.
- **`renameProtoKey`, `renameProtoKeysInVaultPlaintext`** (key vault, see
  Fixed).
- Tests: `src/channelKeyring.test.ts` (one case per finding: desktop B-1,
  B-2, W-a, W-b, W-c, M20; web B1; mobile alternates / unknown entries /
  epoch 100000; amendment M-B1, M-B2, N-a, N-f; first-draft audit A, B, N1,
  N2, G/G2 old-client interop, `__proto__`, W1-W5; the cross-client fixture
  vault; a real seal / open; round 3: full-slot old clients, laundering via
  backup, provisional finalisation, `MAX_SAFE_INTEGER` epochs) and
  `src/channelKeyring.property.test.ts` — a DIFFERENTIAL test against a
  model written from this spec (not from the code) with adversarial ops
  (node-computed pairs for attacker keys, fabricated better-ranked pairs,
  `final` claims, hostile epochs up to `MAX_SAFE_INTEGER`, planted
  alternates), malicious-member ops (author-verified wraps the node calls
  final), alias indices up to 999, `#ovf`, `#pri`, old-client re-export round
  trips including PRE-FILLED (full) old-client slots, invariants I1-I12;
  `KEYRING_PROP_SEQUENCES` (default 3000; full run 20000). Old-client copies
  for interop live in `test/interop/` (test fixtures, not shipped).

### Fixed

- **Key vault `__proto__` (could lock a whole vault):** the msgpack decoder
  rejects a map key `__proto__`, so a vault holding such an entry name could
  never be opened. `sealKeyVault` now copies `conv` / `chan` prototype-safely
  and RENAMES an own `__proto__` entry to `%proto_NN` (bytes kept; an
  uninterpretable name for every client); `openKeyVault` renames it the same
  way, and a vault sealed earlier with a raw `__proto__` key is repaired in
  place before decoding (`renameProtoKeysInVaultPlaintext`, same-length
  rename, every value byte preserved).

### Decisions

- **More than 8192 uninterpretable vault entries:** `exportForVault()` throws
  `ChannelKeyringError('opaque_overflow')` until `clear()`, rather than
  shrinking the remote vault. Clients must surface it.
- `bestForSend(…, {allowUnverified: true})` is ONLY for scopes the caller
  KNOWS are pre-arbitration (no commitment anywhere) — NEVER because nothing
  is trusted yet after a restart. Its fallback is the highest primary that
  is author-sourced, or else was read under the primary vault name and was
  not served by a node in this session — never one restored from an alias
  name (a backed-up node key is always written under an alias). Residual: an OLD
  MOBILE client re-exporting a slot that holds only alias keys writes the
  first one under the primary name, after which it is indistinguishable from
  our own; and an old client that overwrote `S:E` leaves its value as the
  primary on our next restore (ours, from `#pri`, stays held as an
  alternate). Both matter only in `allowUnverified` scopes.
- `latestVerified` / `bestForSend` take `maxEpoch`: a malicious MEMBER can
  author a verified wrap at any epoch, so clients pass `maxEpoch: node
  highest + 256` to BOTH (the rotation floor and the send key).
- After a restart every key is a `vault` key (the vault records no
  provenance): nothing is trusted, `latestVerified` is null and the rotation
  floor 0, until the client re-verifies its own slot's wrap and re-puts the
  key as `wrap` — do that before sending or relying on the floor. A
  node-served key that was backed up
  comes back as `vault` too and is indistinguishable from our own — it can
  decrypt and appear in the `allowUnverified` fallback, never in strict
  `bestForSend` / `latestVerified`.

### Migration (clients)

Replace the client keyring with `ChannelKeyring`; the vault record goes
through `importFromVault` / `exportForVault`. Map provenance carefully —
`verified` here means pair-consistent only. Rules for every client:

- The keyring returns COPIES. Code that compares keys by reference
  (`e.key === key`) must compare bytes.
- After a restart nothing is trusted (`latestVerified` null, rotation floor
  0, strict `bestForSend` null) until the own-slot wrap of the latest epoch
  is re-verified and re-`put` as `wrap`. Do that before sending, covering or
  relying on the floor. NEVER use `allowUnverified` to bridge this gap — it
  is only for scopes known to be pre-arbitration (no commitments anywhere).
- Before every backup re-open and import the REMOTE vault, then seal
  `exportForVault()`: the vault is one last-write-wins record, so sealing
  without the remote first would overwrite keys another device added.
- `ChannelKeyringError('opaque_overflow')` and `('vault_too_large')` from
  the export must be shown to the user (the backup is refused rather than
  shrunk); for `vault_too_large` offer `pruneUnverified` (dry run first,
  explicit confirmation).
- Use `prepareExport` → seal → publish → `commitExport`.
- "This pair lost" / downgrades stay client state: the keyring never lowers
  a key.
- Legacy (commitment-less) channels: `bestForSendLegacy` with the node's
  legacy epochs, instead of client-side workarounds.

- **desktop `ChannelKeyStore`**:
  - `put(s, e, key, gen, source, meta)` → `put(s, e, key, {source, pair:
    {keyTs: meta.keyTs, commitment: meta.keyCommitment}, verified, final,
    provisional, generation: gen})`: `'verified'` → `source: 'establish'`
    (own / adopted via establish) or `'wrap'` (verified wrap) with
    `verified: true`; `'vault'` → `importFromVault`; `'legacy'` →
    `'legacy'`; `'provisional'` → `'establish', provisional: true`.
  - "A final non-provisional key replaces a provisional primary" is now the
    rank rule: a trusted key outranks the provisional one; an untrusted key
    (vault, node) never does. Finalising the SAME bytes needs an author
    source with `verified` + `final` or `provisional: false`.
  - `markVerified`'s old guards (legacy / provisional / primary-only) are
    replaced by provenance: it works on any author-verified key (alternates
    included) and refuses `fetch` / `legacy` / `vault`
    (`'needs_author_proof'`).
  - Key comparisons by reference (`channelCrypto.ts` ~725 `e.key === key`,
    `channelKeyStore.ts` ~169 in `markVerified`) must become byte
    comparisons.
  - The old `highestEvidence` counted vault keys; `latestVerified` does not
    — see the restart rule above.
  - `latestTrusted` → `bestForSend(s)`; the old `bestForSend` fallback
    (highest key of any kind) → `bestForSend(s, {allowUnverified: true})`
    ONLY for a scope known to be pre-arbitration; `highestEvidence` →
    `latestVerified(s)?.epoch ?? 0`; `healEligible(e)` →
    `latestVerified(s)?.epoch === e`; `trustProbeEpoch` → compare `latest(s)`
    with `bestForSend(s)`.
- **web `ChannelKeyCache`**: split the slot key into `(scopeHex, epoch)`;
  `source` maps 1:1; `legacy: true` → `source: 'legacy'`; `early: true` →
  `provisional: true`. `isVerifiedPair(entry)` (which already excluded fetch /
  vault / legacy) → an author-verified `put` with `verified: true` — i.e. the
  keyring's `trusted`; `confirmed` / `checked: 'sendable'` → `final: true`;
  `rotationBase(cache, s, confirmedOnly)` → `latestVerified(s, {finalOnly:
  confirmedOnly})?.epoch ?? 0`. In-place entry edits in `checkEntryCore`
  become `markVerified` (author keys) or a same-bytes `put` with `source:
  'wrap'` after the own-wrap check. Web sends only final keys: pass
  `{finalOnly: true}` to `bestForSend`.
- **mobile `ChannelKeyring`**: `put(k, key, meta)` → `state: 'confirmed'` +
  `verified` → author source + `verified: true, final: true`; `'provisional'`
  / `early` → `provisional: true`; `'legacy'` → `source: 'legacy'`;
  `'unknown'` (vault) → `importFromVault`. Results: `'added' | 'same'` →
  `'stored' | 'promoted'`; `'mismatch'` → `'conflict' | 'promoted'`; `'full'`
  → `'refused'`, which now happens ONLY for unprotected (node-served) keys.
  `setMeta` → `markVerified`; a DOWNGRADE (setMeta to a worse state) is not
  supported — the keyring never lowers a key; keep "this pair lost" in the
  client's check state. `candidates` → `entriesAt`; `epochsFor` → `epochs`;
  `countsAsEvidence` → `entriesAt(...).trusted`; `pickSendEpoch` →
  `bestForSend(s, {maxEpoch: nodeHighest + 256})`.
- **What "never loses a key" means:** the keyring never drops a key of
  ours or a restored one by itself. Keys that DO leave a backup: node-served
  (`#ns`) keys beyond a quarter of the byte budget (the node can serve them
  again), and whatever the user confirmed in `pruneUnverified`. Member wraps
  beyond the member caps are refused, not stored.
- **`ownSlot: true` is REQUIRED for every wrap taken from your OWN enc-key
  slot whose verified author is your own wallet** (keys you established,
  re-verified after a restart). Without it the key counts as another
  member's: once the member cap of that channel is full such a put is
  `'refused'` (that epoch cannot be decrypted until re-put with `ownSlot`),
  and a `classes: ['memberWraps']` prune would remove it. After a restart,
  re-verify the latest OWN epoch (with `ownSlot`) BEFORE processing other
  members' wraps.
- **Pass `maxEpoch` (node highest + 256) to every `put` of a key that is not
  yours** and to `importFromVault(chan, gen, {maxEpoch})`: keys of others
  above it are refused at put time; restored keys of unknown provenance above
  it are classed `memberWraps`, so a restored member flood can be pruned
  without touching history below it. A FINAL (node-arbitrated) member wrap
  is exempt from the member caps (only the absolute 4096-epoch cap bounds
  it), so a flood can never stop the channel's real key from arriving.
- `memberWraps` reaches member keys still sourced `wrap` in this session and
  restored keys above the import ceiling; other restored keys are
  `restoredPrimaries` / `restoredAlternates`.
- **Older clients reading a 0.68.0 backup** (until they adopt the keyring):
  every value of a 0.68.0 export survives their re-export — with room in
  their slot they renumber our aliases; with their own slot full they keep
  ours verbatim under `#alt5+` / `#pri`, names they never overwrite (tested
  against copies of the current desktop, mobile and web code). Limits that
  remain: old mobile keeps at most 1024 unknown entries (the SDK 8192), and
  old mobile writes the first alias of an alias-only slot under the primary
  name (see the `allowUnverified` residual above).

## [0.67.0] - 2026-11-02

**Semver note:** this release BREAKS the channel-scope key-envelope API
(`buildChannelKeyEnvelope` / `ChannelKeyEnvelopeParams`, `getCommitment`
signature, required `establishEpochKey` deps) in a 0.x MINOR bump. Under
0.x semver that is allowed, but confirm with the maintainer at release time
whether to ship it as 0.67.0 or signal it more loudly.

Node-arbitrated channel key epochs (l2-node 0.143.0+, `/health` feature
`key_commitment_v1`, protocol §8.1 / §8.1.2). Audits of the three client
rotation protocols reproduced PERMANENT key forks per epoch: with per-device
first-write-wins storage, members rotating at the same time (everyone rotates
on a kick) each won some devices, and no client-side ordering could fix that.
The node now keeps ONE winner per `(channel scope, epoch)` — the lowest rank
`(key_ts, key_commitment)`, superseding only within a 120 s finality horizon.
A candidate key is the PAIR `(key_ts, key_commitment)`: `key_ts` is bound into
the commitment hash, so a known commitment cannot be re-ranked by pairing it
with an earlier `key_ts`. This release adds the commitment plumbing plus ONE shared establishment
protocol that web, desktop and mobile will all use instead of their own.

**Migration (clients):** three call sites build channel key envelopes
without a commitment and no longer type-check / run against 0.143 nodes —
`web/src/lib/channelCrypto.ts` (~line 260), `desktop/src/lib/channelCrypto.ts`
(~line 226) and `mobile/src/lib/channelCrypto.ts` (~line 352). Replace their
epoch logic with `establishEpochKey`, and persist `keyTs` together with every
channel key: covering a member later needs the SAME `(keyTs, keyCommitment)`
pair.

**Breaking for channel-scope callers:** `buildChannelKeyEnvelope` with
`scopeKind: 1` now throws unless `keyCommitment` + `keyTs` are given (STRICT
policy — a 0.143.0 node refuses a commitment-less channel envelope at any new
epoch with `400 key_commitment_required`). Use `buildChannelEpochKeyEnvelope`.
This includes the existing "cover a new member with the current key" paths:
they must now pass the current epoch's commitment and `key_ts` (both from
`getKeyCommitment` / the verified wrap). DM key envelopes are unchanged.

### Added

- **`src/channelKeyCommit.ts`** — `computeKeyCommitment(scope, epoch, keyTs,
  key)` = `keccak256("ogmara-chankey-commit-v1" || channel_scope[32] ||
  epoch_be8 || key_ts_be8 || key[32])`, `compareRank` (key_ts, then unsigned
  bytes; lowest wins), `sameCandidate` (pair equality), `isValidKeyCommitment`,
  hex helpers, validated parsers for the node's `key-commitment` body and 409
  winner, and the constants (`KEY_COMMIT_FINALITY_MS` 120000,
  `KEY_TS_MAX_AGE_MS` 900000, `PENDING_KEY_MAX_AGE_MS` 60000,
  `KEY_ENVELOPE_RATE_LIMIT` 240/60 s per wallet (all 0x61),
  `KEY_ENVELOPE_SCOPE_RATE_LIMIT` 60/60 s per (wallet, channel scope),
  `KEY_SCOPE_ROW_CAP` 512,
  `FEATURE_KEY_COMMITMENT_V1`). Known-answer vectors (channel 2^32+1, epoch 7,
  key_ts 1790000000000, key 00..1f → `8016166a…a5d4`; scope 32×00, epoch 1,
  key_ts 1, key 32×00 → `bcd39e59…8d32`) cross-checked against an independent
  pure-Python Keccak and against l2-node 0.143.0's fixtures (preimage layout
  included).
- **`buildChannelEpochKeyEnvelope(signer, {channelId, epoch, key, keyTs, target,
  deviceId, encPub})`** — wraps the key and computes its commitment
  internally. `key_commitment` (bin32) and `key_ts` (uint, never float) are
  appended at the END of the payload map, matching the node's struct order;
  byte-for-byte parity with the node's golden vectors
  (`fixtures/epoch-arbitration-vectors.json`, payload, msg_id and signature).
- **`client.publishChannelKeyEnvelope(bytes)`** → `{status: 'stored' |
  'already_present' | 'duplicate'}` with typed errors
  `KeyCommitmentConflictError` (JSON 409 `key_commitment_conflict`, carries the
  `winner`), `KeyEnvelopeRateLimitedError` (429 `retry_after_ms`, clamped to one
  window), `KeyEnvelopeRejectedError` (400 `code`: `key_commitment_required`,
  `key_commitment_invalid`, `key_ts_stale`, `key_epoch_below_floor`,
  `key_epoch_evicted`, `key_epoch_too_far`, `key_scope_full`) and
  `KeyEnvelopeTransientError`
  (network / timeout / 5xx — may have landed; retry the same key). The
  plain-text 409 "message already exists" is reported as `duplicate`, which is
  NOT proof the wrap exists (a superseded loser's envelope stays in the node's
  message store after its wrap is deleted) — `establishEpochKey` treats it as
  success only when the winner is our pair and (own device) our slot holds a
  verifying wrap; otherwise it re-signs with a NEW envelope timestamp (new
  msg_id) and republishes (`publish(..., { fresh: true })`).
- **`client.getKeyCommitment(channelId, epoch?)`** — the node's arbitration
  state, validated (safe integers, non-zero 32-byte commitment, matching
  channel/epoch); member-only, works for private and public encrypted
  channels. **`getKeyEnvelope(..., { proof: true })`** returns the signed
  envelope + device claim. **`Health.features`**.
- **`src/epochKey.ts`**:
  - `verifyChannelKeyWrap(record, ctx)` — verifies a `?proof=1` record without
    trusting the node (closes the pre-existing inbound key-injection hole): a
    valid 0x61 signature, every payload field equal to the record, bound to our
    channel/wallet/device, signer resolved to a wallet (directly or through a
    covering device claim) that is a verified member, and after unwrap
    `H(scope, epoch, key_ts, key) == key_commitment`. Commitment-less records
    are refused.
  - `establishEpochKey(deps)` — contract steps 1-7 with every I/O, clock,
    random source, timer and the token bucket injected (see the module doc);
    helpers `TokenBucket` (3/s burst 10), `EscalationGate` (once per
    channel per 10 min), `PendingEpochKeyStore` (bounded; an in-flight lock
    per `(channel, epoch)`; zeroes abandoned / evicted / cleared keys — for an
    in-flight entry only once its call releases), `makeOwnWrapFetcher`,
    `compareTargets`, `validateEstablishOptions`.
- **`src/epochKey.sim.test.ts`** — deterministic simulator: a fake node that
  implements the 0.143.0 rule exactly, a multi-node flood-gossip mesh with
  seeded delays, drops and partitions (a dropped or partition-held message
  is LOST: as in production, no node-to-node sync protocol carries 0x61 key
  envelopes; the node's sync path would accept winner wraps only), a virtual
  clock, and every member device running the real `establishEpochKey`. Faults:
  lost response after commit, client crash mid-publish (restart with empty
  memory), 5xx, injected 429s, a malicious member (bogus commitment with a
  key_ts backdated 1-20 min, slot squat under the winning pair, the winner's
  public commitment paired with an earlier key_ts), a hostile node (fake 409,
  withheld wraps, forged / non-member wraps). The fake node models l2-node
  0.143.0's final rule: pair identity, uniform content-only `key_ts_stale`
  (also for a late cover reaching a node in state `none`), the winner only
  ever moving to a strictly better pair, a new epoch accepted only up to
  `max(highest known, floor) + 256` (`key_epoch_too_far`, checked after
  `key_commitment_required` / `key_ts_stale` as on the node), WRITE-ONCE
  slots (also against the winner's own author), sync/backfill winner wraps
  only (`key_sync_not_winner`; 0x61 never via reconcile), fixed-window
  rate limits at API/WS ingress — 240/60 s per wallet and 60/60 s per (wallet,
  channel scope), both checked before either is counted, a refused attempt
  consuming no slot, a window resetting once `now > start + window` — loser
  envelopes kept in MESSAGES after a supersede (so a resubmission is a plain
  duplicate 409), an already-present wrap neither written to MESSAGES nor
  relayed, and a bounded seen-cache answering replays of non-stored
  envelopes whose outcome cannot change (already-present, conflict,
  below-floor, evicted, commitment-invalid) with the ORIGINAL answer
  (already-present → plain duplicate 409),
  `recorded_at` never extended, legacy first-write-wins. The sim channel is
  private-range (floor applies). Not modelled (not client-visible in the sim):
  the per-scope row cap with plain lowest-epoch-first eviction (no scenario
  comes near 512 rows), and the node's GOSSIP-side token buckets (per wallet: cap 720,
  refill 4/s; per wallet + scope: cap 180, refill 1/s) — gossip is NOT exempt
  on the node, the sim simply does not limit it.
  Properties: every honest client's key equals every node's winner; every
  adopted key had a verified own-slot wrap; no confirmed key is superseded;
  no key lost; a hostile node never gets a non-member key adopted. 5000 seeds
  by default (`OGMARA_SIM_SEEDS` up to 100000), pinned reproductions of the
  audit interleavings, and a NEGATIVE CONTROL: the same seeds against a naive
  per-device FWW node fork (242 of 1000 seeds; property violations in 210),
  proving the checks catch the bug.
  Pinned: (a) two rotators partial-wrap different third parties then both lose,
  (b)/(b2) partial publish failure / crash reuse the SAME key, (c) cross-node
  first commitments resolved by gossip supersede (+ its forking negative
  control), (d) desktop/web/mobile arrival-order permutations, (e) a stalled
  rotator never supersedes late, (f) a superseded loser's duplicate 409 is
  never success, (g) a backgrounded stale key is regenerated, (h)/(h2) key_ts
  backdated past/under 15 min, (i) copied commitment with an earlier key_ts
  never confirms, (j) unverifiable duplicate → fresh re-signed republish,
  (k) a slot squat under the winning pair is detectable, not preventable: the
  victim verifies `H(key_ts, K) == C`, fails safe and escalates, (l) the same
  squat delivered to a lagging node first stays a mere squat (write-once),
  (m) covering more devices than the per-scope limit waits out the 429s with
  the same key, (n) a lagging / fresh home node: with the pre-fix deps it
  creates an epoch the mesh already finalized (a permanent split of that
  epoch), with `highestEpochSeen` it refuses (`node_lagging`) and the member
  rotates past it; with the old rule but `peerCommitments` the forked key is
  caught as `split` and never confirmed. Unit regressions cover the round-2
  audit probes Z1-Z6 (cleared store mid-call, concurrent calls, zero-key
  builder, hostile `highestEpochSeen`, non-advancing wake, invalid options)
  and the surviving mutants N1, N14, N17 and fake-node S4, S6.

### Changed

- **`buildChannelKeyEnvelope`** (scopeKind 1) requires `keyCommitment` +
  `keyTs` (validated with the node's rules, `keyTs` not in the future); DM
  envelopes refuse them.
- **Pair identity everywhere:** "the winner is ours" compares `(key_ts,
  key_commitment)`, never the commitment alone — a winner that pairs our
  public commitment with another `key_ts` is never confirmed (the establisher
  abandons and waits / escalates).
- **`epochTooHigh`:** `key_epoch_too_far` maps to `failed` with
  `epochTooHigh: true`. It is surfaced to the caller; nothing retries at
  another epoch automatically (a "retry at latest + 1" rule was removed in
  audit r43: on a lagging node it would create an epoch the mesh already
  has).
- **Early use, opt-in (`onUnconfirmed`):** `confirmMode: 'final'` stays the
  default, but a caller may receive the key (a copy) as soon as it is the
  node's winner and not yet final, and send under it. Residual risk: if a
  better-ranked key still supersedes it within the ~120 s window, messages
  sent under it are orphaned for everyone else. The clients decide; the
  simulator reports the rate (`provisionalOrphaned`): over the default 5000
  seeds, 604 of 35252 early uses (~1.7%) were later orphaned; 163 of them
  (~0.5% of all uses) in seeds with neither a malicious member nor a long
  partition (gossip delays, crashes, 429 backoff and short partitions).
- **Lagging home nodes (audit r43 B1):** REQUIRED deps `highestEpochSeen`
  (AUTHENTICATED evidence only: an epoch whose message the caller decrypted,
  whose wrap verified, or a commitment read from another node) and
  `epochKnownToExist` (no unsafe default). When the
  home node reports `none` for an epoch `<= highestEpochSeen` (or one known to
  exist), no key is created there and the outcome is the new `node_lagging`
  (`{ epoch, highestEpochSeen, recoveryEpoch }`): the caller rotates to
  `recoveryEpoch` through the
  `EscalationGate` or uses another node. Escalation (`escalate`) happens only
  with evidence — a FINAL winner that never delivered a wrap; a winner wait
  that ends with the home node still at `none` returns `node_lagging` (with
  evidence) or `waiting`.
- **One bounded state machine (audit r43 B2):** the wait-for-winner and
  settle phases were mutually recursive with no sleep between winner re-reads;
  a hostile node alternating winners could spin a client. They are now one
  loop with a mandatory `wake(pollMs)` per iteration and an iteration cap
  (`maxTotalMs / pollMs`); a winner that moves to a WORSE pair (impossible on
  an honest node) ends the call as `waiting` (`non_monotonic_winner`).
- **Returned keys are copies (audit r43 B3):** `established` and `adopted`
  always return a copy, so clearing or abandoning the pending store (account
  switch, a later call) can no longer zero a key the caller holds.
- **`EscalationGate` keyed by channel only (W4)** — a kick that raises the
  floor no longer opens a second window — and a full table only evicts
  expired entries (an entry inside its interval is never reset; a full table
  refuses new channels). Optional `deps.escalationGate` enforces it inside
  the call (`waiting`, `escalation_gated`). API: `tryEscalate(channelId)`,
  `remainingMs(channelId)`.
- **`ChannelKeyEnvelopeParams` is a union discriminated on `scopeKind` (W5):**
  a channel-scope call without `keyCommitment` / `keyTs` now fails to
  type-check (new `DmKeyEnvelopeParams`, `ChannelScopeKeyEnvelopeParams`).
- **Home-node truth (W3):** `established.uncovered` / `rejected` and the
  pending `covered` set describe the home node only; a peer node that never
  saw the epoch ignores late covers (`key_ts_stale` there).
- **Pending-key safety (audit r45 B1):** a call works on a PRIVATE copy of
  its key; before every publish and before returning it checks that the
  store still holds its entry (else `waiting` / `pending_lost` — e.g.
  `pending.clear()` on an account switch mid-call); one call per `(channel,
  epoch)` at a time (a second one gets `waiting` / `in_flight`); clearing /
  evicting an in-flight entry defers its zeroing to the call's release;
  `buildChannelEpochKeyEnvelope` and `newKey` refuse an all-zero key, and the
  final result is re-checked (`H(scope, epoch, keyTs, key) == keyCommitment`,
  key not all-zero) before it is returned. Previously a cleared store could
  make the call publish — and win the epoch with — an ALL-ZERO key.
- **`highestEpochSeen` (audit r45 B2, revised r48 B1):** it must be
  AUTHENTICATED evidence (decrypted messages, verified wraps, other nodes'
  commitments) — that contract, not the SDK, closes the "member writes a big
  `key_epoch`" inflation. The SDK never discards it (an interim "ignore
  values above the node's highest + 2" rule made exactly the fresh / lagging
  node it exists for create a key at a known epoch). `node_lagging` carries
  `recoveryEpoch = max(epoch, highestEpochSeen) + 1`; when that is beyond
  what the node accepts (its highest + 256, read with
  `getCommitment(undefined)` — `getCommitment` now takes an optional epoch)
  it also carries `unrecoverableHere: true` (rotating there would only hit
  `epochTooHigh`; a capped epoch would have looped on `node_lagging`, audit
  r50). If that read fails the call fails CLOSED (`failed`,
  `commitment_unavailable`, retryable).
- **Zero keys never wedge adopters (r48 B2):** `verifyChannelKeyWrap`
  refuses an all-zero key after unwrapping (`zero_key`), and an adopter never
  takes a wrap that does not hash to the winner — it keeps waiting and
  escalates once the winner is final (the author role keeps `key_integrity`).
- **Split detection (audit r45 B3):** optional `deps.peerCommitments` reads
  the same epoch from other nodes; a different FINAL winner on any of them
  returns the new outcome `split` (`{ epoch, home, peer }`) before anything is
  confirmed, a different non-final winner keeps the call waiting, and with
  peers known enough of them must answer for this epoch. `peerQuorum`
  (default 1) sets how many peers must report the same different final
  winner for `split` (with 1, a single hostile peer can force a gated
  rotation — never a key); any dissent below the quorum is never confirmed
  over (the call keeps waiting), so a hostile peer can still delay
  confirmation (~75-90 min per epoch with the defaults) before
  `unconfirmed_exhausted`. With peers known but none reachable nothing is
  ever confirmed — return `[]` only when there truly are no peer nodes. A split keeps our
  own pending key, so repeated calls do not re-cover every member, and a
  supplied `escalationGate` gates `split` and `node_lagging` too
  (`waiting` / `escalation_gated`). New outcome `unconfirmed_exhausted` after
  `maxUnconfirmedCalls` (5) calls in a row end unconfirmed for the same
  epoch. Documented: query peers with `Promise.allSettled`, throw only when
  none answered, a 404 from a node where the caller is not a member is "no
  answer". Without peers the heal trigger stays "a message at my confirmed
  epoch my key cannot decrypt → rotate (gated)".
- **Lock takeover (r48 W2):** every injected dep must time out; a per-epoch
  lock older than its OWNER's `maxTotalMs` + 60 s (stored with the lock) is
  taken over; the old call's release never frees the new owner's lock, and
  the old call stops
  before its next publish. An abort anywhere now also wipes the call's
  private key copies (W3). Raising only `pollMs` clamps `settlePollMaxMs`
  instead of throwing. `validateEstablishOptions` is exported.
- **Options validated (W1)** — `pollMs >= 250`, `minReadSpacingMs >= 250`,
  sane bounds for the rest — invalid values throw. **Wake hardening (W2):** a
  custom `waitForEvent` is raced with `sleep`, and winner reads are at least
  `minReadSpacingMs` (1 s) apart, so neither a never-resolving nor an
  instantly-resolving wait can hang or spin the call. **Aborts zero key
  bytes (W3)** in the state machine and in own-slot reads. **A hostile
  (non-monotonic) winner keeps our pending key (W4)** for a later resume.
- **Resume (N3):** a winning wrap signed by our wallet key (not just our
  device key) is resumed rather than adopted.
- **`deps.now`** must be the local `Date.now` (N2), the clock the envelope
  builder stamps with.
- **`client.publishKeyEnvelope`** is documented as DM-only; channel keys go
  through `publishChannelKeyEnvelope` (N5).
- **Stale pending keys:** a pending `{key, keyTs}` older than 60 s
  (finality/2) that the node does not yet show as winner is zeroed and
  regenerated before its first publish; an own-device `400 key_ts_stale` does
  the same. A backgrounded or long-rate-limited client never injects an old,
  well-ranked key late.
- **`KeyEnvelopeRecord`** gains `key_commitment`, `key_ts`, `msg_id`,
  `signed_envelope`, `device_claim`; new types `KeyCommitmentInfo`,
  `KeyCommitmentWinner`, `PublishChannelKeyResult`.

### Notes / deliberate deviations

- **Confirmation waits for FINAL** (default `confirmMode: 'final'`): a key is
  returned only once the node reports the winner final (≤ ~120 s after a
  rotation). The contract's "≥ 10 s and still ours" shortcut is available as
  `confirmMode: 'quick'`. Before the peer check the simulator showed it
  unsafe (117 of 5000 seeds had a "confirmed" key later superseded); with
  `peerCommitments` it has no failing seed in 5000 but 2 seeds with a split
  the peer check could not catch yet (the quick confirm runs before the other
  node's winner is final) — still not the default.
- **Own-device pre-publish re-check:** before every own-device attempt after
  the first (and when the last state read is older than 2 s) the node must
  still show `none` or our commitment; otherwise the key is abandoned rather
  than superseding late. Per-node finality horizons differ by the gossip
  delay, so a late supersede can land inside one node's horizon and outside
  another's — a permanent cross-node fork (pinned scenario (e)).
- **Resume after a crash:** a winner signed by THIS device that sits in our
  own slot is resumed (remaining targets covered with the same key) instead of
  merely adopted, so a crash after the own-device publish does not strand the
  other members.
- **Caller contract** (documented on `establishEpochKey`): persist the epoch
  being established (never the key) and re-run it after a restart before
  moving on. The 15000-seed extended run found the case this covers: an author
  crashing mid-cover, restarting into a transient failure and moving to the
  next epoch left two members permanently without the previous epoch's key.
- **Slot-replacement rule found unsafe by the simulator, now reverted on the
  node:** an interim node rule let the pair's recorded author replace a
  squatted slot; the simulator showed that a member who first delivers the
  public pair to a lagging node is recorded as its author there and could
  overwrite honest wraps. l2-node 0.143.0 final keeps slots write-once, so a
  squat is detectable (signed) but not preventable; the victim fails safe
  (wrap does not verify) and the channel recovers by kick + rotate.
- **OPEN RESIDUAL — a partition during a rotation can split an epoch for
  good.** No node-to-node sync carries 0x61 key envelopes (an interim "sync
  admits a better pair inside the horizon" rule does not exist in
  production and was dropped from the model), so a live-gossip message lost
  to a partition or a drop is lost: two sides that each recorded a different
  key stay split, and a node that missed the rotation never learns it.
  Messages sent under that epoch on one side stay unreadable for the other.
  Mitigations, both in the SDK: (1) `peerCommitments` → `split` BEFORE a key
  is confirmed (the members rotate, gated); (2) the decrypt-failure heal
  trigger (a message at my confirmed epoch my key cannot decrypt → rotate,
  gated). Simulator (faithful node model, strict): with `peerCommitments`,
  897 `split` outcomes over the 5000 default seeds and 3779 over the 20000
  extended seeds, and 0 seeds with a split the peer check did not catch;
  WITHOUT peers (`OGMARA_SIM_NOPEERS=1`, 5000 seeds) 124 seeds had an
  uncaught split (710 confirmations contradicted later by another node's
  winner). A confirmation contradicted by a node that already held a
  different FINAL winner at confirmation time FAILS the run; later
  contradictions are counted as residuals: `lateSplits`, `nonHomeSplits`,
  `homeNone` (a confirmed key that never reached a member because that
  member's HOME node never got the epoch — 68 in the default seeds, 290 in
  the extended ones, 605 without peers), `transitLost` (the member's home
  node has the winner but the wrap's live gossip to it was lost — 325 / 1398)
  and `stillConverging` (a member one rotation behind when the run ends
  while a hostile node keeps forcing rotations every 10 min).
- Residuals: a malicious member can
  stall an epoch (signed, attributable; heals by escalation); a hostile home
  node can keep keys from its own users (and make them escalate every 10 min).

### Security

- Recipients now verify WHO wrapped a channel key (`verifyChannelKeyWrap`)
  instead of trusting the node's record — a hostile node could previously
  inject a key of its choosing into a member's slot. Runtime code.
- No dependency changes; `npm audit`: 0 vulnerabilities.

## [0.66.0] - 2026-10-21

Private-channel "verify before cover" (l2-node 0.142.0+, protocol §3.9.1
Phase 2): before wrapping a private channel's key to the other members, a
client fetches each member's raw signed membership evidence from its node and
re-verifies it locally, so a node can no longer get a key wrapped to a wallet
it merely CLAIMS is a member. Additive; nodes before 0.142.0 answer the new
endpoint with 404, which surfaces as a `MemberProofsError` (fail closed).
This release also ships the 0.65.0 work below (0.65.0 was never published on
its own).

**Integrator guidance — pin the creator.** Whenever you passed no
`pinnedCreator`, persist the returned `creator` (whatever its `creatorSource`)
and pass it as `pinnedCreator` on every later call; a pin always wins over
whatever `ChannelCreate` a node serves. Best of all, pin it from the client's
own first contact with the channel (when it joined or was invited): the id
derivation is only a ~53-bit binding (`% (2^53 - 1)`), so it raises the cost
of forging a creator for one specific channel to ~2^53 hashes rather than
making it infeasible — the persisted pin is the real defense. Set
`allowUnderivedCreator` only when the client's OWN stored `ChannelCreate` for
that channel carries no derivation, never because a node served one.

### Added

- **`verifyPrivateMemberProof(bundle, ctx)`** (`src/privateChannelProof.ts`)
  — the node's `verify_private_join` rules 4-8 with sync semantics, run
  client-side against untrusted evidence. Creator root of trust:
  `ctx.pinnedCreator` when set (always wins; a create naming anyone else →
  `creator_pin_mismatch`), else a genuine, Private `ChannelCreate` for this id
  whose `Keccak-256(wallet + slug + id_derivation_ts) % (2^53-1)` names the
  resolved signer. A create WITHOUT a derivation (pre-0.139) is refused
  (`creator_not_derived`) unless the caller sets `ctx.allowUnderivedCreator`
  for a channel it already knew before 0.139 — then `creatorSource:
  'first_seen'` (trust on first use). Join: genuine, signed
  by the wallet or a device delegated to it at the join's time, for this
  channel; invite: genuine `ChannelInvite` ≤ 2048 B, right channel and
  target, `invite.ts <= join.ts + 5 min`, `join.ts <= expiry` (7-day default,
  14-day cap); inviter = creator, or a moderator with a creator-signed
  `ChannelAddModerator` (embedded, else `moderator_grants`) dated
  `<= invite.ts` and not killed by a creator-signed `ChannelRemoveModerator`
  with `grant.ts < m <= invite.ts`. Removal cutoff: a verified Kick/Ban (by
  the creator or a moderator valid at the removal's time) at/after the invite
  or the join kills it; a relevant removal whose authority cannot be proven
  fails closed. Proofless (legacy) joins are accepted only when
  `join.ts < activationMs` (testnet `1793491200000`, mainnet always 0).
  `unavailable` members (`truncated`, `oversized_evidence`, `no_join`,
  `not_member`) always fail. Removals dated before the invite/join are skipped
  without signature work; a per-response verification budget
  (`MAX_VERIFICATIONS_PER_RESPONSE`, 2000; `verificationBudget` can lower it,
  never raise it)
  fails every not-yet-decided member closed once spent. Every evidence item
  is size-checked (16 KiB; base64 length first) before any decode. Never
  throws.
- **`verifyEnvelopeBytes(raw, network, { expectedType?, maxBytes? })`** —
  structure, version 2, exact type, size cap, recomputed network-bound
  msg_id, and the signature in both the plain Ogmara and the Klever-message
  wrapped form. Claim-signed types (DeviceDelegation, DeviceEncBinding,
  DeviceEncRevoke) are refused; embedded slots accept exactly one type, so
  nothing nests beyond join → invite → grant.
- **`verifyDeviceClaimObject` / `verifyDeviceClaim` / `deviceClaimCovers`**
  — the served device-claim object: `device_address == bech32("ogd",
  device_pubkey)`, each delegation signed by the wallet AND the device over
  `ogmara-device-claim:{network}:{pubhex}:{wallet}:{ts}`, ≤ 4 delegations /
  revocations, and the W4 window (some delegation `d <= ts`, no revocation
  `d <= R <= ts`; revocations are honoured unsigned — that only fails
  closed).
- **`verifyEncKeyBinding(record, wallet, network)`** — checks a `bound: true`
  enc-key row's wallet signature over
  `ogmara-enc-bind:{network}:{enc_pub}:{device_id}:{wallet}:{ts}`; returns
  `bound` / `unbound` (pre-0.142.0 row: trust with a warning until re-bound)
  / `invalid` (never wrap to it).
- **`filterVerifiedMembers(client, channelId, wallets, cache, options?)`** —
  fetches proofs, verifies, returns `{ verified, rejected, creator,
  creatorSource, incomplete }`. Invalid addresses are never sent (the node
  would 400 the whole batch); `truncated` members are re-requested once in
  smaller batches; a failed fetch rejects the affected wallets with
  `incomplete: true` instead of throwing. The first chunk's established
  creator is pinned for every later chunk (and the re-request), so different
  batches can never establish different creators (`creator_pin_mismatch`).
  `creatorSource` reports how that FIRST chunk established it — `pinned` only
  when the caller passed `pinnedCreator`. **`MemberProofCache`** — LRU of
  POSITIVE verdicts keyed (network, channel, creator, wallet, join msg_id);
  negatives are always re-checked, a hit still re-checks the member's
  removals and the node's current basis. `options.seenRemovals`
  (`Map<wallet, ts>`) is read as an extra cutoff and updated with every
  verified removal — persist it per wallet scope.
- **`OgmaraClient.getMemberProofs(channelId, addresses)`** —
  `POST /api/v1/channels/{id}/member-proofs`, deduplicated, chunks of ≤ 100
  sent sequentially (one build per wallet in flight on the node), each
  response capped at 8 MiB (`MAX_MEMBER_PROOFS_RESPONSE_BYTES`). Throws
  **`MemberProofsError`** (`status`; `retryable` for 429, 503 and 0 =
  network/timeout/malformed or oversized response).
- Types: `MemberProofsResponse`, `MemberProofEntry`, `DeviceClaimObject`;
  `DeviceEncKeyRecord` gains `ts`, `revoked`, `bound`, `wallet_signature`
  (as served by `getEncKeys` from l2-node 0.142.0).
- Constants/helpers: `legacyJoinActivationMs(network)`,
  `TESTNET_LEGACY_JOIN_ACTIVATION_MS`, `MAX_TIMESTAMP_DRIFT_MS`,
  `MAX_EVIDENCE_BYTES`, `MAX_MEMBER_PROOF_ADDRESSES`,
  `MAX_MEMBER_PROOFS_RESPONSE_BYTES`, `MAX_VERIFICATIONS_PER_RESPONSE`.
- `boundedText` / `boundedJson` take an optional `maxBytes` (default
  `MAX_RESPONSE_BYTES`, unchanged).
- Tests: parity over every case of the node's golden vectors
  (`fixtures/phase2-vectors.json`, a byte-identical copy of l2-node
  `tests/fixtures/phase2/vectors.json`; a test fails on drift when the
  sibling checkout is present), plus bit-flip, swapped-target,
  wrong-network/channel, nested-envelope, oversize, pin-mismatch,
  forged-create, demotion-timing, removal-authority, cache and fetch-failure
  cases, and reason-asserting tests for each rule boundary (derivation,
  grant target, join/create channel, create type, invite size, mainnet
  activation, `<` activation boundary, removal between join and a later
  invite).

### Changed

- **`addressToPubkey`** accepts only the `klv` and `ogd` prefixes (exactly,
  like the node); any other HRP throws even with a valid checksum.
- **`OgmaraClient.federateChannel`** signs and posts with the signer captured
  at the start of the call, and aborts (`account changed during the
  operation`) if the client's signer changes at any point before the request
  is sent — including during the node-binding and header-signing awaits.
  (0.65.0 only checked once, before those awaits.)

### Security

- Closes key-wrap **forgery** by a node (a node can no longer make a client
  cover a wallet without genuine creator/moderator-authorized evidence),
  including a creator downgrade: an attacker-signed `ChannelCreate` without
  an id derivation no longer establishes a creator by default.
- `npm audit fix` (no `--force`, lockfile only): `vitest` / `@vitest/mocker`
  5.0.0 → 5.0.5 (GHSA-qxg6-89mg-rqv8, GHSA-xp26-3454-mjgp — manual-mock code
  injection / Windows path-traversal bypass), pulling `vite` 8.3.5 and other
  vitest transitives. Dev/test tooling only, not in the shipped package; the
  runtime dependencies are unchanged. `npm audit`: 0 vulnerabilities.
- A hostile node can make any member fail closed — by withholding their
  evidence, or by padding a response until the verification budget runs out
  — which gives it no new power: it could always simply omit that member.
- Honest limitations (residual W3 — *narrowed, not closed*):
  - The verifier has no clock dependence; it judges a join only by the
    signed timestamps in the evidence. A node that **withholds** a Kick/Ban
    keeps an old, once-valid join covered **indefinitely** (not merely for
    the invite's TTL). `seenRemovals` carries removals seen from any node
    across calls and narrows this.
  - `ChannelLeave` is never considered: a node can keep listing — and so get
    a client to cover — a member who has left, as long as their join
    verifies.
  - Testnet legacy (proofless) joins count whenever their signed timestamp is
    before the activation constant, so they can be backdated indefinitely by
    design; mainnet forces activation 0 (no legacy path).
  - Pre-0.139 channels (opt-in only) rely on trust on first use of the
    creator. Enc-key rows bound before l2-node 0.142.0 carry no signature
    (`unbound`) until the device re-binds.

## [0.65.0] - 2026-10-21 — not published separately; shipped in 0.66.0

Client half of the private-channel-sync ("pchansync") backfill claim
(l2-node 0.142.0): every authenticated request and the WS auth frame now
carry a claim that authorizes the target node to backfill the caller's
private channels from peers. Additive — nodes before 0.142.0 ignore the
headers/fields; the private-channel member-proof verifier follows in 0.66.0.

### Added

- **`buildPrivateChannelSyncAuthClaim(nodeId, wallet, network, timestamp?, devicePubkeyHex?)`**
  — builds the claim string. Wallet-direct form (signed by the wallet key):
  `ogmara-private-channel-sync-auth:{network}:{nodeId}:{wallet}:{ts}`.
  Device-signed form (signed by the delegated device key, for extension /
  K5 accounts):
  `ogmara-private-channel-sync-device-auth:{network}:{nodeId}:{wallet}:{device_pubkey_hex}:{ts}`.
  Byte-identical to l2-node `private_channel_sync::build_wallet_auth_claim` /
  `build_device_auth_claim`; parity is pinned by tests against the node's
  golden vectors (`tests/fixtures/phase2/vectors.json`).
- **`WalletSigner.signRequest`** attaches `x-ogmara-pchansync-auth-timestamp`
  (unix ms) + `x-ogmara-pchansync-auth` (standard base64, 64-byte signature)
  next to the dm-sync headers; new optional `AuthHeaders` fields. A
  wallet-direct signer signs the wallet-direct form; a delegated-device
  signer (`walletAddress` set) signs the device form with its OWN key — no
  wallet-extension signature prompt is ever triggered. The node accepts the
  device form only with a wallet-signed delegation proof it already holds
  and otherwise ignores it. Nothing is sent when the binding has no
  `network`/`nodeId`.
- Claims are cached per signer instance, keyed `${network}:${nodeId}`, with
  a 4-minute TTL (node window ±300 s); re-signed when the signer's
  `walletAddress` changes. Never shared across signers, so an account switch
  (new `WalletSigner`) never sends the previous account's claim.
- **WS auth frame** — `pchansync_timestamp` (number) and
  `pchansync_signature` (standard base64) when the signer produced a claim.

### Changed

- **`OgmaraClient.federateChannel`** asserts the signer captured at the start
  of the call is still the client's signer before posting. (Superseded in
  0.66.0: that single check ran before the header-signing awaits; 0.66.0
  signs with the captured signer and re-checks before sending.)

### Security

- `npm audit fix` (no `--force`, lockfile only): `vite` 8.3.0 → 8.3.5
  (GHSA-698v-4r3x-3vcv, GHSA-r825-w8mm-5pxw, GHSA-587h-7wmj-h5pm via
  `launch-editor`). Dev/test tooling only (transitive of `vitest`), not in
  the shipped package. `npm audit`: 0 vulnerabilities.

## [0.64.0] - 2026-10-20

Client half of the private-channel join gate (l2-node 0.140.0): every
`ChannelJoin` into a Private channel must carry a signed `ChannelInvite`
naming the joining wallet, issued by the creator or by a moderator (who
bundles the creator-signed grant proving its authority). All additions are
optional parameters or new exports — existing call sites compile and run
unchanged against older nodes.

### Added

- **`buildInvite(signer, channelId, target, anchorNode?, options?)`** —
  new `options: { expiresAt?, inviterGrant?, anchorNode? }` (`BuildInviteOptions`;
  `options.anchorNode` is the spec-05 alternative to the positional argument,
  a conflicting duplicate throws).
  `expires_at` (unix ms, future, ≤ 14 days ahead) and `inviter_grant`
  (raw `ChannelAddModerator` envelope, ≤ 1024 bytes, msgpack `bin`) are
  **omitted from the payload when undefined, never null**. Throws if the
  finished envelope exceeds 2048 bytes. Now exported from the package root.
- **`buildChannelJoin(signer, channelId, options?)`** /
  **`OgmaraClient.joinChannel(channelId, options?)`** — `options.invite`
  (`ChannelJoinOptions`) attaches the raw invite envelope as msgpack `bin`
  (≤ 2048 bytes); the key is omitted when absent.
- **`OgmaraClient.federateChannel(channelId, hostUrl, options?)`** —
  `options.invite` (`FederateChannelOptions`) is sent as standard base64 in
  the JSON body: `{ host_url, invite? }`.
- **`OgmaraClient.getModeratorGrant(channelId)`** — fetches
  `GET /api/v1/channels/{id}/moderators/{wallet}/grant` and returns the raw
  grant bytes, or `null` on 404.
- **`OgmaraClient.findPendingInvite(channelId)`** — one
  `type=channel_invite` notifications request (limit 200, bounded to the
  last 14 days + 1 h) filtered through the new pure
  **`selectPendingInvite(notifications, { channelId, wallet, now? })`**:
  keeps only invites for this channel aimed at the current wallet, skips
  absent/`null`/undecodable envelopes, signed timestamps more than 4 min in
  the future, and invites with `now >= expiresAt - 5 min` (client margin
  tighter than the node's), and returns the NEWEST qualifying one as
  `PendingInvite` (`invite` bytes + the decoded fields incl. `inviter` and
  `anchorNode`, the federation host hint).
- **`decodeChannelInvite(bytesOrBase64)`** — UNVERIFIED decode for UI
  (`channelId`, `targetUser`, `inviter`, `timestamp`, effective `expiresAt`,
  `hasGrant`, plus `msgId`, `anchorNode?`, `explicitExpiresAt?`,
  `inviterGrant?`). Accepts both the
  named-map and the positional-array envelope/payload wire forms.
- **`encodeInviteForUrl` / `decodeInviteFromUrl`** (unpadded base64url,
  strict, size-capped) and **`buildPrivateChannelInviteUrl(channelId,
  invite, hostUrl?)`** (third argument may also be `{ hostNodeUrl?, baseUrl? }`) →
  `https://ogmara.org/app/#/join/{id}?node=…&inv=…`.
- `bytesToBase64` / `base64ToBytes` (strict, pure JS) and constants
  `DEFAULT_INVITE_TTL_MS` (7 d), `MAX_INVITE_TTL_MS` (14 d),
  `MIN_INVITE_TTL_MS` (1 min, client-side), `MAX_INVITE_ENVELOPE_BYTES`
  (2048), `MAX_INVITER_GRANT_BYTES` (1024), `INVITE_EXPIRY_MARGIN_MS`,
  `INVITE_FUTURE_TOLERANCE_MS`, `DEFAULT_INVITE_LINK_BASE`.
- Types: `Notification.invite_envelope?: string | null`,
  `Notification.invite_expires_at?: number | null`, `InviteUserOptions`,
  `InviteUserResult`, `BuildInviteOptions`, `ChannelJoinOptions`,
  `FederateChannelOptions`, `DecodedChannelInvite`, `PendingInvite`.

### Changed

- **`OgmaraClient.inviteUser(channelId, address, options?)`** now returns
  `{ inviteEnvelope, expiresAt, inviterGrantAttached }` (was `void`) and
  signs an explicit expiry (`options.ttlMs`, default 7 days, 1 min – 14 days,
  `RangeError` otherwise). It first reads the channel (`getChannel`) to learn
  the creator; when the caller is not the creator it fetches and bundles the
  moderator grant (a 404 falls back to an invite without grant, which only
  nodes already listing the moderator accept). It now throws if the channel's
  creator is unknown on the caller's node.
- **`getNotifications`** normalizes a non-string `invite_envelope` / a
  non-integer `invite_expires_at` (e.g. wire `null`) to an absent key.
- `inviteUser`, `joinChannel` and `findPendingInvite` capture the signer at
  the start and abort (or return null) if `withSigner` swaps it mid-flight.
- `joinChannel` / `federateChannel` pre-check a supplied invite locally
  (decodes, same channel, addressed to this wallet) and throw instead of
  sending a request the node would reject.

### Security

- Bearer links are **not** supported for Private channels: an invite is
  bound to one wallet address, so a forwarded personal link is useless to
  anyone else. The previous bare `#/join/{id}` link grants nothing for a
  Private channel on l2-node 0.140.0+.
- Client-side caps mirror the node's on every untrusted input: invite
  envelopes ≤ 2048 bytes, grants ≤ 1024 bytes, URL/base64 text length checked
  before decoding.
- Decoding helpers verify nothing — signature, inviter authority and
  kick/ban state are enforced by the node only. Documented as UI-only.

## [0.63.0] - 2026-10-06

### Added

- **`derivePrivateChannelId(creatorWalletAddress, slug, ts?)`**, exported
  from the package root — the canonical, single-source-of-truth
  implementation of the private-channel `channel_id` derivation
  (`Keccak-256(wallet_address + slug + id_derivation_ts) % (2^53-1)`,
  re-rolling `ts` past the node's namespace floor). Matches l2-node
  0.139.0's new verification byte-for-byte — cross-implementation-locked
  by a shared known-answer test (`src/channelId.test.ts` /
  `validation.rs`'s `matches_the_sdk_js_kat_cross_impl_lock`).

### Changed

- **`OgmaraClient.createChannel`** now derives a Private channel's
  `channelId` itself (via the new helper) when the caller omits it,
  using the signer's resolved WALLET identity (`signer.walletAddress ??
  signer.address`) — never the signer's own signing/device address. This
  is now the SOLE derivation site; `web`/`desktop`/`mobile`'s own
  per-client hash computations are being removed in favor of this one
  (see their own CHANGELOGs).
- **`ChannelCreateData.channelId`** is now optional (required only for
  Public/ReadPublic, where it's still the SC-assigned id); added
  `idDerivationTs?: number`. **`buildChannelCreate`** throws if a Private
  create is attempted without both fields set — this can only happen by
  bypassing `createChannel` (direct envelope building, offline/CLI
  signing), and fails loudly there rather than wasting a round-trip to
  the node or silently depending on a legacy node's relaxed enforcement.

### Security

- Closes l2-node 0.139.0's `federate_channel` first-sight-trust residual
  from the CLIENT side: l2-node now verifies this derivation, but only if
  the client actually sends it. See that release's CHANGELOG for the
  full rationale, severity, and the acknowledged ~53-bit-strength
  limitation (not full 256-bit Keccak closure).

## [0.62.0] - 2026-09-25

Matches l2-node 0.133.0's new encrypted-`ChatEdit` support: editing an
already-ENCRYPTED channel message's text was previously impossible
(node-side `validate_chat_edit` had no encrypted branch at all — only
DMs could have their text edited after send). Needed for the
interactive-message-buttons plan's Phase 6 worked example, which edits a
bot's own message in place to swap its button row — encrypted channels
are the default for new Public/ReadPublic/Private channels, so the
plaintext-only `client.editMessage()` can't reach them.

### Added

- `buildEncryptedChannelEdit(signer, { channelId, msgId, convKey, epoch,
  text, media?, buttons? })` in `dm.ts`, exported from the package root
  alongside the other encrypted builders. Modeled directly on
  `buildEncryptedDmEdit` (same AEAD pattern: `encryptDmContent(convKey,
  scope, epoch, { text, media })` under the channel scope, matching
  `buildEncryptedChannelMessage`'s own AAD derivation exactly) and on
  `buildChatEdit`'s plaintext `chatEditPayload()` (identical `buttons`
  override contract: key omitted entirely means unchanged, `[]` clears
  the row, a non-empty array replaces it wholesale — do not collapse
  `undefined` into `[]`). `epoch < 1` is rejected before any encryption
  work runs, matching `buildEncryptedDmEdit`'s identical guard.
- `client.editMessage()`'s doc comment now points to
  `buildEncryptedChannelEdit` for the encrypted case, mirroring how
  `pressButton()`'s doc comment already points bots at
  `buildEncryptedChannelMessage` — no new `client.ts` method was needed,
  since the existing generic `sendMessageEnvelope()` already posts any
  pre-built envelope to the same `/api/v1/messages` endpoint
  `editMessage()` uses.
- 4 new tests in `dm.test.ts`: an encrypted edit's `enc_content` decrypts
  to the new text with `buttons` replaced; `buttons` is omitted entirely
  (not sent as an empty array) when not passed; `epoch: 0` is rejected;
  encrypted media descriptors survive an edit (see Fixed, below).

### Fixed

- **An encrypted channel edit permanently stranded the message's
  encrypted-media decryption keys (BLOCKING, code audit).** The node's
  projection replaces `enc_content`/`enc_nonce`/`key_epoch` WHOLESALE on
  an edit but preserves the original's plaintext `attachments` stub
  as-is (`{cid, mime_type: 'application/octet-stream', size_bytes}` —
  deliberately opaque, per `buildEncryptedChannelMessage`'s own doc
  comment). The real per-file decryption key, true mime type and
  filename live ONLY inside the sealed `enc_content` blob. The first
  version of `buildEncryptedChannelEdit` sealed `{ text }` only and had
  no `media` param at all — so editing so much as a typo on an encrypted
  message that carried an attachment silently discarded that
  attachment's key from the new ciphertext, permanently: the file stayed
  listed (the stub survives) but became undecryptable for every reader,
  including the author, forever. Fixed by adding `media?:
  MediaDescriptor[]` to `EncryptedChannelEditParams` and threading it
  into `encryptDmContent`, exactly mirroring
  `buildEncryptedChannelMessage`'s own handling — a caller editing a
  message's text while keeping its media passes the SAME descriptors
  it already has in hand from decrypting that message.
- Two wrong message-type numbers in doc comments (no code impact):
  `buildEncryptedChannelMessage` said `ChatMessage (0x04)` — `ChatMessage`
  is `0x01`, `0x04` is `ChatReaction`; the new `buildEncryptedChannelEdit`
  inherited the same error pattern, saying `ChatEdit (0x05)` —
  `ChatEdit` is `0x02`, `0x05` is `DirectMessage`.

`npm run lint` clean, `npm test` 194/194 passing, `npm audit` 0
vulnerabilities.

## [0.61.0] - 2026-09-22

Message buttons (protocol §3.3, matches l2-node 0.131.0): any wallet can
attach a row/grid of interactive buttons to a chat message. Pressing one
sends an ordinary signed `ChatMessage` — deliberately not a new message
type — with `via_button: true` and `reply_to` pointing at the origin
message, so it inherits attribution, moderation, and rate limits for free.

### Added

- `BUTTON_LIMITS`, `MessageButton`, `ButtonRow` types; `validateButtons()` —
  client-side cap/charset validation before signing, mirroring
  `validateBotDescriptor`. Exported from the package root.
- `ChatMessageData` gains `buttons?: ButtonRow[]` and `viaButton?: boolean`;
  `client.sendMessage(channelId, content, { buttons })` attaches a row.
- `client.pressButton(origin, command)` — `origin` is `{ channelId, msgId,
  author }` read fresh from the message currently being rendered (never a
  cached copy — this is what stops a stale/deleted origin producing an
  orphaned send). Builds the press described above. **Plaintext channels
  only**, matching `sendMessage`'s existing constraint — see below.
- `ChatEditData` gains `buttons?: ButtonRow[]`, the button lifecycle
  mechanism (protocol §3.7): `undefined` leaves the row unchanged, `[]`
  clears it, a non-empty array replaces it wholesale — this is how a bot
  disables buttons after use or swaps in a sub-menu in place, via
  `client.editMessage(channelId, msgId, content, { buttons })`.
- `EncryptedChannelMessageParams`/`buildEncryptedChannelMessage` gain the
  same `buttons`/`viaButton` fields, so a private/encrypted channel can carry
  buttons too — they stay plaintext metadata even when `text` is encrypted,
  same treatment as `mentions`/`reply_to`.

### Security

- **Doc-hardened a real trust gap found by this release's security audit,
  rather than treating it as out of scope:** a button's `label` (what a user
  sees) and `command` (what gets signed on press) are independent strings —
  any wallet may attach buttons, so a button reading "📈 Show chart" can
  carry `command: "/ban someone"`, and `pressButton` signs + sends it under
  the presser's own wallet immediately, with no confirmation step and no
  built-in way to see `command` first. This is inherent to the feature as
  specified (protocol §3.3, `06-frontend.md` §6.1.3), not something the SDK
  alone can close — the mitigation is client-UI disclosure (surfacing the
  literal command on long-press/tooltip), now required normatively in
  `06-frontend.md` §6.1.3 for the clients that render buttons. This release
  corrects `pressButton`'s doc comment, which previously (and inaccurately)
  compared a press's trust posture to a typed command's — a typed command is
  authored and read by its own sender; a button's `command` is neither.
- `validateButtons()`/`validateBotDescriptor()` docs now say explicitly they
  are pre-send convenience only, never a security boundary — the node
  re-validates and is authoritative regardless.
- Fixed a pre-existing orphaned JSDoc block that left `validateBotDescriptor`
  with no attached doc comment at all (a later insertion had pushed its
  comment onto the wrong declaration).

## [0.60.1] - 2026-09-15

### Fixed

- **`Notification.channel_name`/`anchor_node` widened to `string | null`
  (was `string | undefined`) — the type was actively misleading.** l2-node's
  notification JSON splices `Option<String>` straight into
  `serde_json::json!`, which serializes an absent value as JSON `null`, not
  an omitted key. A consumer checking only `!== undefined` (the reasonable
  reading of the old type) lets a real wire `null` straight through — this
  caused a live crash in ogmara-bot 0.29.0 (`forLog(null)` throwing) for
  exactly the case `anchor_node` exists to handle: a channel the receiving
  node has no local record for yet. Fixed the type here so it matches what
  actually arrives; see ogmara-bot 0.29.1 for the consumer-side fix.

## [0.60.0] - 2026-09-15

### Added

- **`inviteUser`/`buildInvite` now populate `ChannelInvitePayload.anchor_node`**
  with this client's own node URL (l2-node 0.130.0+, cross-node
  private-channel invite delivery) — only when it's a public `https://`
  address, since the receiving node's `federate_channel` SSRF guard requires
  one; a local/dev node (e.g. `http://localhost:41721`) omits it, matching
  today's behavior rather than sending an unusable value.
- **`Notification.anchor_node`** (`channel_invite` only) — the host node
  API endpoint for the invited channel, present when the inviter's client
  set it. Private channels are host-node-scoped, so this is what lets a
  consumer whose own node has never heard of the channel `federateChannel`
  it before joining, rather than only working when a clicked invite link
  named the host.

## [0.59.0] - 2026-09-13

### Added

- **`getNotifications` gains an optional `type` filter** (l2-node 0.128.0+).
  Found needed while building ogmara-bot's auto-join poller: `getNotifications`
  mixes every notification type into one page, so a low-volume type (a
  `channel_invite`) can be silently pushed out of the page by a high-volume
  one (a `mention` fires on every command invocation, for an answering bot).
  Passing `type` has the node widen its own internal scan instead of the
  caller's page size, so the type you actually asked for isn't starved out
  by one you didn't.

## [0.58.0] - 2026-09-13

### Added

- **`Notification.type` gains `'channel_invite'`** (l2-node 0.128.0+), and a
  new optional `channel_name` field. Fires when someone invites your wallet
  to a channel — `GET /api/v1/notifications` now surfaces it, so a bot (or
  any client) can discover and act on an invite it received while offline,
  not just one it happened to be connected for.

## [0.57.1] - 2026-09-11

Fixes three defects in 0.57.0, found by the code and security audits that should
have run **before** that release was tagged. 0.57.0 is published and cannot be
withdrawn; anyone on it should upgrade.

### Fixed

- **CRITICAL — `setBotCommands()` could silently CLEAR a bot's identity instead
  of setting it.** The implementation was `{ is_bot: true, ...descriptor }` —
  the spread came last, so a caller-supplied `is_bot` won. `is_bot: false` is the
  explicit clear-everything branch on the node, so a bot that keeps one config
  object around and passes it to the method literally named *set commands* had
  its handle and command list wiped. `Omit<BotDescriptor, 'is_bot'>` provided no
  protection: TypeScript's excess-property check fires only on fresh object
  literals, never on a variable, so this type-checked cleanly under `--strict`.
  Fields are now picked explicitly rather than spread.
- **A bot could answer a message explicitly addressed to a different bot.**
  `addressed` was `mentionedMe || handleIsMine || (unaddressed && !namesAnotherBot)`,
  so `mentionedMe` short-circuited ahead of the handle check and the
  "names another bot" guard only ever gated the fallback arm. Since `mentions[]`
  is plaintext and set by whoever sent the message — not only by the picker — a
  crafted message could name one bot by `@handle` while listing every bot's
  address, and all of them would reply, each spending its own wallet and rate
  budget. A handle naming another bot is now decisive over `mentions[]` too.
- **Descriptor caps were measured in UTF-16 code units, not UTF-8 bytes.** The
  node's caps are byte counts, so `'描'.repeat(128)` measured 128 locally and
  **384 bytes** at the node: local validation passed and the node then rejected
  it. That undercut the stated purpose of validating before signing, for exactly
  the CJK, Cyrillic and emoji authors the "this is not an ASCII allowlist" rule
  exists to protect. `validateBotDescriptor` now measures UTF-8 bytes and also
  mirrors the node's control- and bidi-codepoint rejection (which it previously
  did not check at all), while still permitting `U+200C` ZWNJ and `U+200D` ZWJ.
- `parseCommand`'s handle capture now excludes `@`, so `/a@@b` and `/a@b@c` fail
  to parse instead of yielding a handle containing `@`.

### Changed

- **`BotCommand.description`, `args_hint`, `BotDescriptor.handle` and
  `bot_handle` are now documented as UNTRUSTED — render as plain text, never as
  HTML or markdown.** The previous wording ("only control and bidirectional
  codepoints are rejected") read as an implicit safety claim. The node's filter
  blocks *invisible and text-reordering* codepoints; it does not strip `<`, `>`,
  `&`, quotes or markdown, so `<img src=x onerror=…>` passes validation cleanly
  and then lands in a list users are about to click. The SDK itself has no such
  sink, but this package has external consumers who read these doc comments.
- `BotDescriptor.handle` now documents that `null` and `undefined` both mean
  UNCHANGED — unlike `commands`, there is no way to clear only the handle
  (the node has no clear branch for it). Use `clearBotIdentity()`.

## [0.57.0] - 2026-09-11

### Added

- **Bot self-declaration and the `/`-command picker's client API**
  (protocol §3.11, L2 spec §4.1/§4.3). Requires l2-node 0.127.0.
  - `ProfileUpdateData.bot` carries a `BotDescriptor { is_bot, handle,
    commands }`. **Omitting it means UNCHANGED, never "clear"** — so an
    ordinary display-name edit cannot wipe a bot's command list. Clear
    explicitly with `clearBotIdentity()`. Likewise `commands: undefined` leaves
    the stored list alone while `commands: []` clears it; these are different
    requests and the SDK does not collapse them.
  - `client.setBotCommands({ handle?, commands })` and
    `client.clearBotIdentity()`. Caps are validated locally **before signing**
    (`validateBotDescriptor`, also exported), so a bad descriptor throws a
    useful error instead of coming back as an opaque node rejection.
  - `client.getChannelBots(channelId)` → `ChannelBotsResponse`. Check
    `scan_capped` and `result_capped`: the node bounds both the member scan and
    the response, and a capped list is not the whole picture.
  - `parseCommand(message, myAddress, myHandle?)` — the bot author's half of the
    contract. Handles `/name` and `/name@handle`, splits arguments, and answers
    "is this for me".
  - `UserSearchHit` gains `is_bot` and `bot_handle`, so the `@`-mention popover
    can render the Bot badge. That response is an explicit field list on the
    node, not a passthrough.
  - New WS event `bot_commands_changed` on the `WsEvent` union.
  - `BOT_LIMITS` exports the node's caps for consumers that want to validate or
    display them.

### Notes for bot authors

- **Call `setBotCommands()` unconditionally on every start, and do not track
  what you last published.** That local state desyncs from what a node actually
  holds — after a node wipe, on a fresh node, or on a dropped gossip message —
  and leaves your commands invisible because your bot believes it already
  advertised them. The node compares content and suppresses its broadcast when
  nothing changed, so republishing costs nothing.
- **`parseCommand` lowercases the command token only, never the arguments.**
  `/c KLV` yields `args: ["KLV"]`. Mobile keyboards autocapitalise the first
  character of an empty composer, so `/C KLV` must resolve to `c` — but
  lowercasing the whole message turns the ticker into `klv` and sends the bot
  looking up a different asset.
- **A bare `/foo` with no `@handle` and no mentions is `addressed: true` for
  EVERY bot in the channel** — none of them can tell it was meant for another.
  Fall through silently on a command you do not implement; replying "unknown
  command" makes a three-bot channel answer every typo three times.
- **Per-invoker rate limiting is your job.** Because a command is an ordinary
  chat message and indistinguishable from chat on the wire, a node cannot
  identify or throttle command traffic. That is also the right place for it —
  only your bot knows what a given command costs it to answer. Key a bucket on
  the wallet address, weight per command, and reply "slow down" at most once per
  user per cooldown, or your limiter becomes an amplifier using your own wallet.
- **A bot in a private channel can read everything in it.** Private channels are
  force-encrypted with a symmetric epoch key, so there is no key that opens one
  message and not the rest. Clients disclose this at invite time.

### Security

- **`vitest` 3 → 5**, clearing two moderate advisories in `@vitest/mocker`.
  **Dev/test tooling only — not shipped code**; `dist/` is unaffected. Verified
  rather than assumed: all 153 tests pass on vitest 5 and both the CJS/ESM and
  DTS builds succeed, and `npm audit` now reports 0 vulnerabilities.

### Deferred

- **SDK-level node failover on HTTP 429** (retry the byte-identical signed
  envelope against another node from `getActiveNodes`, then return after a
  cooldown) is specified but **not implemented here**. It benefits every client
  rather than just bots, does not block the command picker, and is cleaner as
  its own release — tracked separately rather than bundled into this one.

## [0.56.0] - 2026-09-05

### Security

- **`OgmaraClient` never told `fetch()` to bypass the HTTP cache, so a GET
  response could be served to the WRONG authenticated identity.** The
  browser/webview's default HTTP cache keys a GET response by URL alone,
  blind to the signed `X-Ogmara-Auth`/`X-Ogmara-Address` headers that
  determine which wallet a response is actually scoped to. On a client that
  holds multiple wallets and switches between them in one session (desktop's
  multi-account vault v3), a request to the exact same path under a NEW
  identity (most commonly `GET /api/v1/channels?page=1&limit=50`, fetched
  right after an account switch) could be silently satisfied from the
  cache with the PREVIOUS identity's real response — including private
  channels the new identity was never a member of — with no network round
  trip and no re-validation against the new auth headers.
  Found via a live diagnostic trace on desktop: a brand-new wallet's very
  first-ever channel-list request came back in ~7ms (impossible for a real
  round trip to the actual remote test node) with content that exactly
  matched a DIFFERENT wallet's real channel list, including two private
  channels that wallet was a genuine member of. This was the actual root
  cause of a cross-account leak that survived five independent rounds of
  correct account-switch/identity fixes on the desktop client (1.76.0-1.76.2)
  — all of them addressed real bugs in JS-level state management, but none
  of them could have fixed this, because the leak happens beneath the JS
  layer, at the HTTP cache.
  Fixed by adding `cache: 'no-store'` to all 11 `fetch()` call sites in
  `client.ts` — the GET wrappers (`get()`/`getAuthenticated()`/
  `getAbsolute()`) that are actually exploitable via browser GET caching,
  and the POST/PUT/DELETE write wrappers for full defense-in-depth even
  though non-GET methods aren't cached by browsers by default.
  `cache: 'no-store'` (not `no-cache`) is required: `no-cache` still permits
  a stored response body to be reused on a `304 Not Modified` conditional
  revalidation, and nothing about this server's ETag/Last-Modified logic (if
  any) varies by caller identity, so `no-cache` would not have closed this.
  Added `client.cache.test.ts`, a regression test asserting every `fetch()`
  call this client makes carries `cache: 'no-store'`.
  Every client built on this SDK (desktop, web, mobile) inherited this bug —
  update as soon as this version is available.

## [0.55.0] - 2026-09-02

Read the user registration fee before registering. Smart-contract 0.10.0
charges a governance-controlled fee and routes a share of it to the node the
user registered through; this release exposes both.

### Added

- `client.registrationInfo()` — `GET /api/v1/registration/info` (l2-node
  0.126.0+): the live fee, the node/treasury split, and the operator address
  to credit. **Read this before building a `register` transaction** — the fee
  is governance-controlled and changes with no client release. Older nodes
  404; treat that as "fee unknown", never as "free".
- `RegistrationInfo` type. Field types are deliberately asymmetric and are the
  easy thing to get wrong: `registration_fee` is a decimal **string** of raw
  KLV units (parse with `BigInt`, never `Number`), `node_fee_share_bps` is a
  **number**, and every fee field is **`null`** when the node has no contract
  configured — which means the fee is UNKNOWN, not zero.
- On-chain accessors in `sc_queries`: `getRegistrationFee`,
  `getNodeFeeShareBps`, `getNodeEarnings(address)`,
  `getTotalUnclaimedNodeEarnings`.
- `decodeBigUintBe` in `sc_discovery` — decodes a `BigUint` return value as a
  `bigint`.

### Notes

- **The three balance accessors return `bigint`, not `number`.** They carry
  raw KLV amounts and accruing balances with no on-chain upper bound, so a
  `number` would silently lose precision past 2^53. A regression test pins
  this by round-tripping a value that `Number` cannot represent.
  `getNodeFeeShareBps` stays a `number`: it is a `u32` capped at 8000.
- `getNodeEarnings` verifies the bech32 checksum client-side, so a mistyped
  address throws instead of returning a plausible-looking zero balance.
- A contract older than 0.10.0 has none of these views; that surfaces as a
  `require` failure and returns `0n` / `0`, which is the correct reading for
  such a contract (registration was free).
- **Clients must pin `contract_address` from their own configuration.**
  `registrationInfo()` reports the node's, for cross-checking only — a
  malicious operator could otherwise serve their own and redirect the fee.

## [0.54.0] - 2026-09-01

### Added

- `SettingsSyncData.updated_at` / `KeyVaultSyncData.updated_at` (optional, ms
  epoch). Threaded into the `SettingsSync` (0x33) / `KeyVaultSync` (0x38)
  payloads as a **cleartext** field. l2-node 0.125.0 gossips both per-wallet
  blobs across the mesh and uses this as its last-writer-wins ordering key, so a
  device on a different node than the writer sees the same settings and a fresh
  device restores its key vault from any node. Pass the max `updatedAt` across
  your synced objects (`channelOrg` / `hiddenDms` / `topicGroups`); if omitted,
  the builder defaults it to `Date.now()` and the node falls back to the signed
  envelope timestamp. Setting it explicitly is what makes re-uploading an older
  copy to seed a fresh node safe — it can't roll back newer content elsewhere.

## [0.53.0] - 2026-09-01

### Added

- **`client.getHotTopics(options?)`** (needs l2-node 0.124.0+). Returns the
  network's trending news hashtags over a rolling 24h window with usage counts:
  `{ scope: 'network' | 'local', topics: [{ hashtag, count }] }`, sorted by
  count descending. `count` is a network-wide distinct-post estimate folded
  from peer node digests. On a node too old to expose the endpoint (404) it
  degrades to `{ scope: 'local', topics: [] }` (warns once) instead of
  throwing, so a feed can call it against any node and hide the section when it
  comes back empty. `HotTopic`, `HotTopicsResponse`, `HotTopicsOptions` types
  exported.
- **`normalizeHashtag(raw)`** — the canonical tag form, byte-for-byte identical
  to the L2 node's `normalize_tag` (trim → lowercase → strip a leading `#` →
  `^[a-z0-9-]{1,64}$`, or `null`). Run every tag through this before a
  follow/filter or a followed-topics setting — a client that normalizes
  differently from the node silently matches nothing.
- **`listNews({ tags })`** — OR-set hashtag filter (needs l2-node 0.124.0+):
  posts carrying ANY of the tags, counted once. Each is normalized + deduped
  client-side and the list is capped at 50; `tags` wins over `tag` if both are
  given.
- `WsEvent` gains `{ type: 'settings_changed' }` — the payload-free nudge a node
  sends to a wallet's other sessions when its settings blob is rewritten
  (l2-node 0.124.0+). Re-fetch `getSettings()` and re-apply on receipt.

### Changed

- `listNews({ tag })` now normalizes the tag with `normalizeHashtag` before
  sending, so `listNews({ tag: 'Klever' })` matches indexed `klever`. A tag
  with no canonical form is dropped from the request rather than sent verbatim.
- `extractHashtags` runs every match through `normalizeHashtag`: a `#hello_world`
  is no longer surfaced (the node's canonical charset is `[a-z0-9-]`, so an
  underscore tag would never be indexed anyway). Hyphens are now recognised in
  the match.

## [0.52.0] - 2026-09-01

### Added

- **Cursor pagination for the news feeds** (needs l2-node 0.123.0+). `listNews`
  now also accepts a `NewsFeedOptions` object as its first argument:
  `listNews({ before })` returns the page of posts strictly older than that hex
  `msg_id`, `listNews({ after })` the page strictly newer (`after` wins if both
  are given). `getFeed` gains the same `before` / `after` hex-`msg_id` cursors.
  Both responses now carry an optional `has_more` boolean. This is the SDK half
  of the client News Feed rework (infinite scroll through history +
  resume-at-last-position).
- `NewsFeedOptions` type exported.

### Changed

- `listNews(page, limit, tag)` positional form still works unchanged. `getFeed`'s
  `before` option is now typed `string | number`; a numeric value is still
  accepted for source compatibility but no longer paginates (l2-node < 0.123.0
  ignored it too, and 0.123.0 treats a non-`msg_id` cursor as "newest page").

## [0.51.0] - 2026-08-29

Closes the 3 remaining gaps from a dedicated newsbot-driven audit session
(the 4th, `repost_count`/`comment_count`, already shipped in 0.50.0).

### Security

- **`addressToPubkey` now verifies the BIP-173 bech32 checksum and enforces
  a 32-byte result**, instead of decoding bech32 characters positionally with
  no validation. Previously, a single mistyped character in the data portion
  of an address silently produced a *different, still-32-byte "valid-looking"
  public key* instead of throwing — a caller passing an operator-typed
  address (e.g. an admin-wallets config list) could accept a typo'd address
  as if it were a different, valid one. `sc_queries.ts`'s `getUserRegisteredAt`
  had a local re-check for the length half of this; it's now redundant and
  removed, since the root cause is fixed at the source.
  - **This is a breaking behavior change by semver**: a malformed address
    that previously decoded (wrongly) now throws. Audited every call site in
    this package (all three previously trusted their input; none change
    behavior for well-formed addresses) — no other repo depends on this
    export.

### Fixed

- **`Envelope.payload` and `Envelope.signature` were mistyped as base64
  `string`; both are raw byte arrays** (`number[]`) on every REST and WS read
  path. Verified against `l2-node/src/messages/envelope.rs`
  (`pub payload: Vec<u8>`, `pub signature: Vec<u8>`) and `envelope_to_json`
  (`l2-node/src/api/routes.rs`), which converts only `msg_id` to hex — neither
  `payload` nor `signature` is ever base64-encoded. Every client already
  worked around the wrong `payload` type independently (web/desktop's
  `decodePayload(number[] | Uint8Array)`, mobile's `decodeChatMessage(payload:
  unknown)`), which is strong evidence this was a real bug, not a
  misunderstanding.
  - Fixing the type surfaced a live bug it was masking: `web`/`desktop`'s
    `ComposeView.tsx` called `atob(post.payload)` when loading a post for
    edit, assuming `payload` really was base64 — since it's actually a
    `number[]`, this either threw (silently swallowed) or decoded garbage,
    so **editing an existing post never restored its tags or attachments**.
    Fixed alongside this release (see `web`/`desktop` CHANGELOGs).
  - `mobile`'s `envelopeNormalizer.ts` independently hex-encoded `signature`
    locally, believing (per its own comment) that "the SDK's Envelope type
    expects hex strings for msg_id and signature" — true of the old, wrong
    type, not of the wire. Nothing reads `.signature` off a received envelope
    anywhere in the app, so this was inert, but removed for the same reason.

### Added

- **A response-size ceiling on every `OgmaraClient` HTTP read.** The fetch
  layer had a request *timeout* (`AbortController`, ~30s) but no cap on
  response *body size* — `resp.json()`/`resp.text()` were called directly, so
  a slow drip within the timeout window, or a fast response on localhost/LAN,
  could buffer an arbitrarily large body in memory before any caller code
  ever got control back. New `boundedText`/`boundedJson` helpers (100 MB
  cap): reject immediately on an over-cap `Content-Length`, and where the
  runtime exposes a streaming `Response.body` (browser, Tauri — not
  guaranteed in React Native), abort mid-stream as soon as the cap is
  crossed, so a chunked response with no (or an understated) `Content-Length`
  is still bounded. Falls back to a single bounded read plus a post-hoc
  length check where streaming isn't available. Applies to every endpoint,
  not just the large-list ones (`getUserPosts` etc.) originally flagged.

## [0.50.0] - 2026-08-28

### Added

- `Envelope` now declares the node's `NewsRepost`/`NewsComment` enrichment
  fields, closing a gap flagged in an earlier newsbot session: consumers had
  to cast through `unknown` to read data that already existed on the wire.
  - `repost_count?: number`, `comment_count?: number` — populated by
    `list_news`, `get_user_posts`, and `get_news_post`.
  - `parent_post_id?`, `parent_author?`, `parent_title?` — `NewsComment`
    "parent context" preview (`list_news` only).
  - `original_id?`, `original_available?`, `original_author?`,
    `original_title?`, `original_content?`, `original_deleted?`,
    `original_attachment?`, `repost_comment?` — `NewsRepost` preview of the
    reposted post, added alongside the l2-node 0.122.1 fix for reposts
    rendering as empty cards.

  Purely additive — every field is optional, no existing field changed.

## [0.49.0] - 2026-08-26

### Added

- **npm publishing.** The package is now distributable — previously it could
  only be consumed via a `file:` link from a sibling checkout.
  - `prepare` script, so `npm install github:Ogmara/sdk-js#v0.49.0` builds on
    install. Without it the package was **broken for every external consumer**:
    `files` ships only `dist`, `dist/` is gitignored, and `prepublishOnly` does
    not run for git dependencies — so a git install resolved to a package with
    no build output and every import failed.
  - `publishConfig.access = public` — scoped packages default to restricted and
    the publish would otherwise fail.
  - `LICENSE` and `README.md` added to `files` so they ship in the tarball.
- **`exports` map** with `types`/`import`/`require` conditions, plus
  `./package.json`. Fixes type and module resolution for consumers on
  `moduleResolution: node16`/`bundler`. Deep imports into `dist/` are no longer
  possible; nothing imported them (verified across `web`, `desktop`, `mobile`,
  all of which use the bare specifier only).
- **`engines.node = ">=20"`** — advisory floor for consumers.
- **LICENSE file (MIT).** `package.json` declared `"license": "MIT"` but no
  licence text existed in the repo, so the published package would have shipped
  a bare SPDX string with no terms.
- **CI workflow** (`.github/workflows/ci.yml`) — typecheck, tests, widget build
  and `npm audit` on push and PR. The repo previously had no CI at all.
- **Release workflow** (`.github/workflows/release.yml`) — publishes on a `v*`
  tag using npm **trusted publishing** (OIDC), so no long-lived `NPM_TOKEN`
  secret is stored in the repo, and releases carry build provenance linking the
  tarball to its source commit. Includes a guard that fails the run when the tag
  disagrees with `package.json` (npm publishes are immutable, so a mismatched
  tag would permanently burn a version number).

### Changed

- Version bumped to 0.49.0. No API or wire-format changes — this release is
  packaging and distribution only.

## [0.48.0] - 2026-08-25

### Added

- **`isNewsEnvelope(envelope)` and `NEWS_MSG_TYPES`** — shared detection of
  global-news envelopes, used by web, desktop and mobile to drive live feed
  updates (l2-node 0.119.0 starts broadcasting news over the WebSocket).

  This exists as one helper rather than three per-client checks because
  `msg_type` reaches clients in two different shapes: the signed wire envelope
  carries the numeric discriminant, while the node's enriched read/WS JSON
  serializes the Rust enum by variant NAME. So the same logical field arrives as
  `0x20` in one place and `"NewsPost"` in another. `Envelope` types it as
  `number`, which is only half true — comparing against a number alone silently
  never matches a WS frame, and the failure mode is a live update that simply
  never fires. `isNewsEnvelope` accepts both forms and rejects malformed input
  without throwing.

  `NEWS_MSG_TYPES` is derived from `MessageType`, so a new news type cannot be
  forgotten here.

## [0.47.0] - 2026-08-20

Surfaces the ogmara-contract 0.5.0–0.7.0 view surface (hybrid-quorum
follow-up) for SDK consumers who query the chain directly.

### Added

- `getActiveNodeCount(network, opts?)` — number of registered nodes that
  are NOT paused (SC 0.5.0+ `getActiveNodeCount`). The real denominator
  behind the on-chain hybrid-quorum escalation threshold; a paused node
  doesn't count. Exported from `sc_discovery.ts` alongside the existing
  node-bootstrap functions.
- New `sc_queries.ts` module — general-purpose on-chain reads distinct
  from `sc_discovery.ts`'s node-bootstrap scope:
  - `getUserRegisteredAt(network, klvAddress, opts?)` — a user's
    registration timestamp, or `0` if unregistered. Validates the decoded
    address is exactly 32 bytes before calling the chain — `addressToPubkey`
    (`encryption.ts`) decodes bech32 characters but doesn't itself verify
    the checksum or enforce a 32-byte result, so a malformed-but-valid-charset
    address would otherwise silently send the wrong number of bytes on-chain
    and come back ambiguously as "not registered."
  - `getChannelInfo(network, channelId, opts?)` — a channel's on-chain
    type + creation timestamp, or `null` if it doesn't exist.
  - `getEscalatedCanonical(network, blockHeight, opts?)` — raw read of a
    contested anchor height's MATERIALIZED resolution (SC 0.7.0), or
    `null` if not yet finalized. Distinct from a general
    `getCanonicalAnchor` read (not exposed here): for an escalated
    height, that view can return the §2.9 tiebreak's PROVISIONAL preview
    well before the 24h grace window closes, and that preview can still
    be overridden by real escalated-quorum agreement on a different
    root. This function never computes or returns the preview, and
    validates the decoded payload is genuinely 64 hex characters (not
    just 64 bytes) before returning it.
  - `channelId` and `blockHeight` are validated as non-negative integers
    before any network call (a negative/fractional/NaN value would
    otherwise silently encode to malformed hex and surface only as an
    opaque RPC failure).
  
  These are on-chain source-of-truth reads, not the primary data path
  for most apps — a client talking to an Ogmara L2 node should keep
  using the node's own REST API for channel/user data (faster, no
  Klever RPC round-trip). Use these for verification/reconciliation
  tooling or SDK consumers with no L2 node to talk to.
- `sc_discovery.ts` now exports its internal `vmQuery` RPC helper and
  encoding utilities (`u64MinimalHex`, `decodeU64Be`, `bytesToHex`,
  `bytesToUtf8`, `ScRequireError`) so `sc_queries.ts` shares a single
  request/response implementation instead of duplicating it.
- 18 new tests (105 total, all passing) covering the new query functions,
  `getActiveNodeCount`, the malformed-address guard, integer-argument
  validation, and hex-charset validation.

## [0.46.0] - 2026-08-18

### Added

- **`buildDmSyncAuthClaim` + automatic `WalletSigner` attachment** (l2-node
  final pre-mainnet audit W5). l2-node 0.94.0 now requires a wallet-signed
  authorization claim before it will backfill a wallet's missed DMs to a
  requesting node — closing a gap where any freshly-generated node identity
  could pull any wallet's entire DM history. `WalletSigner.signRequest` now
  transparently signs (and caches, per target node) this claim and attaches
  it as two new optional auth headers whenever the signer holds the wallet
  key directly. Delegated-device signers (`walletAddress` set) omit it —
  v1 is wallet-direct only, no application code needs to change either way.
  The cache re-signs after 4 minutes (server freshness window is 5) rather
  than caching indefinitely — an early review pass caught that an
  unbounded cache would silently and permanently break backfill for any
  long-lived signer once its one claim aged past the server's window.

## [0.45.0] - 2026-08-17

### Added

- **`buildChannelUnmute` + `OgmaraClient.unmuteUser()`** (l2-node final
  pre-mainnet audit W30). First SDK-level way to reverse a `ChannelMute` —
  `Storage::remove_channel_mute` on the node existed but had zero callers
  before l2-node 0.93.0, so a permanent mute (`durationSecs: 0`) was
  previously irrevocable from any client. Mirrors `buildUnban`/`unbanUser`:
  minimal payload (`channelId`/`targetUser`, no reason/duration), `DELETE
  /api/v1/channels/:channelId/mute/:address`.

### Changed

- **`OgmaraClient.muteUser()` now posts to the dedicated
  `/api/v1/channels/:channelId/mute/:address` endpoint** instead of the
  generic `/api/v1/messages` (l2-node 0.93.0+). Not a correctness fix on
  its own — the node's generic path already gossips a `ChannelMute` once
  it has a bridge-topic mapping, which l2-node 0.93.0 also added — this is
  purely parity with `banUser`/`unbanUser`'s endpoint shape.

## [0.44.0] - 2026-08-17

### Added

- **`buildDeletionRequest` + `OgmaraClient.deleteMessageRequest()` /
  `deleteAllContentRequest()`** (l2-node final pre-mainnet audit W23,
  right-to-erasure, spec 08-compliance §3.5). First SDK-level way to build
  a `DeletionRequest` (0x50) envelope — previously no client had any path to
  construct one. `deleteType` must be the Rust variant NAME string
  (`'SingleMessage'` / `'AllUserContent'`), not a number — rmp-serde's
  decoder accepts a plain integer too, but as the 0-based declaration-order
  index, which does NOT match `DeletionType`'s explicit discriminants;
  sending the wrong encoding would silently delete the wrong thing. Verified
  against the node's actual decoder (new test in `dm.test.ts`, cross-checked
  against a matching l2-node regression test).

### Security

- **Report/CounterVote now propagate network-wide** (l2-node 0.85.0, W22)
  — no SDK change needed, `reportMessage()`/`counterVote()` already built
  correct envelopes; the node just wasn't gossiping them.

## [0.43.0] - 2026-08-17

### Security

- **DeviceRevocation never propagated (l2-node final pre-mainnet audit C3).**
  `OgmaraClient.revokeDevice()` submitted a bare `DELETE
  /api/v1/devices/{addr}` REST call — no signed envelope, so the target
  node's revocation never gossiped to any other node. Fixed: it now builds
  and signs a `DeviceRevocation` envelope (new `buildDeviceRevocation` in
  `envelope.ts`) and submits it via `POST /api/v1/messages` — the node
  (l2-node 0.84.0) now gossips this network-wide, matching the free/
  gossiped `DeviceDelegation` registration flow. `revokeDevice`'s external
  signature/return type is unchanged (`RevokeDeviceResponse { ok,
  device_address }`), so this is a drop-in fix — no caller changes needed.
  Removed the now-unused `deleteAuthenticated` private helper.

## [0.42.0] - 2026-08-17

### Security

- **Cross-network envelope replay (l2-node final pre-mainnet audit C1) —
  coordinated wire-format cutover.** `WalletSigner.computeMsgId` /
  `signEnvelope` now fold the target Klever `network` ("testnet"/"mainnet")
  into the msg_id and signing preimage, matching l2-node 0.83.0's
  `PROTOCOL_VERSION` 1 → 2 hard cutover. `WalletSigner.network` is resolved
  lazily via a new `networkProvider` callback that `OgmaraClient.withSigner`
  wires to the client's cached `/health` binding — no caller-visible change
  for anyone going through `OgmaraClient`. `computeMsgId`/`signEnvelope` are
  now `async` (they may need to fetch `/health` on first use) and throw if
  called with no network resolvable (fail closed rather than sign an
  unbound, cross-network-replayable envelope). `buildEnvelope` now stamps
  `PROTOCOL_VERSION` (2, exported from `types.ts`) instead of a hardcoded
  `1`. `buildDeviceEncBinding`/`buildDeviceEncRevoke` (`encryption.ts`) gain
  a new **required** `network` parameter — these build wallet-authored
  envelopes outside the `OgmaraClient`/`WalletSigner` path, so callers must
  supply it explicitly (e.g. from the client's `/health` binding). New
  `OgmaraClient.getNetwork()` exposes that cached binding for exactly this.
- **Breaking:** this is a hard wire-format cutover paired with l2-node
  0.83.0 — envelopes built by this version are rejected by any l2-node
  older than 0.83.0, and vice versa. Ships together with matching bumps in
  `sdk-rust`, `web`, `desktop`, and `mobile`.
- **Same finding, second signing scheme (post-fix internal audit).** The
  envelope fix above doesn't cover `DeviceDelegation`/`DeviceEncBinding`/
  `DeviceEncRevoke` — these sign a fixed **claim string**, never a msg_id,
  so folding `network` into `computeMsgId` gave them no real protection
  (msg_id is a public hash, not a MAC — an attacker can recompute it for a
  different network and the claim signature still verifies unchanged).
  Fixed by folding `network` into `buildDeviceClaim` (`auth.ts`,
  `OgmaraClient.registerDevice` also updated to match) and
  `encBindClaim`/`encRevokeClaim` (`encryption.ts`) — both now take a
  required `network` parameter.

### Fixed

- `npm audit`: bumped a transitive `nanoid` (via `tsup` → `postcss`,
  build-tooling only, not shipped) past a high-severity infinite-loop
  advisory (GHSA-2v37-7h3g-55p8) via `npm audit fix`.

## [0.41.0] - 2026-07-27

### Added

- **`channel_deleted` added to the `WsEvent` union** (l2-node 0.82.0). Sent to every former
  member when a channel is deleted, so clients can drop it from their local joined-channels list
  and bounce out of its view. See l2-node 0.82.0 changelog for the full node-side context.

## [0.40.1] - 2026-07-26

### Fixed

- **P3 key-vault backup was completely broken** — every `buildKeyVaultSync` threw
  `Unknown message type: 56` and no vault was ever published (so cross-device key
  recovery could never work and `GET /api/v1/key-vault` always 404'd). Root cause: the
  hand-maintained `MSG_TYPE_NAME` map in `envelope.ts` (numeric `msg_type` → Rust variant
  NAME, required because rmp-serde decodes C-like enums by name) was never updated with
  `KeyVaultSync` (0x38) when P3 shipped. The node accepted the type all along; the SDK
  threw before sending.

### Changed

- `MSG_TYPE_NAME` is now **derived** from the `MessageType` enum
  (`Object.fromEntries(Object.entries(MessageType)…)`) in `types.ts` and is the single
  source of truth for both `envelope.ts` and `encryption.ts`. This eliminates the
  hand-maintained parallel map that silently drifted, so any future message type is
  covered automatically. No wire/behavior change for existing types.

### Security

- `npm audit fix`: bumped transitive `vite`/`postcss` (pulled in via the `vitest` dev
  dependency) to patched versions, clearing 2 high advisories (postcss source-map path
  traversal; vite `launch-editor`/`fs.deny` Windows issues). **Dev/test tooling only** —
  none of these ship in the built SDK; runtime deps are just `@msgpack/msgpack` and
  `@noble/*`. `npm audit` now reports 0 vulnerabilities.

## [0.40.0] - 2026-06-15

### Added

- **Encrypted media (P5 / D6 — protocol §8, spec 04 §9).** New `media` module:
  `encryptFile()` / `encryptThumbnail()` / `decryptMedia()` seal file bytes with a
  fresh per-file XChaCha20-Poly1305 key (`aad = "ogmara-media-v1"`, mirrored in
  sdk-rust) before they touch IPFS; `MediaDescriptor` carries the per-file key + real
  mime/filename **inside the message's already-encrypted content** (`content.media`),
  so there is no new key envelope and no per-file key delivery — members who can read
  the message recover every file key for free.
- `uploadMedia(file, filename, { encrypted: true })` sets the node's `encrypted`
  multipart flag so the opaque ciphertext bypasses the MIME allowlist (l2-node 0.80.0).
- `EncryptedDmParams.media` and `EncryptedChannelMessageParams.media` thread descriptors
  through `buildEncryptedDirectMessage` / `buildEncryptedChannelMessage`. On the wire,
  encrypted media is stripped to a non-identifying `Attachment`
  (`{ cid, size_bytes, mime_type: "application/octet-stream" }`, no filename) for the
  node's `MAX_ATTACHMENTS`/retention bookkeeping (spec 04 §9.3) — the real list comes
  from the decrypted content. Used for both private and public encrypted channels.
- Tests: file/thumbnail round-trip, wrong-key auth failure, descriptor wire round-trip,
  filename/mime non-leak, in-content sealing, and a fixed cross-impl KAT for sdk-rust.

### Changed

- `DmPlaintext` gains an optional `media[]`; `encryptDmContent`/`decryptDmContent`
  serialize it inside the sealed blob (back-compatible — absent ⇒ `null`).

## [0.39.0] - 2026-06-15

### Fixed

- **PoW challenge pile-up → 503 "too many pending challenges".** When several
  authenticated writes fire close together (e.g. encrypted-channel key publishes +
  device binding + mark-read + a send) on a slow runtime (React Native / Hermes), each
  one independently requested and solved its own proof-of-work challenge, so the node
  saw many pending challenges and rejected with 503. The client now (a) deduplicates the
  solve via a shared in-flight promise (`ensurePowSolved`), and (b) makes concurrent
  writes wait for an in-flight solve before sending, so a burst collapses to ONE
  challenge/solve. No behavior change once the wallet is verified (writes run fully in
  parallel). Touches `postEnvelope`/`putEnvelope`/`deleteEnvelope` + the other auth paths.

## [0.38.0] - 2026-06-14

### Added

- **Encrypted public channels (P4 / protocol §8.1).** `Channel.encryption_enabled?` +
  `Channel.history_visibility?` read fields, and `ChannelCreateData.encryptionEnabled` /
  `historyVisibility` carried in the `ChannelCreate` payload (null → node applies type-based
  defaults; Private is always encrypted). Clients use `encryption_enabled` as the
  authoritative encrypt-on-send / decrypt-on-render signal for a channel — the existing
  `buildEncryptedChannelMessage` / channel-key machinery (P2) is channel-type-agnostic and
  reused as-is for public channels (permissionless: any member may seed/cover the epoch key).
  Requires l2-node 0.79.0+.
- `buildEncryptedChannelMessage` now carries `attachments` (plaintext IPFS CID metadata) so
  encrypted channels can still post images/files — only the text is encrypted (P4); per-file
  media encryption remains P5 (D6).

## [0.37.0] - 2026-06-14

### Added

- **E2E key-recovery vault (P3 / protocol §2.5).** New `keyVault` module + `KeyVaultSync`
  (`0x38`) carrier let clients persist and restore their symmetric content keys
  (DM `conv_key`s and channel epoch `channel_key`s) so a fresh install / new device can
  read full message history.
  - `deriveVaultBackupKey(sig)` — HKDF-SHA256 over `normalizeWalletSig(signMessage(
    "ogmara-keyvault-v1"))`, identical across Klever Extension / K5 / local signer, so the
    backup key reproduces on any device **without exposing the wallet private key**.
  - `sealKeyVault(bk, keyring)` / `openKeyVault(bk, data)` — XChaCha20-Poly1305 (24-byte
    nonce) seal/open of `msgpack({conv, chan})` with a fixed AAD; `openKeyVault` accepts the
    raw GET response (number[] arrays) and drops any value that isn't a 32-byte key.
  - `VaultKeyring`, `emptyKeyring()`, `VAULT_SIGN_CLAIM`, `VAULT_FORMAT_VERSION` exported.
  - `OgmaraClient.syncKeyVault(data)` (publish via `0x38`) and `getKeyVault()` (GET
    `/api/v1/key-vault`, returns `null` when absent). `KeyVaultSyncData` / `KeyVaultResponse`
    types + `buildKeyVaultSync` envelope builder. Requires l2-node 0.78.0+.

## [0.36.0] - 2026-06-14

### Added

- **`Channel.key_epoch_floor?: number`** and a `key_epoch_floor?` field on the
  `channel_members_changed` WS event (P2d private-channel key rotation). The node raises
  this floor on member removal; clients re-key to ≥ it and refuse to encrypt under a
  below-floor epoch. Requires l2-node 0.77.0.

## [0.35.0] - 2026-06-14

### Added

- **`buildChannelDelete(signer, channelId)`** + `MessageType.ChannelDelete` (0x1c) —
  builds a signed `ChannelDelete` envelope.

### Changed

- **`Client.deleteChannel(channelId)`** now sends the signed `ChannelDelete` message
  (POST /api/v1/messages) instead of the local-only `DELETE /api/v1/channels/:id`.
  The node gossips + reconcile-indexes it so the deletion propagates to every node
  that discovered the channel — fixing channels resurrecting on other nodes after a
  delete. Return shape (`{ ok: true }`) is unchanged. Requires l2-node 0.76.0.

## [0.34.0] - 2026-06-14

### Added

- **`channel_members_changed` WebSocket event** added to the `WsEvent` union:
  `{type:"channel_members_changed", channel_id:number, action:string, member:string}`.
  Emitted by the node (l2-node 0.75.0) to a private channel's members on
  join/leave/kick/ban so clients can drive reliable E2E key delivery (wrap the channel
  key to a new joiner) and react to removals. `action` is `join`|`leave`|`kick`|`ban`;
  `member` is a wallet address. `channel_id` is numeric (consistent with the channel
  `message` event).

## [0.33.0] - 2026-06-14

### Added

- **`Client.federateChannel(channelId, hostUrl)`** — POST `/api/v1/channels/{id}/federate`
  (authenticated): asks the caller's home node to replicate a private channel hosted
  on `hostUrl` (subscribe + record membership) so its encrypted messages/keys flow to
  the home node live, without switching nodes (private-channel federation F1; pairs
  with l2-node 0.74.x).

## [0.32.0] - 2026-06-14
## [0.32.0] - 2026-06-14

P2b — SDK surface for end-to-end-encrypted PRIVATE channels (OECK).

### Added

- **`computeChannelScope(channelId)`** — `keccak256("ogmara-channel-scope-v1" ||
  channel_id_be8)`, the deterministic 32-byte channel key scope (mirrors the Rust
  `compute_channel_scope`, cross-impl KAT). Domain-separated from DM scopes.
- **`buildEncryptedChannelMessage`** (dm.ts) — builds an encrypted `ChatMessage`
  (0x04) for a private channel: only the TEXT is sealed under the channel epoch key
  (`aad = channel_scope || epoch`, same scheme as a DM body) and carried in
  `enc_content`/`enc_nonce`/`key_epoch`; `content` is empty. `mentions`/`reply_to`/
  `content_rating` stay PLAINTEXT (spec §3.3) so the node keeps doing notifications,
  threading, and filtering. New `EncryptedChannelMessageParams` type. Round-trip +
  channel-scope KAT tests.
- **`Client.sendMessageEnvelope(envelope)`** — POST a pre-built (e.g. encrypted)
  message envelope to `/api/v1/messages`.

## [0.31.1] - 2026-06-14
## [0.31.1] - 2026-06-14

### Fixed

- **`buildEncryptedDmEdit` now includes `recipient` in the payload.** The node
  needs it to route a DM edit to the recipient's gossip topic (l2-node 0.71.0); it
  is an unused field for `EditPayload` decoding otherwise. Without it, edits never
  reached the recipient cross-node.

## [0.31.0] - 2026-06-14

### Added

- **`buildEncryptedDmEdit`** (dm.ts) — builds a signed, E2E-encrypted
  `DirectMessageEdit` (0x06). The new content is sealed under the conversation's
  `conv_key` exactly like a DM body (`aad = conversation_id || epoch`) and carried
  in `enc_content`/`enc_nonce`/`key_epoch`; the plaintext `content` String is sent
  empty so the node never sees the edited text. Requires `key_epoch ≥ 1`. New
  `EncryptedDmEditParams` type; both exported from the package root. Round-trip
  unit test added.

### Deprecated

- **`buildDmEdit` (envelope.ts) and `Client.editDm`** — these send a plaintext DM
  edit, which l2-node 0.70.0+ rejects (DM edits must be E2E-encrypted). Use
  `buildEncryptedDmEdit` with the conv_key and POST via `sendDm`.

## [0.30.0] - 2026-06-13

### Changed

- **`DEFAULT_NODE_URL` is now an empty string** — no hardcoded default node. Node
  discovery is dynamic (the connected node's `/network/nodes` derived from the SC
  `getActiveNodes` registry + libp2p gossip, plus a same-origin bootstrap list and
  user-added URLs). The old `node.ogmara.org` seed was decommissioned; consumers
  already treat empty as "unset" (`push.ts` fallback, node picker). Do NOT
  reintroduce a hardcoded host.

## [0.29.1] - 2026-06-13

### Security

- Cleared all `npm audit` findings (dev/build toolchain only — not shipped in the
  published package): pinned `esbuild >=0.28.1` via `overrides` (GHSA-gv7w-rqvm-qjhr,
  the affected range ends at 0.28.0) and bumped `vitest` to `^3.2.6`
  (GHSA-5xrq-8626-4rwp, Vitest UI server arbitrary file read/execute). `npm audit`
  now reports 0 vulnerabilities. No runtime/API change.

## [0.29.0] - 2026-06-12

### Changed

- `getKeyEnvelope(keyScope, deviceId, author?, epoch?)` — added the `author` param
  for per-sender DM keys (fetch a specific sender's key). Defaults to the caller's
  own wallet server-side. (Pairs with l2-node 0.65.0.)

## [0.28.0] - 2026-06-11

E2E encryption P1 — encrypted Direct Messages on top of the crypto core.

### Added

- **`dm` module** (protocol §8.2): `encryptDmContent` / `decryptDmContent`
  (XChaCha20-Poly1305 under a per-conversation `conv_key`, `aad = conversation_id ||
  epoch`; `reply_to` rides inside the ciphertext, not leaked to the node);
  `wrapConvKey` / `unwrapConvKey` (ECIES, salt = conversation_id); `randomConvKey`;
  `buildChannelKeyEnvelope` (0x61 per-device key delivery) and
  `buildEncryptedDirectMessage` (0x05 with encrypted content). `KeyScopeKind`.
- **Client methods**: `getKeyEnvelope(keyScope, deviceId, epoch?)` (per-device key
  retrieval), `publishKeyEnvelope(envelope)` (publish a 0x61 via the generic path).
- `MessageType.ChannelKeyEnvelope` (0x61); `KeyEnvelopeRecord` / `KeyEnvelopeResponse`.

### Changed

- The legacy plaintext `buildDirectMessage` now emits a **24-byte** nonce (matches
  the node's XChaCha20 wire format) and throws if no CSPRNG is present. It is
  **deprecated** — use `buildEncryptedDirectMessage`.

### Notes

- sdk-rust DM mirror is intentionally deferred (no Rust DM consumer yet). When
  added, the inner `{text, reply_to}` blob needs a cross-impl KAT — `@msgpack`
  encodes a `Uint8Array` as `bin` while `rmp_serde` encodes `[u8;32]` as a seq, so a
  present `reply_to` is not byte-identical across impls until reconciled.

## [0.27.0] - 2026-06-11

E2E encryption P1 — shared crypto core (matches sdk-rust `crypto.rs` byte-for-byte).

### Added

- **`crypto` module** — the symmetric content-encryption + key-wrapping core for
  E2E (protocol §8). Audited primitives wrapped behind Ogmara-native names:
  - `aeadEncrypt` / `aeadDecrypt` — XChaCha20-Poly1305 (24-byte nonce); `aad`
    binds ciphertext to its envelope.
  - `hkdfSha256` — HKDF-SHA256 (RFC 5869).
  - `x25519Dh` / `x25519Public` — X25519 DH; DH rejects all-zero (low-order) output.
  - `wrapKey` / `wrapKeyWith` / `unwrapKey` + `WrappedKey` — ECIES key wrap to a
    recipient device enc pubkey: `wk = HKDF(X25519(eph, R_pub), salt=context,
    info="ogmara-keywrap-v1")`, `wrapped = AEAD(wk, nonce, K, aad=ephPub)`.
  - Constants `KEY_LEN` (32), `AEAD_NONCE_LEN` (24), `AEAD_TAG_LEN` (16).
- **Cross-impl test vectors** asserted identically in sdk-rust: RFC 5869 HKDF
  case 1, draft-irtf-cfrg-xchacha-03 §A.3.1 AEAD KAT, and an Ogmara wrap KAT.
- `wrapKey` draws a fresh 24-byte CSPRNG nonce and **throws** if no CSPRNG is
  present — never the all-zero-nonce fallback (audit N1).

### Dependencies

- Added `@noble/ciphers ^2.1.1` (XChaCha20-Poly1305), matching mobile's range.
  Imported via the `.js` subpath (`@noble/ciphers/chacha.js`) its `exports` map
  requires. **Consumers must add it as a direct dependency** (web/desktop/mobile),
  same as `@noble/hashes` — a transitive-only `@noble` dep is not reliably present
  in a `file:`-linked consumer's node_modules.

## [0.26.3] - 2026-06-11

### Fixed

- **All authenticated calls failing with 401 "invalid signature" until reconnect
  (device-link bug).** `WalletSigner.fromPrivateKey` stored the caller's
  private-key `Uint8Array` *by reference*. Callers that zero their key buffer
  right after constructing a signer (e.g. the web's `deviceVaultGenerate`,
  best-effort key hygiene) thereby wiped the signer's key in place — it then
  signed with all-zeros while still advertising the real public key/`ogd1`
  address, so the node rejected every request as "invalid signature". A freshly
  generated device key stayed broken until reloaded from storage on the next
  session, which is why it only worked *after a disconnect+reconnect*. The
  signer now keeps a defensive copy (`privateKey.slice()`), immune to caller
  mutation. Added a regression test.

### Removed

- The temporary opt-in `[auth-debug]` diagnostic from 0.26.2 (no longer needed).

## [0.26.2] - 2026-06-11

### Added

- **Gated auth diagnostic** for the device-link 401 investigation. Disabled by
  default; enable in the browser console with `localStorage.ogmara_auth_debug = '1'`,
  then reproduce. `signRequest` self-verifies its own signature (Klever-hash →
  ed25519 verify against the signer's public key) and logs the authString,
  signing address, pubkey, nonce/timestamp, signature, and `selfVerify` result.
  Temporary — to be removed once the 401 is root-caused.

## [0.26.1] - 2026-06-09

### Fixed

- **WebSocket reconnect storm.** The reconnect backoff was reset on socket
  *open*, but a socket that opens then closes almost immediately (auth rejected,
  or — before l2-node 0.63.2 — a node whose gossip hadn't meshed) turned that
  into a tight ~1s reconnect loop that hammered the node. The backoff now resets
  only after the connection stays open ~3s (proven stable), so persistent
  failures back off properly. Also surfaces the previously-swallowed WS auth
  error (`[ogmara-ws] WS auth failed`) instead of silently looping.

## [0.26.0] - 2026-06-08

Correctness + transport hardening (audit 2026-06-07 fix-plan Batch 4).

### Security

- **`validateNodeUrl` SSRF hardening (B4.2).** Replaced the bypassable
  string-blocklist with structured checks on the WHATWG-canonicalized hostname
  (catches decimal/hex/octal IPv4, IPv4-mapped IPv6, CGNAT, etc., shared with
  the SC-discovery dial path), and now **requires https in web mode** (no
  plaintext downgrade). `allowPrivateHosts: true` (desktop/mobile) still permits
  LAN/loopback + http.
- **WebSocket TLS enforcement (B4.3 W2).** The WS client refuses cleartext
  `ws://` to a non-loopback host (the first frame is the auth credential) — use
  `wss://`. New `WsOptions.onError` surfaces the refusal. Loopback ws:// still
  allowed for dev.
- **WS robustness (B4.3 W1/W3).** Reconnects fully tear down the prior socket
  (no stale-handler / double-timer races); inbound frames over ~1 MiB are
  dropped before `JSON.parse`.

### Added

- `OgmaraClient.authHeaders(method, path)` was added in 0.25.0; `Envelope` now
  carries the node's enriched read fields (`channel_id`, `target_msg_id`,
  `emoji`, `remove`, `reactions`, `reaction_counts`, `deleted`, `edited`);
  `NetworkStats.network`, `Channel.logo_cid`, `ChannelDetailResponse.member_count`
  added (B4.1 — aligns the `.d.ts` with the node's output, clearing 30 web/
  desktop tsc errors).

### Changed

- `WalletSigner` `addModerator`'s `permissions` arg (via `OgmaraClient`) is now
  **optional**, defaulting to the full standard moderator set (B4.1 — fixes the
  2-arg call sites in web/desktop). Exported `randomNonceHex`, `resolveWsUrl`,
  `isPrivateIpv4/Ipv6/DnsName`.

## [0.25.0] - 2026-06-08

### Security

- **X25519 crypto hardening (audit C2/W4, fix-plan B2.1 — E2E prerequisite).**
  The vendored X25519 Montgomery ladder now uses a BRANCHLESS constant-time
  conditional swap (removing the secret-dependent `if (swap===1n)` timing leak);
  `getSharedSecret` validates the 32-byte key lengths and rejects an all-zero /
  low-order shared secret (RFC 7748 §6.1) so a malicious peer key can't force an
  attacker-predictable secret. `hexToBytes` in `auth.ts` and `encryption.ts` now
  validate the hex charset + even length and throw, instead of `parseInt`
  silently coercing bad input to a *different* key/signature. (BigInt limb math
  remains variable-time — documented residual; not in the client threat model.)
- **Auth host-binding (audit C1, fix-plan B1.3).** `WalletSigner.signRequest`
  now binds each auth signature to the target node's `{network, nodeId}` plus a
  fresh single-use `nonce`, signing
  `ogmara-auth:{network}:{nodeId}:{nonce}:{timestamp}:{method}:{path}` and
  emitting a new `x-ogmara-nonce` header. A captured header can no longer be
  replayed against another node/network or reused on the same node. The
  `OgmaraClient` lazily fetches and caches the node identity from
  `GET /api/v1/health` (now returns `node_id`/`network`); the WS client does the
  same and includes the nonce in its auth frame. Requires l2-node ≥0.61.0.

### Added

- `OgmaraClient.authHeaders(method, path)` (public) — returns host-bound,
  nonce'd auth headers for callers that must issue the request themselves
  (native/Tauri fetch for large bodies, multipart uploads) instead of reaching
  into the signer.
- `WalletSigner.signPushClaim(action, gatewayHost, token)` — signs a
  push-gateway registration/unregistration claim bound to the gateway host + a
  single-use nonce + the exact token (audit C1/C2/C3). Returns the auth headers
  plus the address to send in the request body.

### Changed

- **BREAKING:** `WalletSigner.signRequest(method, path)` →
  `signRequest(method, path, binding)` where `binding: NodeBinding` is
  `{ network, nodeId }`. `AuthHeaders` gains `x-ogmara-nonce`. New exports:
  `NodeBinding`, `randomNonceHex`. Most consumers use the higher-level
  `OgmaraClient`/`subscribe` and need no changes.

## [0.24.1] - 2026-06-07

### Fixed

- **Build portability.** Replaced the `@noble/curves` dependency with a vendored,
  dependency-free X25519 (RFC 7748, verified against the spec's official test
  vectors). `@noble/curves/ed25519` is a package `exports` subpath whose types fail
  to resolve under older TypeScript (DTS build error TS2307), and as a transitive
  dep of this `file:`-linked package it wasn't present in consumer node_modules —
  both broke the production web/SDK build. The vendored module resolves everywhere
  and needs no consumer changes.

## [0.24.0] - 2026-06-07

### Added

- **Device encryption keys (E2E P0, protocol §2.4)** — new `encryption` module:
  - `generateDeviceEncKeypair()` / `encPublicKeyHex()` — per-device X25519 keypair
    (distinct from the Ed25519 signing key); the private key stays on the device.
  - `buildDeviceEncBinding()` / `buildDeviceEncRevoke()` — build the **wallet-authored**
    `DeviceEncBinding` (0x36) / `DeviceEncRevoke` (0x37) envelopes (author = wallet,
    `msg_id` keyed to the wallet pubkey, signature = wallet `signMessage` over the
    canonical claim). `encBindClaim()` / `encRevokeClaim()` expose the exact claim.
  - `OgmaraClient.getEncKeys(address)` (GET) and `publishEncKeyEnvelope(wallet, bytes)`
    (POST `/api/v1/users/{address}/enc-keys`).
- **`normalizeWalletSig()`** — canonicalizes a wallet `signMessage` return (Klever
  Extension hex / K5 base64-of-hex / raw bytes) into the 64 raw Ed25519 signature
  bytes. Fixes a latent bug where K5's base64-of-hex failed the `/^[0-9a-f]{128}$/`
  check in clients. Required so signature-derived values reproduce across wallets.
- New dependency `@noble/curves` (X25519).

## [0.23.0] - 2026-06-06

### Added

- `client.getChannelBySlug(slug)` — resolve a channel by slug via the node's
  `GET /api/v1/channels/by-slug/:slug` (returns the channel metadata incl.
  `channel_id`, or `null` on 404). Lets clients learn a freshly-created
  channel's id by polling the node instead of querying Klever's SC RPC directly
  (CORS-blocked in browsers).

## [0.22.0] - 2026-06-05

### Added

- **`registerDevice` now co-signs the device claim (P-0 dual-signed
  delegation, node 0.49.0+).** In addition to the wallet's claim signature,
  the device key automatically signs the SAME canonical claim string as a
  proof-of-possession and sends it as `device_signature`. This lets the node
  gossip a free, unforgeable device→wallet delegation to all peers (no
  on-chain transaction) — so the mapping follows the user to any node. No
  caller change: the device signature is derived from the signer the client
  already holds. `RegisterDeviceRequest` gained the optional `device_signature`
  field.

## [0.21.0] - 2026-06-04

### Added

- On-chain node discovery: `discoverNodesViaSc(network)` and
  `discoverNodeUrlsViaSc(network)` enumerate registered Ogmara nodes
  directly from the KApp on Klever (`getActiveNodes` → `getNodeMetadata`
  → derived HTTPS endpoint) with **no hardcoded seed node**. Plus
  `SC_NETWORKS` (mainnet/testnet RPC + SC addresses) and the
  `ScNetwork` / `ScNetworkConfig` / `ScDiscoveredNode` /
  `ScDiscoveryOptions` types. This is the decentralized replacement for
  the `DEFAULT_NODE_URL` seed — a single point of failure when
  `node.ogmara.org` is down. Ported (behaviourally identical) from the
  website's proven `sc_bootstrap.js`; includes the SSRF guard that
  strips loopback / RFC1918 / CGNAT / link-local / `.local` hosts from
  on-chain multiaddrs. Validated against live testnet (discovers the
  registered fleet) and covered by unit tests.

### Deprecated

- `DEFAULT_NODE_URL` (`https://node.ogmara.org`) is retained for
  backward compatibility but should no longer be relied on as a seed —
  prefer SC discovery. `node.ogmara.org` is not currently a live node.

## [0.20.0] - 2026-06-04

### Added

- `Health.media_uploads?: boolean` — the node's live media capability
  (IPFS configured AND the Kubo daemon reachable), reported by
  `/api/v1/health` on l2-node 0.48.7+. A node can be configured-but-
  offline (text-only deployment), so this is a live signal, not a static
  flag. Optional: older nodes omit it (`undefined`), which clients should
  treat as "unknown → assume available" to preserve prior behavior.
  Clients use it to disable the upload UI and render a friendly
  "hosted on another node" placeholder instead of failing on upload or
  showing broken images.

## [0.19.0] - 2026-06-01

Presence-gossip consumer surface — spec 13 §10 + spec 5 §1.1. Lands
alongside l2-node v0.48.0 which started serving the
`/api/v1/network/presence*` and `/api/v1/network/identity` endpoints.

### Added

- **`OgmaraClient.getKnownNodes(probeCache?)` — high-level merged
  view of all network nodes.** Joins `/network/nodes` (SC view) with
  `/network/presence` (off-chain gossip cache) by libp2p PeerId,
  returns `KnownNode[]` sorted by `trust_score` desc. Each row
  exposes:
  - `peer_id` (libp2p PeerId)
  - `url` (SC-preferred on conflict; falls back to presence URL)
  - `attestation: 'on-chain' | 'gossip' | 'both'` (spec 13 §10.8)
  - `anchoring` boolean
  - `anchor_age_seconds`, `presence_timestamp_ms` for diagnostics
  - `reachable_probe_at` (apps that probe reachability themselves
    pass a `{ peer_id: unix_ms }` map as `probeCache` so the +10
    reachability contribution lands)
  - `trust_score: 0..100` (computed via the exported
    `computeTrustScore`; locked formula per planning §4.2)
- **`OgmaraClient.getNetworkIdentity(url?)`** — wraps
  `GET /api/v1/network/identity` for the Reachable probe. Optionally
  targets a different node via `url` so apps can verify that a
  gossip-claimed `public_url` resolves to the same PeerId before
  trusting it for failover.
- **`OgmaraClient.getPresenceRecords()`** — wraps
  `GET /api/v1/network/presence`. Returns the home node's cached
  presence records with `verified_on_chain` enrichment. Empty
  `records: []` and `broadcasting: false` on nodes that haven't
  opted in to presence — no special-casing needed at the call
  site.
- **`OgmaraClient.getPresenceRecord(peerId)`** — single-record
  lookup. Returns `null` on 404 (cache miss / TTL-evicted / not
  yet received).
- **New types:** `NetworkIdentity`, `PresenceRecord`,
  `PresenceResponse`, `KnownNode`, `Attestation`.
- **`computeTrustScore(node: KnownNode): number`** — pure
  re-scoring helper for apps that update reachability state out
  of band and want to resort without re-fetching.

### References

- Spec 13 §10: <https://github.com/Ogmara/ogmara/blob/main/docs/specs/13-node-discovery.md#10-presence-gossip-layer>
- Spec 5 §1.1: <https://github.com/Ogmara/ogmara/blob/main/docs/specs/05-clients.md#11-node-failover--auto-discovery>
- Planning: `docs/planning/presence-gossip-plan.md` (Ogmara hub)

## [0.18.0] - 2026-05-17

Adds an opt-in flag to permit LAN / loopback / Tailscale hosts in
`validateNodeUrl` and the helpers built on it. Required by desktop
and native mobile clients so users can connect to their own L2 node
on the same network — previously the SDK's SSRF guard silently
rejected every private IP / DNS name and the calling client had no
way to tell why.

### Added
- **`ValidateNodeUrlOptions` type and `allowPrivateHosts` flag.**
  `validateNodeUrl(url, options?)`, `pingNode(url, timeout?,
  options?)`, and `discoverAndPingNodes(primary, options?)` all
  accept `{ allowPrivateHosts?: boolean }`. Default stays `false`
  so the web client keeps the SSRF/DNS-rebinding protection it
  needs; desktop/mobile shells should pass `true` because the
  Tauri / React Native host process IS the trust boundary, not
  the URL host filter.

### Pairs with
- desktop v1.22.0 — uses `allowPrivateHosts: true` from
  `NodeSelector` and `getAvailableNodes` so users can finally add
  Odroid / RPi / Tailscale node URLs in the picker.

## [0.17.0] - 2026-05-15

### Added
- **`editNews()` and the news-edit envelope now carry title, tags, and
  attachments — all as truly optional overrides.** Aligns with L2
  protocol §3.7 (v0.37+) read-time projection semantics: a field that
  is *absent* from the envelope means "preserve the original", while a
  field that is *present* (even as `null` / `[]`) means "replace
  wholesale". `NewsEditData` now accepts `title?: string`,
  `tags?: string[]`, and `attachments?: Attachment[]`; the encoder
  gates each behind a `!== undefined` check so legacy callers
  (`editNews(id, content)`) do not silently wipe the original title,
  tag list, or attachments.

### Changed
- **All three override fields are now omitted from the envelope when
  not passed.** Earlier in this release cycle only `attachments` was
  conditional, while `title` defaulted to `null` and `tags` to `[]` —
  which against an L2 v0.37 node would have wiped the original title
  and cleared the tag list on every `editNews(id, content)` call,
  exactly the bug the spec extension was meant to fix. All three
  fields now follow the same "absent = preserve" pattern.
- **Bumped minor.** Adding new optional fields to the news edit
  payload is forward-compatible on the wire (older nodes ignore
  unrecognized fields), but the SDK ↔ node contract for edit
  preservation is a meaningful behaviour change — MINOR rather than
  PATCH per Keep a Changelog.

### Pairs with
- L2 node **v0.37.0**: server-side projection now applies these
  override fields on top of the original payload instead of
  collapsing the response to a content string.
- Desktop **v1.19.0+**: ComposeView pre-loads and resubmits all three
  fields so they survive end-to-end.
- Web **v0.33.0**: same pre-load + resubmit pattern.

## [0.16.0] - 2026-05-12

### Changed
- **`getUnreadCounts()` return type widened to include `mentions`.**
  The response shape is now `{ unread: Record<string, number>; mentions?: Record<string, number> }`.
  `mentions[channelId]` is the count of unread messages that @-mention
  the viewer in that channel (paired with l2-node ≥ v0.33.0). The
  field is marked optional so older nodes that don't set it remain
  fully compatible — callers should treat `undefined` as "no mention
  info available" rather than zero. No code change required for
  callers that don't read mentions yet.

## [0.15.0] - 2026-05-06

### Added
- **`searchUsers(q, limit)` method** — wraps `GET /api/v1/users/search`
  for `@`-mention autocomplete. Case-insensitive prefix search on
  `display_name`; when `q` starts with `klv1...` the L2 node also
  matches addresses. Returns `{ users: UserSearchHit[] }` with
  `address`, `display_name` (or `null`), `avatar_cid` (or `null`),
  and `verified` (`true` for on-chain registered users). No auth.
  Pairs with `l2-node` v0.32.0+; older nodes return 404.
- **`UserSearchHit` and `UserSearchResponse` types** exported from
  `@ogmara/sdk` for clients building mention popovers.

### Notes
- Server clamps `limit` to 1..=50 (default 20) and rejects empty `q`
  with 400. Clients should still validate locally before calling for
  the best UX.

## [0.14.0] - 2026-05-05

### Added
- **Read-only / broadcast channel support (paired with `l2-node` v0.31.0).**
  `ChannelUpdateData` gained two optional fields:
  - `channelType?: number` — flip the runtime channel type. The L2 node
    accepts `Public` (0) ⇄ `ReadPublic` (1) only; `Private` (2) is rejected
    at validation. Omit to leave unchanged.
  - `threadsEnabled?: boolean` — toggle threaded posting mode (rendering
    hint; actual thread indexing lands in Phase 3).
- **`canPost(channel, address, isModerator)` helper** in `utils` — returns
  whether the address may post `ChatMessage` / `ChatEdit` / `ChatDelete`
  under the channel's runtime posting policy. Returns `true` for non-
  ReadPublic channels and for the creator/moderators of ReadPublic
  channels. Use this to gate composer UI in clients.
- **Channel type constants exported:** `CHANNEL_TYPE_PUBLIC` (0),
  `CHANNEL_TYPE_READ_PUBLIC` (1), `CHANNEL_TYPE_PRIVATE` (2).
- **`Channel.threads_enabled?: boolean`** added to the `Channel` interface
  so consumers can read the runtime flag from API responses without `any`.

### Notes
- Wire format: the SDK encodes `ChannelUpdate` payloads as a msgpack **map**
  (string keys), not a positional array, so adding optional fields is
  generally backwards-compatible. The L2 node's struct decoder (rmp-serde
  on a serde-derived struct without `deny_unknown_fields`) silently ignores
  unknown keys. However, until `l2-node` v0.31.0 ships, nodes won't honor
  `channel_type` / `threads_enabled` even if they accept them — coordinate
  node deploy before relying on the new fields client-side.
- The `Channel.channel_type` doc-comment now clarifies it reflects the
  runtime (L2-mutable) value, not the on-chain immutable type.

## [0.13.5] - 2026-05-02

### Security
- **Bumped `postcss` to ≥ 8.5.10 via overrides** — addresses CVE-2026-41305
  (XSS via unescaped `</style>` in CSS stringify output). Transitive dev
  dependency only (via `tsup` and `vitest`); not shipped in the published
  SDK bundle. Fixed for completeness so Dependabot stops flagging.
- **`npm audit fix` for transitive Vite vulns** — three high-severity
  advisories on Vite 7.0.0–7.3.1 (path traversal in optimized deps, fs.deny
  bypass, dev-server WebSocket arbitrary file read). Dev-only via vitest;
  no runtime impact on consumers.

## [0.13.4] - 2026-04-11

### Fixed
- **PoW address mismatch when device registration pending** — the server now
  includes the resolved address in the 429 challenge response. The SDK uses
  this address directly instead of guessing, eliminating mismatches between
  `ogd1...` (device) and `klv1...` (wallet) when the device mapping hasn't
  been established yet.

## [0.13.3] - 2026-04-11

### Fixed
- **PoW solution uses wrong address for extension wallets** — `solvePow()`
  submitted the device signing address (`ogd1...`) but the challenge is
  issued to the resolved wallet address (`klv1...`). Now uses
  `walletAddress` when available, matching the node's `resolved_author`.

## [0.13.2] - 2026-04-11

### Fixed
- **PoW challenge not handled on PUT, DELETE, and GET requests** — only
  `postEnvelope` and `postJson` had auto-solve logic for 429 `pow_required`
  responses. Added PoW handling to `putEnvelope`, `deleteEnvelope`, `get`,
  and `getAuthenticated`. This caused profile updates, message deletions,
  and authenticated reads to fail with raw 429 errors instead of
  auto-solving the challenge and retrying.

## [0.13.1] - 2026-04-11

### Fixed
- **`DEFAULT_NODE_URL` pointed to website instead of node** — changed from
  `https://ogmara.org` (the main website) to `https://node.ogmara.org`
  (the actual L2 node endpoint). This caused the node selector to show
  the website URL as a node option.

## [0.13.0] - 2026-04-10

### Added
- **Proof-of-Work solver** — new `pow.ts` module with `solveChallenge()` and
  `solveChallengeAsync()` functions for solving SHA-256 hash puzzles.
- **Automatic PoW handling in client** — `OgmaraClient` now detects 429
  `pow_required` responses, auto-solves the challenge, submits the solution,
  and retries the original request transparently.
- **PoW lifecycle callbacks** — `onPowStart`, `onPowProgress`, and
  `onPowComplete` callbacks on `OgmaraClient` for UI loading indicators.
- Exports: `solveChallenge`, `solveChallengeAsync`, `PowChallenge`,
  `PowSolution`, `PowResult` types.

## [0.12.0] - 2026-04-05

### Added
- **Device address prefix (`ogd1...`)** — `WalletSigner` now exposes a
  `deviceAddress` getter that encodes the public key with `ogd` bech32 prefix,
  distinguishing device keys from wallet addresses (`klv1...`)
- `signingAddress` getter on `WalletSigner` — returns `ogd1...` when
  `walletAddress` is set (delegated device mode), or `klv1...` for built-in
  wallet mode
- `DEVICE_HRP` and `WALLET_HRP` constants for bech32 encoding

### Changed
- Auth headers (`signRequest`) now use `signingAddress` — device keys send
  `ogd1...` in `X-Ogmara-Address`, wallet keys send `klv1...`

## [0.11.7] - 2026-04-05

### Added
- `last_read_ts` field on `MessagesResponse` — the authenticated user's read
  cursor timestamp, enabling clients to show an unread messages divider

## [0.11.6] - 2026-04-05

### Added
- `after` parameter on `getChannelMessages` and `getDmMessages` — enables
  incremental fetching of only new messages since a known msg_id cursor

## [0.11.5] - 2026-04-04

### Added
- Auto-extract `@klv1...` mentions from message content — `buildChatMessage`
  and `buildNewsComment` now parse the content text for `@klv1` addresses
  when `mentions` is not explicitly provided, ensuring the L2 node's
  notification engine can detect and deliver mention notifications

## [0.11.4] - 2026-04-04

### Added

- `DirectMessageData` now supports `attachments?: Attachment[]` — DM envelope builder serializes them instead of hardcoding empty array

## [0.11.3] - 2026-04-04

### Changed

- `SettingsSyncResponse` type updated to match L2 node's new GET /api/v1/settings response format (`encrypted_settings`/`nonce`/`key_epoch` as number arrays)

## [0.11.1] - 2026-04-04

### Fixed

- All message action envelope payloads (edit, delete, reaction) now use `target_id` field instead of `msg_id`, matching L2 node's `EditPayload`, `DeletePayload`, and `ReactionPayload` structs
- Edit payloads now include required `edited_at` timestamp field
- Affects all variants: chat, DM, and news edit/delete/reaction
- Report payload: added missing `target_type` field, renamed `reason`→`details` and `category`→`reason` (mapped to Rust `ReportReason` enum variant names)
- CounterVote payload: renamed `report_id`→`target_id` to match `CounterVotePayload` struct
- Settings sync payload: renamed `encrypted_blob`/`iv` to `encrypted_settings`/`nonce`/`key_epoch` to match `SettingsSyncPayload` struct

## [0.11.0] - 2026-04-02

### Added

- 11 new data types: `ChatEditData`, `ChatDeleteData`, `ChatReactionData`, `DirectMessageEditData`, `DirectMessageDeleteData`, `DirectMessageReactionData`, `NewsEditData`, `NewsDeleteData`, `SettingsSyncData`, `ReportData`, `CounterVoteData`
- `SettingsSyncResponse` type for GET /api/v1/settings
- 11 new envelope builders: `buildChatEdit`, `buildChatDelete`, `buildChatReaction`, `buildDmEdit`, `buildDmDelete`, `buildDmReaction`, `buildNewsEdit`, `buildNewsDelete`, `buildSettingsSync`, `buildReport`, `buildCounterVote`
- 12 new client methods: `editMessage()`, `deleteMessage()`, `reactToMessage()`, `editDm()`, `deleteDm()`, `reactToDm()`, `editNews()`, `deleteNews()`, `syncSettings()`, `getSettings()`, `reportMessage()`, `counterVote()`

## [0.10.2] - 2026-04-02

### Fixed
- **Private channels invisible to owners** — `get()` method now sends auth
  headers when a signer is available. Previously, `listChannels` always made
  unauthenticated requests, so the server's optional auth middleware never
  identified the caller and filtered out all private channels.

## [0.9.0] - 2026-04-01

### Added
- **Direct Messaging support:**
  - `computeConversationId(addrA, addrB)` — deterministic conversation ID from
    two Klever addresses using Keccak-256. Matches Rust implementation.
  - `buildDirectMessage(signer, data)` — builds signed DM envelope with
    conversation_id computation. MVP uses plaintext content (no encryption).
  - `DirectMessageData` type with `recipient`, `content`, `replyTo` fields.
  - `client.markDmRead(address)` — mark DM conversation as read.
  - `client.getDmUnread()` — get unread counts per DM conversation.
- `DmConversation.last_message_preview` field added to type definition.

## [0.8.0] - 2026-04-01

### Added
- **Device-to-wallet identity mapping** — multi-device support:
  - `WalletSigner.walletAddress` optional field for device-wallet binding
  - `buildDeviceClaim(devicePubkeyHex, walletAddress, timestamp?)` helper
    for constructing claim strings to be signed by the wallet
  - `client.registerDevice(walletSignatureHex, walletAddress, timestamp)`
    submits wallet-signed claim to register a device key under a wallet
  - `client.revokeDevice(deviceAddress)` revokes a device registration
  - `client.listDevices()` lists all devices for the authenticated wallet
- Types: `RegisterDeviceRequest`, `RegisterDeviceResponse`, `DeviceInfo`,
  `ListDevicesResponse`, `RevokeDeviceResponse`

## [0.7.0] - 2026-03-31

### Added
- `buildNewsComment` envelope builder for reply/comment on news posts
- `postComment(postId, content, options?)` method on OgmaraClient
- `NewsCommentData` type with `postId`, `content`, `replyTo`, `mentions`, `attachments`

## [0.6.1] - 2026-03-31

### Fixed
- Signature verification failed on L2 node — `msg_type` was sent as numeric
  discriminant (e.g., `0x20`), but `rmp-serde` interprets integers as variant
  INDEX (32nd variant = `Report`), not discriminant. Node then computed
  `msg_type as u8 = 0x40` for signing, while SDK signed with `0x20`. Now
  sends variant NAME string (e.g., `"NewsPost"`) matching Rust serde format.

## [0.6.0] - 2026-03-31

### Added
- **Envelope builder** (`envelope.ts`) — constructs signed MessagePack-serialized
  envelopes per protocol spec 3.1. Builds proper Envelope with version, msg_type,
  msg_id (Keccak-256), Ed25519 signature, and MessagePack-serialized payload.
- `@msgpack/msgpack` dependency for MessagePack serialization
- High-level builders: `buildChatMessage`, `buildNewsPost`, `buildProfileUpdate`,
  `buildFollow`, `buildUnfollow`, `buildReaction`, `buildRepost`, and all
  channel admin builders (kick, ban, pin, invite, etc.)
- `postEnvelope`, `putEnvelope`, `deleteEnvelope` internal helpers for binary body
- `postNews` now accepts optional `attachments` array for media

### Changed
- **BREAKING**: All write methods now send MessagePack-serialized Envelope bytes
  instead of JSON strings. This matches what the L2 node actually expects.
- `postNews(title, content, options?)` — removed `channelId` parameter (news posts
  are not channel-scoped per protocol spec)
- `sendMessage(channelId, content, options?)` — added optional `replyTo`,
  `mentions`, `attachments` parameters
- `createChannel` now accepts pre-built envelope bytes
- `addModerator`, `kickUser`, `banUser`, `pinMessage`, `unpinMessage`, `inviteUser`
  now accept typed parameters instead of raw JSON body strings
- `sendDm` now accepts `Uint8Array` envelope bytes instead of JSON string

### Fixed
- "deserialization failed: expected struct Envelope" error — root cause was SDK
  sending JSON while L2 node expected MessagePack binary

## [0.5.1] - 2026-03-31

### Fixed
- `pingNode` now validates response body (must have `version` field) —
  prevents false positives from web servers that return 200 on any path
- `discoverAndPingNodes` no longer filters out unreachable nodes — they
  are sorted to the bottom so the UI can show them as offline

## [0.5.0] - 2026-03-30

### Added

- `AnchorStatus` interface — anchor verification level for network nodes
- `SelfAnchorStatus` interface — self-reported anchor status from `/network/stats`
- `anchor_status` field on `NodeInfo` and `NetworkStats` interfaces
- `anchorStatus` field on `NodeWithPing` — propagated from node discovery
- Failover sort now prefers verified/active anchoring nodes (same latency tier)

## [0.4.0] - 2026-03-30

### Added
- **Message Formatting & URL Detection**
  - `parseMessageContent()` — parses text into segments with URLs, bold, italic, underline, code, strikethrough
  - `applyFormatting()` — wraps selected text range with Markdown markers for compose inputs
  - `TextSegment` type for rendering parsed content
- **Node Discovery & Selection**
  - `pingNode()` — measure latency to any node URL
  - `discoverAndPingNodes()` — discover all nodes, ping in parallel, return sorted by latency
  - `NodeWithPing` type for node selection UI
  - `DEFAULT_NODE_URL` constant (`https://node.ogmara.org`)

## [0.3.0] - 2026-03-30

### Added
- 10 new MessageType entries: channel admin (0x14-0x1B) and news engagement (0x24-0x25)
- News engagement methods: reactToNews(), repostNews(), getNewsReactions(), getNewsReposts()
- Bookmark methods: listBookmarks(), saveBookmark(), removeBookmark()
- Channel admin methods: addModerator(), removeModerator(), kickUser(), banUser(), unbanUser(), pinMessage(), unpinMessage(), inviteUser()
- Channel query methods: getChannelDetail(), getChannelMembers(), getChannelPins(), getChannelBans()
- New types: ReactionInfo, NewsReactionsResponse, ReactionPayload, NewsRepostPayload, RepostsResponse, BookmarksResponse, ModeratorPermissions, ChannelMember, ChannelMembersResponse, ChannelPinsResponse, ChannelBansResponse, ChannelDetailResponse

## [0.2.0] - 2026-03-29

### Added
- Full spec endpoint coverage (25+ client methods):
  - `getNewsPost()` — single news post with comments
  - `getUserProfile()` — typed user profile with counts
  - `getUserPosts()` — paginated user posts
  - `createChannel()` — channel creation
  - `uploadMedia()` — media upload to IPFS via node
  - `updateProfile()` — profile editing
  - `getDmConversations()` — DM conversation list
  - `getDmMessages()` — DM message history
  - `getNotifications()` — notification center
  - `postNews()` — news article posting
  - `exportAccount()` — full user data export
  - `getModerationReports()` — moderation reports for a target
  - `getModerationUser()` — user moderation trust info
  - `getMediaUrl()` — build media fetch URL by CID
- Missing spec query parameters:
  - `listChannels()` — `sort` parameter (recent/popular)
  - `listNews()` — `tag` filter parameter
  - `getFeed()` — `before` timestamp parameter
  - `listNodes()` — `page`/`limit` pagination and `total` in response
- New response types: `NewsPostResponse`, `ProfileUpdateData`,
  `DmConversationsResponse`, `DmMessagesResponse`, `NotificationsResponse`,
  `ChannelCreateData/Response`, `UserProfileResponse`, `UserPostsResponse`,
  `AccountExportResponse`, `ModerationReportsResponse`, `ModerationUserResponse`
- Exponential backoff with jitter for WebSocket reconnection
  (base * 2^attempts, capped at maxReconnectDelay, ±25% jitter)
- `maxReconnectDelay` option for WsSubscription (default: 30s)

### Changed
- `getChannel()` now returns typed `{ channel: Channel; member_count; message_count }`
  instead of `Record<string, unknown>`
- `putAuthenticated` helper no longer calls `resp.json()` on empty bodies
  (prevents crash on 204 No Content)
- Default `reconnectDelay` changed from 3000ms to 1000ms (first retry is faster)

### Removed
- `getUser()` — replaced by typed `getUserProfile()`

### Fixed
- `getNotifications(since=0)` no longer skipped due to falsy check
- `ChannelCreateResponse.channel_id` type changed from `string` to `number`
  to match `Channel.channel_id`

## [0.1.0] - 2026-03-29

### Added
- OgmaraClient HTTP client for all L2 node REST endpoints
  - Public: health, stats, channels, messages, users, news, nodes,
    followers, following
  - Authenticated: send message, send DM, follow, unfollow, personal feed
- WalletSigner for Klever wallet signing (Ed25519 + Keccak-256)
  - Klever message format signing for auth headers
  - Ogmara protocol format signing for envelope construction
  - Key creation from private key, hex, or random generation
  - bech32 address encoding (klv1... format)
- WebSocket subscription client with auto-reconnect
  - Authenticated and public (read-only) modes
  - Channel subscribe/unsubscribe, DM subscription
  - State change callbacks
- Embeddable feed widget for third-party websites
  - Self-contained HTML/CSS/JS rendering
  - Dark/light/auto theme support
  - Live updates via public WebSocket
  - XSS-safe rendering (textContent, not innerHTML)
- Hashtag extraction utility (extractHashtags)
  - Parses #hashtags from content
  - Lowercase, deduplicate, max 10 tags
- Full TypeScript type definitions
  - Envelope, Channel, User, ChatMessage, NewsPost, WsEvent
  - MessageType constants (27+ entries)
  - FollowPayload, UnfollowPayload, FollowerListResponse, FeedResponse
- Zero framework dependencies (works in browsers and Node.js)
- Crypto: @noble/ed25519 + @noble/hashes (no native deps)
