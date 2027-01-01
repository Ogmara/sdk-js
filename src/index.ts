/**
 * @ogmara/sdk — Client library for the Ogmara decentralized platform.
 *
 * @example
 * ```ts
 * import { OgmaraClient, WalletSigner, subscribe } from '@ogmara/sdk';
 *
 * // Read-only client
 * const client = new OgmaraClient({ nodeUrl: 'http://localhost:41721' });
 * const health = await client.health();
 *
 * // Authenticated client
 * const signer = await WalletSigner.fromHex('your_hex_private_key');
 * client.withSigner(signer);
 * await client.sendMessage(1, 'Hello Ogmara!');
 *
 * // Real-time subscriptions
 * const sub = subscribe({
 *   nodeUrl: 'http://localhost:41721',
 *   channels: ['1', '2'],
 *   onEvent: (event) => console.log(event),
 * });
 * ```
 *
 * @packageDocumentation
 */

export { OgmaraClient, KeyMaxEpochUnsupportedError } from './client';
export {
  WalletSigner,
  buildDeviceClaim,
  buildDmSyncAuthClaim,
  buildPrivateChannelSyncAuthClaim,
  randomNonceHex,
} from './auth';
export type { ExternalSigner, AuthHeaders, NodeBinding } from './auth';
export {
  buildDeviceDelegationMessage,
  signDeviceDelegation,
  verifyDeviceDelegation,
  encodeDeviceLinkCode,
  decodeDeviceLinkCode,
  DEVICE_PROOF_MAX_AGE_SECS,
  DEVICE_PROOF_MAX_AHEAD_SECS,
  DEVICE_PERMISSIONS_ALL,
} from './deviceDelegation';
export type { DeviceDelegationTerms, DeviceDelegationProof } from './deviceDelegation';
export {
  generateDeviceEncKeypair,
  encPublicKeyHex,
  normalizeWalletSig,
  addressToPubkey,
  encBindClaim,
  encRevokeClaim,
  buildDeviceEncBinding,
  buildDeviceEncRevoke,
  // Device KEM key + binding v2 (sdk-js 0.74.0, protocol §2.4)
  KEM_ALG_XWING,
  KEM_PUB_HEX_LEN,
  generateDeviceKemKey,
  kemPublicKeyHex,
  encBindClaimV2,
} from './encryption';
export type {
  DeviceKemKey,
  DeviceEncKeypair,
  WalletSignFn,
  DeviceEncBindingParams,
  DeviceEncRevokeParams,
} from './encryption';
export {
  aeadEncrypt,
  aeadDecrypt,
  hkdfSha256,
  x25519Dh,
  x25519Public,
  wrapKey,
  wrapKeyWith,
  unwrapKey,
  // Hybrid wrap v2 (sdk-js 0.74.0, protocol §8.1)
  wrapKeyV2,
  wrapKeyV2With,
  unwrapKeyV2,
  WRAP_ALG_XWING,
  AEAD_NONCE_LEN,
  AEAD_TAG_LEN,
  KEY_LEN,
} from './crypto';
export type { WrappedKey, WrappedKeyV2, WrapV2Binding } from './crypto';
// X-Wing hybrid KEM (ML-KEM-768 + X25519), sdk-js 0.74.0, protocol §8.1
export {
  xwingKeygen,
  xwingEncaps,
  xwingDecaps,
  xwingRandomSeed,
  isValidXwingPublicKey,
  XWING_SEED_LEN,
  XWING_PUBLIC_KEY_LEN,
  XWING_CIPHERTEXT_LEN,
  XWING_ESEED_LEN,
  XWING_SHARED_SECRET_LEN,
} from './xwing';
export type { XWingEncapsulation } from './xwing';
// PQ_KEM_ACTIVATION_MS per network (protocol §8.1.6), compiled in, never taken from a node
export {
  PQ_KEM_ACTIVATION_MS,
  PQ_ROTATION_STAGGER_MAX_MS,
  pqKemActivationMs,
  pqRequiredAt,
  pqActivationMatches,
  keyPredatesPqActivation,
  pqRotationStaggerMs,
} from './pqActivation';
export {
  KeyScopeKind,
  dmContentAad,
  randomConvKey,
  encryptDmContent,
  decryptDmContent,
  wrapConvKey,
  unwrapConvKey,
  wrapKeyForDevice,
  unwrapKeyForDevice,
  DeviceNeedsUpdateError,
  InvalidKemKeyError,
  buildChannelKeyEnvelope,
  buildChannelEpochKeyEnvelope,
  buildEncryptedDirectMessage,
  buildEncryptedDmEdit,
  buildEncryptedChannelMessage,
  buildEncryptedChannelEdit,
} from './dm';
export type {
  DmPlaintext,
  EncryptedDmContent,
  ChannelKeyEnvelopeParams,
  DmKeyEnvelopeParams,
  ChannelScopeKeyEnvelopeParams,
  ChannelEpochKeyEnvelopeParams,
  ChannelEpochKeyEnvelopeFields,
  PqGate,
  EncryptedDmParams,
  EncryptedDmEditParams,
  EncryptedChannelMessageParams,
  EncryptedChannelEditParams,
  WrapRecipient,
  WrapTarget,
  DeviceUnwrapKeys,
} from './dm';
export {
  MEDIA_AAD,
  randomFileKey,
  encryptFile,
  encryptThumbnail,
  decryptMedia,
  mediaToWire,
  mediaFromWire,
  mediaToWireAttachment,
} from './media';
export type { MediaDescriptor, EncryptedFile } from './media';
export {
  stripMediaMetadata,
  stripBlobMetadata,
  MediaMetadataError,
  MEDIA_METADATA_ERROR_CODE,
} from './mediaMetadata';
export { maxUploadFileBytes } from './uploadLimit';
export { solveChallenge, solveChallengeAsync, PowAbortedError } from './pow';
export { derivePrivateChannelId } from './channelId';
// Private-channel "verify before cover" (sdk-js 0.66.0, l2-node 0.142.0+):
// client-side verification of member-proofs evidence before wrapping a
// channel key to a member, plus device-claim and enc-key-binding verifiers.
export {
  verifyEnvelopeBytes,
  verifyDeviceClaim,
  verifyDeviceClaimObject,
  deviceClaimCovers,
  verifyEncKeyBinding,
  verifyEncKeyKem,
  verifyPrivateMemberProof,
  memberProofBundle,
  filterVerifiedMembers,
  legacyJoinActivationMs,
  MemberProofCache,
  MemberProofsError,
  TESTNET_LEGACY_JOIN_ACTIVATION_MS,
  MAX_TIMESTAMP_DRIFT_MS,
  MAX_EVIDENCE_BYTES,
  MAX_MEMBER_PROOF_ADDRESSES,
  MAX_MEMBER_PROOFS_RESPONSE_BYTES,
  MAX_VERIFICATIONS_PER_RESPONSE,
} from './privateChannelProof';
export type {
  VerifiedEnvelope,
  EnvelopeVerification,
  VerifyEnvelopeOptions,
  VerifiedDeviceClaim,
  DeviceClaimObjectVerification,
  EncKeyBindingVerdict,
  EncKeyKemVerdict,
  PrivateMemberProofBundle,
  PrivateMemberProofContext,
  PrivateMemberProofResult,
  CreatorSource,
  SeenRemovals,
  FilterVerifiedMembersOptions,
  FilterVerifiedMembersResult,
} from './privateChannelProof';
export type { PrivateChannelIdDerivation } from './channelId';
// Node-arbitrated key epochs (sdk-js 0.67.0, l2-node 0.143.0+ `key_commitment_v1`):
// key commitments + rank, typed publish errors, and the ONE shared epoch
// establishment protocol every client uses.
export {
  KEY_COMMITMENT_DOMAIN,
  KEY_COMMITMENT_LEN,
  KEY_COMMIT_FINALITY_MS,
  KEY_TS_MAX_AGE_MS,
  PENDING_KEY_MAX_AGE_MS,
  KEY_ENVELOPE_RATE_LIMIT,
  KEY_ENVELOPE_SCOPE_RATE_LIMIT,
  KEY_SCOPE_ROW_CAP,
  FEATURE_KEY_COMMITMENT_V1,
  DEFAULT_KEY_ENVELOPE_RETRY_MS,
  MAX_KEY_ENVELOPE_RETRY_MS,
  computeKeyCommitment,
  compareRank,
  sameCandidate,
  isValidKeyCommitment,
  keyCommitmentsEqual,
  keyCommitmentFromHex,
  keyCommitmentToHex,
  parseKeyCommitmentInfo,
  parseKeyCommitmentWinner,
  classifyKeyEnvelopeResponse,
  KeyCommitmentConflictError,
  KeyEnvelopeRateLimitedError,
  KeyEnvelopeRejectedError,
  KeyEnvelopeTransientError,
} from './channelKeyCommit';
export type { KeyRank } from './channelKeyCommit';
export {
  verifyChannelKeyWrap,
  establishEpochKey,
  makeOwnWrapFetcher,
  compareTargets,
  TokenBucket,
  EscalationGate,
  PendingEpochKeyStore,
  DEFAULT_ESTABLISH_OPTIONS,
  validateEstablishOptions,
} from './epochKey';
export type {
  VerifiedChannelKeyWrap,
  VerifyChannelKeyWrapContext,
  ChannelKeyWrapVerification,
  EpochKeyTarget,
  PendingEpochKey,
  EstablishEpochKeyOptions,
  EstablishEpochKeyDeps,
  EstablishEpochKeyOutcome,
  UnconfirmedEpochKey,
} from './epochKey';

// Bot command parsing (protocol §3.3, §3.11). `parseCommand` is the bot
// author's half of the contract — see its doc comment for why a bot must fall
// through silently on a command it does not implement.
export { parseCommand } from './commands';
export type { ParsedCommand, CommandMessage } from './commands';
export { validateBotDescriptor, validateButtons } from './envelope';
export type { PowChallenge, PowSolution, PowResult, PowSolveOptions } from './pow';
export { WsSubscription, subscribe } from './ws';
export { NodeRedirectError } from './nodeFetch';
export {
  SlugField, cleanSlugInput, fallbackSlug, newPrivateSlug, slugProblem, slugVariant, suggestSlug,
} from './channelSlug';
export type { SlugFieldOptions, SlugLookup, SlugProblem, SlugState, SlugView } from './channelSlug';
export { NetworkMismatchError, NodeMismatchError, checkNodeIdentity, nodeIdOf } from './nodeIdentity';
export type { NodeIdentityCheck, NodeIdentityStatus } from './nodeIdentity';
export type { WsOptions } from './ws';
export {
  buildEnvelope, buildChatMessage, buildNewsPost, buildNewsComment, buildProfileUpdate,
  buildFollow, buildUnfollow, buildReaction, buildRepost, buildDirectMessage,
  computeConversationId, computeChannelScope, buildChannelCreate, buildChannelUpdate, buildChannelJoin,
  buildChannelLeave, buildChannelDelete, buildChannelMute, buildChannelUnmute,
  buildChatEdit, buildChatDelete, buildChatReaction,
  buildDmDelete, buildDmReaction,
  buildNewsEdit, buildNewsDelete,
  buildSettingsSync, buildKeyVaultSync, buildKeyVaultSyncV2, buildReport, buildCounterVote, buildDeviceRevocation,
  buildDeletionRequest, buildInvite,
} from './envelope';
// Private-channel join gate (l2-node 0.140.0+): invite decoding (UNVERIFIED,
// UI only), pending-invite selection, personal invite links, size/TTL limits.
export {
  DEFAULT_INVITE_TTL_MS,
  MAX_INVITE_TTL_MS,
  MIN_INVITE_TTL_MS,
  MAX_INVITE_ENVELOPE_BYTES,
  MAX_INVITER_GRANT_BYTES,
  INVITE_EXPIRY_MARGIN_MS,
  INVITE_FUTURE_TOLERANCE_MS,
  DEFAULT_INVITE_LINK_BASE,
  decodeChannelInvite,
  selectPendingInvite,
  encodeInviteForUrl,
  decodeInviteFromUrl,
  buildPrivateChannelInviteUrl,
  bytesToBase64,
  base64ToBytes,
} from './invite';
export type { DecodedChannelInvite, PendingInvite } from './invite';
export {
  VAULT_SIGN_CLAIM,
  VAULT_FORMAT_VERSION,
  deriveVaultBackupKey,
  sealKeyVault,
  openKeyVault,
  emptyKeyring,
  keyringToPlaintext,
  keyringFromPlaintext,
  renameProtoKey,
  renameProtoKeysInVaultPlaintext,
} from './keyVault';
export type { VaultKeyring } from './keyVault';
// Key vault v2: random root key + slots (sdk-js 0.74.0, protocol §2.5.1)
export {
  VAULT_V2_FORMAT_VERSION,
  VAULT_SLOT_SIG_ED25519,
  VAULT_SLOT_RECOVERY_CODE,
  VAULT_SLOT_DEVICE_KEM,
  VAULT_SLOT_WALLET_SECRET,
  VAULT_V2_MAX_SLOTS,
  VAULT_V2_MAX_HEADER_BYTES,
  deriveVaultKeksFromSig,
  recoveryCodeKek,
  formatRecoveryCode,
  generateRecoveryCode,
  parseRecoveryCode,
  newVaultRootKey,
  sealVaultSlot,
  openVaultSlot,
  sealSigSlot,
  sealRecoverySlot,
  mintVaultV2Header,
  encodeVaultV2Header,
  decodeVaultV2Header,
  sealKeyVaultV2,
  openKeyVaultV2,
  mergeVaultKeyrings,
} from './keyVaultV2';
export type {
  VaultV2Slot,
  VaultV2Header,
  KeyVaultV2SyncData,
  KeyVaultV2Response,
  VaultKeysFromSig,
  RecoveryCodeParse,
  VaultV2HeaderDecode,
  VaultV2Unlock,
  VaultV2Open,
} from './keyVaultV2';
export {
  ChannelKeyring,
  ChannelKeyringError,
  acceptFetchedEnvelope,
  MAX_ALTS_PER_EPOCH,
  MAX_UNTRUSTED_EPOCHS_PER_SCOPE,
  MAX_EPOCHS_PER_SCOPE,
  FIRST_WRITTEN_ALT_INDEX,
  MAX_SESSION_HISTORY_EPOCHS_PER_SCOPE,
  VAULT_CHAN_SOFT_LIMIT_BYTES,
  PRI_COPIES_PER_SCOPE,
  MAX_PRI_COPIES,
  estimateVaultChanBytes,
  NODE_SERVED_VAULT_SHARE,
  MAX_MEMBER_EPOCHS_PER_SCOPE,
  MAX_OPAQUE_VAULT_ENTRIES,
  MAX_ALT_INDEX,
} from './channelKeyring';
export type {
  ChannelKeySource,
  ChannelKeyPair,
  ChannelKeyPutOptions,
  ChannelKeyMarkOptions,
  ChannelKeyImportOptions,
  ChannelKeyQuery,
  ChannelKeyPruneOptions,
  ChannelKeyPruneResult,
  ChannelKeyPruneClass,
  ChannelKeyPruneClassName,
  ChannelKeyExportToken,
  ChannelKeyPreparedExport,
  ChannelKeyLegacyQuery,
  ChannelKeyPutResult,
  ChannelKeyMarkResult,
  ChannelKeyInfo,
  ChannelKeyHeld,
  ChannelKeyringOptions,
  ChannelKeyringErrorCode,
} from './channelKeyring';
export * from './types';
export {
  extractHashtags,
  normalizeHashtag,
  parseMessageContent,
  applyFormatting,
  pingNode,
  discoverAndPingNodes,
  validateNodeUrl,
  DEFAULT_NODE_URL,
  canPost,
  CHANNEL_TYPE_PUBLIC,
  CHANNEL_TYPE_READ_PUBLIC,
  CHANNEL_TYPE_PRIVATE,
} from './utils';
export type { TextSegment, NodeWithPing } from './utils';
export {
  discoverNodesViaSc,
  discoverNodeUrlsViaSc,
  getActiveNodeCount,
  SC_NETWORKS,
} from './sc_discovery';
export type {
  ScNetwork,
  ScNetworkConfig,
  ScDiscoveredNode,
  ScDiscoveryOptions,
} from './sc_discovery';
export {
  getUserRegisteredAt,
  getRegistrationFee,
  getNodeFeeShareBps,
  getNodeEarnings,
  getTotalUnclaimedNodeEarnings,
  getChannelInfo,
  getEscalatedCanonical,
  getFinalCanonicalAnchor,
  getEligibleAgreementCount,
  getTenuredVotesAt,
  TRUSTED_TENURED_SHARE,
  TRUST_BOUNDARY_BLOCKS,
  ANCHOR_SETTLE_BLOCKS,
  TRUSTED_TENURED_VOTES,
} from './sc_queries';
export type { ScQueryOptions, ScChannelInfo } from './sc_queries';
// Anchored state inclusion proofs (sdk-js 0.69.0, l2-node 0.147.0+).
export {
  STATE_SUBTREES,
  verifyStateProof,
  verifyStateProofOnChain,
  stateRecordLeaf,
  stateRootFromPath,
  frameStateRoot,
  hashStateLeaf,
  stateRecordKey,
} from './stateProof';
export type {
  StateSubtree,
  StateProof,
  StateProofSubtree,
  StateProofQuery,
  StateProofVerdict,
  StateProofExpectation,
} from './stateProof';
// Share links / message permalinks (sdk-js 0.71.0; `around` needs l2-node 0.150.0+).
export {
  PERMALINK_BASE,
  PERMALINK_NATIVE_PREFIX,
  buildPermalink,
  parsePermalink,
  normalizeMsgId,
  isPermalinkNodeUrl,
} from './permalink';
export type { PermalinkTarget, BuildPermalinkOptions, ParsePermalinkOptions } from './permalink';
