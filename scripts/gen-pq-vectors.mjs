// Generates fixtures/pq-vectors.json (protocol §8.1.7) from the built SDK
// (`npm run build` first) and the official X-Wing draft-10 vectors.
//
//   node scripts/gen-pq-vectors.mjs <xwing test-vectors.json> > fixtures/pq-vectors.json
//
// Every value below is composed from primitives (HKDF, XChaCha20-Poly1305,
// X-Wing, msgpack) rather than read back from the high-level seal/wrap
// functions, and the script then checks that those functions produce the same
// bytes, so the file pins the construction and not just one implementation.
// The file is frozen once committed: regenerate only for a deliberate change,
// and copy it to l2-node/tests/fixtures/pq/vectors.json in the same change.
import { readFileSync } from 'node:fs';
import { encode } from '@msgpack/msgpack';
import { keccak_256 } from '@noble/hashes/sha3.js';
import * as sdk from '../dist/index.mjs';

const hex = (b) => Buffer.from(b).toString('hex');
const unhex = (h) => Uint8Array.from(Buffer.from(h, 'hex'));
const utf8 = (s) => new TextEncoder().encode(s);
const fill = (n, f) => Uint8Array.from({ length: n }, (_, i) => f(i) & 0xff);
const cat = (...p) => Uint8Array.from(p.flatMap((x) => [...x]));
const eq = (a, b) => hex(a) === hex(b);
function must(cond, what) {
  if (!cond) throw new Error(`generator self-check failed: ${what}`);
}

const official = JSON.parse(readFileSync(process.argv[2], 'utf8'));

// --- xwing -------------------------------------------------------------------------
const xwing = official.map((v) => ({ seed: v.seed, pk: v.pk, eseed: v.eseed, ct: v.ct, ss: v.ss }));
for (const v of xwing) {
  must(hex(sdk.xwingKeygen(unhex(v.seed))) === v.pk, 'xwing keygen');
  const e = sdk.xwingEncaps(unhex(v.pk), unhex(v.eseed));
  must(hex(e.ct) === v.ct && hex(e.ss) === v.ss, 'xwing encaps');
  must(hex(sdk.xwingDecaps(unhex(v.seed), unhex(v.ct))) === v.ss, 'xwing decaps');
}

// --- xwing_negative ----------------------------------------------------------------
const v0 = xwing[0];
const ct0 = unhex(v0.ct);
const lowOrderCt = cat(ct0.subarray(0, 1088), new Uint8Array(32));
const flipM = ct0.slice();
flipM[0] ^= 1;
const flipX = ct0.slice();
flipX[1088] ^= 1;
const lowOrderPk = cat(unhex(v0.pk).subarray(0, 1184), new Uint8Array(32));
const badModulusPk = unhex(v0.pk);
badModulusPk[0] = 0xff; // first 12-bit coefficient = 0x?ff with the next nibble forced high
badModulusPk[1] |= 0x0f;
const xwingNegative = {
  seed: v0.seed,
  decaps: [
    { name: 'low_order_ct_x', ct: hex(lowOrderCt), ss: hex(sdk.xwingDecaps(unhex(v0.seed), lowOrderCt)) },
    { name: 'flip_ct_m_byte0', ct: hex(flipM), ss: hex(sdk.xwingDecaps(unhex(v0.seed), flipM)) },
    { name: 'flip_ct_x_byte0', ct: hex(flipX), ss: hex(sdk.xwingDecaps(unhex(v0.seed), flipX)) },
  ],
  encaps_refused: [
    { name: 'low_order_pk_x', pk: hex(lowOrderPk), eseed: v0.eseed },
    { name: 'ml_kem_modulus', pk: hex(badModulusPk), eseed: v0.eseed },
  ],
};
for (const d of xwingNegative.decaps) must(d.ss !== v0.ss, `${d.name} differs`);
for (const r of xwingNegative.encaps_refused) {
  let threw = false;
  try {
    sdk.xwingEncaps(unhex(r.pk), unhex(r.eseed));
  } catch {
    threw = true;
  }
  must(threw, `${r.name} refused`);
}

// --- wrap_v2 -----------------------------------------------------------------------
const WRAP_LABEL = utf8('ogmara-keywrap-v2');
function wrapInfo(scopeKind, epoch, deviceId) {
  const e = new Uint8Array(8);
  new DataView(e.buffer).setBigUint64(0, BigInt(epoch));
  return cat(WRAP_LABEL, [scopeKind], e, deviceId);
}
const recipientSeed = unhex(xwing[1].seed);
const recipientPk = unhex(xwing[1].pk);
const wrapCases = [
  { name: 'dm', scope_kind: 0, epoch: 1, key_scope: fill(32, (i) => 0x10 + i) },
  { name: 'channel', scope_kind: 1, epoch: 7, key_scope: fill(32, (i) => 0xa0 + i) },
  // Exercises the high bytes of epoch_be8.
  { name: 'channel_epoch_above_2_32', scope_kind: 1, epoch: 2 ** 32 + 5, key_scope: fill(32, (i) => 0x33 ^ i) },
].map((c) => {
  const eseed = fill(64, (i) => 3 * i + 1);
  const nonce = fill(24, (i) => 0x50 + i);
  const key = fill(32, (i) => 0xc0 ^ i);
  const deviceId = fill(32, (i) => 0x77 - i);
  const { ct, ss } = sdk.xwingEncaps(recipientPk, eseed);
  const wk = sdk.hkdfSha256(ss, c.key_scope, wrapInfo(c.scope_kind, c.epoch, deviceId), 32);
  const wrapped = sdk.aeadEncrypt(wk, nonce, key, cat(WRAP_LABEL, ct));
  const binding = { keyScope: c.key_scope, scopeKind: c.scope_kind, epoch: c.epoch, deviceId };
  const viaSdk = sdk.wrapKeyV2With(key, recipientPk, binding, eseed, nonce);
  must(eq(viaSdk.kemCt, ct) && eq(viaSdk.wrapped, wrapped), `wrap_v2 ${c.name} matches wrapKeyV2With`);
  must(eq(sdk.unwrapKeyV2(viaSdk, recipientSeed, binding), key), `wrap_v2 ${c.name} unwraps`);
  return {
    name: c.name,
    seed: hex(recipientSeed),
    eseed: hex(eseed),
    key_scope: hex(c.key_scope),
    scope_kind: c.scope_kind,
    epoch: c.epoch,
    device_id: hex(deviceId),
    nonce: hex(nonce),
    key: hex(key),
    kem_ct: hex(ct),
    wk_keccak256: hex(keccak_256(wk)),
    wrapped: hex(wrapped),
  };
});

// --- wrap_v2_negative --------------------------------------------------------------
// `open` cases: the channel wrap above opened with one input changed; every one
// must fail the AEAD (never throw anything else first, never return a key).
// `node` cases: payload shapes and the node's verdict (§8.1.5, §8.1.6).
const wrapV2Negative = {
  base: 'channel',
  open: [
    { name: 'wrong_epoch', epoch: 8 },
    { name: 'wrong_device_id', device_id: hex(fill(32, (i) => 0x78 - i)) },
    { name: 'wrong_scope_kind', scope_kind: 0 },
    { name: 'wrong_key_scope', key_scope: hex(fill(32, (i) => 0xa1 + i)) },
    { name: 'wrong_aad_kem_ct_flipped', kem_ct_flip_byte: 0 },
    { name: 'truncated_kem_ct', kem_ct_truncate_to: 1119 },
  ],
  node: [
    { name: 'v2_nonzero_eph_pub', wrap_alg: 1, eph_pub_nonzero: true, expect: 'invalid' },
    { name: 'unknown_wrap_alg_2', wrap_alg: 2, expect: 'unsupported_wrap_alg' },
    { name: 'dm_v2_without_key_ts', wrap_alg: 1, scope_kind: 0, key_ts: null, expect: 'invalid' },
  ],
};
{
  const base = wrapCases[1];
  for (const c of wrapV2Negative.open) {
    let kemCt = unhex(base.kem_ct);
    if (c.kem_ct_flip_byte !== undefined) kemCt[c.kem_ct_flip_byte] ^= 1;
    if (c.kem_ct_truncate_to !== undefined) kemCt = kemCt.slice(0, c.kem_ct_truncate_to);
    const binding = {
      keyScope: unhex(c.key_scope ?? base.key_scope),
      scopeKind: c.scope_kind ?? base.scope_kind,
      epoch: c.epoch ?? base.epoch,
      deviceId: unhex(c.device_id ?? base.device_id),
    };
    let opened = true;
    try {
      sdk.unwrapKeyV2({ kemCt, nonce: unhex(base.nonce), wrapped: unhex(base.wrapped) }, recipientSeed, binding);
    } catch {
      opened = false;
    }
    must(!opened, `wrap_v2_negative ${c.name}`);
  }
}

// --- binding_v2 --------------------------------------------------------------------
const WALLET_SEED = '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60'; // RFC 8032 test 1
const wallet = await sdk.WalletSigner.fromHex(WALLET_SEED);
const encPriv = fill(32, (i) => 0x31 + i);
const encPub = hex(sdk.x25519Public(encPriv));
const deviceIdHex = hex(fill(32, (i) => 0xd0 ^ i));
const kemSeed = unhex(xwing[2].seed);
const kemPubHex = sdk.kemPublicKeyHex(kemSeed);
must(kemPubHex === xwing[2].pk, 'kem_pub of vector 2 seed');
const bindTs = 1_800_000_000_000;
const claimV2 = sdk.encBindClaimV2(encPub, deviceIdHex, sdk.KEM_ALG_XWING, kemPubHex, wallet.address, bindTs, 'testnet');
const claimV1 = sdk.encBindClaim(encPub, deviceIdHex, wallet.address, bindTs, 'testnet');
const kemPubKeccak = hex(keccak_256(unhex(kemPubHex)));
must(
  claimV2 ===
    `ogmara-enc-bind-v2:testnet:${encPub}:${deviceIdHex}:1:${kemPubKeccak}:${wallet.address}:${bindTs}`,
  'binding_v2 claim composition',
);
must(claimV1 !== claimV2, 'v1 and v2 claims differ');
const bindingV2 = {
  network: 'testnet',
  wallet_seed: WALLET_SEED,
  wallet: wallet.address,
  enc_priv: hex(encPriv),
  enc_pub: encPub,
  device_id: deviceIdHex,
  kem_alg: 1,
  kem_seed: hex(kemSeed),
  kem_pub: kemPubHex,
  timestamp: bindTs,
  kem_pub_keccak256: kemPubKeccak,
  claim_v2: claimV2,
  claim_v1: claimV1,
  wallet_signature_v2: hex(await wallet.signKleverMessage(utf8(claimV2))),
};

// --- vault_v2 ----------------------------------------------------------------------
// The signature is the independent Klever vector of auth.test.ts (wallet =
// RFC 8032 test 1 key, message "ogmara-keyvault-v1").
const vaultSig = unhex(hex(await wallet.signKleverMessage(utf8('ogmara-keyvault-v1'))));
must(
  hex(vaultSig) ===
    '44859923e3a7909629af0d76407b171105ff47f79da5cff0c9a4da314d232d68cc02dff5fc82a9ef2123ce9b50e60c4b8a038476580760560e07557303cab10d',
  'vault signature = independent Klever vector',
);
const KEK_INFO = utf8('ogmara-vault-kek-v2');
const sigKek = sdk.hkdfSha256(vaultSig, utf8('ogmara-keyvault-v2-sig'), KEK_INFO, 32);
const v1Bk = sdk.deriveVaultBackupKey(vaultSig);
const keks = sdk.deriveVaultKeksFromSig(vaultSig);
must(eq(keks.v2SigKek, sigKek) && eq(keks.v1Bk, v1Bk), 'deriveVaultKeksFromSig');
const codeBytes = fill(20, (i) => 0x5a + 7 * i);
const recoveryKek = sdk.hkdfSha256(codeBytes, utf8('ogmara-keyvault-v2-recovery'), KEK_INFO, 32);
must(eq(sdk.recoveryCodeKek(codeBytes), recoveryKek), 'recoveryCodeKek');
const display = sdk.formatRecoveryCode(codeBytes);
const vrk = fill(32, (i) => 0xe0 + i);
const slotAad = (kind, id) => cat(utf8('ogmara-vault-slot-v2'), [kind], id);
const walletPub = unhex(wallet.publicKeyHex);
const recoveryId = fill(16, (i) => 0x90 + i);
const sigNonce = fill(24, (i) => 0x11 * (i % 15));
const recNonce = fill(24, (i) => 0xf0 - i);
const reservedSlot = { kind: 3, id: fill(8, (i) => i + 1), nonce: fill(24, (i) => i), wrappedVrk: fill(48, (i) => 0xaa ^ i) };
const slots = [
  { kind: 1, id: walletPub, nonce: sigNonce, wrappedVrk: sdk.aeadEncrypt(sigKek, sigNonce, vrk, slotAad(1, walletPub)) },
  {
    kind: 2,
    id: recoveryId,
    nonce: recNonce,
    wrappedVrk: sdk.aeadEncrypt(recoveryKek, recNonce, vrk, slotAad(2, recoveryId)),
  },
  reservedSlot,
];
const header = new Uint8Array(
  encode({ v: 2, slots: slots.map((s) => ({ kind: s.kind, id: s.id, nonce: s.nonce, wrapped_vrk: s.wrappedVrk })) }),
);
must(eq(sdk.encodeVaultV2Header({ v: 2, slots }), header), 'encodeVaultV2Header');
const bodyKey = sdk.hkdfSha256(vrk, new Uint8Array(0), utf8('ogmara-keyvault-v2-body'), 32);
const keyring = {
  conv: { [`${'ab'.repeat(32)}:1:${wallet.address}`]: fill(32, (i) => 0x01 + i) },
  chan: { [`${'cd'.repeat(32)}:3`]: fill(32, (i) => 0x80 + i) },
};
const bodyNonce = fill(24, (i) => 0x20 + 3 * i);
const plaintext = sdk.keyringToPlaintext(keyring);
const encryptedVault = sdk.aeadEncrypt(bodyKey, bodyNonce, plaintext, cat(utf8('ogmara-keyvault-v2'), keccak_256(header)));
const record = { header, nonce: bodyNonce, encrypted_vault: encryptedVault, format_version: 2 };
for (const [what, unlock] of [
  ['sig', { sig: { kek: sigKek, walletPubkey: walletPub } }],
  ['recovery', { recoveryCode: codeBytes }],
]) {
  const r = sdk.openKeyVaultV2(record, unlock);
  must(r.status === 'opened' && eq(r.vrk, vrk) && r.header.slots.length === 3, `vault opens via ${what}`);
}

function headerHex(v, slotList) {
  return hex(encode({ v, slots: slotList.map((s) => ({ kind: s.kind, id: s.id, nonce: s.nonce, wrapped_vrk: s.wrappedVrk })) }));
}
const okSlot = slots[0];
const needsUpdate = [
  { name: 'version_3', header: headerHex(3, [okSlot]) },
  {
    name: 'slots_17',
    header: headerHex(
      2,
      Array.from({ length: 17 }, (_, i) => ({ ...reservedSlot, id: Uint8Array.of(i + 1) })),
    ),
  },
  { name: 'id_33_bytes', header: headerHex(2, [{ ...okSlot, id: fill(33, (i) => i) }]) },
  { name: 'wrapped_vrk_47_bytes', header: headerHex(2, [{ ...okSlot, wrappedVrk: okSlot.wrappedVrk.slice(0, 47) }]) },
  { name: 'zero_slots', header: headerHex(2, []) },
  { name: 'duplicate_kind_id', header: headerHex(2, [okSlot, okSlot]) },
  { name: 'nonce_23_bytes', header: headerHex(2, [{ ...okSlot, nonce: okSlot.nonce.slice(0, 23) }]) },
  {
    name: 'unknown_slot_field',
    header: hex(encode({ v: 2, slots: [{ kind: okSlot.kind, id: okSlot.id, nonce: okSlot.nonce, wrapped_vrk: okSlot.wrappedVrk, kdf: 1 }] })),
  },
  {
    name: 'unknown_header_field',
    header: hex(encode({ v: 2, slots: [{ kind: okSlot.kind, id: okSlot.id, nonce: okSlot.nonce, wrapped_vrk: okSlot.wrappedVrk }], ext: 1 })),
  },
  { name: 'not_a_map', header: hex(encode([2, []])) },
  { name: 'does_not_parse', header: 'c1' },
];
for (const n of needsUpdate) {
  const r = sdk.openKeyVaultV2({ ...record, header: unhex(n.header) }, { sig: { kek: sigKek, walletPubkey: walletPub } });
  must(r.status === 'needs_update', `needs_update ${n.name}`);
}

// Bodies that authenticate under the VRK but are not exactly { conv?, chan? }
// of 32-byte bin values: needs_update (same header and nonce as the record).
const needsUpdateBody = [
  { name: 'unknown_top_level_field', body: { conv: {}, chan: {}, extra: 1 } },
  { name: 'entry_not_32_bytes', body: { conv: { k: fill(48, (i) => i) }, chan: {} } },
  { name: 'not_a_map', body: [1, 2] },
].map((c) => ({
  name: c.name,
  encrypted_vault: hex(
    sdk.aeadEncrypt(bodyKey, bodyNonce, new Uint8Array(encode(c.body)), cat(utf8('ogmara-keyvault-v2'), keccak_256(header))),
  ),
}));
for (const n of needsUpdateBody) {
  const r = sdk.openKeyVaultV2({ ...record, encrypted_vault: unhex(n.encrypted_vault) }, { recoveryCode: codeBytes });
  must(r.status === 'needs_update', `needs_update body ${n.name}`);
}

const groups = display.split('-');
const changedChar = (g) => (g[0] === '0' ? '1' : '0') + g.slice(1);
const recoveryParse = [
  { name: 'display', input: display, ok: true },
  { name: 'lowercase', input: display.toLowerCase(), ok: true },
  { name: 'spaces', input: groups.join(' '), ok: true },
  { name: 'no_separators', input: groups.join(''), ok: true },
  {
    name: 'o_i_l_substitutions',
    input: display.replace(/0/g, 'O').replace(/1/g, 'l'),
    ok: true,
  },
  { name: 'uppercase_i_for_1', input: display.replace(/1/g, 'I'), ok: true },
  { name: 'changed_char_in_code_group', input: [changedChar(groups[0]), ...groups.slice(1)].join('-'), ok: false, reason: 'checksum' },
  { name: 'wrong_checksum_group', input: [...groups.slice(0, 8), changedChar(groups[8])].join('-'), ok: false, reason: 'checksum' },
  { name: 'eight_groups_only', input: groups.slice(0, 8).join('-'), ok: false, reason: 'format' },
  { name: 'invalid_char_u', input: 'U' + display.slice(1), ok: false, reason: 'format' },
];
for (const c of recoveryParse) {
  const r = sdk.parseRecoveryCode(c.input);
  must(r.ok === c.ok && (c.ok ? eq(r.codeBytes, codeBytes) : r.reason === c.reason), `recovery parse ${c.name}`);
}
must(/[01]/.test(display), 'display contains 0 or 1 so the O/I/L case substitutes something');

const vaultV2 = {
  signature: hex(vaultSig),
  wallet_pubkey: hex(walletPub),
  v1_backup_key: hex(v1Bk),
  sig_kek: hex(sigKek),
  recovery_code_bytes: hex(codeBytes),
  recovery_code_display: display,
  recovery_kek: hex(recoveryKek),
  vrk: hex(vrk),
  body_key: hex(bodyKey),
  slots: slots.map((s) => ({ kind: s.kind, id: hex(s.id), nonce: hex(s.nonce), wrapped_vrk: hex(s.wrappedVrk) })),
  header: hex(header),
  keyring: {
    conv: Object.fromEntries(Object.entries(keyring.conv).map(([k, v]) => [k, hex(v)])),
    chan: Object.fromEntries(Object.entries(keyring.chan).map(([k, v]) => [k, hex(v)])),
  },
  plaintext: hex(plaintext),
  nonce: hex(bodyNonce),
  encrypted_vault: hex(encryptedVault),
  needs_update: needsUpdate,
  needs_update_body: needsUpdateBody,
  recovery_parse: recoveryParse,
};

// --- envelope_alg0_identity --------------------------------------------------------
const phase2 = JSON.parse(readFileSync(new URL('../fixtures/phase2-vectors.json', import.meta.url), 'utf8'));
const mapEnv = Buffer.from(phase2.cases.find((c) => c.name === 'valid_creator_invite').join, 'base64');
const { decode } = await import('@msgpack/msgpack');
const m = decode(mapEnv);
const arrayEnv = new Uint8Array(
  encode([m.version, m.msg_type, m.msg_id, m.author, m.timestamp, m.lamport_ts, m.payload, m.signature, m.relay_path]),
);
must(eq(new Uint8Array(encode(decode(mapEnv))), mapEnv), 'map form re-encodes byte-identically');
must(eq(new Uint8Array(encode(decode(arrayEnv))), arrayEnv), 'array form re-encodes byte-identically');
for (const e of [mapEnv, arrayEnv]) must((await sdk.verifyEnvelopeBytes(e, phase2.network)).ok, 'alg-0 envelope verifies');
const arrayTrailing = new Uint8Array(encode([...decode(arrayEnv), null]));
must((await sdk.verifyEnvelopeBytes(arrayTrailing, phase2.network)).reason === 'unsupported_sig_alg', 'trailing refused');
const envelopeIdentity = {
  network: phase2.network,
  unchanged: [
    { form: 'map', envelope: hex(mapEnv) },
    { form: 'array', envelope: hex(arrayEnv) },
  ],
  array_trailing_nil: { envelope: hex(arrayTrailing), pre_0156: 'decode_error', v0156: 'unsupported_sig_alg' },
};

process.stdout.write(
  JSON.stringify(
    {
      format: 'ogmara-pq-vectors-v1',
      generator: 'sdk-js scripts/gen-pq-vectors.mjs (sdk-js 0.74.0), X-Wing draft-connolly-cfrg-xwing-kem-10',
      xwing,
      xwing_negative: xwingNegative,
      wrap_v2: wrapCases,
      wrap_v2_negative: wrapV2Negative,
      binding_v2: bindingV2,
      vault_v2: vaultV2,
      envelope_alg0_identity: envelopeIdentity,
    },
    null,
    2,
  ) + '\n',
);
