/**
 * Post-quantum behaviour (sdk-js 0.74.0) beyond the fixed vectors: the
 * tweetnacl X25519 against the old ladder, the wrap dispatch (never falling
 * back), hybrid channel / DM key envelopes end to end through
 * `verifyChannelKeyWrap`, `verifyEncKeyKem`, and the `getKeyVaultV2` 404 rule.
 */
import { decode, encode } from '@msgpack/msgpack';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { WalletSigner } from './auth';
import { OgmaraClient } from './client';
import { aeadEncrypt, hkdfSha256, x25519Public } from './crypto';
import { keccak_256 } from '@noble/hashes/sha3.js';
import {
  buildChannelEpochKeyEnvelope,
  buildChannelKeyEnvelope,
  DeviceNeedsUpdateError,
  KeyScopeKind,
  unwrapKeyForDevice,
  wrapKeyForDevice,
} from './dm';
import { encBindClaimV2, generateDeviceEncKeypair, generateDeviceKemKey } from './encryption';
import { computeChannelScope } from './envelope';
import { verifyChannelKeyWrap } from './epochKey';
import { bytesToBase64 } from './invite';
import { verifyEncKeyKem } from './privateChannelProof';
import type { DeviceEncKeyRecord, KeyEnvelopeRecord } from './types';
import * as nacl from './x25519';
import * as ladder from './x25519Ladder';
import { isValidXwingPublicKey, xwingKeygen } from './xwing';
import { InvalidKemKeyError } from './dm';
import {
  PQ_ROTATION_STAGGER_MAX_MS,
  keyPredatesPqActivation,
  pqActivationMatches,
  pqKemActivationMs,
  pqRequiredAt,
  pqRotationStaggerMs,
} from './pqActivation';
import {
  generateRecoveryCode,
  mergeVaultKeyrings,
  newVaultRootKey,
  openKeyVaultV2,
  parseRecoveryCode,
  sealKeyVaultV2,
  sealRecoverySlot,
  recoveryCodeKek,
  sealSigSlot,
  sealVaultSlot,
  mintVaultV2Header,
  VAULT_SLOT_RECOVERY_CODE,
} from './keyVaultV2';

const NET = 'testnet';
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const unhex = (h: string) => Uint8Array.from(Buffer.from(h, 'hex'));

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('X25519: tweetnacl matches the vendored ladder', () => {
  it('RFC 7748 §5.2 and §6.1 vectors', () => {
    const k = unhex('a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4');
    const u = unhex('e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c');
    const want = 'c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552';
    expect(hex(nacl.scalarMult(k, u))).toBe(want);
    expect(hex(ladder.scalarMult(k, u))).toBe(want);
    const alice = unhex('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a');
    expect(hex(nacl.getPublicKey(alice))).toBe('8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a');
  });

  it('random scalars and points agree; the all-zero check stays on getSharedSecret', () => {
    for (let i = 0; i < 64; i++) {
      const a = crypto.getRandomValues(new Uint8Array(32));
      const b = crypto.getRandomValues(new Uint8Array(32));
      const pub = nacl.getPublicKey(b);
      expect(hex(nacl.getPublicKey(b))).toBe(hex(ladder.getPublicKey(b)));
      expect(hex(nacl.scalarMult(a, pub))).toBe(hex(ladder.scalarMult(a, pub)));
    }
    const k = crypto.getRandomValues(new Uint8Array(32));
    expect(nacl.isAllZero(nacl.scalarMult(k, new Uint8Array(32)))).toBe(true);
    expect(() => nacl.getSharedSecret(k, new Uint8Array(32))).toThrow();
  });
});

describe('wrapKeyForDevice / unwrapKeyForDevice', () => {
  const dev = generateDeviceEncKeypair();
  const kem = generateDeviceKemKey();
  const encPub = x25519Public(dev.privateKey);
  const kemPub = unhex(kem.kemPubHex);
  const key = new Uint8Array(32).fill(5);
  const target = { keyScope: new Uint8Array(32).fill(1), scopeKind: KeyScopeKind.Channel, epoch: 4, deviceId: 'cd'.repeat(32) };
  const keys = { encPriv: dev.privateKey, kemSeed: kem.seed };

  it('hybrid when a kemPub is given, classic otherwise, refused when pqRequired', () => {
    const v2 = wrapKeyForDevice(key, { encPub, kemPub }, target, { pqRequired: true }) as any;
    expect(v2.kemCt).toHaveLength(1120);
    expect(unwrapKeyForDevice({ ephPub: new Uint8Array(32), ...v2, wrapAlg: 1 }, keys, target)).toEqual(key);
    const v1 = wrapKeyForDevice(key, { encPub }, target, { pqRequired: false }) as any;
    expect(v1.kemCt).toBeUndefined();
    expect(unwrapKeyForDevice(v1, keys, target)).toEqual(key);
    expect(() => wrapKeyForDevice(key, { encPub }, target, { pqRequired: true })).toThrow(DeviceNeedsUpdateError);
  });

  it('never falls back between algorithms', () => {
    const v2 = wrapKeyForDevice(key, { encPub, kemPub }, target, { pqRequired: true }) as any;
    const v1 = wrapKeyForDevice(key, { encPub }, target, { pqRequired: false }) as any;
    // A v2 wrap presented as classic (with a VALID eph_pub, so only the
    // missing fallback makes it fail), a classic one with a kem_ct, an unknown alg, no seed.
    const validEph = x25519Public(generateDeviceEncKeypair().privateKey);
    expect(() => unwrapKeyForDevice({ ephPub: validEph, nonce: v2.nonce, wrapped: v2.wrapped }, keys, target)).toThrow();
    // ...and a classic wrap presented as hybrid with a real kem_ct.
    expect(() =>
      unwrapKeyForDevice({ ephPub: new Uint8Array(32), nonce: v1.nonce, wrapped: v1.wrapped, wrapAlg: 1, kemCt: v2.kemCt }, keys, target),
    ).toThrow();
    expect(() => unwrapKeyForDevice({ ...v1, kemCt: v2.kemCt }, keys, target)).toThrow(/without wrap_alg/);
    expect(() => unwrapKeyForDevice({ ephPub: new Uint8Array(32), ...v2, wrapAlg: 2 }, keys, target)).toThrow(/unsupported/);
    expect(() => unwrapKeyForDevice({ ephPub: new Uint8Array(32), ...v2, wrapAlg: 1 }, { encPriv: dev.privateKey }, target)).toThrow(
      /no KEM key/,
    );
    // Bound to epoch, scope kind and device.
    for (const t of [{ ...target, epoch: 5 }, { ...target, scopeKind: 0 }, { ...target, deviceId: 'ce'.repeat(32) }]) {
      expect(() => unwrapKeyForDevice({ ephPub: new Uint8Array(32), ...v2, wrapAlg: 1 }, keys, t)).toThrow();
    }
  });
});

function recordOf(envBytes: Uint8Array, author: string): KeyEnvelopeRecord {
  const env = decode(envBytes) as any;
  const p = decode(env.payload) as any;
  return {
    eph_pub: hex(p.eph_pub),
    nonce: hex(p.nonce),
    wrapped: hex(p.wrapped),
    epoch: Number(p.epoch),
    scope_kind: p.scope_kind,
    author,
    timestamp: Number(env.timestamp),
    key_commitment: p.key_commitment ? hex(p.key_commitment) : undefined,
    key_ts: p.key_ts !== undefined ? Number(p.key_ts) : undefined,
    wrap_alg: p.wrap_alg ?? undefined,
    kem_ct: p.kem_ct ? hex(p.kem_ct) : undefined,
    msg_id: hex(env.msg_id),
    signed_envelope: bytesToBase64(envBytes),
  };
}

describe('hybrid channel key envelope', () => {
  async function setup() {
    const author = await WalletSigner.generate();
    author.network = NET;
    const me = await WalletSigner.generate();
    const dev = generateDeviceEncKeypair();
    const kem = generateDeviceKemKey();
    const deviceId = 'ab'.repeat(32);
    const key = new Uint8Array(32).fill(7);
    const env = await buildChannelEpochKeyEnvelope(author, {
      channelId: 9,
      epoch: 2,
      key,
      keyTs: Date.now() - 1000,
      target: me.address,
      deviceId,
      encPub: x25519Public(dev.privateKey),
      kemPub: unhex(kem.kemPubHex),
    });
    const ctx = {
      self: me.address,
      deviceId,
      network: NET,
      channelId: 9,
      encPriv: dev.privateKey,
      kemSeed: kem.seed,
      isVerifiedMember: () => true,
    };
    return { author, env, ctx, key };
  }

  it('carries a zero eph_pub, wrap_alg 1 and kem_ct last, and verifies + unwraps', async () => {
    const s = await setup();
    const p = decode((decode(s.env) as any).payload) as Record<string, unknown>;
    expect(Object.keys(p).slice(-4)).toEqual(['key_commitment', 'key_ts', 'wrap_alg', 'kem_ct']);
    expect(p.wrap_alg).toBe(1);
    expect((p.eph_pub as Uint8Array).every((b) => b === 0)).toBe(true);
    const v = await verifyChannelKeyWrap(recordOf(s.env, s.author.address), s.ctx);
    expect(v.ok && hex(v.wrap.key)).toBe(hex(s.key));
  });

  it('fails closed on a record that disagrees with the signed wrap, or without the seed', async () => {
    const s = await setup();
    const rec = recordOf(s.env, s.author.address);
    expect((await verifyChannelKeyWrap({ ...rec, wrap_alg: undefined }, s.ctx)).ok).toBe(false);
    const flipped = rec.kem_ct!.slice(0, -2) + (rec.kem_ct!.endsWith('00') ? '01' : '00');
    expect(await verifyChannelKeyWrap({ ...rec, kem_ct: flipped }, s.ctx)).toEqual({ ok: false, reason: 'record_wrap_mismatch' });
    expect((await verifyChannelKeyWrap(rec, { ...s.ctx, kemSeed: undefined })).ok).toBe(false);
  });

  it('a DM-scope hybrid wrap needs keyTs', async () => {
    const s = await WalletSigner.generate();
    s.network = NET;
    const kem = generateDeviceKemKey();
    const target = { keyScope: new Uint8Array(32).fill(3), scopeKind: KeyScopeKind.DM, epoch: 1, deviceId: 'aa'.repeat(32) };
    const wrapped = wrapKeyForDevice(new Uint8Array(32).fill(1), { encPub: new Uint8Array(32), kemPub: unhex(kem.kemPubHex) }, target, { pqRequired: true });
    const base = { keyScope: target.keyScope, scopeKind: KeyScopeKind.DM, epoch: 1, target: s.address, deviceId: target.deviceId, wrapped };
    await expect(buildChannelKeyEnvelope(s, base as never)).rejects.toThrow(/requires keyTs/);
    await expect(buildChannelKeyEnvelope(s, { ...base, keyTs: Date.now() - 1 })).resolves.toBeInstanceOf(Uint8Array);
  });
});

describe('verifyEncKeyKem', () => {
  async function row(overrides: Partial<DeviceEncKeyRecord> = {}) {
    const wallet = await WalletSigner.generate();
    const kem = generateDeviceKemKey();
    const encPub = hex(x25519Public(generateDeviceEncKeypair().privateKey));
    const deviceId = 'be'.repeat(32);
    const kemTs = 1_800_000_000_000;
    const claim = encBindClaimV2(encPub, deviceId, 1, kem.kemPubHex, wallet.address, kemTs, NET);
    const sig = await wallet.signKleverMessage(new TextEncoder().encode(claim));
    const record: DeviceEncKeyRecord = {
      enc_pub: encPub,
      device_id: deviceId,
      created_at: kemTs,
      kem_alg: 1,
      kem_pub: kem.kemPubHex,
      kem_ts: kemTs,
      kem_wallet_signature: bytesToBase64(sig),
      kem_bound: true,
      ...overrides,
    };
    return { wallet, kem, record };
  }

  it('a v2 row the node no longer marks bound is invalid, never legacy unbound', async () => {
    const { verifyEncKeyBinding } = await import('./privateChannelProof');
    const r = await row({ claim_version: 2, bound: false });
    expect(await verifyEncKeyBinding(r.record, r.wallet.address, NET)).toEqual({ status: 'invalid', reason: 'v2_not_bound' });
    expect((await verifyEncKeyBinding({ ...r.record, claim_version: undefined }, r.wallet.address, NET)).status).toBe('unbound');
  });

  it('bound for a genuine row, with the decoded kem_pub', async () => {
    const r = await row();
    const v = await verifyEncKeyKem(r.record, r.wallet.address, NET);
    expect(v.status).toBe('bound');
    if (v.status === 'bound') expect(hex(v.kemPub)).toBe(r.kem.kemPubHex);
    expect(hex(xwingKeygen(r.kem.seed))).toBe(r.kem.kemPubHex);
  });

  it('none without kem_bound; invalid on any changed field, network or wallet', async () => {
    const r = await row();
    expect((await verifyEncKeyKem({ ...r.record, kem_bound: false }, r.wallet.address, NET)).status).toBe('none');
    const other = generateDeviceKemKey().kemPubHex;
    for (const bad of [
      { kem_pub: other },
      { kem_ts: r.record.kem_ts! + 1 },
      { kem_alg: 2 },
      { device_id: 'bf'.repeat(32) },
      { revoked: true },
    ]) {
      expect((await verifyEncKeyKem({ ...r.record, ...bad }, r.wallet.address, NET)).status, JSON.stringify(Object.keys(bad))).toBe(
        'invalid',
      );
    }
    expect((await verifyEncKeyKem(r.record, r.wallet.address, 'mainnet')).status).toBe('invalid');
    expect((await verifyEncKeyKem(r.record, (await WalletSigner.generate()).address, NET)).status).toBe('invalid');
  });
});

describe('getKeyVaultV2', () => {
  function stub(status: number, body: string) {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) => {
        const health = String(url).includes('/api/v1/health');
        const text = health ? JSON.stringify({ status: 'ok', node_id: 'n1', network: NET }) : body;
        const st = health ? 200 : status;
        return {
          ok: st >= 200 && st < 300,
          status: st,
          headers: { get: () => null },
          body: null,
          json: async () => JSON.parse(text),
          text: async () => text,
        } as unknown as Response;
      }),
    );
  }
  const client = async () => new OgmaraClient({ nodeUrl: 'https://node.example' }).withSigner(await WalletSigner.generate());

  it('maps the route\'s own 404 body to not_found with the advisory head', async () => {
    stub(404, JSON.stringify({ error: 'not_found', dm_sync_head: 'complete' }));
    expect(await (await client()).getKeyVaultV2()).toEqual({ status: 'not_found', dmSyncHead: 'complete' });
    stub(404, JSON.stringify({ error: 'not_found', dm_sync_head: 'weird' }));
    expect(await (await client()).getKeyVaultV2()).toEqual({ status: 'not_found', dmSyncHead: 'unknown' });
  });

  it('any other 404 is an error, never an empty vault', async () => {
    for (const body of ['', 'Not Found', JSON.stringify({ error: 'not_found' }), JSON.stringify({ dm_sync_head: 'complete' })]) {
      stub(404, body);
      await expect((await client()).getKeyVaultV2(), body).rejects.toThrow(/404/);
    }
  });

  it('returns the vault on 200', async () => {
    const vault = { header: [1], nonce: [2], encrypted_vault: [3], format_version: 2 };
    stub(200, JSON.stringify(vault));
    expect(await (await client()).getKeyVaultV2()).toEqual({ status: 'found', vault });
  });
});

describe('bad KEM keys and wrong bindings', () => {
  const kem = generateDeviceKemKey();
  const good = unhex(kem.kemPubHex);
  const lowOrder = good.slice();
  lowOrder.fill(0, 1184);
  const badModulus = good.slice();
  badModulus[0] = 0xff;
  badModulus[1] |= 0x0f;
  const target = { keyScope: new Uint8Array(32).fill(1), scopeKind: KeyScopeKind.Channel, epoch: 4, deviceId: 'cd'.repeat(32) };

  it('isValidXwingPublicKey mirrors what encaps refuses', () => {
    expect(isValidXwingPublicKey(good)).toBe(true);
    expect(isValidXwingPublicKey(lowOrder)).toBe(false);
    expect(isValidXwingPublicKey(badModulus)).toBe(false);
    expect(isValidXwingPublicKey(good.subarray(1))).toBe(false);
  });

  it('wrapKeyForDevice throws the typed error; a bad device id throws', () => {
    for (const k of [lowOrder, badModulus]) {
      expect(() => wrapKeyForDevice(new Uint8Array(32).fill(1), { encPub: new Uint8Array(32), kemPub: k }, target, { pqRequired: true })).toThrow(
        InvalidKemKeyError,
      );
    }
    expect(() =>
      wrapKeyForDevice(new Uint8Array(32).fill(1), { encPub: new Uint8Array(32), kemPub: good }, { ...target, deviceId: 'cd' }, { pqRequired: true }),
    ).toThrow(/64 hex/);
  });

  it('the envelope builder refuses a hybrid wrap made for another epoch, scope or device', async () => {
    const s = await WalletSigner.generate();
    s.network = NET;
    const dmTarget = { ...target, scopeKind: KeyScopeKind.DM, epoch: 1 };
    const wrapped = wrapKeyForDevice(new Uint8Array(32).fill(1), { encPub: new Uint8Array(32), kemPub: good }, dmTarget, { pqRequired: true });
    const base = {
      keyScope: dmTarget.keyScope,
      scopeKind: KeyScopeKind.DM,
      epoch: 1,
      target: s.address,
      deviceId: dmTarget.deviceId,
      wrapped,
      keyTs: Date.now() - 1,
    };
    await expect(buildChannelKeyEnvelope(s, base)).resolves.toBeInstanceOf(Uint8Array);
    await expect(buildChannelKeyEnvelope(s, { ...base, epoch: 2 })).rejects.toThrow(/different scope/);
    await expect(buildChannelKeyEnvelope(s, { ...base, deviceId: 'ce'.repeat(32) })).rejects.toThrow(/different scope/);
    await expect(buildChannelKeyEnvelope(s, { ...base, keyScope: new Uint8Array(32).fill(2) })).rejects.toThrow(/different scope/);
  });

  it('verifyEncKeyKem refuses a correctly signed but unusable kem_pub', async () => {
    const wallet = await WalletSigner.generate();
    const encPub = hex(x25519Public(generateDeviceEncKeypair().privateKey));
    const deviceId = 'be'.repeat(32);
    const kemTs = 1_800_000_000_000;
    const kemPubHex = hex(lowOrder);
    const claim = encBindClaimV2(encPub, deviceId, 1, kemPubHex, wallet.address, kemTs, NET);
    const sig = await wallet.signKleverMessage(new TextEncoder().encode(claim));
    const v = await verifyEncKeyKem(
      {
        enc_pub: encPub,
        device_id: deviceId,
        created_at: kemTs,
        kem_alg: 1,
        kem_pub: kemPubHex,
        kem_ts: kemTs,
        kem_wallet_signature: bytesToBase64(sig),
        kem_bound: true,
      },
      wallet.address,
      NET,
    );
    expect(v).toEqual({ status: 'invalid', reason: 'bad_kem_key' });
  });
});

describe('PQ activation', () => {
  const TESTNET_ACTIVATION = 1_799_366_400_000; // 2027-01-08T00:00:00Z
  // Tests below pin the clock; never leave it pinned after a failed assertion.
  afterEach(() => {
    vi.useRealTimers();
  });

  it('mainnet is hybrid-only, testnet activates 2027-01-08, unknown networks fail closed', () => {
    expect(pqKemActivationMs('mainnet')).toBe(0);
    expect(pqKemActivationMs('testnet')).toBe(TESTNET_ACTIVATION);
    expect(new Date(TESTNET_ACTIVATION).toISOString()).toBe('2027-01-08T00:00:00.000Z');
    expect(pqRequiredAt('mainnet', 1)).toBe(true);
    expect(pqRequiredAt('testnet', TESTNET_ACTIVATION - 1)).toBe(false);
    expect(pqRequiredAt('testnet', TESTNET_ACTIVATION)).toBe(true);
    expect(pqRequiredAt('devnet', 1)).toBe(true);
    expect(pqRequiredAt(undefined, 1)).toBe(true);
  });

  it('matches the node only on the same value; an omitted value means unset', () => {
    expect(pqActivationMatches({}, 'testnet')).toBe(false);
    expect(pqActivationMatches({ pq_kem_activation_ms: 5 }, 'testnet')).toBe(false);
    expect(pqActivationMatches({ pq_kem_activation_ms: TESTNET_ACTIVATION }, 'testnet')).toBe(true);
    expect(pqActivationMatches({ pq_kem_activation_ms: 0 }, 'mainnet')).toBe(true);
    expect(pqActivationMatches({}, 'mainnet')).toBe(false);
  });

  it('keyPredatesPqActivation: testnet keys before the instant (or without key_ts) predate it; never on mainnet', () => {
    expect(keyPredatesPqActivation('testnet', TESTNET_ACTIVATION - 1)).toBe(true);
    expect(keyPredatesPqActivation('testnet', TESTNET_ACTIVATION)).toBe(false);
    expect(keyPredatesPqActivation('testnet', null)).toBe(true);
    expect(keyPredatesPqActivation('testnet', undefined)).toBe(true);
    expect(keyPredatesPqActivation('testnet', -5)).toBe(true);
    expect(keyPredatesPqActivation('mainnet', 1)).toBe(false);
    expect(keyPredatesPqActivation('mainnet', null)).toBe(false);
    expect(keyPredatesPqActivation('devnet', 1)).toBe(false); // unknown = active from 0: no rotation
  });

  it('pqRotationStaggerMs: u64_be(Keccak-256(scope || wallet)[0..8]) mod 600000, deterministic', () => {
    const scope = new Uint8Array(32).fill(7);
    const wallet = 'klv1example';
    const h = keccak_256(new Uint8Array([...scope, ...new TextEncoder().encode(wallet)]));
    let v = 0n;
    for (let i = 0; i < 8; i++) v = (v << 8n) | BigInt(h[i]!);
    expect(pqRotationStaggerMs(scope, wallet)).toBe(Number(v % 600_000n));
    expect(pqRotationStaggerMs(scope, wallet)).toBeLessThan(PQ_ROTATION_STAGGER_MAX_MS);
    expect(pqRotationStaggerMs(scope, 'klv1other')).not.toBe(pqRotationStaggerMs(scope, wallet));
  });

  it('buildChannelEpochKeyEnvelope defaults pqRequired from the CONFIGURED network, never the signer\'s', async () => {
    // A day before the testnet activation: testnet still allows classic wraps.
    vi.useFakeTimers({ now: TESTNET_ACTIVATION - 86_400_000, toFake: ['Date'] });
    const author = await WalletSigner.generate();
    // The signer's network comes from the node; it must not open the gate.
    author.network = NET;
    const params = {
      channelId: 9,
      epoch: 2,
      key: new Uint8Array(32).fill(7),
      keyTs: Date.now() - 1000,
      target: author.address,
      deviceId: 'ab'.repeat(32),
      encPub: x25519Public(generateDeviceEncKeypair().privateKey),
    };
    await expect(buildChannelEpochKeyEnvelope(author, params)).rejects.toThrow(DeviceNeedsUpdateError);
    await expect(buildChannelEpochKeyEnvelope(author, { ...params, network: 'mainnet' })).rejects.toThrow(DeviceNeedsUpdateError);
    await expect(buildChannelEpochKeyEnvelope(author, { ...params, network: NET })).resolves.toBeInstanceOf(Uint8Array);
    await expect(buildChannelEpochKeyEnvelope(author, { ...params, pqRequired: false })).resolves.toBeInstanceOf(Uint8Array);
    // From the activation instant testnet refuses a classic wrap too.
    vi.setSystemTime(TESTNET_ACTIVATION + 1000);
    await expect(
      buildChannelEpochKeyEnvelope(author, { ...params, keyTs: TESTNET_ACTIVATION, network: NET }),
    ).rejects.toThrow(DeviceNeedsUpdateError);
    vi.useRealTimers();
  });

  it('the DM / generic builder refuses a classic wrap unless the configured network allows it', async () => {
    vi.useFakeTimers({ now: TESTNET_ACTIVATION - 86_400_000, toFake: ['Date'] });
    const s = await WalletSigner.generate();
    s.network = NET;
    const target = { keyScope: new Uint8Array(32).fill(3), scopeKind: KeyScopeKind.DM, epoch: 1, deviceId: 'aa'.repeat(32) };
    const wrapped = wrapKeyForDevice(new Uint8Array(32).fill(1), { encPub: x25519Public(generateDeviceEncKeypair().privateKey) }, target, {
      pqRequired: false,
    });
    const base = { keyScope: target.keyScope, scopeKind: KeyScopeKind.DM, epoch: 1, target: s.address, deviceId: target.deviceId, wrapped, keyTs: Date.now() - 1 };
    await expect(buildChannelKeyEnvelope(s, { ...base, keyTs: undefined } as never)).rejects.toThrow(/requires keyTs/);
    await expect(buildChannelKeyEnvelope(s, base)).rejects.toThrow(DeviceNeedsUpdateError);
    await expect(buildChannelKeyEnvelope(s, { ...base, network: 'mainnet' })).rejects.toThrow(DeviceNeedsUpdateError);
    await expect(buildChannelKeyEnvelope(s, { ...base, network: NET })).resolves.toBeInstanceOf(Uint8Array);
    vi.useRealTimers();
  });

  it('a client pinned to one network refuses a node that reports another', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        const text = JSON.stringify({ status: 'ok', node_id: 'n1', network: 'testnet' });
        return { ok: true, status: 200, headers: { get: () => null }, body: null, json: async () => JSON.parse(text), text: async () => text } as unknown as Response;
      }),
    );
    const c = new OgmaraClient({ nodeUrl: 'https://node.example', expectedNetwork: 'mainnet' }).withSigner(await WalletSigner.generate());
    await expect(c.getNetwork()).rejects.toThrow(/does not match/);
    const ok = new OgmaraClient({ nodeUrl: 'https://node.example', expectedNetwork: 'testnet' });
    await expect(ok.getNetwork()).resolves.toBe('testnet');
  });

});

describe('vault v2 helpers', () => {
  it('mergeVaultKeyrings returns copies: wiping the inputs leaves the result intact', () => {
    const a = { conv: { x: new Uint8Array(32).fill(1) }, chan: {} as Record<string, Uint8Array> };
    const b = { conv: { x: new Uint8Array(32).fill(2), y: new Uint8Array(32).fill(3) }, chan: { z: new Uint8Array(32).fill(4) } };
    const m = mergeVaultKeyrings(a, b);
    expect(m.conflicts).toEqual(['conv:x']);
    for (const k of [a.conv.x, b.conv.x, b.conv.y, b.chan.z]) k.fill(0);
    expect(m.keyring.conv.x![0]).toBe(1);
    expect(m.keyring.conv.y![0]).toBe(3);
    expect(m.keyring.chan.z![0]).toBe(4);
  });

  it('a generated recovery code round-trips through its display form and opens its slot', () => {
    const { codeBytes, display } = generateRecoveryCode();
    const parsed = parseRecoveryCode(display.toLowerCase().replace(/-/g, ' '));
    expect(parsed.ok && hex(parsed.codeBytes)).toBe(hex(codeBytes));
    const vrk = newVaultRootKey();
    const header = { v: 2 as const, slots: [sealRecoverySlot(codeBytes, vrk)] };
    const keyring = { conv: { k: new Uint8Array(32).fill(9) }, chan: {} };
    const sealed = sealKeyVaultV2(vrk, header, keyring, { recoveryCode: codeBytes });
    const r = openKeyVaultV2(sealed, { recoveryCode: codeBytes });
    expect(r.status === 'opened' && hex(r.vrk)).toBe(hex(vrk));
    const unreadable = openKeyVaultV2(sealed, { recoveryCode: new Uint8Array(19) });
    expect(unreadable.status).toBe('unreadable');
    // The decoded remote header comes back for a Replace mint (never pass null there).
    expect(unreadable.status === 'unreadable' && unreadable.header.slots).toHaveLength(1);
    expect(openKeyVaultV2({ ...sealed, nonce: new Uint8Array(23) }, { recoveryCode: codeBytes }).status).toBe('needs_update');
    // A malformed node response never throws.
    for (const bad of [{ header: null }, { nonce: 'x' }, { encrypted_vault: [1, 300] }]) {
      expect(openKeyVaultV2({ ...sealed, ...bad } as never, { recoveryCode: codeBytes }).status, JSON.stringify(bad)).toBe('needs_update');
    }
  });

  it('refuses to seal a VRK no usable slot opens to', () => {
    const { codeBytes } = generateRecoveryCode();
    const header = { v: 2 as const, slots: [sealRecoverySlot(codeBytes, newVaultRootKey())] };
    expect(() => sealKeyVaultV2(newVaultRootKey(), header, { conv: {}, chan: {} }, { recoveryCode: codeBytes })).toThrow(/no slot/);
    expect(() => sealKeyVaultV2(newVaultRootKey(), header, { conv: {}, chan: {} }, {})).toThrow(/no slot/);
  });

  it('a stale slot does not hide a good one; sealing refuses a slot that opens to another VRK', () => {
    const wallet = new Uint8Array(32).fill(4);
    const sigKek = new Uint8Array(32).fill(6);
    const { codeBytes } = generateRecoveryCode();
    const vrk = newVaultRootKey();
    // A recovery slot under the same code holding an OLDER VRK, ordered first.
    const stale = sealVaultSlot(recoveryCodeKek(codeBytes), VAULT_SLOT_RECOVERY_CODE, new Uint8Array(16).fill(1), newVaultRootKey());
    const good = sealRecoverySlot(codeBytes, vrk);
    const sig = sealSigSlot(sigKek, wallet, vrk);
    const keyring = { conv: {}, chan: { c: new Uint8Array(32).fill(5) } };
    const header = { v: 2 as const, slots: [stale, good, sig] };
    expect(() => sealKeyVaultV2(vrk, header, keyring, { recoveryCode: codeBytes })).toThrow(/no slot/);
    // Sealed by a device that only holds the SIG key (the stale slot is not usable to it).
    const sealed = sealKeyVaultV2(vrk, header, keyring, { sig: { kek: sigKek, walletPubkey: wallet } });
    const r = openKeyVaultV2(sealed, { recoveryCode: codeBytes });
    expect(r.status === 'opened' && hex(r.vrk)).toBe(hex(vrk));
  });

  it('mintVaultV2Header keeps only SIG + the new recovery slot and refuses unknown kinds', () => {
    const vrk = newVaultRootKey();
    const sig = sealSigSlot(new Uint8Array(32).fill(6), new Uint8Array(32).fill(4), vrk);
    const rec = sealRecoverySlot(generateRecoveryCode().codeBytes, vrk);
    const oldRec = sealRecoverySlot(generateRecoveryCode().codeBytes, newVaultRootKey());
    expect(mintVaultV2Header(sig, rec, { v: 2, slots: [oldRec] }).slots).toEqual([sig, rec]);
    expect(mintVaultV2Header(sig, undefined, null).slots).toEqual([sig]);
    const reserved = { kind: 3, id: Uint8Array.of(1), nonce: new Uint8Array(24), wrappedVrk: new Uint8Array(48) };
    expect(() => mintVaultV2Header(sig, rec, { v: 2, slots: [reserved] })).toThrow(/needs update/);
  });

  it('a body this client does not understand is needs_update, never decoded lossily', () => {
    const { codeBytes } = generateRecoveryCode();
    const vrk = newVaultRootKey();
    const header = { v: 2 as const, slots: [sealRecoverySlot(codeBytes, vrk)] };
    const sealed = sealKeyVaultV2(vrk, header, { conv: {}, chan: {} }, { recoveryCode: codeBytes });
    const bodyKey = hkdfSha256(vrk, new Uint8Array(0), new TextEncoder().encode('ogmara-keyvault-v2-body'), 32);
    const aad = Uint8Array.from([...new TextEncoder().encode('ogmara-keyvault-v2'), ...keccak_256(sealed.header)]);
    for (const body of [
      { conv: {}, chan: {}, extra: 1 },
      { conv: { k: new Uint8Array(48) }, chan: {} },
      [1, 2],
    ]) {
      const encrypted_vault = aeadEncrypt(bodyKey, sealed.nonce, encode(body), aad);
      const r = openKeyVaultV2({ ...sealed, encrypted_vault }, { recoveryCode: codeBytes });
      expect(r.status, JSON.stringify(body)).toBe('needs_update');
    }
  });

});

describe('package exports and v1 vault 404', () => {
  it('every new PQ API is exported from the package entry', async () => {
    const idx = await import('./index');
    for (const name of [
      'mintVaultV2Header', 'sealKeyVaultV2', 'openKeyVaultV2', 'mergeVaultKeyrings', 'parseRecoveryCode', 'generateRecoveryCode',
      'deriveVaultKeksFromSig', 'wrapKeyForDevice', 'unwrapKeyForDevice', 'DeviceNeedsUpdateError', 'InvalidKemKeyError',
      'verifyEncKeyKem', 'isValidXwingPublicKey', 'xwingEncaps', 'wrapKeyV2', 'unwrapKeyV2', 'generateDeviceKemKey',
      'encBindClaimV2', 'buildKeyVaultSyncV2', 'pqRequiredAt', 'pqActivationMatches', 'PQ_KEM_ACTIVATION_MS', 'nodeSupports',
      'keyringToPlaintext',
    ]) {
      expect((idx as Record<string, unknown>)[name], name).toBeDefined();
    }
  });

  function stub404(body: string) {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) => {
        const health = String(url).includes('/api/v1/health');
        const text = health ? JSON.stringify({ status: 'ok', node_id: 'n1', network: NET }) : body;
        const st = health ? 200 : 404;
        return { ok: st === 200, status: st, headers: { get: () => null }, body: null, json: async () => JSON.parse(text), text: async () => text } as unknown as Response;
      }),
    );
  }

  it('getKeyVault (v1): only the route\'s own 404 body is "no vault"', async () => {
    const c = async () => new OgmaraClient({ nodeUrl: 'https://node.example' }).withSigner(await WalletSigner.generate());
    stub404('no key vault found');
    expect(await (await c()).getKeyVault()).toBeNull();
    for (const body of ['', 'Not Found', '<html>404</html>', 'no key vault found ']) {
      stub404(body);
      await expect((await c()).getKeyVault(), JSON.stringify(body)).rejects.toThrow(/404/);
    }
  });
});

describe('WebSocket expectedNetwork', () => {
  it('refuses a node reporting another network: closes for good and reports it, signs nothing', async () => {
    const { subscribe } = await import('./ws');
    const { NetworkMismatchError } = await import('./nodeIdentity');
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => ({ ok: true, status: 200, json: async () => ({ node_id: 'n1', network: 'testnet' }) }) as unknown as Response),
    );
    const sockets: any[] = [];
    class FakeWs {
      readyState = 0;
      onopen?: () => void;
      onclose?: () => void;
      onmessage?: () => void;
      onerror?: () => void;
      sent: string[] = [];
      closed = false;
      constructor(public url: string) {
        sockets.push(this);
        setTimeout(() => { this.readyState = 1; this.onopen?.(); }, 0);
      }
      send(m: string) { this.sent.push(m); }
      close() { this.closed = true; this.onclose?.(); }
    }
    vi.stubGlobal('WebSocket', FakeWs);
    const signer = await WalletSigner.generate();
    const signSpy = vi.spyOn(signer, 'signRequest');
    const errors: Error[] = [];
    subscribe({ nodeUrl: 'https://node.example', signer, expectedNetwork: 'mainnet', onEvent: () => {}, onError: (e) => errors.push(e) });
    await new Promise((r) => setTimeout(r, 20));
    expect(errors[0]).toBeInstanceOf(NetworkMismatchError);
    expect(signSpy).not.toHaveBeenCalled();
    expect(sockets).toHaveLength(1);
    expect(sockets[0].closed).toBe(true);
  });
});
