import { describe, it, expect } from 'vitest';
import * as ed from '@noble/ed25519';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { decode } from '@msgpack/msgpack';
import { WalletSigner } from './auth';
import {
  generateDeviceEncKeypair,
  encPublicKeyHex,
  normalizeWalletSig,
  addressToPubkey,
  encBindClaim,
  buildDeviceEncBinding,
} from './encryption';
import { scalarMult, getPublicKey, getSharedSecret, randomPrivateKey } from './x25519';

const fromHex = (h: string): Uint8Array => {
  const o = new Uint8Array(h.length / 2);
  for (let i = 0; i < o.length; i++) o[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return o;
};

describe('x25519 (RFC 7748 vectors)', () => {
  it('matches the §5.2 scalar-multiplication test vector', () => {
    const k = fromHex('a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4');
    const u = fromHex('e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c');
    expect(toHex(scalarMult(k, u))).toBe(
      'c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552',
    );
  });
  it('matches the §6.1 keypair test vector (Alice)', () => {
    const priv = fromHex('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a');
    expect(toHex(getPublicKey(priv))).toBe(
      '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a',
    );
  });
  it('computes the §6.1 shared secret (Alice·Bob)', () => {
    const alicePriv = fromHex('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a');
    const bobPub = fromHex('de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f');
    expect(toHex(getSharedSecret(alicePriv, bobPub))).toBe(
      '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742',
    );
  });
  it('rejects a low-order peer key (all-zero shared secret, RFC 7748 §6.1)', () => {
    // The canonical low-order point (order 8): all-zero u-coordinate.
    const lowOrder = new Uint8Array(32); // 0x00...00
    expect(() => getSharedSecret(randomPrivateKey(), lowOrder)).toThrow(/all-zero|low-order/i);
  });
  it('rejects a wrong-length peer key', () => {
    expect(() => getSharedSecret(randomPrivateKey(), new Uint8Array(31))).toThrow(/32 bytes/);
  });
});

const toHex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const utf8 = (s: string) => new TextEncoder().encode(s);

// Rebuild the exact Klever message hash the L2 node verifies against, so this
// test mirrors `verify_klever_message` byte-for-byte (cross-impl vector).
function kleverHash(msg: string): Uint8Array {
  const m = utf8(msg);
  const prefix = utf8('\x17Klever Signed Message:\n');
  const len = utf8(String(m.length));
  const data = new Uint8Array(prefix.length + len.length + m.length);
  data.set(prefix, 0);
  data.set(len, prefix.length);
  data.set(m, prefix.length + len.length);
  return keccak_256(data);
}

describe('normalizeWalletSig', () => {
  const raw = new Uint8Array(64).map((_, i) => (i * 7) & 0xff);
  const hex = toHex(raw);
  const b64Raw = Buffer.from(raw).toString('base64');
  const b64Hex = Buffer.from(hex, 'utf8').toString('base64'); // K5 double-encoding

  it('accepts raw 64 bytes (local signer)', () => {
    expect(normalizeWalletSig(raw)).toEqual(raw);
  });
  it('accepts 128-char hex (Klever Extension)', () => {
    expect(normalizeWalletSig(hex)).toEqual(raw);
  });
  it('accepts base64-of-hex (K5 mobile)', () => {
    expect(normalizeWalletSig(b64Hex)).toEqual(raw);
  });
  it('accepts base64 of raw bytes', () => {
    expect(normalizeWalletSig(b64Raw)).toEqual(raw);
  });
  it('rejects garbage and wrong-length input', () => {
    expect(() => normalizeWalletSig('not a signature!!')).toThrow();
    expect(() => normalizeWalletSig(new Uint8Array(32))).toThrow();
  });
});

describe('device enc keypair', () => {
  it('derives a 32-byte public key reproducibly', () => {
    const kp = generateDeviceEncKeypair();
    expect(kp.publicKeyHex).toMatch(/^[0-9a-f]{64}$/);
    expect(encPublicKeyHex(kp.privateKey)).toBe(kp.publicKeyHex);
  });
});

// Independent bech32 encoder (BIP-173), used only to build fixture addresses
// with a real, valid checksum — mirrors sc_discovery.ts's bech32EncodeKlv so
// tests can construct wrong-length-but-checksum-valid addresses, which can't
// be hand-typed.
function bech32EncodeFixture(hrp: string, rawBytes: Uint8Array): string {
  const CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
  const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  const polymod = (values: number[]): number => {
    let chk = 1;
    for (const v of values) {
      const top = chk >>> 25;
      chk = ((chk & 0x1ffffff) << 5) ^ v;
      for (let i = 0; i < 5; i++) if ((top >>> i) & 1) chk ^= GEN[i];
    }
    return chk >>> 0;
  };
  const hrpExpand = (h: string): number[] => {
    const high = [...h].map((c) => c.charCodeAt(0) >>> 5);
    const low = [...h].map((c) => c.charCodeAt(0) & 31);
    return [...high, 0, ...low];
  };
  let acc = 0;
  let bits = 0;
  const data: number[] = [];
  for (const b of rawBytes) {
    acc = (acc << 8) | b;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      data.push((acc >>> bits) & 0x1f);
    }
  }
  if (bits > 0) data.push((acc << (5 - bits)) & 0x1f);
  const mod = polymod([...hrpExpand(hrp), ...data, 0, 0, 0, 0, 0, 0]) ^ 1;
  const checksum: number[] = [];
  for (let i = 0; i < 6; i++) checksum.push((mod >>> (5 * (5 - i))) & 31);
  return hrp + '1' + [...data, ...checksum].map((d) => CHARSET[d]).join('');
}

describe('addressToPubkey', () => {
  it('round-trips a generated wallet address to its pubkey', async () => {
    const signer = await WalletSigner.generate();
    expect(toHex(addressToPubkey(signer.signingAddress))).toBe(signer.publicKeyHex.toLowerCase());
  });

  it('rejects a single mistyped character (bad checksum) instead of decoding wrong data', async () => {
    const signer = await WalletSigner.generate();
    const addr = signer.signingAddress;
    // Flip one data character (not the hrp/separator) to a different valid
    // bech32 char, so it's still charset-valid but checksum-invalid.
    const flipIdx = addr.indexOf('1') + 1;
    const charset = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
    const current = charset.indexOf(addr[flipIdx]);
    const replacement = charset[(current + 1) % charset.length];
    const mutated = addr.slice(0, flipIdx) + replacement + addr.slice(flipIdx + 1);
    expect(mutated).not.toBe(addr);
    expect(() => addressToPubkey(mutated)).toThrow(/checksum/);
  });

  it('rejects a checksum-valid address that decodes to the wrong byte length', () => {
    expect(() => addressToPubkey(bech32EncodeFixture('klv', new Uint8Array(31)))).toThrow(
      /expected 32/,
    );
    expect(() => addressToPubkey(bech32EncodeFixture('klv', new Uint8Array(33)))).toThrow(
      /expected 32/,
    );
  });

  it('rejects a too-short string before indexing past the checksum', () => {
    expect(() => addressToPubkey('klv1')).toThrow(/not a bech32 address/);
  });
});

describe('buildDeviceEncBinding', () => {
  it('produces a wallet-authored envelope the node would accept', async () => {
    const wallet = await WalletSigner.generate();
    const dev = await WalletSigner.generate(); // device signing key = device_id
    const encKp = generateDeviceEncKeypair();
    const ts = 1_717_958_400_000;

    const envelopeBytes = await buildDeviceEncBinding({
      walletAddress: wallet.signingAddress,
      encPubHex: encKp.publicKeyHex,
      deviceIdHex: dev.publicKeyHex,
      walletSign: (claim) => wallet.signKleverMessage(utf8(claim)),
      network: 'testnet',
      timestamp: ts,
    });

    const env = decode(envelopeBytes) as Record<string, unknown>;
    expect(env.msg_type).toBe('DeviceEncBinding');
    expect(env.author).toBe(wallet.signingAddress);
    expect(env.timestamp).toBe(ts);

    const payload = decode(env.payload as Uint8Array) as Record<string, string>;
    expect(payload.enc_pub).toBe(encKp.publicKeyHex.toLowerCase());
    expect(payload.device_id).toBe(dev.publicKeyHex.toLowerCase());

    // msg_id = Keccak(networkLen(1) || network || walletPubkey || payload || tsBE8)
    // — exactly as the node (audit 2026-08-16 C1 network binding).
    const network = new TextEncoder().encode('testnet');
    const tsBytes = new Uint8Array(8);
    new DataView(tsBytes.buffer).setBigUint64(0, BigInt(ts));
    const idData = new Uint8Array(
      1 + network.length + 32 + (env.payload as Uint8Array).length + 8,
    );
    let off = 0;
    idData[off++] = network.length;
    idData.set(network, off); off += network.length;
    idData.set(addressToPubkey(wallet.signingAddress), off); off += 32;
    idData.set(env.payload as Uint8Array, off); off += (env.payload as Uint8Array).length;
    idData.set(tsBytes, off);
    expect(toHex(env.msg_id as Uint8Array)).toBe(toHex(keccak_256(idData)));

    // The wallet signature verifies over the re-derived canonical claim.
    const claim = encBindClaim(encKp.publicKeyHex, dev.publicKeyHex, wallet.signingAddress, ts, 'testnet');
    const ok = await ed.verifyAsync(
      env.signature as Uint8Array,
      kleverHash(claim),
      addressToPubkey(wallet.signingAddress),
    );
    expect(ok).toBe(true);
  });

  // CROSS-IMPL VECTOR — these literals are asserted identically in sdk-rust's
  // encryption tests. Any byte-drift between the two SDKs (or vs the L2 node)
  // breaks one of these suites. Wallet private key = bytes 0x01..0x20,
  // network = "testnet" (audit 2026-08-16 C1 — msg_id is now network-bound).
  it('matches the fixed cross-impl vector (sdk-rust parity)', async () => {
    const walletPriv = new Uint8Array(32).map((_, i) => i + 1);
    const encPub = '00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff';
    const deviceId = 'aabbccddeeff0011223344556677889900112233445566778899aabbccddeeff';
    const ts = 1_717_958_400_000;
    const wallet = await WalletSigner.fromPrivateKey(walletPriv);

    expect(wallet.signingAddress).toBe(
      'klv10x64vt50ue20jsrckyfw32vt57gplpf6u62ma4lquwgshtgyjejq9d4x8v',
    );

    const env = decode(
      await buildDeviceEncBinding({
        walletAddress: wallet.signingAddress,
        encPubHex: encPub,
        deviceIdHex: deviceId,
        walletSign: (c) => wallet.signKleverMessage(utf8(c)),
        network: 'testnet',
        timestamp: ts,
      }),
    ) as Record<string, unknown>;

    expect(toHex(env.msg_id as Uint8Array)).toBe(
      '4c9a58d20d839495766428e144641a6d0a94213e7bc604d030d5c7053138e99e',
    );
    expect(toHex(env.signature as Uint8Array)).toBe(
      'cb6056cd0ad6b4fb1bcd29f104733f21ae5decb8d365a7dfb530671349a28006d92bdb2f82bbd20e5a236fc8d2c8ddcf073afc171c0fef80174ea29e74de470a',
    );
  });
});
