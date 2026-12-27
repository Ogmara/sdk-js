import { describe, it, expect } from 'vitest';
import { WalletSigner } from './auth';
import {
  buildDeviceDelegationMessage, signDeviceDelegation, verifyDeviceDelegation, encodeDeviceLinkCode, decodeDeviceLinkCode,
} from './deviceDelegation';
import { addressToPubkey } from './encryption';

const signer = (n: number) => WalletSigner.fromPrivateKey(new Uint8Array(32).fill(n));
const CONTRACT = 'klv1qqqqqqqqqqqqqpgq0ja2j7xwz843ryfsk9vlz6xzsaak590h6pgq7nwr02';
const OTHER_CONTRACT = 'klv1qqqqqqqqqqqqqpgq8c9yag9vuc2pe64fwvqsq9e8ul8w5zuglf5qfgh7z3';
const NOW = 1_800_000_000;
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');

describe('on-chain device delegation', () => {
  it('signs the layout the contract rebuilds', async () => {
    const [device, wallet] = [await signer(7), await signer(1)];
    const m = buildDeviceDelegationMessage(
      { contract: CONTRACT, wallet: wallet.address, permissions: 3, expiresAt: 258 }, device.publicKeyHex, NOW,
    );
    // Field by field, as `delegation_message` in the contract and its tests build it.
    expect(hex(m)).toBe([
      hex(new TextEncoder().encode('ogmara-device-delegation-v1:')), hex(addressToPubkey(CONTRACT)), wallet.publicKeyHex,
      device.publicKeyHex, '03', '0000000000000102', NOW.toString(16).padStart(16, '0'),
    ].join(''));
    expect(m.length).toBe(141);
  });

  it('makes the signature the contract tests accept (`accepts_the_signature_sdk_js_makes`)', async () => {
    const terms = {
      contract: 'klv1qqqqqqqqqqqqpsxqcrqvpsxqcrqvpsxqcrqvpsxqcrqvpsxqcrqqnq2nxt', // 8 x 0, 24 x 0xc0
      wallet: 'klv15xs6rgdp5xs6rgdp5xs6rgdp5xs6rgdp5xs6rgdp5xs6rgdp5xss6femgu', // 32 x 0xa1
      permissions: 3, expiresAt: 258,
    };
    expect((await signDeviceDelegation(await signer(7), terms, NOW)).signatureHex).toBe(
      '358cdc554e8ab560a2cebdfc788b4f8a594460f6c262e1a9ff54aeb639f3bce8'
      + '2c2e7ba555b7a620bff486cd6b71c581ac3be35a5e17815829a9d1a3b9749f0c',
    );
  });

  it('is good only for its wallet, contract, terms and hour', async () => {
    const [device, wallet, other] = [await signer(7), await signer(1), await signer(2)];
    const terms = { contract: CONTRACT, wallet: wallet.address };
    const proof = await signDeviceDelegation(device, terms, NOW);
    expect(await verifyDeviceDelegation(proof, terms, NOW)).toBe('ok');
    expect(await verifyDeviceDelegation(proof, terms, NOW - 300)).toBe('ok');
    expect(await verifyDeviceDelegation(proof, terms, NOW - 301)).toBe('expired');
    expect(await verifyDeviceDelegation(proof, terms, NOW + 3600)).toBe('ok');
    expect(await verifyDeviceDelegation(proof, terms, NOW + 3601)).toBe('expired');
    for (const wrong of [
      { ...terms, wallet: other.address }, { ...terms, contract: OTHER_CONTRACT },
      { ...terms, permissions: 1 }, { ...terms, expiresAt: NOW }, { ...terms, wallet: 'klv1nonsense' },
    ]) expect(await verifyDeviceDelegation(proof, wrong, NOW)).toBe('invalid');
    expect(await verifyDeviceDelegation({ ...proof, signedAt: NOW + 1 }, terms, NOW)).toBe('invalid');
    expect(await verifyDeviceDelegation({ ...proof, devicePubkeyHex: other.publicKeyHex }, terms, NOW)).toBe('invalid');
  });

  it('survives being copied as a code', async () => {
    const proof = await signDeviceDelegation(await signer(7), { contract: CONTRACT, wallet: (await signer(1)).address }, NOW);
    const code = encodeDeviceLinkCode(proof);
    expect(decodeDeviceLinkCode(`  ${code}\n`)).toEqual(proof);
    for (const bad of ['', proof.devicePubkeyHex, code.slice(0, -1), `${code}0`, code.toUpperCase(), code.replace('v1', 'v2')]) {
      expect(decodeDeviceLinkCode(bad)).toBeNull();
    }
  });
});
