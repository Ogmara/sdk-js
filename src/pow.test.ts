import { afterEach, describe, expect, it, vi } from 'vitest';
import { createHash } from 'node:crypto';
import { solveChallenge, solveChallengeAsync, PowAbortedError, type PowChallenge } from './pow';
import { OgmaraClient } from './client';
import { WalletSigner } from './auth';

const challenge = (prefix: string, difficulty: number): PowChallenge =>
  ({ challenge_id: 'c', prefix, difficulty, expires_at: 0 });

/** What the node computes: SHA-256(prefix text + nonce as u64 LE), leading zero bits. */
function zeroBits(prefix: string, nonce: number): number {
  const n = Buffer.alloc(8);
  n.writeBigUInt64LE(BigInt(nonce));
  const d = createHash('sha256').update(prefix).update(n).digest();
  let bits = 0;
  for (const b of d) {
    if (b === 0) { bits += 8; continue; }
    return bits + Math.clz32(b) - 24;
  }
  return bits;
}

describe('proof of work', () => {
  it('finds the FIRST valid nonce, for the node\'s prefix length and others', async () => {
    for (const prefix of ['ab'.repeat(32), '0f'.repeat(64), 'é'.repeat(32), 'short', '', 'x'.repeat(63), 'x'.repeat(65)]) {
      for (const difficulty of [0, 1, 7, 8, 9, 12]) {
        let want = 0;
        while (zeroBits(prefix, want) < difficulty) want++;
        expect(solveChallenge(challenge(prefix, difficulty)).nonce).toBe(want);
        const r = await solveChallengeAsync(challenge(prefix, difficulty));
        expect(r.nonce).toBe(want);
        expect(r.hashes).toBe(want + 1);
      }
    }
  });

  it('solves a real difficulty beyond 16-bit nonces', () => {
    for (let i = 0; i < 4; i++) {
      const prefix = createHash('sha256').update(`p${i}`).digest('hex');
      const { nonce } = solveChallenge(challenge(prefix, 17));
      expect(zeroBits(prefix, nonce)).toBeGreaterThanOrEqual(17);
    }
  });

  it('refuses a challenge no node can issue', async () => {
    for (const d of [33, 255, -1, 1.5, NaN, undefined as never, '20' as never]) {
      expect(() => solveChallenge(challenge('ab'.repeat(32), d))).toThrow(/unusable/);
    }
    await expect(solveChallengeAsync(challenge('x'.repeat(5000), 1))).rejects.toThrow(/unusable/);
  });

  it('lets other work run while it solves, and stops on abort', async () => {
    const abort = new AbortController();
    let longest = 0;
    let last = Date.now();
    let ticks = 0;
    const timer = setInterval(() => {
      const now = Date.now();
      longest = Math.max(longest, now - last);
      last = now;
      if (++ticks === 20) abort.abort();
    }, 1);
    try {
      await expect(solveChallengeAsync(challenge('ab'.repeat(32), 32), undefined, { signal: abort.signal }))
        .rejects.toBeInstanceOf(PowAbortedError);
    } finally {
      clearInterval(timer);
    }
    expect(ticks).toBeGreaterThanOrEqual(20);
    expect(longest).toBeLessThan(500); // generous: a busy CI machine
  });
});

describe('OgmaraClient: proof of work belongs to one account', () => {
  afterEach(() => vi.unstubAllGlobals());

  const A = 'aa'.repeat(32);
  const B = 'bb'.repeat(32);
  const json = (status: number, body: unknown): Response => new Response(JSON.stringify(body), {
    status, headers: { 'content-type': 'application/json' },
  });

  /** A node that knows a wallet only after its puzzle; `difficulty(address)` sets how hard it is. */
  function node(difficulty: (address: string) => number, wallet: () => string | undefined = () => undefined) {
    const known = new Set<string>();
    const posts: string[] = [];
    const verified: string[] = [];
    vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
      const u = String(url);
      if (u.endsWith('/health')) return json(200, { status: 'ok', version: '0', peers: 0, node_id: 'n', network: 'testnet' });
      if (u.endsWith('/pow/verify')) {
        const s = JSON.parse(String(init?.body));
        verified.push(s.address);
        known.add(s.address);
        return json(200, { ok: true });
      }
      const address = wallet() ?? (init?.headers as Record<string, string>)['x-ogmara-address'];
      if (init?.method === 'POST') posts.push(address);
      if (!known.has(address)) {
        return json(429, { error: 'pow_required', address, challenge: challenge('ab'.repeat(32), difficulty(address)) });
      }
      return json(200, { msg_id: 'ok' });
    }));
    return { posts, verified };
  }
  const post = (c: OgmaraClient) =>
    (c as unknown as { postEnvelope(p: string, b: Uint8Array): Promise<unknown> }).postEnvelope('/api/v1/messages', new Uint8Array([1]));

  it('solves again for the next account on the same client', async () => {
    const n = node(() => 4);
    const a = await WalletSigner.fromHex(A);
    const b = await WalletSigner.fromHex(B);
    const c = new OgmaraClient({ nodeUrl: 'https://n.example' }).withSigner(a);
    await post(c);
    c.withSigner(b);
    await expect(post(c)).resolves.toEqual({ msg_id: 'ok' });
    expect(n.verified).toEqual([a.address, b.address]);
    // The same account set again keeps its state.
    c.withSigner(await WalletSigner.fromHex(B));
    await post(c);
    expect(n.verified).toHaveLength(2);
  });

  it('a change does not hold up the new account; waiting writes are never sent as it', async () => {
    const a = await WalletSigner.fromHex(A);
    const b = await WalletSigner.fromHex(B);
    const n = node((address) => (address === a.address ? 14 : 4));
    const c = new OgmaraClient({ nodeUrl: 'https://n.example' }).withSigner(a);
    const started = new Promise<void>((r) => { c.onPowStart = r; });
    const first = expect(post(c)).rejects.toThrow(/account changed/);
    await started;
    const waiting = expect(post(c)).rejects.toThrow(/account changed/);
    c.withSigner(b);
    await expect(post(c)).resolves.toEqual({ msg_id: 'ok' });
    await Promise.all([first, waiting]);
    expect(n.posts.filter((p) => p === a.address)).toHaveLength(1);
    // The first account's solve was finished, so it can write at once on return.
    expect([...n.verified].sort()).toEqual([a.address, b.address].sort());
    c.withSigner(a);
    await expect(post(c)).resolves.toEqual({ msg_id: 'ok' });
    expect(n.verified).toHaveLength(2);
  });

  it('switching away and back joins the solve that still runs', async () => {
    const a = await WalletSigner.fromHex(A);
    const b = await WalletSigner.fromHex(B);
    const n = node(() => 14);
    const c = new OgmaraClient({ nodeUrl: 'https://n.example' }).withSigner(a);
    const started = new Promise<void>((r) => { c.onPowStart = r; });
    const first = expect(post(c)).rejects.toThrow(/account changed/);
    await started;
    c.withSigner(b).withSigner(a);
    await expect(post(c)).resolves.toEqual({ msg_id: 'ok' });
    await first;
    expect(n.verified).toEqual([a.address]);
  });

  it('solves for the wallet too once the device is linked to it in place', async () => {
    const wallet = (await WalletSigner.fromHex(B)).address;
    const signer = await WalletSigner.fromHex(A);
    const n = node(() => 4, () => signer.walletAddress);
    const c = new OgmaraClient({ nodeUrl: 'https://n.example' }).withSigner(signer);
    await post(c);
    signer.walletAddress = wallet;
    await expect(post(c)).resolves.toEqual({ msg_id: 'ok' });
    expect(n.verified).toEqual([signer.address, wallet]);
  });

  it('a node that never accepts is not asked without end, and its own words are kept', async () => {
    const c = new OgmaraClient({ nodeUrl: 'https://n.example' }).withSigner(await WalletSigner.fromHex(A));
    let posts = 0;
    let answer: () => Response = () => json(429, { error: 'pow_required', address: 'x', challenge: challenge('ab'.repeat(32), 1) });
    vi.stubGlobal('fetch', vi.fn(async (url: string) => {
      if (String(url).endsWith('/health')) return json(200, { status: 'ok', version: '0', peers: 0, node_id: 'n', network: 'testnet' });
      if (String(url).endsWith('/pow/verify')) return json(200, { ok: true });
      if (String(url).includes('klever.org')) return json(503, {}); // node ID check
      posts++;
      return answer();
    }));
    await expect(post(c)).rejects.toThrow(/429.*keeps asking/);
    expect(posts).toBe(4);
    let i = 0;
    answer = () => json(429, { error: 'pow_required', address: `y${i++}`, challenge: challenge('ab'.repeat(32), 1) });
    await expect(post(c)).rejects.toThrow(/429.*keeps asking/);
    expect(posts).toBeLessThan(15);
    answer = () => json(429, { error: 'too many messages' });
    await expect(post(c)).rejects.toThrow(/API error \(429\).*too many messages/);
  });

  it('runs one solve per account, whatever addresses the node names', async () => {
    let started = 0;
    let i = 0;
    const c = new OgmaraClient({ nodeUrl: 'https://n.example' }).withSigner(await WalletSigner.fromHex(A));
    vi.stubGlobal('fetch', vi.fn(async (url: string) => {
      if (String(url).endsWith('/health')) return json(200, { status: 'ok', version: '0', peers: 0, node_id: 'n', network: 'testnet' });
      if (String(url).endsWith('/pow/verify')) return json(200, { ok: true });
      return json(429, { error: 'pow_required', address: `y${i++}`, challenge: challenge('ab'.repeat(32), 10) });
    }));
    let running = 0;
    let most = 0;
    c.onPowStart = () => { started++; most = Math.max(most, ++running); };
    c.onPowComplete = () => { running--; };
    const read = () => (c as unknown as { get(p: string): Promise<unknown> }).get('/api/v1/news');
    const all = await Promise.allSettled(Array.from({ length: 30 }, read));
    expect(all.every((x) => x.status === 'rejected')).toBe(true);
    expect(most).toBe(1);
    expect(started).toBeLessThanOrEqual(8);
  });

  it('a refusal older than the solution only repeats the request', async () => {
    const a = await WalletSigner.fromHex(A);
    const n = node(() => 1);
    const inner = globalThis.fetch;
    const c = new OgmaraClient({ nodeUrl: 'https://n.example' }).withSigner(a);
    let release = (): void => {};
    const held = new Promise<void>((r) => { release = r; });
    let writes = 0;
    vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
      const second = String(url).endsWith('/messages') && ++writes === 2;
      const r = await inner(url, init);
      if (second) await held;
      return r;
    }));
    const one = post(c);
    const two = post(c);
    await expect(one).resolves.toEqual({ msg_id: 'ok' });
    release();
    await expect(two).resolves.toEqual({ msg_id: 'ok' });
    expect(n.verified).toEqual([a.address]);
  });

  it('a refusal arriving after the change is solved for its own account only', async () => {
    const a = await WalletSigner.fromHex(A);
    const b = await WalletSigner.fromHex(B);
    const n = node(() => 4);
    const inner = globalThis.fetch;
    const c = new OgmaraClient({ nodeUrl: 'https://n.example' }).withSigner(a);
    let refused = 0;
    vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
      const r = await inner(url, init);
      // The third refusal is on its way when the account changes: all three arrive late.
      if (String(url).endsWith('/messages') && r.status === 429 && c.address === a.address && ++refused === 3) c.withSigner(b);
      if (String(url).endsWith('/messages') && r.status === 429 && refused <= 3) await new Promise((x) => setTimeout(x, 5));
      return r;
    }));
    const all = await Promise.allSettled([post(c), post(c), post(c)]);
    for (const x of all) expect(String((x as PromiseRejectedResult).reason)).toMatch(/account changed/);
    await vi.waitFor(() => expect(n.verified).toEqual([a.address]));
    await expect(post(c)).resolves.toEqual({ msg_id: 'ok' });
    expect(n.verified).toEqual([a.address, b.address]);
    // Back again: nothing is pending, so it writes at once.
    c.withSigner(a);
    await expect(post(c)).resolves.toEqual({ msg_id: 'ok' });
    expect(n.verified).toHaveLength(2);
  });

  it('key envelopes and member proofs outlast a link made while the device\'s puzzle runs', async () => {
    const wallet = (await WalletSigner.fromHex(B)).address;
    for (const call of [
      (c: OgmaraClient) => c.publishChannelKeyEnvelope(new Uint8Array([1])),
      (c: OgmaraClient) => (c as unknown as { postMemberProofs(i: number, a: string[]): Promise<unknown> }).postMemberProofs(1, [wallet]),
    ]) {
      const signer = await WalletSigner.fromHex(A);
      const n = node(() => 4, () => signer.walletAddress);
      const c = new OgmaraClient({ nodeUrl: 'https://n.example' }).withSigner(signer);
      c.onPowStart = () => { signer.walletAddress = wallet; };
      // What the node answers at the end does not matter here, only that it was not a 429.
      const end = await call(c).then(() => '', (e) => String(e));
      expect(end).not.toMatch(/429|rate limited|proof of work/i);
      expect(n.verified).toEqual([signer.address, wallet]);
    }
  });
});
