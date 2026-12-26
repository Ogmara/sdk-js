import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { OgmaraClient } from './client';
import { WalletSigner } from './auth';
import { nodeFetch } from './nodeFetch';
import { pingNode } from './utils';

const URL_ = 'https://node.example';
const busy = () => new Response('Too Many Requests! Wait for 0s', { status: 429, headers: { 'retry-after': '0' } });
const json = (b: unknown, status = 200) => new Response(JSON.stringify(b), { status, headers: { 'content-type': 'application/json' } });
const health = { status: 'ok', version: '0.158.3', peers: 1, node_id: 'n1', network: 'testnet' };

let mock: ReturnType<typeof vi.fn>;
beforeEach(() => { vi.useFakeTimers(); mock = vi.fn(); vi.stubGlobal('fetch', mock); });
afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); });

describe('nodeFetch', () => {
  it('asks a busy node again and returns its answer', async () => {
    mock.mockResolvedValueOnce(busy()).mockResolvedValueOnce(busy()).mockResolvedValueOnce(json({ a: 1 }));
    const r = nodeFetch(URL_);
    await vi.runAllTimersAsync();
    expect(await (await r).json()).toEqual({ a: 1 });
    expect(mock).toHaveBeenCalledTimes(3);
  });

  it('gives up after three more tries, with a readable answer', async () => {
    mock.mockImplementation(async () => busy());
    const r = nodeFetch(URL_);
    await vi.runAllTimersAsync();
    expect(await (await r).text()).toContain('Too Many Requests');
    expect(mock).toHaveBeenCalledTimes(4);
  });

  it('does not repeat other 429 answers or a long pause', async () => {
    mock.mockResolvedValueOnce(json({ error: 'rate_limited' }, 429));
    expect((await nodeFetch(URL_)).status).toBe(429);
    mock.mockResolvedValueOnce(new Response('Too Many Requests! Wait for 60s', { status: 429, headers: { 'retry-after': '60' } }));
    expect((await nodeFetch(URL_)).status).toBe(429);
    expect(mock).toHaveBeenCalledTimes(2);
  });

  it('returns the busy answer when the time runs out during a wait', async () => {
    mock.mockImplementation(async () => busy());
    const c = new AbortController();
    const r = nodeFetch(URL_, { signal: c.signal });
    await vi.advanceTimersByTimeAsync(100);
    c.abort();
    const resp = await r;
    expect(resp.status).toBe(429);
    expect(await resp.text()).toContain('Too Many Requests');
    await vi.runAllTimersAsync();
    expect(mock).toHaveBeenCalledTimes(1);
  });

  it('still fails when aborted during a request', async () => {
    mock.mockRejectedValueOnce(new DOMException('aborted', 'AbortError'));
    await expect(nodeFetch(URL_)).rejects.toThrow('aborted');
  });

  it('returns the busy answer when a repeated read fails, but not for a write', async () => {
    mock.mockResolvedValueOnce(busy()).mockRejectedValueOnce(new DOMException('aborted', 'AbortError'));
    const read = nodeFetch(URL_);
    await vi.runAllTimersAsync();
    expect((await read).status).toBe(429);
    mock.mockResolvedValueOnce(busy()).mockRejectedValueOnce(new DOMException('aborted', 'AbortError'));
    const write = expect(nodeFetch(URL_, { method: 'POST', body: '{}' })).rejects.toThrow('aborted');
    await vi.runAllTimersAsync();
    await write;
  });

  it('returns a 429 whose body breaks off', async () => {
    const broken = new ReadableStream({ start(c) { c.error(new Error('reset')); } });
    mock.mockResolvedValueOnce(new Response(broken, { status: 429 }));
    expect((await nodeFetch(URL_)).status).toBe(429);
  });

  it('reads only the start of an endless answer', async () => {
    let pulls = 0;
    const endless = new ReadableStream({ pull(c) { pulls++; c.enqueue(new Uint8Array(65536).fill(65)); } });
    mock.mockResolvedValueOnce(new Response(endless, { status: 429 }));
    expect((await nodeFetch(URL_)).status).toBe(429);
    await vi.advanceTimersByTimeAsync(50);
    expect(pulls).toBeLessThan(5);
  });
});

describe('pingNode', () => {
  it('measures one request, not the waits of a busy node', async () => {
    mock.mockResolvedValueOnce(busy()).mockResolvedValueOnce(json(health));
    const p = pingNode(URL_, 5000);
    await vi.runAllTimersAsync();
    expect(await p).toBeLessThan(100);
  });
});

describe('node identity', () => {
  it('is asked for once by requests made at the same moment', async () => {
    mock.mockImplementation(async (u: string) => json(u.endsWith('/health') ? health : { unread: {} }));
    const client = new OgmaraClient({ nodeUrl: URL_ }).withSigner(await WalletSigner.fromHex('11'.repeat(32)));
    const all = Promise.all(Array.from({ length: 10 }, () => client.getUnreadCounts()));
    await vi.runAllTimersAsync();
    await all;
    expect(mock.mock.calls.filter(([u]) => String(u).endsWith('/health'))).toHaveLength(1);
  });

  it('is asked for again after a failure', async () => {
    mock.mockRejectedValueOnce(new Error('offline'));
    const client = new OgmaraClient({ nodeUrl: URL_ });
    await expect(client.getNetwork()).rejects.toThrow('offline');
    mock.mockResolvedValue(json(health));
    expect(await client.getNetwork()).toBe('testnet');
  });

  it('is not skipped when the node is busy: no unsigned request, a clear error', async () => {
    mock.mockImplementation(async (u: string) => (u.endsWith('/health') ? busy() : json({ channels: [] })));
    const client = new OgmaraClient({ nodeUrl: URL_ }).withSigner(await WalletSigner.fromHex('11'.repeat(32)));
    const failed = expect(client.listChannels()).rejects.toThrow('API error (429)');
    await vi.runAllTimersAsync();
    await failed;
    expect(mock.mock.calls.every(([u]) => String(u).endsWith('/health'))).toBe(true);
  });
});
