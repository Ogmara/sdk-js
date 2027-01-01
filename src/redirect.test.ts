import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { OgmaraClient } from './client';
import { WalletSigner } from './auth';
import { httpsUpgrade, nodeFetch, NodeRedirectError } from './nodeFetch';
import { WsSubscription } from './ws';

/** An answer that came from `url`, as every fetch reports it after following redirects. */
function from(url: string, body: unknown, status = 200): Response {
  const r = new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
  Object.defineProperty(r, 'url', { value: url });
  return r;
}
const health = { status: 'ok', version: '0.169.0', peers: 1, node_id: 'n1', network: 'devnet' };
const list = { channels: [{ channel_id: 21 }], total: 1, page: 1 };

let calls: string[];
/** A server that sends http to https like Apache: a 301 makes a POST a GET. */
const redirecting = async (input: string, init?: RequestInit): Promise<Response> => {
  calls.push(`${init?.method ?? 'GET'} ${input}`);
  const url = input.replace(/^http:/, 'https:');
  if (url.endsWith('/health')) return from(url, health);
  const method = input.startsWith('http:') ? 'GET' : init?.method;
  return from(url, method === 'POST' ? { ok: true, msg_id: 'ab', channel_id: 999 } : list);
};

beforeEach(() => { calls = []; vi.stubGlobal('fetch', vi.fn(redirecting)); });
afterEach(() => { vi.unstubAllGlobals(); });

describe('httpsUpgrade', () => {
  const up = (a: string, b: string) => httpsUpgrade(a, from(b, {}));
  it('keeps a path in the address', () => {
    expect(up('http://n.example/og', 'https://n.example/og/api/v1/health')).toBe('https://n.example/og');
  });
  it('accepts only https on the same host and path', () => {
    const h = '/api/v1/health';
    expect(up('http://n.example', `https://n.example${h}`)).toBe('https://n.example');
    expect(up('http://n.example', `https://other.example${h}`)).toBeNull();
    expect(up('http://n.example', 'https://n.example/login')).toBeNull();
    expect(up('https://n.example', `http://n.example${h}`)).toBeNull();
    expect(up('http://n.example', `http://n.example${h}`)).toBeNull();
    expect(httpsUpgrade('http://n.example', new Response('{}'))).toBeNull();
  });
});

describe('nodeFetch and redirects', () => {
  it('never passes a redirected write on as an answer, a read stays fine', async () => {
    await expect(nodeFetch('http://n.example/api/v1/channels', { method: 'POST' })).rejects.toThrow(NodeRedirectError);
    expect((await nodeFetch('http://n.example/api/v1/channels')).status).toBe(200);
  });
});

describe('a node saved with http:// that answers on https://', () => {
  const create = (c: OgmaraClient) => c.createChannel({ channelId: 21, slug: 'a', channelType: 0 });
  it('gets the write itself, and the ID is the signed one', async () => {
    const c = new OgmaraClient({ nodeUrl: 'http://n.example' }).withSigner(await WalletSigner.fromHex('11'.repeat(32)));
    expect(await create(c)).toMatchObject({ ok: true, channel_id: 21 });
    expect(calls).toContain('POST https://n.example/api/v1/channels');
    expect(calls.some((x) => x.startsWith('POST http://'))).toBe(false);
  });
  it('sends login headers only over https, from the first read on', async () => {
    const c = new OgmaraClient({ nodeUrl: 'http://n.example' }).withSigner(await WalletSigner.fromHex('11'.repeat(32)));
    await c.listChannels();
    expect(calls.filter((x) => x.includes('/channels'))).toEqual([expect.stringMatching(/^GET https:/)]);
  });
  it('a list is not taken for a created channel', async () => {
    vi.stubGlobal('fetch', vi.fn(async (u: string) => from(u, u.endsWith('/health') ? health : list)));
    const c = new OgmaraClient({ nodeUrl: 'https://n.example' }).withSigner(await WalletSigner.fromHex('11'.repeat(32)));
    await expect(create(c)).rejects.toThrow('did not confirm');
  });
});

describe('live updates with an http:// address', () => {
  const sockets: string[] = [];
  class FakeSocket { static OPEN = 1; readyState = 0; constructor(url: string) { sockets.push(url); } close() {} }
  beforeEach(() => { sockets.length = 0; vi.stubGlobal('WebSocket', FakeSocket); });
  const open = (onError = vi.fn()) => ({ onError, ws: new WsSubscription({ nodeUrl: 'http://n.example', onEvent: () => {}, onError }) });

  it('connects over wss when the node redirects to https', async () => {
    const { ws } = open();
    await vi.waitFor(() => expect(sockets).toEqual(['wss://n.example/api/v1/ws/public']));
    ws.close();
  });
  it('still refuses a node that is only reachable over http', async () => {
    vi.stubGlobal('fetch', vi.fn(async (u: string) => from(u, health)));
    const { onError } = open();
    await vi.waitFor(() => expect(onError).toHaveBeenCalled());
    expect(String(onError.mock.calls[0][0])).toMatch(/cleartext/);
    expect(sockets).toEqual([]);
  });
  it('opens nothing when it was closed meanwhile', async () => {
    const { ws } = open();
    ws.close();
    await new Promise((r) => setTimeout(r, 10));
    expect(sockets).toEqual([]);
  });
  it.each([
    ['does not answer', () => Promise.reject(new Error('offline'))],
    ['answers with an error', async (u: string) => from(u, {}, 502)],
  ])('tries again when the node %s', async (_, first) => {
    vi.useFakeTimers();
    vi.stubGlobal('fetch', vi.fn(redirecting).mockImplementationOnce(first));
    const { ws, onError } = open();
    await vi.advanceTimersByTimeAsync(2000);
    vi.useRealTimers();
    expect(sockets).toHaveLength(1);
    expect(onError).not.toHaveBeenCalled();
    ws.close();
  });
});
