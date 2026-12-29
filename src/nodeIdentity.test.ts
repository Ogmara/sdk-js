import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { OgmaraClient } from './client';
import { WalletSigner } from './auth';
import { subscribe } from './ws';
import { discoverAndPingNodes, pingNode } from './utils';
import {
  NodeBindingSource, NodeMismatchError, NetworkMismatchError, checkNodeIdentity, clearNodeIdentityCache, nodeIdOf,
} from './nodeIdentity';

const key = (id: number) => new Uint8Array(32).fill(id);
const VICTIM = nodeIdOf(key(1));
const OTHER = nodeIdOf(key(2));
const NO_ADDRESS = nodeIdOf(key(3));
const UNKNOWN = nodeIdOf(key(9));
const hex = (k: Uint8Array) => Buffer.from(k).toString('hex');
const b64 = (v: Uint8Array | string) => Buffer.from(v).toString('base64');

let registry: Map<Uint8Array, string[]>;
let klever: 'up' | 'slow' | 'down' | 'hangs' | 'body hangs' | 'empty' | 'refuses' | 'no nodes';
let health: { node_id?: unknown; network?: unknown; version?: string };
let signed: { url: string; headers: Record<string, string> }[];
let queries: string[];
let answer: number;

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

beforeEach(() => {
  clearNodeIdentityCache();
  registry = new Map([
    [key(1), ['/dns4/Victim.example.org/tcp/41720/p2p/12D3', '/ip6/2606:2800:220:1::1/tcp/1']],
    [key(2), ['/dns4/other.example.org/tcp/41720/p2p/12D3']],
    [key(3), []],
  ]);
  klever = 'up';
  health = { node_id: VICTIM, network: 'testnet' };
  signed = [];
  queries = [];
  answer = 200;
  vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
    if (url.includes('klever.org')) {
      const { funcName, args } = JSON.parse(init!.body as string);
      queries.push(funcName);
      if (klever === 'down') throw new TypeError('network down');
      if (klever === 'slow') await new Promise((r) => setTimeout(r, 40));
      if (klever === 'hangs') return new Promise<Response>(() => {});
      if (klever === 'body hangs') {
        return { ok: true, json: () => new Promise((_, no) => { init!.signal!.addEventListener('abort', no); }) } as unknown as Response;
      }
      if (klever === 'empty') return json({});
      if (klever === 'refuses') return json({ data: { data: { returnCode: 'execution failed' } } });
      if (klever === 'no nodes') return json({ data: { data: { returnCode: 'Ok', returnData: [] } } });
      const returnData = funcName === 'getActiveNodes'
        ? [...registry.keys()].flatMap((k) => [b64(k), b64(new Uint8Array([1]))])
        : [...registry].find(([k]) => hex(k) === args[0])![1].map(b64);
      return json({ data: { data: { returnCode: 'Ok', returnData } } });
    }
    if (url.endsWith('/health')) return json(health);
    signed.push({ url, headers: (init?.headers ?? {}) as Record<string, string> });
    return json({}, answer);
  }));
});
afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); });

const signer = () => WalletSigner.fromHex('11'.repeat(32));
const client = async (nodeUrl: string, extra = {}) => new OgmaraClient({ nodeUrl, ...extra }).withSigner(await signer());

describe('nodeIdOf', () => {
  it('gives the ID a live testnet node reports for its registered key', () => {
    const live = Buffer.from('wyY1ryh8gUX/HzziZPQajR7U9NcA+ajSLf1c/ba4llY=', 'base64');
    expect(nodeIdOf(live)).toBe('4CkwNrEMF6KQukhGuiaA9zUCHivs');
  });
});

describe('checkNodeIdentity', () => {
  const status = async (url: string, id: string) => (await checkNodeIdentity(url, id, 'testnet')).status;

  it.each([
    ['https://victim.example.org', 'verified'],
    ['https://VICTIM.example.org./', 'verified'],
    ['http://victim.example.org:41721', 'verified'], // the operator's own second port
    ['https://[2606:2800:220:1::1]:8443', 'verified'],
    ['https://evil.example.org', 'mismatch'],
    ['https://other.example.org', 'mismatch'],
    ['https://victim.example.org.evil.example', 'mismatch'],
    ['https://victim.example.org@evil.example', 'mismatch'],
    ['https://evil.example\\@victim.example.org', 'mismatch'],
    ['https://evil.example/victim.example.org', 'mismatch'],
    ['https://93.184.216.34', 'mismatch'],
    ['http://0x5db8d822', 'mismatch'], // a public address written as a number
    ['http://010.1.2.3', 'mismatch'], // octal: 8.1.2.3
    ['https://[64:ff9b::5db8:d822]', 'mismatch'], // NAT64: public
    // Spellings that a URL parser reads as another, public host.
    ['https://evil%2Eexample', 'mismatch'],
    ['https://evil\u3002example', 'mismatch'],
    ['https:///evil.example', 'mismatch'],
    ['https:/evil.example', 'mismatch'],
    ['https:evil.example', 'mismatch'],
    ['https:\\\\evil.example', 'mismatch'],
    ['https://fdevil.example:44\t3', 'mismatch'],
    ['https://a.0.0.2.ip6.arpa', 'mismatch'],
    ['https://[2002:5db8::1]', 'mismatch'],
    ['https://[2606:2800:0220:0001:0:0:0:1]', 'verified'], // the same address, written out
    ['http://localhost:41721', 'local'],
    ['http://[fd12:3456::1]:41721', 'local'],
    ['http://127.0.0.1:41721', 'local'],
    ['http://192.168.1.20:41721', 'local'],
    ['http://odroid:41721', 'local'],
    ['http://odroid.lan', 'local'],
    ['http://[::1]:41721', 'local'],
  ])('%s naming the victim: %s', async (url, want) => {
    expect(await status(url, VICTIM)).toBe(want);
  });

  it('can tell nothing about nodes that are not registered or have no address', async () => {
    expect(await status('https://a.example.org', UNKNOWN)).toBe('unregistered');
    expect(await status('https://a.example.org', NO_ADDRESS)).toBe('unregistered');
    expect(await status('https://a.example.org', '')).toBe('unregistered');
  });

  it('accepts a node that has just published a new address', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    expect(await status('https://new.example.org', VICTIM)).toBe('mismatch');
    registry.set([...registry.keys()][0], ['/dns4/new.example.org/tcp/1']);
    vi.setSystemTime(Date.now() + 61_000);
    expect(await status('https://new.example.org', VICTIM)).toBe('verified');
  });

  it('reads the registry once for many checks', async () => {
    await Promise.all(Array.from({ length: 5 }, () => status('https://victim.example.org', VICTIM)));
    await status('https://victim.example.org', VICTIM);
    expect(queries).toEqual(['getActiveNodes', 'getNodeMetadata']);
  });

  it.each(['empty', 'refuses', 'no nodes', 'body hangs'] as const)('an odd registry answer is not "not registered" (%s)', async (how) => {
    vi.useFakeTimers();
    klever = how;
    const first = status('https://evil.example.org', VICTIM);
    await vi.advanceTimersByTimeAsync(5_000);
    expect(await first).toBe('unavailable');
    klever = 'up';
    expect(await status('https://evil.example.org', VICTIM)).toBe('mismatch');
  });

  it('gives up after 5 s and does not keep a failure', async () => {
    klever = 'down';
    expect(await status('https://evil.example.org', VICTIM)).toBe('unavailable');
    klever = 'up';
    expect(await status('https://evil.example.org', VICTIM)).toBe('mismatch');
    clearNodeIdentityCache();
    klever = 'hangs';
    vi.useFakeTimers();
    const slow = status('https://evil.example.org', VICTIM);
    await vi.advanceTimersByTimeAsync(5_000);
    expect(await slow).toBe('unavailable');
  });
});

describe('a node caught once', () => {
  const URL_ = 'https://evil.example.org';
  const refused = async (id: string) => (await checkNodeIdentity(URL_, id, 'testnet')).status === 'mismatch';
  beforeEach(() => { vi.useFakeTimers({ toFake: ['Date'] }); });

  it('gets no login when Klever fails later, for ten minutes', async () => {
    const c = await client(URL_);
    await expect(c.getUnreadCounts()).rejects.toBeInstanceOf(NodeMismatchError);
    klever = 'down';
    for (let i = 0; i < 9; i++) {
      vi.setSystemTime(Date.now() + 61_000);
      await expect(c.getUnreadCounts()).rejects.toBeInstanceOf(NodeMismatchError);
    }
    expect(signed).toEqual([]);
    vi.setSystemTime(Date.now() + 61_000);
    expect(await refused(VICTIM)).toBe(false); // a long outage locks nobody out
  });

  it('is refused by an older registry answer when Klever fails at the first lie', async () => {
    expect((await checkNodeIdentity('https://victim.example.org', VICTIM, 'testnet')).status).toBe('verified');
    vi.setSystemTime(Date.now() + 61_000);
    klever = 'down';
    expect(await refused(VICTIM)).toBe(true);
  });

  it.each(['down', 'hangs', 'body hangs', 'empty', 'refuses', 'no nodes'] as const)(
    'an older registry answer counts for every host and every overlapping check (%s)', async (how) => {
      vi.useRealTimers();
      vi.useFakeTimers();
      expect((await checkNodeIdentity('https://victim.example.org', VICTIM, 'testnet')).status).toBe('verified');
      klever = how;
      for (const wait of [61_000, 0, 61_000, 400_000]) {
        await vi.advanceTimersByTimeAsync(wait);
        const checks = [1, 2, 3].map((i) => checkNodeIdentity(`https://evil${i}.example.org`, VICTIM, 'testnet', i * 1_000));
        await vi.advanceTimersByTimeAsync(5_000);
        expect((await Promise.all(checks)).map((c) => c.status)).toEqual(['mismatch', 'mismatch', 'mismatch']);
        // What was good stays good.
        expect((await checkNodeIdentity('https://victim.example.org', VICTIM, 'testnet')).status).toBe('verified');
      }
      // Ten minutes after the registry said so, nothing is known any more.
      await vi.advanceTimersByTimeAsync(100_000);
      const late = checkNodeIdentity('https://evil1.example.org', VICTIM, 'testnet');
      await vi.advanceTimersByTimeAsync(5_000);
      expect((await late).status).toBe('unavailable');
    });

  it('an answer that turns ten minutes old while Klever hangs still counts', async () => {
    vi.useRealTimers();
    vi.useFakeTimers();
    await checkNodeIdentity('https://victim.example.org', VICTIM, 'testnet');
    klever = 'hangs';
    await vi.advanceTimersByTimeAsync(10 * 60_000 - 1_000);
    const c = await client(URL_);
    const login = c.getUnreadCounts().catch((e) => e);
    await vi.advanceTimersByTimeAsync(5_000);
    expect(await login).toBeInstanceOf(NodeMismatchError);
    expect(signed).toEqual([]);
  });

  it.each([VICTIM, UNKNOWN])('a catch that expires while Klever hangs still counts (%s)', async (id) => {
    vi.useRealTimers();
    vi.useFakeTimers();
    await checkNodeIdentity('https://victim.example.org', VICTIM, 'testnet');
    await vi.advanceTimersByTimeAsync(30_000);
    expect(await refused(VICTIM)).toBe(true); // until 630 s
    klever = 'hangs';
    await vi.advanceTimersByTimeAsync(597_000);
    const first = refused(id);
    await vi.advanceTimersByTimeAsync(4_000);
    // A shorter check that starts after the expiry must not take the entry away.
    const second = checkNodeIdentity(URL_, id, 'testnet', 100);
    await vi.advanceTimersByTimeAsync(1_000);
    expect((await second).status).toBe('unavailable');
    expect(await first).toBe(true);
  });

  it('a clock set back does not keep an old answer', async () => {
    expect(await refused(VICTIM)).toBe(true);
    vi.setSystemTime(Date.now() - 3_600_000);
    registry.set([...registry.keys()][0], ['/dns4/evil.example.org/tcp/1']);
    expect(await refused(VICTIM)).toBe(false);
    const asked = queries.length;
    expect(await refused(VICTIM)).toBe(false);
    expect(queries.length).toBe(asked); // the new answer is kept
  });

  it('part of the list does not replace all of it, and is asked for again', async () => {
    const all = new Map(registry);
    // 32 full pages: more nodes than are read.
    const part = new Map(Array.from({ length: 64 }, (_, i) => [key(100 + i), []] as [Uint8Array, string[]]));
    registry = part;
    expect((await checkNodeIdentity(URL_, VICTIM, 'testnet')).status).toBe('unavailable');
    registry = all;
    vi.setSystemTime(Date.now() + 61_000);
    expect(await refused(VICTIM)).toBe(true);
    registry = part;
    vi.setSystemTime(Date.now() + 61_000);
    expect((await checkNodeIdentity('https://evil2.example.org', VICTIM, 'testnet')).status).toBe('mismatch');
  });

  it('does not block the right node on the same host', async () => {
    expect((await checkNodeIdentity('https://other.example.org:8443', VICTIM, 'testnet')).status).toBe('mismatch');
    expect((await checkNodeIdentity('https://other.example.org', OTHER, 'testnet')).status).toBe('verified');
    expect((await checkNodeIdentity('https://other.example.org:8443', UNKNOWN, 'testnet')).status).toBe('mismatch');
  });

  it('shows no registered text that is not a host name', async () => {
    registry.set([...registry.keys()][0], ['/dns4/enter your seed at evil/tcp/1', '/dns4/v.example.org/tcp/1']);
    const e = await new OgmaraClient({ nodeUrl: URL_ }).checkedHealth().catch((x) => x);
    expect(e.expected).toBe('v.example.org');
  });

  it('is not accepted with another ID right after', async () => {
    expect(await refused(VICTIM)).toBe(true);
    expect(await refused(UNKNOWN)).toBe(true);
    vi.setSystemTime(Date.now() + 10 * 60_000);
    expect(await refused(UNKNOWN)).toBe(false);
  });

  it('is accepted as soon as the owner of the ID has published its host', async () => {
    expect(await refused(VICTIM)).toBe(true);
    registry.set([...registry.keys()][0], ['/dns4/evil.example.org/tcp/1']);
    vi.setSystemTime(Date.now() + 61_000);
    expect(await refused(VICTIM)).toBe(false);
    expect(await refused(UNKNOWN)).toBe(false);
  });
});

describe('OgmaraClient', () => {
  it('sends nothing to a node that names another node', async () => {
    const c = await client('https://evil.example.org');
    await expect(c.getUnreadCounts()).rejects.toBeInstanceOf(NodeMismatchError);
    // A read that also works unsigned must not go to it either.
    await expect(c.listChannels()).rejects.toBeInstanceOf(NodeMismatchError);
    await expect(c.authHeaders('POST', '/api/v1/media/upload')).rejects.toBeInstanceOf(NodeMismatchError);
    expect(signed).toEqual([]);
  });

  it.each([
    ['https://victim.example.org', VICTIM],
    ['https://unregistered.example.org', UNKNOWN],
    ['http://192.168.1.20:41721', VICTIM],
  ])('logs in at %s', async (url, id) => {
    health.node_id = id;
    await (await client(url)).getUnreadCounts();
    expect(signed).toHaveLength(1);
    expect(signed[0].headers['x-ogmara-auth']).toBeTruthy();
  });

  it('asks the registry for nothing when nothing is signed or the node is local', async () => {
    await new OgmaraClient({ nodeUrl: 'https://evil.example.org' }).listChannels();
    await (await client('http://localhost:41721', { expectedNetwork: 'testnet' })).getUnreadCounts();
    expect(queries).toEqual([]);
  });

  it('an expected ID replaces the registry', async () => {
    await (await client('https://alias.example.org', { expectedNodeId: VICTIM })).getUnreadCounts();
    const other = await client('https://victim.example.org', { expectedNodeId: OTHER });
    await expect(other.getUnreadCounts()).rejects.toBeInstanceOf(NodeMismatchError);
    expect(queries).toEqual([]);
    expect(signed).toHaveLength(1);
  });

  it('still refuses another network first', async () => {
    const c = await client('https://victim.example.org', { expectedNetwork: 'mainnet' });
    await expect(c.getUnreadCounts()).rejects.toBeInstanceOf(NetworkMismatchError);
  });

  it('works while Klever is down and refuses the node once the registry answers', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    klever = 'down';
    const c = await client('https://evil.example.org');
    await c.getUnreadCounts();
    klever = 'up';
    await c.getUnreadCounts();
    expect(signed).toHaveLength(2);
    vi.setSystemTime(Date.now() + 61_000);
    await c.getUnreadCounts(); // starts the repeated check
    await vi.waitFor(() => expect(queries.at(-1)).toBe('getNodeMetadata'));
    await vi.waitFor(() => expect(c.getUnreadCounts()).rejects.toBeInstanceOf(NodeMismatchError));
  });

  it('checkedHealth refuses only a node with a foreign ID, and is quick when Klever hangs', async () => {
    const of = (nodeUrl: string, extra = {}) => new OgmaraClient({ nodeUrl, ...extra }).checkedHealth();
    await expect(of('https://evil.example.org')).rejects.toBeInstanceOf(NodeMismatchError);
    await expect(of('https://victim.example.org', { expectedNodeId: OTHER })).rejects.toBeInstanceOf(NodeMismatchError);
    expect((await of('https://victim.example.org')).node_id).toBe(VICTIM);
    clearNodeIdentityCache();
    klever = 'hangs';
    vi.useFakeTimers();
    const slow = of('https://victim.example.org');
    await vi.advanceTimersByTimeAsync(1_500);
    expect((await slow).node_id).toBe(VICTIM);
  });

  it.each([
    [[VICTIM], 'testnet'],
    [VICTIM, ['testnet']],
    [`${VICTIM}:00:1:GET:/x`, 'testnet'],
    [{ toString: VICTIM }, 'testnet'],
  ])('signs nothing for a malformed ID or network (%j, %j)', async (node_id, network) => {
    health = { node_id, network };
    const c = await client('https://evil.example.org');
    await expect(c.getUnreadCounts()).rejects.toThrow('malformed');
    await expect(c.checkedHealth()).rejects.toThrow('malformed');
    await expect((await signer()).signRequest('GET', '/x', { nodeId: node_id, network } as never)).rejects.toThrow('malformed');
    expect(signed).toEqual([]);
  });

  it('an older /health answer does not replace a newer one', async () => {
    let first!: (r: Response) => void;
    const answers = [new Promise<Response>((r) => { first = r; }), Promise.resolve(json({ node_id: 'new', network: 'testnet' }))];
    const source = new NodeBindingSource({
      nodeUrl: 'http://localhost', health: async () => (await answers.shift()!).json(),
    });
    const old = source.get();
    source.forget();
    expect((await source.get()).nodeId).toBe('new');
    first(json({ node_id: 'old', network: 'testnet' }));
    await old;
    expect((await source.get()).nodeId).toBe('new');
  });

  it('a node naming another one counts as unreachable, and peers get a normal URL', async () => {
    health.version = '1';
    expect(await pingNode('https://evil.example.org')).toBe(Infinity);
    expect(await pingNode('https://victim.example.org')).toBeLessThan(Infinity);
    health.node_id = [VICTIM];
    expect(await pingNode('https://victim.example.org')).toBe(Infinity);
    const peers = { nodes: [{ api_endpoint: 'https://Evil%2Eexample' }, { api_endpoint: 'https:evil2.example' }], records: [] };
    vi.stubGlobal('fetch', vi.fn(async () => json(peers)));
    const found = await discoverAndPingNodes('https://victim.example.org');
    expect(found.map((n) => n.url)).toEqual(['https://victim.example.org', 'https://evil.example', 'https://evil2.example']);
    const known = await new OgmaraClient({ nodeUrl: 'https://victim.example.org' }).getKnownNodes();
    expect(known.map((n) => n.url)).not.toContain('https://Evil%2Eexample');
  });

  it('does not ask a refused node again with every request', async () => {
    const c = await client('https://evil.example.org');
    for (let i = 0; i < 5; i++) await expect(c.getUnreadCounts()).rejects.toBeInstanceOf(NodeMismatchError);
    const asked = vi.mocked(fetch).mock.calls.filter(([u]) => String(u).endsWith('/health'));
    expect(asked).toHaveLength(1);
  });

  it('asks the node who it is again after a refused login', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    const c = await client('https://unregistered.example.org');
    health.node_id = UNKNOWN;
    expect((await c.getNodeBinding()).nodeId).toBe(UNKNOWN);
    health.node_id = nodeIdOf(key(8));
    answer = 401;
    await expect(c.getUnreadCounts()).rejects.toThrow('401');
    expect((await c.getNodeBinding()).nodeId).toBe(UNKNOWN); // just asked
    vi.setSystemTime(Date.now() + 10_000);
    await expect(c.getUnreadCounts()).rejects.toThrow('401');
    expect((await c.getNodeBinding()).nodeId).toBe(nodeIdOf(key(8)));
  });
});

describe('WebSocket', () => {
  class FakeSocket {
    static OPEN = 1;
    static last: FakeSocket;
    static all: FakeSocket[] = [];
    onclose?: () => void;
    readyState = 1;
    sent: string[] = [];
    closed = false;
    onopen?: () => void;
    constructor(public url: string) {
      FakeSocket.last = this;
      FakeSocket.all.push(this);
      queueMicrotask(() => this.onopen?.());
    }
    send(d: string) { this.sent.push(d); }
    close() { this.closed = true; this.onclose?.(); }
  }

  it('sends no login to a node that names another node, and logs in once it is right', async () => {
    vi.stubGlobal('WebSocket', FakeSocket);
    vi.useFakeTimers({ toFake: ['Date'] });
    const errors: Error[] = [];
    const sub = subscribe({
      nodeUrl: 'https://evil.example.org', signer: await signer(), reconnectDelay: 5, maxReconnectDelay: 5,
      onEvent: () => {}, onError: (e) => errors.push(e),
    });
    await vi.waitFor(() => expect(errors.length).toBeGreaterThan(1)); // tried again
    expect(errors[0]).toBeInstanceOf(NodeMismatchError);
    expect(FakeSocket.all.flatMap((s) => s.sent)).toEqual([]);
    expect(FakeSocket.all[0].closed).toBe(true);
    registry.set([...registry.keys()][0], ['/dns4/evil.example.org/tcp/1']); // its owner publishes the host
    vi.setSystemTime(Date.now() + 61_000);
    await vi.waitFor(() => expect(FakeSocket.last.sent).toHaveLength(1));
    sub.close();
  });

  it('repeats a check that was not possible at the login, and leaves the wrong node', async () => {
    vi.stubGlobal('WebSocket', FakeSocket);
    const own = signer();
    vi.useFakeTimers();
    klever = 'down';
    const errors: Error[] = [];
    const sub = subscribe({
      nodeUrl: 'https://evil.example.org', signer: await own, onEvent: () => {}, onError: (e) => errors.push(e),
    });
    const socket = FakeSocket.last;
    await vi.waitFor(() => expect(socket.sent).toHaveLength(1));
    klever = 'up';
    await vi.advanceTimersByTimeAsync(64_000);
    expect(socket.closed).toBe(true);
    expect(errors[0]).toBeInstanceOf(NodeMismatchError);
    expect(FakeSocket.last).not.toBe(socket);
    expect(FakeSocket.last.sent).toEqual([]);
    sub.close();
    const count = errors.length;
    await vi.advanceTimersByTimeAsync(200_000);
    expect(errors).toHaveLength(count);
    expect(vi.getTimerCount()).toBe(0);
  });

  it('reports nothing after close(), also with a check still running', async () => {
    vi.stubGlobal('WebSocket', FakeSocket);
    klever = 'slow';
    const errors: Error[] = [];
    const sub = subscribe({
      nodeUrl: 'https://evil.example.org', signer: await signer(), onEvent: () => {}, onError: (e) => errors.push(e),
    });
    await vi.waitFor(() => expect(queries.length).toBeGreaterThan(0));
    sub.close();
    await new Promise((r) => setTimeout(r, 150));
    expect(errors).toEqual([]);
  });

  it('logs in at the registered host', async () => {
    vi.stubGlobal('WebSocket', FakeSocket);
    const sub = subscribe({ nodeUrl: 'https://victim.example.org', signer: await signer(), onEvent: () => {} });
    await vi.waitFor(() => expect(FakeSocket.last.sent).toHaveLength(1));
    expect(JSON.parse(FakeSocket.last.sent[0]).signature).toBeTruthy();
    sub.close();
  });
});
