/**
 * Which node a login is signed for.
 *
 * Auth signatures name the node they are meant for (`node_id`). A client that
 * believes the ID a node reports about itself can be used: a hostile node names
 * another node, gets a login for it and uses it there as the user. So the
 * reported ID is checked against the on-chain registry: a registered node's ID
 * is computed from its registered key, and only its owner can publish the host
 * names it is reached under.
 *
 * Refused: a node that names the ID of a registered node published under other
 * hosts. NOT detected, because the registry says nothing about them: a node that
 * names an unregistered node, one registered without an address, a paused one
 * (the contract doesn't list it), or one that anchors with a separate wallet (it
 * is registered under that wallet's key).
 * Local addresses are not checked: people reach their own node that way.
 *
 * When the registry can't be read and nothing is known against the node from the
 * last ten minutes, the login goes ahead and the check is repeated later. Otherwise
 * an outage of the Klever RPC would lock everyone out.
 */
import { sha256 } from '@noble/hashes/sha2.js';
import {
  NUMERIC_NAME, PLAIN_IPV4, bytesToHex, isPrivateDnsName, isPrivateIpv4, listRegisteredKeys, readNodeMultiaddrs,
  type ScNetwork,
} from './sc_discovery';
import { assertNodeBinding, type NodeBinding } from './auth';

/** The node reports a different network than the configured `expectedNetwork`. */
export class NetworkMismatchError extends Error {
  constructor(public readonly nodeNetwork: string, public readonly expectedNetwork: string) {
    super(`node network "${nodeNetwork}" does not match the configured "${expectedNetwork}"`);
    this.name = 'NetworkMismatchError';
  }
}

/** For error texts: anyone can register any text as a host. */
function shownHosts(hosts: string[]): string {
  return hosts.filter((h) => /^[a-z0-9.:-]{1,80}$/.test(h)).slice(0, 3).join(', ') || '?';
}

/** The node names an ID that belongs to another node. Nothing was signed for it. */
export class NodeMismatchError extends Error {
  /** What was expected: the configured ID, or hosts the ID is registered with. */
  readonly expected: string;

  constructor(
    public readonly nodeUrl: string,
    /** The ID the node reported. */
    public readonly nodeId: string,
    expected: string | string[],
  ) {
    const shown = typeof expected === 'string' ? expected : shownHosts(expected);
    super(`node ${nodeUrl} reports the ID ${nodeId}, expected ${shown}`);
    this.expected = shown;
    this.name = 'NodeMismatchError';
  }
}

/**
 * - `verified`: the registry lists this ID with this host.
 * - `mismatch`: the registry lists this ID with other hosts only.
 * - `unregistered`: the registry can't tell (not registered, or without an address).
 * - `local`: a local address, not checked.
 * - `unavailable`: the registry could not be read.
 */
export type NodeIdentityStatus = 'verified' | 'mismatch' | 'unregistered' | 'local' | 'unavailable';

export interface NodeIdentityCheck {
  status: NodeIdentityStatus;
  /** Host names the ID is registered with. */
  hosts: string[];
}

const LIST_TTL_MS = 10 * 60_000;
/** Before a node is refused, answers older than this are read again. */
const FRESH_MS = 60_000;
/** Longest wait for the registry before a login goes ahead without it. */
const CHECK_LIMIT_MS = 5_000;
const RECHECK_MS = 60_000;
/** After a refused login the node is asked who it is at most this often. */
const ASK_AGAIN_MS = 10_000;

const BASE58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

function base58(bytes: Uint8Array): string {
  let n = BigInt('0x' + (bytesToHex(bytes) || '0'));
  let out = '';
  for (; n > 0n; n /= 58n) out = BASE58[Number(n % 58n)] + out;
  for (let i = 0; i < bytes.length && bytes[i] === 0; i++) out = '1' + out;
  return out;
}

/** The Ogmara node ID of a public key: Base58 of the first 20 bytes of its SHA-256. */
export function nodeIdOf(publicKey: Uint8Array): string {
  return base58(sha256(publicKey).slice(0, 20));
}

/**
 * Lower-case host of a plain http(s) URL (IPv6 without brackets), else null. A URL
 * written in any other way (`https:host`, `%2E`, `user@`, other dots) may lead
 * elsewhere than it seems, so it is neither local nor a registered host. Not
 * `new URL`: older React Native versions don't implement it fully.
 */
function hostOf(url: string): { name: string; v6: boolean } | null {
  const m = /^https?:\/\/(?:\[([0-9a-f:.]+)\]|([a-z0-9._-]+))(?::\d{1,5})?(?:[/?#].*)?$/i.exec(url);
  if (!m) return null;
  return m[1] ? { name: canonicalV6(m[1]), v6: true } : { name: m[2].toLowerCase().replace(/\.$/, ''), v6: false };
}

/** The eight groups of an IPv6 address written out, so that two spellings are equal. */
function canonicalV6(ip: string): string {
  const [head, tail] = ip.toLowerCase().split('::');
  const groups = (part?: string) => (part ? part.split(':').map((g) => g.replace(/^0+(?=.)/, '')) : []);
  if (tail === undefined) return groups(head).join(':');
  const [left, right] = [groups(head), groups(tail)];
  return [...left, ...Array(Math.max(0, 8 - left.length - right.length)).fill('0'), ...right].join(':');
}

/** Whether a host is this machine or one in the local network; false when in doubt. */
function isLocalHost(host: { name: string; v6: boolean } | null): boolean {
  if (!host) return false;
  const { name, v6 } = host;
  // Loopback, link-local fe80::/10 and unique local fc00::/7.
  if (v6) return /^(?:0:){7}1$|^fe[89ab][0-9a-f]:|^f[cd][0-9a-f]{2}:/.test(name);
  if (PLAIN_IPV4.test(name)) return isPrivateIpv4(name);
  // `0x5db8d822` is a public IPv4 address; names in .arpa can lead to public machines.
  return !NUMERIC_NAME.test(name) && !name.endsWith('.arpa') && isPrivateDnsName(name);
}

interface Answer<T> { /** When its read started. */ at: number; /** Number of that read. */ no: number; value: T }

/** Shares answers and keeps them for a while. A read that fails or hangs never removes the last good answer. */
class Cached<T> {
  private good = new Map<string, Answer<T>>();
  private running = new Map<string, { at: number; answer: Promise<T> }>();
  private reads = 0;

  /** The last good answer, if it was not older than `maxAgeMs` at the time `now`. */
  last(key: string, maxAgeMs: number, now: number): Answer<T> | undefined {
    const known = this.good.get(key);
    return known && now - known.at < maxAgeMs ? known : undefined;
  }

  read(key: string, maxAgeMs: number, load: () => Promise<T>): Promise<T> {
    const now = Date.now();
    // Also not when the clock was set back.
    const recent = (at: number) => now >= at && now - at < maxAgeMs;
    const known = this.good.get(key);
    if (known && recent(known.at)) return Promise.resolve(known.value);
    const { good, running } = this; // clear() replaces both
    const shared = running.get(key);
    if (shared && recent(shared.at)) return shared.answer;
    const no = ++this.reads;
    const entry = {
      at: now,
      answer: load().then((value) => {
        if ((good.get(key)?.no ?? 0) < no) good.set(key, { at: now, no, value }); // not over a newer one
        return value;
      }).finally(() => {
        if (running.get(key) === entry) running.delete(key);
      }),
    };
    running.set(key, entry);
    return entry.answer;
  }

  clear(): void {
    this.good = new Map();
    this.running = new Map();
  }
}

/** Registered keys (hex) by node ID, per network. */
const registries = new Cached<{ keys: Map<string, string>; complete: boolean }>();
/** Host names by network and key. */
const hostLists = new Cached<string[]>();

/**
 * Hosts caught naming another node's ID. Such a host stays refused for a while when
 * the registry can't be read, or when it names another ID meanwhile.
 */
const caught = new Map<string, { nodeId: string; hosts: string[]; until: number }>();
const CAUGHT_MS = 10 * 60_000;
/** Hosts come from other nodes too, so their number is limited. */
const MAX_CAUGHT = 200;

/**
 * `at`: when the registry said so. `started`: when the check did; what was known then
 * counts, however long the check took. So an expired entry is not removed here: a
 * check that started earlier may still need it.
 */
function rememberCaught(
  host: string, nodeId: string, result: NodeIdentityCheck, at: number, started: number,
): NodeIdentityCheck {
  const entry = caught.get(host);
  const known = entry && started < entry.until ? entry : undefined;
  if (result.status === 'mismatch') {
    caught.delete(host); // to the end: the oldest is dropped first
    caught.set(host, { nodeId, hosts: result.hosts, until: Math.max(known?.until ?? 0, at + CAUGHT_MS) });
    if (caught.size > MAX_CAUGHT) caught.delete(caught.keys().next().value!);
    return result;
  }
  if (!known) return result;
  if (result.status === 'verified') {
    // The same ID is right by now: the operator has published this host. Another
    // one leaves the entry: several nodes can run on one host.
    if (known.nodeId === nodeId) caught.delete(host);
    return result;
  }
  return { status: 'mismatch', hosts: known.hosts };
}

/** Forget everything read from the registry (for tests). */
export function clearNodeIdentityCache(): void {
  registries.clear();
  hostLists.clear();
  caught.clear();
}

function readRegistry(network: ScNetwork, maxAgeMs: number) {
  return registries.read(network, maxAgeMs, async () => {
    const started = Date.now();
    const { nodes, complete } = await listRegisteredKeys(network, { timeoutMs: CHECK_LIMIT_MS, maxPages: 32 });
    // A failed read, which must not count as "no node is registered".
    if (nodes.length === 0) throw new Error('empty node registry');
    const keys = new Map(nodes.map((n) => [nodeIdOf(n.key), bytesToHex(n.key)]));
    // Part of the list does not replace one that knows more.
    const known = complete ? undefined : registries.last(network, LIST_TTL_MS, started);
    if (known && [...known.value.keys.keys()].some((id) => !keys.has(id))) throw new Error('incomplete node registry');
    return { keys, complete };
  });
}

function readHosts(network: ScNetwork, key: string, maxAgeMs: number): Promise<string[]> {
  return hostLists.read(`${network}:${key}`, maxAgeMs, async () => {
    const addresses = await readNodeMultiaddrs(network, key, CHECK_LIMIT_MS);
    const hosts = addresses.flatMap((a) => {
      const [, protocol, host] = /^\/(dns4|dns6|dns|dnsaddr|ip4|ip6)\/([^/]+)/.exec(a) ?? [];
      if (!host) return [];
      return protocol === 'ip6' ? canonicalV6(host) : host.toLowerCase().replace(/\.$/, '');
    });
    return [...new Set(hosts)];
  });
}

const isKnownNetwork = (network: string): network is ScNetwork => network === 'mainnet' || network === 'testnet';

const matches = (host: string | undefined, hosts: string[]) => host !== undefined && hosts.includes(host);

async function check(host: string | undefined, nodeId: string, network: ScNetwork): Promise<NodeIdentityCheck> {
  const look = async (maxAge: number): Promise<NodeIdentityCheck> => {
    const { keys, complete } = await readRegistry(network, maxAge);
    const key = keys.get(nodeId);
    if (!key) return { status: complete ? 'unregistered' : 'unavailable', hosts: [] };
    const hosts = await readHosts(network, key, maxAge);
    if (hosts.length === 0) return { status: 'unregistered', hosts };
    return { status: matches(host, hosts) ? 'verified' : 'mismatch', hosts };
  };
  const first = await look(LIST_TTL_MS);
  // The owner may just have published the host, or part of the list was missing.
  return first.status === 'mismatch' || first.status === 'unavailable' ? look(FRESH_MS) : first;
}

/** What the last good answers say against the host, for when no fresh one can be read. */
function keptMismatch(host: string | undefined, nodeId: string, network: ScNetwork, now: number) {
  const registry = registries.last(network, LIST_TTL_MS, now);
  const key = registry?.value.keys.get(nodeId);
  const hosts = key && hostLists.last(`${network}:${key}`, LIST_TTL_MS, now);
  if (!registry || !hosts || hosts.value.length === 0 || matches(host, hosts.value)) return undefined;
  return { hosts: hosts.value, at: Math.min(registry.at, hosts.at) };
}

/**
 * Whether the node at `nodeUrl` may call itself `nodeId`, by the on-chain
 * registry of `network`. Never rejects and takes at most `limitMs` (5 s). Apps use
 * it to leave out a node before choosing it; a client signs nothing for one anyway.
 */
export async function checkNodeIdentity(
  nodeUrl: string, nodeId: string, network: string, limitMs = CHECK_LIMIT_MS,
): Promise<NodeIdentityCheck> {
  const host = hostOf(nodeUrl);
  if (isLocalHost(host)) return { status: 'local', hosts: [] };
  // A login for a network that does not exist is accepted nowhere.
  if (!isKnownNetwork(network)) return { status: 'unregistered', hosts: [] };
  const unavailable: NodeIdentityCheck = { status: 'unavailable', hosts: [] };
  const started = Date.now();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const limit = new Promise<NodeIdentityCheck>((resolve) => {
    timer = setTimeout(() => resolve(unavailable), limitMs);
  });
  const answer = await Promise.race([check(host?.name, nodeId, network), limit]).catch(() => unavailable);
  clearTimeout(timer);
  const name = host?.name ?? nodeUrl;
  // Every way a read can fail (error, hanging, incomplete list) ends here.
  const kept = answer.status === 'unavailable' ? keptMismatch(host?.name, nodeId, network, started) : undefined;
  return kept
    ? rememberCaught(name, nodeId, { status: 'mismatch', hosts: kept.hosts }, kept.at, started)
    : rememberCaught(name, nodeId, answer, Date.now(), started);
}

export interface NodeBindingOptions {
  nodeUrl: string;
  expectedNetwork?: string;
  expectedNodeId?: string;
  /** Reads the node's `/health`, unsigned. */
  health: () => Promise<{ node_id?: string; network?: string }>;
  /** A repeated check found that the node in use is the wrong one. */
  onRefused?: () => void;
}

/** Finds out, checks and remembers the node a client signs for. */
export class NodeBindingSource {
  private binding?: NodeBinding;
  private running?: Promise<NodeBinding>;
  private loadedAt = 0;
  /** A node found to be the wrong one is not asked again for a while. */
  private refused?: { error: NodeMismatchError; until: number };
  /** When to repeat a check that could not be done. */
  private recheckAt = Infinity;

  constructor(private readonly options: NodeBindingOptions) {}

  async get(): Promise<NodeBinding> {
    if (this.binding) {
      if (Date.now() >= this.recheckAt) void this.recheck(this.binding);
      return this.binding;
    }
    if (this.refused && Date.now() < this.refused.until) throw this.refused.error;
    if (!this.running) {
      const isCurrent = () => this.running === running;
      const running: Promise<NodeBinding> = this.load(isCurrent).catch((error) => {
        if (error instanceof NodeMismatchError) this.refused = { error, until: Date.now() + RECHECK_MS };
        throw error;
      }).finally(() => {
        if (this.running === running) this.running = undefined;
      });
      this.running = running;
    }
    return this.running;
  }

  /** The node refused a login: perhaps another node answers there now. */
  loginRefused(): void {
    if (Date.now() - this.loadedAt >= ASK_AGAIN_MS) this.forget();
  }

  /** Ask the node again before the next signature. */
  forget(): void {
    this.binding = undefined;
    this.running = undefined;
  }

  private async load(isCurrent: () => boolean): Promise<NodeBinding> {
    const { nodeUrl, expectedNetwork, expectedNodeId } = this.options;
    if (expectedNodeId === undefined && expectedNetwork && isKnownNetwork(expectedNetwork) && !isLocalHost(hostOf(nodeUrl))) {
      // Saves a round trip: the list is needed anyway.
      readRegistry(expectedNetwork, LIST_TTL_MS).catch(() => {});
    }
    const { node_id: nodeId, network } = await this.options.health();
    if (!nodeId || !network) {
      throw new Error('node /health did not return node_id/network — node too old for host-bound auth');
    }
    const binding = { network, nodeId };
    assertNodeBinding(binding);
    if (expectedNetwork !== undefined && network !== expectedNetwork) {
      throw new NetworkMismatchError(network, expectedNetwork);
    }
    let recheckAt = Infinity;
    if (expectedNodeId !== undefined) {
      if (nodeId !== expectedNodeId) throw new NodeMismatchError(nodeUrl, nodeId, expectedNodeId);
    } else {
      const { status, hosts } = await checkNodeIdentity(nodeUrl, nodeId, network);
      if (status === 'mismatch') throw new NodeMismatchError(nodeUrl, nodeId, hosts);
      if (status === 'unavailable') recheckAt = Date.now() + RECHECK_MS;
    }
    if (isCurrent()) {
      this.recheckAt = recheckAt;
      this.loadedAt = Date.now();
      this.binding = binding;
    }
    return binding;
  }

  private async recheck(binding: NodeBinding): Promise<void> {
    this.recheckAt = Date.now() + RECHECK_MS;
    const { status } = await checkNodeIdentity(this.options.nodeUrl, binding.nodeId, binding.network);
    if (this.binding !== binding) return;
    // The next signature then loads again and is refused.
    if (status === 'mismatch') {
      this.forget();
      this.options.onRefused?.();
    }
    if (status !== 'unavailable') this.recheckAt = Infinity;
  }
}
