/**
 * `fetch` for requests to an L2 node: waits and asks again when the node's
 * per-IP limit turned the request away (l2-node `api.rate_limit_per_ip`).
 *
 * That limiter runs before anything else in the node, so a request it refused
 * was not handled at all: repeating it is safe for writes too, and its signed
 * nonce is still unused. It refills steadily (one request every 600 ms at the
 * old default), so a short wait is enough. Other 429 answers (proof of work,
 * per-wallet limits) are JSON and go back to the caller.
 */

/** Waits before the next tries, each up to 50 % longer so that they spread out. */
const BUSY_WAITS_MS = [700, 1400, 2800];
/** A node asking for a longer pause than this is not waited for. */
const MAX_RETRY_AFTER_SECS = 5;

const BUSY_TEXT = 'Too Many Requests!';
/** The limiter's answer is one short line; anything longer is not its answer. */
const MAX_BUSY_BYTES = 200;

/** The start of a body, read from a clone and never more than a little: the node is not trusted. */
async function startOfBody(resp: Response): Promise<string> {
  const length = resp.headers?.get('content-length');
  if (Number(length ?? 0) > MAX_BUSY_BYTES) return '';
  const reader = resp.clone().body?.getReader?.();
  // No streams (older React Native): only a body of a known, small size is read.
  if (!reader) return length ? resp.clone().text() : '';
  let text = '';
  const decoder = new TextDecoder();
  while (text.length < BUSY_TEXT.length) {
    const { done, value } = await reader.read();
    if (done) break;
    text += decoder.decode(value.subarray(0, MAX_BUSY_BYTES), { stream: true });
  }
  // Not awaited: it settles only when the caller is done with the other copy.
  reader.cancel().catch(() => {});
  return text;
}

/** Whether the node's per-IP limiter refused the request (plain text, never JSON). */
export async function isNodeBusy(resp: Response): Promise<boolean> {
  if (resp.status !== 429 || typeof resp.clone !== 'function') return false;
  if ((resp.headers?.get('content-type') ?? '').includes('json')) return false;
  if (Number(resp.headers?.get('retry-after') ?? 0) > MAX_RETRY_AFTER_SECS) return false;
  return (await startOfBody(resp)).startsWith(BUSY_TEXT);
}

/**
 * A write was answered from another address than the one it was sent to. A 301/302
 * redirect turns a POST into a GET, so the node never saw the write although the
 * answer may say 200.
 */
export class NodeRedirectError extends Error {
  constructor(public readonly requested: string, public readonly answeredBy: string) {
    super(`the node redirects to ${answeredBy}; the request may not have been handled, use that address`);
    this.name = 'NodeRedirectError';
  }
}

/** The address an answer came from when it is not the requested one (`null`: the same, or unknown). */
function redirectedTo(requested: string, resp: Response): URL | null {
  if (!resp.url) return null;
  try {
    const from = new URL(requested);
    const to = new URL(resp.url);
    return from.origin === to.origin && from.pathname === to.pathname ? null : to;
  } catch {
    return null;
  }
}

export const HEALTH_PATH = '/api/v1/health';

/**
 * The https address of a node (`nodeUrl`, http) whose health answer `resp` came from
 * there; `null` for anything else. Only the same host and path count: a redirect never
 * moves a client to another node, nor back to http. A path in the address stays.
 */
export function httpsUpgrade(nodeUrl: string, resp: Response): string | null {
  const requested = `${nodeUrl}${HEALTH_PATH}`;
  const to = redirectedTo(requested, resp);
  if (!to || to.protocol !== 'https:') return null;
  const from = new URL(requested);
  if (from.protocol !== 'http:' || from.hostname !== to.hostname || from.pathname !== to.pathname) return null;
  return to.origin + from.pathname.slice(0, -HEALTH_PATH.length);
}

/** Whether the wait ended by itself, not by the caller's abort. */
function waited(ms: number, signal?: AbortSignal | null): Promise<boolean> {
  return new Promise((resolve) => {
    if (signal?.aborted) return resolve(false);
    const stop = (): void => {
      clearTimeout(timer);
      resolve(false);
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', stop);
      resolve(true);
    }, ms);
    signal?.addEventListener('abort', stop, { once: true });
  });
}

/**
 * `onTry` gets the duration of each single request, without the waits.
 *
 * Once the node answered "busy", a read never ends as if the node had not answered:
 * when the caller's time runs out or a repeat fails, the 429 is returned (the
 * key-vault survey must tell a busy node from a dead one). A failed repeat of a
 * WRITE still throws: the node may have handled it.
 *
 * @throws NodeRedirectError when a write was redirected.
 */
export async function nodeFetch(url: string, init?: RequestInit, onTry?: (ms: number) => void): Promise<Response> {
  const read = ['GET', 'HEAD'].includes((init?.method ?? 'GET').toUpperCase());
  let busy: Response | null = null;
  for (let i = 0; ; i++) {
    const start = Date.now();
    let resp: Response;
    try {
      resp = await fetch(url, init);
    } catch (e) {
      if (busy && read) return busy;
      throw e;
    }
    onTry?.(Date.now() - start);
    const other = read ? null : redirectedTo(url, resp);
    if (other) {
      resp.body?.cancel().catch(() => {});
      throw new NodeRedirectError(url, other.origin);
    }
    // A body that breaks off leaves the 429 itself to the caller.
    if (i >= BUSY_WAITS_MS.length || !(await isNodeBusy(resp).catch(() => false))) return resp;
    busy?.body?.cancel().catch(() => {});
    busy = resp;
    if (!(await waited(BUSY_WAITS_MS[i] * (1 + Math.random() / 2), init?.signal))) return resp;
  }
}
