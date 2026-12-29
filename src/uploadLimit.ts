/** How large an uploaded file may be, and how long its upload may take. */

/** Nodes before l2-node 0.166.0 don't publish a limit and take 10 MiB per request, form included. */
const OLD_NODE_FILE_BYTES = 10 * 1024 * 1024 - 16 * 1024;
/** What encryption adds to a file. */
const ENCRYPTION_BYTES = 16;
/** Slowest upload that is waited for: about 0.5 Mbit/s. */
const MIN_BYTES_PER_SECOND = 64 * 1024;
/** The node ends every upload after 15 minutes. */
const MAX_UPLOAD_MS = 15 * 60 * 1000;

/**
 * Largest file, in bytes, that a node takes, from its `health()` answer. Fits files that are
 * encrypted first, too. 0 means that the node's owner takes no files. The app may need a lower
 * limit of its own, as files are held in memory.
 */
export function maxUploadFileBytes(health: { max_upload_bytes?: unknown } | null | undefined): number {
  const max = health?.max_upload_bytes;
  if (typeof max !== 'number' || !Number.isFinite(max) || max < 0) return OLD_NODE_FILE_BYTES;
  return Math.max(0, Math.floor(max) - ENCRYPTION_BYTES);
}

/** Timeout for uploading `size` bytes: `base` for the answer plus time for a slow connection. */
export function uploadTimeoutMs(size: number, base: number): number {
  return base + Math.min(MAX_UPLOAD_MS, (size / MIN_BYTES_PER_SECOND) * 1000);
}
