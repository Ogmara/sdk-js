/** Shared parts of the metadata removal, see `mediaMetadata.ts`. */

/** Value of {@link MediaMetadataError.code}. */
export const MEDIA_METADATA_ERROR_CODE = 'MEDIA_METADATA_NOT_REMOVABLE';

/** The file is a photo or video whose metadata cannot be removed safely. */
export class MediaMetadataError extends Error {
  /** Stable identifier for callers that translate the message. */
  readonly code = MEDIA_METADATA_ERROR_CODE;
  constructor(detail: string) {
    super(`Private metadata could not be removed from this file: ${detail}`);
    this.name = 'MediaMetadataError';
  }
}

export function ascii(b: Uint8Array, at: number, len: number): string {
  let s = '';
  for (let i = at; i < at + len && i < b.length; i++) s += String.fromCharCode(b[i]);
  return s;
}

/** Text to bytes; `text` must be plain ASCII. */
export function bytesOf(text: string): Uint8Array {
  const out = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i++) out[i] = text.charCodeAt(i);
  return out;
}

export function viewOf(b: Uint8Array): DataView {
  return new DataView(b.buffer, b.byteOffset, b.byteLength);
}

export function concat(parts: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
}

/** Far more parts than real files have; keeps crafted ones from using up the memory. */
const MAX_PARTS = 500_000;

/** Append to a list of file parts, refusing absurd amounts. */
export function addPart<T>(list: T[], part: T): void {
  if (list.length >= MAX_PARTS) throw new MediaMetadataError('damaged file structure');
  list.push(part);
}
