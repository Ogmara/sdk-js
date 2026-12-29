/**
 * Removes private metadata from photos and videos before they are uploaded.
 *
 * Cameras write the place, the time, the device and often a serial number into
 * the files they produce. Nodes store uploads byte for byte, so whatever is in
 * the file is readable by everyone who can open it. This module takes that data
 * out on the sender's device.
 *
 * It works on the container only: pixels, colour profile, animation and image
 * orientation stay as they are, and nothing is recompressed. It has no DOM or
 * platform dependency (browsers, Node.js, Tauri, Hermes).
 *
 * Handled: JPEG, PNG, WebP, GIF, JPEG XL, HEIC/HEIF/AVIF, MP4/MOV.
 * Refused (they carry camera data and cannot be cleaned here): TIFF, camera raw
 * files, JPEG 2000, PSD, and handled formats that are damaged.
 * Every other file type is returned untouched. In particular WebM, AVI, MP3, PDF
 * and SVG are NOT cleaned.
 *
 * In MP4, MOV and HEIC only bytes that belong to a kept picture, video or sound
 * survive; all other media data is overwritten.
 *
 * What the file is meant to show is kept: orientation, colour profile, animation,
 * 360-degree projection, HDR gain map, subtitles and chapters. A subtitle track goes
 * only if it holds camera data (coordinates, recording time), as drones write it.
 *
 * Known remainder: previews inside HEIC/AVIF, the format brand of a file, and data
 * that a camera or encoder wrote into the video or sound stream itself. Free-form
 * notes in H.264 and H.265 streams are removed, those of other codecs are not.
 */

import { isBoxFile, stripBmff, stripJxl } from './mediaMetadataBoxes';
import { MediaMetadataError, addPart, ascii, bytesOf, concat, viewOf } from './mediaMetadataCommon';
import { displayXmp, isGainMapXmp } from './mediaMetadataXmp';

export { MEDIA_METADATA_ERROR_CODE, MediaMetadataError } from './mediaMetadataCommon';

type Format = 'jpeg' | 'png' | 'webp' | 'gif' | 'jxl' | 'bmff' | 'refused';

/** Bytes needed to recognise a format. */
const SNIFF_BYTES = 16;

/** First bytes of photo formats that carry camera data and are not handled here. */
const REFUSED_SIGNATURES = [
  'II*\0', 'MM\0*', 'II+\0', 'MM\0+', // TIFF, BigTIFF, DNG, CR2, NEF, ARW
  'IIU\0', 'IIRO\x08\0\0\0', 'IIRS\x08\0\0\0', 'MMOR\0\0\0\x08', // Panasonic, Olympus
  'II\x1a\0', '\0MRM', 'FUJIFILMCCD-RAW', // Canon CRW, Minolta, Fuji
  'II\xbc\x01', '8BPS\0', // JPEG XR, Photoshop
];

/**
 * Recognise a format by its first bytes; file names and MIME types can be wrong.
 * `b` may be only the start of a file of `total` bytes: MP4 and MOV are then reported
 * when they are possible, not when they are certain. Text must not be mistaken for media.
 */
function sniff(b: Uint8Array, total: number): Format | null {
  if (b.length < 4) return null;
  if (b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return 'jpeg';
  if (b[0] === 0x89 && ascii(b, 1, 3) === 'PNG') return 'png';
  if (ascii(b, 0, 4) === 'RIFF' && ascii(b, 8, 4) === 'WEBP') return 'webp';
  const six = ascii(b, 0, 6);
  if (six === 'GIF87a' || six === 'GIF89a') {
    // A sentence about GIFs has only readable characters where a GIF has its header.
    return b.subarray(6, 13).every((c) => c >= 0x20 && c < 0x7f) ? null : 'gif';
  }
  const start = ascii(b, 0, SNIFF_BYTES);
  if (REFUSED_SIGNATURES.some((sig) => start.startsWith(sig))) return 'refused';
  if (start.startsWith('FOVb') && b[5] === 0) return 'refused'; // Sigma raw
  const type = ascii(b, 4, 4);
  if (type === 'JXL ') return 'jxl';
  if (type === 'jP  ') return 'refused';
  if (isBoxFile(b, total)) return 'bmff';
  return null;
}

// ── EXIF orientation ────────────────────────────────────────────────

/** Read the orientation (1-8) from a TIFF block; 1 (upright) when absent or unreadable. */
function readOrientation(tiff: Uint8Array): number {
  if (tiff.length < 14) return 1;
  const order = ascii(tiff, 0, 2);
  if (order !== 'II' && order !== 'MM') return 1;
  const le = order === 'II';
  const v = viewOf(tiff);
  const ifd = v.getUint32(4, le);
  if (ifd + 2 > tiff.length) return 1;
  const count = v.getUint16(ifd, le);
  for (let i = 0; i < count; i++) {
    const at = ifd + 2 + i * 12;
    if (at + 12 > tiff.length) return 1;
    if (v.getUint16(at, le) !== 0x0112) continue;
    const value = v.getUint16(at + 8, le);
    return value >= 1 && value <= 8 ? value : 1;
  }
  return 1;
}

/** A TIFF block that holds the orientation and nothing else. */
function orientationTiff(orientation: number): Uint8Array {
  return new Uint8Array([
    0x4d, 0x4d, 0, 0x2a, 0, 0, 0, 8, // big endian, first directory at 8
    0, 1, // one entry
    0x01, 0x12, 0, 3, 0, 0, 0, 1, 0, orientation, 0, 0,
    0, 0, 0, 0, // no further directory
  ]);
}

function withoutExifPrefix(b: Uint8Array): Uint8Array {
  return ascii(b, 0, 6) === 'Exif\0\0' ? b.subarray(6) : b;
}

// ── JPEG ────────────────────────────────────────────────────────────

const XMP_LABEL = 'http://ns.adobe.com/xap/1.0/\0';
/** ISO 21496-1 gain map data: a version in the photo, the numbers in the gain map. */
const ISO_GAIN_LABEL = 'urn:iso:std:iso:ts:21496:-1\0';
const ISO_GAIN_MAX = 4 + 1 + 16 + 3 * 40;

interface JpegParts {
  jfif: Uint8Array | null;
  orientation: number;
  /** Display values are taken from it, the text itself is never copied. */
  xmp: string;
  isoGain: Uint8Array | null;
  kept: Uint8Array[];
  ended: boolean;
  /** Position after the end marker. */
  end: number;
}

/** Take a JPEG apart, starting at its first byte. */
function readJpeg(b: Uint8Array, from: number): JpegParts {
  const v = viewOf(b);
  const r: JpegParts = { jfif: null, orientation: 1, xmp: '', isoGain: null, kept: [], ended: false, end: b.length };
  let sawExif = false;
  let sawScan = false;
  let p = from + 2;

  while (p < b.length) {
    // Decoders skip stray bytes between segments; those are dropped here.
    p = b.indexOf(0xff, p);
    if (p < 0) break;
    while (p < b.length && b[p] === 0xff) p++; // fill bytes
    if (p >= b.length) break;
    const marker = b[p++];
    if (marker === 0x00 || marker === 0x01 || marker === 0xd8 || (marker >= 0xd0 && marker <= 0xd7)) continue;
    if (marker === 0xd9) { r.ended = true; r.end = p; break; }

    const len = p + 2 <= b.length ? v.getUint16(p) : 0;
    if (len < 2 || p + len > b.length) {
      if (sawScan) break; // cut-off file: keep what can be displayed
      throw new MediaMetadataError('damaged JPEG');
    }
    const body = b.subarray(p + 2, p + len);
    const start = p - 2;
    p += len;

    if ((marker >= 0xe0 && marker <= 0xef) || marker === 0xfe) {
      if (marker === 0xe0 && !r.jfif && ascii(body, 0, 5) === 'JFIF\0' && body.length >= 14) {
        // Rewritten without its optional embedded thumbnail.
        r.jfif = concat([new Uint8Array([0xff, 0xe0, 0, 16]), body.subarray(0, 12), new Uint8Array(2)]);
      } else if (marker === 0xe1 && !sawExif && ascii(body, 0, 6) === 'Exif\0\0') {
        sawExif = true;
        r.orientation = readOrientation(body.subarray(6));
      } else if (marker === 0xe1 && !r.xmp && ascii(body, 0, XMP_LABEL.length) === XMP_LABEL) {
        r.xmp = ascii(body, XMP_LABEL.length, body.length);
      } else if (marker === 0xe2 && !r.isoGain && ascii(body, 0, ISO_GAIN_LABEL.length) === ISO_GAIN_LABEL
        && body.length <= ISO_GAIN_LABEL.length + ISO_GAIN_MAX) {
        r.isoGain = body.subarray(ISO_GAIN_LABEL.length);
      } else if (
        (marker === 0xe2 && ascii(body, 0, 12) === 'ICC_PROFILE\0') ||
        (marker === 0xee && ascii(body, 0, 5) === 'Adobe') // colour transform
      ) {
        addPart(r.kept, b.subarray(start, p));
      }
      continue;
    }

    if (marker < 0xc0 || marker > 0xdf) continue; // reserved, no decoder needs them

    if (marker === 0xda) {
      sawScan = true;
      // Image data runs to the next real marker (not a stuffed zero or restart).
      for (;;) {
        const ff = b.indexOf(0xff, p);
        if (ff < 0 || ff + 1 >= b.length) { p = b.length; break; }
        const next = b[ff + 1];
        if (next === 0x00 || (next >= 0xd0 && next <= 0xd7)) { p = ff + 2; continue; }
        if (next === 0xff) { p = ff + 1; continue; }
        p = ff;
        break;
      }
    }
    addPart(r.kept, b.subarray(start, p));
  }
  if (!sawScan) throw new MediaMetadataError('damaged JPEG');
  return r;
}

function jpegSegment(marker: number, label: string, body: Uint8Array): Uint8Array {
  const len = 2 + label.length + body.length;
  return concat([new Uint8Array([0xff, marker, len >> 8, len & 255]), bytesOf(label), body]);
}

/** Put a JPEG together again. `extra` segments go between header and picture. */
function writeJpeg(r: JpegParts, xmp: string | null, isoGain: Uint8Array | null, extra: Uint8Array[] = []): Uint8Array {
  const out: Uint8Array[] = [new Uint8Array([0xff, 0xd8])];
  if (r.jfif) out.push(r.jfif);
  if (r.orientation !== 1) out.push(jpegSegment(0xe1, 'Exif\0\0', orientationTiff(r.orientation)));
  if (xmp) out.push(jpegSegment(0xe1, XMP_LABEL, bytesOf(xmp)));
  if (isoGain) out.push(jpegSegment(0xe2, ISO_GAIN_LABEL, isoGain));
  out.push(...extra, ...r.kept);
  if (r.ended) out.push(new Uint8Array([0xff, 0xd9]));
  return concat(out);
}

/**
 * HDR photos carry a second, small JPEG after the end marker that says how
 * bright each area is. Returns it cleaned, or null.
 */
function findGainMap(b: Uint8Array, from: number): Uint8Array | null {
  let p = from;
  for (let tries = 0; tries < 8; tries++) {
    while (p >= 0 && !(b[p] === 0xff && b[p + 1] === 0xd8 && b[p + 2] === 0xff)) p = b.indexOf(0xff, p + 1);
    if (p < 0) return null;
    let next: JpegParts;
    try { next = readJpeg(b, p); } catch { return null; }
    const isGain = isGainMapXmp(next.xmp) || (next.isoGain !== null && next.isoGain.length > 4);
    if (isGain && next.ended) return writeJpeg(next, displayXmp(next.xmp), next.isoGain);
    p = next.end;
    if (p >= b.length) return null;
  }
  return null;
}

/** Index of the two pictures in an HDR photo. `at`: offset of the gain map from the TIFF header in it. */
function pictureIndex(mainBytes: number, gainBytes: number, at: number): Uint8Array {
  const body = new Uint8Array(82);
  const v = viewOf(body);
  body.set([0x4d, 0x4d, 0, 0x2a, 0, 0, 0, 8, 0, 3]);
  body.set([0xb0, 0x00, 0, 7, 0, 0, 0, 4, 0x30, 0x31, 0x30, 0x30], 10); // version 0100
  body.set([0xb0, 0x01, 0, 4, 0, 0, 0, 1, 0, 0, 0, 2], 22); // two pictures
  body.set([0xb0, 0x02, 0, 7, 0, 0, 0, 32, 0, 0, 0, 50], 34); // list at 50
  v.setUint32(50, 0x00030000); // main picture
  v.setUint32(54, mainBytes);
  v.setUint32(70, gainBytes);
  v.setUint32(74, at);
  return jpegSegment(0xe2, 'MPF\0', body);
}

function stripJpeg(b: Uint8Array): Uint8Array {
  const main = readJpeg(b, 0);
  // Everything after the end marker (motion photo video, further pictures with
  // their own camera data) is dropped, except for the HDR gain map.
  const gain = main.ended && main.end < b.length ? findGainMap(b, main.end) : null;
  if (!gain) return writeJpeg(main, displayXmp(main.xmp), null);
  const xmp = displayXmp(main.xmp, gain.length);
  const isoGain = main.isoGain && main.isoGain.length <= 4 ? main.isoGain : null;
  // The index has a fixed size, so its numbers can be filled in afterwards.
  const size = writeJpeg(main, xmp, isoGain, [pictureIndex(0, 0, 0)]).length;
  const before = writeJpeg({ ...main, kept: [], ended: false }, xmp, isoGain).length;
  const tiffAt = before + 8; // after marker, length and label
  const index = pictureIndex(size, gain.length, size - tiffAt);
  return concat([writeJpeg(main, xmp, isoGain, [index]), gain]);
}

// ── PNG ─────────────────────────────────────────────────────────────

/** Optional chunks that change how the image looks. All other optional chunks go. */
const PNG_KEEP = new Set([
  'tRNS', 'gAMA', 'cHRM', 'sRGB', 'iCCP', 'sBIT', 'bKGD', 'hIST', 'pHYs', 'sPLT',
  'cICP', 'mDCV', 'cLLI', 'acTL', 'fcTL', 'fdAT',
]);

/** Keyword, then: not compressed, no language, no translated keyword. */
const PNG_XMP_LABEL = 'XML:com.adobe.xmp\0\0\0\0\0';

function crc32(b: Uint8Array): number {
  let c = 0xffffffff;
  for (let i = 0; i < b.length; i++) {
    c ^= b[i];
    for (let k = 0; k < 8; k++) c = c & 1 ? (c >>> 1) ^ 0xedb88320 : c >>> 1;
  }
  return (c ^ 0xffffffff) >>> 0;
}

function pngChunk(type: string, data: Uint8Array): Uint8Array {
  const out = new Uint8Array(12 + data.length);
  const v = viewOf(out);
  v.setUint32(0, data.length);
  for (let i = 0; i < 4; i++) out[4 + i] = type.charCodeAt(i);
  out.set(data, 8);
  v.setUint32(8 + data.length, crc32(out.subarray(4, 8 + data.length)));
  return out;
}

function stripPng(b: Uint8Array): Uint8Array {
  const v = viewOf(b);
  const kept: Uint8Array[] = [b.subarray(0, 8)];
  let orientation = 1;
  let xmp: string | null = null;
  let firstData = -1;
  let p = 8;
  while (p + 12 <= b.length) {
    const end = p + 12 + v.getUint32(p);
    if (end > b.length) throw new MediaMetadataError('damaged PNG');
    const type = ascii(b, p + 4, 4);
    if (type === 'eXIf') orientation = readOrientation(withoutExifPrefix(b.subarray(p + 8, end - 4)));
    if (type === 'iTXt' && !xmp && ascii(b, p + 8, PNG_XMP_LABEL.length) === PNG_XMP_LABEL) {
      xmp = displayXmp(ascii(b, p + 8 + PNG_XMP_LABEL.length, Math.min(end - 4 - p - 8 - PNG_XMP_LABEL.length, 65536)));
    }
    if (type === 'IDAT' && firstData < 0) firstData = kept.length;
    const required = (b[p + 4] & 0x20) === 0; // upper-case first letter
    if (required || PNG_KEEP.has(type)) addPart(kept, b.subarray(p, end));
    p = end;
    if (type === 'IEND') break; // data after the image is dropped
  }
  if (firstData < 0) throw new MediaMetadataError('damaged PNG');
  if (orientation !== 1) kept.splice(firstData, 0, pngChunk('eXIf', orientationTiff(orientation)));
  if (xmp) kept.splice(firstData, 0, pngChunk('iTXt', bytesOf(PNG_XMP_LABEL + xmp)));
  return concat(kept);
}

// ── WebP ────────────────────────────────────────────────────────────

const WEBP_KEEP = new Set(['VP8X', 'VP8 ', 'VP8L', 'ALPH', 'ANIM', 'ANMF', 'ICCP']);

/** Keep only the image parts of an animation frame. */
function cleanFrame(body: Uint8Array): Uint8Array {
  const parts = [body.subarray(0, 16)];
  const v = viewOf(body);
  let p = 16;
  while (p + 8 <= body.length) {
    const size = v.getUint32(p + 4, true);
    const end = p + 8 + size;
    if (end > body.length) throw new MediaMetadataError('damaged WebP');
    if (['ALPH', 'VP8 ', 'VP8L'].includes(ascii(body, p, 4))) {
      addPart(parts, body.subarray(p, end));
      if (size & 1) addPart(parts, new Uint8Array(1));
    }
    p = end + (size & 1);
  }
  return concat(parts);
}

function stripWebp(b: Uint8Array): Uint8Array {
  const v = viewOf(b);
  const limit = Math.min(b.length, 8 + v.getUint32(4, true));
  const kept: Uint8Array[] = [];
  let header: Uint8Array | null = null;
  let orientation = 1;
  let xmp: string | null = null;
  let sawImage = false;
  let p = 12;
  while (p + 8 <= limit) {
    const size = v.getUint32(p + 4, true);
    const end = p + 8 + size;
    if (end > b.length) throw new MediaMetadataError('damaged WebP');
    const type = ascii(b, p, 4);
    if (type === 'XMP ' && !xmp) xmp = displayXmp(ascii(b, p + 8, Math.min(size, 65536)));
    if (type === 'EXIF') orientation = readOrientation(withoutExifPrefix(b.subarray(p + 8, end)));
    if (WEBP_KEEP.has(type)) {
      const body = type === 'ANMF' ? cleanFrame(b.subarray(p + 8, end)) : b.subarray(p + 8, end);
      const chunk = new Uint8Array(8 + body.length + (body.length & 1));
      chunk.set(b.subarray(p, p + 4));
      viewOf(chunk).setUint32(4, body.length, true);
      chunk.set(body, 8);
      if (type === 'VP8X' && size >= 10) header ??= chunk;
      if (type === 'VP8 ' || type === 'VP8L' || type === 'ANMF') sawImage = true;
      addPart(kept, chunk);
    }
    p = end + (size & 1);
  }
  if (!sawImage) throw new MediaMetadataError('damaged WebP');
  if (header) {
    header[8] &= ~0x0c; // no EXIF, no XMP
    if (orientation !== 1) {
      header[8] |= 0x08;
      const tiff = orientationTiff(orientation);
      const head = new Uint8Array([0x45, 0x58, 0x49, 0x46, tiff.length, 0, 0, 0]);
      kept.push(head, tiff);
    }
    if (xmp) {
      header[8] |= 0x04;
      const head = bytesOf('XMP \0\0\0\0');
      viewOf(head).setUint32(4, xmp.length, true);
      kept.push(head, bytesOf(xmp), new Uint8Array(xmp.length & 1));
    }
  }
  const out = concat([b.subarray(0, 12), ...kept]);
  viewOf(out).setUint32(4, out.length - 8, true);
  return out;
}

// ── GIF ─────────────────────────────────────────────────────────────

/** Application blocks that matter for display: looping and colour profile. */
const GIF_KEEP_APPS = new Set(['NETSCAPE2.0', 'ANIMEXTS1.0', 'ICCRGBG1012']);

function stripGif(b: Uint8Array): Uint8Array {
  const damaged = () => new MediaMetadataError('damaged GIF');
  const skipSubBlocks = (at: number): number => {
    while (at < b.length) {
      const n = b[at];
      at += 1 + n;
      if (n === 0) return at;
    }
    throw damaged();
  };
  if (b.length < 13) throw damaged();
  let p = 13 + (b[10] & 0x80 ? 3 * (2 << (b[10] & 7)) : 0);
  if (p > b.length) throw damaged();
  const kept: Uint8Array[] = [b.subarray(0, p)];
  let sawImage = false;
  while (p < b.length) {
    const start = p;
    const kind = b[p];
    if (kind === 0x3b) break;
    if (kind === 0x00) { p++; continue; } // stray padding some encoders write
    if (kind === 0x2c) {
      if (p + 10 > b.length) throw damaged();
      const flags = b[p + 9];
      p = skipSubBlocks(p + 10 + (flags & 0x80 ? 3 * (2 << (flags & 7)) : 0) + 1);
      sawImage = true;
      addPart(kept, b.subarray(start, p));
    } else if (kind === 0x21) {
      const label = b[p + 1];
      p = skipSubBlocks(p + 2);
      const keep = label === 0xf9 || label === 0x01
        || (label === 0xff && GIF_KEEP_APPS.has(ascii(b, start + 3, 11)));
      if (keep) addPart(kept, b.subarray(start, p));
    } else if (sawImage) {
      break; // unknown trailing data
    } else {
      throw damaged();
    }
  }
  if (!sawImage) throw damaged();
  kept.push(new Uint8Array([0x3b]));
  return concat(kept);
}

// ── Public functions ────────────────────────────────────────────────

/**
 * Return the file without private metadata (place, time, device, editing
 * history). The pixels are untouched and the input is never
 * modified. File types without a known metadata format come back as they are.
 *
 * Call this before {@link encryptFile}: a node cannot clean an encrypted file.
 * `OgmaraClient.uploadMedia` does it on its own for unencrypted uploads.
 *
 * @throws MediaMetadataError when the file is a photo or video that cannot be
 *   cleaned (TIFF, camera raw, damaged). Do not upload it as it is.
 */
export function stripMediaMetadata(bytes: Uint8Array): Uint8Array {
  // A Node.js Buffer behaves differently in places (its slice() shares memory).
  const b = new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  try {
    switch (sniff(b, b.length)) {
      case 'jpeg': return stripJpeg(b);
      case 'png': return stripPng(b);
      case 'webp': return stripWebp(b);
      case 'gif': return stripGif(b);
      case 'jxl': return stripJxl(b);
      case 'bmff': return stripBmff(b);
      case 'refused': throw new MediaMetadataError('unsupported photo format');
      default: return bytes;
    }
  } catch (e) {
    // A read past the end of a damaged file surfaces as RangeError.
    if (e instanceof RangeError) throw new MediaMetadataError('damaged file');
    throw e;
  }
}

/**
 * {@link stripMediaMetadata} for a `Blob` or `File`. Files of other types are
 * returned as they are, without reading them into memory.
 *
 * @throws MediaMetadataError see {@link stripMediaMetadata}
 */
export async function stripBlobMetadata(file: Blob): Promise<Blob> {
  const head = new Uint8Array(await file.slice(0, SNIFF_BYTES).arrayBuffer());
  if (sniff(head, file.size) === null) return file;
  const clean = stripMediaMetadata(new Uint8Array(await file.arrayBuffer()));
  return new Blob([clean as unknown as BlobPart], { type: file.type });
}
