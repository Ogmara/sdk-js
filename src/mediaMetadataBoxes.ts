/**
 * Metadata removal for box based files: MP4, MOV, HEIC, AVIF, JPEG XL.
 * See `mediaMetadata.ts` for what is removed and why.
 *
 * MP4-like files are cleaned in place, because their tables hold file offsets.
 * Everything works by allowlist: known boxes stay, and media data stays only
 * where a kept track or image item refers to it. The rest is overwritten.
 */
import { MediaMetadataError, addPart, ascii, bytesOf, concat, viewOf } from './mediaMetadataCommon';
import { displayXmp, sphericalXml } from './mediaMetadataXmp';

interface Box { type: string; start: number; body: number; end: number }

const damaged = () => new MediaMetadataError('damaged file structure');

// ── Recognition ─────────────────────────────────────────────────────

const MEDIA_BOXES = new Set(['ftyp', 'moov', 'moof', 'mdat']);

/**
 * True when `b` starts with a chain of boxes that leads to media. If `b` is only
 * the start of a file of `total` bytes, true also means "read on to find out".
 */
export function isBoxFile(b: Uint8Array, total: number): boolean {
  const v = viewOf(b);
  let p = 0;
  while (p + 8 <= b.length) {
    for (let i = p + 4; i < p + 8; i++) if (b[i] < 0x20 || (b[i] > 0x7e && b[i] !== 0xa9)) return false;
    const type = ascii(b, p + 4, 4);
    if (type === 'ftyp') return true;
    let size = v.getUint32(p);
    if (size === 0) size = total - p;
    else if (size === 1) {
      if (p + 16 > b.length) return b.length < total;
      size = v.getUint32(p + 8) * 0x100000000 + v.getUint32(p + 12);
    }
    const fits = size >= 8 && p + size <= total;
    // A cut-off file still counts, a text with such a word in it does not.
    if (MEDIA_BOXES.has(type) && (fits || b[p] < 0x20)) return true;
    if (!fits) return false;
    p += size;
  }
  return p < total && b.length < total;
}

// ── Box helpers ─────────────────────────────────────────────────────

/** List the boxes in `[from, to)`. */
function boxes(b: Uint8Array, from: number, to: number, topLevel = false): Box[] {
  const v = viewOf(b);
  const out: Box[] = [];
  let p = from;
  while (p + 8 <= to) {
    let size = v.getUint32(p);
    let head = 8;
    const type = ascii(b, p + 4, 4);
    if (size === 1 && p + 16 <= to) {
      size = v.getUint32(p + 8) * 0x100000000 + v.getUint32(p + 12);
      head = 16;
    } else if (size === 0) {
      // QuickTime ends some lists with a zero; at the top it means "to the end".
      if (!topLevel) break;
      size = to - p;
    }
    let end = p + size;
    if (end > to && topLevel && type === 'mdat') end = to; // cut-off recording
    if (size < head || end > to) {
      // Some cameras append their own data after a complete video; it is dropped.
      const has = (t: string) => out.some((x) => x.type === t);
      if (topLevel && has('mdat') && (has('moov') || has('meta'))) break;
      throw damaged();
    }
    addPart(out, { type, start: p, body: p + head, end });
    p = end;
  }
  return out;
}

function children(b: Uint8Array, box: Box, skip = 0): Box[] {
  return boxes(b, box.body + skip, box.end);
}

function child(b: Uint8Array, parent: Box | undefined, type: string): Box | undefined {
  return parent && children(b, parent).find((x) => x.type === type);
}

function isList(b: Uint8Array, box: Box): boolean {
  try { children(b, box); return true; } catch { return false; }
}

/** Erase what follows an early end of a list of boxes; `empty` is where the list starts. */
function eraseTail(out: Uint8Array, parts: Box[], empty: number, end: number): void {
  out.fill(0, parts.length ? parts[parts.length - 1].end : empty, end);
}

/** Turn a box into empty filler of the same size, so that no file offset moves. */
function blank(out: Uint8Array, box: Box): void {
  out.set([0x66, 0x72, 0x65, 0x65], box.start + 4); // "free"
  out.fill(0, box.body, box.end);
}

/** Remove maker and name, keep the kind of track. */
function blankHandlerName(out: Uint8Array, hdlr: Box): void {
  if (hdlr.body + 12 < hdlr.end) out.fill(0, hdlr.body + 12, hdlr.end);
}

const FILLER = new Set(['free', 'skip', 'wide']);

// ── JPEG XL ─────────────────────────────────────────────────────────

export function stripJxl(b: Uint8Array): Uint8Array {
  const keep = new Set(['JXL ', 'ftyp', 'jxll', 'jxli', 'jxlc', 'jxlp']);
  const kept = boxes(b, 0, b.length, true).filter((x) => keep.has(x.type));
  if (!kept.some((x) => x.type === 'jxlc' || x.type === 'jxlp')) throw new MediaMetadataError('damaged JPEG XL');
  return concat(kept.map((x) => b.subarray(x.start, x.end)));
}

// ── Media data ──────────────────────────────────────────────────────

/**
 * Overwrites all media data, then brings back what is asked for.
 */
class MediaData {
  private budget: number;
  /** Called for every range that is brought back. */
  watch: ((from: number, end: number) => void) | null = null;

  /** `areas`: the `mdat` and `idat` boxes in file order. */
  constructor(private readonly src: Uint8Array, readonly out: Uint8Array, private readonly areas: Box[]) {
    for (const a of areas) out.fill(0, a.body, a.end);
    // Real files use each byte about once; much more is a crafted table.
    this.budget = 8 * src.length;
  }

  private areaAt(offset: number): Box | undefined {
    let lo = 0;
    let hi = this.areas.length - 1;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      const a = this.areas[mid];
      if (offset < a.body) hi = mid - 1;
      else if (offset >= a.end) lo = mid + 1;
      else return a;
    }
    return undefined;
  }

  /** Bring back a range; returns the number of bytes that exist. */
  keep(from: number, length: number): number {
    if (length <= 0) return 0;
    this.budget -= length + 32; // also bounds the number of calls
    if (this.budget < 0) throw damaged();
    const area = this.areaAt(from);
    if (!area) {
      if (from >= this.src.length) return 0; // cut-off file
      throw damaged(); // would silently lose part of the video
    }
    const end = Math.min(from + length, area.end);
    this.out.set(this.src.subarray(from, end), from);
    this.watch?.(from, end);
    return end - from;
  }

  /** The original text of a range, e.g. to pick display values from it. */
  original(from: number, length: number): string {
    return ascii(this.src, from, Math.min(length, 65536));
  }

  /** Write into overwritten data. Call before {@link keep}. */
  put(from: number, bytes: Uint8Array): void {
    const area = this.areaAt(from);
    if (area && from + bytes.length <= area.end) this.out.set(bytes, from);
  }
}

// ── Notes inside H.264 / H.265 streams ──────────────────────────────

interface NalFormat { hevc: boolean; lengthSize: number }

/** Remove free-form notes (some cameras write GPS and time there) from one picture. */
function scrubSample(out: Uint8Array, from: number, length: number, nal: NalFormat): void {
  const end = from + length;
  let p = from;
  while (p + nal.lengthSize < end) {
    let size = 0;
    for (let i = 0; i < nal.lengthSize; i++) size = size * 256 + out[p + i];
    p += nal.lengthSize;
    const stop = Math.min(p + size, end);
    const type = nal.hevc ? (out[p] >> 1) & 0x3f : out[p] & 0x1f;
    if (nal.hevc ? type === 39 || type === 40 : type === 6) scrubSei(out, p + (nal.hevc ? 2 : 1), stop, nal.hevc);
    p = stop;
  }
}

function scrubSei(out: Uint8Array, from: number, to: number, hevc: boolean): void {
  let p = from;
  let zeros = 0;
  /** Position of the next payload byte, stepping over inserted 0x03 bytes; -1 at the end. */
  const next = (): number => {
    if (p < to && zeros >= 2 && out[p] === 3) { p++; zeros = 0; }
    if (p >= to) return -1;
    zeros = out[p] === 0 ? zeros + 1 : 0;
    return p++;
  };
  const number = (): number => {
    let n = 0;
    for (;;) {
      const at = next();
      if (at < 0) return -1;
      n += out[at];
      if (out[at] !== 0xff) return n;
    }
  };
  while (p + 1 < to) { // the last byte is the end mark
    const type = number();
    const size = number();
    if (type < 0 || size < 0) return;
    const start = p;
    const head: number[] = [];
    for (let i = 0; i < size; i++) {
      const at = next();
      if (at < 0) break;
      if (head.length < 7) head.push(out[at]);
    }
    // Registered notes stay when they matter for display: HDR10+ and captions.
    const display = head[0] === 0xb5 && head[1] === 0
      && (head[2] === 0x3c || (head[2] === 0x31 && String.fromCharCode(...head.slice(3)) === 'GA94'));
    if (type === 5 || (type === 4 && !display) || (hevc && type === 136)) {
      // Not zeros: those could look like the start of a picture. Inserted bytes
      // (00 00 03) stay in place so that the length remains right.
      for (let i = start; i < p; i++) {
        if (out[i] === 0 && out[i + 1] === 0 && out[i + 2] === 3 && i + 2 < to) i += 2;
        else out[i] = 0xff;
      }
      zeros = 0;
      while (zeros < p - start && out[p - 1 - zeros] === 0) zeros++;
    }
  }
}

// ── Movies ──────────────────────────────────────────────────────────

const TOP_KEEP = new Set(['ftyp', 'styp', 'moov', 'mdat', 'moof', 'mfra', 'sidx', 'ssix', 'pdin', 'meta']);
/** What may stay inside each container. Everything else is blanked. */
const MOVIE_KEEP: Record<string, Set<string>> = {
  moov: new Set(['mvhd', 'trak', 'mvex', 'iods', 'ctab', 'clip']),
  trak: new Set(['tkhd', 'mdia', 'edts', 'tref', 'tapt', 'load', 'clip', 'matt']),
  tref: new Set(['auxl', 'vdep', 'cdep', 'chap', 'sbtl', 'subt', 'folw']),
  mdia: new Set(['mdhd', 'hdlr', 'minf', 'elng']),
  minf: new Set(['vmhd', 'smhd', 'nmhd', 'sthd', 'gmhd', 'hdlr', 'dinf', 'stbl']),
  dinf: new Set(['dref']),
  stbl: new Set([
    'stsd', 'stts', 'ctts', 'cslg', 'stsc', 'stsz', 'stz2', 'stco', 'co64', 'stss', 'stps', 'stsh', 'stdp',
    'sdtp', 'sbgp', 'sgpd', 'subs', 'padb',
  ]),
  mvex: new Set(['mehd', 'trex', 'trep', 'leva']),
  edts: new Set(['elst']),
  tapt: new Set(['clef', 'prof', 'enof']),
  clip: new Set(['crgn']),
  matt: new Set(['kmat']),
  gmhd: new Set(['gmin', 'text']),
  mfra: new Set(['tfra', 'mfro']),
  traf: new Set(['tfhd', 'tfdt', 'trun', 'sdtp', 'sbgp', 'sgpd', 'subs']),
};
/** Display hints a movie can do without; a damaged one is dropped instead of refusing the file. */
const OPTIONAL = new Set(['edts', 'tapt', 'clip', 'matt', 'gmhd']);
/** Decoder settings and display hints inside a sample description. */
const CODEC_KEEP = new Set([
  'avcC', 'hvcC', 'lhvC', 'av1C', 'vpcC', 'vvcC', 'dvcC', 'dvvC', 'dvwC', 'esds', 'glbl', 'd263', 'damr',
  'colr', 'pasp', 'clap', 'fiel', 'gama', 'btrt', 'mdcv', 'clli', 'cclv', 'amve', 'SmDm', 'CoLL', 'ccst', 'auxi',
  'apvC', 'evcC', 'hvcE', 'avcE', 'SMI ', 'sv3d', 'st3d', 'vexu', 'hfov', 'wave', 'chan', 'chnl', 'srat', 'pcmC', 'SA3D', 'dOps', 'dfLa', 'dac3', 'dec3', 'dac4', 'alac',
  'dapa', 'mhaC', 'mhaP', 'dmlp', 'ddts', 'udts', 'iacb', 'wfex',
]);
const TIME_BOXES = new Set(['mvhd', 'tkhd', 'mdhd']);
const PICTURE_TRACKS = new Set(['vide', 'pict', 'auxv']);
/** Subtitles and chapters. They stay unless they hold camera data. */
const TEXT_TRACKS = new Set(['text', 'sbtl', 'subt', 'clcp']);
/** Any other track goes: sensor data, and time codes, which often hold the clock time. */
const isKept = (kind: string) => kind === 'soun' || PICTURE_TRACKS.has(kind) || TEXT_TRACKS.has(kind);

/**
 * Coordinates or a full recording time, the way drones, dashcams and cameras write
 * them into subtitles. Ordinary sentences with numbers or dates must not match.
 * No lookbehind: older Safari versions cannot parse it.
 */
const CAMERA_TEXT = new RegExp([
  // GPS (13.4050, ...), [latitude: 52.52], GPS(E: 13.4050
  '(?:^|[^a-z])(?:gps|gnss|lat|latitude|lon|lng|longitude)[^a-z0-9]{0,6}(?:[NSEW][: ]{0,2})?[-+]?\\d{1,3}\\.\\d{2}',
  '(?:^|[^a-z])(?:home|long)[^a-z0-9]{0,6}[-+]?\\d{1,3}\\.\\d{4}',
  // 52.520008, 13.404954 and N52.520008 E013.404954
  '\\d{1,3}\\.\\d{4,12}[NSEW]?[,;/ ]{1,3}(?:[EWNS][: ]{0,2})?[-+]?\\d{1,3}\\.\\d{4}',
  // +52.5200+013.4050/
  '[-+]\\d{2}\\.\\d{2,12}[-+]\\d{3}\\.\\d{2}',
  // GPS receiver sentences: $GPRMC, or 4529.87489,N,
  '(?:^|[^a-z])G[A-Z](?:RMC|GGA),',
  '\\d{4,5}\\.\\d{2,8},[NSEW](?:,|$)',
  // 52.520008\u00b0
  // lat=52,520008
  '(?:^|[^a-z])(?:gps|gnss|lat|latitude|lon|lng|longitude)[^a-z0-9]{0,6}(?:[NSEW][: ]{0,2})?[-+]?\\d{1,3},\\d{4}',
  '\\d{1,3}\\.\\d{4,12} ?\\xc2?\\xb0',
  // 2024-05-01 14:37:21 and 01/05/2024 14:37:21
  '(?:19|20)\\d\\d[-./:]\\d\\d?[-./:]\\d\\d?[ T,]{1,3}\\d\\d?:\\d\\d:\\d\\d',
  '\\d\\d?[-./]\\d\\d?[-./](?:19|20)\\d\\d[ T,]{1,3}\\d\\d?:\\d\\d:\\d\\d',
  // 20240501 143721
  '(?:^|[^0-9])(?:19|20)\\d\\d[01]\\d[0-3]\\d[ T_][0-2]\\d[0-5]\\d[0-5]\\d(?:[^0-9]|$)',
].join('|'), 'i');

/**
 * Degrees and minutes. A temperature with a baking time ("180\u00b0 20'") looks the same, so
 * seconds, N or S, or decimal minutes have to follow. Not E or W, and upper case only: those are
 * words. Works on UTF-8 and Latin-1 bytes.
 */
const MINUTE = "(?:'|\\xe2\\x80[\\x98\\x99\\xb2]|\\xc2?\\xb4)";
const SECOND = `(?:"|\\xe2\\x80[\\x9d\\xb3]|${MINUTE}${MINUTE})`;
const DEGREES = '\\d{1,3}(?:\\xc2?[\\xb0\\xba]|\\xcb\\x9a| ?deg) ?\\d{1,2}';
const DEGREE_TEXT = new RegExp([
  // 52\u00b031'12.5" and 52\u00b031.2' N
  `${DEGREES}(?:[.,]\\d{1,8})? ?${MINUTE} ?(?:\\d{1,2}(?:[.,]\\d{1,8})? ?${SECOND}|[NS](?:[^A-Za-z]|$))`,
  // N 52\u00b031'
  `(?:^|[^A-Za-z])[NS][: ]{0,2}${DEGREES}(?:[.,]\\d{1,8})? ?${MINUTE}`,
  // 52\u00b031.20' and N52\u00b0 31.205
  `${DEGREES}[.,]\\d{2,8} ?${MINUTE}`,
  `(?:^|[^A-Za-z])[NS][: ]{0,2}${DEGREES}[.,]\\d{3,8}`,
].join('|'));

const isCameraText = (text: string) => CAMERA_TEXT.test(text) || DEGREE_TEXT.test(text);

/** Remembers what a subtitle track says, to decide whether it is camera data. */
class TextTrack {
  private readonly ranges: [number, number][] = [];
  isCameraData = false;

  constructor(private readonly out: Uint8Array) {}

  /** Look at one subtitle. */
  readonly see = (from: number, end: number): void => {
    addPart(this.ranges, [from, end]);
    // Most formats start with the length of the text, which must not be read as a letter.
    const length = end - from >= 2 ? this.out[from] * 256 + this.out[from + 1] : Infinity;
    for (let at = length <= end - from - 2 ? from + 2 : from; at < end && !this.isCameraData; at += 4000) {
      // Overlapping pieces; dropping zeros also covers UTF-16.
      const text = ascii(this.out, at, Math.min(4200, end - at)).replace(/\0/g, '');
      this.isCameraData = isCameraText(text);
    }
  };

  erase(): void {
    for (const [from, end] of this.ranges) this.out.fill(0, from, end);
  }
}

interface Track {
  /** Stream format of each sample description. */
  formats: (NalFormat | null)[];
  text: TextTrack | null;
}
/** Defaults for fragments; needed for removed tracks too, to find the data of the next one. */
interface FragmentDefaults { description: number; size: number }


export function stripBmff(b: Uint8Array): Uint8Array {
  if (ascii(b, 4, 4) === 'ftyp' && ascii(b, 8, 4) === 'crx ') throw new MediaMetadataError('camera raw file');
  const top = boxes(b, 0, b.length, true);
  if (top.length === 0) throw damaged();
  // Bytes after the last box are not part of the media.
  const out = b.slice(0, top[top.length - 1].end);
  const src = b.subarray(0, out.length);
  const imageMetas = top.filter((x) => x.type === 'meta' && isImageMeta(out, x));
  if (imageMetas.length > 1) throw damaged(); // the format allows one
  const areas = top.filter((x) => x.type === 'mdat');
  for (const m of imageMetas) areas.push(...children(out, m, 4).filter((x) => x.type === 'idat'));
  areas.sort((x, y) => x.start - y.start);
  const data = new MediaData(src, out, areas);

  // Notes for removed items are written first, kept data always wins.
  const keepItems = imageMetas.map((m) => stripImageMeta(data, m));
  for (const run of keepItems) run();

  const tracks = new Map<number, Track>();
  const defaults = new Map<number, FragmentDefaults>();
  let sawMovie = false;
  for (const box of top) {
    if (box.type === 'moov') {
      sawMovie = true;
      stripMovie(data, box, tracks, defaults);
    } else if (box.type === 'mfra' && isList(out, box)) {
      cleanContainer(out, box, '', tracks);
    } else if (FILLER.has(box.type)) {
      out.fill(0, box.body, box.end); // can hide leftovers of an edit
    } else if (!TOP_KEEP.has(box.type) || box.type === 'mfra' || (box.type === 'meta' && !imageMetas.includes(box))) {
      blank(out, box);
    }
  }
  if (!sawMovie && imageMetas.length === 0) throw damaged();
  for (const box of top) if (box.type === 'moof') stripFragment(data, box, tracks, defaults);
  // In a fragmented file the texts are known only now; erased ones show as empty.
  for (const { text } of tracks.values()) if (text?.isCameraData) text.erase();
  return out;
}

function stripMovie(
  data: MediaData, moov: Box, tracks: Map<number, Track>, defaults: Map<number, FragmentDefaults>,
): void {
  const { out } = data;
  const v = viewOf(out);
  const parts = children(out, moov);
  if (parts.some((x) => x.type === 'cmov')) throw new MediaMetadataError('compressed movie header');
  for (const box of parts) {
    if (box.type !== 'trak') continue;
    const kind = trackKind(out, box);
    if (!isKept(kind)) {
      blank(out, box);
      continue;
    }
    const tkhd = child(out, box, 'tkhd');
    const stbl = child(out, child(out, child(out, box, 'mdia'), 'minf'), 'stbl');
    if (!tkhd || !stbl) throw damaged();
    const formats = PICTURE_TRACKS.has(kind) ? nalFormats(out, stbl) : [];
    const text = TEXT_TRACKS.has(kind) ? new TextTrack(out) : null;
    data.watch = text?.see ?? null;
    keepSamples(data, stbl, kind, formats);
    data.watch = null;
    if (text?.isCameraData) {
      text.erase();
      blank(out, box);
      continue;
    }
    tracks.set(v.getUint32(tkhd.body + (out[tkhd.body] === 1 ? 20 : 12)), { formats, text });
  }
  for (const trex of children(out, child(out, moov, 'mvex') ?? { ...moov, body: moov.end })) {
    if (trex.type !== 'trex' || trex.body + 24 > trex.end) continue;
    defaults.set(v.getUint32(trex.body + 4), {
      description: v.getUint32(trex.body + 8), size: v.getUint32(trex.body + 16),
    });
  }
  cleanContainer(out, moov, '', tracks);
}

/** Blank everything private in a container and the containers below it. */
function cleanContainer(out: Uint8Array, parent: Box, kind: string, tracks: Map<number, Track>): void {
  const v = viewOf(out);
  const keep = MOVIE_KEEP[parent.type];
  const parts = children(out, parent);
  // Whatever follows an early end of the list is not part of it.
  out.fill(0, parts.length ? parts[parts.length - 1].end : parent.body, parent.end);
  for (const box of parts) {
    if (FILLER.has(box.type)) {
      out.fill(0, box.body, box.end);
    } else if (box.type === 'uuid' && parent.type === 'trak' && cleanSpherical(out, box)) {
      continue;
    } else if (box.type === 'udta' && parent.type === 'moov' && keepChapters(out, box)) {
      continue;
    } else if (!keep.has(box.type) || (parent.type === 'tref' && !linksToKept(out, box, tracks))) {
      blank(out, box);
    } else if (TIME_BOXES.has(box.type)) {
      // Creation and modification time, 32 or 64 bit each.
      const len = out[box.body] === 1 ? 16 : 8;
      if (box.body + 4 + len > box.end) throw damaged();
      out.fill(0, box.body + 4, box.body + 4 + len);
    } else if (box.type === 'hdlr') {
      blankHandlerName(out, box);
    } else if (box.type === 'dref') {
      cleanDataReferences(out, box);
    } else if (box.type === 'stsd') {
      const entries = children(out, box, 8);
      eraseTail(out, entries, box.body + 8, box.end);
      for (const entry of entries) cleanSampleEntry(out, entry, kind);
    } else if (box.type === 'tref' && !children(out, box).some((x) => keepsLink(out, x, tracks))) {
      blank(out, box); // an empty list is not allowed
    } else if (OPTIONAL.has(box.type) && !isList(out, box)) {
      blank(out, box);
    } else if (MOVIE_KEEP[box.type]) {
      cleanContainer(out, box, box.type === 'trak' ? trackKind(out, box) : kind, tracks);
    }
  }
}

/** "In this file", without the path on the computer it was made with. */
function cleanDataReferences(out: Uint8Array, dref: Box): void {
  const refs = children(out, dref, 8);
  eraseTail(out, refs, dref.body + 8, dref.end);
  for (const ref of refs) {
    if (ref.body + 4 > ref.end) throw damaged();
    viewOf(out).setUint32(ref.body, 1);
    out.fill(0, ref.body + 4, ref.end);
  }
}

/** Whether a link between tracks stays: a known kind, to tracks that are still there. */
function keepsLink(b: Uint8Array, link: Box, tracks: Map<number, Track>): boolean {
  return MOVIE_KEEP.tref.has(link.type) && linksToKept(b, link, tracks);
}

/** Move links to removed tracks out of the way; false if none is left. */
function linksToKept(b: Uint8Array, link: Box, tracks: Map<number, Track>): boolean {
  const v = viewOf(b);
  let to = link.body;
  for (let p = link.body; p + 4 <= link.end; p += 4) {
    const id = v.getUint32(p);
    if (!tracks.has(id)) continue;
    v.setUint32(to, id);
    to += 4;
  }
  b.fill(0, to, link.end); // 0 marks an unused entry
  return to > link.body;
}

/** Keep the chapter list of `udta` and nothing else. False if there is none, or it holds camera data. */
function keepChapters(out: Uint8Array, udta: Box): boolean {
  let parts: Box[];
  try { parts = children(out, udta); } catch { return false; } // not a list of boxes
  const list = parts.find((x) => x.type === 'chpl');
  if (!list || list.end - list.body > 65536 || isCameraText(ascii(out, list.body, list.end - list.body))) return false;
  out.fill(0, parts[parts.length - 1].end, udta.end);
  for (const box of parts) if (box !== list) blank(out, box);
  return true;
}

const SPHERICAL_ID = '\xff\xcc\x82\x63\xf8\x55\x4a\x93\x88\x14\x58\x7a\x02\x52\x1f\xdd';

/** Rewrite the 360-degree note of a video with its display values only. False if it is none. */
function cleanSpherical(out: Uint8Array, box: Box): boolean {
  if (ascii(out, box.body, 16) !== SPHERICAL_ID || box.end > out.length) return false;
  return rewriteText(out, box.body + 16, box.end, sphericalXml(ascii(out, box.body + 16, Math.min(box.end - box.body - 16, 65536))));
}

/** Replace a text in place, filled up with spaces. False if there is none or it does not fit. */
function rewriteText(out: Uint8Array, from: number, end: number, text: string | null): boolean {
  if (!text || from + text.length > end) return false;
  out.fill(0x20, from, end);
  out.set(bytesOf(text), from);
  return true;
}

function trackKind(b: Uint8Array, trak: Box): string {
  const hdlr = child(b, child(b, trak, 'mdia'), 'hdlr');
  return hdlr && hdlr.body + 12 <= hdlr.end ? ascii(b, hdlr.body + 8, 4) : '';
}

/** Start of the boxes inside a sample description entry; its fixed part depends on the version. */
function entryChildren(b: Uint8Array, entry: Box, kind: string): Box[] {
  let at = entry.start + 86;
  if (kind !== 'soun' && entry.start + 94 <= entry.end) {
    // QuickTime videos with up to 256 colours can have their palette first.
    const v = viewOf(b);
    const colours = v.getUint16(entry.start + 92) + 1;
    const after = entry.start + 94 + colours * 8;
    const depth = v.getUint16(entry.start + 82) & 31;
    if (v.getUint16(entry.start + 84) === 0 && depth <= 8 && colours <= 256 && after <= entry.end) at = after;
  }
  if (kind === 'soun') {
    const version = entry.start + 18 <= entry.end ? viewOf(b).getUint16(entry.start + 16) : 0;
    at = entry.start + (version === 1 ? 52 : version === 2 ? 72 : 36);
    // MP4 writers use version 1 without the QuickTime fields.
    if (version === 1 && CODEC_KEEP.has(ascii(b, entry.start + 40, 4))) at = entry.start + 36;
  }
  return at < entry.end ? boxes(b, at, entry.end) : [];
}

function cleanSampleEntry(out: Uint8Array, entry: Box, kind: string): void {
  if (TEXT_TRACKS.has(kind)) return; // fonts and styles
  const parts = entryChildren(out, entry, kind);
  // Without boxes the rest may be settings of an old format, so it stays.
  eraseTail(out, parts, entry.end, entry.end);
  for (const box of parts) {
    if (!CODEC_KEEP.has(box.type)) blank(out, box);
    else if (box.type === 'hvcC' || box.type === 'lhvC') scrubDecoderSettings(out, box);
  }
  // Compressor name, often the camera model.
  if (kind !== 'soun' && entry.start + 86 <= entry.end) out.fill(0, entry.start + 50, entry.start + 82);
}

/** Stream format of each sample description; clips joined into one file can differ. */
function nalFormats(b: Uint8Array, stbl: Box): (NalFormat | null)[] {
  const stsd = child(b, stbl, 'stsd');
  if (!stsd) return [];
  return children(b, stsd, 8).map((entry) => {
    for (const box of entryChildren(b, entry, 'vide')) {
      if (box.type === 'avcC' && box.body + 5 <= box.end) return { hevc: false, lengthSize: (b[box.body + 4] & 3) + 1 };
      if (box.type === 'hvcC' && box.body + 22 <= box.end) return { hevc: true, lengthSize: (b[box.body + 21] & 3) + 1 };
    }
    return null;
  });
}

/** Remove the notes that H.265 encoders put next to the decoder settings. */
function scrubDecoderSettings(out: Uint8Array, box: Box): void {
  const head = box.type === 'hvcC' ? 22 : 5;
  let p = box.body + head;
  if (p >= box.end) return;
  const v = viewOf(out);
  for (let lists = out[p++]; lists > 0 && p + 3 <= box.end; lists--) {
    const type = out[p] & 0x3f;
    let count = v.getUint16(p + 1);
    p += 3;
    for (; count > 0 && p + 2 <= box.end; count--) {
      const stop = Math.min(p + 2 + v.getUint16(p), box.end);
      if (type === 39 || type === 40) scrubSei(out, p + 4, stop, true);
      p = stop;
    }
  }
}

/** Entry of a sample description; a number out of range means the first one. */
function describedBy<T>(list: T[], index: number): T | undefined {
  return index >= 0 && index < list.length ? list[index] : list[0];
}

function keepSample(data: MediaData, from: number, length: number, nal: NalFormat | null): void {
  const present = data.keep(from, length);
  if (nal && present > 0) scrubSample(data.out, from, present, nal);
}

/** Bring back the samples listed in a track's own table. */
function keepSamples(data: MediaData, stbl: Box, kind: string, formats: (NalFormat | null)[]): void {
  const b = data.out;
  const v = viewOf(b);
  const parts = children(b, stbl);
  const find = (type: string) => parts.find((x) => x.type === type);
  const stsz = find('stsz') ?? find('stz2');
  const stsc = find('stsc');
  const stco = find('stco') ?? find('co64');
  // A fragmented file may leave the tables out; it has its samples elsewhere.
  if (!stsz && !stsc && !stco) return;
  if (!stsz || !stsc || !stco) throw damaged();
  if (stsz.body + 12 > stsz.end || stsc.body + 8 > stsc.end || stco.body + 8 > stco.end) throw damaged();
  const compact = stsz.type === 'stz2';
  const bits = compact ? b[stsz.body + 7] : 32;
  if (![4, 8, 16, 32].includes(bits)) throw damaged();
  const fixed = compact ? 0 : v.getUint32(stsz.body + 4);
  const samples = v.getUint32(stsz.body + 8);
  const runs = v.getUint32(stsc.body + 4);
  const chunks = v.getUint32(stco.body + 4);
  const wide = stco.type === 'co64' ? 8 : 4;
  if (
    (fixed === 0 && stsz.body + 12 + Math.ceil((samples * bits) / 8) > stsz.end) ||
    stsc.body + 8 + runs * 12 > stsc.end ||
    stco.body + 8 + chunks * wide > stco.end
  ) throw damaged();
  if (samples > 0 && chunks > 0 && runs === 0) throw damaged();
  const sizeOf = (i: number): number => {
    const at = stsz.body + 12;
    if (bits === 32) return v.getUint32(at + i * 4);
    if (bits === 16) return v.getUint16(at + i * 2);
    if (bits === 8) return b[at + i];
    return i & 1 ? b[at + (i >> 1)] & 15 : b[at + (i >> 1)] >> 4;
  };
  const stsd = find('stsd');
  const sounds = fixed && kind === 'soun' && stsd ? children(b, stsd, 8).map((x) => soundLength(b, x, fixed)) : [];

  const isText = TEXT_TRACKS.has(kind); // looked at one by one
  let sample = 0;
  let run = 0;
  for (let c = 0; c < chunks && sample < samples; c++) {
    while (run + 1 < runs && v.getUint32(stsc.body + 8 + (run + 1) * 12) <= c + 1) run++;
    const count = Math.min(v.getUint32(stsc.body + 8 + run * 12 + 4), samples - sample);
    const description = v.getUint32(stsc.body + 8 + run * 12 + 8) - 1;
    const nal = describedBy(formats, description) ?? null;
    const at = stco.body + 8 + c * wide;
    let offset = wide === 8 ? v.getUint32(at) * 0x100000000 + v.getUint32(at + 4) : v.getUint32(at);
    if (fixed && !nal && !isText) {
      data.keep(offset, Math.max(fixed * count, describedBy(sounds, description)?.(count) ?? 0));
    } else if (nal || isText) {
      for (let i = 0; i < count; i++) {
        const size = fixed || sizeOf(sample + i);
        keepSample(data, offset, size, nal);
        offset += size;
      }
    } else {
      let length = 0;
      for (let i = 0; i < count; i++) length += sizeOf(sample + i);
      data.keep(offset, length);
    }
    sample += count;
  }
}

/**
 * QuickTime may give a sample size of 1 for uncompressed sound; the real size is
 * in the sample description. Returns the byte length of `n` samples.
 */
function soundLength(b: Uint8Array, entry: Box, fixed: number): ((n: number) => number) | null {
  if (entry.start + 36 > entry.end) return null;
  const v = viewOf(b);
  const at = entry.start;
  const version = v.getUint16(at + 16);
  if (version === 1 && at + 52 <= entry.end) {
    const perPacket = v.getUint32(at + 36);
    const bytes = v.getUint32(at + 44);
    if (perPacket > 0) return (n) => Math.ceil(n / perPacket) * bytes;
  }
  if (version === 2 && at + 72 <= entry.end) {
    const bytes = v.getUint32(at + 64);
    const frames = v.getUint32(at + 68);
    if (frames > 0) return (n) => Math.ceil(n / frames) * bytes;
  }
  const channels = v.getUint16(at + 24);
  const word = Math.ceil(v.getUint16(at + 26) / 8);
  const wordBytes: Record<string, number> = {
    alaw: 1, ulaw: 1, 'raw ': word, NONE: word, twos: word, sowt: word, lpcm: word,
    in24: 3, in32: 4, fl32: 4, fl64: 8,
  };
  if (entry.type in wordBytes) return (n) => n * channels * wordBytes[entry.type];
  if (entry.type === 'ima4') return (n) => Math.ceil(n / 64) * 34 * channels;
  // MP4 sound: the sample size is right and covers all channels.
  if (entry.type === 'ipcm' || entry.type === 'fpcm') return null;
  // Rather refuse than cut the sound without a word.
  if (fixed === 1) throw new MediaMetadataError('unknown sound format');
  return null;
}

/** Clean one fragment and bring back the samples of its kept tracks. */
function stripFragment(
  data: MediaData, moof: Box, tracks: Map<number, Track>, defaults: Map<number, FragmentDefaults>,
): void {
  const { out } = data;
  const v = viewOf(out);
  let previousEnd = moof.start;
  const fragments = children(out, moof);
  eraseTail(out, fragments, moof.body, moof.end);
  for (const box of fragments) {
    if (FILLER.has(box.type)) { out.fill(0, box.body, box.end); continue; }
    if (box.type === 'mfhd') continue;
    if (box.type !== 'traf') { blank(out, box); continue; }
    const parts = children(out, box);
    const tfhd = parts.find((x) => x.type === 'tfhd');
    if (!tfhd || tfhd.body + 8 > tfhd.end) throw damaged();
    const flags = v.getUint32(tfhd.body) & 0xffffff;
    const id = v.getUint32(tfhd.body + 4);
    const track = tracks.get(id);
    let { description, size: defaultSize } = defaults.get(id) ?? { description: 1, size: 0 };
    let p = tfhd.body + 8;
    let base = flags & 0x20000 ? moof.start : previousEnd;
    if (flags & 0x1) { base = v.getUint32(p) * 0x100000000 + v.getUint32(p + 4); p += 8; }
    if (flags & 0x2) { description = v.getUint32(p); p += 4; }
    if (flags & 0x8) p += 4;
    if (flags & 0x10) { defaultSize = v.getUint32(p); p += 4; }
    if (p > tfhd.end) throw damaged();
    const nal = (track && describedBy(track.formats, description - 1)) ?? null;

    data.watch = track?.text?.see ?? null;
    let at = base;
    for (const trun of parts) {
      if (trun.type !== 'trun') continue;
      if (trun.body + 8 > trun.end) throw damaged();
      const f = v.getUint32(trun.body) & 0xffffff;
      const count = v.getUint32(trun.body + 4);
      let q = trun.body + 8;
      if (f & 0x1) { at = base + v.getInt32(q); q += 4; }
      if (f & 0x4) q += 4;
      const sizeAt = f & 0x100 ? 4 : 0;
      const stride = sizeAt + (f & 0x200 ? 4 : 0) + (f & 0x400 ? 4 : 0) + (f & 0x800 ? 4 : 0);
      if (q + count * stride > trun.end || at < 0) throw damaged();
      if (f & 0x200) {
        for (let i = 0; i < count; i++) {
          const size = v.getUint32(q + i * stride + sizeAt);
          if (track) keepSample(data, at, size, nal);
          at += size;
        }
      } else if ((nal || track?.text) && defaultSize > 0) {
        for (let i = 0; i < count; i++, at += defaultSize) keepSample(data, at, defaultSize, nal);
      } else {
        if (track) data.keep(at, count * defaultSize);
        at += count * defaultSize;
      }
    }
    data.watch = null;
    previousEnd = at;
    if (track) cleanContainer(out, box, '', tracks);
    else blank(out, box);
  }
}

// ── HEIC and AVIF ───────────────────────────────────────────────────

const IMAGE_KEEP = new Set(['hdlr', 'dinf', 'pitm', 'iloc', 'iinf', 'iprp', 'iref', 'idat', 'grpl']);
/** Items that are pictures or build one from others. */
const ITEM_KEEP = new Set([
  'hvc1', 'hev1', 'lhv1', 'hvt1', 'av01', 'avc1', 'vvc1', 'evc1', 'jpeg', 'j2k1', 'unci',
  'grid', 'iovl', 'iden', 'tmap', 'tili', 'mski',
]);
const PROPERTY_KEEP = new Set([
  'hvcC', 'lhvC', 'av1C', 'avcC', 'vvcC', 'evcC', 'jpgC', 'j2kH', 'cmpd', 'uncC', 'cmpC', 'icef', 'tilC',
  'ispe', 'pixi', 'colr', 'pasp', 'clap', 'irot', 'imir', 'iscl', 'rloc', 'rref', 'auxC', 'lsel', 'a1op', 'a1lx',
  'tols', 'oinf', 'clli', 'mdcv', 'cclv', 'amve', 'reve', 'ndwt', 'mskC',
]);
/** Portrait photos have several, one per depth map or mask; reading thousands would block the app. */
const MAX_TEXT_ITEMS = 64;
const XMP_TYPE = 'application/rdf+xml\0';
/** Offset field, TIFF header, directory without entries. */
const EMPTY_EXIF_ITEM = new Uint8Array([0, 0, 0, 0, 0x4d, 0x4d, 0, 0x2a, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0]);

function isImageMeta(b: Uint8Array, meta: Box): boolean {
  if (meta.body + 4 > meta.end) return false;
  // QuickTime writes this box without the version field; it holds no picture then.
  let parts: Box[];
  try { parts = children(b, meta, 4); } catch { return false; }
  const hdlr = parts.find((x) => x.type === 'hdlr');
  return !!hdlr && hdlr.body + 12 <= hdlr.end && ascii(b, hdlr.body + 8, 4) === 'pict';
}

/**
 * Clean the image index. Returns a function that brings back the data of the
 * kept items. Orientation is stored in the index and stays.
 */
function stripImageMeta(data: MediaData, meta: Box): () => void {
  const { out } = data;
  const v = viewOf(out);
  const bad = () => new MediaMetadataError('damaged image index');
  const parts = children(out, meta, 4);
  out.fill(0, parts.length ? parts[parts.length - 1].end : meta.body + 4, meta.end);
  let hevc: NalFormat | null = null;
  for (const box of parts) {
    if (FILLER.has(box.type)) out.fill(0, box.body, box.end);
    else if (!IMAGE_KEEP.has(box.type)) blank(out, box);
    else if (box.type === 'hdlr') blankHandlerName(out, box);
    else if (box.type === 'dinf') {
      const refs = children(out, box);
      eraseTail(out, refs, box.body, box.end);
      for (const ref of refs) ref.type === 'dref' ? cleanDataReferences(out, ref) : blank(out, ref);
    } else if (box.type === 'iprp') {
      const lists = children(out, box);
      eraseTail(out, lists, box.body, box.end);
      for (const ipco of lists) {
        if (ipco.type !== 'ipco') {
          if (ipco.type !== 'ipma') blank(out, ipco);
          continue;
        }
        const props = children(out, ipco);
        eraseTail(out, props, ipco.body, ipco.end);
        for (const prop of props) {
          // Properties are referenced by position, so the box itself stays.
          if (!PROPERTY_KEEP.has(prop.type)) out.fill(0, prop.body, prop.end);
          else if (prop.type === 'hvcC' && prop.body + 22 <= prop.end) {
            hevc ??= { hevc: true, lengthSize: (out[prop.body + 21] & 3) + 1 };
            scrubDecoderSettings(out, prop);
          }
        }
      }
    }
  }

  const iinf = parts.find((x) => x.type === 'iinf');
  const iloc = parts.find((x) => x.type === 'iloc');
  if (!iinf || !iloc || iinf.body + 6 > iinf.end || iloc.body + 8 > iloc.end) throw bad();
  const types = new Map<number, string>();
  const head = out[iinf.body] === 0 ? 6 : 8;
  const entries = children(out, iinf, head);
  eraseTail(out, entries, iinf.body + head, iinf.end);
  for (const infe of entries) {
    const version = out[infe.body] ?? 0;
    if (infe.type !== 'infe' || version < 2) {
      out.fill(0, infe.body + 8, infe.end); // older entries have no item type, only texts
      continue;
    }
    const wide = version >= 3 ? 4 : 2;
    const typeAt = infe.body + 4 + wide + 2;
    if (typeAt + 4 > infe.end) throw bad();
    const type = ascii(out, typeAt, 4);
    types.set(wide === 4 ? v.getUint32(infe.body + 4) : v.getUint16(infe.body + 4), type);
    // Item name; it can be free text.
    let nameEnd = typeAt + 4;
    while (nameEnd < infe.end && out[nameEnd] !== 0) out[nameEnd++] = 0x20;
    // What follows is free text too, except for the type that marks a block of display values.
    if (type === 'mime' && ascii(out, nameEnd + 1, Math.min(XMP_TYPE.length, infe.end - nameEnd - 1)) === XMP_TYPE) nameEnd += XMP_TYPE.length;
    out.fill(0, nameEnd + 1, infe.end);
  }

  const idat = parts.find((x) => x.type === 'idat');
  let p = iloc.body;
  const read = (size: number): number => {
    if (p + size > iloc.end) throw bad();
    let n = 0;
    for (let i = 0; i < size; i++) n = n * 256 + out[p + i];
    p += size;
    return n;
  };
  const version = read(1);
  read(3);
  const sizes = read(2);
  const offsetSize = sizes >> 12;
  const lengthSize = (sizes >> 8) & 15;
  const baseSize = (sizes >> 4) & 15;
  const indexSize = version === 0 ? 0 : sizes & 15;
  const count = read(version < 2 ? 2 : 4);
  const ranges: [number, number, NalFormat | null][] = [];
  let texts = 0;
  for (let i = 0; i < count; i++) {
    const id = read(version < 2 ? 2 : 4);
    const method = version === 0 ? 0 : read(2) & 15;
    read(2); // data reference
    const base = read(baseSize);
    const extents = read(2);
    const type = types.get(id) ?? '';
    // Without a length the item is "the whole file", which cannot be cleaned.
    if (extents > 0 && lengthSize === 0) throw bad();
    for (let e = 0; e < extents; e++) {
      read(indexSize);
      const offset = base + read(offsetSize);
      const length = read(lengthSize);
      if (method > 1) continue; // data taken from another item
      if (method === 1 && (!idat || idat.body + offset + length > idat.end)) throw bad();
      const from = method === 1 && idat ? idat.body + offset : offset;
      if (ITEM_KEEP.has(type)) {
        if (length === 0 && type !== 'iden') throw bad(); // "the whole file"
        // Notes can only be found when the picture is stored in one piece.
        addPart(ranges, [from, length, extents === 1 && (type === 'hvc1' || type === 'hev1') ? hevc : null]);
      }
      // Strict readers reject a block of zeros, so leave a valid empty one.
      else if (type === 'Exif' && extents === 1 && length >= EMPTY_EXIF_ITEM.length) data.put(from, EMPTY_EXIF_ITEM);
      else if (type === 'mime' && extents === 1 && texts++ < MAX_TEXT_ITEMS) {
        // 360-degree projection or HDR values; the rest of the block becomes spaces.
        const xmp = displayXmp(data.original(from, length));
        if (xmp && xmp.length <= length) data.put(from, bytesOf(xmp.padEnd(length)));
      }
    }
  }
  if (ranges.length === 0) throw bad();
  return () => { for (const [from, length, nal] of ranges) keepSample(data, from, length, nal); };
}
