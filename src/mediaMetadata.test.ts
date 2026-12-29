import { describe, expect, it, vi } from 'vitest';
import { OgmaraClient } from './client';
import { WalletSigner } from './auth';
import { MediaMetadataError, stripBlobMetadata, stripMediaMetadata } from './mediaMetadata';

const SECRET = 'GPS-52.5200N-13.4050E';
const txt = (s: string) => Uint8Array.from(s, (c) => c.charCodeAt(0) & 0xff);
const cat = (...p: (Uint8Array | number[] | string)[]) =>
  Uint8Array.from(p.flatMap((x) => Array.from(typeof x === 'string' ? txt(x) : x)));
const be32 = (n: number) => [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255];
const be16 = (n: number) => [(n >>> 8) & 255, n & 255];
const le32 = (n: number) => be32(n).reverse();
const str = (b: Uint8Array) => Buffer.from(b).toString('latin1');

/** Little-endian TIFF block with an orientation and a secret. */
const tiff = (orientation: number) =>
  cat('II', [42, 0], le32(8), [1, 0], [0x12, 1, 3, 0], le32(1), [orientation, 0, 0, 0], le32(0), SECRET);

const seg = (marker: number, body: Uint8Array) => cat([0xff, marker], be16(body.length + 2), body);
const JFIF = seg(0xe0, cat('JFIF\0', [1, 1, 0, 0, 1, 0, 1, 1, 1, 9, 9, 9])); // 1x1 thumbnail
const ICC = seg(0xe2, cat('ICC_PROFILE\0', [1, 1], 'colour'));
const ADOBE = seg(0xee, cat('Adobe', [0, 100, 0, 0, 0, 0, 1]));
const DQT = seg(0xdb, cat([0, 1, 2, 3]));
// Image data with a stuffed zero and a restart marker, which are not segment starts.
const SCAN = cat(seg(0xda, cat([1, 1, 0, 0, 63, 0])), [5, 0xff, 0x00, 6, 0xff, 0xd0, 7]);
const EOI = [0xff, 0xd9];
const jpeg = (orientation = 1, tail: Uint8Array | number[] = []) =>
  cat([0xff, 0xd8], JFIF, seg(0xe1, cat('Exif\0\0', tiff(orientation))),
    seg(0xe1, txt(`http://ns.adobe.com/xap/1.0/\0${SECRET}`)), seg(0xed, txt(SECRET)), seg(0xfe, txt(SECRET)),
    ICC, ADOBE, DQT, SCAN, DQT, seg(0xfe, txt(SECRET)), SCAN, EOI, tail);

describe('JPEG', () => {
  it('keeps only what is needed to show the picture', () => {
    const input = jpeg();
    const copy = input.slice();
    const plainJfif = seg(0xe0, cat('JFIF\0', [1, 1, 0, 0, 1, 0, 1, 0, 0]));
    expect(stripMediaMetadata(input)).toEqual(
      cat([0xff, 0xd8], plainJfif, ICC, ADOBE, DQT, SCAN, DQT, SCAN, EOI));
    expect(input).toEqual(copy);
  });

  it('keeps the orientation and is stable when run twice', () => {
    const once = stripMediaMetadata(jpeg(6));
    expect(str(once)).not.toContain(SECRET);
    expect(str(once)).toContain('Exif\0\0MM');
    expect(stripMediaMetadata(once)).toEqual(once);
    expect(once.length).toBe(stripMediaMetadata(jpeg()).length + 36);
  });

  it('drops a video or second image appended after the end', () => {
    expect(stripMediaMetadata(jpeg(1, cat('ftypmp42', SECRET, jpeg())))).toEqual(stripMediaMetadata(jpeg()));
  });

  it('keeps a picture that was cut off, refuses one without image data', () => {
    const cut = cat([0xff, 0xd8], seg(0xe1, cat('Exif\0\0', tiff(1))), DQT, SCAN);
    expect(stripMediaMetadata(cut)).toEqual(cat([0xff, 0xd8], DQT, SCAN));
    expect(() => stripMediaMetadata(cat([0xff, 0xd8], seg(0xfe, txt(SECRET))))).toThrow(MediaMetadataError);
    expect(() => stripMediaMetadata(cat([0xff, 0xd8, 0xff, 0xe1, 0xff, 0xff], SECRET))).toThrow(MediaMetadataError);
  });
});

describe('PNG', () => {
  const sig = [0x89, 0x50, 0x4e, 0x47, 13, 10, 26, 10];
  const chunk = (type: string, body: Uint8Array | string) => cat(be32(body.length), type, body, [1, 2, 3, 4]);
  const IHDR = chunk('IHDR', 'header');
  const IDAT = chunk('IDAT', 'pixels');
  const IEND = chunk('IEND', '');

  it('drops text, EXIF, unknown chunks and trailing data', () => {
    const input = cat(sig, IHDR, chunk('iCCP', 'p'), chunk('tEXt', SECRET), chunk('iTXt', SECRET),
      chunk('tIME', SECRET), chunk('caBX', SECRET), chunk('eXIf', tiff(1)), IDAT, IDAT, chunk('zTXt', SECRET), IEND, txt(SECRET));
    expect(stripMediaMetadata(input)).toEqual(cat(sig, IHDR, chunk('iCCP', 'p'), IDAT, IDAT, IEND));
  });

  it('keeps the orientation, also when EXIF follows the pixels', () => {
    const out = str(stripMediaMetadata(cat(sig, IHDR, IDAT, chunk('eXIf', tiff(8)), IEND)));
    expect(out).not.toContain(SECRET);
    expect(out.indexOf('eXIf')).toBeGreaterThan(0);
    expect(out.indexOf('eXIf')).toBeLessThan(out.indexOf('IDAT'));
  });

  it('refuses a damaged file', () => {
    expect(() => stripMediaMetadata(cat(sig, IHDR, be32(999), 'IDAT', SECRET))).toThrow(MediaMetadataError);
  });
});

describe('WebP', () => {
  const chunk = (type: string, body: Uint8Array | string) =>
    cat(type, le32(body.length), body, body.length & 1 ? [0] : []);
  const riff = (...p: Uint8Array[]) => { const b = cat('WEBP', ...p); return cat('RIFF', le32(b.length), b); };
  const vp8x = (flags: number) => chunk('VP8X', cat([flags, 0, 0, 0, 1, 0, 0, 1, 0, 0]));
  const image = chunk('VP8L', 'pix');

  it('drops EXIF and XMP and corrects header and size', () => {
    const input = riff(vp8x(0x1c), image, chunk('EXIF', tiff(1)), chunk('XMP ', SECRET));
    expect(stripMediaMetadata(cat(input, SECRET))).toEqual(riff(vp8x(0x10), image));
  });

  it('cleans animation frames', () => {
    const frame = (...p: Uint8Array[]) => chunk('ANMF', cat(zeros(16), ...p));
    expect(stripMediaMetadata(riff(vp8x(2), frame(image, chunk('XMP ', SECRET))))).toEqual(riff(vp8x(2), frame(image)));
  });

  it('keeps the orientation', () => {
    const out = stripMediaMetadata(riff(vp8x(0x08), image, chunk('EXIF', cat('Exif\0\0', tiff(3)))));
    expect(str(out)).not.toContain(SECRET);
    expect(out[20]).toBe(0x08);
    expect(new DataView(out.buffer).getUint32(4, true)).toBe(out.length - 8);
    expect(stripMediaMetadata(out)).toEqual(out);
  });
});

describe('GIF', () => {
  const head = cat('GIF89a', [1, 0, 1, 0, 0x80, 0, 0], [0, 0, 0, 255, 255, 255]);
  const loop = cat([0x21, 0xff, 11], 'NETSCAPE2.0', [3, 1, 0, 0, 0]);
  const gce = [0x21, 0xf9, 4, 0, 10, 0, 0, 0];
  const image = [0x2c, 0, 0, 0, 0, 1, 0, 1, 0, 0, 2, 2, 0x44, 1, 0];
  const comment = cat([0x21, 0xfe, SECRET.length], SECRET, [0]);
  const xmp = cat([0x21, 0xff, 11], 'XMP DataXMP', [SECRET.length], SECRET, [0]);

  it('drops comments and XMP, keeps the animation', () => {
    expect(stripMediaMetadata(cat(head, loop, comment, gce, image, xmp, gce, image, [0x3b], SECRET)))
      .toEqual(cat(head, loop, gce, image, gce, image, [0x3b]));
  });
});

// ── Box based formats ──
const box = (type: string, ...body: (Uint8Array | number[] | string)[]) => {
  const b = cat(...body);
  return cat(be32(b.length + 8), type, b);
};
const zeros = (n: number) => new Uint8Array(n);

describe('HEIC and AVIF', () => {
  const build = (method: number, ...extra: Uint8Array[]) => {
    const exif = cat(be32(0), tiff(6));
    const ftyp = box('ftyp', 'heic', [0, 0, 0, 0], 'mif1');
    const infe = (id: number, type: string) => box('infe', [2, 0, 0, 0], be16(id), [0, 0], type, [0], SECRET);
    const make = (imageAt: number, exifAt: number) => box('meta', [0, 0, 0, 0],
      box('hdlr', zeros(8), 'pict', zeros(13)),
      box('iinf', zeros(4), be16(2), infe(1, 'hvc1'), infe(2, 'Exif')),
      box('iloc', [1, 0, 0, 0], [0x44, 0x00], be16(2),
        be16(1), be16(0), be16(0), be16(1), be32(imageAt), be32(6),
        be16(2), be16(method), be16(0), be16(1), be32(exifAt), be32(exif.length)),
      ...(method === 1 ? [box('idat', exif)] : []), ...extra);
    const start = ftyp.length + make(0, 0).length + 8;
    const mdat = method === 1 ? box('mdat', 'pixels') : box('mdat', 'pixels', exif);
    return cat(ftyp, make(start, method === 1 ? 0 : start + 6), mdat, box('mpvd', SECRET));
  };

  it.each([0, 1])('erases the EXIF item in place (storage method %i)', (method) => {
    const input = build(method);
    const out = stripMediaMetadata(input);
    expect(out.length).toBe(input.length);
    expect(str(out)).not.toContain(SECRET);
    expect(str(out)).toContain('MM\0*\0\0\0\x08\0\0'); // a valid, empty EXIF block
    expect(str(out).indexOf('pixels')).toBe(str(input).indexOf('pixels'));
  });

  it('blanks description and time properties without moving the others', () => {
    const paths = box('dinf', box('dref', zeros(4), be32(1), box('url ', zeros(4), SECRET)), box('note', SECRET));
    const input = build(0, paths, box('xyzw', SECRET), box('iprp', box('ipma', 'links'), box('note', SECRET), box('ipco', box('udes', SECRET), box('newp', SECRET), box('irot', [1]))));
    const out = str(stripMediaMetadata(input));
    expect(out.length).toBe(input.length);
    expect(out).not.toContain(SECRET);
    expect(out).toContain('udes');
    expect(out).toContain('irot\x01');
    expect(out).toContain('ipmalinks');
    expect(out).toContain('url \0\0\0\x01');
  });

  it('is not slowed down by an index with many text items', () => {
    const items = 40_000;
    const iloc = new Uint8Array(8 + items * 14);
    iloc.set([0, 0, 0, 0, 0x44, 0, ...be16(items)]);
    for (let i = 0; i < items; i++) iloc.set([0, 2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0], 8 + i * 14);
    const input = cat(box('ftyp', 'heic', zeros(4)), box('meta', zeros(4), box('hdlr', zeros(8), 'pict', zeros(13)),
      box('iinf', zeros(4), be16(1), box('infe', [2, 0, 0, 0], be16(2), [0, 0], 'mime', [0])), box('iloc', iloc)));
    const t = performance.now();
    expect(() => stripMediaMetadata(input)).toThrow(MediaMetadataError);
    expect(performance.now() - t).toBeLessThan(500);
  });

  it('is not slowed down by an index with empty fields', () => {
    const items = 20_000;
    const body = new Uint8Array(8 + items * 6);
    body.set([0, 0, 0, 0, 0, 0, ...be16(items)]);
    for (let i = 0; i < items; i++) body.set([0, 1, 0, 0, 0xff, 0xff], 8 + i * 6);
    const input = cat(box('ftyp', 'heic', zeros(4)), box('meta', zeros(4), box('hdlr', zeros(8), 'pict', zeros(13)),
      box('iinf', zeros(4), be16(1), box('infe', [2, 0, 0, 0], be16(2), [0, 0], 'Exif', [0])), box('iloc', body)));
    const t = performance.now();
    expect(() => stripMediaMetadata(input)).toThrow(MediaMetadataError);
    expect(performance.now() - t).toBeLessThan(500);
  });

  it('refuses an index that points nowhere', () => {
    const input = build(0);
    const at = str(input).indexOf('iloc') + 4 + 8 + 14 + 8; // offset of the EXIF item
    input.set(be32(0x7fffffff), at);
    expect(() => stripMediaMetadata(input)).toThrow(MediaMetadataError);
  });
});

describe('MP4 and MOV', () => {
  const track = (kind: string, sizes: number[], offset: number) => box('trak',
    box('tkhd', [0, 0, 0, 7], [9, 9, 9, 9, 9, 9, 9, 9], zeros(4)),
    box('udta', SECRET),
    box('mdia', box('hdlr', zeros(8), kind, zeros(12)),
      box('minf', box('stbl',
        box('stsz', zeros(8), be32(sizes.length), ...sizes.map(be32)),
        box('stsc', zeros(4), be32(1), be32(1), be32(1), be32(1)),
        box('stco', zeros(4), be32(sizes.length),
          ...sizes.map((_, i) => be32(offset + sizes.slice(0, i).reduce((a, b) => a + b, 0))))))));
  const ftyp = box('ftyp', 'qt  ', zeros(4));
  const mdat = box('mdat', 'frame1', SECRET, 'frame2');
  const first = ftyp.length + 8;
  const sound = track('soun', [6], first + 6 + SECRET.length);
  const moov = box('moov',
    box('mvhd', zeros(4), [8, 8, 8, 8, 8, 8, 8, 8], [0, 0, 3, 232]),
    track('vide', [6], first), track('meta', [10, SECRET.length - 10], first + 6), sound,
    box('meta', SECRET), box('udta', box('\xa9xyz', SECRET)));

  it('erases place, time and data tracks without moving anything', () => {
    const input = cat(ftyp, mdat, moov, box('uuid', SECRET));
    const out = stripMediaMetadata(input);
    const s = str(out);
    expect(out.length).toBe(input.length);
    expect(s).not.toContain(SECRET);
    expect(s).not.toContain('\x08\x08\x08\x08');
    expect(s).not.toContain('\x09\x09\x09\x09');
    expect(s.indexOf('frame1')).toBe(first);
    expect(s.indexOf('frame2')).toBe(first + 6 + SECRET.length);
    expect(s.split('trak').length - 1).toBe(2);
    expect(s.indexOf('stco')).toBe(str(input).indexOf('stco'));
  });

  const movie = (...extra: Uint8Array[]) => box('moov', track('vide', [6], first), sound, ...extra);

  it.each(['text', 'sbtl', 'subt', 'tmcd'])('erases %s tracks that hold camera data', (kind) => {
    const out = str(stripMediaMetadata(cat(ftyp, mdat, movie(track(kind, [SECRET.length], first + 6)))));
    expect(out).not.toContain(SECRET);
    expect(out).toContain('frame1');
    expect(out).toContain('frame2');
  });

  it('blanks unknown boxes, handler and compressor names and dead track links', () => {
    const entry = box('avc1', zeros(42), SECRET, zeros(32 - SECRET.length), zeros(4), box('avcC', 'config'));
    const trak = box('trak', box('tkhd', zeros(20)), box('thmb', SECRET), box('tref', box('tmcd', be32(2))),
      box('mdia', box('hdlr', zeros(8), 'vide', zeros(12), SECRET),
        box('minf', box('stbl', box('stsd', zeros(4), be32(1), entry)))));
    const input = cat(ftyp, box('mdat', 'frame1'), box('moov', box('gps ', SECRET), trak));
    const out = str(stripMediaMetadata(input));
    expect(out.length).toBe(input.length);
    expect(out).not.toContain(SECRET);
    expect(out).not.toContain('tref');
    expect(out).toContain('config');
    expect(out).toContain('vide');
  });

  it('drops data appended after a complete video', () => {
    const clean = stripMediaMetadata(cat(ftyp, mdat, movie()));
    expect(stripMediaMetadata(cat(ftyp, mdat, movie(), [0xff, 0xff, 0xff, 0xff], 'junk', SECRET))).toEqual(clean);
  });

  it('refuses a track whose chunks overlap instead of copying for minutes', () => {
    const chunks = 200_000;
    const n = 1_000_000;
    const table = new Uint8Array(chunks * 4);
    for (let i = 0; i < chunks; i++) table.set(be32(first), i * 4);
    const join = (type: string, ...p: Uint8Array[]) => new Uint8Array(Buffer.concat([be32(p.reduce((a, x) => a + x.length, 8)), txt(type), ...p].map((x) => Buffer.from(x))));
    const stbl = join('stbl', box('stsz', zeros(4), be32(n), be32(chunks)),
      box('stsc', zeros(4), be32(1), be32(1), be32(1), be32(1)), join('stco', zeros(4), Uint8Array.from(be32(chunks)), table));
    const trak = join('trak', box('tkhd', zeros(20)), join('mdia', box('hdlr', zeros(8), 'vide', zeros(12)), join('minf', stbl)));
    const input = new Uint8Array(Buffer.concat([ftyp, join('mdat', zeros(n)), join('moov', trak)]));
    const t = performance.now();
    expect(() => stripMediaMetadata(input)).toThrow(MediaMetadataError);
    expect(performance.now() - t).toBeLessThan(500);
  });

  it('erases media data that no kept track uses, wherever it hides', () => {
    // A complete older index and a dashcam block between the pictures.
    const old = box('moov', box('udta', SECRET));
    const input = cat(ftyp, box('mdat', 'frame1', old, 'freeGPS ', SECRET), box('moov', track('vide', [6], first)), box('free', SECRET));
    const out = str(stripMediaMetadata(input));
    expect(out.length).toBe(input.length);
    expect(out).not.toContain(SECRET);
    expect(out.indexOf('frame1')).toBe(first);
    expect(out.match(/moov/g)).toHaveLength(1);
  });

  it('cleans files that start with an unusual box', async () => {
    for (const type of ['uuid', 'junk', 'PICT', 'sidx', 'wide']) {
      const input = cat(box(type, zeros(30)), ftyp.slice(0, 0), box('mdat', 'xx'), box('moov', box('udta', SECRET)));
      expect(str(stripMediaMetadata(input))).not.toContain(SECRET);
      expect(str(new Uint8Array(await (await stripBlobMetadata(new Blob([input]))).arrayBuffer()))).not.toContain(SECRET);
    }
  });

  it('drops the paths of data references and unknown codec boxes', () => {
    const entry = box('avc1', zeros(78), box('avcC', 'config'), box('uuid', SECRET));
    const trak = box('trak', box('tkhd', zeros(20)), box('mdia', box('hdlr', zeros(8), 'vide', zeros(12)),
      box('minf', box('dinf', box('dref', zeros(4), be32(1), box('alis', [0, 0, 0, 0], SECRET))),
        box('stbl', box('stsd', zeros(4), be32(1), entry)))));
    const out = str(stripMediaMetadata(cat(ftyp, box('moov', trak))));
    expect(out).not.toContain(SECRET);
    expect(out).toContain('alis\0\0\0\x01');
    expect(out).toContain('config');
  });

  it('does not read the length of a subtitle as text', () => {
    for (let size = 60; size < 90; size++) {
      const line = cat([0, size], '180\xc2\xb0 20\' en el horno'.padEnd(size, '.'));
      const trak = box('trak', box('tkhd', zeros(20)), box('mdia', box('hdlr', zeros(8), 'sbtl', zeros(12)), box('minf', box('stbl',
        box('stsz', zeros(8), be32(2), be32(size + 2), be32(size + 2)), box('stsc', zeros(4), be32(1), be32(1), be32(2), be32(1)),
        box('stco', zeros(4), be32(1), be32(first))))));
      expect(str(stripMediaMetadata(cat(ftyp, box('mdat', line, line), box('moov', trak))))).toContain(str(cat(line, line)));
    }
  });

  it.each([0, 0x421])('keeps the palette of QuickTime videos (seed %i)', (seed) => {
    const palette = cat(be32(seed), [0, 0, 0, 255], new Uint8Array(2048).fill(7));
    const entry = box('raw ', zeros(74), [0, 8, 0, 0], palette, box('note', SECRET));
    const trak = box('trak', box('tkhd', zeros(20)), box('mdia', box('hdlr', zeros(8), 'vide', zeros(12)), box('minf', box('stbl', box('stsd', zeros(4), be32(1), entry)))));
    const out = str(stripMediaMetadata(cat(ftyp, box('moov', trak))));
    expect(out).toContain(str(palette));
    expect(out).not.toContain(SECRET);
  });

  it('erases unknown boxes inside known ones', () => {
    const hidden = box('note', SECRET);
    const trak = box('trak', box('tkhd', zeros(20)), box('edts', box('elst', 'edits'), hidden),
      box('mdia', box('hdlr', zeros(8), 'vide', zeros(12)), box('minf', box('stbl'))));
    const out = str(stripMediaMetadata(cat(ftyp, box('moov', box('mvex', box('trex', zeros(24)), hidden), box('clip', box('crgn', 'region'), hidden), trak), box('mfra', box('tfra', 'index'), hidden))));
    expect(out).not.toContain(SECRET);
    for (const kept of ['trex', 'tfraindex', 'elstedits', 'crgnregion']) expect(out).toContain(kept);
  });

  it('removes notes inside H.264 pictures, keeps captions and lengths', () => {
    const note = cat([5, SECRET.length + 5], SECRET, [0, 0, 3, 1, 9, 0]); // 00 00 03 01: inserted byte
    const captions = cat([4, 10, 0xb5, 0, 0x31], 'GA94', [3, 1, 2]);
    const sei = cat([6], note, [1, 1, 7], captions, [0x80]);
    const picture = cat([0x65], SECRET); // looks like text, but is picture data
    const sample = cat(be32(sei.length), sei, be32(picture.length), picture);
    const entry = box('avc1', zeros(78), box('avcC', [1, 0, 0, 0, 0xff]));
    const trak = box('trak', box('tkhd', zeros(20)), box('mdia', box('hdlr', zeros(8), 'vide', zeros(12)),
      box('minf', box('stbl', box('stsd', zeros(4), be32(1), entry),
        box('stsz', zeros(8), be32(1), be32(sample.length)),
        box('stsc', zeros(4), be32(1), be32(1), be32(1), be32(1)),
        box('stco', zeros(4), be32(1), be32(first))))));
    const out = stripMediaMetadata(cat(ftyp, box('mdat', sample), box('moov', trak))).slice(first, first + sample.length);
    const cleaned = cat([5, SECRET.length + 5], new Uint8Array(SECRET.length).fill(255), [0, 0, 3, 255, 255, 255]);
    expect(out).toEqual(cat(be32(sei.length), [6], cleaned, [1, 1, 7], captions, [0x80], be32(picture.length), picture));
  });

  it('cleans fragmented files and drops their data tracks', () => {
    const tk = (id: number, kind: string) => box('trak', box('tkhd', zeros(12), be32(id), zeros(4)),
      box('mdia', box('hdlr', zeros(8), kind, zeros(12)), box('minf', box('stbl', zeros(0)))));
    const head = cat(ftyp, box('moov', tk(1, 'vide'), tk(2, 'meta'),
      box('mvex', box('trex', zeros(4), be32(1), be32(1), be32(0), be32(6), be32(0)))));
    const traf = (id: number, at: number, sizes?: number[]) => box('traf', box('tfhd', [0, 2, 0, 0], be32(id)),
      box('trun', [0, 0, sizes ? 2 : 0, 1], be32(sizes?.length ?? 1), be32(at), ...(sizes ?? []).map(be32)));
    const size = box('moof', traf(1, 0), traf(2, 0, [1])).length + 8;
    const moof = box('moof', traf(1, size), traf(2, size + 6, [SECRET.length]));
    const input = cat(head, moof, box('mdat', 'frame1', SECRET), moof, box('mdat', 'frame2', SECRET));
    const out = str(stripMediaMetadata(input));
    expect(out.length).toBe(input.length);
    expect(out).not.toContain(SECRET);
    expect(out).toContain('frame1');
    expect(out).toContain('frame2');

    const withText = (text: string) => cat(ftyp, box('moov', tk(1, 'vide'), tk(2, 'text')),
      box('moof', traf(1, size + 12, [6]), traf(2, size + 18, [text.length])), box('mdat', 'xxxxxxxxxxxx', 'frame1', text));
    const at = str(withText('Hello')).indexOf('frame1') - str(withText('Hello')).indexOf('moof') + 4;
    const fit = (text: string) => { // point the runs at the data
      const b = withText(text);
      const i = str(b).indexOf('trun');
      b.set(be32(at), i + 12);
      b.set(be32(at + 6), str(b).indexOf('trun', i + 4) + 12);
      return str(stripMediaMetadata(b));
    };
    expect(fit('Hello')).toContain('frame1Hello');
    expect(fit(SECRET)).toContain('frame1\0\0\0');
  });

  it('refuses a file without index', () => {
    expect(() => stripMediaMetadata(cat(ftyp, mdat))).toThrow(MediaMetadataError);
  });
});

describe('what the file is meant to show stays', () => {
  const PANO = '<x xmp:CreatorTool="Cam X" GPano:ProjectionType="equirectangular" GPano:PoseHeadingDegrees="123.4"'
    + ` GPano:FullPanoWidthPixels="8000" GPano:CroppedAreaTopPixels="${SECRET}"><GPano:FullPanoHeightPixels>4000</GPano:FullPanoHeightPixels>`
    + `<exif:GPSLatitude>${SECRET}</exif:GPSLatitude>`;
  const expectPano = (out: string) => {
    expect(out).toContain('GPano:ProjectionType="equirectangular"');
    expect(out).toContain('GPano:FullPanoWidthPixels="8000"');
    expect(out).toContain('GPano:FullPanoHeightPixels="4000"');
    for (const gone of [SECRET, 'Cam X', 'PoseHeading', '123.4']) expect(out).not.toContain(gone);
  };
  const xmpSeg = (s: string) => seg(0xe1, txt(`http://ns.adobe.com/xap/1.0/\0${s}`));

  it('360-degree photos', () => {
    const jpg = stripMediaMetadata(cat([0xff, 0xd8], xmpSeg(PANO), DQT, SCAN, EOI));
    expectPano(str(jpg));
    expect(stripMediaMetadata(jpg)).toEqual(jpg);
    const chunk = (type: string, body: string) => cat(be32(body.length), type, body, zeros(4));
    const png = stripMediaMetadata(cat([0x89], 'PNG\r\n\x1a\n', chunk('IHDR', 'h'), chunk('iTXt', `XML:com.adobe.xmp\0\0\0\0\0${PANO}`), chunk('IDAT', 'p'), chunk('IEND', '')));
    expectPano(str(png));
    expect(stripMediaMetadata(png)).toEqual(png);
    const part = (type: string, body: Uint8Array) => cat(type, le32(body.length), body, zeros(body.length & 1));
    const parts = cat('WEBP', part('VP8X', cat([4], zeros(9))), part('VP8L', txt('pi')), part('XMP ', txt(PANO)));
    const webp = stripMediaMetadata(cat('RIFF', le32(parts.length), parts));
    expectPano(str(webp));
    expect(webp[20]).toBe(4);
    expect(stripMediaMetadata(webp)).toEqual(webp);
  });

  it('360-degree videos', () => {
    const id = [0xff, 0xcc, 0x82, 0x63, 0xf8, 0x55, 0x4a, 0x93, 0x88, 0x14, 0x58, 0x7a, 0x02, 0x52, 0x1f, 0xdd];
    const xml = '<?xml version="1.0"?><rdf:SphericalVideo xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" xmlns:GSpherical="http://ns.google.com/videos/1.0/spherical/">'
      + '<GSpherical:Spherical>true</GSpherical:Spherical><GSpherical:Stitched>true</GSpherical:Stitched>'
      + `<GSpherical:StitchingSoftware>${SECRET}</GSpherical:StitchingSoftware>`
      + '<GSpherical:ProjectionType>equirectangular</GSpherical:ProjectionType></rdf:SphericalVideo>';
    const trak = (...extra: Uint8Array[]) => box('trak', box('tkhd', zeros(20)), box('mdia', box('hdlr', zeros(8), 'vide', zeros(12)), box('minf', box('stbl'))), ...extra);
    const input = cat(box('ftyp', 'mp42', zeros(4)), box('moov', trak(box('uuid', id, xml), box('uuid', zeros(16), SECRET))));
    const out = str(stripMediaMetadata(input));
    expect(out.length).toBe(input.length);
    expect(out).toContain('<GSpherical:Spherical>true<');
    expect(out).toContain('<GSpherical:ProjectionType>equirectangular<');
    expect(out).not.toContain(SECRET);
  });

  it('HDR photos keep a cleaned gain map, and the offsets fit', () => {
    const list = (n: string) => `<hdrgm:${n}><rdf:Seq><rdf:li>1.5</rdf:li><rdf:li>2</rdf:li><rdf:li>-0.25</rdf:li></rdf:Seq></hdrgm:${n}>`;
    const gain = cat([0xff, 0xd8], seg(0xe1, cat('Exif\0\0', tiff(1))),
      xmpSeg(`<r hdrgm:Version="1.0" hdrgm:HDRCapacityMax="2.3" x="${SECRET}">${list('GainMapMax')}</r>`), DQT, SCAN, EOI);
    const plain = cat([0xff, 0xd8], xmpSeg(SECRET), DQT, SCAN, EOI);
    const main = cat([0xff, 0xd8], JFIF, seg(0xe1, cat('Exif\0\0', tiff(6))), xmpSeg(`<a hdrgm:Version="1.0" by="${SECRET}"/>`),
      seg(0xe2, cat('MPF\0', SECRET)), DQT, SCAN, EOI);
    const out = stripMediaMetadata(cat(main, plain, gain, 'ftypmp42', SECRET));
    const s = str(out);
    expect(s).not.toContain(SECRET);
    expect(s).toContain('<hdrgm:GainMapMax><rdf:Seq><rdf:li>1.5</rdf:li><rdf:li>2</rdf:li><rdf:li>-0.25</rdf:li>');
    const tiffAt = s.indexOf('MPF\0') + 4;
    const v = new DataView(out.buffer);
    const gainAt = tiffAt + v.getUint32(tiffAt + 74);
    expect([...out.slice(gainAt - 2, gainAt + 2)]).toEqual([0xff, 0xd9, 0xff, 0xd8]);
    expect(v.getUint32(tiffAt + 54)).toBe(gainAt);
    expect(v.getUint32(tiffAt + 70)).toBe(out.length - gainAt);
    expect(s).toContain(`Item:Length="${out.length - gainAt}"`);
    expect(stripMediaMetadata(out)).toEqual(out);
  });

  it('the chapter list of MP4 files, without its neighbours', () => {
    const movie = (title: string) => cat(box('ftyp', 'mp42', zeros(4)), box('moov', box('udta', box('\xa9xyz', SECRET), box('chpl', zeros(9), title))));
    const out = str(stripMediaMetadata(movie('Intro')));
    expect(out).toContain('Intro');
    expect(out).not.toContain(SECRET);
    expect(str(stripMediaMetadata(movie(SECRET)))).not.toContain(SECRET);
  });

  /** One sound or video track with full control over descriptions and chunks. */
  const single = (kind: string, entries: Uint8Array[], stsz: number[], stsc: number[], data: Uint8Array) => {
    const ftyp = box('ftyp', 'qt  ', zeros(4));
    const input = cat(ftyp, box('mdat', data), box('moov', box('trak', box('tkhd', zeros(12), be32(1), zeros(4)),
      box('mdia', box('hdlr', zeros(8), kind, zeros(12)), box('minf', box('stbl', box('stsd', zeros(4), be32(entries.length), ...entries),
        box('stsz', zeros(4), ...stsz.map(be32)), box('stsc', zeros(4), be32(stsc.length / 3), ...stsc.map(be32)),
        box('stco', zeros(4), be32(1), be32(ftyp.length + 8))))))));
    return [...stripMediaMetadata(input).slice(ftyp.length + 8, ftyp.length + 8 + data.length)];
  };

  it.each([['raw ', 16, 400], ['NONE', 16, 400], ['lpcm', 16, 400], ['twos', 8, 200], ['ima4', 16, 136]])(
    'uncompressed sound stored with sample size 1 (%s, %i bit)', (codec, bits, bytes) => {
      const entry = box(codec, zeros(8), zeros(8), be16(2), be16(bits), zeros(8));
      const other = box('twos', zeros(8), zeros(8), be16(1), be16(8), zeros(8));
      const data = new Uint8Array(bytes).fill(7);
      expect(single('soun', [other, entry], [1, 100], [1, 100, 2], data)).toEqual([...data]);
    });

  it.each(['ipcm', 'fpcm'])('keeps only the bytes of stereo %s sound, not what follows', (codec) => {
    const entry = box(codec, zeros(8), zeros(8), be16(2), be16(16), zeros(8), box('pcmC', zeros(6)));
    const sound = new Uint8Array(400).fill(7);
    expect(single('soun', [entry], [4, 100], [1, 100, 1], cat(sound, SECRET))).toEqual([...sound, ...zeros(SECRET.length)]);
  });

  it('uses the first sample description when the number is out of range', () => {
    const entry = box('twos', zeros(8), zeros(8), be16(2), be16(16), zeros(8));
    const data = new Uint8Array(400).fill(7);
    for (const n of [0, 9]) expect(single('soun', [entry], [1, 100], [1, 100, n], data)).toEqual([...data]);
  });

  it('refuses unknown sound with sample size 1 instead of cutting it', () => {
    expect(() => single('soun', [box('zzzz', zeros(28))], [1, 100], [1, 100, 1], zeros(400))).toThrow(MediaMetadataError);
  });

  it('pictures of joined clips with different codecs', () => {
    const avc = box('avc1', zeros(78), box('avcC', [1, 0, 0, 0, 0xff]));
    const note = cat([39 << 1, 1, 5, SECRET.length], SECRET, [0x80]);
    const hevc = box('hvc1', zeros(78), box('hvcC', zeros(21), [3], [1], [39], be16(1), be16(note.length), note));
    const picture = cat([19 << 1, 1, 5, 30], new Uint8Array(40).fill(9)); // looks like a note in H.264
    const sample = cat(be32(picture.length), picture, be32(note.length), note);
    const out = single('vide', [avc, hevc], [0, 1, sample.length], [1, 1, 2], sample);
    expect(out.slice(0, 4 + picture.length)).toEqual([...be32(picture.length), ...picture]);
    expect(str(Uint8Array.from(out))).not.toContain(SECRET);
    const input = cat(box('ftyp', 'qt  '), box('moov', box('trak', box('tkhd', zeros(20)),
      box('mdia', box('hdlr', zeros(8), 'vide', zeros(12)), box('minf', box('stbl', box('stsd', zeros(4), be32(1), hevc)))))));
    expect(str(stripMediaMetadata(input))).not.toContain(SECRET);
  });

  it('subtitles and chapters', () => {
    const t = (id: number, kind: string, size: number, at: number, ...extra: Uint8Array[]) => box('trak',
      box('tkhd', zeros(12), be32(id), zeros(4)), ...extra,
      box('mdia', box('hdlr', zeros(8), kind, zeros(12)), box('minf', box('stbl',
        box('stsz', zeros(8), be32(1), be32(size)), box('stsc', zeros(4), be32(1), be32(1), be32(1), be32(1)),
        box('stco', zeros(4), be32(1), be32(at))))));
    const build = (text: string) => {
      const ftyp = box('ftyp', 'mp42', zeros(4));
      const at = ftyp.length + 8;
      return cat(ftyp, box('mdat', 'frame1', text), box('moov',
        t(1, 'vide', 6, at, box('tref', box('chap', be32(2)))), t(2, 'text', text.length, at + 6)));
    };
    for (const line of ['We meet at 10:30 near the GPS shop.', 'Chapter 12.5', 'It costs 12.50, or 13.75', 'On 2024-05-01 we left',
      'How long? 12.50 minutes!', 'She lived in a flat. 10.45 was the time', 'I go home. 12.50 euros', 'From 20\xc2\xb0 to 25\xc2\xb0',
      'Turn it 90\xc2\xb0 2 times',
      ...["El 1º 10.000 euros", "1º 10.000 €, 2º 5.000 €", "Waschen bei 30° 1.200 Umdrehungen", "At 40° 10,000 people came",
        "FORNO A 180° 20' E PRONTO", "W PIEKARNIKU 180° 20' W FOLII", "Fase E: 180° 20'", "Horno 180º 20' 5' reposo", "Four 180° 20’ 10’ de repos",
        "Horno a 180º 20' y listo", "Forno a 180° 20' e pronto", "Bake at 350° 45' until golden", "wash at 30° 40° 60°", "Os 1º 2º e 3º lugares", "El 1º 10 € y el 2º 5 €", "Set it to 20° 30 – 40 minutes", "5° 12 ¿Qué?", "Gol en el 1º 45'"].map((x) => Buffer.from(x).toString('latin1')),
      'Call 20240501 or 1437215']) {
      const out = str(stripMediaMetadata(build(line)));
      expect(out).toContain(line);
      expect(out).toContain('chap');
      expect(out.match(/trak/g)).toHaveLength(2);
    }
    for (const line of ['F/2.8, SS 60, ISO 100, GPS (13.4050, 52.5200, 20)', '[latitude: 52.5200] [longitude: 13.4050]', 'HOME(13.4050,52.5200)',
      '2024-05-01 14:37:21', '52.520008, 13.404954', 'GNRMC,161313.00,A,4529.87489,N,07337.01215,W', 'A,270519,201555.000,3356.8925,N,08420.2071,W',
      'N:52.520008 E:13.404954', 'N52.520008 E013.404954', 'GPS(E: 13.4050, N: 52.5200)', '+52.5200+013.4050/', '52.520008/13.404954',
      '01/05/2024 14:37:21', '2024-5-1 14:37:21', '52.520008\xc2\xb0 N', 'N 52\xb031\'12"',
      ...['N 52°31\'12.5" E 13°24\'18.2"', '52° 31\' 12" N, 13° 24\' 18" E', '52°31.2050\' N 13°24.3000\' E',
        '52°31′12″N 13°24′18″E', '52º31\'12"N', 'N 52° 31\' sector', '52°31.2\' N sector',
        "N52° 31.205 E013° 24.300", "N 52°31,205' E 13°24,300'", "52 deg 31' 12.00\" N, 13 deg 24' 18.00\" E", "52˚31'12\"N"].map((x) => Buffer.from(x).toString('latin1')),
      'lat=52,520008 lon=13,404954', 'DJI 20240501 143721 Z']) {
      const out = str(stripMediaMetadata(build(line)));
      expect(out).not.toContain(line.slice(-9));
      expect(out).not.toContain('chap');
      expect(out.match(/trak/g)).toHaveLength(1);
    }
  });
});

describe('JPEG XL', () => {
  it('drops the metadata boxes', () => {
    const sig = box('JXL ', [13, 10, 0x87, 10]);
    const img = box('jxlc', 'pixels');
    expect(stripMediaMetadata(cat(sig, box('Exif', SECRET), img, box('xml ', SECRET), box('brob', SECRET))))
      .toEqual(cat(sig, img));
  });
});

describe('other files', () => {
  it('refuses TIFF and raw files', () => {
    expect(() => stripMediaMetadata(tiff(1))).toThrow(MediaMetadataError);
    expect(() => stripMediaMetadata(cat('MM', [0, 42], zeros(20)))).toThrow(MediaMetadataError);
    for (const sig of ['II\x1a\0\0\0HEAPCCDR', 'FOVb\x03\0\x02\0', 'II\xbc\x01', '\0MRM', 'FUJIFILMCCD-RAW 0201', 'IIRO\x08\0\0\0', '8BPS\0\x01']) {
      expect(() => stripMediaMetadata(txt(sig + SECRET))).toThrow(MediaMetadataError);
    }
    expect(() => stripMediaMetadata(cat(box('ftyp', 'crx ', zeros(4)), box('moov')))).toThrow(MediaMetadataError);
  });

  it('returns everything else untouched', () => {
    for (const s of ['', 'a', 'hello world, plain text', '%PDF-1.7 abc', 'ID3 music', 'BM bitmap file',
      'The free software movement began', 'Get skip the line tickets', 'MMORPG guild rules', 'FUJIFILM X100V review',
      'GIF89a is a format from 1989']) {
      const b = txt(s);
      expect(stripMediaMetadata(b)).toBe(b);
    }
  });

  it('treats a Node.js Buffer like any other input', () => {
    const file = cat(box('ftyp', 'qt  ', zeros(4)), box('mdat', 'x'), box('moov', box('udta', SECRET), zeros(4), SECRET));
    const buffer = Buffer.from(file);
    expect(new Uint8Array(stripMediaMetadata(buffer))).toEqual(stripMediaMetadata(file));
    expect(new Uint8Array(buffer)).toEqual(file);
    expect(str(stripMediaMetadata(file))).not.toContain(SECRET);
  });

  it('answers any damaged input with a result or a MediaMetadataError', () => {
    let seed = 1;
    const rnd = (n: number) => { seed = (seed * 48271) % 2147483647; return seed % n; };
    const samples = [jpeg(6), cat('GIF89a', zeros(40)), cat(box('ftyp', 'heic', zeros(4)), box('meta', zeros(60)))];
    for (let i = 0; i < 3000; i++) {
      const b = samples[i % samples.length].slice(0, 20 + rnd(400));
      for (let k = 0; k < 4; k++) b[4 + rnd(b.length - 4)] = rnd(256);
      try { stripMediaMetadata(b); } catch (e) { expect(e).toBeInstanceOf(MediaMetadataError); }
    }
  });
});

describe('uploads', () => {
  const upload = async (file: Blob, name?: string, opts?: { encrypted?: boolean }) => {
    const client = new OgmaraClient({ nodeUrl: 'http://127.0.0.1:1' });
    client.withSigner(await WalletSigner.fromHex('11'.repeat(32)));
    vi.spyOn(client as any, 'authHeaders').mockResolvedValue({});
    const send = vi.spyOn(client as any, 'fetchNode')
      .mockImplementation(async () => new Response('{"cid":"x","size":1}'));
    const run = client.uploadMedia(file, name, opts);
    const error = await run.then(() => null, (e) => e);
    const body = (send.mock.calls[0]?.[1] as RequestInit | undefined)?.body as FormData | undefined;
    return { error, sent: body?.get('file') as File | undefined };
  };

  it('cleans plain uploads and keeps name and type', async () => {
    const { sent } = await upload(new File([jpeg()], 'a.jpg', { type: 'image/jpeg' }));
    expect(sent!.name).toBe('a.jpg');
    expect(sent!.type).toBe('image/jpeg');
    expect(new Uint8Array(await sent!.arrayBuffer())).toEqual(stripMediaMetadata(jpeg()));
  });

  it('sends ciphertext unchanged, whatever its first bytes look like', async () => {
    const { sent } = await upload(new Blob([jpeg()]), undefined, { encrypted: true });
    expect(new Uint8Array(await sent!.arrayBuffer())).toEqual(jpeg());
  });

  it('sends nothing when a photo cannot be cleaned', async () => {
    const { error, sent } = await upload(new Blob([tiff(1)]), 'a.tif');
    expect(error).toBeInstanceOf(MediaMetadataError);
    expect(error.code).toBe('MEDIA_METADATA_NOT_REMOVABLE');
    expect(sent).toBeUndefined();
  });

  it('does not read files of other types', async () => {
    const file = new Blob(['just text, longer than the first bytes']);
    expect(await stripBlobMetadata(file)).toBe(file);
  });
});
