/**
 * XMP is a free-form text block. Most of it is private, but some of it tells a
 * viewer how to show the picture: 360-degree projection and HDR gain map. Those
 * values are read, checked one by one and written into a new block. Nothing else
 * of the original text is copied.
 */

const NUMBER = /^[-+]?\d{1,10}(\.\d{1,12})?$/;
const BOOL = /^(true|false)$/i;
const VERSION = /^\d{1,6}(\.\d{1,6})?$/;
const PROJECTION = /^(equirectangular|cylindrical|cubemap)$/;
const STEREO = /^(mono|left-right|top-bottom)$/;

const PANO: Record<string, RegExp> = {
  ProjectionType: PROJECTION, UsePanoramaViewer: BOOL,
  CroppedAreaImageWidthPixels: NUMBER, CroppedAreaImageHeightPixels: NUMBER,
  FullPanoWidthPixels: NUMBER, FullPanoHeightPixels: NUMBER,
  CroppedAreaLeftPixels: NUMBER, CroppedAreaTopPixels: NUMBER,
  // Not PoseHeadingDegrees: it is the compass direction at the place.
  PosePitchDegrees: NUMBER, PoseRollDegrees: NUMBER,
  InitialViewHeadingDegrees: NUMBER, InitialViewPitchDegrees: NUMBER, InitialViewRollDegrees: NUMBER,
  InitialHorizontalFOVDegrees: NUMBER,
};

/** Adobe / Android gain map description. */
const GAIN: Record<string, RegExp> = {
  Version: VERSION, BaseRenditionIsHDR: BOOL,
  GainMapMin: NUMBER, GainMapMax: NUMBER, Gamma: NUMBER, OffsetSDR: NUMBER, OffsetHDR: NUMBER,
  HDRCapacityMin: NUMBER, HDRCapacityMax: NUMBER,
};
const APPLE_GAIN: Record<string, RegExp> = { HDRGainMapVersion: VERSION, HDRGainMapHeadroom: NUMBER };

const NAMESPACES: Record<string, string> = {
  GPano: 'http://ns.google.com/photos/1.0/panorama/',
  hdrgm: 'http://ns.adobe.com/hdr-gain-map/1.0/',
  HDRGainMap: 'http://ns.apple.com/HDRGainMap/1.0/',
};

/** Values of one property: written as attribute, element, or list of up to three (one per colour). */
function readValues(xmp: string, name: string, allowed: RegExp): string[] {
  const at = new RegExp(`${name}(?:\\s{0,8}=\\s{0,8}["']([^"'<]{1,64})["']|\\s{0,8}>)`).exec(xmp);
  if (!at) return [];
  let values: string[];
  if (at[1] !== undefined) values = [at[1].trim()];
  else {
    const rest = xmp.slice(at.index + at[0].length, at.index + at[0].length + 1024);
    const body = rest.slice(0, Math.max(0, rest.indexOf(`</${name}`)));
    values = body.includes('<')
      ? [...body.matchAll(/<rdf:li>([^<]{1,64})<\/rdf:li>/g)].map((m) => m[1].trim())
      : [body.trim()];
  }
  return values.length <= 3 && values.every((x) => allowed.test(x)) ? values : [];
}

function describe(prefix: string, props: Record<string, RegExp>, xmp: string): { attributes: string; lists: string } {
  let attributes = '';
  let lists = '';
  for (const [key, allowed] of Object.entries(props)) {
    const name = `${prefix}:${key}`;
    const values = readValues(xmp, name, allowed);
    if (values.length === 1) attributes += ` ${name}="${values[0]}"`;
    else if (values.length > 1) {
      lists += `<${name}><rdf:Seq>${values.map((x) => `<rdf:li>${x}</rdf:li>`).join('')}</rdf:Seq></${name}>`;
    }
  }
  return { attributes, lists };
}

function wrap(description: string, inner = ''): string {
  return '<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
    + `<rdf:Description rdf:about=""${description}>${inner}</rdf:Description></rdf:RDF></x:xmpmeta>`;
}

/**
 * New XMP with the display values of `xmp`, or null when it has none.
 * `gainMapBytes`: for an HDR photo, the size of the gain map that follows it.
 */
export function displayXmp(xmp: string, gainMapBytes = 0): string | null {
  let attributes = '';
  let inner = '';
  const add = (prefix: string, props: Record<string, RegExp>) => {
    const found = describe(prefix, props, xmp);
    if (!found.attributes && !found.lists) return;
    attributes += ` xmlns:${prefix}="${NAMESPACES[prefix]}"${found.attributes}`;
    inner += found.lists;
  };
  if (readValues(xmp, 'GPano:ProjectionType', PROJECTION).length) add('GPano', PANO);
  add('HDRGainMap', APPLE_GAIN);
  if (gainMapBytes > 0) {
    const item = (rest: string) => `<rdf:li rdf:parseType="Resource"><Container:Item Item:Mime="image/jpeg" ${rest}/></rdf:li>`;
    attributes += ` xmlns:Container="http://ns.google.com/photos/1.0/container/"`
      + ` xmlns:Item="http://ns.google.com/photos/1.0/container/item/"`
      + ` xmlns:hdrgm="${NAMESPACES.hdrgm}" hdrgm:Version="1.0"`;
    inner += `<Container:Directory><rdf:Seq>${item('Item:Semantic="Primary"')}`
      + `${item(`Item:Semantic="GainMap" Item:Length="${gainMapBytes}"`)}</rdf:Seq></Container:Directory>`;
  } else if (isGainMapXmp(xmp)) {
    add('hdrgm', GAIN);
  }
  return attributes ? wrap(attributes, inner) : null;
}

/** True for the XMP of the gain map image itself (the main photo only has a version). */
export function isGainMapXmp(xmp: string): boolean {
  return readValues(xmp, 'hdrgm:GainMapMax', NUMBER).length > 0;
}

/** New XML for the 360-degree note of a video, or null when it is not one. */
export function sphericalXml(xml: string): string | null {
  const ns = 'GSpherical';
  const props: Record<string, RegExp> = {
    Spherical: BOOL, Stitched: BOOL, ProjectionType: PROJECTION, StereoMode: STEREO, ...PANO,
  };
  if (!readValues(xml, `${ns}:Spherical`, BOOL).length) return null;
  let body = `<${ns}:StitchingSoftware>-</${ns}:StitchingSoftware>`; // required by the format
  for (const [key, allowed] of Object.entries(props)) {
    const [value] = readValues(xml, `${ns}:${key}`, allowed);
    if (value) body += `<${ns}:${key}>${value}</${ns}:${key}>`;
  }
  return '<?xml version="1.0"?><rdf:SphericalVideo xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"'
    + ` xmlns:${ns}="http://ns.google.com/videos/1.0/spherical/">${body}</rdf:SphericalVideo>`;
}
