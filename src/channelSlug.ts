/**
 * Channel slugs: rules, a suggestion made from the display name, and the live
 * check of the form that creates a channel. No UI framework and no network
 * access of its own, so every app behaves the same.
 *
 * A public slug is registered in the contract, is unique and never released.
 * A private channel's slug is not registered anywhere and means nothing to users:
 * apps hide it and use {@link newPrivateSlug}.
 */

import { sha256 } from '@noble/hashes/sha2.js';
import { utf8ToBytes } from '@noble/hashes/utils.js';

const MAX_SLUG = 64;
/** A suggestion is shorter than allowed: it is read, typed and gets a suffix. */
const MAX_SUGGESTION = 40;

export type SlugProblem = 'empty' | 'too_long' | 'bad_chars' | 'hyphen_edge';

/** What the contract and the node would refuse; `null` for a valid slug. */
export function slugProblem(slug: string): SlugProblem | null {
  if (!slug) return 'empty';
  if (slug.length > MAX_SLUG) return 'too_long';
  if (!/^[a-z0-9-]+$/.test(slug)) return 'bad_chars';
  return slug.startsWith('-') || slug.endsWith('-') ? 'hyphen_edge' : null;
}

/** What is left of typed text, while typing: a hyphen at the end may still be continued. */
export function cleanSlugInput(raw: string): string {
  return raw.toLowerCase().replace(/[\s_]+/g, '-').replace(/[^a-z0-9-]/g, '').slice(0, MAX_SLUG);
}

const LETTERS: Record<string, string> = {
  ä: 'ae', ö: 'oe', ü: 'ue', ß: 'ss', æ: 'ae', ø: 'o', å: 'a', œ: 'oe', ł: 'l', đ: 'd', ð: 'd', þ: 'th', ı: 'i',
  а: 'a', б: 'b', в: 'v', г: 'g', д: 'd', е: 'e', ё: 'e', ж: 'zh', з: 'z', и: 'i', й: 'y', к: 'k', л: 'l', м: 'm',
  н: 'n', о: 'o', п: 'p', р: 'r', с: 's', т: 't', у: 'u', ф: 'f', х: 'kh', ц: 'ts', ч: 'ch', ш: 'sh', щ: 'shch',
  ъ: '', ы: 'y', ь: '', э: 'e', ю: 'yu', я: 'ya', є: 'ye', і: 'i', ї: 'yi', ґ: 'g', ў: 'u',
};

/** Hiragana; katakana is moved here by its code. Small ya/yu/yo are handled apart. */
const KANA: Record<string, string> = Object.fromEntries((
  'あa いi うu えe おo かka きki くku けke こko がga ぎgi ぐgu げge ごgo さsa しshi すsu せse そso ざza じji ずzu ぜze ぞzo '
  + 'たta ちchi つtsu てte とto だda ぢji づzu でde どdo なna にni ぬnu ねne のno はha ひhi ふfu へhe ほho ばba びbi ぶbu べbe ぼbo '
  + 'ぱpa ぴpi ぷpu ぺpe ぽpo まma みmi むmu めme もmo やya ゆyu よyo らra りri るru れre ろro わwa をo んn ゔvu '
  + 'ぁa ぃi ぅu ぇe ぉo'
).split(' ').map((x) => [x[0], x.slice(1)]));
const SMALL_Y: Record<string, string> = { ゃ: 'a', ゅ: 'u', ょ: 'o' };

function kanaToLatin(text: string): string {
  const s = text.replace(/[\u30a1-\u30f4]/g, (c) => String.fromCharCode(c.charCodeAt(0) - 0x60));
  let out = '';
  let double = false;
  for (let i = 0; i < s.length; i++) {
    if (s[i] === 'っ') { double = true; continue; }
    if (s[i] === 'ー') continue; // a long vowel
    let latin = KANA[s[i]];
    if (latin === undefined) { out += SMALL_Y[s[i]] ? `y${SMALL_Y[s[i]]}` : s[i]; double = false; continue; }
    const small = SMALL_Y[s[i + 1]];
    if (small && latin.length > 1 && latin.endsWith('i')) {
      // ki + ya = kya, but shi + ya = sha
      latin = /^(sh|ch|j)i$/.test(latin) ? latin.slice(0, -1) + small : `${latin.slice(0, -1)}y${small}`;
      i++;
    } else if (/[ぁぃぇぉ]/.test(s[i + 1] ?? '') && /^(fu|vu|tsu|te|de|shi|chi|ji)$/.test(latin)) {
      // fu + a = fa, as in loan words
      latin = latin.slice(0, -1) + KANA[s[i + 1]];
      i++;
    }
    out += double && /^[a-z]/.test(latin) ? (latin.startsWith('ch') ? 't' : latin[0]) + latin : latin;
    double = false;
  }
  return out;
}

/**
 * A slug made from a display name; '' when the name gives nothing usable, e.g. for
 * Chinese characters, whose reading cannot be known (see {@link fallbackSlug}).
 */
export function suggestSlug(displayName: string): string {
  // Composed first: `й` and `が` are single letters with their own spelling.
  const known = kanaToLatin(displayName.normalize('NFKC').toLowerCase())
    .replace(/[^\x00-\x7f]/g, (c) => LETTERS[c] ?? c)
    .normalize('NFKD').replace(/[\u0300-\u036f]/g, '');
  const slug = cut(known.replace(/['’`]/g, '').replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, ''), MAX_SUGGESTION);
  // "東京 1" must not become "1"; a dropped emoji does not matter.
  const lostLetters = /[\u00c0-\u1fff\u2c00-\ud7ff]/.test(known);
  return lostLetters && slug.length < 3 ? '' : slug;
}

/** At most `max` characters, at a hyphen if that keeps more than half. */
function cut(slug: string, max: number): string {
  if (slug.length <= max) return slug;
  const hyphen = slug[max] === '-' ? max : slug.lastIndexOf('-', max - 1);
  return slug.slice(0, hyphen > max / 2 ? hyphen : max).replace(/-+$/, '');
}

function toChars(bytes: Uint8Array): string {
  const chars = 'abcdefghijkmnpqrstuvwxyz23456789'; // 32, without l/1/o/0
  return Array.from(bytes, (b) => chars[b % 32]).join('');
}

/**
 * Characters that look random but are always the same for a wallet and a text. With
 * random ones a slug that was paid for could not be found again after an interruption.
 */
const derivedChars = (n: number, wallet: string, text: string): string =>
  toChars(sha256(utf8ToBytes(`ogmara-slug\n${wallet}\n${text}`)).subarray(0, n));

/** A neutral suggestion for a name that gives no slug; always the same for a wallet and a name. */
export const fallbackSlug = (displayName: string, wallet: string): string =>
  `channel-${derivedChars(6, wallet, displayName.normalize('NFKC').toLowerCase().trim().replace(/\s+/g, ' '))}`;

/** The internal slug of a private channel. It says nothing about the channel. */
export const newPrivateSlug = (): string => `private-${toChars(crypto.getRandomValues(new Uint8Array(8)))}`;

/** `base-2`, never longer than a slug may be. */
export function slugVariant(base: string, suffix: number | string): string {
  const end = `-${suffix}`;
  return base.slice(0, MAX_SLUG - end.length).replace(/-+$/, '') + end;
}

/** Who holds a slug; `null` = nobody. Must throw when there is no clear answer. */
export type SlugLookup = (slug: string) => Promise<{ id: number; mine: boolean } | null>;

export type SlugState =
  | { kind: 'idle' }
  | { kind: 'invalid'; problem: SlugProblem }
  | { kind: 'checking' }
  | { kind: 'free' }
  /**
   * `alternative` is free or this wallet's own (shown as `mine` once taken), or `null`
   * when none was found.
   */
  | { kind: 'taken'; alternative: string | null }
  /** Registered by this wallet before, perhaps without finishing the channel. `alternative` as above. */
  | { kind: 'mine'; id: number; alternative: string | null }
  /** Could not be checked. */
  | { kind: 'unknown' };

export interface SlugView {
  slug: string;
  state: SlugState;
  /** The taken suggestion that `slug` replaced, to tell the user why it differs from the name. */
  replaced?: string;
}

export interface SlugFieldOptions {
  lookup: SlugLookup;
  /** The wallet that registers the channel, '' when there is none. */
  wallet: () => string;
  onChange: (view: SlugView) => void;
  debounceMs?: number;
  timeoutMs?: number;
}

const REMEMBER_MS = 30_000;

/**
 * The slug field of the "create channel" form.
 *
 * It follows the display name until the user types a slug. A suggested slug that is
 * taken is replaced by a free one; a typed slug never changes by itself, the user gets
 * the free one offered ({@link useAlternative}). A slug this wallet registered before is
 * always shown or offered before a free one, or a paid but unfinished channel would be
 * paid for twice. Nothing is asked while the field is inactive (private channels), so a
 * private name never leaves the device.
 */
export class SlugField {
  private name = '';
  private slug = '';
  private typed = false;
  private active = true;
  private state: SlugState = { kind: 'idle' };
  /** The suggestion the current slug came from. */
  private base = '';
  private replaced?: string;
  /** Counts checks: an answer to an older one is ignored. */
  private run = 0;
  private timer?: ReturnType<typeof setTimeout>;
  private readonly known = new Map<string, { at: number; owner: { id: number; mine: boolean } | null }>();

  constructor(private readonly options: SlugFieldOptions) {}

  setName(name: string): void {
    this.name = name;
    if (!this.typed) this.suggest();
  }

  /** The user edited the slug. Cleared, it follows the name again from its next change or {@link blur} on. */
  setSlug(raw: string): void {
    this.slug = cleanSlugInput(raw);
    this.typed = this.slug !== '';
    this.base = '';
    this.replaced = undefined;
    this.check();
  }

  /** The user left the slug field. */
  blur(): void {
    if (!this.slug) this.suggest();
  }

  /** `false` for a private channel: nothing is asked then. */
  setActive(active: boolean): void {
    if (active === this.active) return;
    this.active = active;
    this.check();
  }

  /** Take the slug offered for a taken or an own one. */
  useAlternative(): void {
    if ((this.state.kind !== 'taken' && this.state.kind !== 'mine') || !this.state.alternative) return;
    this.slug = this.state.alternative;
    this.typed = true;
    this.replaced = undefined;
    this.check();
  }

  /** Ask again, e.g. after the registration was refused. */
  recheck(): void {
    this.known.clear();
    this.check();
  }

  dispose(): void {
    this.run++;
    clearTimeout(this.timer);
  }

  private suggest(): void {
    const made = suggestSlug(this.name);
    const base = made || (this.name.trim() ? fallbackSlug(this.name, this.options.wallet()) : '');
    // The same suggestion again: a replacement already found for it stays.
    if (base && base === this.base) return;
    this.base = base;
    this.slug = base;
    this.replaced = undefined;
    this.check();
  }

  private show(state: SlugState): void {
    this.state = state;
    this.options.onChange({ slug: this.slug, state, ...(this.replaced ? { replaced: this.replaced } : {}) });
  }

  private check(): void {
    const run = ++this.run;
    clearTimeout(this.timer);
    if (!this.active || !this.slug) return this.show({ kind: 'idle' });
    const problem = slugProblem(this.slug);
    if (problem) return this.show({ kind: 'invalid', problem });
    this.show({ kind: 'checking' });
    this.timer = setTimeout(() => {
      const asked = this.slug;
      void this.ask(asked).catch(() => ({ slug: asked, state: { kind: 'unknown' } as SlugState })).then(({ slug, state }) => {
        if (run !== this.run) return;
        if (slug !== asked) this.replaced ??= asked;
        this.slug = slug;
        this.show(state);
      });
    }, this.options.debounceMs ?? 400);
  }

  /** What to show for `slug`; for a suggestion the slug can be another one. */
  private async ask(slug: string): Promise<{ slug: string; state: SlugState }> {
    const owner = await this.owner(slug);
    if (!owner) return { slug, state: { kind: 'free' } };
    // `name-2` is followed by `name-3`, not by `name-2-2`.
    const counted = /^(.+)-([2-9])$/.exec(slug);
    const base = counted ? counted[1] : slug;
    const first = counted ? Number(counted[2]) + 1 : 2;
    const tries = [0, 1, 2].map((i) => slugVariant(base, first + i));
    // An own slug is a clear answer, also when the others cannot be checked.
    const search = this.alternative(base, tries);
    if (owner.mine) {
      return { slug, state: { kind: 'mine', id: owner.id, alternative: (await search.catch(() => null))?.slug ?? null } };
    }
    const next = await search;
    if (!next || this.typed) return { slug, state: { kind: 'taken', alternative: next?.slug ?? null } };
    // Once more for an own one, which ends in the branch above.
    return next.mine ? this.ask(next.slug) : { slug: next.slug, state: { kind: 'free' } };
  }

  /** The first slug that is free or this wallet's own: an own one may be paid for and not finished yet. */
  private async alternative(base: string, tries: string[]): Promise<{ slug: string; mine: boolean } | null> {
    const owners = await Promise.all(tries.map((s) => this.owner(s)));
    const at = owners.findIndex((o) => !o || o.mine);
    if (at >= 0) return { slug: tries[at], mine: !!owners[at] };
    const last = slugVariant(base, derivedChars(4, this.options.wallet(), base));
    const owner = await this.owner(last);
    return !owner || owner.mine ? { slug: last, mine: !!owner } : null;
  }

  private async owner(slug: string): Promise<{ id: number; mine: boolean } | null> {
    const key = `${this.options.wallet()} ${slug}`; // "mine" depends on the wallet
    const hit = this.known.get(key);
    if (hit && Date.now() - hit.at < REMEMBER_MS) return hit.owner;
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const owner = await Promise.race([
        this.options.lookup(slug),
        new Promise<never>((_, reject) => {
          timer = setTimeout(() => reject(new Error('no answer')), this.options.timeoutMs ?? 8000);
        }),
      ]);
      this.known.set(key, { at: Date.now(), owner });
      return owner;
    } finally {
      clearTimeout(timer);
    }
  }
}
