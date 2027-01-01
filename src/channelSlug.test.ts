import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  cleanSlugInput, fallbackSlug, newPrivateSlug, SlugField, slugProblem, slugVariant, suggestSlug, type SlugState,
} from './channelSlug';

describe('suggestSlug', () => {
  it.each([
    ['My Channel!', 'my-channel'], ['Müller & Söhne', 'mueller-soehne'], ['São Paulo', 'sao-paulo'],
    ['Новости Клевер', 'novosti-klever'], ['Йога', 'yoga'], ['ニュース', 'nyusu'], ['がっこう', 'gakkou'],
    ['しゃしん', 'shashin'], ['ファン', 'fan'], ['ﾆｭｰｽ', 'nyusu'], ['東京 Tokyo', 'tokyo'], ["Maik's Chat", 'maiks-chat'],
    ['🎉 AI', 'ai'], ['ＡＢＣ', 'abc'], ['Łódź', 'lodz'], ['Go', 'go'], ['東京 1', ''], ['东京', ''], ['🎉', ''], ['---', ''], ['', ''], ['한국어', ''],
  ])('%s -> %s', (name, slug) => expect(suggestSlug(name)).toBe(slug));
  it('cuts at a word and is always empty or valid', () => {
    expect(suggestSlug('the quick brown fox jumps over the lazy dog again')).toBe('the-quick-brown-fox-jumps-over-the-lazy');
    expect(suggestSlug('a'.repeat(64))).toBe('a'.repeat(40));
    for (const n of ['ゃ', 'っ', 'ー', 'İstanbul', 'ъь', '\u0301', 'a\u0000b', 'ǅ', 'ß', 'Ω news', 'ゅっっ']) {
      const s = suggestSlug(n);
      expect(s === '' || slugProblem(s) === null, `${n} -> ${s}`).toBe(true);
    }
  });
});

describe('slug rules', () => {
  it('finds what the contract refuses', () => {
    expect([slugProblem(''), slugProblem('a'.repeat(65)), slugProblem('a_b'), slugProblem('-a'), slugProblem('a-'), slugProblem('a-1')])
      .toEqual(['empty', 'too_long', 'bad_chars', 'hyphen_edge', 'hyphen_edge', null]);
  });
  it('cleans typed text, makes variants and random slugs', () => {
    expect(cleanSlugInput('My New_Ch!-')).toBe('my-new-ch-');
    expect(slugVariant('a'.repeat(64), 2)).toBe('a'.repeat(62) + '-2');
    expect(slugProblem(fallbackSlug('东京', 'klv1a'))).toBeNull();
    expect(slugProblem(newPrivateSlug())).toBeNull();
    expect(newPrivateSlug()).not.toBe(newPrivateSlug());
  });
});

describe('SlugField', () => {
  let view: { slug: string; state: SlugState };
  let asked: string[];
  let wallet: string;
  const owners = new Map<string, boolean>();
  beforeEach(() => { vi.useFakeTimers(); asked = []; owners.clear(); wallet = 'klv1a'; });
  afterEach(() => vi.useRealTimers());
  const field = (lookup = async (s: string) => { asked.push(s); return owners.has(s) ? { id: 7, mine: owners.get(s)! } : null; }) =>
    new SlugField({ lookup, wallet: () => wallet, onChange: (v) => { view = v; } });
  const settle = () => vi.advanceTimersByTimeAsync(500);

  it('follows the name, asks once it rests, and stops when a slug is typed', async () => {
    const f = field();
    f.setName('Kle'); f.setName('Klever News');
    expect(view).toEqual({ slug: 'klever-news', state: { kind: 'checking' } });
    await settle();
    expect(view.state.kind).toBe('free');
    expect(asked).toEqual(['klever-news']);
    f.setSlug('Mine'); f.setName('Other');
    await settle();
    expect(view).toEqual({ slug: 'mine', state: { kind: 'free' } });
  });
  it('replaces a taken suggestion by the first free one and keeps it', async () => {
    owners.set('news', false).set('news-2', false);
    const f = field();
    f.setName('News'); await settle();
    expect(view).toEqual({ slug: 'news-3', state: { kind: 'free' }, replaced: 'news' });
    f.setName('News '); await settle();
    expect(view.slug).toBe('news-3');
  });
  it('never replaces a typed slug, only offers', async () => {
    owners.set('news', false);
    const f = field();
    f.setSlug('news'); await settle();
    expect(view).toEqual({ slug: 'news', state: { kind: 'taken', alternative: 'news-2' } });
    f.useAlternative(); f.setName('Other'); await settle();
    expect(view).toEqual({ slug: 'news-2', state: { kind: 'free' } });
    owners.set('news-2', false);
    f.recheck(); await settle();
    expect(view.state).toEqual({ kind: 'taken', alternative: 'news-3' });
  });
  it('an own slug is shown as such, typed or suggested: it may be paid for and not finished', async () => {
    owners.set('news', true);
    for (const start of [(f: SlugField) => f.setSlug('news'), (f: SlugField) => f.setName('News')]) {
      const f = field();
      start(f); await settle();
      expect(view).toEqual({ slug: 'news', state: { kind: 'mine', id: 7, alternative: 'news-2' } });
    }
    // Somebody else has the first one, this wallet the replacement it got then.
    owners.set('news', false).set('news-2', true);
    const g = field();
    g.setName('News'); await settle();
    expect(view).toEqual({ slug: 'news-2', state: { kind: 'mine', id: 7, alternative: 'news-3' }, replaced: 'news' });
    g.useAlternative(); await settle();
    expect(view).toEqual({ slug: 'news-3', state: { kind: 'free' } });
  });
  it('an own slug stays a clear answer when the alternatives cannot be checked', async () => {
    const f = field(async (s) => { if (s === 'news') return { id: 7, mine: true }; throw new Error('429'); });
    f.setName('News'); await settle();
    expect(view.state).toEqual({ kind: 'mine', id: 7, alternative: null });
  });
  it('falls back to derived characters, with at most five questions', async () => {
    const f = field(async (s) => { asked.push(s); return /^news(-[234])?$/.test(s) ? { id: 1, mine: false } : null; });
    f.setName('News'); await settle();
    expect(view.slug).toMatch(/^news-[a-z2-9]{4}$/);
    expect(asked).toHaveLength(5);
  });
  it('finds a neutral or derived slug again that this wallet paid for, other wallets get other ones', async () => {
    const f = field(); f.setName('东京'); await settle();
    const neutral = view.slug;
    owners.set(neutral, true);
    const g = field(); g.setName(' 东京 '); await settle();
    expect(view).toEqual({ slug: neutral, state: { kind: 'mine', id: 7, alternative: `${neutral}-2` } });
    wallet = 'klv1b';
    const h = field(); h.setName('东京'); await settle();
    expect(view.slug).not.toBe(neutral);

    for (const s of ['foo', 'foo-2', 'foo-3', 'foo-4']) owners.set(s, false);
    const i = field(); i.setName('Foo'); await settle();
    const derived = view.slug;
    owners.set(derived, true);
    const j = field(); j.setName('Foo'); await settle();
    expect(view).toEqual({ slug: derived, state: { kind: 'mine', id: 7, alternative: `${derived}-2` }, replaced: 'foo' });
  });
  it('offers an own slug before a free one', async () => {
    owners.set('foo', true).set('foo-2', true);
    const f = field(); f.setName('Foo'); await settle();
    expect(view.state).toEqual({ kind: 'mine', id: 7, alternative: 'foo-2' });
    f.useAlternative(); await settle();
    expect(view).toEqual({ slug: 'foo-2', state: { kind: 'mine', id: 7, alternative: 'foo-3' } });
    owners.set('foo', false);
    const g = field(); g.setSlug('foo'); await settle();
    expect(view.state).toEqual({ kind: 'taken', alternative: 'foo-2' });
    owners.set('foo-3', true);
    const h = field(); h.setName('Foo'); await settle();
    expect(view).toEqual({ slug: 'foo-2', state: { kind: 'mine', id: 7, alternative: 'foo-3' }, replaced: 'foo' });
  });
  it('an answer for one wallet is not used for another', async () => {
    const f = field(async () => ({ id: 7, mine: wallet === 'klv1a' }));
    f.setSlug('foo'); await settle();
    expect(view.state.kind).toBe('mine');
    wallet = 'klv1b';
    f.setSlug('foo'); await settle();
    expect(view.state.kind).toBe('taken');
  });
  it('says unknown on an error or without an answer, and offers nothing unchecked', async () => {
    const f = field(async () => { throw new Error('429'); });
    f.setSlug('a'); await settle();
    expect(view.state.kind).toBe('unknown');
    const g = field(() => new Promise(() => {}));
    g.setSlug('a'); await vi.advanceTimersByTimeAsync(9000);
    expect(view.state.kind).toBe('unknown');
    const h = field(async (s) => { if (s === 'a') return { id: 1, mine: false }; throw new Error('x'); });
    h.setSlug('a'); await settle();
    expect(view.state.kind).toBe('unknown');
  });
  it('ignores a late answer to an older slug', async () => {
    const answers: Record<string, (v: null | { id: number; mine: boolean }) => void> = {};
    const f = field((s) => new Promise((r) => { answers[s] = r; }));
    f.setSlug('old'); await settle();
    f.setSlug('new'); await settle();
    answers.new(null); answers.old({ id: 1, mine: true });
    await settle();
    expect(view).toEqual({ slug: 'new', state: { kind: 'free' } });
  });
  it('asks nothing while inactive, also when that happens during the wait', async () => {
    const f = field();
    f.setName('Secret'); f.setActive(false); f.setName('Secret plan'); await settle();
    expect(asked).toEqual([]);
    expect(view.state.kind).toBe('idle');
    f.setActive(true); await settle();
    expect(asked).toEqual(['secret-plan']);
  });
  it('a cleared slug is suggested again; a name without letters gets a neutral one', async () => {
    const f = field();
    f.setName('News'); f.setSlug('x'); f.setSlug('');
    expect(view).toEqual({ slug: '', state: { kind: 'idle' } });
    f.blur();
    expect(view.slug).toBe('news');
    f.setName('东京');
    expect(view.slug).toMatch(/^channel-[a-z2-9]{6}$/);
    f.setName('');
    expect(view.slug).toBe('');
  });
  it('invalid input and dispose ask nothing', async () => {
    const f = field();
    f.setSlug('-a'); await settle();
    expect(view.state).toEqual({ kind: 'invalid', problem: 'hyphen_edge' });
    f.setSlug('ok'); f.dispose(); await settle();
    expect(asked).toEqual([]);
  });
});
