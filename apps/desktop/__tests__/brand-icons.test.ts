import { readIconSvg } from '@constructive-io/integration-icons';
import { describe, expect, it } from 'vitest';

import { lookupBrandIcon } from '../src/main/brand-icons';

describe('lookupBrandIcon', () => {
  it('matches plain and decorated service names', () => {
    expect(lookupBrandIcon('GitHub')?.slug).toBe('github');
    expect(lookupBrandIcon('github.com')?.slug).toBe('github');
    expect(lookupBrandIcon('GitHub (alice@example.com)')?.slug).toBe('github');
    expect(lookupBrandIcon('Coinbase')?.slug).toBe('coinbase');
  });

  it('prefers the packaged GitHub logo and uses its lightened mono artwork in dark mode', () => {
    const icon = lookupBrandIcon('GitHub');
    expect(icon?.kind).toBe('logo');
    if (icon?.kind !== 'logo') throw new Error('expected a logo');
    expect(icon.light).toMatch(/^<svg/);
    expect(icon.dark).toMatch(/^<svg/);
    expect(icon.light).toBe(readIconSvg('github', 'color'));
    expect(icon.dark).toContain('#ffffff');
    expect(icon.dark).not.toContain('currentColor');
    expect(icon.dark).not.toBe(icon.light);
  });

  it('replaces a legacy glyph and resolves verified aliases and new integration slugs', () => {
    for (const [title, slug] of [
      ['Namecheap', 'namecheap'],
      ['Google Drive', 'google-drive'],
      ['Drive', 'google-drive'],
      ['Cloudflare R2', 'cloudflare-r2'],
    ]) {
      const color = readIconSvg(slug, 'color');
      expect(lookupBrandIcon(title)).toMatchObject({ kind: 'logo', slug, light: color, dark: color });
    }
  });

  it.each([
    ['Customer.io', 'customer-io'],
    ['https://www.customer.io/login', 'customer-io'],
    ['CloudFront', 'amazon-cloudfront'],
    ['Tomorrow.io', 'tomorrow-io'],
  ])('resolves %s by its integration display name', (title, slug) => {
    expect(lookupBrandIcon(title)).toMatchObject({
      kind: 'logo',
      slug,
      light: readIconSvg(slug, 'color'),
    });
  });

  it('preserves legacy logos when a service is missing or a name is ambiguous', () => {
    expect(lookupBrandIcon('Coinbase')).toMatchObject({ kind: 'logo', slug: 'coinbase' });
    expect(lookupBrandIcon('Proton Mail')).toMatchObject({ kind: 'logo', slug: 'protonmail' });
    expect(lookupBrandIcon('Apollo.io')).toMatchObject({ kind: 'logo', slug: 'apollo-io' });
    expect(lookupBrandIcon('Kit')).toMatchObject({ kind: 'glyph', slug: 'kit' });
  });

  it('falls back to a simple-icons glyph when neither logo catalog has the brand', () => {
    const icon = lookupBrandIcon('Bank of America');
    expect(icon?.kind).toBe('glyph');
    if (icon?.kind !== 'glyph') throw new Error('expected a glyph');
    expect(icon.hex).toMatch(/^#[0-9A-Fa-f]{6}$/);
    expect(icon.path.length).toBeGreaterThan(0);
  });

  it('returns null for services it does not know', () => {
    expect(lookupBrandIcon('Totally Made Up Bank')).toBeNull();
    expect(lookupBrandIcon('')).toBeNull();
  });
});
