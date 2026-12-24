import { createMasker, MIN_MASKED_BYTES } from '../src';

const run = (secrets: Record<string, string>, chunks: string[]): string => {
  const masker = createMasker(secrets);
  const out = chunks.map((chunk) => masker.write(Buffer.from(chunk)));
  out.push(masker.end());
  return Buffer.concat(out).toString();
};

describe('createMasker', () => {
  const secrets = { GITHUB_TOKEN: 'ghp_s3cretValue', PGPASSWORD: 'hunter2-long' };

  it('hides a value wherever it appears, and says which one it was', () => {
    expect(run(secrets, ['token=ghp_s3cretValue&x=1\nagain ghp_s3cretValue hunter2-long\n'])).toBe(
      'token=[hidden:GITHUB_TOKEN]&x=1\nagain [hidden:GITHUB_TOKEN] [hidden:PGPASSWORD]\n'
    );
  });

  it('leaves other output exactly as it was, bytes that are not text included', () => {
    const masker = createMasker(secrets);
    const binary = Buffer.from([0x00, 0xff, 0xfe, 0x0a, 0xc3]);
    expect(Buffer.concat([masker.write(binary), masker.end()])).toEqual(binary);
    expect(run(secrets, ['nothing to hide here\n'])).toBe('nothing to hide here\n');
  });

  it('hides a value that arrives split across writes, wherever the split falls', () => {
    const text = 'Authorization: Bearer ghp_s3cretValue\n';
    for (let cut = 1; cut < text.length; cut++) {
      expect(run(secrets, [text.slice(0, cut), text.slice(cut)])).toBe('Authorization: Bearer [hidden:GITHUB_TOKEN]\n');
    }
    expect(run(secrets, [...text])).toBe('Authorization: Bearer [hidden:GITHUB_TOKEN]\n');
  });

  it('holds back only what could be the start of a value, and lets it go when it is not', () => {
    const masker = createMasker(secrets);
    expect(masker.write(Buffer.from('ready\n')).toString()).toBe('ready\n');
    expect(masker.write(Buffer.from('see ghp_s3')).toString()).toBe('see ');
    expect(masker.write(Buffer.from('xy\n')).toString()).toBe('ghp_s3xy\n');
    expect(masker.write(Buffer.from('ends with ghp_')).toString()).toBe('ends with ');
    expect(masker.end().toString()).toBe('ghp_');
  });

  it('hides the longer of two values that start alike', () => {
    expect(run({ SHORT: 'abcdef', LONG: 'abcdefghij' }, ['x abcdefghij y abcdef z'])).toBe(
      'x [hidden:LONG] y [hidden:SHORT] z'
    );
  });

  it('hides a value that holds another whole, wherever the output is cut', () => {
    const both = { PGPASSWORD: 'hunter2-long', DATABASE_URL: 'postgres://app:hunter2-long@db.internal/app' };
    const text = 'connecting to postgres://app:hunter2-long@db.internal/app as app\n';
    const whole = 'connecting to [hidden:DATABASE_URL] as app\n';
    expect(run(both, [text])).toBe(whole);
    for (let cut = 1; cut < text.length; cut++) {
      expect(run(both, [text.slice(0, cut), text.slice(cut)])).toBe(whole);
    }
    expect(run(both, [...text])).toBe(whole);
    // the shorter one alone is still hidden, also when it looked like the start of the longer
    expect(run(both, ['postgres://app:hunter2-long@db.int', 'ernal/other\n'])).toBe(
      'postgres://app:[hidden:PGPASSWORD]@db.internal/other\n'
    );
  });

  it('hides all of two values that overlap, and names both', () => {
    const pair = { FIRST: 'abcdef', SECOND: 'efghij' };
    const text = 'x abcdefghij y';
    expect(run(pair, [text])).toBe('x [hidden:FIRST][hidden:SECOND] y');
    for (let cut = 1; cut < text.length; cut++) {
      expect(run(pair, [text.slice(0, cut), text.slice(cut)])).toBe('x [hidden:FIRST][hidden:SECOND] y');
    }
  });

  it('names a value once when it runs into itself, twice when it is printed twice, and holds little back', () => {
    const masker = createMasker({ RUN: 'aaaaaa' });
    const out: Buffer[] = [];
    for (let i = 0; i < 2000; i++) {
      const safe = masker.write(Buffer.from('aaaaaaa'));
      out.push(safe);
    }
    // nothing piles up while the run goes on: all of it is already replaced
    expect(Buffer.concat(out).toString()).toBe('[hidden:RUN]');
    out.push(masker.write(Buffer.from(' end')), masker.end());
    expect(Buffer.concat(out).toString()).toBe('[hidden:RUN] end');

    expect(run({ T: 'abcdef' }, ['abcdefabcdef'])).toBe('[hidden:T][hidden:T]');
  });

  it('gives the same output however the output is cut, and never a byte of a value', () => {
    // a small alphabet makes values overlap, repeat and sit inside one another often
    let seed = 20261224;
    const random = (below: number): number => {
      seed = (seed * 1103515245 + 12345) % 2147483648;
      return seed % below;
    };
    const word = (length: number): string => Array.from({ length }, () => 'ab'[random(2)]).join('');
    for (let round = 0; round < 300; round++) {
      const values: Record<string, string> = {};
      for (let n = 0; n <= random(3); n++) values[`V${n}`] = word(MIN_MASKED_BYTES + random(5));
      const text = Array.from({ length: 4 + random(8) }, () =>
        random(3) === 0 ? word(1 + random(9)) : random(2) ? Object.values(values)[random(Object.keys(values).length)] : '-'
      ).join('');

      const whole = run(values, [text]);
      const pieces: string[] = [];
      for (let at = 0; at < text.length; ) {
        const size = 1 + random(7);
        pieces.push(text.slice(at, at + size));
        at += size;
      }
      expect(run(values, pieces)).toBe(whole);

      // what is left once the placeholders are taken out is exactly the bytes no value covers
      const covered = new Array<boolean>(text.length).fill(false);
      for (const value of Object.values(values)) {
        for (let at = text.indexOf(value); at !== -1; at = text.indexOf(value, at + 1)) {
          covered.fill(true, at, at + value.length);
        }
      }
      const shown = [...text].filter((_, index) => !covered[index]).join('');
      expect(whole.replace(/\[hidden:V\d\]/g, '')).toBe(shown);
      expect(whole.includes('[hidden:')).toBe(covered.includes(true));
    }
  });

  it('hides a value of several lines whole, and also when it is printed a line at a time', () => {
    const key = '-----BEGIN KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END KEY-----';
    expect(run({ KEY: key }, [`${key}\n`])).toBe('[hidden:KEY]\n');
    expect(run({ KEY: key }, ['[log] MIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n'])).toBe('[log] [hidden:KEY]\n');
  });

  it('catches a value stored with a line break at its end when it is printed without one', () => {
    expect(run({ T: 'ghp_s3cretValue\n' }, ['t=ghp_s3cretValue;'])).toBe('t=[hidden:T];');
  });

  it('works on bytes, so a value in another script is hidden when split inside a character', () => {
    const value = 'пароль-секрет';
    const bytes = Buffer.from(`pw=${value}!`);
    const masker = createMasker({ P: value });
    const out = [masker.write(bytes.subarray(0, 8)), masker.write(bytes.subarray(8)), masker.end()];
    expect(Buffer.concat(out).toString()).toBe('pw=[hidden:P]!');
  });

  it('leaves a value too short to hide alone, and names it', () => {
    const short = 'x'.repeat(MIN_MASKED_BYTES - 1);
    const masker = createMasker({ PIN: short, GITHUB_TOKEN: 'ghp_s3cretValue' });
    expect(masker.unmasked).toEqual(['PIN']);
    expect(Buffer.concat([masker.write(Buffer.from(`pin ${short} ghp_s3cretValue`)), masker.end()]).toString()).toBe(
      `pin ${short} [hidden:GITHUB_TOKEN]`
    );
  });

  it('passes everything through when there is nothing to hide', () => {
    expect(run({}, ['plain ', 'output'])).toBe('plain output');
  });
});
