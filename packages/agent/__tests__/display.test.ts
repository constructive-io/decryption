import { displayCommand, shellQuote, visible } from '../src';

describe('visible', () => {
  it('leaves ordinary text alone, accents and emoji included', () => {
    expect(visible('Staging DB — façade 🚀')).toBe('Staging DB — façade 🚀');
  });

  it('shows line breaks, tabs and other control characters as escapes', () => {
    expect(visible('one\ntwo\tthree\r')).toBe('one\\ntwo\\tthree\\r');
    expect(visible('bell\u0007')).toBe('bell\\u0007');
    expect(visible('next\u0085line \u2028sep \u2029para')).toBe('next\\u0085line \\u2028sep \\u2029para');
  });

  it('shows the characters that reorder text', () => {
    // right-to-left override: without this the words after it would be drawn backwards
    expect(visible('safe \u202egnp.exe')).toBe('safe \\u202egnp.exe');
    expect(visible('\u2066isolated\u2069')).toBe('\\u2066isolated\\u2069');
    expect(visible('a\u200fb\u200ec\u061cd')).toBe('a\\u200fb\\u200ec\\u061cd');
  });
});

describe('shellQuote', () => {
  it('leaves a plain word bare and single-quotes anything else', () => {
    expect(shellQuote('--search')).toBe('--search');
    expect(shellQuote('author:me is:open')).toBe("'author:me is:open'");
    expect(shellQuote("it's")).toBe("'it'\\''s'");
    expect(shellQuote('')).toBe("''");
  });

  it('keeps an argument with a line break on one line, in a form the shell reads back the same', () => {
    expect(shellQuote('echo hi\nrm -rf ~')).toBe("$'echo hi\\nrm -rf ~'");
    expect(shellQuote("a'b\\c\td")).toBe("$'a\\'b\\\\c\\td'");
  });
});

describe('displayCommand', () => {
  it('never spans more than one line, whatever the arguments hold', () => {
    const shown = displayCommand(['sh', '-c', 'true\nCommand: ls', 'x\u2028y', '\u202eevil']);
    expect(shown).toBe("sh -c $'true\\nCommand: ls' $'x\\u2028y' $'\\u202eevil'");
    expect(shown).not.toMatch(/[\n\r\u2028\u2029\u202e]/);
  });
});
