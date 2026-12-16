import { describe, expect, it } from 'vitest';

import { freeVaultName } from '../src/main/backup';
import { parseTotpInput } from '../src/shared/otpauth';

describe('freeVaultName', () => {
  it('never lands on a vault that is already here', () => {
    expect(freeVaultName('work', ['personal'])).toBe('work');
    expect(freeVaultName('work', ['personal', 'work', 'work-2'])).toBe('work-3');
  });

  it('never becomes the personal vault, and cleans up a file name', () => {
    expect(freeVaultName('personal', ['personal'])).toBe('imported');
    expect(freeVaultName('vault', [])).toBe('imported');
    expect(freeVaultName('Acme Corp (1)', [])).toBe('acme-corp-1');
  });
});

describe('parseTotpInput', () => {
  it('takes the bare setup key as sites print it', () => {
    expect(parseTotpInput('jbsw y3dp ehpk 3pxp')).toEqual({
      secret: 'JBSWY3DPEHPK3PXP',
      period: 30,
      digits: 6,
    });
  });

  it('takes an otpauth link with its own period and digits', () => {
    const parsed = parseTotpInput('otpauth://totp/Acme:me?secret=JBSWY3DPEHPK3PXP&period=60&digits=8');
    expect(parsed).toMatchObject({ secret: 'JBSWY3DPEHPK3PXP', period: 60, digits: 8 });
  });

  it('refuses a password pasted by mistake', () => {
    expect(() => parseTotpInput('hunter2!')).toThrow(/not a one-time code key/);
  });
});
