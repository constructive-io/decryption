// @vitest-environment jsdom

import { act, createElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { AccountsScreen } from '../src/renderer/src/screens/AccountsScreen';
import { UnlockScreen } from '../src/renderer/src/screens/UnlockScreen';

const api = vi.hoisted(() => ({
  vault: { status: vi.fn(), unlock: vi.fn() },
  unlockKey: { status: vi.fn() },
  accounts: {
    list: vi.fn(),
    keys: vi.fn(),
    principals: vi.fn(),
    createKey: vi.fn(),
    signUp: vi.fn()
  },
  totp: { list: vi.fn() }
}));

vi.mock('../src/renderer/src/lib/ipc', () => ({ dcrypt: api }));

const button = (label: string) =>
  Array.from(document.querySelectorAll('button')).find((item) => item.textContent?.trim() === label)!;

const input = (id: string) => document.querySelector<HTMLInputElement>(`#${id}`)!;

const type = async (element: HTMLInputElement, value: string) => {
  await act(async () => {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(element, value);
    element.dispatchEvent(new Event('input', { bubbles: true }));
  });
};

const click = async (label: string) => {
  await act(async () => button(label).click());
};

let root: Root;
beforeEach(() => {
  vi.resetAllMocks();
  vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
  vi.stubGlobal('matchMedia', vi.fn(() => ({
    matches: true,
    addListener: vi.fn(),
    removeListener: vi.fn(),
    addEventListener: vi.fn(),
    removeEventListener: vi.fn()
  })));
  root = createRoot(document.body.appendChild(document.createElement('div')));
});

afterEach(async () => {
  await act(async () => root.unmount());
  document.body.replaceChildren();
  vi.unstubAllGlobals();
});

describe('vault password entry', () => {
  it('focuses the first-run strength field without changing password or confirmation rules', async () => {
    api.vault.status.mockResolvedValue({ exists: false });
    api.vault.unlock.mockResolvedValue(undefined);
    const onUnlocked = vi.fn();
    await act(async () => root.render(createElement(UnlockScreen, { onUnlocked })));

    expect(document.querySelector('[role="meter"]')).not.toBeNull();
    expect(document.activeElement).toBe(input('master'));
    expect(button('Create vault').disabled).toBe(true);

    await type(input('master'), 'short');
    await click('Create vault');
    expect(document.body.textContent).toContain('Choose a master password of at least 8 characters.');

    await type(input('master'), 'abcdefgh');
    await click('Create vault');
    expect(document.body.textContent).toContain('The passwords do not match.');
    expect(api.vault.unlock).not.toHaveBeenCalled();

    await type(input('confirm'), 'abcdefgh');
    await click('Create vault');
    expect(api.vault.unlock).toHaveBeenCalledWith('abcdefgh');
    expect(onUnlocked).toHaveBeenCalledOnce();
  });

  it('keeps a plain password input when unlocking an existing vault', async () => {
    api.vault.status.mockResolvedValue({ exists: true });
    api.unlockKey.status.mockResolvedValue({ enrolled: false });
    await act(async () => root.render(createElement(UnlockScreen, { onUnlocked: vi.fn() })));

    expect(input('master').type).toBe('password');
    expect(input('confirm')).toBeNull();
    expect(document.querySelector('[role="meter"]')).toBeNull();
  });
});

describe('Constructive connections', () => {
  beforeEach(() => {
    api.accounts.list.mockResolvedValue([]);
    api.accounts.keys.mockResolvedValue([]);
    api.accounts.principals.mockResolvedValue([]);
    api.totp.list.mockResolvedValue([]);
  });

  it('shows strength only on sign-up and leaves password acceptance to the endpoint', async () => {
    api.accounts.signUp.mockResolvedValue({ email: 'account@example.test' });
    await act(async () => root.render(createElement(AccountsScreen)));

    await click('Sign in');
    expect(input('account-password').type).toBe('password');
    expect(document.querySelector('[role="meter"]')).toBeNull();
    await click('Cancel');

    await click('Sign up');
    expect(document.querySelector('[role="meter"]')).not.toBeNull();
    expect(button('Create account').disabled).toBe(true);
    await type(input('account-endpoint'), 'https://example.test/graphql');
    await type(input('account-email'), 'account@example.test');
    await type(input('account-password'), 'abcdefgh');
    await click('Create account');

    expect(api.accounts.signUp).toHaveBeenCalledWith({
      endpoint: 'https://example.test/graphql',
      email: 'account@example.test',
      password: 'abcdefgh'
    });
  });

  it('focuses the authenticator input, submits a pasted code, and allows a manual retry', async () => {
    api.accounts.list.mockResolvedValue([{
      itemId: 'account-1', email: 'account@example.test', endpoint: 'https://example.test/graphql',
      signedIn: true
    }]);
    api.accounts.createKey
      .mockRejectedValueOnce(new Error('STEP_UP_REQUIRED_MFA'))
      .mockRejectedValueOnce(new Error('Code verification failed'))
      .mockResolvedValueOnce({ name: 'CI key' });
    await act(async () => root.render(createElement(AccountsScreen)));

    await click('New API key');
    await type(input('key-name'), 'CI key');
    await click('Create key');
    const otp = document.querySelector<HTMLInputElement>('input[autocomplete="one-time-code"]')!;
    expect(otp.getAttribute('aria-label')).toBe('One-time code');
    expect(document.body.textContent).toContain('Enter the 6-digit code from your authenticator app.');
    await vi.waitFor(() => expect(document.activeElement).toBe(otp));
    expect(button('Confirm and continue').disabled).toBe(true);

    const paste = new Event('paste', { bubbles: true, cancelable: true });
    Object.defineProperty(paste, 'clipboardData', { value: { getData: () => '123-456' } });
    await act(async () => otp.dispatchEvent(paste));

    expect(api.accounts.createKey).toHaveBeenNthCalledWith(
      2, 'account-1', expect.objectContaining({ name: 'CI key' }), { totpCode: '123456' }
    );
    await click('Confirm and continue');
    expect(api.accounts.createKey).toHaveBeenNthCalledWith(
      3, 'account-1', expect.objectContaining({ name: 'CI key' }), { totpCode: '123456' }
    );
    await vi.waitFor(() => expect(button('Confirm and continue')).toBeUndefined());
  });
});
