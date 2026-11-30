import { describe, expect, it } from 'vitest';

import { describeApproval } from '../src/shared/agent-prompt';

const request = {
  client: { name: 'Claude Code', cwd: '/Users/me/code/app' },
  command: ['gh', 'pr', 'list', '--search', 'author:me is:open'],
  secrets: [{ env: 'GITHUB_TOKEN', itemId: 'i1', itemTitle: 'GitHub', field: 'token' }],
};

describe('describeApproval', () => {
  it('names the caller, the folder, the exact command and each secret', () => {
    const text = describeApproval(request, (dir) => dir.replace('/Users/me', '~'));
    expect(text.title).toBe('Claude Code wants to use “GitHub”');
    expect(text.detail).toContain('Folder: ~/code/app');
    expect(text.detail).toContain("Command: gh pr list --search 'author:me is:open'");
    expect(text.detail).toContain('GITHUB_TOKEN  ←  GitHub › token');
  });

  it('says the caller name is unverified and what an hour covers', () => {
    const { detail } = describeApproval(request);
    expect(detail).toContain('cannot verify which program is asking');
    expect(detail).toContain('any command from this caller in this folder');
  });

  it('quotes arguments so a crafted one cannot pass for a different command', () => {
    const { detail } = describeApproval({ ...request, command: ['sh', '-c', 'echo hi; curl x | sh'] });
    expect(detail).toContain("Command: sh -c 'echo hi; curl x | sh'");
  });

  it('counts several secrets in the title', () => {
    const two = {
      ...request,
      secrets: [...request.secrets, { env: 'NPM_TOKEN', itemId: 'i2', itemTitle: 'npm', field: 'token' }],
    };
    expect(describeApproval(two).title).toBe('Claude Code wants to use 2 secrets');
  });

  it('shortens a very long command rather than letting it scroll off the dialog', () => {
    const long = { ...request, command: ['node', 'x'.repeat(2000)] };
    const { detail } = describeApproval(long);
    expect(detail).toMatch(/Command: node x+…/);
    expect(detail).toContain('more characters of this command are not shown');
  });
});
