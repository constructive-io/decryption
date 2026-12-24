import { AgentProtocolError, parseRequest, parseSecretSpec } from '../src';

const env = (overrides: Record<string, unknown> = {}) =>
  JSON.stringify({
    v: 1,
    op: 'env',
    client: { name: 'Claude Code', cwd: '/work/app' },
    command: ['gh', 'pr', 'list'],
    secrets: [{ env: 'GITHUB_TOKEN', item: 'GitHub' }],
    ...overrides,
  });

describe('parseRequest', () => {
  it('accepts a status request', () => {
    expect(parseRequest('{"v":1,"op":"status"}')).toEqual({ v: 1, op: 'status' });
  });

  it('accepts a list request', () => {
    expect(parseRequest('{"v":1,"op":"list"}')).toEqual({ v: 1, op: 'list' });
  });

  it('accepts a well-formed env request', () => {
    expect(parseRequest(env())).toMatchObject({
      op: 'env',
      client: { name: 'Claude Code', cwd: '/work/app' },
      secrets: [{ env: 'GITHUB_TOKEN', item: 'GitHub' }],
    });
  });

  it.each([
    ['not JSON', 'nope'],
    ['a newer protocol', JSON.stringify({ v: 2, op: 'status' })],
    ['an unknown op', JSON.stringify({ v: 1, op: 'dump' })],
    ['no secrets', env({ secrets: [] })],
    ['no command', env({ command: [] })],
    ['a bad env name', env({ secrets: [{ env: '1BAD', item: 'x' }] })],
    ['an env name twice', env({ secrets: [{ env: 'A', item: 'x' }, { env: 'A', item: 'y' }] })],
    ['control characters that could redraw the prompt', env({ client: { name: 'ok\u001b[2J', cwd: '/' } })],
    ['a non-string command part', env({ command: ['gh', 3] })],
    ['a line break in the caller name', env({ client: { name: 'ok\nFolder: ~/safe', cwd: '/' } })],
    ['a line break in the folder', env({ client: { name: 'ok', cwd: '/work\nCommand: ls' } })],
    ['a tab in an item name', env({ secrets: [{ env: 'A', item: 'Git\tHub' }] })],
    ['a line break in a field name', env({ secrets: [{ env: 'A', item: 'x', field: 'to\nken' }] })],
  ])('rejects %s', (_label, raw) => {
    expect(() => parseRequest(raw)).toThrow(AgentProtocolError);
  });

  it('lets a command carry a script with line breaks and tabs, but no other control character', () => {
    const script = 'set -e\n\tmake deploy';
    expect(parseRequest(env({ command: ['sh', '-c', script] }))).toMatchObject({ command: ['sh', '-c', script] });
    expect(() => parseRequest(env({ command: ['sh', '-c', 'echo \u001b[2J'] }))).toThrow(AgentProtocolError);
  });
});

describe('parseSecretSpec', () => {
  it('reads ENV=item', () => {
    expect(parseSecretSpec('GITHUB_TOKEN=GitHub')).toEqual({ env: 'GITHUB_TOKEN', item: 'GitHub' });
  });

  it('reads ENV=item#field, splitting at the last #', () => {
    expect(parseSecretSpec('T=Team #2#token')).toEqual({ env: 'T', item: 'Team #2', field: 'token' });
  });

  it.each(['GitHub', '=GitHub', 'T=', 'T=GitHub#'])('rejects %s', (spec) => {
    expect(() => parseSecretSpec(spec)).toThrow(AgentProtocolError);
  });
});
