import { appstash } from 'appstash';
import * as os from 'os';
import * as path from 'path';

/**
 * Where the agent socket lives: `~/.dcrypt/run/agent.sock`, in a directory only
 * this user can enter. On Windows, a named pipe scoped by user name.
 */
export const defaultSocketPath = (): string => {
  if (process.platform === 'win32') {
    return `\\\\.\\pipe\\dcrypt-agent-${os.userInfo().username}`;
  }
  return path.join(appstash('dcrypt').root, 'run', 'agent.sock');
};
