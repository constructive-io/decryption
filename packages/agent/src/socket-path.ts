import { appstash } from 'appstash';
import * as path from 'path';

/**
 * Where the agent socket lives: `~/.dcrypt/run/agent.sock`, in a directory only
 * this user can enter.
 */
export const defaultSocketPath = (): string => path.join(appstash('dcrypt').root, 'run', 'agent.sock');
