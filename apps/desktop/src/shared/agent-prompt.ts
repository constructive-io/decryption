import type { ApprovalRequest } from '@decryption/agent';

/** Quote one argument the way a shell would need it, for display only. */
const shellQuote = (part: string): string =>
  /^[A-Za-z0-9_./:=@%+-]+$/.test(part) ? part : `'${part.replace(/'/g, `'\\''`)}'`;

const MAX_COMMAND = 400;

/**
 * The words of an approval prompt. Kept free of Electron so it can be tested:
 * what the person reads here is the whole basis of their decision.
 */
export const describeApproval = (
  request: ApprovalRequest,
  shortenPath: (dir: string) => string = (dir) => dir
): { title: string; detail: string; what: string } => {
  const count = request.secrets.length;
  const what = count === 1 ? `“${request.secrets[0].itemTitle}”` : `${count} secrets`;
  const full = request.command.map(shellQuote).join(' ');
  const hidden = Math.max(0, full.length - MAX_COMMAND);
  const command = hidden ? `${full.slice(0, MAX_COMMAND)}…` : full;
  const lines = request.secrets.map(
    (secret) => `  ${secret.env}  ←  ${secret.itemTitle} › ${secret.field}`
  );
  return {
    what,
    title: `${request.client.name} wants to use ${what}`,
    detail: [
      `Folder: ${shortenPath(request.client.cwd)}`,
      `Command: ${command}`,
      ...(hidden
        ? [`⚠ ${hidden} more characters of this command are not shown. If you cannot see all of it, deny.`]
        : []),
      '',
      ...lines,
      '',
      'The values go into this command’s environment only. A command that prints its environment can still show them.',
      '',
      `The name “${request.client.name}” is what the caller says it is: dcrypt cannot verify which program is asking.`,
      '“Allow for 1 hour” covers any command from this caller in this folder, until the vault locks.',
    ].join('\n'),
  };
};
