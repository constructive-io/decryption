import { type ApprovalRequest, displayCommand, visible } from '@decryption/agent';

/**
 * The words of an approval prompt. Kept free of Electron so it can be tested:
 * what the person reads here is the whole basis of their decision.
 *
 * Everything a caller supplies is drawn on one line with its unsafe characters
 * written out, and the command is never cut: the broker refuses a command too
 * long to show in full before any prompt is made.
 */
export const describeApproval = (
  request: ApprovalRequest,
  shortenPath: (dir: string) => string = (dir) => dir
): { title: string; detail: string; what: string; caller: string } => {
  const count = request.secrets.length;
  const name = visible(request.client.name);
  const what = count === 1 ? `“${visible(request.secrets[0].itemTitle)}”` : `${count} secrets`;
  const lines = request.secrets.map(
    (secret) =>
      `  ${secret.env}  ←  ${visible(secret.itemTitle)} › ${visible(secret.field)}` +
      (secret.allowed ? '  (you already allow this one without asking)' : '')
  );
  return {
    what,
    caller: name,
    title: `${name} wants to use ${what}`,
    detail: [
      `Folder: ${visible(shortenPath(request.client.cwd))}`,
      `Command: ${displayCommand(request.command)}`,
      '',
      ...lines,
      '',
      'Decryption hands the values to the program that asked. The dcrypt command puts them into this command’s environment and nowhere else; Decryption cannot check what a program does with them, and a command that prints its environment shows them.',
      '',
      `The name “${name}” is what the caller says it is: Decryption cannot verify which program is asking.`,
      '“Allow for 1 hour” covers any command from this caller in this folder, until Decryption locks.',
    ].join('\n'),
  };
};

/** The words of the confirmation shown before an item is released without asking from then on. */
export const describeAllow = (itemTitle: string): { title: string; detail: string; what: string } => {
  const what = `“${visible(itemTitle)}”`;
  return {
    what,
    title: `Let agents use ${what} without asking?`,
    detail: [
      'Any program running as you on this computer will be able to read it whenever Decryption is unlocked and agent access is on. You will not be asked first.',
      '',
      'Each use is still listed under Agents › Activity, and you can change this back at any time.',
      '',
      'To keep approving each request, cancel and choose “Ask me”.',
    ].join('\n'),
  };
};
