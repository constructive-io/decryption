/**
 * How a request is put into words for the person approving it. The broker
 * measures a command with the same function the prompt draws it with, so what
 * was checked is what is shown.
 */

/** The longest command, as displayed, that a prompt will show. A longer one is refused, never cut. */
export const MAX_PROMPT_COMMAND = 600;

/** The most secrets one prompt will list. */
export const MAX_PROMPT_SECRETS = 12;

// Characters that break a line or reorder the text around them: C0 and C1
// controls, DEL, the Unicode line and paragraph separators, and the
// bidirectional mark, embedding, override and isolate characters. Left as they are,
// a caller could draw its own "Command:" line or show a command backwards.
const UNSAFE = '\\u0000-\\u001f\\u007f-\\u009f\\u061c\\u200e\\u200f\\u2028\\u2029\\u202a-\\u202e\\u2066-\\u2069';
const hasUnsafe = new RegExp(`[${UNSAFE}]`);
const everyUnsafe = (): RegExp => new RegExp(`[${UNSAFE}]`, 'g');

const NAMED: Record<string, string> = { '\n': '\\n', '\t': '\\t', '\r': '\\r' };

const escapeChar = (ch: string): string =>
  NAMED[ch] ?? `\\u${ch.charCodeAt(0).toString(16).padStart(4, '0')}`;

/** Text with every line-breaking or reordering character shown as an escape. */
export const visible = (text: string): string => text.replace(everyUnsafe(), escapeChar);

/**
 * One argument, quoted the way a shell would need it. An argument holding a
 * line break or another unsafe character is written in the shell's `$'…'`
 * form, so it stays on one line and still means the same thing if pasted.
 */
export const shellQuote = (part: string): string => {
  if (/^[A-Za-z0-9_./:=@%+-]+$/.test(part)) return part;
  if (!hasUnsafe.test(part)) return `'${part.replace(/'/g, `'\\''`)}'`;
  return `$'${part.replace(/[\\']/g, '\\$&').replace(everyUnsafe(), escapeChar)}'`;
};

/** A whole command on one line, as a prompt shows it. */
export const displayCommand = (command: string[]): string => command.map(shellQuote).join(' ');
