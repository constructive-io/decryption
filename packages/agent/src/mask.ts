/**
 * Hides secret values in a command's output as it streams past.
 *
 * This is for the output an agent captures: an error message that echoes a
 * token, `set -x`, a verbose HTTP client. It catches a value written as it
 * is. It does not stop a command that sets out to disclose one, which can
 * encode it first; what the command is allowed to do is decided at approval.
 */

/** A value shorter than this is left alone: hiding it would blank ordinary words. */
export const MIN_MASKED_BYTES = 6;

export interface Masker {
  /** Feed output in; get back what is safe to show so far. */
  write(chunk: Buffer): Buffer;
  /** No more output: get back whatever was being held. */
  end(): Buffer;
  /** Names whose values are too short to hide. */
  readonly unmasked: string[];
}

interface Needle {
  bytes: Buffer;
  label: Buffer;
}

interface Match {
  start: number;
  end: number;
  label: Buffer;
}

const EMPTY = Buffer.alloc(0);

/**
 * `secrets` maps a name (shown in the placeholder) to its value. A value of
 * several lines is hidden whole and line by line, so it is still caught when a
 * program prints it a line at a time.
 *
 * Every byte of every place a value occurs is hidden, however the output is
 * cut into chunks and whether or not two values overlap or one holds another:
 * the output is the same as if it had all arrived at once. At most one value's
 * length of output is ever held back.
 */
export const createMasker = (secrets: Record<string, string>): Masker => {
  const needles: Needle[] = [];
  const unmasked: string[] = [];
  for (const [name, value] of Object.entries(secrets)) {
    const label = Buffer.from(`[hidden:${name}]`);
    const parts = [...new Set([value, ...value.split(/\r?\n/)])]
      .map((part) => Buffer.from(part))
      .filter((bytes) => bytes.length >= MIN_MASKED_BYTES);
    if (parts.length === 0) unmasked.push(name);
    for (const bytes of parts) needles.push({ bytes, label });
  }
  const longest = Math.max(0, ...needles.map((needle) => needle.bytes.length));

  /** Output not passed on yet: it may be the start of a value. */
  let held: Buffer = EMPTY;
  /** How many bytes at the start of `held` belong to a value already replaced. */
  let hidden = 0;
  /** The placeholder written last, so a value that runs into itself is named once. */
  let last: Buffer | null = null;

  /** Every place a value occurs, overlapping ones included: earliest first, and the longest of those that start together. */
  const occurrences = (input: Buffer): Match[] => {
    const matches: Match[] = [];
    for (const { bytes, label } of needles) {
      for (let at = input.indexOf(bytes); at !== -1; at = input.indexOf(bytes, at + 1)) {
        matches.push({ start: at, end: at + bytes.length, label });
      }
    }
    return matches.sort((a, b) => a.start - b.start || b.end - a.end);
  };

  /**
   * Where the input stops being decided: the first place from which it runs to
   * its end as the start of a value. The next chunk may finish that value, so
   * nothing from there on can be passed on, or replaced, yet.
   */
  const undecidedFrom = (input: Buffer): number => {
    for (let start = Math.max(0, input.length - (longest - 1)); start < input.length; start++) {
      const length = input.length - start;
      for (const { bytes } of needles) {
        if (
          bytes.length > length &&
          bytes[0] === input[start] &&
          bytes.compare(input, start, input.length, 0, length) === 0
        ) {
          return start;
        }
      }
    }
    return input.length;
  };

  const process = (chunk: Buffer, final: boolean): Buffer => {
    const input = held.length ? Buffer.concat([held, chunk]) : chunk;
    if (needles.length === 0) return input;

    const limit = final ? input.length : undecidedFrom(input);
    const out: Buffer[] = [];
    // the first byte neither passed on nor replaced; everything before it is replaced
    let cursor = hidden;
    for (const match of occurrences(input)) {
      if (match.start >= limit) break;
      if (match.end <= cursor) continue; // inside a value already replaced
      if (match.start >= cursor) {
        if (match.start > cursor) out.push(input.subarray(cursor, match.start));
        out.push(match.label);
      } else if (match.label !== last) {
        // runs on from the value before it: name this one too
        out.push(match.label);
      }
      last = match.label;
      cursor = match.end;
    }
    if (cursor < limit) out.push(input.subarray(cursor, limit));

    held = limit < input.length ? Buffer.from(input.subarray(limit)) : EMPTY;
    hidden = Math.max(0, cursor - limit);
    return out.length === 1 ? out[0] : Buffer.concat(out);
  };

  return {
    write: (chunk) => process(chunk, false),
    end: () => process(EMPTY, true),
    unmasked,
  };
};
