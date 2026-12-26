import { Option } from "effect";

const LABEL = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/u;

/**
 * Compare DNS hostnames without regard to ASCII case (RFC 6066 §3).
 *
 * Check the original labels before folding case so that Unicode characters cannot turn into
 * ASCII. The last label must not be all digits, which also excludes IPv4 literals.
 */
export const normalizeHostname = (name: string): Option.Option<string> => {
  if (typeof name !== "string" || name.length > 253) return Option.none();
  const labels = name.split(".");
  if (!labels.every((label) => LABEL.test(label)) || /^\d+$/u.test(labels[labels.length - 1])) {
    return Option.none();
  }
  return Option.some(name.toLowerCase());
};
