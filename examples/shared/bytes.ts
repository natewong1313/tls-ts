/** Decodes a hex fixture, which keeps long byte strings readable in source. */
export const hex = (text: string): Uint8Array<ArrayBuffer> =>
  Uint8Array.from(text.replace(/\s/gu, "").match(/.{2}/gu) ?? [], (pair) =>
    Number.parseInt(pair, 16),
  );
