const NAMES: ReadonlyMap<number, string> = new Map([
  [1, "ClientHello"],
  [2, "ServerHello"],
  [8, "EncryptedExtensions"],
  [11, "Certificate"],
  [13, "CertificateRequest"],
  [15, "CertificateVerify"],
  [20, "Finished"],
]);

const nameOf = (type: number) => NAMES.get(type) ?? `message type ${type}`;

const sizeOf = (view: DataView, offset: number) => 4 + (view.getUint32(offset) & 0xffffff);

/**
 * Names the handshake messages in one encoded flight, such as `ServerHello`.
 *
 * Each message starts with a type byte and a 24-bit length (RFC 8446 §4).
 */
export const describeHandshake = (bytes: Uint8Array): string => {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const names: string[] = [];
  for (let offset = 0; offset < bytes.length; offset += sizeOf(view, offset)) {
    names.push(nameOf(view.getUint32(offset) >>> 24));
  }
  return names.join(", ");
};
