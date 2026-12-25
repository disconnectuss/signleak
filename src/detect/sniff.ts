import { BINARY_SNIFF_BYTES } from '../constants.ts';

const JKS_MAGIC = 0xfeedfeed;
const JCEKS_MAGIC = 0xcececece;

const ASN1_SEQUENCE = 0x30;
const ASN1_INTEGER = 0x02;
const PKCS12_VERSION = 3;

/** Java KeyStore or JCEKS file, by its magic number. */
export function isJavaKeystore(content: Buffer): boolean {
  if (content.length < 4) return false;
  const magic = content.readUInt32BE(0);
  return magic === JKS_MAGIC || magic === JCEKS_MAGIC;
}

/**
 * PKCS#12 (PFX) file: a DER SEQUENCE whose first element is INTEGER 3 (RFC 7292 §4).
 * Certificates and PKCS#8 keys also start with a SEQUENCE, but their first element is
 * another SEQUENCE or version 0, so they don't match.
 */
export function isPkcs12(content: Buffer): boolean {
  if (content[0] !== ASN1_SEQUENCE || content.length < 5) return false;
  const lengthByte = content[1] ?? 0;
  // Short form stores the length in this byte; long form stores how many length bytes follow.
  // 0x80 alone would be BER's indefinite length, which PFX files written by keytool/openssl don't use.
  const lengthOctets = lengthByte < 0x80 ? 0 : lengthByte & 0x7f;
  if (lengthByte === 0x80 || lengthOctets > 4) return false;
  const versionOffset = 2 + lengthOctets;
  return (
    content[versionOffset] === ASN1_INTEGER &&
    content[versionOffset + 1] === 1 &&
    content[versionOffset + 2] === PKCS12_VERSION
  );
}

export function isBinary(content: Buffer): boolean {
  return content.subarray(0, BINARY_SNIFF_BYTES).includes(0);
}
