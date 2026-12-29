import { X509Certificate } from 'node:crypto';

export const ProfileKind = {
  Development: 'development',
  AdHoc: 'ad-hoc',
  AppStore: 'app-store',
  Enterprise: 'enterprise',
} as const;
export type ProfileKind = (typeof ProfileKind)[keyof typeof ProfileKind];

export interface ProfileCertificate {
  subject: string;
  expiresAt: Date;
}

export interface ProvisioningProfile {
  name?: string;
  teamId?: string;
  kind: ProfileKind;
  expiresAt?: Date;
  certificates: ProfileCertificate[];
}

const XML_ENTITIES: Record<string, string> = { '&amp;': '&', '&lt;': '<', '&gt;': '>', '&quot;': '"', '&apos;': "'" };

function decodeXml(value: string): string {
  return value.replace(/&(?:amp|lt|gt|quot|apos);/g, (entity) => XML_ENTITIES[entity] ?? entity);
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function valueAfterKey(plist: string, key: string, tag: string): string | undefined {
  const match = new RegExp(`<key>${escapeRegExp(key)}</key>\\s*<${tag}>([^<]*)</${tag}>`).exec(plist);
  return match?.[1] === undefined ? undefined : decodeXml(match[1]);
}

function isTrue(plist: string, key: string): boolean {
  return new RegExp(`<key>${escapeRegExp(key)}</key>\\s*<true\\s*/>`).test(plist);
}

function parseCertificates(plist: string): ProfileCertificate[] {
  const block = /<key>DeveloperCertificates<\/key>\s*<array>([\s\S]*?)<\/array>/.exec(plist)?.[1] ?? '';
  const certificates: ProfileCertificate[] = [];
  for (const [, base64] of block.matchAll(/<data>([^<]*)<\/data>/g)) {
    try {
      const certificate = new X509Certificate(Buffer.from(base64 ?? '', 'base64'));
      const commonName = /CN=([^\n]+)/.exec(certificate.subject)?.[1] ?? certificate.subject;
      certificates.push({ subject: commonName, expiresAt: new Date(certificate.validTo) });
    } catch {
      // A malformed certificate shouldn't hide the rest of the profile.
    }
  }
  return certificates;
}

/**
 * Reads the XML plist that Apple embeds inside the CMS envelope of a .mobileprovision file.
 * The envelope's signature isn't verified: the goal is to report what the file claims, not to trust it.
 */
export function parseProvisioningProfile(content: Buffer): ProvisioningProfile | undefined {
  // latin1 maps bytes 1:1, so indexes found here are byte offsets.
  const bytes = content.toString('latin1');
  const start = bytes.indexOf('<?xml');
  const end = bytes.indexOf('</plist>', start);
  if (start === -1 || end === -1) return undefined;
  const plist = content.subarray(start, end).toString('utf8');

  const expiresAt = new Date(valueAfterKey(plist, 'ExpirationDate', 'date') ?? NaN);
  const teamId = /<key>TeamIdentifier<\/key>\s*<array>\s*<string>([^<]*)<\/string>/.exec(plist)?.[1];
  const name = valueAfterKey(plist, 'Name', 'string');

  let kind: ProfileKind = ProfileKind.AppStore;
  if (isTrue(plist, 'get-task-allow')) kind = ProfileKind.Development;
  else if (isTrue(plist, 'ProvisionsAllDevices')) kind = ProfileKind.Enterprise;
  else if (plist.includes('<key>ProvisionedDevices</key>')) kind = ProfileKind.AdHoc;

  return {
    kind,
    certificates: parseCertificates(plist),
    ...(name !== undefined && { name }),
    ...(teamId !== undefined && { teamId }),
    // A malformed date would make toISOString() throw and abort the whole scan.
    ...(!Number.isNaN(expiresAt.getTime()) && { expiresAt }),
  };
}
