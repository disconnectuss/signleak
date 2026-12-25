// Fixtures are generated at test time so the repo never contains real-looking keys
// (which would trip GitHub push protection and every other secret scanner).
import { execFileSync } from 'node:child_process';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';

export function makeTempDir(): string {
  return mkdtempSync(join(tmpdir(), 'signwatch-'));
}

export function writeFiles(root: string, files: Record<string, string | Buffer>): void {
  for (const [path, content] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), content);
  }
}

export function pemPrivateKey(): string {
  const { privateKey } = generateKeyPairSync('ec', {
    namedCurve: 'P-256',
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  return privateKey;
}

/** JKS magic number followed by random filler: enough for detection, not a usable keystore. */
export function jksBytes(): Buffer {
  return Buffer.concat([Buffer.from([0xfe, 0xed, 0xfe, 0xed, 0, 0, 0, 2]), randomBytes(64)]);
}

export function serviceAccountJson(): string {
  return JSON.stringify(
    {
      type: 'service_account',
      project_id: 'demo',
      private_key_id: 'abc123',
      private_key: pemPrivateKey(),
      client_email: 'publisher@demo.iam.gserviceaccount.com',
    },
    null,
    2,
  );
}

export function hasOpenssl(): boolean {
  try {
    execFileSync('openssl', ['version'], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}

/** A self-signed certificate (DER) and a PKCS#12 bundle of it, made with the openssl CLI. */
export function opensslCertificate(days: number): { der: Buffer; p12: Buffer } {
  const directory = makeTempDir();
  const run = (args: string[]) => execFileSync('openssl', args, { cwd: directory, stdio: 'ignore' });
  run([
    'req',
    '-x509',
    '-newkey',
    'ec',
    '-pkeyopt',
    'ec_paramgen_curve:P-256',
    '-nodes',
    '-keyout',
    'key.pem',
    '-out',
    'cert.pem',
    '-days',
    String(days),
    '-subj',
    '/CN=Apple Distribution: Test (TEAM123456)',
  ]);
  run(['x509', '-in', 'cert.pem', '-outform', 'DER', '-out', 'cert.der']);
  run(['pkcs12', '-export', '-inkey', 'key.pem', '-in', 'cert.pem', '-out', 'bundle.p12', '-passout', 'pass:test']);
  return { der: readFileSync(join(directory, 'cert.der')), p12: readFileSync(join(directory, 'bundle.p12')) };
}

interface ProfileOptions {
  name?: string;
  expiresAt: Date;
  entitlements?: string;
  extraKeys?: string;
  certificates?: Buffer[];
}

/** A .mobileprovision lookalike: the plist wrapped in bytes standing in for the CMS envelope. */
export function provisioningProfile({
  name = 'Demo Profile',
  expiresAt,
  entitlements = '',
  extraKeys = '',
  certificates = [],
}: ProfileOptions): Buffer {
  const plist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>DeveloperCertificates</key>
  <array>${certificates.map((der) => `<data>${der.toString('base64')}</data>`).join('')}</array>
  <key>Entitlements</key>
  <dict>${entitlements}</dict>
  <key>ExpirationDate</key>
  <date>${expiresAt.toISOString().replace(/\.\d{3}Z$/, 'Z')}</date>
  <key>Name</key>
  <string>${name}</string>
  ${extraKeys}
  <key>TeamIdentifier</key>
  <array><string>TEAM123456</string></array>
</dict>
</plist>`;
  return Buffer.concat([
    Buffer.from([0x30, 0x80, 0x06, 0x09, 0x2a, 0x86]),
    Buffer.from(plist, 'utf8'),
    Buffer.alloc(32, 0),
  ]);
}

const GIT_IDENTITY = ['-c', 'user.name=Test', '-c', 'user.email=test@example.com', '-c', 'commit.gpgsign=false'];

export function git(root: string, ...args: string[]): string {
  return execFileSync('git', [...GIT_IDENTITY, ...args], { cwd: root, encoding: 'utf8' });
}

export function makeRepo(): string {
  const root = makeTempDir();
  git(root, 'init', '-q', '-b', 'main');
  return root;
}

export function commitAll(root: string, message: string): string {
  git(root, 'add', '-A');
  git(root, 'commit', '-q', '-m', message);
  return git(root, 'rev-parse', '--short', 'HEAD').trim();
}
