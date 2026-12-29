import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { describe, it } from 'node:test';
import { detect } from '../src/detect/index.ts';
import { isPkcs12 } from '../src/detect/sniff.ts';
import { RuleId } from '../src/rules.ts';
import { jksBytes, hasOpenssl, opensslCertificate, pemPrivateKey, serviceAccountJson } from './helpers.ts';

const NOW = new Date('2026-06-01T00:00:00Z');
const ruleIds = (path: string, content: string | Buffer) =>
  detect(path, Buffer.from(content), NOW).map((detection) => detection.ruleId);

describe('keys', () => {
  it('names the Apple key ID for AuthKey_*.p8', () => {
    const [detection] = detect('ios/AuthKey_AB12CD34EF.p8', Buffer.from(pemPrivateKey()), NOW);
    assert.equal(detection?.ruleId, RuleId.AppleAuthKey);
    assert.equal(detection?.detail, 'key ID AB12CD34EF');
    assert.equal(detection?.line, 1);
  });

  it('reports other PEM private keys, with the line of the header', () => {
    const [detection] = detect('.env', Buffer.from(`API_URL=https://example.com\nKEY="${pemPrivateKey()}"`), NOW);
    assert.equal(detection?.ruleId, RuleId.PrivateKey);
    assert.equal(detection?.line, 2);
  });

  it('ignores placeholders that have a header but no key material', () => {
    assert.deepEqual(
      ruleIds(
        '.dev.vars.example',
        '# APPLE_PRIVATE_KEY=-----BEGIN PRIVATE KEY-----\\n...\\n-----END PRIVATE KEY-----\n',
      ),
      [],
    );
    assert.deepEqual(
      ruleIds('README.md', '```\n-----BEGIN RSA PRIVATE KEY-----\n<your key here>\n-----END RSA PRIVATE KEY-----\n```'),
      [],
    );
  });

  it('finds keys stored with literal \\n escapes and legacy encrypted PEM', () => {
    assert.deepEqual(ruleIds('.env', `PRIVATE_KEY=${JSON.stringify(pemPrivateKey())}`), [RuleId.PrivateKey]);
    const { privateKey } = generateKeyPairSync('rsa', {
      modulusLength: 2048,
      privateKeyEncoding: { type: 'pkcs1', format: 'pem', cipher: 'aes-256-cbc', passphrase: 'test' },
      publicKeyEncoding: { type: 'spki', format: 'pem' },
    });
    assert.match(privateKey, /Proc-Type: 4,ENCRYPTED/);
    assert.deepEqual(ruleIds('server.key', privateKey), [RuleId.PrivateKey]);
  });

  it('stays fast on a crafted header that used to backtrack exponentially', () => {
    const start = performance.now();
    assert.deepEqual(ruleIds('x.pem', `-----BEGIN PRIVATE KEY-----${'a:'.repeat(10_000)}!`), []);
    assert.deepEqual(ruleIds('x.pem', `-----BEGIN PRIVATE KEY-----a:${' '.repeat(100_000)}x`), []);
    assert.ok(performance.now() - start < 1000);
  });

  it('ignores public keys and certificates', () => {
    assert.deepEqual(ruleIds('cert.pem', '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n'), []);
    assert.deepEqual(ruleIds('key.pub', '-----BEGIN PUBLIC KEY-----\nMFkw\n-----END PUBLIC KEY-----\n'), []);
  });

  it('ignores a service account template without a real key', () => {
    const template = JSON.stringify({
      type: 'service_account',
      private_key: '-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----\n',
    });
    assert.deepEqual(ruleIds('service-account.example.json', template), []);
  });

  it('reports a service account key once, not also as a PEM key', () => {
    const detections = detect('fastlane/play-store.json', Buffer.from(serviceAccountJson()), NOW);
    assert.deepEqual(detections, [
      { ruleId: RuleId.GoogleServiceAccountKey, detail: 'publisher@demo.iam.gserviceaccount.com' },
    ]);
  });
});

describe('keystores and bundles', () => {
  it('detects a JKS keystore by magic number, whatever its name', () => {
    assert.deepEqual(ruleIds('android/app/release.keystore', jksBytes()), [RuleId.AndroidKeystore]);
    assert.deepEqual(ruleIds('secrets/upload-key', jksBytes()), [RuleId.AndroidKeystore]);
  });

  it('treats debug.keystore as info', () => {
    const [detection] = detect('android/app/debug.keystore', jksBytes(), NOW);
    assert.equal(detection?.ruleId, RuleId.AndroidDebugKeystore);
  });

  it('ignores a .keystore that is not a keystore', () => {
    assert.deepEqual(ruleIds('placeholder.keystore', 'TODO: add keystore'), []);
  });

  it(
    'recognises PKCS#12 by structure, not by certificate or PKCS#8 DER',
    { skip: !hasOpenssl() && 'needs openssl' },
    () => {
      const { der, p12 } = opensslCertificate(30);
      assert.equal(isPkcs12(p12), true);
      assert.equal(isPkcs12(der), false);
      assert.deepEqual(ruleIds('ios/dist.p12', p12), [RuleId.Pkcs12Bundle]);
      // keytool has written PKCS#12 by default since Java 9.
      assert.deepEqual(ruleIds('android/app/upload.jks', p12), [RuleId.AndroidKeystore]);
      assert.deepEqual(ruleIds('android/app/release.ks', p12), [RuleId.AndroidKeystore]);
    },
  );
});

describe('passwords', () => {
  it('finds literal Gradle signing passwords and skips env lookups and interpolation', () => {
    const gradle = [
      'signingConfigs {',
      '  release {',
      "    storePassword 'hunter2'",
      '    keyPassword System.getenv("KEY_PASSWORD")',
      '    keyPassword "${keyPass}"',
      '    keyPassword = "kotlin-dsl-secret"',
      '  }',
      '}',
    ].join('\n');
    const detections = detect('android/app/build.gradle', Buffer.from(gradle), NOW);
    assert.deepEqual(
      detections.map((d) => d.line),
      [3, 6],
    );
    assert.ok(detections.every((d) => d.ruleId === RuleId.SigningPassword && d.detail === undefined));
  });

  it("skips the debug keystore's well-known password from the React Native template", () => {
    const gradle =
      "debug {\n  storeFile file('debug.keystore')\n  storePassword 'android'\n  keyAlias 'androiddebugkey'\n  keyPassword 'android'\n}";
    assert.deepEqual(ruleIds('android/app/build.gradle', gradle), []);
  });

  it('finds passwords in properties files (React Native, Flutter, AGP injected)', () => {
    const properties = [
      'MYAPP_UPLOAD_STORE_FILE=my-upload-key.keystore',
      'MYAPP_UPLOAD_STORE_PASSWORD=hunter2',
      'keyPassword=hunter2',
      'android.injected.signing.key.password=hunter2',
      'MYAPP_UPLOAD_KEY_PASSWORD=',
      'storePassword=${STORE_PASSWORD}',
      'MYAPP_UPLOAD_KEY_PASSWORD=*****',
      '# storePassword=commented',
    ].join('\n');
    const lines = detect('android/gradle.properties', Buffer.from(properties), NOW).map((d) => d.line);
    assert.deepEqual(lines, [2, 3, 4]);
  });

  it('flags EAS credentials.json only when it holds passwords', () => {
    const withPasswords = JSON.stringify(
      { android: { keystore: { keystorePath: 'a.jks', keystorePassword: 'x', keyAlias: 'k', keyPassword: 'y' } } },
      null,
      2,
    );
    const [detection] = detect('credentials.json', Buffer.from(withPasswords), NOW);
    assert.equal(detection?.ruleId, RuleId.EasLocalCredentials);
    assert.equal(detection?.line, 5);
    assert.deepEqual(ruleIds('credentials.json', JSON.stringify({ installed: { client_id: 'x' } })), []);
  });

  it('never puts a secret value in the detection', () => {
    const detections = [
      ...detect('build.gradle', Buffer.from("storePassword 'hunter2'"), NOW),
      ...detect('gradle.properties', Buffer.from('MYAPP_UPLOAD_STORE_PASSWORD=hunter2'), NOW),
    ];
    assert.ok(detections.length === 2);
    assert.ok(!JSON.stringify(detections).includes('hunter2'));
  });
});

describe('other files', () => {
  it('marks Firebase client config as info', () => {
    assert.deepEqual(ruleIds('android/app/google-services.json', '{"project_info":{}}'), [RuleId.FirebaseConfig]);
    assert.deepEqual(ruleIds('ios/GoogleService-Info.plist', '<plist></plist>'), [RuleId.FirebaseConfig]);
  });

  it('skips binary files even if they contain a PEM header', () => {
    const binary = Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0]), Buffer.from(pemPrivateKey())]);
    assert.deepEqual(detect('image.png', binary, NOW), []);
  });
});
