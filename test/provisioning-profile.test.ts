import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { detect } from '../src/detect/index.ts';
import { ProfileKind, parseProvisioningProfile } from '../src/detect/provisioning-profile.ts';
import { RuleId } from '../src/rules.ts';
import { Severity } from '../src/types.ts';
import { hasOpenssl, opensslCertificate, provisioningProfile } from './helpers.ts';

const NOW = new Date('2026-06-01T00:00:00Z');
const inDays = (days: number) => new Date(NOW.getTime() + days * 24 * 60 * 60 * 1000);

describe('parseProvisioningProfile', () => {
  it('reads name, team and expiry, decoding UTF-8 and XML entities', () => {
    const profile = parseProvisioningProfile(
      provisioningProfile({ name: 'Şarj-La Dağıtım &amp; Test', expiresAt: inDays(100) }),
    );
    assert.equal(profile?.name, 'Şarj-La Dağıtım & Test');
    assert.equal(profile?.teamId, 'TEAM123456');
    assert.equal(profile?.expiresAt?.getTime(), inDays(100).getTime());
  });

  it('tells the profile kinds apart', () => {
    const kindOf = (options: { entitlements?: string; extraKeys?: string }) =>
      parseProvisioningProfile(provisioningProfile({ expiresAt: inDays(100), ...options }))?.kind;
    assert.equal(kindOf({}), ProfileKind.AppStore);
    assert.equal(kindOf({ entitlements: '<key>get-task-allow</key><true/>' }), ProfileKind.Development);
    assert.equal(
      kindOf({ extraKeys: '<key>ProvisionedDevices</key><array><string>00008030</string></array>' }),
      ProfileKind.AdHoc,
    );
    assert.equal(kindOf({ extraKeys: '<key>ProvisionsAllDevices</key><true/>' }), ProfileKind.Enterprise);
  });

  it('leaves out an expiry date it cannot parse instead of throwing', () => {
    const profile = Buffer.from(
      provisioningProfile({ expiresAt: inDays(100) })
        .toString('latin1')
        .replace(/<date>[^<]*<\/date>/, '<date>2027-13-45</date>'),
      'latin1',
    );
    assert.equal(parseProvisioningProfile(profile)?.expiresAt, undefined);
    assert.equal(detect('a.mobileprovision', profile, NOW)[0]?.ruleId, RuleId.ProvisioningProfile);
  });

  it('returns undefined when there is no plist (e.g. an encrypted fastlane match file)', () => {
    assert.equal(parseProvisioningProfile(Buffer.from([0x30, 0x80, 1, 2, 3])), undefined);
  });
});

describe('provisioning profile findings', () => {
  it('is low severity while the profile is valid', () => {
    const [detection] = detect('ios/App.mobileprovision', provisioningProfile({ expiresAt: inDays(100) }), NOW);
    assert.equal(detection?.ruleId, RuleId.ProvisioningProfile);
    assert.equal(detection?.severity, undefined);
    assert.match(
      detection?.detail ?? '',
      /app-store profile "Demo Profile" \(team TEAM123456\), expires 2026-09-09 \(in 100 days\)/,
    );
  });

  it('is medium once expired or about to expire', () => {
    const expired = detect('a.mobileprovision', provisioningProfile({ expiresAt: inDays(-1) }), NOW)[0];
    const soon = detect('b.mobileprovision', provisioningProfile({ expiresAt: inDays(10) }), NOW)[0];
    assert.equal(expired?.severity, Severity.Medium);
    assert.match(expired?.detail ?? '', /expired 2026-05-31/);
    assert.equal(soon?.severity, Severity.Medium);
  });

  it('reports the certificate when it expires before the profile', { skip: !hasOpenssl() && 'needs openssl' }, () => {
    const { der } = opensslCertificate(5);
    const now = new Date();
    const profile = provisioningProfile({
      expiresAt: new Date(now.getTime() + 300 * 24 * 60 * 60 * 1000),
      certificates: [der],
    });
    const [detection] = detect('App.mobileprovision', profile, now);
    assert.match(
      detection?.detail ?? '',
      /its certificate "Apple Distribution: Test \(TEAM123456\)" expires .* \(in [45] days\)/,
    );
    assert.equal(detection?.severity, Severity.Medium);
  });
});
