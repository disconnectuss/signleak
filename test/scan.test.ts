import assert from 'node:assert/strict';
import { symlinkSync } from 'node:fs';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { RuleId } from '../src/rules.ts';
import { scan } from '../src/scan.ts';
import { FileStatus, Severity, type Finding } from '../src/types.ts';
import { jksBytes, commitAll, git, makeRepo, makeTempDir, pemPrivateKey, writeFiles } from './helpers.ts';

const summarize = (findings: Finding[]) =>
  findings.map(({ ruleId, path, status, severity }) => ({ ruleId, path, status, severity }));

describe('scan in a git repository', () => {
  const root = makeRepo();
  writeFiles(root, {
    '.gitignore': 'secrets/\n',
    'src/index.ts': 'export {};\n',
    'ios/AuthKey_AB12CD34EF.p8': pemPrivateKey(),
    'android/app/debug.keystore': jksBytes(),
    'android/app/release.keystore': jksBytes(),
  });
  const addedIn = commitAll(root, 'initial');
  git(root, 'rm', '-q', 'android/app/release.keystore');
  commitAll(root, 'remove keystore');
  writeFiles(root, {
    'secrets/ignored.pem': pemPrivateKey(),
    'tmp/new-key.pem': pemPrivateKey(),
  });

  const result = scan(root);

  it('reports committed, untracked and history findings, most severe first', () => {
    assert.equal(result.isGitRepo, true);
    assert.deepEqual(summarize(result.findings), [
      {
        ruleId: RuleId.AndroidKeystore,
        path: 'android/app/release.keystore',
        status: FileStatus.History,
        severity: Severity.Critical,
      },
      {
        ruleId: RuleId.AppleAuthKey,
        path: 'ios/AuthKey_AB12CD34EF.p8',
        status: FileStatus.Tracked,
        severity: Severity.Critical,
      },
      { ruleId: RuleId.PrivateKey, path: 'tmp/new-key.pem', status: FileStatus.Untracked, severity: Severity.Medium },
      {
        ruleId: RuleId.AndroidDebugKeystore,
        path: 'android/app/debug.keystore',
        status: FileStatus.Tracked,
        severity: Severity.Info,
      },
    ]);
  });

  it('names the commit that added a deleted file', () => {
    const historyFinding = result.findings.find((finding) => finding.status === FileStatus.History);
    assert.equal(historyFinding?.commit, addedIn);
  });

  it('leaves gitignored files alone', () => {
    assert.ok(!result.findings.some((finding) => finding.path.startsWith('secrets/')));
  });

  it('scans only the given subdirectory, history included', () => {
    const android = scan(join(root, 'android'));
    assert.deepEqual(
      android.findings.map((finding) => finding.path),
      ['android/app/release.keystore', 'android/app/debug.keystore'],
    );
  });

  it('can skip history', () => {
    const withoutHistory = scan(root, { history: false });
    assert.equal(withoutHistory.historyObjectsScanned, 0);
    assert.ok(!withoutHistory.findings.some((finding) => finding.status === FileStatus.History));
  });
});

describe('scan edge cases', () => {
  it('reports a password removed from a tracked file but still in history', () => {
    const root = makeRepo();
    writeFiles(root, { 'android/gradle.properties': 'MYAPP_UPLOAD_STORE_PASSWORD=hunter2\n' });
    commitAll(root, 'add signing config');
    writeFiles(root, { 'android/gradle.properties': 'org.gradle.jvmargs=-Xmx2048m\n' });
    commitAll(root, 'move password out');

    const findings = scan(root).findings;
    assert.deepEqual(summarize(findings), [
      {
        ruleId: RuleId.SigningPassword,
        path: 'android/gradle.properties',
        status: FileStatus.History,
        severity: Severity.High,
      },
    ]);
  });

  it('reports a leak once however many past versions carried it, from the oldest', () => {
    const root = makeRepo();
    const first = (() => {
      writeFiles(root, { 'android/keystore.properties': 'storePassword=one\n' });
      return commitAll(root, 'v1');
    })();
    for (const password of ['two', 'three']) {
      writeFiles(root, { 'android/keystore.properties': `storePassword=${password}\n` });
      commitAll(root, password);
    }
    git(root, 'rm', '-q', 'android/keystore.properties');
    commitAll(root, 'remove');

    const findings = scan(root).findings;
    assert.equal(findings.length, 1);
    assert.equal(findings[0]?.commit, first);
    assert.equal(findings[0]?.detail, 'in 3 past versions');
  });

  it('does not repeat history findings for a file that still has the same leak', () => {
    const root = makeRepo();
    writeFiles(root, { 'gradle.properties': 'MYAPP_UPLOAD_STORE_PASSWORD=one\n' });
    commitAll(root, 'v1');
    writeFiles(root, { 'gradle.properties': 'MYAPP_UPLOAD_STORE_PASSWORD=two\n' });
    commitAll(root, 'v2');
    assert.deepEqual(summarize(scan(root).findings), [
      {
        ruleId: RuleId.SigningPassword,
        path: 'gradle.properties',
        status: FileStatus.Tracked,
        severity: Severity.High,
      },
    ]);
  });

  it('honours .signwatchignore globs', () => {
    const root = makeRepo();
    writeFiles(root, {
      '.signwatchignore': '# test fixtures\ntest/fixtures/**\n',
      'test/fixtures/key.pem': pemPrivateKey(),
      'config/key.pem': pemPrivateKey(),
    });
    commitAll(root, 'fixtures');
    assert.deepEqual(
      scan(root).findings.map((finding) => finding.path),
      ['config/key.pem'],
    );
  });

  it('does not follow symlinks out of the repository', () => {
    const outside = makeTempDir();
    writeFiles(outside, { 'key.pem': pemPrivateKey() });
    const root = makeRepo();
    symlinkSync(join(outside, 'key.pem'), join(root, 'link.pem'));
    commitAll(root, 'tracked symlink');
    symlinkSync(join(outside, 'key.pem'), join(root, 'untracked-link.pem'));
    assert.deepEqual(scan(root).findings, []);
  });

  it('walks plain folders, skipping node_modules', () => {
    const root = makeTempDir();
    writeFiles(root, {
      'keys/server.pem': pemPrivateKey(),
      'node_modules/pkg/test.pem': pemPrivateKey(),
    });
    const result = scan(root);
    assert.equal(result.isGitRepo, false);
    assert.deepEqual(summarize(result.findings), [
      {
        ruleId: RuleId.PrivateKey,
        path: 'keys/server.pem',
        status: FileStatus.Filesystem,
        severity: Severity.Critical,
      },
    ]);
  });
});
