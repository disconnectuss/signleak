import assert from 'node:assert/strict';
import { rmSync, symlinkSync } from 'node:fs';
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

  it('finds deleted keys in history whatever the file is called', () => {
    const root = makeRepo();
    writeFiles(root, {
      id_rsa: pemPrivateKey(),
      'android/release.ks': jksBytes(),
      'scripts/sign.js': `const key = \`${pemPrivateKey()}\`;\n`,
    });
    commitAll(root, 'add');
    git(root, 'rm', '-rq', '.');
    commitAll(root, 'remove');
    assert.deepEqual(
      scan(root).findings.map(({ path, status }) => `${path} ${status}`),
      ['android/release.ks history', 'id_rsa history', 'scripts/sign.js history'],
    );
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

  it('honours .signleakignore globs', () => {
    const root = makeRepo();
    writeFiles(root, {
      '.signleakignore': '# test fixtures\ntest/fixtures/**\n',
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

  it('fails instead of skipping history when git itself fails', () => {
    const root = makeTempDir();
    writeFiles(root, { '.git': 'not a gitfile\n' });
    assert.throws(() => scan(root), /git failed/);
  });

  it('flags a shallow clone, whose history check is incomplete', () => {
    const origin = makeRepo();
    writeFiles(origin, { 'a.txt': '1' });
    commitAll(origin, 'one');
    writeFiles(origin, { 'a.txt': '2' });
    commitAll(origin, 'two');
    const clone = join(makeTempDir(), 'clone');
    git(origin, 'clone', '-q', '--depth', '1', `file://${origin}`, clone);
    assert.equal(scan(clone).isShallowClone, true);
    assert.equal(scan(origin).isShallowClone, false);
  });
});

describe('scan with uncommitted changes', () => {
  const PASSWORD = 'MYAPP_UPLOAD_STORE_PASSWORD=hunter2\n';
  const commitFiles = (files: Record<string, string>) => {
    const root = makeRepo();
    writeFiles(root, files);
    commitAll(root, 'files');
    return root;
  };

  it('still reports a committed password edited out locally', () => {
    const root = commitFiles({ 'gradle.properties': PASSWORD });
    writeFiles(root, { 'gradle.properties': 'org.gradle.jvmargs=-Xmx2048m\n' });
    assert.deepEqual(summarize(scan(root).findings), [
      {
        ruleId: RuleId.SigningPassword,
        path: 'gradle.properties',
        status: FileStatus.Tracked,
        severity: Severity.High,
      },
    ]);
  });

  it('still reports a committed key deleted locally', () => {
    const root = commitFiles({ 'AuthKey_AB12CD34EF.p8': pemPrivateKey() });
    rmSync(join(root, 'AuthKey_AB12CD34EF.p8'));
    assert.deepEqual(summarize(scan(root).findings), [
      {
        ruleId: RuleId.AppleAuthKey,
        path: 'AuthKey_AB12CD34EF.p8',
        status: FileStatus.Tracked,
        severity: Severity.Critical,
      },
    ]);
  });

  it('reports a password added by an uncommitted edit as not committed yet', () => {
    const root = commitFiles({ 'gradle.properties': 'org.gradle.jvmargs=-Xmx2048m\n' });
    writeFiles(root, { 'gradle.properties': PASSWORD });
    assert.deepEqual(summarize(scan(root).findings), [
      {
        ruleId: RuleId.SigningPassword,
        path: 'gradle.properties',
        status: FileStatus.Modified,
        severity: Severity.Medium,
      },
    ]);
  });

  it('reports a leak in both the committed and the edited copy once, as committed', () => {
    const root = commitFiles({ 'gradle.properties': PASSWORD });
    writeFiles(root, { 'gradle.properties': `# edited\n${PASSWORD}` });
    const result = scan(root);
    assert.deepEqual(
      result.findings.map((finding) => finding.status),
      [FileStatus.Tracked],
    );
    assert.equal(result.filesScanned, 1);
  });
});
