import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { commitAll, makeRepo, makeTempDir, pemPrivateKey, writeFiles } from './helpers.ts';

const CLI = join(import.meta.dirname, '..', 'src', 'cli.ts');

function run(...args: string[]) {
  const { status, stdout, stderr } = spawnSync(process.execPath, [CLI, ...args], {
    encoding: 'utf8',
    env: { ...process.env, NO_COLOR: '1' },
  });
  return { status, stdout, stderr };
}

function repoWith(files: Record<string, string>): string {
  const root = makeRepo();
  writeFiles(root, files);
  commitAll(root, 'files');
  return root;
}

describe('cli', () => {
  const leaky = repoWith({ 'AuthKey_AB12CD34EF.p8': pemPrivateKey(), 'google-services.json': '{}' });
  const clean = repoWith({ 'README.md': '# app\n', 'google-services.json': '{}' });

  it('exits 1 on findings at or above --fail-on, 0 below it', () => {
    assert.equal(run('scan', leaky).status, 1);
    assert.equal(run('scan', leaky, '--fail-on', 'none').status, 0);
    // Only an info finding: below the default threshold.
    assert.equal(run('scan', clean).status, 0);
    assert.equal(run('scan', clean, '--fail-on', 'info').status, 1);
  });

  it('prints the fix steps and docs in text output', () => {
    const { stdout } = run('scan', leaky);
    assert.match(stdout, /CRITICAL\s+AuthKey_AB12CD34EF\.p8:1 {2}\(committed\)/);
    assert.match(stdout, /Revoke the old key\./);
    assert.match(stdout, /Remove the file from the repo with `git rm --cached <file>`/);
    assert.match(stdout, /https:\/\/developer\.apple\.com\/documentation\/appstoreconnectapi\/revoking-api-keys/);
    assert.match(stdout, /2 findings \(1 critical, 1 info\)/);
  });

  it('writes JSON with every finding', () => {
    const result = JSON.parse(run('scan', leaky, '--format', 'json').stdout);
    assert.deepEqual(
      result.findings.map((finding: { ruleId: string }) => finding.ruleId),
      ['apple-auth-key', 'firebase-config'],
    );
  });

  it('writes SARIF 2.1.0 that GitHub code scanning accepts', () => {
    const output = join(makeTempDir(), 'results.sarif');
    assert.equal(run('scan', leaky, '--format', 'sarif', '--output', output, '--fail-on', 'none').status, 0);
    const sarif = JSON.parse(readFileSync(output, 'utf8'));
    assert.equal(sarif.version, '2.1.0');
    const [runResult] = sarif.runs;
    const ruleIds = runResult.tool.driver.rules.map((rule: { id: string }) => rule.id);
    assert.deepEqual(ruleIds, ['apple-auth-key', 'firebase-config']);
    for (const result of runResult.results) {
      assert.equal(ruleIds[result.ruleIndex], result.ruleId);
      assert.ok(result.locations[0].physicalLocation.artifactLocation.uri);
    }
    assert.equal(runResult.tool.driver.rules[0].properties['security-severity'], '9.5');
    assert.equal(runResult.results[0].locations[0].physicalLocation.region.startLine, 1);
  });

  it('writes SARIF paths as URIs', () => {
    const root = repoWith({ 'My App/#1 key.pem': pemPrivateKey() });
    const sarif = JSON.parse(run('scan', root, '--format', 'sarif').stdout);
    assert.equal(
      sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri,
      'My%20App/%231%20key.pem',
    );
  });

  it('warns on stderr about a shallow clone, keeping stdout clean', () => {
    const clone = join(makeTempDir(), 'clone');
    spawnSync('git', ['clone', '-q', '--depth', '1', `file://${leaky}`, clone]);
    const { stdout, stderr } = run('scan', clone, '--format', 'json');
    assert.match(stderr, /shallow clone.*fetch-depth: 0/);
    assert.equal(JSON.parse(stdout).isShallowClone, true);
  });

  it('exits 2 with a hint on bad usage', () => {
    for (const args of [
      ['scan', '--format', 'xml'],
      ['scan', '--fail-on', 'urgent'],
      ['deploy'],
      ['scan', '--nope'],
      ['scan', 'a', 'b'],
    ]) {
      const { status, stderr } = run(...args);
      assert.equal(status, 2, args.join(' '));
      assert.match(stderr, /signleak --help/);
    }
  });

  it('exits 2 when the path does not exist', () => {
    const { status, stderr } = run('scan', join(makeTempDir(), 'missing'));
    assert.equal(status, 2);
    assert.match(stderr, /does not exist/);
  });

  it('exits 2 when the path is a file', () => {
    const directory = makeTempDir();
    writeFiles(directory, { 'file.txt': 'hi' });
    const { status, stderr } = run('scan', join(directory, 'file.txt'));
    assert.equal(status, 2);
    assert.match(stderr, /is not a directory/);
  });

  it('prints the version', () => {
    const { version } = JSON.parse(readFileSync(join(import.meta.dirname, '..', 'package.json'), 'utf8'));
    assert.equal(run('--version').stdout.trim(), version);
  });
});
