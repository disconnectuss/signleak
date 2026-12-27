import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { RULES, RuleId, remediation } from '../src/rules.ts';
import { FileStatus, Severity, type Finding } from '../src/types.ts';

const finding = (ruleId: Finding['ruleId'], status: Finding['status']): Finding => ({
  ruleId,
  status,
  path: 'x',
  severity: Severity.High,
});

describe('remediation', () => {
  it('asks to rotate, then remove the file, for a committed key', () => {
    const { note, steps } = remediation(finding(RuleId.AppleAuthKey, FileStatus.Tracked));
    assert.equal(note, undefined);
    assert.deepEqual(steps.slice(0, -1), RULES[RuleId.AppleAuthKey].fix);
    assert.match(steps.at(-1) ?? '', /git rm --cached/);
  });

  it('asks to delete the password, not the whole Gradle file', () => {
    const { steps } = remediation(finding(RuleId.SigningPassword, FileStatus.Tracked));
    assert.equal(steps.at(-1), 'Delete the password from the committed file.');
  });

  it('explains why a deleted file still needs rotating', () => {
    const { note, steps } = remediation(finding(RuleId.AndroidKeystore, FileStatus.History));
    assert.match(note ?? '', /still in git history/);
    assert.match(steps.at(-1) ?? '', /git filter-repo/);
  });

  it('only asks to ignore an untracked file', () => {
    const { note, steps } = remediation(finding(RuleId.PrivateKey, FileStatus.Untracked));
    assert.match(note ?? '', /nothing to rotate/);
    assert.deepEqual(steps, ['Add it to .gitignore, or move it out of the repo.']);
  });

  it('asks to undo an uncommitted edit, not to ignore a tracked file', () => {
    const { note, steps } = remediation(finding(RuleId.SigningPassword, FileStatus.Modified));
    assert.match(note ?? '', /not committed yet/);
    assert.doesNotMatch(steps.join(' '), /gitignore/);
  });

  it('keeps the plain advice for non-secrets', () => {
    const { note, steps } = remediation(finding(RuleId.FirebaseConfig, FileStatus.Tracked));
    assert.equal(note, undefined);
    assert.deepEqual(steps, RULES[RuleId.FirebaseConfig].fix);
  });
});
