import type { RuleId } from './rules.ts';

export const Severity = {
  Critical: 'critical',
  High: 'high',
  Medium: 'medium',
  Low: 'low',
  Info: 'info',
} as const;
export type Severity = (typeof Severity)[keyof typeof Severity];

/** Most severe first. */
export const SEVERITY_ORDER: readonly Severity[] = Object.values(Severity);

export function isAtLeast(severity: Severity, threshold: Severity): boolean {
  return SEVERITY_ORDER.indexOf(severity) <= SEVERITY_ORDER.indexOf(threshold);
}

export const FileStatus = {
  /** Committed and still in the working tree. */
  Tracked: 'tracked',
  /** Neither committed nor ignored: one `git add .` away from a leak. */
  Untracked: 'untracked',
  /** Added by an uncommitted edit to a tracked file. */
  Modified: 'modified',
  /** Gone from the working tree but still in git history, so in every clone. */
  History: 'history',
  /** The scanned folder is not a git repository. */
  Filesystem: 'filesystem',
} as const;
export type FileStatus = (typeof FileStatus)[keyof typeof FileStatus];

/** What a detector reports about one file. */
export interface Detection {
  ruleId: RuleId;
  line?: number;
  /** Extra context such as a key ID or an expiry date. Never contains secret values. */
  detail?: string;
  /** Overrides the rule's default severity, e.g. for an expired profile. */
  severity?: Severity;
}

export interface Finding extends Detection {
  severity: Severity;
  /** Relative to the repository root, with forward slashes. */
  path: string;
  status: FileStatus;
  /** For history findings: the commit that added the file. */
  commit?: string;
}

export interface ScanResult {
  root: string;
  isGitRepo: boolean;
  /** The history check ran on a shallow clone, so older commits were not checked. */
  isShallowClone: boolean;
  filesScanned: number;
  historyObjectsScanned: number;
  findings: Finding[];
}
