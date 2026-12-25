import { lstatSync, readdirSync, readFileSync, realpathSync, statSync } from 'node:fs';
import { join, matchesGlob, posix, relative, sep } from 'node:path';
import { IGNORE_FILE_NAME, MAX_FILE_BYTES, SKIPPED_DIRECTORIES, SKIPPED_FILE_NAMES } from './constants.ts';
import { HISTORY_CANDIDATE, detect } from './detect/index.ts';
import {
  findIntroducingCommit,
  findRepoRoot,
  listCommitOrder,
  listHistoryBlobs,
  listTrackedFiles,
  listUntrackedFiles,
  readBlobs,
} from './git.ts';
import { RULES } from './rules.ts';
import {
  FileStatus,
  SEVERITY_ORDER,
  Severity,
  isAtLeast,
  type Detection,
  type Finding,
  type ScanResult,
} from './types.ts';

export interface ScanOptions {
  /** Also scan files that were deleted but are still in git history. Default true. */
  history?: boolean;
  /** Reference time for expiry checks. */
  now?: Date;
}

function toPosix(path: string): string {
  return path.split(sep).join('/');
}

/** Reads a regular file, or returns undefined for symlinks, directories, oversized or vanished files. */
function readRegularFile(absolutePath: string): Buffer | undefined {
  try {
    const stats = lstatSync(absolutePath);
    if (!stats.isFile() || stats.size > MAX_FILE_BYTES) return undefined;
    return readFileSync(absolutePath);
  } catch {
    return undefined;
  }
}

/** Glob patterns from `.signwatchignore`, one per line; `#` starts a comment. */
function loadIgnorePatterns(root: string): string[] {
  const content = readRegularFile(join(root, IGNORE_FILE_NAME));
  if (!content) return [];
  return content
    .toString('utf8')
    .split('\n')
    .map((line) => line.replace(/#.*/, '').trim())
    .filter(Boolean);
}

function toFinding(detection: Detection, path: string, status: FileStatus): Finding {
  let severity = detection.severity ?? RULES[detection.ruleId].severity;
  // Not committed yet: a near miss, not a leak. Still worth fixing before the next `git add .`.
  if (status === FileStatus.Untracked && isAtLeast(severity, Severity.High)) severity = Severity.Medium;
  return { ...detection, severity, path, status };
}

/** The finding from the earliest-committed blob, annotated with its commit and the number of versions. */
function oldestVersion(repoRoot: string, versions: Map<string, Finding>, commitOrder: Map<string, number>): Finding {
  const position = (hash: string | undefined) => (hash === undefined ? Infinity : (commitOrder.get(hash) ?? Infinity));
  const dated = [...versions].map(([blob, finding]) => ({ finding, commit: findIntroducingCommit(repoRoot, blob) }));
  dated.sort((a, b) => position(a.commit?.hash) - position(b.commit?.hash));
  const { finding, commit } = dated[0]!;
  const detail = [finding.detail, versions.size > 1 && `in ${versions.size} past versions`].filter(Boolean).join('; ');
  return { ...finding, ...(detail && { detail }), ...(commit && { commit: commit.shortHash }) };
}

/**
 * Signing material in blobs that are no longer in the working tree. Many past versions of one file
 * usually carry the same leak, so it is reported once per rule and path, from the oldest version (when
 * the leak started), and not at all when the current file already has the same finding.
 */
function scanHistory(
  repoRoot: string,
  prefix: string,
  knownBlobs: Set<string>,
  currentFindings: Finding[],
  isIgnored: (path: string) => boolean,
  now: Date,
): { findings: Finding[]; objectsScanned: number } {
  const candidates = listHistoryBlobs(
    repoRoot,
    prefix,
    (path) => HISTORY_CANDIDATE.test(path) && !isIgnored(path),
    knownBlobs,
  );
  const reported = new Set(currentFindings.map((finding) => `${finding.ruleId}\0${finding.path}`));
  const groups = new Map<string, Map<string, Finding>>();
  let objectsScanned = 0;
  for (const [blob, content] of readBlobs(repoRoot, [...candidates.keys()])) {
    objectsScanned++;
    const path = candidates.get(blob) ?? blob;
    for (const detection of detect(path, content, now)) {
      const finding = toFinding(detection, path, FileStatus.History);
      const key = `${finding.ruleId}\0${path}`;
      // Info-level notes about files that no longer exist are noise.
      if (finding.severity === Severity.Info || reported.has(key)) continue;
      const versions = groups.get(key) ?? new Map<string, Finding>();
      if (!versions.has(blob)) versions.set(blob, finding);
      groups.set(key, versions);
    }
  }
  if (groups.size === 0) return { findings: [], objectsScanned };
  const commitOrder = listCommitOrder(repoRoot);
  return {
    findings: [...groups.values()].map((versions) => oldestVersion(repoRoot, versions, commitOrder)),
    objectsScanned,
  };
}

function walk(directory: string, onFile: (absolutePath: string) => void): void {
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const absolutePath = join(directory, entry.name);
    if (entry.isDirectory() && !SKIPPED_DIRECTORIES.has(entry.name)) walk(absolutePath, onFile);
    else if (entry.isFile()) onFile(absolutePath);
  }
}

export function scan(target: string, options: ScanOptions = {}): ScanResult {
  const now = options.now ?? new Date();
  // realpath so the relative path below matches git's (macOS: /var → /private/var).
  const directory = realpathSync(target);
  if (!statSync(directory).isDirectory()) throw new Error(`${target} is not a directory`);
  const repoRoot = findRepoRoot(directory);
  const root = repoRoot ?? directory;
  const ignorePatterns = loadIgnorePatterns(root);
  const isIgnored = (path: string) => ignorePatterns.some((pattern) => matchesGlob(path, pattern));

  const findings: Finding[] = [];
  let filesScanned = 0;
  let historyObjectsScanned = 0;

  const scanFile = (path: string, status: FileStatus, read: () => Buffer | undefined) => {
    if (isIgnored(path) || SKIPPED_FILE_NAMES.has(posix.basename(path))) return;
    const content = read();
    if (!content) return;
    filesScanned++;
    for (const detection of detect(path, content, now)) findings.push(toFinding(detection, path, status));
  };

  if (!repoRoot) {
    walk(directory, (absolutePath) =>
      scanFile(toPosix(relative(root, absolutePath)), FileStatus.Filesystem, () => readRegularFile(absolutePath)),
    );
  } else {
    const prefix = toPosix(relative(repoRoot, directory));
    const tracked = listTrackedFiles(repoRoot, prefix);
    for (const path of tracked.keys()) {
      scanFile(path, FileStatus.Tracked, () => readRegularFile(join(repoRoot, path)));
    }
    for (const path of listUntrackedFiles(repoRoot, prefix)) {
      scanFile(path, FileStatus.Untracked, () => readRegularFile(join(repoRoot, path)));
    }

    if (options.history ?? true) {
      const history = scanHistory(repoRoot, prefix, new Set(tracked.values()), findings, isIgnored, now);
      findings.push(...history.findings);
      historyObjectsScanned = history.objectsScanned;
    }
  }

  findings.sort(
    (a, b) =>
      SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity) ||
      a.path.localeCompare(b.path) ||
      (a.line ?? 0) - (b.line ?? 0),
  );
  return { root, isGitRepo: repoRoot !== undefined, filesScanned, historyObjectsScanned, findings };
}
