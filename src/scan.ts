import { existsSync, lstatSync, readdirSync, readFileSync, realpathSync, statSync } from 'node:fs';
import { join, matchesGlob, posix, relative, sep } from 'node:path';
import {
  HISTORY_READ_BATCH,
  IGNORE_FILE_NAME,
  MAX_FILE_BYTES,
  SKIPPED_DIRECTORIES,
  SKIPPED_FILE_NAMES,
} from './constants.ts';
import { detect } from './detect/index.ts';
import {
  findIntroducingCommits,
  findRepoRoot,
  isShallowRepository,
  listChangedFiles,
  listHistoryBlobs,
  type IntroducingCommit,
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

const findingKey = (finding: Finding) => `${finding.ruleId}\0${finding.path}`;

function toPosix(path: string): string {
  return path.split(sep).join('/');
}

function withinSizeLimit(content: Buffer | undefined): Buffer | undefined {
  return content && content.length <= MAX_FILE_BYTES ? content : undefined;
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

/** Glob patterns from `.signleakignore`, one per line; `#` starts a comment. */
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
  const committed = status !== FileStatus.Untracked && status !== FileStatus.Modified;
  if (!committed && isAtLeast(severity, Severity.High)) severity = Severity.Medium;
  return { ...detection, severity, path, status };
}

/** The finding from the earliest-committed blob, annotated with its commit and the number of versions. */
function oldestVersion(versions: Map<string, Finding>, commits: Map<string, IntroducingCommit>): Finding {
  const dated = [...versions].map(([blob, finding]) => ({ finding, commit: commits.get(blob) }));
  dated.sort((a, b) => (a.commit?.position ?? Infinity) - (b.commit?.position ?? Infinity));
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
  // Every blob is read, like the working tree: a key in id_rsa, release.ks or a .js file is a leak too.
  const candidates = listHistoryBlobs(repoRoot, prefix, (path) => !isIgnored(path), knownBlobs);
  const reported = new Set(currentFindings.map(findingKey));
  const groups = new Map<string, Map<string, Finding>>();
  const ids = [...candidates.keys()];
  let objectsScanned = 0;
  for (let start = 0; start < ids.length; start += HISTORY_READ_BATCH) {
    for (const [blob, content] of readBlobs(repoRoot, ids.slice(start, start + HISTORY_READ_BATCH))) {
      objectsScanned++;
      const path = candidates.get(blob) ?? blob;
      for (const detection of detect(path, content, now)) {
        const finding = toFinding(detection, path, FileStatus.History);
        const key = findingKey(finding);
        // Info-level notes about files that no longer exist are noise.
        if (finding.severity === Severity.Info || reported.has(key)) continue;
        const versions = groups.get(key) ?? new Map<string, Finding>();
        if (!versions.has(blob)) versions.set(blob, finding);
        groups.set(key, versions);
      }
    }
  }
  if (groups.size === 0) return { findings: [], objectsScanned };
  const commits = findIntroducingCommits(
    repoRoot,
    new Set([...groups.values()].flatMap((versions) => [...versions.keys()])),
  );
  return {
    findings: [...groups.values()].map((versions) => oldestVersion(versions, commits)),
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
  if (!existsSync(target)) throw new Error(`${target} does not exist`);
  // realpath so the relative path below matches git's (macOS: /var → /private/var).
  const directory = realpathSync(target);
  if (!statSync(directory).isDirectory()) throw new Error(`${target} is not a directory`);
  const repoRoot = findRepoRoot(directory);
  const root = repoRoot ?? directory;
  const ignorePatterns = loadIgnorePatterns(root);
  const isIgnored = (path: string) => ignorePatterns.some((pattern) => matchesGlob(path, pattern));

  let findings: Finding[] = [];
  const scannedPaths = new Set<string>();
  let historyObjectsScanned = 0;
  let isShallowClone = false;

  const scanFile = (path: string, status: FileStatus, read: () => Buffer | undefined) => {
    if (isIgnored(path) || SKIPPED_FILE_NAMES.has(posix.basename(path))) return;
    const content = read();
    if (!content) return;
    scannedPaths.add(path);
    for (const detection of detect(path, content, now)) findings.push(toFinding(detection, path, status));
  };

  if (!repoRoot) {
    walk(directory, (absolutePath) =>
      scanFile(toPosix(relative(root, absolutePath)), FileStatus.Filesystem, () => readRegularFile(absolutePath)),
    );
  } else {
    const prefix = toPosix(relative(repoRoot, directory));
    const tracked = listTrackedFiles(repoRoot, prefix);
    // A key deleted or edited out locally is still committed until that change is committed too,
    // so for those files the index copy is scanned, and the working copy only for what is new.
    const changed = listChangedFiles(repoRoot, prefix);
    const indexCopies = readBlobs(
      repoRoot,
      [...changed].flatMap((path) => tracked.get(path) ?? []),
    );
    for (const [path, blob] of tracked) {
      const workingCopy = () => readRegularFile(join(repoRoot, path));
      if (changed.has(path)) {
        scanFile(path, FileStatus.Tracked, () => withinSizeLimit(indexCopies.get(blob)));
        scanFile(path, FileStatus.Modified, workingCopy);
      } else {
        scanFile(path, FileStatus.Tracked, workingCopy);
      }
    }
    for (const path of listUntrackedFiles(repoRoot, prefix)) {
      scanFile(path, FileStatus.Untracked, () => readRegularFile(join(repoRoot, path)));
    }
    const committed = new Set(findings.filter((f) => f.status === FileStatus.Tracked).map(findingKey));
    findings = findings.filter((f) => f.status !== FileStatus.Modified || !committed.has(findingKey(f)));

    if (options.history ?? true) {
      isShallowClone = isShallowRepository(repoRoot);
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
  return {
    root,
    isGitRepo: repoRoot !== undefined,
    isShallowClone,
    filesScanned: scannedPaths.size,
    historyObjectsScanned,
    findings,
  };
}
