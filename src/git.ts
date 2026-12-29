import { execFileSync } from 'node:child_process';
import { posix } from 'node:path';
import { GIT_MAX_BUFFER, HISTORY_BLOB_LIMIT, SKIPPED_FILE_NAMES } from './constants.ts';

const GITLINK_MODE = '160000';
const SYMLINK_MODE = '120000';

function git(cwd: string, args: string[], input?: string): Buffer {
  return execFileSync('git', args, {
    cwd,
    maxBuffer: GIT_MAX_BUFFER,
    stdio: ['pipe', 'pipe', 'pipe'],
    // English messages, so findRepoRoot can tell "not a repository" from real failures.
    env: { ...process.env, LC_ALL: 'C' },
    ...(input !== undefined && { input }),
  });
}

function splitNul(output: Buffer): string[] {
  return output.toString('utf8').split('\0').filter(Boolean);
}

function pathspec(prefix: string): string[] {
  return prefix ? ['--', prefix] : [];
}

/**
 * The repository root containing `directory`, or undefined when git is missing or it isn't a repo.
 * Any other git failure (e.g. "dubious ownership" in a CI container) throws: silently falling back
 * to a folder scan would skip the history check and report a leaky repo as clean.
 */
export function findRepoRoot(directory: string): string | undefined {
  try {
    return git(directory, ['rev-parse', '--show-toplevel']).toString('utf8').trim();
  } catch (error) {
    const { code, stderr } = error as { code?: string; stderr?: Buffer };
    const message = stderr?.toString('utf8').trim() ?? '';
    if (code === 'ENOENT' || message.includes('not a git repository')) return undefined;
    throw new Error(`git failed in ${directory}: ${message || String(error)}`);
  }
}

/** A clone made with --depth (the actions/checkout default) has only part of the history. */
export function isShallowRepository(root: string): boolean {
  return git(root, ['rev-parse', '--is-shallow-repository']).toString('utf8').trim() === 'true';
}

/**
 * Tracked regular files under `prefix`, mapped to their blob IDs. Symlinks and submodules are
 * left out: following a symlink could read files outside the repository.
 */
export function listTrackedFiles(root: string, prefix: string): Map<string, string> {
  const files = new Map<string, string>();
  for (const entry of splitNul(git(root, ['ls-files', '--stage', '-z', ...pathspec(prefix)]))) {
    // "<mode> <blob> <stage>\t<path>"
    const tab = entry.indexOf('\t');
    const [mode, blob] = entry.slice(0, tab).split(' ');
    if (!blob || mode === GITLINK_MODE || mode === SYMLINK_MODE) continue;
    files.set(entry.slice(tab + 1), blob);
  }
  return files;
}

/** Tracked files whose working copy differs from the index: unstaged edits and deletions. */
export function listChangedFiles(root: string, prefix: string): Set<string> {
  return new Set(splitNul(git(root, ['ls-files', '--modified', '-z', ...pathspec(prefix)])));
}

/** Files that are neither tracked nor ignored. */
export function listUntrackedFiles(root: string, prefix: string): string[] {
  return splitNul(git(root, ['ls-files', '--others', '--exclude-standard', '-z', ...pathspec(prefix)]));
}

/**
 * Blobs reachable from any ref whose path matches `isCandidate`, excluding `knownBlobs`
 * (already scanned from the working tree). Returns blob ID → path.
 */
export function listHistoryBlobs(
  root: string,
  prefix: string,
  isCandidate: (path: string) => boolean,
  knownBlobs: Set<string>,
): Map<string, string> {
  const blobs = new Map<string, string>();
  const output = git(root, ['rev-list', '--all', '--objects', `--filter=blob:limit=${HISTORY_BLOB_LIMIT}`]);
  for (const line of output.toString('utf8').split('\n')) {
    // "<object id> <path>"; commits have no path.
    const space = line.indexOf(' ');
    if (space === -1) continue;
    const id = line.slice(0, space);
    const path = line.slice(space + 1);
    if (knownBlobs.has(id) || blobs.has(id)) continue;
    if (prefix && !path.startsWith(`${prefix}/`)) continue;
    if (SKIPPED_FILE_NAMES.has(posix.basename(path)) || path.includes('node_modules/')) continue;
    if (isCandidate(path)) blobs.set(id, path);
  }
  return blobs;
}

/** Reads many blobs through one `git cat-file --batch` process. Trees and missing objects are skipped. */
export function readBlobs(root: string, ids: string[]): Map<string, Buffer> {
  const blobs = new Map<string, Buffer>();
  if (ids.length === 0) return blobs;
  const output = git(root, ['cat-file', '--batch'], `${ids.join('\n')}\n`);
  let offset = 0;
  while (offset < output.length) {
    const headerEnd = output.indexOf(10, offset);
    if (headerEnd === -1) break;
    // "<id> <type> <size>" or "<id> missing"
    const [id, type, size] = output.subarray(offset, headerEnd).toString('utf8').split(' ');
    offset = headerEnd + 1;
    if (size === undefined || id === undefined) continue;
    const length = Number(size);
    if (type === 'blob') blobs.set(id, output.subarray(offset, offset + length));
    offset += length + 1;
  }
  return blobs;
}

export interface IntroducingCommit {
  shortHash: string;
  /** Position in topological order, oldest first, so commits made in the same second still sort correctly. */
  position: number;
}

/**
 * The oldest commit that added each of `blobs`, found in one pass over the history
 * (a `git log --find-object` per blob is slow when a file has hundreds of versions).
 */
export function findIntroducingCommits(root: string, blobs: Set<string>): Map<string, IntroducingCommit> {
  const commits = new Map<string, IntroducingCommit>();
  const output = git(root, [
    'log',
    '--all',
    '--topo-order',
    '--reverse',
    '--root',
    '--no-renames',
    '--raw',
    '--no-abbrev',
    '--format=commit %H',
  ]);
  const found = new Map<string, { hash: string; position: number }>();
  let current: { hash: string; position: number } | undefined;
  let position = 0;
  for (const line of output.toString('utf8').split('\n')) {
    if (line.startsWith('commit ')) {
      current = { hash: line.slice('commit '.length), position: position++ };
    } else if (line.startsWith(':') && current) {
      // ":<old mode> <new mode> <old blob> <new blob> <status>\t<path>"
      const blob = line.split(' ')[3];
      if (blob && blobs.has(blob) && !found.has(blob)) found.set(blob, current);
    }
  }
  // --no-abbrev also lengthens %h, so short hashes are resolved separately, once per commit.
  // Through stdin: thousands of hashes as arguments would hit the OS argument limit.
  const hashes = [...new Set([...found.values()].map(({ hash }) => hash))];
  if (hashes.length === 0) return commits;
  const shortHashes = git(root, ['log', '--no-walk=unsorted', '--stdin', '--format=%h'], `${hashes.join('\n')}\n`)
    .toString('utf8')
    .trim()
    .split('\n');
  const shortHashOf = new Map(hashes.map((hash, index) => [hash, shortHashes[index] ?? hash]));
  for (const [blob, { hash, position }] of found) {
    commits.set(blob, { shortHash: shortHashOf.get(hash) ?? hash, position });
  }
  return commits;
}
