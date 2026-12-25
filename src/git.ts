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
    ...(input !== undefined && { input }),
  });
}

function splitNul(output: Buffer): string[] {
  return output.toString('utf8').split('\0').filter(Boolean);
}

function pathspec(prefix: string): string[] {
  return prefix ? ['--', prefix] : [];
}

/** The repository root containing `directory`, or undefined when git is missing or it isn't a repo. */
export function findRepoRoot(directory: string): string | undefined {
  try {
    return git(directory, ['rev-parse', '--show-toplevel']).toString('utf8').trim();
  } catch {
    return undefined;
  }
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

/** The oldest commit that contains `blob`, i.e. where that file content was added. */
export function findIntroducingCommit(root: string, blob: string): { hash: string; shortHash: string } | undefined {
  try {
    const output = git(root, ['log', '--all', '--reverse', '--format=%H %h', `--find-object=${blob}`]);
    const [hash, shortHash] = output.toString('utf8').split('\n')[0]?.split(' ') ?? [];
    return hash && shortHash ? { hash, shortHash } : undefined;
  } catch {
    return undefined;
  }
}

/** Every commit's position, oldest first. Topological, so commits made in the same second still sort correctly. */
export function listCommitOrder(root: string): Map<string, number> {
  const hashes = git(root, ['rev-list', '--all', '--topo-order', '--reverse']).toString('utf8').split('\n');
  return new Map(hashes.filter(Boolean).map((hash, index) => [hash, index]));
}
