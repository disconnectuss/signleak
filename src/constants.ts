/** Signing files are tiny; anything bigger is skipped rather than read into memory. */
export const MAX_FILE_BYTES = 5 * 1024 * 1024;

/** Text checks (PEM headers, passwords) only run on files up to this size. */
export const MAX_TEXT_BYTES = 1024 * 1024;

/** History blobs above this size are skipped by `git rev-list --filter`. */
export const HISTORY_BLOB_LIMIT = '1m';

/** Bytes inspected to decide whether a file is binary. */
export const BINARY_SNIFF_BYTES = 8000;

export const GIT_MAX_BUFFER = 512 * 1024 * 1024;

/** History blobs read per `git cat-file` call: at HISTORY_BLOB_LIMIT each, a batch stays well under GIT_MAX_BUFFER. */
export const HISTORY_READ_BATCH = 256;

/** A provisioning profile or certificate expiring within this many days is reported as expiring soon. */
export const EXPIRY_WARNING_DAYS = 30;

/** Directories skipped when the target is not a git repo (in a repo, .gitignore decides). */
export const SKIPPED_DIRECTORIES = new Set([
  '.git',
  'node_modules',
  'Pods',
  'build',
  'dist',
  '.expo',
  '.gradle',
  'DerivedData',
]);

/** Generated files that change on every install and never hold signing material. */
export const SKIPPED_FILE_NAMES = new Set([
  'package-lock.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  'bun.lockb',
  'Podfile.lock',
]);

export const IGNORE_FILE_NAME = '.signleakignore';
