/**
 * Lockfile-hash auto-heal for remote pool workers' `worker/node_modules` (HOST-BOOKKEEPING-AUTOMATIONS: d).
 *
 * A remote shared checkout (`$REMOTE_REPO`, whose `worker/node_modules` every per-job worktree symlinks) goes
 * stale whenever `worker/package-lock.json` changes upstream or the install was never run. The heal is keyed on
 * the SHA-256 of the lockfile: after a successful `npm run worker:install` the hash is stamped into
 * `worker/node_modules/.kovo-lock-hash`, and a later check is a no-op while `just-bash` exists and the stamp
 * matches. The remote command takes an exclusive `flock` on `.kovo-worker-install.lock` in the shared checkout
 * and re-checks under it, so concurrent remote jobs install at most once and never race on `node_modules`.
 */
import { createHash } from 'node:crypto'
import fs from 'node:fs'
import { join } from 'node:path'

import { shellQuote } from './pool-remote-run.mts'

/** Stamp file (inside `worker/node_modules`) holding the lock hash of the last successful install. */
const WORKER_LOCK_HASH_STAMP = 'worker/node_modules/.kovo-lock-hash'
/** Sentinel dependency whose absence means the worker install never completed. */
const WORKER_SENTINEL_DEP_DIR = 'worker/node_modules/just-bash'
/** Install lock file, relative to the shared remote checkout. */
const WORKER_INSTALL_LOCK_FILE = '.kovo-worker-install.lock'

const LOCK_HASH_SOURCES = ['worker/package-lock.json', 'worker/package.json'] as const
const SHA256_HEX_RE = /^[0-9a-f]{64}$/

/** SHA-256 hex of `worker/package-lock.json`, falling back to `worker/package.json`; throws when neither exists. */
export function computeWorkerLockHash(repoDir: string): string {
  for (const rel of LOCK_HASH_SOURCES) {
    let bytes: Buffer
    try {
      bytes = fs.readFileSync(join(repoDir, rel))
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') continue
      throw error
    }
    return createHash('sha256').update(bytes).digest('hex')
  }
  throw new Error(
    `computeWorkerLockHash: neither ${LOCK_HASH_SOURCES.join(' nor ')} exists under ${repoDir}`,
  )
}

export interface WorkerDepsCheck {
  readonly repoDir: string
  readonly expectedHash: string
}

/** True when `worker/node_modules/just-bash` is missing or the install stamp differs from `expectedHash`. */
export function needsWorkerDepsInstall({ repoDir, expectedHash }: WorkerDepsCheck): boolean {
  assertSha256Hex(expectedHash)
  if (!fs.existsSync(join(repoDir, WORKER_SENTINEL_DEP_DIR))) return true
  let stamp: string
  try {
    stamp = fs.readFileSync(join(repoDir, WORKER_LOCK_HASH_STAMP), 'utf8')
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return true
    throw error
  }
  return stamp.trim() !== expectedHash
}

export interface RemoteWorkerDepsHealCmdInput {
  /** Absolute path of the SHARED remote checkout (not a per-job worktree that symlinks its node_modules). */
  readonly remoteRepoDir: string
  readonly expectedHash: string
}

/**
 * Single-line POSIX sh command for ssh: an unlocked fast-path check (no-op when current), else an exclusive
 * `flock` on `.kovo-worker-install.lock`, a re-check under the lock, `npm run worker:install`, and an atomic
 * (tmp + rename) stamp write that only happens after the install succeeded. Exits non-zero on install failure.
 */
export function buildRemoteWorkerDepsHealCmd({
  remoteRepoDir,
  expectedHash,
}: RemoteWorkerDepsHealCmdInput): string {
  assertSha256Hex(expectedHash)
  if (remoteRepoDir.length === 0 || /[\0\r\n]/.test(remoteRepoDir)) {
    throw new Error(
      'buildRemoteWorkerDepsHealCmd: remoteRepoDir must be a non-empty single-line path',
    )
  }
  const hash = shellQuote(expectedHash)
  const stamp = shellQuote(WORKER_LOCK_HASH_STAMP)
  const stampTmp = shellQuote(`${WORKER_LOCK_HASH_STAMP}.tmp`)
  const current = `[ -d ${shellQuote(WORKER_SENTINEL_DEP_DIR)} ] && [ "$(cat ${stamp} 2>/dev/null)" = ${hash} ]`
  const locked =
    `if ${current}; then exit 0; fi; npm run worker:install && printf '%s\\n' ${hash} > ${stampTmp}` +
    ` && mv -f ${stampTmp} ${stamp}`
  return (
    `cd ${shellQuote(remoteRepoDir)} && { { ${current}; } ||` +
    ` flock ${shellQuote(WORKER_INSTALL_LOCK_FILE)} sh -c ${shellQuote(locked)}; }`
  )
}

function assertSha256Hex(value: string): void {
  if (!SHA256_HEX_RE.test(value))
    throw new Error('worker deps heal: expectedHash must be a lowercase SHA-256 hex digest')
}
