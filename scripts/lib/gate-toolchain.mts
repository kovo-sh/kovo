/**
 * The gate host's toolchain identity (moved out of the retired whole-gate tree cache, GATE-CACHE S3): the key part of
 * every gate unit cache entry (`gate-unit-cache.mts` `Toolchain`) and of the check memo (`gate-memo.mts`), plus the
 * TypeScript version probe `gate-toolchain-attestation.mts` reports.
 *   - `deps`: sha256 of the npm hidden lockfiles (`node_modules/.package-lock.json`,
 *     `worker/node_modules/.package-lock.json`) of the checkout whose dependency trees the gate worktree links (a host
 *     `npm ci` onto other packages invalidates every PASS recorded against the old trees);
 *   - `ts`: the installed TypeScript version (`absent` when not installed);
 *   - `node`: this process's Node version;
 *   - `day`: the UTC date bucket, so a PASS never outlives the day it ran on (a `tests/QUARANTINE.json` entry that
 *     expires at the day boundary re-gates instead of riding a stale PASS). Kept through Slice 3 (council blocker 5).
 */
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'

/** npm hidden lockfiles describing the dependency trees a gate worktree links (scripts/lib/link-worktree-deps.mts). */
const INSTALLED_LOCKFILES = [
  'node_modules/.package-lock.json',
  'worker/node_modules/.package-lock.json',
]
/** The installed compiler's manifest (the version `incremental-tsc.mts` keys its cache on). */
const TYPESCRIPT_MANIFEST = 'node_modules/typescript/package.json'

/** Installed-deps digest, TypeScript version, Node version and UTC date bucket (`YYYY-MM-DD`). */
export interface GateToolchain {
  deps: string
  ts: string
  node: string
  day: string
}

const sha256 = (s: string): string => createHash('sha256').update(s).digest('hex')

/** sha256 over each installed lockfile's sha256 (`absent` when the tree is not installed) in checkout `repo`. */
function installedDepsDigest(repo: string): string {
  const parts = INSTALLED_LOCKFILES.map(rel => {
    try {
      return `${rel}=${sha256(readFileSync(join(repo, rel), 'utf8'))}`
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') return `${rel}=absent`
      throw err
    }
  })
  return sha256(parts.join('\n'))
}

/** Installed TypeScript version in checkout `repo` (`absent` when the compiler is not installed). */
export function installedTypeScriptVersion(repo: string): string {
  let text: string
  try {
    text = readFileSync(join(repo, TYPESCRIPT_MANIFEST), 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return 'absent'
    throw err
  }
  const { version } = JSON.parse(text) as { version?: unknown }
  if (typeof version !== 'string' || !/^\S+$/.test(version))
    throw new Error(`gate-toolchain: ${TYPESCRIPT_MANIFEST} has no version`)
  return version
}

/** UTC calendar day of `now` (`YYYY-MM-DD`): the expiry granularity of `tests/QUARANTINE.json` entries. */
function utcDayBucket(now: number): string {
  return new Date(now).toISOString().slice(0, 10)
}

/** The toolchain of the checkout `repo` whose dependency trees gate worktrees link, at `now`. */
export function gateToolchain(repo: string, now: number = Date.now()): GateToolchain {
  return {
    deps: installedDepsDigest(repo),
    ts: installedTypeScriptVersion(repo),
    node: process.version,
    day: utcDayBucket(now),
  }
}
