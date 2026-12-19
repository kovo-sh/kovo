/**
 * The ONE `main-red.lock` read / write / clear primitive (failure class: a lock's identity drifts across rewrites of
 * the same red, or a writer clears a red lock someone else stamped — a manual `--set-red-lock`, a
 * `merge_batch_main_red` verdict, or a CI lock stamped for another run).
 *
 * Identity: `stampRedLock` writes a `lockId=rl-<24 hex>` line once, when it creates a lock, and preserves it on every
 * rewrite of that lock by the same writer (`source=`; the CI writers `CI_LOCK_SOURCES` are one writer), so a bisect
 * re-stamp or a new failing-tests list keeps the id. A different writer's stamp replaces the lock (fresh id). `readRedLock` returns a typed identity: `stamped` (the
 * id) or `legacy` (a lock written before ids, or with a malformed id: sha256 of its exact text). `redLockToken` is the
 * identity's one string form (`rl-…` or the 64-hex digest) for CLIs (`merge-batch --clear-red-lock-if <token>`) and
 * records (merge-train-red-revert attempt keys).
 *
 * Clear: `clearRedLockById` compare-and-clears on the token only; `clearOwnedRedLock` is the operator waiver's exact
 * snapshot compare (BH20-02: `--clear-red-lock` waives only the inode + bytes it observed). Both take the lock with
 * one atomic rename, judge the taken file, and put back a lock they do not own — never a read-then-unlink race.
 *
 * Every write or delete of a main-red lock under scripts/ (JS/TS and shell) goes through this module (static guards:
 * tests/main-red-lock-delete-guard.test.ts; tests/main-red-lock-takeover-guard.test.ts — no script stamps `replace`
 * or lands with a bare `--clear-red-lock`); merge-stream.sh uses the CLI below. An automated writer stamps `create` /
 * `refresh-own`; only an operator hold (`hold`: merge-stream `--set-red-lock`, no `source=`) takes over another lock.
 *
 *   node scripts/lib/main-red-lock-ownership.mts stamp --file <lock> --mode replace|create|refresh-own  (body on stdin)
 *   node scripts/lib/main-red-lock-ownership.mts hold --file <lock>  (operator hold body on stdin: replace, no source=)
 *   node scripts/lib/main-red-lock-ownership.mts identity --file <lock>  (one read: `<token> <inode>:<sha256>`)
 *   node scripts/lib/main-red-lock-ownership.mts clear --file <lock> --id <token>
 *   node scripts/lib/main-red-lock-ownership.mts clear --file <lock> --exact <inode>:<sha256>
 *   node scripts/lib/main-red-lock-ownership.mts clear --file <lock> --ci-run <runId>  (only a CI-sourced lock of that run)
 */
import { createHash, randomBytes } from 'node:crypto'
import {
  existsSync,
  linkSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { dirname } from 'node:path'
import { pathToFileURL } from 'node:url'

/** A red lock's identity: the stamped `lockId=` line, or (pre-id / malformed id) the sha256 of its exact text. */
export type RedLockIdentity =
  | { readonly kind: 'stamped'; readonly lockId: string }
  | { readonly kind: 'legacy'; readonly digest: string }

/** main-red.lock as it is on disk: inode + exact text, its identity, and the `source=` / `sha=` / CI runId fields. */
export interface RedLock {
  readonly ino: string
  readonly text: string
  readonly identity: RedLockIdentity
  /** `redLockToken(identity)`. */
  readonly token: string
  /** `source=` ('' for a manual `--set-red-lock` lock). */
  readonly source: string
  readonly sha: string
  /** `source=ci_check|ci_auto_heal`; false for manual `--set-red-lock` and `merge_batch_main_red` locks. */
  readonly ciSourced: boolean
  readonly runId: string | null
}

/**
 * `create`: only when no lock exists (create-only link). `refresh-own`: create, or rewrite a lock of the same writer
 * (id kept); another writer's lock stays byte-identical. `replace`: create or overwrite whatever is there (id kept iff
 * the old lock is the same writer's). Writer: the `source=` value, all `CI_LOCK_SOURCES` counting as one.
 */
export type RedLockStampMode = 'create' | 'refresh-own' | 'replace'
export type RedLockStampResult =
  | { readonly outcome: 'created'; readonly lockId: string }
  /** Same-writer rewrite: the old lock's id kept. */
  | { readonly outcome: 'rewritten'; readonly lockId: string }
  /** `replace` over another writer's lock: fresh id. */
  | { readonly outcome: 'replaced'; readonly lockId: string }
  | { readonly outcome: 'kept'; readonly lock: RedLock }

const LOCK_ID_LINE_RE = /^lockId=.*\n?/gm
const LOCK_ID_RE = /^lockId=(rl-[0-9a-f]{24})$/m
const TOKEN_RE = /^(?:rl-[0-9a-f]{24}|[0-9a-f]{64})$/
const SOURCE_RE = /^source=(\S+)$/m
const LOCK_RUN_ID_RE = /^reason=CI \S+ run #(\d+) concluded\b/m
/**
 * CI lock writers (merge-stream red_lock_auto_clear parity): a CI verdict may retire their locks, and both stamp the
 * failing tests (`redLockFields`), so merge-train-red-revert bisects them. `ci_check`: merge-stream.sh;
 * `ci_auto_heal`: ci-auto-heal.mjs.
 */
export const CI_LOCK_SOURCES: ReadonlySet<string> = new Set(['ci_check', 'ci_auto_heal'])

/**
 * Automated red-signal writers whose lock a CI heal may waive when its fix lands: the CI verdict writers plus the
 * merge train's red-main verdict (`merge_batch_main_red`: merge-batch-main-red.mts `MAIN_RED_LOCK_SOURCE`, a literal
 * here because that module imports this one). A manual `--set-red-lock` hold (no `source=`), `source=manual` /
 * operator, or any unknown writer is a freeze only an operator lifts.
 */
const HEAL_WAIVABLE_SOURCES: ReadonlySet<string> = new Set([
  ...CI_LOCK_SOURCES,
  'merge_batch_main_red',
])

/** Whether a CI heal may land over `lock` (`--clear-red-lock-if <token>`): only a CI / merge-train signal's lock. */
export function ciHealMayWaiveRedLock(lock: RedLock): boolean {
  return HEAL_WAIVABLE_SOURCES.has(lock.source)
}

/** A lock's writer: its `source=`, the CI verdict writers (one red, one id across both) folded together. */
const writerOf = (source: string) => (CI_LOCK_SOURCES.has(source) ? 'ci' : `source:${source}`)

const sha256 = (text: string) => createHash('sha256').update(text, 'utf8').digest('hex')

/** The identity's one string form: `rl-<24 hex>` (stamped) or the 64-hex text digest (legacy). */
function redLockToken(id: RedLockIdentity): string {
  switch (id.kind) {
    case 'stamped':
      return id.lockId
    case 'legacy':
      return id.digest
    default: {
      const never: never = id
      throw new Error(`unknown red lock identity ${JSON.stringify(never)}`)
    }
  }
}

/** Whether `s` is a red lock token (`--clear-red-lock-if` / `clear --id` argument validation). */
export function isRedLockToken(s: string): boolean {
  return TOKEN_RE.test(s)
}

function parseRedLock(ino: string, text: string): RedLock {
  const lockId = LOCK_ID_RE.exec(text)?.[1]
  const identity: RedLockIdentity = lockId
    ? { kind: 'stamped', lockId }
    : { kind: 'legacy', digest: sha256(text) }
  const source = SOURCE_RE.exec(text)?.[1] ?? ''
  const sha = /^sha=([0-9a-f]{7,40})$/m.exec(text)?.[1] ?? ''
  const runId = LOCK_RUN_ID_RE.exec(text)?.[1] ?? null
  const ciSourced = CI_LOCK_SOURCES.has(source)
  return { ino, text, identity, token: redLockToken(identity), source, sha, ciSourced, runId }
}

const isEnoent = (err: unknown) => (err as NodeJS.ErrnoException)?.code === 'ENOENT'

/** main-red.lock as it is on disk now (null when absent). */
export function readRedLock(lockFile: string): RedLock | null {
  try {
    const st = statSync(lockFile, { bigint: true })
    return parseRedLock(st.ino.toString(), readFileSync(lockFile, 'utf8'))
  } catch (err) {
    if (isEnoent(err)) return null
    throw err
  }
}

const sideFile = (lockFile: string, tag: string) =>
  `${lockFile}.${tag}.${process.pid}.${randomBytes(4).toString('hex')}`

/** Create-only link of `from` as the lock (false: a lock exists). */
function linkAsLock(from: string, lockFile: string): boolean {
  try {
    linkSync(from, lockFile)
    return true
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === 'EEXIST') return false
    throw err
  }
}

/**
 * Atomic compare-and-swap: take the lock with one rename, judge the taken file with `owns`, then either retire it
 * (`next` null: clear; else create-only link `next` as the new lock) or put it back. A lock stamped by another writer
 * while this one held the taken file wins over both (reported on stderr). Returns whether `owns` accepted the lock.
 */
function swapRedLock(
  lockFile: string,
  owns: (cur: RedLock) => boolean,
  next: string | null,
): boolean {
  const taken = sideFile(lockFile, 'take')
  try {
    renameSync(lockFile, taken)
  } catch (err) {
    if (isEnoent(err)) return false
    throw err
  }
  try {
    const st = statSync(taken, { bigint: true })
    const cur = parseRedLock(st.ino.toString(), readFileSync(taken, 'utf8'))
    const ok = owns(cur)
    const replacement = ok ? next : taken
    if (replacement !== null && !linkAsLock(replacement, lockFile))
      process.stderr.write(
        `MAIN_RED_LOCK_SUPERSEDED file=${lockFile} token=${cur.token} reason=stamped_during_swap\n`,
      )
    return ok
  } finally {
    rmSync(taken, { force: true })
  }
}

/** Remove the lock only when `owns` accepts it as it is on disk (operator waiver: exact snapshot compare). */
export function clearOwnedRedLock(lockFile: string, owns: (cur: RedLock) => boolean): boolean {
  return swapRedLock(lockFile, owns, null)
}

/** Compare-and-clear on the lock id: remove the lock only while its token is `token`; any other lock stays. */
export function clearRedLockById(lockFile: string, token: string): boolean {
  return swapRedLock(lockFile, cur => cur.token === token, null)
}

/**
 * Stamp `body` (`key=value` lines; any `lockId=` line in it is dropped) as main-red.lock under `mode`, appending
 * `lockId=` — a fresh id on create / a different writer's replace, the old lock's id on a same-source rewrite.
 */
export function stampRedLock(
  lockFile: string,
  body: string,
  mode: RedLockStampMode,
): RedLockStampResult {
  const clean = body.replace(LOCK_ID_LINE_RE, '')
  const head = clean === '' || clean.endsWith('\n') ? clean : `${clean}\n`
  const source = SOURCE_RE.exec(head)?.[1] ?? ''
  const fresh = `rl-${randomBytes(12).toString('hex')}`
  mkdirSync(dirname(lockFile), { recursive: true })
  for (;;) {
    const cur = readRedLock(lockFile)
    const sameWriter = cur !== null && writerOf(cur.source) === writerOf(source)
    if (cur && mode === 'create') return { outcome: 'kept', lock: cur }
    if (cur && mode === 'refresh-own' && !sameWriter) return { outcome: 'kept', lock: cur }
    const keep = sameWriter && cur.identity.kind === 'stamped' ? cur.identity.lockId : null
    const lockId = keep ?? fresh
    const tmp = sideFile(lockFile, 'tmp')
    try {
      writeFileSync(tmp, `${head}lockId=${lockId}\n`, { mode: 0o644 })
      if (!cur) {
        if (linkAsLock(tmp, lockFile)) return { outcome: 'created', lockId }
        continue // stamped between the read and the link: judge that lock
      }
      if (mode === 'replace' && !sameWriter) {
        renameSync(tmp, lockFile)
        return { outcome: 'replaced', lockId }
      }
      // Same-writer rewrite: only while the lock is still the one just read (else re-judge the newcomer).
      if (swapRedLock(lockFile, d => d.ino === cur.ino && d.text === cur.text, tmp))
        return { outcome: 'rewritten', lockId }
    } finally {
      rmSync(tmp, { force: true })
    }
  }
}

/** ci-auto-heal's one ownership predicate: a CI-sourced lock that `claims` (this runId / a sha the green run covers). */
export function ciOwnsRedLock(
  lock: RedLock | null,
  claims: (lock: RedLock) => boolean,
): lock is RedLock {
  return Boolean(lock?.ciSourced && claims(lock))
}

/**
 * Clear the snapshot `lock` iff ci-auto-heal owns it and the file still carries its id with a claim that still holds
 * (a same-id re-stamp for another CI run stays) (`dry`: report only).
 */
export function clearCiRedLock(
  lockFile: string,
  lock: RedLock | null,
  claims: (lock: RedLock) => boolean,
  dry: boolean,
): boolean {
  if (!ciOwnsRedLock(lock, claims)) return false
  return (
    dry ||
    clearOwnedRedLock(lockFile, cur => cur.token === lock.token && ciOwnsRedLock(cur, claims))
  )
}

/** merge-stream.sh's exact-snapshot identity (`red_lock_identity`: `<inode>:<sha256>`). */
const exactIdentity = (cur: RedLock) => `${cur.ino}:${sha256(cur.text)}`

function cli(argv: readonly string[]): number {
  const [cmd, ...rest] = argv
  const flags = new Map<string, string>()
  for (let i = 0; i < rest.length; i += 2) {
    const key = rest[i]
    const val = rest[i + 1]
    if (!key?.startsWith('--') || val === undefined) throw new Error(`bad argument '${key ?? ''}'`)
    flags.set(key.slice(2), val)
  }
  const file = flags.get('file')
  if (!file) throw new Error('--file <main-red.lock> is required')
  if (cmd === 'identity') {
    const cur = readRedLock(file)
    if (cur) process.stdout.write(`${cur.token} ${exactIdentity(cur)}\n`)
    return 0
  }
  if (cmd === 'stamp' || cmd === 'hold') {
    const mode = cmd === 'hold' ? 'replace' : flags.get('mode')
    if (mode !== 'create' && mode !== 'refresh-own' && mode !== 'replace')
      throw new Error(`--mode create|refresh-own|replace (got '${mode ?? ''}')`)
    const body = readFileSync(0, 'utf8')
    // A takeover is an operator act: a hold carrying a writer's source= would hand it to that writer's clear paths.
    if (cmd === 'hold' && SOURCE_RE.test(body))
      throw new Error('hold: an operator hold carries no source= line')
    const r = stampRedLock(file, body, mode)
    const id = r.outcome === 'kept' ? r.lock.token : r.lockId
    process.stdout.write(`${r.outcome} ${id}\n`)
    return 0
  }
  if (cmd === 'clear') {
    const id = flags.get('id')
    const exact = flags.get('exact')
    const ciRun = flags.get('ci-run')
    if ([id, exact, ciRun].filter(v => v !== undefined).length !== 1)
      throw new Error(
        'clear needs exactly one of --id <token> | --exact <inode>:<sha256> | --ci-run <runId>',
      )
    if (id !== undefined && !isRedLockToken(id)) throw new Error(`invalid lock token '${id}'`)
    if (ciRun !== undefined && !/^\d+$/.test(ciRun)) throw new Error(`invalid CI run id '${ciRun}'`)
    // --ci-run: the writer check lives here, never in the caller's reason-text match — a lock stamped by another
    // writer (operator hold, merge_batch_main_red) whose reason quotes the run stays.
    const cleared =
      id !== undefined
        ? clearRedLockById(file, id)
        : exact !== undefined
          ? clearOwnedRedLock(file, cur => exactIdentity(cur) === exact)
          : clearCiRedLock(file, readRedLock(file), cur => cur.runId === ciRun, false)
    process.stdout.write(cleared ? 'cleared\n' : 'kept\n')
    return cleared ? 0 : 1
  }
  throw new Error(`unknown command '${cmd ?? ''}' (stamp | hold | identity | clear)`)
}

const entry = process.argv[1]
if (entry && existsSync(entry) && import.meta.url === pathToFileURL(realpathSync(entry)).href) {
  try {
    process.exitCode = cli(process.argv.slice(2))
  } catch (err) {
    process.stderr.write(`main-red-lock-ownership: ${(err as Error).message}\n`)
    process.exitCode = 2
  }
}
