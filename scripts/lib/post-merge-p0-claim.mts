/**
 * Who holds a P0's single-owner pid-file claim (`<state>/post-merge-p0/<id>.pid`), as an explicit handover.
 *
 * `dispatchOne` (post-merge-p0-dispatch.mts) takes the claim as the short-lived CLAIMANT (brief, lint, DAG manifest,
 * spawn) and hands it to the detached attempt SUPERVISOR (post-merge-p0-widen.mts) right after a successful spawn,
 * before it waits for the dispatcher's start marker. That wait is a liveness window extended by CPU progress
 * (process-group-liveness.mts) and can last many minutes; a merge-queue daemon restart inside it kills the
 * claimant while the detached supervisor survives. If the claim still named the claimant, the next pass would reclaim
 * and start a second supervisor on the same `agents/fix-p0-*` branch (2026-12-17). So the lock always names the
 * longest-lived owner: the claimant only until spawn, the supervisor from then on. A start failure kills the
 * supervisor's process group first and only then releases the claim.
 *
 * Fail-closed reclaim (`findLiveP0Supervisor`): a dead holder is reclaimable only when no supervisor of the same id is
 * alive. The probe matches the exact argv prefix `p0SupervisorArgv` spawns (`<widen.mts> --id <id> --state-dir <dir>
 * --`) in `/proc/<pid>/cmdline`. That process is the supervisor whether it runs inside its own `kovo-pmr-` scope
 * (`systemd-run --scope` execs it in place) or unscoped. An unreadable `/proc` is reported, never read as "none".
 * macOS has the same arguments from `ps`, joined by spaces, so there the prefix is searched as joined text.
 */
import { readFileSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import type { OwnerAlive } from './boot-safe-lock.mts'
import { hostSystem, readMacCommands } from './host-counters.mts'
import { safeKillGroupNote } from './merge-infra-safe-kill.mts'
import {
  type IsAlive,
  type PidLockPaths,
  acquirePidLock,
  readLivePidLockHolder,
  readPidLockHolder,
  releasePidLock,
  transferPidLock,
} from './pid-claim.mts'

/** Attempt supervisor (post-merge-p0-widen.mts): runs the dispatcher argv and owns the claim across both attempts. */
const P0_SUPERVISOR = fileURLToPath(new URL('./post-merge-p0-widen.mts', import.meta.url))
export function p0SupervisorArgv(id: string, dir: string, argv: readonly string[]): string[] {
  return [P0_SUPERVISOR, '--id', id, '--state-dir', dir, '--', ...argv]
}

/** The claimant: the `dispatchOne` process, between claim and spawn only. */
export interface P0Claimant {
  readonly kind: 'claimant'
  readonly pid: number
}
/** The detached attempt supervisor: owns the claim from its spawn until it exits (or the P0 closes). */
export interface P0Supervisor {
  readonly kind: 'supervisor'
  readonly pid: number
}
export type P0ClaimHolder = P0Claimant | P0Supervisor

export type P0ClaimTake =
  | { readonly kind: 'claimed'; readonly holder: P0Claimant }
  | { readonly kind: 'held'; readonly pid: number }

/**
 * The claim's holder pid while it is still the live process that claimed it (the claim's boot-safe owner identity;
 * `isAlive` judges it with that recorded owner), else null: dead, reused after a reboot / on this boot, missing or unparsable.
 */
export function liveP0ClaimHolder(paths: PidLockPaths, isAlive: OwnerAlive): number | null {
  return readLivePidLockHolder(paths.pidFile, isAlive)
}

/** Take the claim as this process (the claimant); `isAlive` decides whether the current holder still owns it. */
export function takeP0Claim(paths: PidLockPaths, isAlive: IsAlive): P0ClaimTake {
  const { pid } = process
  return acquirePidLock(paths, { pid, isAlive })
    ? { kind: 'claimed', holder: { kind: 'claimant', pid } }
    : { kind: 'held', pid: readPidLockHolder(paths.pidFile) }
}

export type P0ClaimHandover =
  | { readonly kind: 'handed'; readonly holder: P0Supervisor }
  | { readonly kind: 'lost'; readonly holder: number }

/** Claimant -> supervisor, atomically; `lost` when the claim file no longer names the claimant. */
export function handOverP0Claim(
  paths: PidLockPaths,
  from: P0Claimant,
  supervisorPid: number,
): P0ClaimHandover {
  return transferPidLock(paths, { from: from.pid, to: supervisorPid })
    ? { kind: 'handed', holder: { kind: 'supervisor', pid: supervisorPid } }
    : { kind: 'lost', holder: readPidLockHolder(paths.pidFile) }
}

/** Release the claim only while `holder` still owns it. */
export function releaseP0Claim(paths: PidLockPaths, holder: P0ClaimHolder): void {
  releasePidLock(paths, { pid: holder.pid })
}

export type P0SupervisorScan =
  | { readonly kind: 'live'; readonly pid: number }
  | { readonly kind: 'none' }
  | { readonly kind: 'unreadable'; readonly reason: string }

const PROC_ROOT = '/proc'
const errCode = (err: unknown): string =>
  (err as NodeJS.ErrnoException | null)?.code ?? (err instanceof Error ? err.message : String(err))

const hasRun = (hay: readonly string[], needle: readonly string[]): boolean => {
  for (let i = 0; i + needle.length <= hay.length; i++)
    if (needle.every((tok, j) => hay[i + j] === tok)) return true
  return false
}

function findMacP0Supervisor(needle: readonly string[]): P0SupervisorScan {
  const text = needle.join(' ')
  // `ps` prints any other byte as an escape: the search would find nothing and read as "none".
  if (/[^\x20-\x7e]|\\/.test(text))
    return { kind: 'unreadable', reason: `ps cannot print ${JSON.stringify(text)} as it is` }
  try {
    for (const [pid, { args }] of readMacCommands())
      if (pid !== process.pid && ` ${args} `.includes(` ${text} `)) return { kind: 'live', pid }
  } catch (err) {
    return { kind: 'unreadable', reason: `ps unreadable: ${errCode(err)}` }
  }
  return { kind: 'none' }
}

/** A live supervisor process of P0 `id` under `stateDir` (module doc), or none, or why the host could not say. */
function findLiveP0Supervisor(id: string, stateDir: string): P0SupervisorScan {
  const needle = p0SupervisorArgv(id, stateDir, [])
  if (hostSystem() === 'darwin') return findMacP0Supervisor(needle)
  let names: string[]
  try {
    names = readdirSync(PROC_ROOT)
  } catch (err) {
    return { kind: 'unreadable', reason: `${PROC_ROOT} unreadable: ${errCode(err)}` }
  }
  for (const name of names) {
    const pid = Number(name)
    if (!Number.isInteger(pid) || pid <= 0 || pid === process.pid) continue
    let cmdline: string
    try {
      cmdline = readFileSync(join(PROC_ROOT, name, 'cmdline'), 'utf8')
    } catch (err) {
      const code = errCode(err)
      // Exited mid-scan, or another uid's process: a supervisor this host spawned shares our uid and is readable.
      if (code === 'ENOENT' || code === 'ESRCH' || code === 'EACCES' || code === 'EPERM') continue
      return { kind: 'unreadable', reason: `${PROC_ROOT}/${name}/cmdline unreadable: ${code}` }
    }
    if (hasRun(cmdline.split('\0'), needle)) return { kind: 'live', pid }
  }
  return { kind: 'none' }
}

/**
 * A dead claim holder: is a supervisor of the same id still alive? `live` renames the claim to it (the lock names the
 * live owner from now on; a lost replace means someone else's claim, which the next pass judges on its own).
 */
export function adoptLiveP0Supervisor(
  paths: PidLockPaths,
  { id, stateDir, dead }: { id: string; stateDir: string; dead: number },
): P0SupervisorScan {
  const scan = findLiveP0Supervisor(id, stateDir)
  if (scan.kind === 'live') transferPidLock(paths, { from: dead, to: scan.pid })
  return scan
}

/** Start failure after the handover: kill the supervisor's process group, then release its claim. */
export function abandonP0Supervisor(
  paths: PidLockPaths,
  holder: P0Supervisor,
): { readonly kind: 'released' } | { readonly kind: 'kept'; readonly note: string } {
  const note = safeKillGroupNote(holder.pid, 'SIGTERM')
  // A refused kill leaves a possibly live supervisor: it keeps the claim (owned), never a second dispatch.
  if (note) return { kind: 'kept', note }
  releaseP0Claim(paths, holder)
  return { kind: 'released' }
}
