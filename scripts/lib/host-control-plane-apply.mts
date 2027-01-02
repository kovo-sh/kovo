/**
 * Apply half of `scripts/sync-host-control-plane.mts`: writes a planned reconcile onto the host and drives
 * `systemctl --user`, serialized across concurrent runs.
 *
 * Lost update this module closes: the main-landing bus spawns the sync detached on every matching landing, and an
 * operator can run it by hand. Two unserialized runs each read-modify-write `<state>/host-control-plane-pending.json`.
 * Run B can `daemon-reload` / `try-restart` before run A has written its unit files or removed a stale ExecStart
 * drop-in; when A's own activation then fails, A records the retry in the pending file and B (whose steps all
 * succeeded) removes the file afterwards. The stale unit is never retried: a content-unchanged rerun sees no drift.
 * `withHostSyncLock` holds one owner-checked lock (`scripts/lib/file-lock.mts`) across read -> plan -> apply, so the
 * pending file always reflects the last completed run.
 */
import { mkdirSync, rmSync } from 'node:fs'
import { spawnSync } from 'node:child_process'
import { join, dirname } from 'node:path'
import { writeFileAtomic } from '../../src/server/core/scratch/shared-plane-files.ts'
import type { HostControlPlanePlan } from '../sync-host-control-plane.mts'
import { withFileLockSync } from './file-lock.mts'
import { childVerdict, closeExit, foldInfraVerdict } from './merge-infra-verdict.mts'
import type { ChildExit, InfraVerdict } from './merge-infra-verdict.mts'

export const HOOKS_FILE = 'main-landing-hooks.json'
export const PENDING_FILE = 'host-control-plane-pending.json'
const SYNC_LOCK_FILE = 'host-control-plane-sync'
/** Physical wall-clock ceiling for one `systemctl --user` call (a hung user bus reads as a timeout fault). */
const SYSTEMCTL_TIMEOUT_MS = 30_000
/** Wall-clock allowance for the run's own file reads / writes on top of its systemctl calls. */
const SYNC_FS_SLACK_MS = 30_000

export interface HostPaths {
  readonly repoDir: string
  readonly stateDir: string
  readonly systemdDir: string
}

type Planned = Extract<HostControlPlanePlan, { kind: 'planned' }>

interface ActivationIntent {
  readonly units: readonly string[]
  readonly restart: readonly string[]
}

/**
 * Runs `fn` (read -> plan -> apply) holding `<state>/host-control-plane-sync.lock`. The lock budget is derived from
 * the manifest: a run makes at most one `daemon-reload` plus one timer `disable`, one `enable` and one `try-restart` per guardian
 * unit, each bounded by SYSTEMCTL_TIMEOUT_MS. A waiter waits out a whole holder run; a dead holder is reclaimed at once.
 */
export function withHostSyncLock<T>(paths: HostPaths, guardianUnitCount: number, fn: () => T): T {
  mkdirSync(paths.stateDir, { recursive: true, mode: 0o700 })
  const runMs = SYSTEMCTL_TIMEOUT_MS * (1 + 3 * guardianUnitCount) + SYNC_FS_SLACK_MS
  return withFileLockSync(join(paths.stateDir, SYNC_LOCK_FILE), fn, {
    staleMs: runMs,
    timeoutMs: runMs,
    retryMs: 50,
    label: 'sync-host-control-plane',
    busyCode: 'EHOSTCONTROLPLANESYNCBUSY',
  })
}

/** One `systemctl --user` call; every exit goes through the merge-infra verdict primitive. */
function runSystemctl(args: readonly string[]): {
  readonly verdict: InfraVerdict<number>
  readonly stderr: string
} {
  const r = spawnSync('systemctl', ['--user', ...args], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    timeout: SYSTEMCTL_TIMEOUT_MS,
  })
  const exit: ChildExit =
    r.error === undefined
      ? closeExit(r.status, r.signal, '')
      : (r.error as NodeJS.ErrnoException).code === 'ETIMEDOUT'
        ? { kind: 'timed_out', detail: `${SYSTEMCTL_TIMEOUT_MS}ms` }
        : { kind: 'spawn_error', message: r.error.message }
  const label = `systemctl --user ${args.join(' ')}`
  return { verdict: childVerdict(exit, label, code => code), stderr: r.stderr ?? '' }
}

export interface ApplyReport {
  readonly hooksWritten: boolean
  readonly unitFilesWritten: readonly string[]
  readonly dropInsRemoved: readonly string[]
  readonly timersRemoved: readonly string[]
  readonly systemctl: readonly {
    readonly args: readonly string[]
    readonly problem: string | null
  }[]
  readonly stillPending: readonly string[]
}

function systemctlStep(args: readonly string[]): string | null {
  const { verdict, stderr } = runSystemctl(args)
  return foldInfraVerdict(verdict, {
    conclusive: code => (code === 0 ? null : `exited ${code}: ${stderr.trim()}`),
    inconclusive: (fault, detail) => `${fault}: ${detail}`,
  })
}

/** Applies `plan`; callers hold `withHostSyncLock` across the state read that produced it. */
export function applyPlan(plan: Planned, paths: HostPaths): ApplyReport {
  const pendingPath = join(paths.stateDir, PENDING_FILE)
  // Persist both operations before file changes can hide drift from a retry.
  let pending: ActivationIntent = {
    units: [...plan.activate.map(u => u.name), ...plan.reloadOnly],
    restart: plan.restart,
  }
  const hasIntent = pending.units.length > 0 || pending.restart.length > 0
  if (hasIntent) {
    mkdirSync(paths.stateDir, { recursive: true, mode: 0o700 })
    writeFileAtomic(pendingPath, `${JSON.stringify(pending)}\n`, 0o600)
  } else if (plan.clearPending) rmSync(pendingPath, { force: true })
  if (plan.hooksWrite !== null) {
    mkdirSync(paths.stateDir, { recursive: true, mode: 0o700 })
    writeFileAtomic(join(paths.stateDir, HOOKS_FILE), plan.hooksWrite, 0o600)
  }
  for (const w of plan.unitWrites) {
    const target = join(paths.systemdDir, w.fileName)
    mkdirSync(dirname(target), { recursive: true, mode: 0o700 })
    writeFileAtomic(target, w.content, 0o644)
  }
  for (const rel of plan.dropInRemovals) rmSync(join(paths.systemdDir, rel), { force: true })
  const calls: ApplyReport['systemctl'][number][] = []
  const stepSucceeded = (args: readonly string[]): boolean => {
    const problem = systemctlStep(args)
    calls.push({ args, problem })
    return problem === null
  }
  // `disable` needs the unit file, so a timer is removed only after it succeeded; a kept file is drift for the next run.
  const timersRemoved = plan.retireTimers.filter(name =>
    stepSucceeded(['disable', '--now', `${name}.timer`]),
  )
  for (const name of timersRemoved) rmSync(join(paths.systemdDir, `${name}.timer`), { force: true })
  if (hasIntent && stepSucceeded(['daemon-reload'])) {
    pending = {
      units: plan.activate
        .filter(u => {
          const enabled = stepSucceeded(['enable', '--now', u.enable])
          return !enabled || (plan.retireTimers.includes(u.name) && !timersRemoved.includes(u.name))
        })
        .map(u => u.name),
      restart: plan.restart.filter(name => !stepSucceeded(['try-restart', `${name}.service`])),
    }
    if (pending.units.length === 0 && pending.restart.length === 0)
      rmSync(pendingPath, { force: true })
    else writeFileAtomic(pendingPath, `${JSON.stringify(pending)}\n`, 0o600)
  }
  return {
    hooksWritten: plan.hooksWrite !== null,
    unitFilesWritten: plan.unitWrites.map(w => w.fileName),
    dropInsRemoved: plan.dropInRemovals,
    timersRemoved: timersRemoved.map(name => `${name}.timer`),
    systemctl: calls,
    stillPending: [...new Set([...pending.units, ...pending.restart])],
  }
}
