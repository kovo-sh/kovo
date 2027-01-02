/**
 * The orphan-repair dispatch seam (merge-train-orphan-sweep.mts): the one-node `--dag` manifest, the kovo-dispatch
 * argv and the detached spawn that records the starting byte of the dispatch's output in the shared stream log. The
 * dispatch runs in its own `kovo-orphan-repair-` scope (post-merge-review-spawn.mts): a daemon restart never kills it.
 */
import { spawn } from 'node:child_process'
import { existsSync, statSync } from 'node:fs'
import { join } from 'node:path'
import {
  type GeneratedBrief,
  generatedBriefRawTerms,
  rawTermsArgv,
} from './generated-brief-raw-terms.mts'
import { NO_APPEND_ARGV } from './kovo-dispatch-dag-room.mts'
import { BOUNDED_REPAIR_MODEL } from './kovo-dispatch-gate-repair.mts'
import { writeGeneratedBrief } from './log-redact.mts'
import { DISPATCH_SCRIPT_NAME } from './merge-train-dispatch-owners.mts'
import { leaseOriginOf, type LeaseSource } from './merge-train-lease-source.mts'
import {
  defaultScopeProbe,
  type ScopedSpawnSeams,
  spawnScopedChild,
} from './post-merge-review-spawn.mts'
import { withGeneratedRawFactsLine } from './raw-facts-justification.mts'
import type { CriticalReason, TicketPriority } from './merge-train-priority.mts'
import { BRANCH_JOIN_KEY } from './repeat-patch-tripwire.mts'
import { repairLanes } from './pool-scheduler-priority.mts'

type Env = Record<string, string | undefined>
type Say = (line: string) => void

/** A spawned repair dispatch: its pid and the stream log offset its output starts at. */
export interface DispatchObservation {
  readonly pid: number
  readonly logOffset: number
}

/**
 * The repair's one-node `--dag` job list: the brief, the kernel-lane route, the ticket's landing lease and its
 * merge-train lane (`mergePriority`), so the repaired head re-enters the queue in the original ticket's lane. The
 * repair itself is placed first (`repairLanes`).
 */
export function orphanDispatchManifest(o: {
  stream: string
  promptFile: string
  kernel: boolean
  /** A bounded gate-repair round (module doc: Route): Opus, whatever the kernel lane. */
  bounded: boolean
  /** Typed owner / derived source: a derived scope rides as `leaseOrigin` so it never lands as the owner's lease. */
  lease: LeaseSource | null
  mergePriority: TicketPriority
  criticalReason: CriticalReason | null
  /** The open post-merge P0 the branch fixes: its repair keeps the fix-forward's repeat-patch exemption. */
  openP0: string | null
  /** The head of a branch that only conflicts with main: joining it is no new bugfix (repeat-patch-tripwire.mts). */
  joinHead: string | null
}) {
  // A plain non-kernel repair omits `model`: the dispatcher's own non-kernel implement default applies.
  const route = o.bounded
    ? o.kernel
      ? { model: BOUNDED_REPAIR_MODEL, allowKernel: true }
      : { model: BOUNDED_REPAIR_MODEL }
    : o.kernel
      ? { model: 'opus', allowKernel: true }
      : {}
  const lease = o.lease
    ? {
        lease: [...o.lease.globs],
        allowLedgers: o.lease.allowLedgers,
        leaseOrigin: leaseOriginOf(o.lease),
      }
    : {}
  const p0 = o.openP0 === null ? {} : { emergency: 'post-merge-p0', emergencyRef: o.openP0 }
  const join = o.joinHead === null ? {} : { [BRANCH_JOIN_KEY]: o.joinHead }
  return {
    jobs: [
      {
        stream: o.stream,
        promptFile: o.promptFile,
        ...route,
        ...lease,
        ...p0,
        ...join,
        ...repairLanes(o),
      },
    ],
  }
}

/**
 * Write one orphan repair brief to `promptFile` through the shared raw-terms rule (generated-brief-raw-terms.mts):
 * neutralized prose, verbatim changed-file paths and code spans; the result says whether the dispatch needs the flag.
 */
export function writeOrphanBrief(
  promptFile: string,
  brief: string,
  stream: string,
): GeneratedBrief {
  const generated = generatedBriefRawTerms(withGeneratedRawFactsLine(brief, 'repair'), { stream })
  writeGeneratedBrief(promptFile, generated.text)
  return generated
}

/**
 * kovo-dispatch argv (after the script path) for one orphan repair's `manifestFile`. A non-kernel repair is placed
 * by the pool (`--pool auto`): a merge host whose `local` node is disabled never runs it itself. `brief` adds the
 * raw-terms flag only when a verbatim path/code span is its sole remaining lint finding.
 */
export function orphanDispatchArgs(o: {
  manifestFile: string
  kernel: boolean
  bounded: boolean
  brief: GeneratedBrief
}): string[] {
  const route = o.kernel ? ['--kernel-review'] : ['--pool', 'auto']
  // A bounded round is the branch's whole repair budget: the dispatch's own auto-repair loop must not add rounds.
  const repair = ['--auto-repair', o.bounded ? '0' : '1']
  const dag = ['--dag', o.manifestFile, ...NO_APPEND_ARGV]
  return [...dag, '--auto-merge', ...repair, ...route, ...rawTermsArgv(o.brief)]
}

export interface DispatchLaunch {
  readonly stream: string
  readonly repo: string
  readonly args: readonly string[]
  /** The dispatch env, bound to the ticket generation it repairs (merge-train-repair-binding.mts). */
  readonly env: Env
  readonly logFile: string
  readonly say: Say
}

/**
 * Detached dispatch in its own scope, with the starting byte of its output in the shared stream log. The pid is the
 * dispatch's own (`systemd-run --scope` execs it in place), so the sweep finds it in the process table. Throws only when
 * no child exists.
 */
export function spawnDetachedDispatch(
  { stream, repo, args, env, logFile, say }: DispatchLaunch,
  { spawnChild = spawn, scopeProbe = defaultScopeProbe(env) }: ScopedSpawnSeams = {},
): DispatchObservation | undefined {
  const logOffset = existsSync(logFile) ? statSync(logFile).size : 0
  const script = join(repo, 'scripts', DISPATCH_SCRIPT_NAME)
  const name = {
    unitPrefix: 'kovo-orphan-repair',
    id: stream,
    unscopedTag: 'merge-train: ORPHAN_REPAIR_UNSCOPED',
  }
  const r = spawnScopedChild(name, [script, ...args], {
    cwd: repo,
    env,
    output: { kind: 'append', logPath: logFile },
    detached: true,
    spawnChild,
    scopeProbe,
    say,
    // A failed exec surfaces asynchronously (pid undefined, already recorded as a failed attempt).
    onSpawnError: f => say(`merge-train: ORPHAN_REPAIR_SPAWN_ERROR ${f.reason}`),
  })
  if (r.kind === 'spawn_failed') throw new Error(r.reason)
  return r.child.pid === undefined ? undefined : { pid: r.child.pid, logOffset }
}
