/**
 * The orphan-repair dispatch seam (merge-train-orphan-sweep.mts): the one-node `--dag` manifest, the kovo-dispatch
 * argv and the detached spawn that records the starting byte of the dispatch's output in the shared stream log.
 */
import { spawn } from 'node:child_process'
import { closeSync, fstatSync, openSync } from 'node:fs'
import { join } from 'node:path'
import {
  type GeneratedBrief,
  generatedBriefRawTerms,
  rawTermsArgv,
} from './generated-brief-raw-terms.mts'
import { BOUNDED_REPAIR_MODEL } from './kovo-dispatch-gate-repair.mts'
import { writeGeneratedBrief } from './log-redact.mts'
import { DISPATCH_SCRIPT_NAME } from './merge-train-dispatch-owners.mts'
import { leaseOriginOf, type LeaseSource } from './merge-train-lease-source.mts'
import { withGeneratedRawFactsLine } from './raw-facts-justification.mts'
import type { TicketPriority } from './merge-train-priority.mts'

type Env = Record<string, string | undefined>
type Say = (line: string) => void
const errText = (err: unknown) => (err instanceof Error ? err.message : String(err))

/** A spawned repair dispatch: its pid and the stream log offset its output starts at. */
export interface DispatchObservation {
  readonly pid: number
  readonly logOffset: number
}

/**
 * The repair's one-node `--dag` job list: the brief, the kernel-lane route, the ticket's landing lease and its
 * merge-train lane (`mergePriority`), so the repaired head re-enters the queue in the original ticket's lane.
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
  const { mergePriority } = o
  return {
    jobs: [{ stream: o.stream, promptFile: o.promptFile, ...route, ...lease, mergePriority }],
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
  return ['--dag', o.manifestFile, '--auto-merge', ...repair, ...route, ...rawTermsArgv(o.brief)]
}

export interface DispatchLaunch {
  readonly repo: string
  readonly args: readonly string[]
  /** The dispatch env, bound to the ticket generation it repairs (merge-train-repair-binding.mts). */
  readonly env: Env
  readonly logFile: string
  readonly say: Say
}

/** Detached dispatch with the starting byte of its output in the shared stream log. */
export function spawnDetachedDispatch({
  repo,
  args,
  env,
  logFile,
  say,
}: DispatchLaunch): DispatchObservation | undefined {
  const fd = openSync(logFile, 'a')
  try {
    const logOffset = fstatSync(fd).size
    const script = join(repo, 'scripts', DISPATCH_SCRIPT_NAME)
    const child = spawn(process.execPath, [script, ...args], {
      cwd: repo,
      env,
      detached: true,
      stdio: ['ignore', fd, fd],
    })
    // A failed exec surfaces asynchronously as 'error' (pid undefined, already recorded as a failed attempt).
    child.once('error', err => say(`merge-train: ORPHAN_REPAIR_SPAWN_ERROR ${errText(err)}`))
    child.unref()
    return child.pid === undefined ? undefined : { pid: child.pid, logOffset }
  } finally {
    closeSync(fd)
  }
}
