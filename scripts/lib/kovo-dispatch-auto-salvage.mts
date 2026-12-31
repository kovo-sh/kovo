/**
 * Auto-salvage of one repair attempt (kovo-dispatch-auto-repair.mts `runAutoRepair`): the 1..3 failing test files the
 * attempt may edit besides its own, planned by repair-brief `planAutoSalvage` from the failure THIS attempt is for.
 *
 * A failed pre-queue check writes no merge-gate log: its failing files come from the structured `preEnqueueFailedFiles`.
 * Every other bounce is read from its full merge-gate log. An `unknown` bounce additionally gets the gate log's failing
 * test lines restored into its merge summary, and is salvaged only when the dispatcher's own classifier then reads it as
 * repairable (no hard stop, no red main). Every other outcome is refused (AUTO_SALVAGE_REFUSED) and keeps its own path.
 */
import { readFileSync } from 'node:fs'
import { classifyMergeResult } from './kovo-dispatch-merge-failure.mts'
import {
  type AutoSalvagePlan,
  type LeaseHolders,
  type SalvageFailure,
  AUTO_SALVAGE_REFUSAL,
  planAutoSalvage,
} from './kovo-dispatch-repair-brief.mts'

type Say = (line: string) => void
/** The merge result fields a salvage reads. */
type SalvageMerge = NonNullable<Parameters<typeof classifyMergeResult>[0]> & {
  readonly logPath?: string | null
}
/** Verdicts a salvage may follow: `unknown` (would AUTO_REPAIR_STOP) and `fast-test` (repaired, lease widened). */
const SALVAGE_VERDICTS: ReadonlySet<string> = new Set(['unknown', 'fast-test'])

/** The full merge-gate log, or null (logged AUTO_SALVAGE_LOG_UNREADABLE with its error code when a path was given). */
function readGateLog(stream: string, logPath: string | null | undefined, say: Say): string | null {
  if (!logPath) return null
  try {
    return readFileSync(logPath, 'utf8')
  } catch (err) {
    const e = err as NodeJS.ErrnoException
    say(
      `[kovo-dispatch] AUTO_SALVAGE_LOG_UNREADABLE job=${stream} log=${logPath} error=${e.code ?? e.message}`,
    )
    return null
  }
}

/** An `unknown` bounce gets its failing-test lines back; still unrepairable -> refused `not_reclassified`. */
function restoreSalvageEvidence<M extends SalvageMerge>(
  merge: M,
  plan: AutoSalvagePlan,
): { readonly plan: AutoSalvagePlan; readonly merge: M } {
  if (plan.kind !== 'salvage' || classifyMergeResult(merge).repairable) return { plan, merge }
  const { files } = plan.lease
  // merge-stream.sh's failure_digest shape (`first-failing-test: <file>`) plus every salvaged file.
  const evidence = [
    `[kovo-dispatch] AUTO_SALVAGE_TESTS files=${files.join(',')}`,
    `  first-failing-test: ${files[0]}`,
  ]
  const base = merge.summary || merge.line || ''
  const salvaged = { ...merge, summary: [base, ...evidence].filter(Boolean).join('\n') }
  if (classifyMergeResult(salvaged).repairable) return { plan, merge: salvaged }
  return { plan: { kind: 'refused', reason: AUTO_SALVAGE_REFUSAL.notReclassified, files }, merge }
}

/**
 * The salvage of the attempt that is about to repair `merge`, or null when its verdict is never salvaged. Verdicts come
 * from the dispatcher's own `classifyMergeResult` with the kernel scope unknown (every hard stop stays armed). The
 * returned `merge` is the given one unless an `unknown` bounce got its evidence restored.
 */
export async function planAttemptSalvage<M extends SalvageMerge>(
  stream: string,
  merge: M | null | undefined,
  deps: { readonly say: Say; readonly holders: LeaseHolders },
): Promise<{ readonly plan: AutoSalvagePlan; readonly merge: M } | null> {
  if (!merge || !SALVAGE_VERDICTS.has(classifyMergeResult(merge).reason)) return null
  const failure: SalvageFailure =
    merge.preEnqueueReason === 'fast-test'
      ? {
          kind: 'pre_queue',
          failedFiles: merge.preEnqueueFailedFiles ?? null,
          report: merge.summary ?? '',
        }
      : { kind: 'merge_gate', log: readGateLog(stream, merge.logPath, deps.say) }
  return restoreSalvageEvidence(merge, await planAutoSalvage(failure, deps.holders))
}
