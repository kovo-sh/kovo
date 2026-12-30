import { useCallback, useSyncExternalStore } from 'react'
import type { generatePatchAction } from '../../actions.ts'

type PatchAnswer = Awaited<ReturnType<typeof generatePatchAction>>
type PatchOverBudget = Extract<PatchAnswer, { kind: 'over_budget' }>

/**
 * Per-run registry of findings with a "Generate verified patch" request in flight. Lives at
 * module scope so the Report view and the Findings inspector share one source of truth: leaving
 * one view mid-request and opening the other keeps the button disabled until the request settles.
 * Entries are removed in `finally`, and empty run buckets are deleted, so the map only ever holds
 * in-flight work.
 */
const inFlight = new Map<string, Set<string>>()
/** Per run, the server's last answer that its budget no longer pays for a patch. */
const overBudget = new Map<string, PatchOverBudget>()
const listeners = new Set<() => void>()
let version = 0

function emit(): void {
  version += 1
  for (const listener of listeners) listener()
}

export function isPatchInFlight(runId: string, findingId: string): boolean {
  return inFlight.get(runId)?.has(findingId) ?? false
}

/**
 * Run `work` as the single in-flight patch for `(runId, findingId)`. Returns `false` without
 * calling `work` when that finding already has a patch in flight.
 */
export async function runExclusivePatch(
  runId: string,
  findingId: string,
  work: () => Promise<void>,
): Promise<boolean> {
  if (isPatchInFlight(runId, findingId)) return false
  const bucket = inFlight.get(runId) ?? new Set<string>()
  bucket.add(findingId)
  inFlight.set(runId, bucket)
  emit()
  try {
    await work()
    return true
  } finally {
    bucket.delete(findingId)
    if (!bucket.size && inFlight.get(runId) === bucket) inFlight.delete(runId)
    emit()
  }
}

/** Keep what the server said of the run's budget, for every finding of the run in both views. */
export function notePatchAnswer(runId: string, answer: PatchAnswer): void {
  if (answer.kind === 'over_budget') overBudget.set(runId, answer)
  else overBudget.delete(runId)
  emit()
}

/** Why the run's budget pays for no patch, once the server said so; a changed budget makes it unknown again. */
export function patchOverBudgetReason(run: { id: string; budgetUsd: number }): string | null {
  const known = overBudget.get(run.id)
  return known?.budgetUsd === run.budgetUsd ? known.reason : null
}

/** The patch button's words. It stays pressable when the budget is used up: the server decides anew on each press. */
export function patchButtonLabel(isPatching: boolean, overBudgetReason: string | null): string {
  if (isPatching) return 'Generating patch…'
  return overBudgetReason === null
    ? 'Generate verified patch'
    : 'Generate verified patch (budget used up)'
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener)
  return () => {
    listeners.delete(listener)
  }
}

const getVersion = () => version

export function usePatchInFlight(run: { id: string; budgetUsd: number }): {
  overBudgetReason: string | null
  isPatching: (findingId: string) => boolean
  run: (findingId: string, work: () => Promise<void>) => Promise<boolean>
} {
  useSyncExternalStore(subscribe, getVersion, getVersion)
  const { id: runId } = run
  const isPatching = (findingId: string) => isPatchInFlight(runId, findingId)
  const runPatch = useCallback(
    (findingId: string, work: () => Promise<void>) => runExclusivePatch(runId, findingId, work),
    [runId],
  )
  return { overBudgetReason: patchOverBudgetReason(run), isPatching, run: runPatch }
}
