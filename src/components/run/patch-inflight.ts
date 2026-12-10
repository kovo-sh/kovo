import { useCallback, useSyncExternalStore } from 'react'

/**
 * Per-run registry of findings with a "Generate verified patch" request in flight. Lives at
 * module scope so the Report view and the Findings inspector share one source of truth: leaving
 * one view mid-request and opening the other keeps the button disabled until the request settles.
 * Entries are removed in `finally`, and empty run buckets are deleted, so the map only ever holds
 * in-flight work.
 */
const inFlight = new Map<string, Set<string>>()
const listeners = new Set<() => void>()
let version = 0

function emit(): void {
  version += 1
  for (const listener of listeners) listener()
}

export function isPatchInFlight(runId: string, findingId: string): boolean {
  return inFlight.get(runId)?.has(findingId) ?? false
}

/** Number of runs with at least one in-flight patch (test/diagnostic visibility for disposal). */
export function patchInFlightRunCount(): number {
  return inFlight.size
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

function subscribe(listener: () => void): () => void {
  listeners.add(listener)
  return () => {
    listeners.delete(listener)
  }
}

const getVersion = () => version

export function usePatchInFlight(runId: string): {
  isPatching: (findingId: string) => boolean
  run: (findingId: string, work: () => Promise<void>) => Promise<boolean>
} {
  useSyncExternalStore(subscribe, getVersion, getVersion)
  const isPatching = (findingId: string) => isPatchInFlight(runId, findingId)
  const run = useCallback(
    (findingId: string, work: () => Promise<void>) => runExclusivePatch(runId, findingId, work),
    [runId],
  )
  return { isPatching, run }
}
