/**
 * Canonical `FindingSink` test factory: the REAL `createFindingSink` (attribution, CVSS calibration, receipt/spec
 * persistence, dedupe) over a test store, with every observer recorded instead of wired to a live run session.
 * Pass `observers` to substitute a specific live observer (e.g. a run's `V9LiveMetrics` or `SeamTrace`).
 */
import { liveHostRuntime } from '../../src/server/core/fx/host-runtime.ts'
import {
  createFindingSink,
  type ConfirmedFindingRef,
  type ConfirmedOutcome,
  type FindingSink,
  type FindingSinkObservers,
} from '../../src/server/verify/finding-sink.ts'

type FindingSinkDeps = Parameters<typeof createFindingSink>[0]

/**
 * Explicit no-op observers for tests that assert nothing about coverage / metrics / trace / lead escrow (metric writes
 * are discarded). Production has no such seam: agentic and `--no-llm` bind the ONE run sink with live observers.
 */
export const NOOP_FINDING_SINK_OBSERVERS: FindingSinkObservers = Object.freeze({
  coverage: Object.freeze({ report: () => {} }),
  metrics: Object.freeze({
    get confirmedPersisted(): number {
      return 0
    },
    set confirmedPersisted(_discarded: number) {},
  }),
  trace: Object.freeze({ count: () => {} }),
  onConfirmedOperation: () => {},
})
type CoverageEntry = Parameters<FindingSinkObservers['coverage']['report']>[0]

export interface RecordedConfirmedOperation {
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly opId: string | undefined
  readonly vulnClass: string
}

export interface RecordingFindingSink {
  /** The real run sink; `confirm` also records each outcome and its returned ref. */
  readonly sink: FindingSink
  readonly outcomes: ConfirmedOutcome[]
  readonly refs: ConfirmedFindingRef[]
  readonly coverage: CoverageEntry[]
  readonly confirmedOperations: RecordedConfirmedOperation[]
  readonly traceCounts: Map<string, number>
  /** The metrics observer the sink writes through to (the override when one was passed). */
  readonly metrics: { confirmedPersisted: number }
}

export function createRecordingFindingSink(
  deps: Omit<FindingSinkDeps, 'runtime' | 'secrets' | 'observers'> & {
    readonly secrets?: FindingSinkDeps['secrets']
    readonly observers?: Partial<FindingSinkObservers>
  },
): RecordingFindingSink {
  const outcomes: ConfirmedOutcome[] = []
  const refs: ConfirmedFindingRef[] = []
  const coverage: CoverageEntry[] = []
  const confirmedOperations: RecordedConfirmedOperation[] = []
  const traceCounts = new Map<string, number>()
  const observers: FindingSinkObservers = {
    coverage: { report: entry => coverage.push(entry) },
    metrics: { confirmedPersisted: 0 },
    trace: { count: (name, by = 1) => traceCounts.set(name, (traceCounts.get(name) ?? 0) + by) },
    onConfirmedOperation: (origin, method, path, opId, vulnClass) =>
      confirmedOperations.push({ origin, method, path, opId, vulnClass }),
    ...deps.observers,
  }
  const real = createFindingSink({
    runtime: liveHostRuntime,
    storage: deps.storage,
    run: deps.run,
    assignment: deps.assignment,
    secrets: deps.secrets ?? [],
    observers,
  })
  const sink: FindingSink = {
    confirm: outcome => {
      outcomes.push(outcome)
      const ref = real.confirm(outcome)
      refs.push(ref)
      return ref
    },
    get confirmedPersisted() {
      return real.confirmedPersisted
    },
  }
  return {
    sink,
    outcomes,
    refs,
    coverage,
    confirmedOperations,
    traceCounts,
    metrics: observers.metrics,
  }
}
