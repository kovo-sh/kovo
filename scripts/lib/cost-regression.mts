/**
 * Cost medians of the perf digest compared with their own last 7 days (`cost` in perf-telemetry-digest.mts). Pure: the
 * digest reads the logs and git, this module decides.
 *
 * A metric alerts when the window's median is at least COST_ALERT.ratio times the median of the 7 days before the
 * window. With fewer than COST_ALERT.minSamples samples on either side it is `unknown`: never healthy, never an alert.
 *
 * An alert names suspects: the commits that landed on `main` since the start of the last healthy window and touched a
 * COST_SUSPECT_PATHS file. The start, not the end: a change that landed late in a healthy window has not moved that
 * window's median yet. With no healthy digest on record the range starts at the alerting window.
 */
import { quantile } from './perf-telemetry-layers.mts'

export const BASELINE_DAYS = 7
export const COST_ALERT = { ratio: 2, minSamples: 10 } as const

/** Metric -> what one sample is. */
export const COST_METRICS = {
  selfCheckP50Sec: 'workers with a self-check',
  implementCpuP50Sec: 'implement workers with a CPU total',
  p50ElapsedMs: 'pre-enqueue checks',
} as const
export type CostMetric = keyof typeof COST_METRICS
export const COST_METRIC_NAMES = Object.keys(COST_METRICS) as CostMetric[]

/** The self-check, its test selector, the dispatcher and the test runner. */
export const COST_SUSPECT_PATHS: ReadonlySet<string> = new Set([
  'scripts/worker-self-check.sh',
  'scripts/lib/worker-self-check-select.mts',
  'scripts/lib/preflight-test-select.ts',
  'scripts/lib/test-impact.ts',
  'scripts/lib/gate-failure-history.mts',
  'scripts/kovo-dispatch.mjs',
  'scripts/lib/kovo-dispatch-args.mts',
  'scripts/lib/kovo-dispatch-execute.mts',
  'scripts/lib/kovo-dispatch-job-done.mts',
  'scripts/lib/kovo-dispatch-job-fields.mts',
  'scripts/lib/kovo-dispatch-job-plan.mts',
  'scripts/lib/kovo-dispatch-plan.mts',
  'scripts/lib/kovo-dispatch-repo-context.mts',
  'scripts/lib/kovo-dispatch-retry.mts',
  'scripts/lib/kovo-dispatch-target-landing.mts',
  'scripts/lib/kovo-dispatch-usage.mts',
  'scripts/lib/kovo-dispatch-worker-exec.mts',
  'scripts/dispatch-worker.mjs',
  'scripts/lib/dispatch-worker-handoff.mts',
  'scripts/lib/dispatch-worker-invocation.mts',
  'scripts/lib/dispatch-worker-options.mts',
  'scripts/lib/dispatch-worker-summary.mts',
  'scripts/run-fast-tests.sh',
  'scripts/run-fast-tests.mjs',
])

interface Compared {
  readonly value: number
  readonly baseline: number
  readonly samples: number
  readonly baselineSamples: number
}

export type CostVerdict =
  | { readonly status: 'unknown'; readonly reason: string }
  | ({ readonly status: 'healthy' | 'alert' } & Compared)

export function compareCost(
  metric: CostMetric,
  window: readonly number[],
  baseline: readonly number[],
): CostVerdict {
  const min = COST_ALERT.minSamples
  const value = quantile(window, 0.5)
  const base = quantile(baseline, 0.5)
  if (value === null || window.length < min)
    return {
      status: 'unknown',
      reason: `${window.length} ${COST_METRICS[metric]} in the window, needs ${min}`,
    }
  if (base === null || baseline.length < min)
    return {
      status: 'unknown',
      reason: `${baseline.length} ${COST_METRICS[metric]} in the ${BASELINE_DAYS} days before, needs ${min}`,
    }
  return {
    status: value > 0 && value >= COST_ALERT.ratio * base ? 'alert' : 'healthy',
    value,
    baseline: base,
    samples: window.length,
    baselineSamples: baseline.length,
  }
}

export interface Landing {
  readonly sha: string
  readonly subject: string
  readonly files: readonly string[]
}

/** `git log` arguments whose output `parseLandings` reads. */
export const LANDINGS_LOG_ARGS = ['--no-merges', '--format=%x00%H%x09%s', '--name-only'] as const

export const parseLandings = (log: string): Landing[] =>
  log
    .split('\0')
    .filter(Boolean)
    .map(entry => {
      const [head = '', ...files] = entry.split('\n')
      const tab = head.indexOf('\t')
      return {
        sha: head.slice(0, tab),
        subject: head.slice(tab + 1),
        files: files.filter(Boolean),
      }
    })

interface Suspect {
  readonly sha: string
  readonly subject: string
}

export const costSuspects = (landings: readonly Landing[]): Suspect[] =>
  landings
    .filter(l => l.files.some(f => COST_SUSPECT_PATHS.has(f)))
    .map(({ sha, subject }) => ({ sha: sha.slice(0, 10), subject })) // kovo-cap: render:digest

export interface CostBreach extends Compared {
  readonly metric: CostMetric
  readonly op: '>='
  readonly threshold: number
  /** Landings are listed from here. */
  readonly suspectsSince: string
  /** null: `main`'s history is unreadable. */
  readonly suspects: readonly Suspect[] | null
}

/** The breach of an alerting verdict; `landings` lists what reached `main` since `sinceMs` (null: unreadable). */
export function costBreach(
  metric: CostMetric,
  v: CostVerdict,
  sinceMs: number,
  landings: (sinceMs: number) => readonly Landing[] | null,
): CostBreach[] {
  if (v.status !== 'alert') return []
  const { value, baseline, samples, baselineSamples } = v
  const landed = landings(sinceMs)
  return [
    {
      metric,
      value,
      op: '>=',
      threshold: COST_ALERT.ratio * baseline,
      baseline,
      samples,
      baselineSamples,
      suspectsSince: new Date(sinceMs).toISOString(),
      suspects: landed && costSuspects(landed),
    },
  ]
}

export function renderCostBreach(b: CostBreach): string {
  const named = b.suspects?.map(s => `${s.sha} ${s.subject}`).join('; ')
  return (
    `${b.samples} ${COST_METRICS[b.metric]}, ${BASELINE_DAYS}d median ${b.baseline}; suspects landed since ` +
    `${b.suspectsSince}: ${named === undefined ? 'unknown (main unreadable)' : named || 'none'}`
  )
}

export const renderCostVerdict = (v: CostVerdict): string =>
  v.status === 'unknown'
    ? `unknown (${v.reason})`
    : `${v.status}: ${v.value} vs ${BASELINE_DAYS}d median ${v.baseline} (n=${v.samples} vs ${v.baselineSamples})`
