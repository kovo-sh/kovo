/**
 * What one finished coding worker cost: its self-check runs and its total CPU. The dispatcher (dispatch-worker.mjs)
 * writes it on the worker's DONE line, which reaches the coordinator with the job's output; the perf digest reads it
 * back. Producer and parser live here, so the two never drift.
 *
 *   ` cpu_sec=<n|-> self_checks=<n> self_check_sec=<n|-> self_check_cpu_sec=<n|-> self_check_tests=<n|->
 *     self_check_deferred=<n|-> self_check_no_cost_line=<n>`
 *
 * `-` is "not measured", never 0. `cpu_sec` is the worker scope's cgroup `cpu.stat` (the counter systemd reports as
 * "Consumed ... CPU time"), last sampled up to 10 s before the scope ends (worker-memcap.mjs).
 *
 * Self-check runs are read from the session's tool results: the script's final `worker-self-check: OK in 63s` line, and
 * its cost line `worker-self-check: COST wall_s=<n> cpu_s=<n> tests_run=<n> tests_deferred=<n>`. A run without a cost
 * line still has its wall time and is counted in `self_check_no_cost_line`; its CPU and tests stay unmeasured. A result
 * the session printed twice counts twice.
 */
export const SELF_CHECK_COST_TAG = 'worker-self-check: COST'

const FINAL_RE = /^worker-self-check: (?:OK|FAILED|INCONCLUSIVE) in (\d+)s$/gm
const COST_RE = new RegExp(
  `^${SELF_CHECK_COST_TAG} wall_s=([\\d.]+) cpu_s=([\\d.]+) tests_run=(\\d+) tests_deferred=(\\d+)\\b`,
  'gm',
)

interface SelfCheckCost {
  readonly cpuSec: number
  readonly tests: number
  readonly deferred: number
}

export interface SelfCheckRun {
  readonly wallSec: number
  /** null: the run printed no cost line. */
  readonly cost: SelfCheckCost | null
}

/** The self-check runs whose result `text` (one tool result) shows. */
export function selfCheckRuns(text: string): SelfCheckRun[] {
  const walls = [...text.matchAll(FINAL_RE)].map(m => Number(m[1]))
  const costs = [...text.matchAll(COST_RE)]
  const runs: SelfCheckRun[] = costs.map(m => ({
    wallSec: Number(m[1]),
    cost: { cpuSec: Number(m[2]), tests: Number(m[3]), deferred: Number(m[4]) },
  }))
  return [...runs, ...walls.slice(costs.length).map(wallSec => ({ wallSec, cost: null }))]
}

const record = (v: unknown): Record<string, unknown> =>
  typeof v === 'object' && v !== null ? (v as Record<string, unknown>) : {}

/** The self-check runs shown by the tool results of one `stream-json` frame. */
export function frameSelfCheckRuns(frame: unknown): SelfCheckRun[] {
  const f = record(frame)
  const content = record(f.message).content
  if (f.type !== 'user' || !Array.isArray(content)) return []
  return content.flatMap(part => {
    const p = record(part)
    if (p.type !== 'tool_result') return []
    const texts = Array.isArray(p.content) ? p.content.map(c => record(c).text) : [p.content]
    return texts.flatMap(t => (typeof t === 'string' ? selfCheckRuns(t) : []))
  })
}

/** Every total is null when nothing was measured. */
export interface WorkerCost {
  readonly cpuSec: number | null
  readonly selfChecks: number
  readonly selfCheckSec: number | null
  readonly selfCheckCpuSec: number | null
  readonly selfCheckTests: number | null
  readonly selfCheckDeferred: number | null
  readonly selfCheckNoCostLine: number
}

const TOKENS = {
  cpuSec: 'cpu_sec',
  selfChecks: 'self_checks',
  selfCheckSec: 'self_check_sec',
  selfCheckCpuSec: 'self_check_cpu_sec',
  selfCheckTests: 'self_check_tests',
  selfCheckDeferred: 'self_check_deferred',
  selfCheckNoCostLine: 'self_check_no_cost_line',
} as const satisfies Record<keyof WorkerCost, string>

const total = (values: readonly number[]): number | null =>
  values.length ? Math.round(values.reduce((a, b) => a + b, 0)) : null

export function workerCost(cpuSec: number | null, runs: readonly SelfCheckRun[]): WorkerCost {
  const costs = runs.flatMap(r => r.cost ?? [])
  return {
    cpuSec: cpuSec === null ? null : Math.round(cpuSec),
    selfChecks: runs.length,
    selfCheckSec: total(runs.map(r => r.wallSec)),
    selfCheckCpuSec: total(costs.map(c => c.cpuSec)),
    selfCheckTests: total(costs.map(c => c.tests)),
    selfCheckDeferred: total(costs.map(c => c.deferred)),
    selfCheckNoCostLine: runs.length - costs.length,
  }
}

/** The DONE-line tokens of `cost` (no leading space). */
export const formatWorkerCost = (cost: WorkerCost): string =>
  (Object.keys(TOKENS) as (keyof WorkerCost)[]).map(k => `${TOKENS[k]}=${cost[k] ?? '-'}`).join(' ')

const TOKEN_RES = Object.fromEntries(
  Object.entries(TOKENS).map(([k, t]) => [k, new RegExp(` ${t}=(\\d+)(?= |$)`)]),
) as Record<keyof WorkerCost, RegExp>

/** The cost on a DONE line; null for a line of a dispatcher that did not record it. */
export function parseWorkerCost(line: string): WorkerCost | null {
  const read = (k: keyof WorkerCost): number | null => {
    const m = TOKEN_RES[k].exec(line)
    return m ? Number(m[1]) : null
  }
  const selfChecks = read('selfChecks')
  const selfCheckNoCostLine = read('selfCheckNoCostLine')
  if (selfChecks === null || selfCheckNoCostLine === null) return null
  return {
    cpuSec: read('cpuSec'),
    selfChecks,
    selfCheckSec: read('selfCheckSec'),
    selfCheckCpuSec: read('selfCheckCpuSec'),
    selfCheckTests: read('selfCheckTests'),
    selfCheckDeferred: read('selfCheckDeferred'),
    selfCheckNoCostLine,
  }
}
