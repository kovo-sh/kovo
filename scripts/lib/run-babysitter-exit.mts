/**
 * Exit-code + verdict authority for `scripts/run-babysitter.mjs` ($0 LLM, pure). The deterministic Layer-1 signals
 * outrank the LLM verdict: a host contract trip or a clean-twin `twin_fp` anomaly aborts without a diagnosis and can never
 * be downgraded by one, and an operator interrupt keeps its `128 + signal` exit instead of the child's code.
 */
import { constants } from 'node:os'
import { formatInfraErrors, type InfraErrorReport } from './infra-error-counters.mts'

export const BABYSIT_VERDICTS = Object.freeze([
  'CONTINUE',
  'ABORT_SYSTEMIC',
  'ABORT_TWIN_FP',
] as const)
export const ABORT_VERDICTS: readonly string[] = Object.freeze(['ABORT_SYSTEMIC', 'ABORT_TWIN_FP'])
/** A deterministic clean-twin FP no diagnosis classified as ABORT_* (0-FP invariant broken regardless). */
export const TWIN_FP_OVERRIDDEN = 'TWIN_FP_OVERRIDDEN'
/** An authenticated `[contract-trip]` line: a host runtime contract broke, so the run's results are void. */
const CONTRACT_HARD_ABORT = 'CONTRACT_HARD_ABORT'
/** Final verdict of one babysat attempt. */
type AttemptVerdict =
  | 'GREEN'
  | 'BABYSITTER_ERROR'
  | typeof TWIN_FP_OVERRIDDEN
  | typeof CONTRACT_HARD_ABORT
  | (typeof BABYSIT_VERDICTS)[number]
export const ABORT_EXIT_CODE = 3
export const INFRA_ERROR_GATE_EXIT_CODE = 4
export const USAGE_EXIT_CODE = 2
export const BABYSITTER_ERROR_EXIT_CODE = 1

interface AttemptAnomaly {
  readonly kind: string
  readonly code: string
}

interface AttemptConsult {
  readonly verdict: Pick<BabysitVerdict, 'verdict'> | null
}

/** The run-scoped attempt fields the verdict / exit authority reads. */
export interface AttemptOutcomeInput {
  readonly anomalies: readonly AttemptAnomaly[]
  readonly consult: AttemptConsult | null
}

export interface AttemptExitInput {
  readonly verdict: string
  readonly childExit: { readonly code: number | null }
  readonly infraErrors: InfraErrorReport
}

/** Normalized Layer-2 diagnosis verdict (`isKernelFile` fails closed: anything but an explicit `false` is kernel). */
export interface BabysitVerdict {
  readonly verdict: (typeof BABYSIT_VERDICTS)[number]
  readonly rootCause: string
  readonly fileLine: string
  readonly isKernelFile: boolean
  readonly recommendedFixLease: string[]
  readonly fixSummary: string
}

/** Extract + validate the verdict JSON from a babysitter report (raw JSON, or the last fenced/inline block). */
export function parseVerdictReport(text: string): BabysitVerdict | null {
  const candidates = [text]
  for (const m of text.matchAll(/```(?:json)?\s*\n([\s\S]*?)```/g)) candidates.push(m[1]!)
  for (const m of text.matchAll(/\{[^{}]*"verdict"[^{}]*(?:\[[^\]]*\][^{}]*)*\}/g))
    candidates.push(m[0])
  for (const raw of candidates.reverse()) {
    let obj: unknown
    try {
      obj = JSON.parse(raw.trim())
    } catch {
      continue // not this candidate; the next one may parse
    }
    const rec = obj && typeof obj === 'object' ? (obj as Record<string, unknown>) : null
    if (typeof rec?.result === 'string' && rec.verdict === undefined) {
      const inner = parseVerdictReport(rec.result)
      if (inner) return inner
    }
    const v = rec ? normalizeVerdict(rec) : null
    if (v) return v
  }
  return null
}

const isBabysitVerdict = (v: unknown): v is BabysitVerdict['verdict'] =>
  BABYSIT_VERDICTS.some(known => known === v)

function normalizeVerdict(obj: Record<string, unknown>): BabysitVerdict | null {
  if (!isBabysitVerdict(obj.verdict)) return null
  const str = (v: unknown): string => (typeof v === 'string' ? v : '')
  const lease = Array.isArray(obj.recommendedFixLease)
    ? obj.recommendedFixLease.filter((p): p is string => typeof p === 'string' && p.trim() !== '')
    : []
  return {
    verdict: obj.verdict,
    rootCause: str(obj.rootCause),
    fileLine: str(obj.fileLine),
    isKernelFile: obj.isKernelFile !== false,
    recommendedFixLease: lease.map(p => p.trim().replace(/^\.\//, '')),
    fixSummary: str(obj.fixSummary),
  }
}

/** Anomaly kinds that abort the run at once: no diagnosis can downgrade them, so none is awaited. */
export const isDeterministicAbort = (kind: string): boolean =>
  kind === 'contract_hard_abort' || kind === 'twin_fp'

/** Final per-attempt verdict; a contract trip outranks every diagnosis, a twin FP every non-abort one. */
export function attemptVerdict(attempt: AttemptOutcomeInput): AttemptVerdict {
  if (attempt.anomalies.some(a => a.kind === 'contract_hard_abort')) return CONTRACT_HARD_ABORT
  const llm = attempt.consult ? (attempt.consult.verdict?.verdict ?? 'BABYSITTER_ERROR') : 'GREEN'
  if (ABORT_VERDICTS.includes(llm)) return llm
  return attempt.anomalies.some(a => a.kind === 'twin_fp') ? TWIN_FP_OVERRIDDEN : llm
}

/** Verdicts that require the surgical abort of the wrapped run. */
export const isAbortVerdict = (verdict: string): boolean =>
  ABORT_VERDICTS.includes(verdict) ||
  verdict === TWIN_FP_OVERRIDDEN ||
  verdict === CONTRACT_HARD_ABORT

export function exitCodeFor(attempt: Pick<AttemptExitInput, 'verdict' | 'childExit'>): number {
  if (isAbortVerdict(attempt.verdict)) return ABORT_EXIT_CODE
  if (attempt.childExit.code !== 0) return attempt.childExit.code ?? BABYSITTER_ERROR_EXIT_CODE
  return attempt.verdict === 'BABYSITTER_ERROR' ? BABYSITTER_ERROR_EXIT_CODE : 0
}

export interface ExitGate {
  readonly status: 'off' | 'pass' | 'fail'
  readonly verdict: string
  readonly exitCode: number
}

/** A run whose worker shells died (`sandboxDeadShell`, `INFRA-GUARD: a`): never GREEN, whatever the gate mode. */
export const INFRA_DEAD_SHELL = 'INFRA_DEAD_SHELL'

/** A lab that expected DB planting skipped it / planted zero rows (`dbPlantSkipped`): never GREEN, any gate mode. */
export const INFRA_DB_PLANT_SKIPPED = 'INFRA_DB_PLANT_SKIPPED'

/** The always-on infra class the attempt hit (dead shell outranks a skipped plant), else null. */
function failClosedInfraLabel(counts: AttemptExitInput['infraErrors']['counts']): string | null {
  if (counts.sandboxDeadShell > 0) return INFRA_DEAD_SHELL
  if (counts.dbPlantSkipped > 0) return INFRA_DB_PLANT_SKIPPED
  return null
}

/**
 * `--fail-on-infra-errors`: infra failures turn an otherwise clean exit into INFRA_ERROR_GATE_FAIL (exit 4). A dead
 * worker shell or a skipped expected DB plant fails closed in every mode: a non-abort verdict becomes
 * INFRA_DEAD_SHELL / INFRA_DB_PLANT_SKIPPED, and a clean exit exits 4.
 */
export function infraErrorGate(enabled: boolean, attempt: AttemptExitInput): ExitGate {
  const exitCode = exitCodeFor(attempt)
  const always = failClosedInfraLabel(attempt.infraErrors.counts)
  const status =
    always !== null || (enabled && attempt.infraErrors.total > 0)
      ? 'fail'
      : enabled
        ? 'pass'
        : 'off'
  if (status !== 'fail') return { status, verdict: attempt.verdict, exitCode }
  const label = always ?? 'INFRA_ERROR_GATE_FAIL'
  process.stderr.write(`[run-babysitter] ${label} ${formatInfraErrors(attempt.infraErrors)}\n`)
  const verdict = always !== null && !isAbortVerdict(attempt.verdict) ? always : attempt.verdict
  if (exitCode !== 0) return { status, verdict, exitCode }
  return {
    status,
    verdict: always !== null ? verdict : label,
    exitCode: INFRA_ERROR_GATE_EXIT_CODE,
  }
}

/**
 * Operator SIGINT/SIGTERM: report INTERRUPTED with the conventional `128 + signal` exit. An abort verdict (including
 * a deterministic twin FP or contract trip) keeps exit 3 so the 0-FP signal is never masked by the interrupt.
 */
export function interruptedGate(gate: ExitGate, signal: NodeJS.Signals | null): ExitGate {
  if (!signal || gate.exitCode === ABORT_EXIT_CODE) return gate
  return { ...gate, verdict: 'INTERRUPTED', exitCode: 128 + constants.signals[signal] }
}

interface SummaryAttempt {
  readonly runTag: string
  readonly verdict: string
  readonly logPath: string
  readonly childExit: { readonly code: number | null }
  readonly anomalies: readonly AttemptAnomaly[]
  readonly babysitter: { readonly verdict: { rootCause: string; fileLine: string } | null } | null
  readonly abort: {
    readonly scope?: { readonly reason?: string }
    readonly groupSignals: readonly string[]
    readonly localSwept: readonly number[]
    readonly nodes: readonly unknown[]
  } | null
}

interface SummaryReport {
  readonly verdict: string
  readonly exitCode: number
  readonly runTag: string
  readonly babysitterInvocations: number
  readonly infraErrors: InfraErrorReport
  readonly autoFix: { readonly autoFixStatus: string } | null
  readonly attempts: readonly SummaryAttempt[]
  readonly out: string
}

export function summarize(report: SummaryReport): string {
  const last = report.attempts[report.attempts.length - 1]!
  const first = report.attempts[0]!
  const firstAnomaly = first.anomalies[0]
  const lines = [
    `[run-babysitter] ${report.verdict} exit=${report.exitCode} tag=${report.runTag} ` +
      `invocations=${report.babysitterInvocations} ${formatInfraErrors(report.infraErrors)}`,
    `  first anomaly: ${firstAnomaly ? `${firstAnomaly.kind} (${firstAnomaly.code})` : 'none'}`,
  ]
  const v = first.babysitter?.verdict
  if (v) lines.push(`  root cause: ${v.rootCause || '(none)'} @ ${v.fileLine || '?'}`)
  if (first.abort)
    lines.push(
      `  abort: scope=${first.abort.scope?.reason ?? 'n/a'} group=${first.abort.groupSignals.join('+') || 'already-exited'} swept=${first.abort.localSwept.length} nodes=${first.abort.nodes.length}`,
    )
  if (report.autoFix) lines.push(`  auto-fix: ${report.autoFix.autoFixStatus}`)
  if (report.attempts.length > 1)
    lines.push(`  relaunch: ${last.runTag} -> ${last.verdict} (exit ${last.childExit.code})`)
  lines.push(`  log: ${last.logPath}`, `  report: ${report.out}`)
  return lines.join('\n')
}
