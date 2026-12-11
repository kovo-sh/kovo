/**
 * Authoritative worker-gate phase parsing + classification for kovo-dispatch merge-failure auto-repair.
 *
 * `parseFailedPhases` is the ONE `worker-gate: FAILED_PHASES=` parser (greening's `parseGateFailures`
 * builds on it): the last FAILED_PHASES line names the failing phases; `-- <STATUS> <label> (last N log
 * lines)` headers carry their tails; `== phase summary` rows / tail headers carry FAIL / ABORTED / KILLED.
 * `classifyGatePhases` decides the bounce reason from those phases only, so a PASSING check that merely
 * prints a tool name (`oxfmt-changed: ...: OK`) never classifies the failure. Phases the gate's fail-fast
 * only ABORTED / KILLED are collateral: they never pick the reason while a real FAIL phase exists.
 * `kernel-review` is only ever returned for a branch whose own diff touches a kernel-manifest file
 * (`KernelScope`); a pre-enqueue bounce is classified from its structured reason (`preEnqueueVerdict`).
 */

export type GatePhaseStatus = 'FAIL' | 'ABORTED' | 'KILLED'
export interface GatePhase {
  label: string
  status: GatePhaseStatus
  tail: string[]
}
export interface GateVerdict {
  repairable: boolean
  reason: string
}
/** Whether the bounced branch's own diff touches a kernel-manifest file (unknown => true, fail closed). */
export interface KernelScope {
  touchesKernel: boolean
}

const FAILED_PHASES_RE = /^worker-gate: FAILED_PHASES=(.*)$/gm
const TAIL_HEAD_RE = /^-- (FAIL|ABORTED|KILLED) (.+) \(last \d+ log lines\)\s*$/
/** `== phase summary` row (`  <STATUS> <secs>s  <label>`): the status of a phase that printed no tail. */
const STATUS_ROW_RE = /^ {2}(FAIL|ABORTED|KILLED) +(?:[\d.]+|-)s {2}(.+)$/
const TAIL_LINE_RE = /^ {3}\| ?(.*)$/

/** worker-gate output -> failing phases (the last FAILED_PHASES line wins; status FAIL when unknown). */
export function parseFailedPhases(text: unknown): GatePhase[] {
  const s = String(text ?? '')
  const last = [...s.matchAll(FAILED_PHASES_RE)].at(-1)
  if (!last) return []
  const tails = new Map<string, string[]>()
  const statuses = new Map<string, GatePhaseStatus>()
  let current: string | null = null
  for (const line of s.split('\n')) {
    const head = TAIL_HEAD_RE.exec(line)
    const body = TAIL_LINE_RE.exec(line)
    const row = STATUS_ROW_RE.exec(line)
    if (row) statuses.set(row[2].trim(), row[1] as GatePhaseStatus)
    if (head) statuses.set((current = head[2].trim()), head[1] as GatePhaseStatus)
    else if (current && body) tails.set(current, [...(tails.get(current) ?? []), body[1]])
    else current = null
  }
  const labels = new Set(last[1].split(';').map(l => l.trim()))
  labels.delete('')
  return [...labels].map(label => ({
    label,
    status: statuses.get(label) ?? 'FAIL',
    tail: tails.get(label) ?? [],
  }))
}

/** Reason of a formatting-only bounce: the one reason auto-repair fixes deterministically ($0, no LLM). */
export const FORMAT_REASON = 'oxfmt'
const STATIC_OTHER = 'static-other'
export const KERNEL_REVIEW = 'kernel-review'

/** worker-gate.sh `phase_record` labels -> reason; any other phase is `static-other`. */
const PHASE_REASONS: ReadonlyArray<readonly [string, RegExp]> = [
  [KERNEL_REVIEW, /^static: confirmation-kernel review$/],
  [FORMAT_REASON, /^static: (?:oxfmt changed-files format gate|Markdown formatting)$/],
  ['tsc', /^typecheck$/],
  ['unwired', /^unwired-export ratchet$/],
  ['architecture-ratchets', /^static: architecture anti-entropy ratchets\b/],
  ['function-growth', /^static: function growth\b/],
  ['fast-test', /^fast behavioral suites\b/],
]
/** Most actionable first; formatting last, so a mixed bounce never takes the format-only path. */
const REASON_ORDER = [
  KERNEL_REVIEW,
  'tsc',
  'unwired',
  'fast-test',
  'architecture-ratchets',
  'function-growth',
  STATIC_OTHER,
  FORMAT_REASON,
]
const COLLATERAL: ReadonlySet<GatePhaseStatus> = new Set(['ABORTED', 'KILLED'])

/** Root-cause failing phases with their reason (every phase when all of them are collateral). */
function rootCausePhases(text: unknown, scope: KernelScope): Array<GatePhase & { reason: string }> {
  const all = parseFailedPhases(text).map(p => {
    const reason = PHASE_REASONS.find(([, re]) => re.test(p.label))?.[0] ?? STATIC_OTHER
    // A non-kernel branch cannot owe R3-05 review: that phase is a generic static failure for it.
    return {
      ...p,
      reason: reason === KERNEL_REVIEW && !scope.touchesKernel ? STATIC_OTHER : reason,
    }
  })
  const root = all.filter(p => !COLLATERAL.has(p.status))
  return root.length ? root : all
}

/**
 * `{ repairable, reason }` from the FAILED_PHASES line, or `null` when the log has none (no gate ran).
 * `reason === FORMAT_REASON` iff every root-cause phase is `static: oxfmt` / `static: Markdown formatting`.
 */
export function classifyGatePhases(text: unknown, scope: KernelScope): GateVerdict | null {
  const reasons = new Set(rootCausePhases(text, scope).map(p => p.reason))
  const reason = REASON_ORDER.find(r => reasons.has(r))
  return reason ? { repairable: reason !== KERNEL_REVIEW, reason } : null
}

/** Repair-prompt section: each root-cause phase (`<STATUS> <label>`) followed by its captured log tail. */
export function formatGatePhaseTails(text: unknown): string {
  return rootCausePhases(text, { touchesKernel: true })
    .flatMap(p => [`${p.status} ${p.label}`, ...p.tail.map(l => `  | ${l}`)])
    .join('\n')
}

/** Structured pre-enqueue reasons (`PreEnqueueResult.reason`) -> their repair reason; each is mechanical. */
const PRE_ENQUEUE_REASONS: ReadonlyMap<string, string> = new Map([
  ['tsc', 'tsc'],
  ['fast-test', 'fast-test'],
  ['conflict', 'conflict'],
  // The gate's commit-message static phases: a `static-other` gate bounce (a message rewrite).
  ['contract-change', STATIC_OTHER],
  ['verdict-flip', STATIC_OTHER],
  ['fix-provenance', STATIC_OTHER],
])

/**
 * Verdict of a pre-enqueue bounce from its structured `PreEnqueueResult.reason`, never from its text (a
 * failing test's tail may print any gate-shaped line). An off-contract reason is not repairable.
 */
export function preEnqueueVerdict(reason: unknown): GateVerdict {
  const r = typeof reason === 'string' ? PRE_ENQUEUE_REASONS.get(reason) : undefined
  return r ? { repairable: true, reason: r } : { repairable: false, reason: 'unknown' }
}
