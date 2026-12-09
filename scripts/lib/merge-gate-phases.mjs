/**
 * Authoritative worker-gate phase classification for kovo-dispatch merge-failure auto-repair.
 *
 * The merge log's last `worker-gate: FAILED_PHASES=` line (+ per-phase tails and statuses, parsed by the
 * shared `parseGateFailures`) decides the bounce reason, so a PASSING check that merely prints a tool name
 * (`oxfmt-changed: ...: OK`) never classifies the failure. Phases the gate's fail-fast only ABORTED /
 * KILLED are collateral: they never pick the reason while a real FAIL phase exists.
 */

import { parseGateFailures } from './kovo-dispatch-greening.mjs'

/** Reason of a formatting-only bounce: the one reason auto-repair fixes deterministically ($0, no LLM). */
export const FORMAT_REASON = 'oxfmt'
const STATIC_OTHER = 'static-other'
const KERNEL_REVIEW = 'kernel-review'

/** worker-gate.sh `phase_record` labels -> reason; any other phase is `static-other`. */
const PHASE_REASONS = [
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
const COLLATERAL = new Set(['ABORTED', 'KILLED'])

/** Root-cause failing phases `[{ label, status, tail, reason }]` (all phases if every one is collateral). */
export function failingGatePhases(text) {
  const all = parseGateFailures(text).map(f => ({
    ...f,
    reason: PHASE_REASONS.find(([, re]) => re.test(f.label))?.[0] ?? STATIC_OTHER,
  }))
  const root = all.filter(f => !COLLATERAL.has(f.status))
  return root.length ? root : all
}

/**
 * `{ repairable, reason }` from the FAILED_PHASES line, or `null` when the log has none (no gate ran).
 * `reason === FORMAT_REASON` iff every root-cause phase is `static: oxfmt` / `static: Markdown formatting`.
 */
export function classifyGatePhases(text) {
  const phases = failingGatePhases(text)
  if (phases.length === 0) return null
  const reason = REASON_ORDER.find(r => phases.some(p => p.reason === r))
  return { repairable: reason !== KERNEL_REVIEW, reason }
}

/** Repair-prompt section: each root-cause phase label (status) followed by its captured log tail. */
export function formatGatePhaseTails(text) {
  return failingGatePhases(text)
    .flatMap(p => [`${p.status} ${p.label}`, ...p.tail.map(l => `  | ${l}`)])
    .join('\n')
}
