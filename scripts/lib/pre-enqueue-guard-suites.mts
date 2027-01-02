/**
 * The fixed suites the pre-enqueue check adds to a branch's own selection, by the paths it changes: the fast kernel guard
 * and the script contract suites. Lists and path rules only (no selector, no runner), so the dispatcher's briefs and
 * failure texts read them without loading either.
 */
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import type { PreEnqueueFailure } from './pre-enqueue-check.mts'

/**
 * The fast kernel guard suites (~3s together): the frequent one-case breaks of kernel branches. A kernel-lane
 * branch runs them before enqueue, the R3-05 reviewer before it exits, and the host before and after the review.
 */
/**
 * The TP scenario parity suite (`tests/parity/tp-scenarios/*.json`, both twins through the real seam + untouched
 * kernel): the recall twin of the FP pins.
 */
export const TP_SCENARIOS_PARITY_SUITE = 'tests/tp-scenarios-parity.test.ts'
const PARITY_PIN_SUITE = 'tests/kernel-parity-pin.test.ts'
export const KERNEL_GUARD_SUITES: readonly string[] = [
  'tests/kernel-custody-view-body-read-guard.test.ts',
  'tests/kernel-evidence-binding-coverage.test.ts',
  PARITY_PIN_SUITE,
  TP_SCENARIOS_PARITY_SUITE,
]
/** R3-05 reviewer lines for the TP scenario recall floor (C103): FP tightening must keep every `active` TP. */
export function tpScenariosReviewLines(): string[] {
  return [
    `   \`${TP_SCENARIOS_PARITY_SUITE}\` must pass beside \`${PARITY_PIN_SUITE}\` (0 active TP regressions,`,
    '   0 clean-twin FPs); state in your verdict summary whether the diff promotes any non-`active` case to `active`.',
  ]
}
/**
 * Registry checks of the kernel fast guard (spec ids): the static hits R3-05 reviewer edits have introduced, and the two
 * commit-trailer guards, the kernel lane's most frequent deterministic rejection.
 */
export const KERNEL_GUARD_CHECK_IDS: ReadonlySet<string> = new Set([
  'check-bl-heuristic-ratchet',
  'check-layer-boundaries',
  'check-status-literals',
  'check-provider-secrets',
  'check-contract-change',
  'check-verdict-flip',
])
// --- Script contract suites (THROUGHPUT-5X-B-PRE-ENQUEUE-CONTRACT-AUTOFIX) ---------------------------------------
const isDirectScriptsChild = (p: string, prefix: string) =>
  p.startsWith(prefix) && !p.slice('scripts/'.length).includes('/')
const CHECK_SCRIPT_EXTS: readonly string[] = ['.ts', '.mts', '.mjs']
interface ScriptContractRule {
  readonly why: string
  readonly trigger: (path: string) => boolean
  readonly suites: readonly string[]
}

/** Fixed script contract rules (a baseline JSON's own checker suites are selected through its graph referrers). */
export const SCRIPT_CONTRACT_SUITES: readonly ScriptContractRule[] = [
  {
    why: 'worker-gate.sh / scripts/check-*',
    trigger: p =>
      p === 'scripts/worker-gate.sh' ||
      (isDirectScriptsChild(p, 'scripts/check-') && CHECK_SCRIPT_EXTS.some(e => p.endsWith(e))),
    suites: ['tests/cluster-static-runner-and-signal-ledger.test.ts'],
  },
]
const ALL_CONTRACT_SUITES: ReadonlySet<string> = new Set(
  SCRIPT_CONTRACT_SUITES.flatMap(r => r.suites),
)

/**
 * The contract suites `changed` triggers that exist under `root` (sorted), plus the changed paths that triggered
 * them (`triggers`, sorted). Empty `tests` when the branch touches no mapped script.
 */
export function scriptContractSuites(
  root: string,
  changed: readonly string[],
): { tests: string[]; triggers: string[] } {
  const paths = changed.map(p => p.trim()).filter(Boolean)
  const hits = SCRIPT_CONTRACT_SUITES.map(r => ({ r, by: paths.filter(r.trigger) })).filter(
    h => h.by.length,
  )
  const tests = hits.flatMap(h => h.r.suites).filter(t => existsSync(join(root, t)))
  return {
    tests: [...new Set(tests)].sort(),
    triggers: [...new Set(hits.flatMap(h => h.by))].sort(),
  }
}

/** Structured contract-suite failure of a pre-enqueue verdict: what a bounded fix-up pass is handed. */
export interface PreEnqueueContractFailure {
  /** Failing script contract suites, sorted. */
  failedContractSuites: string[]
  /** Compact fix-up diagnostics: one header line per failing suite + the runner's first failing case. */
  diagnostics: string[]
}

/**
 * The script contract suites a failed pre-enqueue verdict names (null when it is not a fast-test failure of one).
 * Derived from `failedFiles` alone, so a remote `tree` verdict line needs no new wire field.
 */
export function preEnqueueContractFailure(
  r: Pick<PreEnqueueFailure, 'reason' | 'failedFiles' | 'firstError'>,
): PreEnqueueContractFailure | null {
  if (r.reason !== 'fast-test') return null
  const failedContractSuites = [...new Set(r.failedFiles.filter(f => ALL_CONTRACT_SUITES.has(f)))]
  if (failedContractSuites.length === 0) return null
  failedContractSuites.sort()
  const why = (suite: string) =>
    SCRIPT_CONTRACT_SUITES.filter(x => x.suites.includes(suite))
      .map(x => x.why)
      .join('; ')
  const first = r.firstError.replace(/\s+/g, ' ').trim()
  return {
    failedContractSuites,
    diagnostics: [
      ...failedContractSuites.map(s => `contract suite ${s} (script contract: ${why(s)})`),
      ...(first ? [`first failing case: ${first}`] : []),
      `fix-up: run \`node --test ${failedContractSuites.join(' ')}\` and fix the branch (edit a pin only for an intended contract change)`,
    ],
  }
}
