/**
 * No-Cutover-Deferral guard (PROOF-GT-10X-RESET c): a Proof-GT / cutover stream (`pgt-*`, `c10*`, `recall-*`, or
 * drum `proof_gt_ceiling`) that ADDS a `plans/**.md` file is refused before enqueue (`CUTOVER_DEFERRAL_FORBIDDEN`)
 * unless it was dispatched with `--allow-plan-doc` (DAG `"allowPlanDoc": true`) OR the same branch genuinely ships
 * production code (any changed path under `src/server/**` or `scripts/**`); only a HOLLOW deferral (plan docs + at
 * most tests/docs) is refused here. Independently, `scripts/check-no-oss-vuln-leaks.mts` fails closed on any tracked
 * or untracked `plans/` path, so no new plan doc lands on the public repo either way. Purely structural:
 * stream name / drum + the branch's changed paths; it never reads what the plan says.
 */

/** The value-stream drum whose tickets feed the Proof-GT ceiling (scripts/lib/value-stream-funnel.mts). */
export const PROOF_GT_DRUM = 'proof_gt_ceiling'
/** Stream-name prefixes of the Proof-GT / cutover lanes the guard covers. */
const CUTOVER_STREAM_PREFIXES = Object.freeze(['pgt-', 'c10', 'recall-'])
const CUTOVER_DEFERRAL_TAG = 'CUTOVER_DEFERRAL_FORBIDDEN'

export interface CutoverDeferralInput {
  readonly stream: string
  readonly drum: string | null
  /** Paths the branch adds (`git diff --diff-filter=A main...tip`). */
  readonly addedFiles: readonly string[]
  /** Every path the branch changes, any status (`git diff --name-status main...tip`). */
  readonly changedFiles: readonly string[]
  readonly allowPlanDoc: boolean
}
export type CutoverDeferralVerdict =
  | { readonly kind: 'not-applicable' }
  | { readonly kind: 'allowed'; readonly planDocs: readonly string[] }
  | { readonly kind: 'forbidden'; readonly planDocs: readonly string[] }

/** A Proof-GT / cutover stream: one of the named lanes, or a ticket feeding the Proof-GT drum. */
export function isCutoverStream(stream: string, drum: string | null): boolean {
  return drum === PROOF_GT_DRUM || CUTOVER_STREAM_PREFIXES.some(p => stream.startsWith(p))
}

const isPlanDoc = (path: string): boolean => path.startsWith('plans/') && path.endsWith('.md')
/** Production roots a confirm path lands in; `plans/`, `tests/`, `docs/` are never production. */
const PRODUCTION_ROOTS = Object.freeze(['src/server/', 'scripts/'])
const isProductionCode = (path: string): boolean => PRODUCTION_ROOTS.some(r => path.startsWith(r))

export function checkCutoverDeferral(input: CutoverDeferralInput): CutoverDeferralVerdict {
  if (!isCutoverStream(input.stream, input.drum)) return { kind: 'not-applicable' }
  const planDocs = input.addedFiles.filter(isPlanDoc)
  if (planDocs.length === 0 || input.allowPlanDoc) return { kind: 'allowed', planDocs }
  if (input.changedFiles.some(isProductionCode)) return { kind: 'allowed', planDocs }
  return { kind: 'forbidden', planDocs }
}

export function formatCutoverDeferral(stream: string, planDocs: readonly string[]): string {
  return (
    `${CUTOVER_DEFERRAL_TAG} job=${stream} added=${planDocs.join(',')} ` +
    '(hollow deferral: zero src/server/** or scripts/** changes; a Proof-GT / cutover branch lands its confirm path ' +
    'there, not a plans/*.md deferral; ' +
    're-dispatch with --allow-plan-doc only for an operator-approved plan doc)'
  )
}
