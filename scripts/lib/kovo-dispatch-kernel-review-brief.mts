/**
 * The R3-05 reviewer session's identity and inputs (kovo-dispatch-kernel-review.mjs): which model reviews, what its
 * commits attest, the review brief and the dispatch argv. Pure: no git, no spawn.
 */
import { OPUS_CYBER_MODEL, workerModelPinArgv } from './dispatch-cyber-env.mts'
import { KERNEL_DIR_PREFIX, KERNEL_MANIFEST_REL } from './kernel-lane.mts'
import {
  BLOCKING_CRITERIA_LINES,
  DEFAULT_REPAIR_LINES,
  EVERY_BLOCKING_CASE_LINES,
  FINDING_TAXONOMY_LINES,
  P0_BAR_LINES,
  pinContractLines,
  reproScriptLines,
} from './kernel-review-prompts.mts'
import {
  KERNEL_REVIEW_MODEL,
  KERNEL_REVIEW_NEON_MODEL,
  KERNEL_REVIEWER_SETTING,
  type KernelReviewer,
  type KernelReviewerSetting,
  settingReviewer,
} from './kernel-review-spillover-fallback.mts'
import type { AgyNodeRecord } from './agy-node-registry.mts'
import { REVIEW_VERDICT_MARKER } from './dispatch-summary-marker.mts'
import { type DeltaReviewEligibility, deltaReviewScopeLines } from './kernel-reviewer-sessions.mts'
import { KERNEL_REVIEW_BASE } from './kovo-dispatch-kernel-review-lane.mts'
import { fixesProvenanceLines, KERNEL_REVIEW_REJECT } from './kovo-dispatch-repair-brief.mts'
import {
  coverageGapSection,
  reviewerPreExitChecklist,
  verifiedStaticGuardsSection,
} from './kovo-dispatch-review-commit.mts'
import { tpScenariosReviewLines } from './pre-enqueue-guard-suites.mts'
import { R305_PROMPT_CACHE_TTL } from './r305-review-receipt.mts'

/** Every reviewer ID an R3-05 reviewer commit may attest (`Author-model:`); one per commit / session. */
export const KERNEL_REVIEWER_MODELS: readonly string[] = Object.freeze([
  KERNEL_REVIEW_MODEL,
  KERNEL_REVIEW_NEON_MODEL,
])
export const REVIEW_MODEL_CHOICES: readonly string[] = Object.freeze(['opus'])
export const DEFAULT_REVIEW_MODEL: KernelReviewerSetting = KERNEL_REVIEWER_SETTING

/**
 * The one reviewer of a pre-landing kernel review: `setting` (KERNEL_REVIEWER_SETTING), unless a job pins Opus. Any other
 * override fails closed (the CLI rejects it earlier with exit 2).
 */
export function selectKernelReviewer(
  override: string | null | undefined,
  nodes: () => readonly AgyNodeRecord[],
  setting: KernelReviewerSetting = KERNEL_REVIEWER_SETTING,
): KernelReviewer {
  if (override != null && !REVIEW_MODEL_CHOICES.includes(override))
    throw new Error(`invalid review model ${JSON.stringify(override)}: a job may only pin opus`)
  if (override == null) return settingReviewer(setting, nodes)
  const pinned = { sumPct: null, node: null }
  return { kind: 'opus', model: KERNEL_REVIEW_MODEL, reason: 'explicit_opus', ...pinned }
}

/** The follow-up section after a rejection this host reproduced none of ([] = no such rejection). */
function unreproducedRejectionSection(notes: readonly string[]): string[] {
  if (notes.length === 0) return []
  return [
    '## The previous session rejected this branch, but the host reproduced none of it',
    'No finding below came with a script that answers differently with and without the change, so none of them blocks:',
    '```text',
    ...notes,
    '```',
    'Pass the change (pin + verdict as below) and list what still matters as notes, unless you can now write a script that',
    'reproduces a blocking finding. A second rejection without one fails the job.',
    '',
  ]
}

/**
 * The ONE reviewer ID a commit's `Author-model:` values attest: >= 1 value, all equal, a KERNEL_REVIEWER_MODELS entry,
 * and `expected` (the chain's active reviewer) when given; else null. Shared by the chain's head-move attestation and
 * the landing gate's reviewer-only partition (kovo-dispatch-dag-lease.mjs), so Opus and Neon attest identically.
 */
export function attestedReviewerModel(
  values: readonly string[],
  expected: string | null = null,
): string | null {
  const [m] = values
  if (!m || values.some(v => v !== m) || !KERNEL_REVIEWER_MODELS.includes(m)) return null
  return expected === null || m === expected ? m : null
}

/** The `KERNEL_REVIEW_MODEL_SELECTED` telemetry line of one chain's reviewer. */
export function kernelReviewerLine(
  stream: string,
  r: Pick<KernelReviewer, 'model' | 'reason' | 'sumPct' | 'node'>,
): string {
  const at = `sum_pct=${r.sumPct ?? '-'} node=${r.node ?? '-'}`
  return `[kovo-dispatch] KERNEL_REVIEW_MODEL_SELECTED model=${r.model} reason=${r.reason} ${at} job=${stream}`
}

/** What the host runs a repro against, named alike wherever the brief compares HEAD with the tree before the change. */
const REPRO_BASE = 'the merge-base'

/** The focused R3-05 independent-review brief (no secrets, no raw probe strings). */
export function buildKernelReviewPrompt({
  stream,
  branch,
  kernelFiles,
  fixesTrailers,
  worktree,
  base = KERNEL_REVIEW_BASE,
  coverageGap = null,
  reviewerModel = KERNEL_REVIEW_MODEL,
  delta = null,
  notes = [],
}: {
  stream: string
  branch: string
  kernelFiles: readonly string[]
  fixesTrailers: readonly string[]
  worktree: string
  base?: string
  coverageGap?: Parameters<typeof coverageGapSection>[0]
  reviewerModel?: string
  delta?: Extract<DeltaReviewEligibility, { pass: 'delta' }> | null
  /** What a previous session rejected without a host-reproduced finding. */
  notes?: readonly string[]
}): string {
  if (delta) kernelFiles = [...delta.deltaFiles]
  else if (!kernelFiles?.length) throw new Error('buildKernelReviewPrompt: no kernel files touched')
  if (!Array.isArray(fixesTrailers))
    throw new Error('buildKernelReviewPrompt: fixesTrailers must be the branch Fixes trailer list')
  const n = kernelFiles.length
  return [
    `# Independent R3-05 kernel review: \`${branch}\` (stream ${stream})`,
    '',
    `You are an INDEPENDENT fresh-session reviewer (\`${reviewerModel}\`). You did not author this diff.`,
    'Defensive QA framing: verify the confirmation kernel still fails closed (control vs. variant,',
    'clean-twin 0 FP). Follow AGENTS.md "Independent kernel review lane (R3-05)".',
    '',
    ...(delta
      ? deltaReviewScopeLines(delta)
      : [
          '## Scope',
          `- Raw diff: \`git diff ${base}...HEAD\` (read it in full; you are on \`${branch}\`).`,
          `- Kernel-lane files touched (${n}: \`${KERNEL_MANIFEST_REL}\` entries ∪ \`${KERNEL_DIR_PREFIX}**\`).`,
          `  You MUST audit EVERY one of these ${n} files; none may be skipped:`,
          ...kernelFiles.map((f, i) => `  ${i + 1}. \`${f}\``),
          '- Binding oracle spec: `src/server/oracle-spec.ts` plus the oracle/invariant module(s) above.',
          '',
        ]),
    ...coverageGapSection(coverageGap),
    ...unreproducedRejectionSection(notes),
    ...verifiedStaticGuardsSection(worktree),
    ...BLOCKING_CRITERIA_LINES,
    ...FINDING_TAXONOMY_LINES,
    ...P0_BAR_LINES,
    ...reproScriptLines(REPRO_BASE),
    ...EVERY_BLOCKING_CASE_LINES,
    '',
    '## Required',
    `1. Audit ALL ${n} numbered files above against the oracle spec, implementation AND interface/type-only`,
    '   seam edits (AGENTS.md systemic fix #8, `.agents/rules/seam-port-adts.md`: no optional port members or',
    '   silent fallbacks): weakened predicates, new accept paths, dropped controls/readbacks, widened',
    '   matching, or any clean-twin false-positive bypass.',
    '2. Author >= 1 rejecting bypass-variant case `tests/parity/corpus/<case-id>.json` with',
    '   `"side": "fp"` and `"expected": { "confirmed": false }` that pins the strongest FP bypass you found',
    '   (or the closest near-miss the new code must keep rejecting). Describe probes by class only.',
    '   Pin its rejecter signature in `tests/parity/pin-signatures/<case-id>.json` (`{ "id", "signature" }`).',
    ...pinContractLines(REPRO_BASE).map(l => `   ${l}`),
    '3. If you find a blocking defect, fix it minimally inside the touched kernel files and pin it with the case.',
    ...DEFAULT_REPAIR_LINES.map(l => `   ${l}`),
    '4. Validate: `node scripts/check-kernel-review.ts --base main` must pass, plus the parity/kernel',
    '   tests for the touched oracle(s) and `npx tsc --noEmit --incremental --tsBuildInfoFile .kovo/tsc.tsbuildinfo`.',
    ...tpScenariosReviewLines(),
    ...reviewerPreExitChecklist(base),
    '5. COMMIT everything you author (pin, pin signature, tests, any regenerated manifest, kernel fix) yourself,',
    `   every commit carrying \`Author-model: ${reviewerModel}\` (never push / merge / touch main): this`,
    '   session may run on a pool node that returns ONLY your commits and your final message; uncommitted files',
    '   are lost there, and the host fails closed on any uncommitted path.',
    `   End your final message with ONE single-line verdict: \`${REVIEW_VERDICT_MARKER} {"verdict": "pass" | "reject",`,
    '   "bypassCaseId": "<case-id>", "summary": "<one paragraph>", "counterexample": "<required on reject: every blocking case;',
    '   probes by class only>", "findings": [{"file": "...", "line": 123, "summary": "...", "classification": "...",',
    '   "reproScript": "<P0 only: module source>"}]}`. `findings` lists the blocking ones and every note; omit it when empty.',
    `   On \`pass\` the host validates your committed pin and adds the \`Reviewed-by:\` commit on \`${branch}\``,
    '   with the exact trailers below, then re-runs the R3-05 checker. To write it yourself, use BOTH trailers:',
    `   \`Reviewed-by: ${reviewerModel} <case-id>\``,
    `   \`Author-model: ${reviewerModel}\``,
    ...fixesProvenanceLines(fixesTrailers),
    `   The review commit + trailers must cover ALL ${n} listed files: the merge train re-runs the R3-05`,
    '   checker on exactly this kernel-lane list and bounces any path left outside the review.',
    '',
    'If a blocking defect cannot be fixed minimally, commit NO `Reviewed-by:` trailer, end with a `"reject"`',
    `verdict line and make the FIRST line of your final message exactly \`${KERNEL_REVIEW_REJECT}\`,`,
    'followed by one short entry per blocking case: the concrete counterexample or test mismatch (files, oracle, the',
    'rejecting case you expect; probes by class only). Keep each entry to a line or two, so the list stays readable in full.',
    'The host runs the `reproScript` of each P0 finding on that verdict line; a rejection without one it can reproduce does',
    'not block.',
    'The dispatcher may hand that excerpt to the author for one revision, then runs a brand-new review;',
    'otherwise it fails the job closed and never merges it.',
    '',
  ].join('\n')
}

/**
 * dispatch-worker argv for the reviewer: pinned Opus, implement mode (it commits the pin), no fallback. The author
 * revision and the preflight self-repair reuse it as separate sessions on `AUTHOR_SESSION_PIN` (authoring stays on
 * the coding default, never the reviewer model). `model: opus-cyber` (the one exit-42 hop) runs on the cyber tier of
 * the reviewer model and keeps `--expected-model`: dispatch-worker pins that tier's model from its custody env file and
 * refuses `proxy-model-mismatch` (a typed Cyber outage, never a verdict) when that pin names another model.
 * `effort` (DAG "reviewEffort" / `--review-effort`) only sets `--effort`; the model pin above never changes.
 * `reviewer.kind === 'neon'`: the AgY review CLI (dispatch-agy.mts, agy `--mode auto`) pinned to the neon reviewer ID.
 */
export function buildReviewerArgv({
  worktree,
  promptFile,
  model = null,
  effort = null,
  reviewer = null,
  expectedModel = KERNEL_REVIEW_MODEL,
}: {
  worktree: string
  promptFile: string
  model?: string | null
  effort?: string | null
  reviewer?: Pick<KernelReviewer, 'kind'> | null
  expectedModel?: string
}): string[] {
  if (reviewer?.kind === 'neon') {
    const pinNeon = ['--model', 'neon', '--expected-model', KERNEL_REVIEW_NEON_MODEL]
    const at = ['--worktree', worktree, '--prompt-file', promptFile]
    return ['scripts/lib/dispatch-agy.mts', 'review', ...pinNeon, ...at]
  }
  const pin = workerModelPinArgv(expectedModel, model === OPUS_CYBER_MODEL ? model : null)
  return [
    'scripts/dispatch-worker.mjs',
    '--tier',
    'standard',
    '--fallback',
    'handoff',
    '--auto-fallback',
    'none',
    '--mode',
    'implement',
    ...pin,
    ...(effort ? ['--effort', effort] : []),
    '--prompt-cache-ttl',
    R305_PROMPT_CACHE_TTL,
    '--worktree',
    worktree,
    '--prompt-file',
    promptFile,
  ]
}
