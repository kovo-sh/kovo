/**
 * Session prompts of the kernel review loop (`scripts/kernel-review-loop.mjs`): the fresh-session independent reviewer
 * prompt and the Author Opus fix prompt, plus the parity corpus / pin-signature paths and the format-retry budget both
 * the prompts and the loop's approval gates read.
 */
import { REPRO_TIMEOUT_MS } from './kernel-review-repro-gate.mts'
import { renderFindings, type RedblueFinding } from './kernel-review-verdict.mts'
import { poolTestCommand } from '../pool-test.mts'

export const CORPUS_DIR = 'tests/parity/corpus'
export const PIN_SIGNATURES_DIR = 'tests/parity/pin-signatures'
/** In-loop reviewer retries for an APPROVED verdict that failed ONLY the format gates (corpus / pin / trailer). */
export const FORMAT_RETRY_BUDGET = 1

export type ReviewerNoteKind = 'prior_gate' | 'format_retry' | 'advisory_only'
export type ReviewerNotes =
  | { readonly kind: 'none'; readonly lines: readonly string[] }
  | { readonly kind: ReviewerNoteKind; readonly lines: readonly string[] }

/** Reviewer notes from the loop: `{ kind: 'none' }` or `{ kind: 'prior_gate' | 'format_retry' | 'advisory_only', lines }`. */
const NOTE_HEADINGS: Readonly<Record<ReviewerNoteKind, readonly [string, string]>> = Object.freeze({
  prior_gate: [
    "## Previous approval failed the loop's independent gate",
    'Re-audit the current HEAD and fix your corpus case / trailer commit if that was the cause.',
  ],
  format_retry: [
    `## Your APPROVED verdict failed ONLY the loop's format gates (in-round retry, ${FORMAT_RETRY_BUDGET} allowed)`,
    'Fix exactly these corpus / pin-signature / trailer problems with a new parity-only commit, then rewrite the verdict file.',
  ],
  advisory_only: [
    '## The previous reviewer REJECTED with only P1 advisories (no host-verified P0)',
    'P1-only is APPROVED: author the corpus case + trailer commit and list the advisories as P1 findings, unless you find a P0.',
  ],
})
export const NO_NOTES: ReviewerNotes = Object.freeze({ kind: 'none', lines: [] })

export type ReviewerPromptInput = {
  readonly base: string
  readonly bypassId: string
  readonly round: number
  readonly maxRounds: number
  readonly verdictFile: string
  readonly reviewerModel: string
  readonly reviewId?: string | undefined
  readonly receipt: readonly string[]
  readonly notes?: ReviewerNotes
}

export function buildReviewerPrompt({
  base,
  bypassId,
  round,
  maxRounds,
  verdictFile,
  reviewerModel,
  reviewId,
  receipt,
  notes = NO_NOTES,
}: ReviewerPromptInput): string {
  const corpus = `${CORPUS_DIR}/${bypassId}.json`
  const trailers = reviewId
    ? `the git trailer paragraph \`Reviewed-by: ${reviewerModel} ${bypassId}\` + \`Closes-post-review: ${reviewId}\`` +
      ' (BOTH on the same commit, unindented, in the final blank-line-separated paragraph)'
    : `the trailer line \`Reviewed-by: ${reviewerModel} ${bypassId}\` (unindented, in the final blank-line-separated paragraph)`
  return [
    `You are an INDEPENDENT fresh-session kernel reviewer (round ${round}/${maxRounds}) in the Kovo independent kernel review lane.`,
    'You did not author this diff. Kovo is a defensive formal security-contract verifier using LLM static analysis and',
    'host-attested runtime wire evidence; this is formal QA of its pure confirmation kernel (the deterministic predicate',
    'over recorded wire evidence). Keep every note in formal verification terms (control vs. variant, benign canary',
    'verification) and never include concrete untrusted input strings or raw test vectors in your verdict: name oracle',
    'classes and invariant failure modes instead.',
    '',
    '## Task',
    `1. Inspect the raw diff: \`git diff ${base}..HEAD\` (and \`git log ${base}..HEAD\`). For each touched oracle or confirmation`,
    '   file, read its binding spec (module header/JSDoc and any docs or plans it cites) and audit the fail-closed invariants:',
    '   can any benign / clean-twin transcript confirm? Look for adapter-side lossy normalization, ordering/window races,',
    '   caller-echoed evidence, control/variant binding gaps, and silent fallbacks.',
    '2. Test suspected soundness counterexamples with small throwaway tests OUTSIDE the repo or under a temp dir; run them through the live',
    `   entrypoints, not only the oracle. Run targeted repo pins on the pool: \`${poolTestCommand(['<files>'])}\``,
    '   (`node --test` args, e.g. `--test-name-pattern`; never bare `node --test` on repo suites on this host):',
    '   the host ran the receipt checks below and verifies the typecheck and full preflight on a pool node.',
    "3. Do NOT edit any src/, scripts/, or non-parity test file. Do not fix the author's code.",
    '',
    ...receipt,
    '## If the diff holds (APPROVED)',
    `- Author ONE rejecting negative-control parity case (id "${bypassId}", \`"side": "fp"\`, \`"expected": { "confirmed": false }\`,`,
    '  at least 2 entry points enabled in `paths`) that encodes the strongest counterexample variant you tested. Scaffold it from the',
    '  closest pinned FP case: `node scripts/scaffold-parity-pin.mts --list-closest <kernel-file>`, then',
    `  \`node scripts/scaffold-parity-pin.mts --from <closest-fp-case> --id ${bypassId} --covers <kernel-files>\`, which writes`,
    `  BOTH \`${corpus}\` and \`${PIN_SIGNATURES_DIR}/${bypassId}.json\`. Mutate the corpus evidence into the counterexample, then record the`,
    '  rejection signature the parity pin test prints in the pin-signature file. Prove both discriminate and are pinned:',
    `  \`${poolTestCommand(['tests/kernel-parity-pin.test.ts', 'tests/kernel-parity-pin-per-file-directory.test.ts', 'tests/path-parity.test.ts'])}\`.`,
    '  You may prune the matching rule from FP_RULE_BACKFILL_RATCHET in tests/path-parity.test.ts if the R3-12 ratchet demands it.',
    `- Commit ONLY those files (the corpus case AND its pin signature) with ${trailers} (keep audit IDs out of the subject).`,
    `- Verify \`node scripts/check-kernel-review.ts --base ${base}\` passes (it rejects --head).`,
    ...(reviewId
      ? [
          `- Verify \`node scripts/check-kernel-review.ts --list-pending\` lists ${reviewId} as closed.`,
        ]
      : []),
    '',
    '## If you find a counterexample or invariant gap (REJECTED)',
    '- Do not commit anything. Describe each gap structurally (file, line, violated invariant, probe class, a one-line',
    '  summary, and optionally the path of the repro test you wrote). No raw input strings.',
    '',
    '## Finding taxonomy (REQUIRED on every finding)',
    '- `classification`: `blocking_fp_regression` (this diff lets a benign transcript confirm) | `new_oracle_fp` (an oracle',
    '  added by this diff confirms a benign transcript) | `pre_existing_monotone` (the gap exists at the base too; the diff',
    '  only tightens) | `hardening_advisory` (non-blocking hardening note). Only the first two are P0 (blocking); the other',
    '  two are always P1. A finding without a valid classification is treated as a blocking P0.',
    '- P1-only means the diff holds: write APPROVED (with the corpus case + trailer commit) and list the P1 findings.',
    '- Every P0 finding MUST carry `reproScript`: the source of a self-contained ES module the host runs as',
    `  \`node --permission <script> <repo-root>\` against HEAD and against ${base} (read-only fs inside <repo-root>, no child`,
    `  processes, network or writes, ${REPRO_TIMEOUT_MS}ms). It imports from <repo-root> (process.argv[2]), exits 0 and prints`,
    '  `{"confirmed": true|false}` as its LAST stdout line (true = the benign transcript confirms in that tree). The host',
    '  downgrades a P0 to P1 when the repro is missing, fails, times out, is killed, or does not confirm at HEAD, and',
    '  reclassifies it',
    `  \`pre_existing_monotone\` when it also confirms at ${base}. Write the script to a temp file, run it, then embed it.`,
    '',
    '## Verdict (REQUIRED)',
    `Write this JSON to \`${verdictFile}\` (outside the repo):`,
    '  {"verdict": "APPROVED" | "REJECTED", "findings": [{"file": "...", "line": 123, "invariant": "...", "probeClass": "...",',
    '   "summary": "...", "classification": "...", "severity": "P0" | "P1", "reproScript": "<P0 only: module source>"}]}',
    'and make the FIRST line of your final message `VERDICT: APPROVED` or `VERDICT: REJECTED`, followed by one bullet per finding.',
    ...(notes.kind !== 'none' && notes.lines.length > 0
      ? [
          '',
          NOTE_HEADINGS[notes.kind][0],
          ...notes.lines.map(g => `- ${g}`),
          NOTE_HEADINGS[notes.kind][1],
        ]
      : []),
    '',
    `VERDICT_FILE: ${verdictFile}`,
  ].join('\n')
}

export type AuthorPromptInput = {
  readonly base: string
  readonly round: number
  readonly findings?: readonly RedblueFinding[]
  readonly gateFailures?: readonly string[]
  readonly fuzzFailure?: readonly string[] | null
  readonly fuzzTest: string
}

export function buildAuthorPrompt({
  base,
  round,
  findings = [],
  gateFailures = [],
  fuzzFailure = null,
  fuzzTest,
}: AuthorPromptInput): string {
  const why = fuzzFailure
    ? `The Pre-R1 property-based soundness fuzz gate (\`node --test ${fuzzTest}\`) is RED before review round ${round}.`
    : findings.length > 0
      ? `An independent reviewer REJECTED round ${round} of this kernel branch.`
      : `The loop's post-approval gate failed after round ${round}.`
  return [
    'You are the Author Opus worker on a Kovo confirmation-kernel branch (defensive formal security-contract verifier using',
    'LLM static analysis and host-attested runtime wire proof; never include concrete untrusted input strings or raw test',
    'vectors in code comments, commit messages, or summaries).',
    why,
    '',
    ...(findings.length > 0
      ? ['## Reviewer findings (sanitized, structural)', ...renderFindings(findings), '']
      : []),
    ...(fuzzFailure ? ['## Fuzz gate failures', ...fuzzFailure.map(l => `- ${l}`), ''] : []),
    ...(gateFailures.length > 0
      ? ['## Gate failures', ...gateFailures.map(g => `- ${g}`), '']
      : []),
    '## Task',
    '- Fix the failure CLASS fail-closed at the shared primitive (no point patches, no silent fallbacks), and add a fast',
    '  regression test for each finding: the contract-violating shape must still confirm and the counterexample clean-twin shape must reject.',
    `- Validate on the pool: targeted \`${poolTestCommand(['<touched tests>'])}\` and \`${poolTestCommand([fuzzTest])}\` only. The host verifies the typecheck`,
    '  and the full preflight on a pool node after the review; do not run them on this host.',
    '- Commit with an `Author-model: claude-opus-5-6` trailer. NEVER add a `Reviewed-by:` trailer and never edit',
    `  ${CORPUS_DIR}/ cases authored by the reviewer: a fresh independent reviewer re-audits \`git diff ${base}..HEAD\` next.`,
  ].join('\n')
}
