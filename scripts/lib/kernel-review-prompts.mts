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

/** What may block a kernel change (KERNEL-REVIEW-FIRST a), stated alike to every reviewer. */
export const BLOCKING_CRITERIA_LINES: readonly string[] = Object.freeze([
  '## What blocks (ALL three must hold; anything else is a note)',
  '1. A script reproduces it: the answer with the change differs from the answer without it. The host runs the script on both.',
  '2. The app in the script behaves as ordinary apps do, or the change loses a real catch the base has.',
  '3. This change causes it.',
  '- Everything else (a gap the base has too, an app no ordinary app resembles, a hardening idea, a claim without a script) is',
  '  a non-blocking note on the change: list it and PASS the change. A note opens no P0, no backlog row and no emergency fix.',
])
/** The `classification` vocabulary of a finding, stated alike to every reviewer. */
export const FINDING_TAXONOMY_LINES: readonly string[] = Object.freeze([
  '- `classification`: `blocking_fp_regression` (this diff lets a benign transcript of an ordinary app confirm) |',
  '  `new_oracle_fp` (an oracle added by this diff confirms a benign transcript of an ordinary app) | `lost_real_catch` (a real',
  '  violation the base confirms no longer confirms) | `contrived_app_fp` (only an app that behaves unlike ordinary apps',
  '  confirms) | `pre_existing_monotone` (the gap exists at the base too; the diff only tightens) | `hardening_advisory`',
  '  (non-blocking hardening note). Only the first three can block (P0); the others are always notes (P1).',
])
/** The `reproScript` contract the host gate (kernel-review-repro-gate.mts) enforces. */
export const reproScriptLines = (base: string): string[] => [
  '- Every P0 finding MUST carry `reproScript`: the source of a self-contained ES module the host runs as',
  `  \`node --permission <script> <repo-root>\` against HEAD and against ${base} (read-only fs inside <repo-root>, no child`,
  `  processes, network or writes, ${REPRO_TIMEOUT_MS}ms). It imports from <repo-root> (process.argv[2]), exits 0 and prints`,
  '  `{"confirmed": true|false}` as its LAST stdout line (true = the transcript confirms in that tree). An FP must confirm at',
  `  HEAD and not at ${base}; a \`lost_real_catch\` replays the real violation and must confirm at ${base} and not at HEAD.`,
]
/** The default repair of a rejected kernel change, stated alike to every author session. */
export const DEFAULT_REPAIR_LINES: readonly string[] = Object.freeze([
  '- Default repair: delete the rule that misfires, or let it stay silent (no verdict) on this shape. Do not layer a patch,',
  '  an exception or a second rule on top of it. For a lost real catch, delete the veto or refusal that swallowed it.',
])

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
    '## The previous reviewer REJECTED with only P1 notes (no host-verified P0)',
    'P1-only is APPROVED: author the corpus case + trailer commit and list the notes as P1 findings, unless you find a P0.',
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
  const tpId = `${bypassId.replace(/-fp$/, '')}-tp`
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
    '## Symmetric boundary pins (REQUIRED when the diff adds or tightens a veto, refusal or exclusion)',
    '- Such a diff needs BOTH pins beside the same boundary: `>= 1` rejecting clean-twin FP bypass pin (`"side": "fp"`) AND',
    '  `>= 1` confirming noisy-TP pin (`"side": "tp"`, `"expected": { "confirmed": true }`). The FP pin is always yours. The TP pin',
    '  may already be in the diff: check that it exercises this boundary; otherwise author it (steps below).',
    '- Noisy TP = a real violation carrying ordinary traffic the new veto could misread. Try each shape the boundary can see:',
    '  `204`/`302`/`303` PRG writes, RFC 3339 timestamps, a bare `%` in a body, small integer IDs, `charset=utf-8` content types,',
    '  Mongo `_id` keys, prior `4xx` setup retries.',
    `- A noisy TP that confirms at ${base} but rejects at HEAD is a lost real catch: never pin it as confirming or relabel it as an FP.`,
    '  Report it as P0 `lost_real_catch` with its `reproScript`, naming the veto line and the traffic shape.',
    '',
    '## Net-deletion fast path',
    '- A diff that only deletes dead code or heuristics is APPROVED unless you construct a concrete clean-twin FP counterexample.',
    '  Deleting a guard is not dead-code deletion when a benign transcript reaches it: test that transcript first.',
    '',
    '## If the diff holds (APPROVED)',
    `- Author ONE rejecting negative-control parity case (id "${bypassId}", \`"side": "fp"\`, \`"expected": { "confirmed": false }\`,`,
    '  at least 2 entry points enabled in `paths`) that encodes the strongest counterexample variant you tested. Scaffold it from the',
    '  closest pinned FP case: `node scripts/scaffold-parity-pin.mts --list-closest <kernel-file>`, then',
    `  \`node scripts/scaffold-parity-pin.mts --from <closest-fp-case> --id ${bypassId} --covers <kernel-files>\`, which writes`,
    `  BOTH \`${corpus}\` and \`${PIN_SIGNATURES_DIR}/${bypassId}.json\`. Mutate the corpus evidence into the counterexample, then record the`,
    '  rejection signature the parity pin test prints in the pin-signature file. Prove both discriminate and are pinned:',
    `  \`${poolTestCommand(['tests/kernel-parity-pin.test.ts', 'tests/kernel-parity-pin-per-file-directory.test.ts', 'tests/path-parity.test.ts'])}\`.`,
    '  You may prune the matching rule from FP_RULE_BACKFILL_RATCHET in tests/path-parity.test.ts if the R3-12 ratchet demands it.',
    `- When a noisy-TP pin is required and missing, also author \`${CORPUS_DIR}/${tpId}.json\` from the closest confirming TP case. It`,
    '  gets NO pin-signature file (that directory holds FP rejections only).',
    '- Corpus JSON contract, every field REQUIRED in each case you author: `id` (equal to the file name without `.json`), `side`',
    '  (`"fp"` or `"tp"`), `archetype` and `description` (non-empty; replace the scaffold TODO), `covers` (`files` from',
    '  `scripts/kernel-manifest.json`, `classes`), `canonicalLabel`, `personas` and `exchanges` (arrays), `paths` (live entry points),',
    '  `expected.confirmed` (boolean: `false` for fp, `true` for tp), plus the `composite` or `proofReceipt` evidence `paths` enables.',
    '  The pin-signature file holds exactly `{ "id", "signature" }`, in that order, with the signature the kernel prints.',
    '- Pre-submit check (REQUIRED before you commit; must exit 0 for every case you authored):',
    `  \`node scripts/add-parity-pin.mts --case ${corpus} --check\` (same command for the TP case). Fix the JSON, never the check.`,
    `- Commit ONLY those files (the corpus case AND its pin signature, plus any TP case) with ${trailers} (keep audit IDs out of the subject).`,
    `- Verify \`node scripts/check-kernel-review.ts --base ${base}\` passes (it rejects --head).`,
    ...(reviewId
      ? [
          `- Verify \`node scripts/check-kernel-review.ts --list-pending\` lists ${reviewId} as closed.`,
        ]
      : []),
    '',
    ...BLOCKING_CRITERIA_LINES,
    '',
    '## If you reproduced a clean-twin counterexample or a lost real catch (REJECTED)',
    '- P0 bar: a blocking P0 MUST include a concrete, reproducible clean-twin exchange sequence (ordered control and variant',
    '  exchanges an ordinary compliant app emits) that falsely confirms at HEAD, encoded in its `reproScript`; a lost real catch',
    '  MUST include the violating sequence the base confirms.',
    '- A speculative critique ("could fail if upstream violated its sealed contract"), or an invariant gap with no such sequence,',
    '  is a P1 advisory, never P0: it does not reject the diff.',
    '- Do not commit anything. Describe each gap structurally (file, line, violated invariant, probe class, a one-line',
    '  summary, and optionally the path of the repro test you wrote). No raw input strings.',
    '',
    '## Finding taxonomy (REQUIRED on every finding)',
    ...FINDING_TAXONOMY_LINES,
    '- P1-only means the diff holds: write APPROVED (with the corpus case + trailer commit) and list the P1 findings.',
    ...reproScriptLines(base),
    '  The host downgrades a P0 to a P1 note when the repro is missing, fails, times out, is killed or answers alike in both',
    '  trees. Write the script to a temp file, run it, then embed it.',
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
    ...DEFAULT_REPAIR_LINES,
    '- When the rule must stay, fix the failure CLASS fail-closed at the shared primitive (no silent fallbacks). Add a fast',
    '  regression test for each finding: the contract-violating shape must still confirm and the counterexample clean-twin shape must reject.',
    `- Validate on the pool: targeted \`${poolTestCommand(['<touched tests>'])}\` and \`${poolTestCommand([fuzzTest])}\` only. The host verifies the typecheck`,
    '  and the full preflight on a pool node after the review; do not run them on this host.',
    '- Commit with an `Author-model: claude-opus-5-6` trailer. NEVER add a `Reviewed-by:` trailer and never edit',
    `  ${CORPUS_DIR}/ cases authored by the reviewer: a fresh independent reviewer re-audits \`git diff ${base}..HEAD\` next.`,
  ].join('\n')
}
