#!/usr/bin/env node
/**
 * Autonomous Independent Kernel Review Loop (independent kernel review lane, AGENTS.md "Independent kernel review lane").
 *
 * Drives a confirmation-kernel branch from "author done" to "independently approved" without coordinator turns:
 *
 *   0. Pre-R1 fuzz gate: `node --test <fuzz-test>` ($0 LLM, ~1s, default `tests/kernel-property-fn-fp-fuzzer.test.ts`) in
 *      the worktree. A red fuzzer dispatches an Author Opus fix (`dispatch-worker.mjs --tier standard`) BEFORE any
 *      review round is spent (re-checked before every round; bounded by `--max-fuzz-fixes`).
 *   1. Round N: a FRESH independent Reviewer Opus session (`dispatch-worker.mjs --tier standard --mode implement`;
 *      every dispatch is a new `claude -p` session that never saw the author's context) audits `git diff <base>..HEAD`
 *      against the touched oracles' fail-closed invariants and writes a structured verdict file (outside the repo):
 *        - APPROVED: it scaffolded `tests/parity/{corpus,pin-signatures}/<case-id>.json` (a `side: "fp"` case with
 *          `expected.confirmed: false` + its signature pin) and committed both with `Reviewed-by: <reviewer-model> <case-id>`
 *          (plus `Closes-post-review: <review-id>` on the SAME commit for `--review-id`). The loop then independently
 *          verifies: the corpus case, its pin (fail fast), the git trailer(s), that the reviewer's commits touch ONLY
 *          parity-corpus files, a clean tree, `node scripts/check-kernel-review.ts --base <base>`, with `--review-id`
 *          that `check-kernel-review.ts --list-pending --json` reports the review CLOSED, and
 *          `bash scripts/worker-gate.sh --preflight` ON A POOL NODE at HEAD (`--recut-from M`: M..HEAD recut onto main,
 *          lib/kernel-review-closer-preflight.mts; no pool node = inconclusive, never a local run). All green -> exit 0.
 *        - REJECTED: typed findings (classification -> P0/P1, lib/kernel-review-verdict.mts). The host runs each P0's inline
 *          repro against HEAD and base (lib/kernel-review-repro-gate.mts) and rewrites the verdict file host-gated; P0s left
 *          are SANITIZED (code refs kept; variant-input-shaped spans, URLs, credentials redacted) and feed an Author Opus
 *          dispatch, then Round N+1. P1-only (ADVISORY) never dispatches the author. An APPROVED that fails ONLY the
 *          format gates (corpus / pin / trailers) gets FORMAT_RETRY_BUDGET in-round reviewer retries.
 *   2. `dispatch-worker.mjs` exit 42 (`safety_stops` / model-downgrade handoff) stops the loop cleanly with exit 42 and
 *      a concise handoff summary so the post-merge route escalates to Opus Cyber (else waits) on the preserved worktree.
 *
 * Hard timeouts (bls-05 K-18b): every child is bounded so a hung dispatch / fuzz / gate / git step can never silently
 * stall the 24h review SLA. Dispatch sessions get `--dispatch-timeout-ms` (default 3h), every other step
 * `--step-timeout-ms` (default 30m), git plumbing GIT_STEP_TIMEOUT_MS. A timed-out child gets SIGTERM, then SIGKILL after
 * PROCESS_KILL_GRACE_MS, and the loop stops with `status=inconclusive` naming the step; git also fails closed on non-zero.
 *
 * Output (token budget): stdout is ONE machine-readable line
 *   `[kernel-redblue] DONE status=<approved|handoff|rejected|exhausted|fuzz_failed|no_verdict|inconclusive|error> exit=<n>
 *    rounds=<N> head=<sha> log=<path>`
 * plus <= 10 summary lines on non-approved outcomes. Progress notes go to stderr; raw step output, prompts, verdict
 * files and a JSONL event log live OUTSIDE the repo (`$KOVO_REDBLUE_LOG_DIR`, default
 * `${KOVO_STATE_DIR:-~/.config/kovo}/redblue-logs/<worktree>-<stamp>/`).
 *
 * Test hooks: `KOVO_REDBLUE_DISPATCH_BIN` replaces `scripts/dispatch-worker.mjs` (same argv; `.mjs/.js/.ts` run via
 * node). Dispatch children also get `KOVO_REDBLUE_ROLE`, `KOVO_REDBLUE_ROUND`, `KOVO_REDBLUE_VERDICT_FILE`.
 * `runRedBlueLoop(options, deps)` takes an injectable `deps.run` for hermetic unit tests.
 *
 * Exit codes: 0 approved, 1 not approved (rejected/exhausted/fuzz_failed/no_verdict/error), 2 usage, 42 handoff.
 */

import { appendFileSync, existsSync, mkdirSync, readFileSync, renameSync, statSync, writeFileSync } from 'node:fs'
import { writeGeneratedBrief } from './lib/log-redact.mts'
import { homedir } from 'node:os'
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { INFRA_FAULT_EXIT, childVerdict, gateVerdict, verdictExits } from './lib/merge-infra-verdict.mts'
import { reapWorktreeOrphans, runProcess } from './lib/kernel-review-dispatch-process.mts'
import { gitTrailerLines, isConcreteReviewId, isRejectingFpCase } from './lib/kernel-post-review.ts'
import { AUTHOR_LAUNCH, proxyModelRefusal, resolveDispatchCommand, reviewerLaunch } from './lib/kernel-review-launcher.mts'
import { POOL_PREFLIGHT_GATE, runPoolPreflight } from './lib/kernel-review-pool-preflight.mts'
import { recutCloserPreflightTip } from './lib/kernel-review-closer-preflight.mts'
import { closureScanFailures, readTeedLog, resetTeedLog } from './lib/kernel-review-closure-scan.mts'
import { redblueReceiptLines } from './lib/r305-review-receipt.mts'
import { formatFinding, gatedVerdictDoc, parseVerdict, renderFindings, sanitizeText, summarizeTestFailure } from './lib/kernel-review-verdict.mts'
import { REPRO_TIMEOUT_MS, gateRepros } from './lib/kernel-review-repro-gate.mts'
import { runFuzzGateStep } from './lib/kernel-review-fuzz-gate.mts'
import { poolTestCommand } from './pool-test.mts'
import { spawnPoolScheduler } from './lib/post-job-remote-offload.mts'
export { resolveDispatchCommand }
export { MAX_FINDINGS, MAX_FINDING_CHARS, formatFinding, parseVerdict, sanitizeFinding, sanitizeText, summarizeTestFailure }
  from './lib/kernel-review-verdict.mts'

export const HANDOFF_EXIT_CODE = 42
/** dispatch-worker.mjs's exits: 0 clean, 1 error, HANDOFF_EXIT_CODE handoff (137 OOM is a crash: no verdict). */
const DISPATCH_EXITS = verdictExits({ 0: 0, 1: 1, [HANDOFF_EXIT_CODE]: HANDOFF_EXIT_CODE })
/** `node --test` and check-kernel-review.ts: 0 pass, 1 fail; any other exit (2 usage, 3 git read) names no verdict. */
const PASS_FAIL_EXITS = verdictExits({ 0: 0, 1: 1 })
/** A git read: only exit 0 is its answer; any other exit (128 fatal) is no verdict, never "no files / clean tree". */
const GIT_READ_EXITS = verdictExits({ 0: 0 })
export const USAGE_EXIT_CODE = 2
export const DEFAULT_MAX_ROUNDS = 5
export const MAX_ROUNDS_CAP = 20
export const DEFAULT_MAX_FUZZ_FIXES = 2
export const DEFAULT_FUZZ_TEST = 'tests/kernel-property-fn-fp-fuzzer.test.ts'
export const DEFAULT_REVIEWER_MODEL = 'claude-opus-5-5'
export const CORPUS_DIR = 'tests/parity/corpus'
const PIN_SIGNATURES_DIR = 'tests/parity/pin-signatures'
/** Files an independent reviewer may commit (negative-control corpus + the parity ratchet it may have to prune). */
export const REVIEWER_WRITABLE_RE = /^tests\/(?:parity\/|path-parity\.test\.ts$)/
export const BYPASS_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{2,95}$/
/** In-loop reviewer retries for an APPROVED verdict that failed ONLY the format gates (corpus / pin / trailer). */
export const FORMAT_RETRY_BUDGET = 1
export const SUMMARY_MAX_LINES = 10
/** Operator wall-clock budget per dispatch-worker session (one Opus review / fix); `--dispatch-timeout-ms`. */
export const DEFAULT_DISPATCH_TIMEOUT_MS = 3 * 60 * 60_000
/** Operator wall-clock budget per fuzz / check-kernel-review / preflight step; `--step-timeout-ms`. */
export const DEFAULT_STEP_TIMEOUT_MS = 30 * 60_000
/** Read-only git plumbing (rev-parse / log / diff / status) on one local worktree. */
export const GIT_STEP_TIMEOUT_MS = 2 * 60_000
/** Upper bound for either timeout flag: the review lane's 24h SLA (r3-05-kernel-review.md). */
export const TIMEOUT_CEILING_MS = 24 * 60 * 60_000
/** A reviewer that wrote a parseable verdict gets this long to exit before its group is stopped; `--verdict-grace-ms`. */
export const DEFAULT_VERDICT_GRACE_MS = 2 * 60_000
export { OUTPUT_TAIL_BYTES, PROCESS_KILL_GRACE_MS, TIMEOUT_EXIT_CODE, runProcess } from './lib/kernel-review-dispatch-process.mts'
const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url))
const DONE_PREFIX = '[kernel-redblue] DONE'

export const USAGE = `Usage: node scripts/kernel-review-loop.mjs --worktree <dir> --base <ref> --bypass-id <id> [options]

Autonomous dual-session review loop for confirmation-kernel branches: Pre-R1 soundness fuzz gate, then up to
--max-rounds fresh independent Reviewer Opus rounds; REJECTED findings (sanitized) feed an Author Opus fix.

Options:
  --worktree <dir>        Kernel branch worktree (required).
  --base <ref>            Review base ref; the reviewer audits git diff <base>..HEAD (required).
  --bypass-id <id>        Parity corpus case id the reviewer must author (tests/parity/corpus/<id>.json).
  --max-rounds <n>        Review rounds (default ${DEFAULT_MAX_ROUNDS}, max ${MAX_ROUNDS_CAP}).
  --fuzz-test <path>      Pre-R1 fuzz suite, run as node --test <path> in the worktree
                          (default ${DEFAULT_FUZZ_TEST}).
  --max-fuzz-fixes <n>    Author fix attempts for a red fuzz gate before giving up (default ${DEFAULT_MAX_FUZZ_FIXES}).
  --fuzz-attested <sha>   The caller already ran the fuzz suite green at <sha> on a pool node: the gate is green only
                          while the worktree is exactly <sha> and clean (needs --max-rounds 1 --max-fuzz-fixes 0).
  --reviewer-model <id>   Reviewer model id for the Reviewed-by trailer: the Opus reviewer ${DEFAULT_REVIEWER_MODEL} (the default).
  --reviewer-route cyber  Run the Opus reviewer on Opus Cyber (dispatch-worker --model opus-cyber; post-merge safety-stop ladder).
  --review-id <id>        Close this open post-review (Post-review: pending <id>, or expedited-<sha12> for an
                          Expedited-kernel-fix: commit): the reviewer commit must also carry Closes-post-review: <id>,
                          and approval requires check-kernel-review.ts --list-pending to report it closed.
  --recut-from <sha>      The closer lands as <sha>..HEAD replayed onto main: the approval preflight gates that tip.
  --dispatch-timeout-ms <n>  Hard wall clock per dispatch-worker session (default ${DEFAULT_DISPATCH_TIMEOUT_MS}).
  --step-timeout-ms <n>   Hard wall clock per fuzz / gate step (default ${DEFAULT_STEP_TIMEOUT_MS}).
                          Both max ${TIMEOUT_CEILING_MS}; a timeout stops the loop with status=inconclusive (exit 75).
  --verdict-grace-ms <n>  Once the reviewer verdict file parses, wait this long for the dispatch to exit, then stop its
                          process group and record the verdict (default ${DEFAULT_VERDICT_GRACE_MS}).
  --prior-gate-failures <json>  JSON array of a previous attempt's approval-gate failures; the round-1
                          reviewer prompt lists them so it does not repeat them.
  --log-dir <dir>         Loop log directory (must be outside the worktree).
  --dry-run               Print the JSON plan; spawn nothing, write nothing.
  -h, --help              Show this help.

Env: KOVO_REDBLUE_DISPATCH_BIN (dispatch-worker replacement / test mock), KOVO_REDBLUE_LOG_DIR,
KOVO_STATE_DIR (default ~/.config/kovo).
Exit codes: 0 approved, 1 not approved, ${USAGE_EXIT_CODE} usage error, ${HANDOFF_EXIT_CODE} dispatch-worker handoff (escalate to Opus Cyber).
`

export class RedBlueUsageError extends Error {
  constructor(message) {
    super(message)
    this.name = 'RedBlueUsageError'
  }
}

const VALUE_FLAGS = new Map([
  ['--worktree', 'worktree'], ['--base', 'base'], ['--bypass-id', 'bypassId'], ['--max-rounds', 'maxRounds'], ['--recut-from', 'recutFrom'],
  ['--fuzz-test', 'fuzzTest'], ['--max-fuzz-fixes', 'maxFuzzFixes'], ['--reviewer-model', 'reviewerModel'], ['--log-dir', 'logDir'],
  ['--reviewer-route', 'reviewerRoute'],
  ['--review-id', 'reviewId'], ['--dispatch-timeout-ms', 'dispatchTimeoutMs'], ['--step-timeout-ms', 'stepTimeoutMs'],
  ['--fuzz-attested', 'fuzzAttested'], ['--verdict-grace-ms', 'verdictGraceMs'], ['--prior-gate-failures', 'priorGateFailures'],
])

function parseIntFlag(flag, raw, min, max) {
  if (!/^\d+$/.test(String(raw))) throw new RedBlueUsageError(`${flag} must be an integer, got "${raw}"`)
  const n = Number(raw)
  if (n < min || n > max) throw new RedBlueUsageError(`${flag} must be between ${min} and ${max}, got ${n}`)
  return n
}

/** Parse + validate CLI argv (without node/script). Pure: never touches the filesystem. */
export function parseArgs(argv) {
  const opts = {
    worktree: undefined, base: undefined, bypassId: undefined, maxRounds: DEFAULT_MAX_ROUNDS, fuzzTest: DEFAULT_FUZZ_TEST,
    maxFuzzFixes: DEFAULT_MAX_FUZZ_FIXES, reviewerModel: DEFAULT_REVIEWER_MODEL, logDir: undefined, reviewId: undefined,
    dispatchTimeoutMs: DEFAULT_DISPATCH_TIMEOUT_MS, stepTimeoutMs: DEFAULT_STEP_TIMEOUT_MS, fuzzAttested: undefined,
    verdictGraceMs: DEFAULT_VERDICT_GRACE_MS, priorGateFailures: [], recutFrom: undefined,
    reviewerRoute: undefined,
    dryRun: false, help: false,
  }
  for (let i = 0; i < argv.length; i++) {
    const raw = argv[i]
    if (raw === '-h' || raw === '--help') { opts.help = true; continue }
    if (raw === '--dry-run') { opts.dryRun = true; continue }
    const eq = raw.startsWith('--') ? raw.indexOf('=') : -1
    const flag = eq > 0 ? raw.slice(0, eq) : raw
    const key = VALUE_FLAGS.get(flag)
    if (!key) throw new RedBlueUsageError(raw.startsWith('-') ? `unknown option ${flag}` : `unexpected positional argument "${raw}"`)
    const value = eq > 0 ? raw.slice(eq + 1) : argv[++i]
    if (value === undefined || value === '' || (eq < 0 && value.startsWith('--'))) throw new RedBlueUsageError(`${flag} requires a value`)
    opts[key] = value
  }
  if (opts.help) return opts
  for (const [flag, key] of [['--worktree', 'worktree'], ['--base', 'base'], ['--bypass-id', 'bypassId']]) {
    if (!opts[key]) throw new RedBlueUsageError(`${flag} is required`)
  }
  if (opts.base.startsWith('-')) throw new RedBlueUsageError(`--base must be a git ref, got "${opts.base}"`)
  if (!BYPASS_ID_RE.test(opts.bypassId)) throw new RedBlueUsageError(`--bypass-id must match ${BYPASS_ID_RE} (file-name safe), got "${opts.bypassId}"`)
  if (!/^[a-z][a-z0-9.-]*\d[a-z0-9.-]*$/i.test(opts.reviewerModel)) {
    throw new RedBlueUsageError(`--reviewer-model must be a concrete versioned model id (e.g. ${DEFAULT_REVIEWER_MODEL}), got "${opts.reviewerModel}"`)
  }
  const launch = reviewerLaunch(opts)
  if (typeof launch === 'string') throw new RedBlueUsageError(launch)
  if (opts.reviewId !== undefined && !isConcreteReviewId(opts.reviewId)) {
    throw new RedBlueUsageError(`--review-id must be a concrete post-review id (e.g. k1-tenancy-guard-r2), got "${opts.reviewId}"`)
  }
  opts.maxRounds = parseIntFlag('--max-rounds', opts.maxRounds, 1, MAX_ROUNDS_CAP)
  opts.maxFuzzFixes = parseIntFlag('--max-fuzz-fixes', opts.maxFuzzFixes, 0, 10)
  opts.dispatchTimeoutMs = parseIntFlag('--dispatch-timeout-ms', opts.dispatchTimeoutMs, 1, TIMEOUT_CEILING_MS)
  opts.stepTimeoutMs = parseIntFlag('--step-timeout-ms', opts.stepTimeoutMs, 1, TIMEOUT_CEILING_MS)
  opts.verdictGraceMs = parseIntFlag('--verdict-grace-ms', opts.verdictGraceMs, 0, TIMEOUT_CEILING_MS)
  if (opts.fuzzAttested !== undefined && (!/^[0-9a-f]{40}$/.test(opts.fuzzAttested) || opts.maxRounds !== 1 || opts.maxFuzzFixes !== 0)) {
    throw new RedBlueUsageError('--fuzz-attested needs a full 40-hex commit sha, --max-rounds 1 and --max-fuzz-fixes 0')
  }
  if (opts.recutFrom !== undefined && !/^[0-9a-f]{40}$/.test(opts.recutFrom)) throw new RedBlueUsageError('--recut-from needs a 40-hex sha')
  opts.priorGateFailures = parsePriorGateFailures(opts.priorGateFailures)
  if (isAbsolute(opts.fuzzTest) || opts.fuzzTest.split(/[\\/]/).includes('..')) {
    throw new RedBlueUsageError(`--fuzz-test must be a worktree-relative path, got "${opts.fuzzTest}"`)
  }
  return opts
}

/**
 * `--prior-gate-failures <json>`: a JSON array of the previous attempt's independent approval-gate failures (the async
 * post-merge lane's errored attempt, kernel-post-merge-review.mts), rendered into the round-1 reviewer prompt.
 */
function parsePriorGateFailures(raw) {
  if (Array.isArray(raw)) return raw.map((g) => sanitizeText(g))
  let doc
  try { doc = JSON.parse(raw) } catch { doc = null }
  if (!Array.isArray(doc) || !doc.every((g) => typeof g === 'string')) {
    throw new RedBlueUsageError('--prior-gate-failures must be a JSON array of strings')
  }
  return doc.map((g) => sanitizeText(g))
}

/** `{ worktree, base, bypassId, maxRounds, ..., dryRun }` -> argv, so object callers get the same validation. */
export function optionsToArgv(obj = {}) {
  const argv = []
  for (const [flag, key] of VALUE_FLAGS) {
    const v = obj[key]
    if (v !== undefined && v !== null) argv.push(flag, Array.isArray(v) ? JSON.stringify(v) : String(v))
  }
  if (obj.dryRun) argv.push('--dry-run')
  if (obj.help) argv.push('--help')
  return argv
}

/** `[dispatch-worker] DONE ...` line + optional `handoff: <path> reason=...` line from a dispatch summary. */
export function parseDispatchSummary(text) {
  const lines = String(text ?? '').split('\n')
  const done = lines.find((l) => l.startsWith('[dispatch-worker] DONE')) ?? null
  const handoff = lines.find((l) => l.startsWith('handoff: ')) ?? null
  const status = done ? (/\bstatus=(\S+)/.exec(done)?.[1] ?? null) : null
  return { done, handoff, status }
}

// ------------------------------------------------------------------------------------------------
// Prompts
// ------------------------------------------------------------------------------------------------
/** Reviewer notes from the loop: `{ kind: 'none' }` or `{ kind: 'prior_gate' | 'format_retry' | 'advisory_only', lines }`. */
const NOTE_HEADINGS = Object.freeze({
  prior_gate: ['## Previous approval failed the loop\'s independent gate',
    'Re-audit the current HEAD and fix your corpus case / trailer commit if that was the cause.'],
  format_retry: [`## Your APPROVED verdict failed ONLY the loop's format gates (in-round retry, ${FORMAT_RETRY_BUDGET} allowed)`,
    'Fix exactly these corpus / pin-signature / trailer problems with a new parity-only commit, then rewrite the verdict file.'],
  advisory_only: ['## The previous reviewer REJECTED with only P1 advisories (no host-verified P0)',
    'P1-only is APPROVED: author the corpus case + trailer commit and list the advisories as P1 findings, unless you find a P0.'],
})
const NO_NOTES = Object.freeze({ kind: 'none', lines: [] })

export function buildReviewerPrompt({
  base, bypassId, round, maxRounds, verdictFile, reviewerModel, reviewId, receipt, notes = NO_NOTES }) {
  const corpus = `${CORPUS_DIR}/${bypassId}.json`
  const trailers = reviewId
    ? `the git trailer paragraph \`Reviewed-by: ${reviewerModel} ${bypassId}\` + \`Closes-post-review: ${reviewId}\``
      + ' (BOTH on the same commit, unindented, in the final blank-line-separated paragraph)'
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
    '3. Do NOT edit any src/, scripts/, or non-parity test file. Do not fix the author\'s code.',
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
    ...(reviewId ? [`- Verify \`node scripts/check-kernel-review.ts --list-pending\` lists ${reviewId} as closed.`] : []),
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
      ? ['', NOTE_HEADINGS[notes.kind][0], ...notes.lines.map((g) => `- ${g}`), NOTE_HEADINGS[notes.kind][1]]
      : []),
    '',
    `VERDICT_FILE: ${verdictFile}`,
  ].join('\n')
}

export function buildAuthorPrompt({ base, round, findings = [], gateFailures = [], fuzzFailure = null, fuzzTest }) {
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
    ...(findings.length > 0 ? ['## Reviewer findings (sanitized, structural)', ...renderFindings(findings), ''] : []),
    ...(fuzzFailure ? ['## Fuzz gate failures', ...fuzzFailure.map((l) => `- ${l}`), ''] : []),
    ...(gateFailures.length > 0 ? ['## Gate failures', ...gateFailures.map((g) => `- ${g}`), ''] : []),
    '## Task',
    '- Fix the failure CLASS fail-closed at the shared primitive (no point patches, no silent fallbacks), and add a fast',
    '  regression test for each finding: the contract-violating shape must still confirm and the counterexample clean-twin shape must reject.',
    `- Validate on the pool: targeted \`${poolTestCommand(['<touched tests>'])}\` and \`${poolTestCommand([fuzzTest])}\` only. The host verifies the typecheck`,
    '  and the full preflight on a pool node after the review; do not run them on this host.',
    '- Commit with an `Author-model: claude-opus-5-5` trailer. NEVER add a `Reviewed-by:` trailer and never edit',
    `  ${CORPUS_DIR}/ cases authored by the reviewer: a fresh independent reviewer re-audits \`git diff ${base}..HEAD\` next.`,
  ].join('\n')
}

// ------------------------------------------------------------------------------------------------
// Process + filesystem helpers
// ------------------------------------------------------------------------------------------------
/** A step that prevents the loop from reaching a review verdict. */
export class RedBlueStepError extends Error {
  constructor(message, status) {
    super(message)
    this.name = 'RedBlueStepError'
    this.status = status
  }
}

export function resolveLogDir({ opts, worktree, env = process.env, now = Date.now() }) {
  if (opts.logDir) return resolve(opts.logDir)
  const root = env.KOVO_REDBLUE_LOG_DIR?.trim() || join(env.KOVO_STATE_DIR?.trim() || join(homedir(), '.config', 'kovo'), 'redblue-logs')
  const stamp = new Date(now).toISOString().replace(/[:.]/g, '-')
  return resolve(root, `${basename(worktree).replace(/[^\w.-]+/g, '_')}-${stamp}`)
}

const isInside = (child, parent) => {
  const rel = relative(parent, child)
  return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel))
}

/** Validate the reviewer-authored corpus case with the gate's single predicate (`isRejectingFpCase`). */
export function checkCorpusCase(worktree, bypassId, readFile = (p) => readFileSync(p, 'utf8')) {
  const rel = `${CORPUS_DIR}/${bypassId}.json`
  let doc
  try { doc = JSON.parse(readFile(join(worktree, rel))) } catch (err) {
    return { ok: false, reason: `${rel} missing or not valid JSON (${err?.code ?? 'parse error'})` }
  }
  if (!isRejectingFpCase(doc)) return { ok: false, reason: `${rel} must be a rejecting case: side=fp with expected.confirmed=false` }
  if (doc?.id !== undefined && doc.id !== bypassId) return { ok: false, reason: `${rel} id ${String(doc.id).slice(0, 80)} != ${bypassId}` }
  return { ok: true, reason: null }
}

/** The case's `{ id, signature }` pin: kernel-parity-pin tests fail every unpinned FP case, so the loop fails fast on it. */
function checkPinSignature(worktree, bypassId, readFile) {
  const rel = `${PIN_SIGNATURES_DIR}/${bypassId}.json`
  let doc
  try { doc = JSON.parse(readFile(join(worktree, rel))) } catch (err) {
    return `${rel} missing or not valid JSON (${err?.code ?? 'parse error'}): scaffold it with node scripts/scaffold-parity-pin.mts`
      + ` --from CLOSEST_FP_CASE --id ${bypassId} --covers KERNEL_FILES`
  }
  const ok = doc?.id === bypassId && typeof doc?.signature === 'string' && doc.signature !== ''
  return ok ? null : `${rel} must carry id ${bypassId} and the non-empty signature the parity pin test prints`
}

export function buildPlan(opts, { worktree, env = process.env, logDir }) {
  const launches = { review: reviewerLaunch(opts), author: AUTHOR_LAUNCH }
  const session = (role) => {
    const l = launches[role]
    const { command, prefix } = resolveDispatchCommand(env, l)
    return { command, args: [...prefix, ...l.flags, '--worktree', worktree,
      '--prompt-file', `<logDir>/${role}-r<N>.prompt.md`, '--log', `<logDir>/${role}-r<N>.dispatch.log`, ...l.tail] }
  }
  return {
    tool: 'kernel-redblue-loop', worktree, base: opts.base, bypassId: opts.bypassId, maxRounds: opts.maxRounds,
    maxFuzzFixes: opts.maxFuzzFixes, reviewerModel: opts.reviewerModel, reviewId: opts.reviewId ?? null, logDir,
    timeoutsMs: { dispatch: opts.dispatchTimeoutMs, step: opts.stepTimeoutMs, git: GIT_STEP_TIMEOUT_MS },
    dispatchRoute: { kind: launches.review.route, refusal: proxyModelRefusal(launches.review, opts.reviewerModel, env) },
    corpusCase: `${CORPUS_DIR}/${opts.bypassId}.json`,
    fuzzGate: opts.fuzzAttested
      ? { attested: opts.fuzzAttested } : { command: process.execPath, args: ['--test', opts.fuzzTest], cwd: worktree },
    reviewer: session('review'),
    author: session('author'),
    approvalGates: [
      `corpus case ${CORPUS_DIR}/${opts.bypassId}.json (expected.confirmed=false)`,
      `pin signature ${PIN_SIGNATURES_DIR}/${opts.bypassId}.json (fail fast before the pool preflight)`,
      `Reviewed-by: ${opts.reviewerModel} ${opts.bypassId} trailer in ${opts.base}..HEAD`,
      ...(opts.reviewId ? [`Closes-post-review: ${opts.reviewId} trailer on the same reviewer commit`,
        `node scripts/check-kernel-review.ts --list-pending --json reports ${opts.reviewId} closed`] : []),
      'reviewer commits touch only tests/parity/** or tests/path-parity.test.ts',
      'clean worktree',
      `node scripts/check-kernel-review.ts --base ${opts.base}`,
      `${POOL_PREFLIGHT_GATE} on a pool node at ${opts.recutFrom ? `${opts.recutFrom}..HEAD recut onto main` : 'HEAD'} (never this host)`,
    ],
    exitCodes: { approved: 0, notApproved: 1, usage: USAGE_EXIT_CODE, handoff: HANDOFF_EXIT_CODE },
  }
}

// ------------------------------------------------------------------------------------------------
// The loop
// ------------------------------------------------------------------------------------------------
export function formatDone({ status, exitCode, rounds, head, logPath, lines = [] }) {
  const first = `${DONE_PREFIX} status=${status} exit=${exitCode} rounds=${rounds} head=${head ?? '-'} log=${logPath ?? '-'}`
  return `${[first, ...lines.slice(0, SUMMARY_MAX_LINES)].join('\n')}\n`
}

/**
 * Run the loop. `deps.run(command, args, { cwd, env, logPath, timeoutMs })` -> `Promise<{ code, output, timedOut? }>` is
 * injectable for tests;
 * `deps.readFile` / `deps.now` / `deps.stdout` / `deps.stderr` / `deps.env` likewise; `deps.preflight` replaces the pool
 * placement of the approval preflight (lib/kernel-review-pool-preflight.mts `runPoolPreflight`); `deps.dispatch` places every
 * dispatch-worker session (the async post-merge lane: a pool node, lib/kernel-post-review-pool-session.mts).
 */
export async function runRedBlueLoop(options, deps = {}) {
  const env = deps.env ?? process.env
  const stdout = deps.stdout ?? process.stdout
  const stderr = deps.stderr ?? process.stderr
  const run = deps.run ?? runProcess
  const readFile = deps.readFile ?? ((p) => readFileSync(p, 'utf8'))
  const now = deps.now ?? Date.now
  const poolPreflight = deps.preflight ?? runPoolPreflight
  const scheduler = deps.scheduler ?? spawnPoolScheduler
  /** Where a dispatch-worker session runs: here (`run`), or the caller's placement (lib/kernel-post-review-pool-session). */
  const dispatchRun = deps.dispatch ?? ((s) => run(s.command, [...s.prefix, ...s.flags, '--worktree', s.worktree,
    '--prompt-file', s.promptFile, '--log', s.dispatchLog, ...s.tail], {
    cwd: s.worktree, logPath: s.stdoutLog, timeoutMs: s.timeoutMs, processGroup: true, doneFile: s.doneFile,
    env: { ...s.env, ...s.extraEnv },
  }))

  let opts
  let worktree
  try {
    opts = parseArgs(Array.isArray(options) ? options : optionsToArgv(options))
    if (opts.help) { stdout.write(USAGE); return { exitCode: 0, status: 'help' } }
    worktree = resolve(opts.worktree)
    if (!existsSync(worktree) || !statSync(worktree).isDirectory()) throw new RedBlueUsageError(`--worktree ${worktree} is not a directory`)
  } catch (err) {
    if (err instanceof RedBlueUsageError) {
      stderr.write(`[kernel-redblue] error: ${err.message}\n\n${USAGE}`)
      return { exitCode: USAGE_EXIT_CODE, status: 'usage', reason: err.message }
    }
    throw err
  }
  const logDir = resolveLogDir({ opts, worktree, env, now: now() })
  if (isInside(logDir, worktree)) {
    stderr.write(`[kernel-redblue] error: log dir ${logDir} must be outside the worktree\n`)
    return { exitCode: USAGE_EXIT_CODE, status: 'usage', reason: 'log dir inside worktree' }
  }
  if (opts.dryRun) {
    const plan = buildPlan(opts, { worktree, env, logDir })
    stdout.write(`${JSON.stringify({ ...plan, fuzzTestExists: existsSync(join(worktree, opts.fuzzTest)) }, null, 2)}\n`)
    return { exitCode: 0, status: 'dry-run', plan }
  }
  if (!existsSync(join(worktree, opts.fuzzTest))) {
    stderr.write(`[kernel-redblue] error: fuzz test ${opts.fuzzTest} not found in ${worktree}\n`)
    return { exitCode: USAGE_EXIT_CODE, status: 'usage', reason: 'fuzz test missing' }
  }

  mkdirSync(logDir, { recursive: true })
  const logPath = join(logDir, 'loop.jsonl')
  const event = (kind, data = {}) => appendFileSync(logPath, `${JSON.stringify({ t: new Date(now()).toISOString(), kind, ...data })}\n`)
  const note = (text) => stderr.write(`[kernel-redblue] ${text}\n`)
  /** One step's exit, only when `exits` (that child's verdict exits) lists it; any other end throws `inconclusive`. */
  const checkStep = (res, label, timeoutMs, exits) => {
    const verdict = res.timedOut
      ? childVerdict({ kind: 'timed_out', detail: `${timeoutMs}ms` }, label, () => null)
      : gateVerdict(res.code, label, exits)
    if (verdict.kind === 'inconclusive') throw new RedBlueStepError(verdict.detail, 'inconclusive')
    return verdict.value
  }
  /** Fail closed: a hung or failing git read must never be mistaken for "no commits / clean tree / no files". */
  const git = async (args) => {
    const res = await run('git', args, { cwd: worktree, env, timeoutMs: GIT_STEP_TIMEOUT_MS })
    checkStep(res, `git ${args[0]}`, GIT_STEP_TIMEOUT_MS, GIT_READ_EXITS)
    return res.output.trim()
  }
  /** `git` whose WHOLE output gates a verdict: read from the teed log, never the OUTPUT_TAIL_BYTES tail (fails open). */
  const gitFull = async (args, logName) => {
    const logPath = join(logDir, logName)
    resetTeedLog(logPath)
    const res = await run('git', args, { cwd: worktree, env, logPath, timeoutMs: GIT_STEP_TIMEOUT_MS })
    checkStep(res, `git ${args[0]}`, GIT_STEP_TIMEOUT_MS, GIT_READ_EXITS)
    return readTeedLog(logPath).trim()
  }
  /** Best-effort HEAD for the DONE line only (`-` when unreadable); never gates a verdict. */
  const head = async () => {
    const res = await run('git', ['rev-parse', '--short', 'HEAD'], { cwd: worktree, env, timeoutMs: GIT_STEP_TIMEOUT_MS })
    return res.code === 0 && !res.timedOut ? res.output.trim() || null : null
  }
  event('start', {
    worktree, base: opts.base, bypassId: opts.bypassId, reviewId: opts.reviewId ?? null, maxRounds: opts.maxRounds, fuzzTest: opts.fuzzTest,
    priorGateFailures: opts.priorGateFailures.length, dispatchTimeoutMs: opts.dispatchTimeoutMs, stepTimeoutMs: opts.stepTimeoutMs,
  })
  note(`start worktree=${worktree} base=${opts.base} bypass-id=${opts.bypassId} max-rounds=${opts.maxRounds} log=${logPath}`)

  let reviewRounds = 0
  const finish = async (status, exitCode, lines = []) => {
    const sha = await head()
    event('done', { status, exitCode, rounds: reviewRounds, head: sha })
    const text = formatDone({ status, exitCode, rounds: reviewRounds, head: sha, logPath, lines: lines.map((l) => sanitizeText(l, 400)) })
    stdout.write(text)
    return { exitCode, status, rounds: reviewRounds, head: sha, logPath, summary: text }
  }

  /** One dispatch-worker run. Returns `{ code, summary }`; exit 42 / non-zero are handled by the caller. */
  const runDispatch = async (role, round, prompt, extraEnv = {}, tag = `${role}-r${round}`, doneFile = null) => {
    const promptFile = join(logDir, `${tag}.prompt.md`)
    writeGeneratedBrief(promptFile, prompt)
    const launch = role === 'review' ? reviewerLaunch(opts) : AUTHOR_LAUNCH
    const refusal = proxyModelRefusal(launch, opts.reviewerModel, env)
    event('dispatch_route', { role, round, route: launch.route, refusal })
    if (refusal !== null) throw new RedBlueStepError(`${role} dispatch refused: ${refusal}`, 'error')
    const spec = { ...resolveDispatchCommand(env, launch), flags: launch.flags, tail: launch.tail, program: launch.program,
      route: launch.route, worktree, promptFile, dispatchLog: join(logDir, `${tag}.dispatch.log`),
      stdoutLog: join(logDir, `${tag}.stdout.log`), timeoutMs: opts.dispatchTimeoutMs, doneFile, env,
      extraEnv: { KOVO_REDBLUE_ROLE: role === 'review' ? 'reviewer' : 'author', KOVO_REDBLUE_ROUND: String(round), ...extraEnv } }
    note(`round ${round}: dispatch ${role === 'review' ? 'independent Reviewer' : 'Author'} ${launch.route}`)
    const res = await dispatchRun(spec)
    const summary = parseDispatchSummary(res.output)
    const timedOut = res.timedOut === true
    event('dispatch', { role, round, code: res.code, status: summary.status, timedOut, ended: res.ended ?? null })
    const reap = await reapWorktreeOrphans(worktree) // a detached daemon (own session) outlives the group kill
    if (reap.kind !== 'reaped' || reap.pids.length > 0) {
      event('reap', { role, round, result: reap.kind, pids: reap.pids ?? [], failed: reap.failed ?? [], detail: reap.detail ?? null })
    }
    return { code: res.code, output: res.output, summary, timedOut }
  }
  const dispatchOutcome = async (role, round, res) => {
    const code = checkStep(res, `${role} dispatch in round ${round} (--dispatch-timeout-ms)`, opts.dispatchTimeoutMs, DISPATCH_EXITS)
    if (code === HANDOFF_EXIT_CODE) {
      return finish('handoff', HANDOFF_EXIT_CODE, [
        `${role} dispatch exited ${HANDOFF_EXIT_CODE} (safety stop / model handoff) in round ${round}; worktree preserved untouched.`,
        `next: the reviewer route escalates (Opus Cyber, else wait for an Opus tier) on ${worktree} and re-runs this loop.`,
        ...(res.summary.handoff ? [res.summary.handoff] : []),
      ])
    }
    if (code !== 0) {
      return finish('error', 1, [`${role} dispatch exited ${code} in round ${round}`, ...(res.summary.done ? [res.summary.done] : [])])
    }
    return null
  }

  /** Pre-round fuzz gate with bounded Author fix attempts (never spends a review round on a red fuzzer). */
  const fuzzGate = async (round) => {
    if (opts.fuzzAttested) {
      const [at, dirty] = [await git(['rev-parse', 'HEAD']), await git(['status', '--porcelain', '--untracked-files=no'])]
      event('fuzz', { round, attested: opts.fuzzAttested, head: at, dirty: dirty !== '' })
      const short = at.slice(0, 12)
      if (at === opts.fuzzAttested && !dirty) { note(`round ${round}: fuzz gate green (attested at ${short})`); return null }
      const why = `--fuzz-attested ${opts.fuzzAttested.slice(0, 12)} does not cover HEAD ${short}${dirty ? ' (dirty)' : ''}`
      return finish('error', 1, [why])
    }
    for (let attempt = 0; ; attempt++) {
      const fuzzLog = join(logDir, `fuzz-r${round}-${attempt}.log`)
      const step = await runFuzzGateStep({ worktree, fuzzTest: opts.fuzzTest, env, timeoutMs: opts.stepTimeoutMs, logPath: fuzzLog,
        runHere: () => run(process.execPath, ['--test', opts.fuzzTest],
          { cwd: worktree, env, logPath: fuzzLog, timeoutMs: opts.stepTimeoutMs }),
        scheduler, say: note })
      if (step.kind === 'no-verdict') throw new RedBlueStepError(step.detail, 'inconclusive')
      const res = step.run
      event('fuzz', { round, attempt, code: res.code, timedOut: res.timedOut === true })
      const code = checkStep(res, `fuzz gate node --test ${opts.fuzzTest} (--step-timeout-ms) in round ${round}`, opts.stepTimeoutMs, PASS_FAIL_EXITS)
      if (code === 0) { note(`round ${round}: fuzz gate green`); return null }
      const failure = summarizeTestFailure(res.output)
      note(`round ${round}: fuzz gate RED (${failure.length} line(s)); ${attempt < opts.maxFuzzFixes ? 'dispatching Author fix' : 'no fix attempts left'}`)
      if (attempt >= opts.maxFuzzFixes) return finish('fuzz_failed', 1, [`fuzz gate ${opts.fuzzTest} still red after ${attempt} author fix attempt(s)`, ...failure])
      const fix = await runDispatch('author', round, buildAuthorPrompt({ base: opts.base, round, fuzzFailure: failure, fuzzTest: opts.fuzzTest }),
        {}, `author-r${round}-fuzzfix${attempt}`)
      const stop = await dispatchOutcome('author', round, fix)
      if (stop) return stop
    }
  }

  /**
   * Independent post-approval verification; returns human-readable failures (empty = approved), each typed:
   * `format` (corpus JSON / pin signature / trailers / their check-kernel-review provenance + closure scan),
   * `breach` (reviewer touched non-parity files or left the tree dirty), `preflight` (the pool preflight's tests).
   */
  const verifyApproval = async (preReviewHead) => {
    const failures = []
    const kinds = new Set()
    const fail = (msg, kind) => { failures.push(msg); kinds.add(kind) }
    const corpus = checkCorpusCase(worktree, opts.bypassId, readFile)
    if (!corpus.ok) fail(corpus.reason, 'format')
    // Git trailer paragraphs only, per commit: a prose mention never counts, and a closure needs both on ONE commit.
    const trailer = `Reviewed-by: ${opts.reviewerModel} ${opts.bypassId}`
    const closesTrailer = opts.reviewId ? `Closes-post-review: ${opts.reviewId}` : null
    const commits = (await git(['log', '-z', '--format=%B', `${preReviewHead}..HEAD`])).split('\0')
      .map((m) => gitTrailerLines(m).map((l) => l.trim()))
    const reviewed = commits.filter((t) => t.includes(trailer))
    if (reviewed.length === 0) fail(`no reviewer commit in this round carries the git trailer ${trailer}`, 'format')
    else if (closesTrailer && !reviewed.some((t) => t.includes(closesTrailer))) {
      fail(`the reviewer commit carrying ${trailer} lacks the git trailer ${closesTrailer} (both must be on one commit)`, 'format')
    }
    const touched = (await gitFull(['diff', '--name-only', `${preReviewHead}..HEAD`], `reviewer-files-r${reviewRounds}.log`))
      .split('\n').filter(Boolean)
    const foreign = touched.filter((f) => !REVIEWER_WRITABLE_RE.test(f))
    if (foreign.length > 0) {
      fail(`reviewer commits touched non-parity files (independence breach): ${foreign.slice(0, 5).join(', ')}`, 'breach')
    }
    const dirty = (await git(['status', '--porcelain', '--untracked-files=no'])).split('\n').filter(Boolean)
    if (dirty.length > 0) fail(`worktree has ${dirty.length} uncommitted tracked change(s)`, 'breach')
    const review = await run(process.execPath, ['scripts/check-kernel-review.ts', '--base', opts.base],
      { cwd: worktree, env, logPath: join(logDir, `check-kernel-review-r${reviewRounds}.log`), timeoutMs: opts.stepTimeoutMs })
    const reviewLabel = `check-kernel-review.ts --base ${opts.base}`
    const reviewCode = checkStep(review, reviewLabel, opts.stepTimeoutMs, PASS_FAIL_EXITS)
    if (reviewCode !== 0) fail(`${reviewLabel} exited ${reviewCode}`, 'format')
    if (opts.reviewId) for (const f of await postReviewClosureFailures()) fail(f, 'format')
    const gateResult = () => {
      const only = (kind) => failures.length > 0 && kinds.size === 1 && kinds.has(kind)
      const res = { failures, preflightOnly: only('preflight'), formatOnly: only('format') }
      event('approval_gates', { round: reviewRounds, failures: failures.length, gateFailures: failures.map((f) => sanitizeText(f)),
        kinds: [...kinds], formatOnly: res.formatOnly })
      return res
    }
    const pinFailure = checkPinSignature(worktree, opts.bypassId, readFile)
    if (pinFailure) { fail(pinFailure, 'format'); return gateResult() }
    // Pool node only: no node / a transport fault is inconclusive (exit 75), never a local run or a rejection.
    const recut = opts.recutFrom ? recutCloserPreflightTip({ worktree, env, from: opts.recutFrom }) : null
    if (recut?.kind === 'failed') throw new RedBlueStepError(`closer recut onto main for the preflight: ${recut.detail}`, 'inconclusive')
    const [at, mainBase] = recut ? [recut.tip, recut.main] : [await git(['rev-parse', 'HEAD']), await git(['merge-base', 'HEAD', 'main'])]
    const preflight = await poolPreflight({ worktree, head: at, base: mainBase, timeoutMs: opts.stepTimeoutMs, env,
      jobName: `r305-preflight-${at.slice(0, 12)}` })
    writeFileSync(join(logDir, `preflight-r${reviewRounds}.log`), `node=${preflight.node ?? '-'}\n${preflight.output}`)
    event('preflight', { round: reviewRounds, node: preflight.node, verdict: preflight.verdict.kind })
    if (preflight.verdict.kind === 'inconclusive') throw new RedBlueStepError(preflight.verdict.detail, 'inconclusive')
    const preflightCode = preflight.verdict.value
    if (preflightCode !== 0) {
      const why = summarizeTestFailure(preflight.output, 4).join(' | ') || 'see log'
      fail(`${POOL_PREFLIGHT_GATE} exited ${preflightCode} on ${preflight.node}: ${why}`, 'preflight')
    }
    return gateResult()
  }

  /** The gate's own backlog scan is the closure authority: the review must be listed CLOSED at HEAD. */
  const postReviewClosureFailures = async () => {
    const scanLog = join(logDir, `list-pending-r${reviewRounds}.log`)
    resetTeedLog(scanLog)
    const res = await run(process.execPath, ['scripts/check-kernel-review.ts', '--list-pending', '--json'],
      { cwd: worktree, env, logPath: scanLog, timeoutMs: opts.stepTimeoutMs })
    const label = 'check-kernel-review.ts --list-pending --json'
    const code = checkStep(res, label, opts.stepTimeoutMs, PASS_FAIL_EXITS)
    // The whole teed scan, never the in-memory tail (OUTPUT_TAIL_BYTES): lib/kernel-review-closure-scan.mts.
    return closureScanFailures({ logPath: scanLog, code, label, reviewId: opts.reviewId })
  }

  /**
   * One reviewer session of `round` (`attempt` 0 = the round's review, >= 1 = a format-only approval retry): dispatch,
   * parse, host repro gate (lib/kernel-review-repro-gate.mts), then write the host-gated verdict over the verdict file (the
   * reviewer's raw file is kept as `<tag>.reviewer-verdict.json`). Returns `{ kind: 'stop' | 'retry_unusable' | 'verdict' }`.
   */
  const reviewOnce = async (round, attempt, preReviewHead, notes) => {
    const verdictFile = join(logDir, `review-r${round}.verdict.json`)
    const tag = attempt === 0 ? `review-r${round}` : `review-r${round}-retry${attempt}`
    if (attempt > 0 && existsSync(verdictFile)) renameSync(verdictFile, join(logDir, `review-r${round}-a${attempt - 1}.verdict.json`))
    const reviewer = await runDispatch('review', round, buildReviewerPrompt({
      base: opts.base, bypassId: opts.bypassId, round, maxRounds: opts.maxRounds, verdictFile, reviewerModel: opts.reviewerModel,
      reviewId: opts.reviewId, notes, receipt: redblueReceiptLines(preReviewHead, opts),
    }), { KOVO_REDBLUE_VERDICT_FILE: verdictFile }, tag,
    { path: verdictFile, graceMs: opts.verdictGraceMs, isDone: (text) => parseVerdict({ verdictFileText: text }) !== null })
    const code = checkStep(reviewer, `reviewer dispatch in round ${round} (--dispatch-timeout-ms)`, opts.dispatchTimeoutMs, DISPATCH_EXITS)
    if (attempt > 0 && code !== 0 && code !== HANDOFF_EXIT_CODE) {
      return { kind: 'retry_unusable', detail: `format retry dispatch exited ${code}` }
    }
    const reviewStop = await dispatchOutcome('reviewer', round, reviewer)
    if (reviewStop) return { kind: 'stop', result: reviewStop }
    let verdictFileText = ''
    try { verdictFileText = readFile(verdictFile) } catch { /* fall back to the dispatch summary */ }
    const parsed = parseVerdict({ verdictFileText, stdoutText: reviewer.output })
    if (!parsed) {
      event('verdict', { round, attempt, verdict: null, findings: 0, source: null })
      if (attempt > 0) return { kind: 'retry_unusable', detail: 'format retry produced no VERDICT' }
      const why = `round ${round}: reviewer produced no VERDICT (verdict file or VERDICT: line); failing closed`
      return { kind: 'stop', result: await finish('no_verdict', 1, [why]) }
    }
    if (verdictFileText.trim()) writeFileSync(join(logDir, `${tag}.reviewer-verdict.json`), verdictFileText)
    const gate = await gateRepros(parsed, { run, worktree, base: opts.base, logDir, round, env, gitTimeoutMs: GIT_STEP_TIMEOUT_MS })
    const verdict = gate.verdict
    writeFileSync(verdictFile, `${JSON.stringify(gatedVerdictDoc(verdict), null, 2)}\n`)
    event('verdict', { round, attempt, verdict: parsed.reviewerVerdict, effective: verdict.verdict, findings: verdict.findings.length,
      advisories: verdict.advisories.length, reproRuns: gate.runs, source: parsed.source })
    note(`round ${round}: VERDICT ${parsed.reviewerVerdict} -> ${verdict.verdict} (${verdict.findings.length} P0, `
      + `${verdict.advisories.length} P1 advisory)`)
    return { kind: 'verdict', verdict }
  }

  // A step error stops the loop with a DONE line naming the step.
  try {
    let notes = opts.priorGateFailures.length > 0 ? { kind: 'prior_gate', lines: opts.priorGateFailures } : NO_NOTES
    let lastFindings = []
    let formatRetries = 0
    for (let round = 1; round <= opts.maxRounds; round++) {
      const fuzzStop = await fuzzGate(round)
      if (fuzzStop) return fuzzStop
      reviewRounds = round
      const preReviewHead = (await git(['rev-parse', 'HEAD'])) || 'HEAD'
      let authorPrompt = null
      let failedGates = []
      for (let attempt = 0; ; attempt++) {
        const r = await reviewOnce(round, attempt, preReviewHead, notes)
        notes = NO_NOTES
        if (r.kind === 'stop') return r.result
        if (r.kind === 'retry_unusable') {
          return finish('exhausted', 1, [`round ${round} approval failed the independent gate (${r.detail}):`, ...failedGates])
        }
        const { verdict } = r
        if (verdict.verdict === 'REJECTED') {
          lastFindings = verdict.findings
          if (round === opts.maxRounds) {
            const lead = `REJECTED in final round ${round}/${opts.maxRounds}; findings (sanitized):`
            return finish('exhausted', 1, [lead, ...renderFindings(lastFindings)])
          }
          authorPrompt = buildAuthorPrompt({ base: opts.base, round, findings: lastFindings, fuzzTest: opts.fuzzTest })
          break
        }
        if (verdict.verdict === 'ADVISORY') {
          const lines = renderFindings(verdict.advisories)
          if (round === opts.maxRounds) {
            return finish('exhausted', 1, [`REJECTED in final round ${round} with only P1 advisories (no host-verified P0):`, ...lines])
          }
          notes = { kind: 'advisory_only', lines }
          break
        }
        const gates = await verifyApproval(preReviewHead)
        if (gates.failures.length === 0) return finish('approved', 0)
        failedGates = gates.failures
        note(`round ${round}: approval failed ${gates.failures.length} independent gate(s)`)
        if (gates.formatOnly && formatRetries < FORMAT_RETRY_BUDGET) {
          formatRetries++
          event('format_retry', { round, attempt: attempt + 1, gateFailures: gates.failures.map((f) => sanitizeText(f)) })
          notes = { kind: 'format_retry', lines: gates.failures }
          continue
        }
        if (round === opts.maxRounds) {
          return finish('exhausted', 1, [`round ${round} approval failed the independent gate:`, ...gates.failures])
        }
        if (!gates.preflightOnly) { notes = { kind: 'prior_gate', lines: gates.failures }; break }
        authorPrompt = buildAuthorPrompt({ base: opts.base, round, gateFailures: gates.failures, fuzzTest: opts.fuzzTest })
        break
      }
      if (authorPrompt === null) continue
      const author = await runDispatch('author', round, authorPrompt)
      const authorStop = await dispatchOutcome('author', round, author)
      if (authorStop) return authorStop
    }
    return finish('exhausted', 1, [`no approval within ${opts.maxRounds} round(s)`, ...renderFindings(lastFindings)])
  } catch (err) {
    if (err instanceof RedBlueStepError) {
      return finish(err.status, err.status === 'inconclusive' ? INFRA_FAULT_EXIT : 1, [err.message])
    }
    throw err
  }
}

async function main() {
  const res = await runRedBlueLoop(process.argv.slice(2))
  process.exitCode = res.exitCode
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  main().catch((err) => {
    process.stderr.write(`[kernel-redblue] fatal: ${err?.stack ?? err}\n`)
    process.exitCode = 1
  })
}
