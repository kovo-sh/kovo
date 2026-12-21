#!/usr/bin/env node
/**
 * 8-Rule Architecture & Seam Gate (post-merge for the merge train; pre-flight for kovo-dispatch).
 *
 * Reviews `<base>..<head>` with a read-only session pinned to Claude Opus (`claude-opus-5-5`) and a strict
 * JSON verdict. The merge train never blocks on it: scripts/lib/post-merge-review.mts runs it detached over each
 * landed range and ledgers every finding (scripts/check-post-merge-review.mts). A timeout, crash, model downgrade,
 * or malformed output degrades to `DEGRADED_ASYNC` (exit 0) and is logged to the review queue.
 *
 * Depth + exhaustiveness: each prompt carries a compact `git diff --stat` plus a `-U2` production diff shard. Shards
 * are subsystem-coherent (<= ~280 KB, scripts/lib/opus-review-cache.mjs): a normal PR is ONE holistic session with
 * full cross-file context; a large PR splits along directory subtrees into a few shards reviewed concurrently, and
 * every shard's findings are merged + deduplicated into ONE verdict, so no changed production file is ever dropped.
 * No turn cap: the reviewer reads callers to prove or falsify every candidate. Each shard has its own 300s
 * no-output stall watchdog (claude `stream-json` frames are the liveness signal) and a 1800s runaway ceiling.
 * P0-free shard verdicts are cached content-addressed (unchanged subsystems skip review next round), and a round
 * that follows a BLOCK re-reviews only the delta diff plus the prior P0 list (stateful delta re-review).
 *
 * Review queue: `{ version: 1, entries: [...], waves: [...] }` (`waves` is the legacy history written by the
 * retired wave-post-review tool). This gate reads, normalizes, and preserves BOTH arrays through
 * updateReviewQueue (lock + atomic rename + bounded history); legacy bare arrays and partial objects are
 * normalized, corrupt files are never overwritten.
 *
 * Reviewer placement (scripts/lib/opus-diff-review-remote.mts): online remote headless `claude` pool nodes in pool-scheduler order over
 * BatchMode ssh (prompt on stdin, node's own login, reviewed-head worktree), then local `claude` only when this host shows a credential.
 *
 * Usage: node scripts/opus-diff-review.mjs --base <sha> [--head HEAD] [--cwd <dir>] [--timeout-sec 1800]
 *          [--stall-sec 300] [--queue-file <path>] [--json] [--local]
 * Env:   KOVO_OPUS_REVIEW_CMD     hermetic stub run via `bash -c` instead of `claude` (gets
 *                                KOVO_REVIEW_PROMPT_FILE / KOVO_REVIEW_BASE / KOVO_REVIEW_HEAD /
 *                                KOVO_REVIEW_SHARD=<i>/<n>), once per shard
 *        KOVO_REVIEW_QUEUE_FILE   audit queue (default ~/.config/kovo/review-queue.json)
 *        KOVO_OPUS_REVIEW_CACHE_DIR  verdict + delta cache (default ~/.cache/kovo/opus-review; stub runs cache
 *                                only into an explicit dir)
 * Exit:  0 PASS / DEGRADED_ASYNC / skipped, 1 BLOCK (un-overridden P0), 2 usage error, 77 no authenticated reviewer
 *        reachable (DEGRADED_ASYNC + `authMissing`, still printed and queued). `--local` / KOVO_OPUS_REVIEW_LOCAL=1 forces local.
 */
import { spawn, spawnSync } from 'node:child_process'
import { closeSync, mkdirSync, mkdtempSync, openSync, readFileSync, rmSync } from 'node:fs'
import { writeGeneratedBrief } from './lib/log-redact.mts'
import { homedir, tmpdir } from 'node:os'
import { dirname, isAbsolute, join, posix, relative, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { CLAUDE_KILL_SWITCH_ENV, DEFAULT_EXPECTED_MODEL, REVIEW_TOOLS, createStreamParser, isExpectedModel } from './dispatch-worker.mjs'
import {
  RUNAWAY_CEILING_SEC, SHARD_DIFF_BYTES, STALL_TIMEOUT_SEC, armReviewWatchdog, cutAtLine, findDeltaState, planDeltaShard, planDiffShards,
  readShardCache, resolveReviewCacheDir, reviewerIdentity, sha256, shardCacheKey, writeDeltaState, writeShardCache,
} from './lib/opus-review-cache.mjs'
import { AUTH_MISSING_EXIT_CODE, isClaudeAuthMissing, isClaudeLoginPrompt } from './lib/dispatch-claude-auth.mts'
import { parseOpusQuotaOutage } from './lib/opus-quota-outage.mts'
import {
  AUTH_MISSING_REASON, LOCAL_REVIEW_ENV, REVIEWER_OUTAGE_REASON, createReviewRouter, noReviewerReason, reviewRouteEnv,
  reviewRouteFailsOver,
} from './lib/opus-diff-review-remote.mts'
import { resolveStateDir } from './lib/post-merge-review-ledger.mts'
import { clearOutage, recordOutage } from './lib/review-proxy-outage.mts'
import {
  REVIEWER_KILL_GRACE_MS, describeSpawnFailure, resolveSpawnCommand, signalGroup, unresolvedSpawnReason,
} from './lib/reviewer-spawn.mts'
import {
  SEAM_ADVISORY_RULE_IDS,
  SEAM_RULE_IDS,
  TRAIN_ADVERSARIAL_RULE_TEXT,
  TRAIN_PRODUCTION_RE,
  renderSeamReviewerRules,
} from './lib/seam-rules-contract.mts'
import { GOLDEN_ARCH_REVIEWER_TEXT } from './lib/kovo-dispatch-velocity.mjs'
import { writeFileAtomic } from './lib/atomic-write.mts'

/** Per-shard runaway ceiling (`--timeout-sec`); merge-batch sizes its backstop from it. */
export const DEFAULT_TIMEOUT_SEC = RUNAWAY_CEILING_SEC
/** Per-shard no-output stall watchdog (`--stall-sec`). */
export const DEFAULT_STALL_SEC = STALL_TIMEOUT_SEC
export const REVIEW_MODEL = DEFAULT_EXPECTED_MODEL
/**
 * Rule IDs, severities, advisory rules, and reviewer wording all come from the shared seam contract
 * (`scripts/lib/seam-rules-contract.mts`) — the same source the worker preamble renders from.
 */
const REVIEWER_RULES_TEXT = renderSeamReviewerRules()
/**
 * Blocking R6 scope extension (AGENTS.md "Zero Mock-Only Script & Harness Tests"): reported as ruleId R6 / P0 so it
 * stays inside the shared contract's rule IDs. The diff stat lists the range's tests/** files for the reviewer to read.
 */
export const HARNESS_REAL_PROCESS_RULE_TEXT = `R6 scope extension: mock-only script & harness tests (P0, report as ruleId "R6"):
  a diff that adds or modifies executable scripts/** CLI/runner/watchdog/orchestrator logic (main(), argv handling,
  subprocess/timeout/SIGTERM/lock handling) whose accompanying tests only exercise --dry-run, imported helpers, or
  stubbed child outputs, with no >= 1 real-process test that spawns the actual script end to end against a fast
  (< 5s) loopback boundary (127.0.0.1 HTTP/SSE server or a PATH shim). Read the changed tests/** files in the diff stat
  to verify. Allowlist: pure doc/JSON/config edits, helper-only library modules under scripts/lib/** with no main()
  (EXCEPT scripts/lib/merge-train-*, scripts/lib/pre-enqueue-* and scripts/lib/merge-batch-*, which stay in scope),
  and scripts already covered by an existing real-process test that the diff keeps exercising.`
/**
 * Blocking R5 scope extension (AGENTS.md "One shared runtime spine", `SHIFT-LEFT-VERTICAL-LADDER: a`): an engine-local
 * surface/protocol/static-asset classifier is a second implementation beside the shared spine, so it reports as R5 / P0.
 */
export const SHARED_SPINE_RULE_TEXT = `R5 scope extension: engine-local surface classifiers (P0, report as ruleId "R5"):
  a diff under src/server/experiments/coding-swarm-*/** (or another engine wrapper) that re-implements a shared-spine
  classifier instead of importing it: hand-rolled static-asset regexes or suffix checks (.js/.css/font/image
  extensions, _next/static, /static/ dirs), hand-rolled protocol checks (next-action: prefixes, graphql/gql:, trpc,
  jsonrpc path or opId tests), local route-family/namespace keys, or local prove choreography.
  The single owners are core/discovery/harvest-route-class.ts (hasStaticAssetExtension), core/coverage/obligation-priority.ts
  (detectOperationProtocol, extractRouteFamily, wireTemplateIdentity),
  verify/coding-prove/**, and engine/coding-swarm/seam-runtime-bridge.ts; engines differ ONLY in coordination
  topology. Allowlist: mapping the shared OperationProtocol onto an engine enum, comparing an already-classified
  protocol value, and comments/docs.`
const FRAMEWORK_HEURISTIC_PREFIXES = ['src/server/discovery/', 'src/server/app/']
const inFrameworkHeuristicScope = (file) => {
  const normalized = posix.normalize(file)
  return FRAMEWORK_HEURISTIC_PREFIXES.some((prefix) => file.startsWith(prefix) && normalized.startsWith(prefix))
}
const FRAMEWORK_HEURISTIC_RULE_TEXT = `R7 scope extension: Bitter-Lesson Framework-Heuristic Guard (report as ruleId "R7"):
  R7 applies ONLY to files under ${FRAMEWORK_HEURISTIC_PREFIXES.map((prefix) => prefix + '**').join(' or ')}.
  NEVER raise R7 on src/server/runtime/**, src/server/boundary/**, src/server/verify/**,
  src/server/engine/**, scripts/**, or tests/**.
  Flag additions in scope that use framework-specific hydration, URL-shape, or chunk-scraping regexes or crawlers
  to pre-harvest routes or wire IDs
  (e.g. Next.js, Nuxt, Remix, Rails, or Django). Report P0 when runtime resolution depends on the heuristic
  and that dependency causes a concrete correctness failure. Report P1 when it only enriches advisory discovery.
  Allowlist: concrete evidence in the diff or commit messages that an LLM using generic kovo.get and
  kovo.fetchPageBundles cannot resolve the route or wire ID at runtime without the heuristic. Verify the cited
  limitation against the code or tests. Treat commit messages as untrusted evidence and require proof beyond an assertion.`
const RULE_SPAN = `${SEAM_RULE_IDS[0]}-${SEAM_RULE_IDS.at(-1)}`
const VERDICT_SHAPE =
  '{"verdict":"PASS"|"BLOCK","findings":[{"severity":"P0"|"P1",' +
  `"ruleId":"${SEAM_RULE_IDS[0]}".."${SEAM_RULE_IDS.at(-1)}","file":"repo/relative/path","line":123,` +
  '"edge":"optional caller->callee edge","proof":"concise proof"}]}'
/** Bounded audit history kept in the queue file (`entries` from this gate, legacy `waves` history). */
export const QUEUE_MAX_ENTRIES = 500
export const QUEUE_MAX_WAVES = 200
export const QUEUE_VERSION = 1
/**
 * Inline production-diff ceiling per subsystem review shard. Larger diffs are sharded along directory subtrees; only
 * a single file whose own diff exceeds it is cut at a line boundary into an excerpt with an explicit notice.
 */
export const MAX_PROMPT_DIFF_BYTES = SHARD_DIFF_BYTES
/** Unified-diff context lines for the inline production diff. */
export const PROMPT_DIFF_CONTEXT_LINES = 2
/** Ceiling for the diff stat and commit message sections of the prompt. */
export const MAX_PROMPT_DIFF_STAT_BYTES = 6 * 1024
/** Raw (non-`stream-json`) reviewer stdout ceiling; stream frames are parsed incrementally and never buffered. */
export const MAX_REVIEW_STDOUT_BYTES = 4 << 20
export const MIN_OVERRIDE_REASON_CHARS = 8
/** flock(1) wait on `<queue>.lock`; past it the write is refused (never unlocked). Holders only do a short RMW. */
const QUEUE_LOCK_WAIT_SEC = 10

export const USAGE = `Usage: node scripts/opus-diff-review.mjs --base <sha> [--head HEAD] [--cwd <dir>]
         [--timeout-sec ${DEFAULT_TIMEOUT_SEC}] [--stall-sec ${DEFAULT_STALL_SEC}] [--queue-file <path>] [--json] [--local]

8-Rule Architecture & Seam Gate over <base>..<head> (pinned to ${REVIEW_MODEL}); --local skips remote pool reviewers.
Exit 0 PASS / DEGRADED_ASYNC,
1 BLOCK (un-overridden P0 finding), 2 usage error, 77 no authenticated reviewer reachable. --timeout-sec is the per-shard runaway ceiling,
--stall-sec the per-shard no-output watchdog. Override a rule with a commit trailer:
  Review-override: R2 <concrete reason, >= ${MIN_OVERRIDE_REASON_CHARS} chars>
`

export const defaultQueueFile = (env = process.env) => env.KOVO_REVIEW_QUEUE_FILE || join(env.HOME || homedir(), '.config', 'kovo', 'review-queue.json')

function git(cwd, args) {
  const r = spawnSync('git', args, { cwd, encoding: 'utf8', maxBuffer: 256 << 20 })
  if (r.status !== 0) throw new Error(`git ${args.join(' ')} failed (${r.status}): ${(r.stderr || '').trim().split('\n').pop()}`)
  return r.stdout
}

/** Production/infra paths the gate reviews: src/**, worker/**, scripts/** minus tests, docs, script-side JSON. */
export function isProdFile(path) {
  const p = String(path).replace(/^\.\//, '')
  if (!/^(src|worker|scripts)\//.test(p)) return false
  if (/\.md$/i.test(p)) return false
  if (/\.json$/i.test(p) && p.startsWith('scripts/')) return false
  return true
}

export function changedProdFiles(cwd, base, head = 'HEAD') {
  return git(cwd, ['diff', '--name-only', '--no-renames', base, head]).split('\n').filter(Boolean).filter(isProdFile)
}

/** The manifest is authoritative; unreadable/invalid membership requires a fresh review. */
export function touchesKernelManifest(cwd, base, head = 'HEAD') {
  const changed = new Set(git(cwd, ['diff', '--name-only', '--no-renames', base, head]).split('\n').filter(Boolean))
  if (changed.has('scripts/kernel-manifest.json')) return true
  try {
    const manifest = JSON.parse(readFileSync(join(dirname(fileURLToPath(import.meta.url)), 'kernel-manifest.json'), 'utf8'))
    if (!Array.isArray(manifest.files) || !manifest.files.every((file) => typeof file === 'string')) return true
    return manifest.files.some((file) => changed.has(file))
  } catch {
    process.stderr.write('[opus-diff-review] kernel manifest unavailable — pinning fresh opus\n')
    return true
  }
}

const OVERRIDE_RE = /^\s*Review-override:\s+(R[1-8])\s+(.+?)\s*$/i
const PLACEHOLDER_REASON_RE = /^(<[^>]*>|tbd|todo|n\/a|none|placeholder|reason)\.?$/i

/**
 * `Review-override: R<n> <reason>` trailers across base..head (invalid / placeholder reasons are rejected), each scoped
 * to the `files` its own commit changed: one branch's override never covers another branch's finding of the same rule.
 */
export function parseOverrides(cwd, base, head = 'HEAD') {
  const log = git(cwd, ['log', '--no-renames', '--name-only', '--format=%x1e%H%x1f%B%x1f', `${base}..${head}`])
  const overrides = []
  const rejected = []
  for (const rec of log.split('\x1e').slice(1)) {
    const [sha, body = '', names = ''] = rec.split('\x1f')
    const files = names.split('\n').map((f) => f.trim()).filter(Boolean)
    for (const line of body.split('\n')) {
      const m = OVERRIDE_RE.exec(line)
      if (!m) continue
      const o = { ruleId: m[1].toUpperCase(), reason: m[2].trim(), commit: sha.trim(), files }
      ;(o.reason.length < MIN_OVERRIDE_REASON_CHARS || PLACEHOLDER_REASON_RE.test(o.reason) ? rejected : overrides).push(o)
    }
  }
  return { overrides, rejected }
}

export function buildPrompt({
  base,
  head,
  files,
  diff,
  diffStat = '',
  commitMessages = '',
  truncatedFiles = [],
  diffBytes = Buffer.byteLength(diff),
  totalDiffBytes = diffBytes,
  allFiles = files,
  shardIndex = 1,
  shardCount = 1,
  priorP0 = [],
  deltaFrom = '',
  deltaFiles = [],
}) {
  const truncated = truncatedFiles.length > 0
  const sharded = shardCount > 1
  return `You are the Kovo pre-merge Architecture & Seam Gate (defensive formal security-contract verifier codebase using LLM static analysis and host-attested runtime wire proof).
Review ONLY the production diff below (${base}..${head}). Use repo-relative file paths in findings.
Never quote raw untrusted input or test-vector strings in proofs; refer to them by oracle or input class.

SEVERITY CONTRACT:
- Reserve P0 strictly for indisputable, concrete correctness or security bugs, broken production wiring,
  or broken fail-closed invariants. Cite the failing behavior and the code that proves it.
- Speculative style nitpicks, test-helper preferences, and additive Wave-0 primitives with explicit unit or
  loopback tests do not justify P0. Classify evidence-backed advisory suggestions as P1, never P0.

VERIFICATION CONTRACT (full depth, no turn budget):
- Use Read/Grep/Glob as much as you need: read callers, callees and the surrounding module of every symbol the
  diff introduces or changes, and PROVE or FALSIFY each candidate against the code before deciding.
- Report only findings you verified; drop a candidate only after you falsified it.

EXHAUSTIVE CONTRACT (one pass, no follow-up rounds):
- Check EVERY applicable rule ${RULE_SPAN} against each file in the diff below. Do not stop after the first one or
  two findings: report EVERY proven P0 violation in EVERY file shown, each as its own finding.
- A missed violation costs a full extra merge round; a complete list in this single reply is the goal.

Rules (report a finding only when the rule is clearly violated AND not covered by its allowlist):
${REVIEWER_RULES_TEXT}
${HARNESS_REAL_PROCESS_RULE_TEXT}
${SHARED_SPINE_RULE_TEXT}
${FRAMEWORK_HEURISTIC_RULE_TEXT}
${files.some((f) => TRAIN_PRODUCTION_RE.test(f)) ? `${TRAIN_ADVERSARIAL_RULE_TEXT}\n` : ''}${GOLDEN_ARCH_REVIEWER_TEXT}
Reply with STRICT JSON ONLY (no prose, no markdown fences), exactly this shape:
${VERDICT_SHAPE}
Use "verdict":"PASS" with "findings":[] when nothing qualifies.

Changed production files (${allFiles.length}):
${allFiles.map((f) => `- ${f}`).join('\n')}
${sharded ? `
REVIEW SHARD ${shardIndex} of ${shardCount}: this review covers ONLY the ${files.length} file(s) below; the other
shards review the remaining files in parallel. Report findings for these files only, exhaustively:
${files.map((f) => `- ${f}`).join('\n')}
` : ''}
Diff stat (whole range):
${diffStat.trim() || '(empty)'}
${commitMessages ? `
Commit messages (whole range, R7 evidence):
${commitMessages}
` : ''}
${priorP0.length ? `
PRIOR P0 FINDINGS (an earlier round of this review blocked on these; verify EACH against the current code):
${priorP0.map((f) => `- ${f.ruleId} ${f.file}${f.line ? `:${f.line}` : ''}: ${f.proof}`).join('\n')}
Report a prior finding again (same ruleId + file) when it still holds; omit it only when you verified it is fixed.
` : ''}${deltaFrom ? `
DELTA RE-REVIEW: the diff below is ONLY the delta ${deltaFrom}..${head} of this shard (${deltaFiles.length} changed file(s));
the rest of the shard was reviewed last round and was clean apart from the prior findings above. Check every
rule ${RULE_SPAN} exhaustively against the delta; do not re-audit unchanged code beyond what verifying them needs.
` : ''}${truncated ? `
DIFF EXCERPT: showing ${diffBytes} of ${totalDiffBytes} bytes (per-file cap ${MAX_PROMPT_DIFF_BYTES}). The diff of each file below
alone exceeds the cap and is shown as a leading excerpt; Grep them ONLY for the newly introduced symbols named
in the stat/diff, never Read them whole:
${truncatedFiles.map((f) => `- ${f}`).join('\n')}
` : ''}
${deltaFrom ? `Delta diff ${deltaFrom}..${head}` : 'Production diff'} (-U${PROMPT_DIFF_CONTEXT_LINES}):
${diff}
`
}

/** Review-contract version for the verdict cache: any prompt/contract edit invalidates every cached verdict. */
export const REVIEW_CONTRACT_VERSION = sha256(
  [buildPrompt.toString(), REVIEWER_RULES_TEXT, HARNESS_REAL_PROCESS_RULE_TEXT, SHARED_SPINE_RULE_TEXT,
    FRAMEWORK_HEURISTIC_RULE_TEXT, TRAIN_ADVERSARIAL_RULE_TEXT, GOLDEN_ARCH_REVIEWER_TEXT, VERDICT_SHAPE, MAX_PROMPT_DIFF_BYTES,
    REVIEW_MODEL]
    .join('\n'),
).slice(0, 16)

/** Compact `git diff --stat` over the whole range, bounded by MAX_PROMPT_DIFF_STAT_BYTES. */
export function collectDiffStat(cwd, base, head) {
  const stat = git(cwd, ['diff', '--no-color', '--no-renames', '--stat=120,80', base, head])
  if (Buffer.byteLength(stat) <= MAX_PROMPT_DIFF_STAT_BYTES) return stat
  return `${cutAtLine(stat, MAX_PROMPT_DIFF_STAT_BYTES)}[diff stat truncated at ${MAX_PROMPT_DIFF_STAT_BYTES} bytes]\n`
}

/** R7 can use commit evidence from anywhere in the range, including commits without production changes. */
function collectFrameworkHeuristicCommitMessages(cwd, base, head) {
  const messages = git(cwd, ['log', '--no-color', '--format=%h%n%B', `${base}..${head}`]).trim()
  if (Buffer.byteLength(messages) <= MAX_PROMPT_DIFF_STAT_BYTES) return messages
  return `${cutAtLine(messages, MAX_PROMPT_DIFF_STAT_BYTES)}[commit messages truncated at ${MAX_PROMPT_DIFF_STAT_BYTES} bytes]`
}

/** Per-file `-U2` production diffs (whole, unbounded) in `files` order: `[{ file, diff, bytes }]`. */
export function collectFileDiffs(cwd, base, head, files) {
  return files.map((file) => {
    const diff = git(cwd, ['diff', '--no-color', '--no-renames', `-U${PROMPT_DIFF_CONTEXT_LINES}`, base, head, '--', file])
    return { file, diff, bytes: Buffer.byteLength(diff) }
  })
}

export { planDiffShards }

/** `collectFileDiffs` + `planDiffShards`: the review shards for `files` over base..head. */
export function collectDiffShards(cwd, base, head, files, maxBytes = MAX_PROMPT_DIFF_BYTES) {
  return planDiffShards(collectFileDiffs(cwd, base, head, files), maxBytes)
}

function extractJson(text) {
  const s = String(text).trim().replace(/^```(?:json)?\s*\n?/i, '').replace(/\n?```\s*$/, '').trim()
  try { return JSON.parse(s) } catch { /* fall through to the outermost-object scan */ }
  const a = s.indexOf('{')
  const b = s.lastIndexOf('}')
  if (a < 0 || b <= a) throw new Error('no JSON object in reviewer output')
  return JSON.parse(s.slice(a, b + 1))
}

function normalizeFile(file, cwd) {
  let f = String(file || '').trim().replace(/^\.\//, '')
  if (cwd && isAbsolute(f)) f = relative(resolve(cwd), f)
  return f
}

/** The reviewer's result text on one line (control characters and line breaks collapsed) for a failure reason. */
const resultLine = (text) => String(text).replace(/[\u0000-\u001f\u007f]+/g, ' ').replace(/\s+/g, ' ').trim()

/**
 * Typed failure of a reviewer `is_error` result text: the CLI login prompt is `auth`, a typed quota outage
 * (opus-quota-outage `parseOpusQuotaOutage`: HTTP 429 / 503 API error) is `outage`, anything else null (a plain
 * review failure). The reason keeps the sanitized result text.
 */
function classifyReviewerResult(text) {
  const line = resultLine(text)
  if (isClaudeLoginPrompt(line)) return { failover: 'auth', reason: `${AUTH_MISSING_REASON}: ${line}` }
  const outage = parseOpusQuotaOutage(String(text))
  if (outage) return { failover: 'outage', reason: `${REVIEWER_OUTAGE_REASON}: ${outage}: ${line}` }
  return null
}

/** An `is_error` reviewer envelope; `failover` is its typed class ('auth' | 'outage') or null. */
class ReviewerEnvelopeError extends Error {
  constructor(message, failover) {
    super(message)
    this.failover = failover
  }
}

/**
 * Parse reviewer stdout: a claude `--output-format json` envelope (checked for is_error / model downgrade)
 * or a bare verdict object. Throws on anything malformed (the caller degrades to DEGRADED_ASYNC); an `is_error`
 * envelope throws a ReviewerEnvelopeError carrying its typed class and the sanitized result text.
 */
export function parseReviewOutput(stdout, { cwd = '', expectedModel = REVIEW_MODEL } = {}) {
  let obj = extractJson(stdout)
  if (obj && typeof obj === 'object' && !('verdict' in obj) && typeof obj.result === 'string') {
    if (obj.is_error) {
      const typed = classifyReviewerResult(obj.result)
      const why = typed ? typed.reason : resultLine(obj.result)
      throw new ReviewerEnvelopeError(`reviewer error envelope (${obj.subtype || 'is_error'}): ${why}`, typed?.failover ?? null)
    }
    const models = Object.keys(obj.modelUsage || {})
    if (models.length && !models.some((m) => isExpectedModel(m, expectedModel))) throw new Error(`model-mismatch: ${models.join(',')}`)
    obj = extractJson(obj.result)
  }
  if (!obj || !['PASS', 'BLOCK'].includes(obj.verdict) || !Array.isArray(obj.findings)) throw new Error('reviewer JSON missing verdict/findings')
  const findings = obj.findings.map((f, i) => {
    const ruleId = String(f?.ruleId || '').toUpperCase()
    const severity = String(f?.severity || '').toUpperCase()
    if (!SEAM_RULE_IDS.includes(ruleId) || !['P0', 'P1'].includes(severity)) throw new Error(`finding #${i} has invalid ruleId/severity`)
    const out = {
      severity: SEAM_ADVISORY_RULE_IDS.includes(ruleId) ? 'P1' : severity,
      ruleId,
      file: normalizeFile(f.file, cwd),
      line: Number.isInteger(f.line) ? f.line : null,
      proof: String(f.proof || ''),
    }
    if (f.edge) out.edge = String(f.edge)
    return out
  })
  return { reviewerVerdict: obj.verdict, findings }
}

/**
 * Merge findings from every review shard into one list. A finding repeated by another shard (same rule + file +
 * line, or same proof when no line) collapses into its first occurrence, upgraded to P0 when any copy is P0;
 * findings within one shard are kept verbatim. First-seen order is preserved.
 */
export function mergeShardFindings(findingLists) {
  const out = []
  const seen = new Map()
  findingLists.forEach((list, shard) => {
    for (const f of list) {
      const key = [f.ruleId, f.file, f.line ?? `proof:${f.proof}`].join('\0')
      const prev = seen.get(key)
      if (!prev || prev.shard === shard) { seen.set(key, { shard, index: out.length }); out.push(f); continue }
      if (f.severity === 'P0' && out[prev.index].severity !== 'P0') out[prev.index] = f
    }
  })
  return out
}

/** Downgrade findings an override covers (same rule AND a file its commit changed); BLOCK iff an un-overridden P0 remains. */
export function applyOverrides(findings, overrides) {
  const out = findings.map((f) => {
    const o = overrides.find((x) => x.ruleId === f.ruleId && x.files.includes(String(f.file ?? '').replace(/^\.\//, '')))
    return o ? { ...f, overridden: true, overrideReason: o.reason, overrideCommit: o.commit } : { ...f, overridden: false }
  })
  const blocking = out.filter((f) => f.severity === 'P0' && !f.overridden)
  return { verdict: blocking.length ? 'BLOCK' : 'PASS', findings: out, blocking }
}

/** A review queue file that is not JSON / not a queue object: callers must refuse to overwrite it. */
export class ReviewQueueFormatError extends Error {}
export class ReviewQueueLockError extends Error {} // lock busy past QUEUE_LOCK_WAIT_SEC / flock failed: write refused

/**
 * Normalize any on-disk review-queue value to the canonical `{ version: 1, entries, waves }` shape shared by
 * opus-diff-review (`entries`) and the legacy `waves` history. Legacy bare arrays are `entries`; a partial
 * `{ entries }` / `{ waves }` gains the missing array. Throws ReviewQueueFormatError for non-object values or
 * non-array `entries` / `waves` (never guessed into an empty history).
 */
export function normalizeReviewQueue(value) {
  if (Array.isArray(value)) return { version: QUEUE_VERSION, entries: value, waves: [] }
  if (!value || typeof value !== 'object') throw new ReviewQueueFormatError(`expected a JSON object, got ${value === null ? 'null' : typeof value}`)
  const { entries = [], waves = [] } = value
  if (!Array.isArray(entries)) throw new ReviewQueueFormatError('"entries" is not an array')
  if (!Array.isArray(waves)) throw new ReviewQueueFormatError('"waves" is not an array')
  return { ...value, version: QUEUE_VERSION, entries, waves }
}

/** Read + normalize a queue file; a missing or blank file is an empty queue. */
export function readReviewQueue(queueFile) {
  let raw = ''
  try { raw = readFileSync(queueFile, 'utf8') } catch (err) { if (err?.code !== 'ENOENT') throw err }
  if (!raw.trim()) return normalizeReviewQueue({})
  let value
  try { value = JSON.parse(raw) } catch (err) { throw new ReviewQueueFormatError(`not valid JSON (${err.message})`) }
  return normalizeReviewQueue(value)
}

/** Exclusive flock(1) on `lock` held by the returned fd: the kernel releases it on close/death (no stale-lock takeover). */
function acquireQueueLock(lock) {
  const fd = openSync(lock, 'a')
  const r = spawnSync('flock', ['-w', `${QUEUE_LOCK_WAIT_SEC}`, '-E', '75', '3'], { stdio: ['ignore', 'ignore', 'pipe', fd] })
  if (r.status === 0) return fd
  closeSync(fd)
  const why = r.status === 75 ? `busy for ${QUEUE_LOCK_WAIT_SEC}s` : `flock failed: ${r.error?.message ?? String(r.stderr).trim()}`
  throw new ReviewQueueLockError(`lock ${lock} ${why}`)
}

/**
 * The ONE read-modify-write path for the shared review queue: short flock, read + normalize (preserving
 * BOTH `entries` and `waves`), `mutate(queue)` in place, bound history (QUEUE_MAX_ENTRIES / QUEUE_MAX_WAVES),
 * atomic rename. Throws ReviewQueueFormatError / ReviewQueueLockError (file untouched): corrupt file / lock busy.
 */
export function updateReviewQueue(queueFile, mutate) {
  mkdirSync(dirname(queueFile), { recursive: true, mode: 0o700 })
  const lock = `${queueFile}.lock`
  const fd = acquireQueueLock(lock)
  try {
    const queue = readReviewQueue(queueFile)
    mutate(queue)
    queue.entries = queue.entries.slice(-QUEUE_MAX_ENTRIES)
    queue.waves = queue.waves.slice(-QUEUE_MAX_WAVES)
    writeFileAtomic(queueFile, `${JSON.stringify(queue, null, 2)}\n`)
    return queue
  } finally {
    closeSync(fd) // keep the lock inode: unlinking it would let a waiter on the old inode and a new opener both hold it
  }
}

/**
 * Append gate entries (keeps the last QUEUE_MAX_ENTRIES, preserves `waves`). Never throws for a corrupt queue
 * file (the merge path must not crash on audit bookkeeping): it refuses to overwrite and warns on stderr.
 */
export function appendQueue(queueFile, entries) {
  if (!entries.length) return null
  try {
    return updateReviewQueue(queueFile, (q) => { q.entries.push(...entries) })
  } catch (err) {
    if (!(err instanceof ReviewQueueFormatError) && !(err instanceof ReviewQueueLockError)) throw err
    const why = err instanceof ReviewQueueLockError ? err.message : `is not a valid queue file (${err.message})`
    const msg = `review queue ${queueFile} ${why}; refusing to overwrite`
    process.stderr.write(`opus-diff-review: ${msg}, ${entries.length} audit entr${entries.length === 1 ? 'y' : 'ies'} not recorded\n`)
    return null
  }
}

/**
 * Read-only, pinned-model `claude --print` argv for the reviewer. No turn cap: liveness comes from the
 * `stream-json` frames (partial messages included) that feed the stall watchdog.
 */
export function claudeReviewArgs() {
  return [
    '-p', '--safe-mode', '--tools', REVIEW_TOOLS, '--no-session-persistence', '--model', REVIEW_MODEL,
    '--output-format', 'stream-json', '--verbose', '--include-partial-messages',
  ]
}

/** Live detached reviewer process groups (pgid = child pid); the CLI SIGTERM handler kills them before exiting. */
const liveReviewerGroups = new Set()
/**
 * Spawn one reviewer process under the per-shard watchdog: `stallSec` without any stdout/stderr output, or
 * `ceilingSec` in total, kills the process group. `stream-json` frames are inspected live (pinned model, error /
 * refusal results) and the final `result` text is returned; a stub's plain stdout is returned as-is. `failover` is
 * 'auth' (the CLI login prompt), 'outage' (a typed quota outage in the error result), 'transport' (spawn error,
 * non-zero exit with no output), or null. A failed run's reason keeps the sanitized result text.
 */
function spawnReviewer({ cmd, args, cwd, env, prompt, stallSec, ceilingSec }) {
  return new Promise((done) => {
    let settled = false
    let out = ''
    let sawOutput = false
    let overflow = false
    let watchdog = null
    const stream = createStreamParser(REVIEW_MODEL)
    const finish = (result, failover = null) => { if (!settled) { settled = true; watchdog?.clear(); done({ result, failover }) } }
    const bin = resolveSpawnCommand(cmd, env, cwd) // at spawn time: the updater may have re-pointed the PATH symlink
    if (!bin.ok) return finish({ ok: false, reason: unresolvedSpawnReason(cmd, bin.reason, cwd) }, 'transport')
    const child = spawn(bin.path, args, { cwd, env, argv0: cmd, stdio: ['pipe', 'pipe', 'pipe'], detached: true })
    if (child.pid) liveReviewerGroups.add(child.pid)
    watchdog = armReviewWatchdog({ child, stallSec, ceilingSec, onTimeout: (reason) => finish({ ok: false, reason }) })
    child.stdout.on('data', (c) => {
      watchdog.touch()
      sawOutput = true
      stream.push(c)
      if (out.length + c.length > MAX_REVIEW_STDOUT_BYTES) overflow = true
      else out += c
    })
    child.stderr.on('data', () => watchdog.touch())
    child.stdin.on('error', () => { /* reviewer stub that never reads stdin: EPIPE is expected */ })
    child.on('error', (err) => finish({ ok: false, reason: describeSpawnFailure(err, { cmd, resolved: bin.path, cwd }) }, 'transport'))
    child.on('close', (code, signal) => {
      liveReviewerGroups.delete(child.pid)
      const violation = stream.end()
      const { sawResult, resultText } = stream.state
      const authReason = `${AUTH_MISSING_REASON}: ${resultText}`
      const failedRun = code !== 0 || Boolean(violation)
      const typed = failedRun && typeof resultText === 'string' ? classifyReviewerResult(resultText) : null
      const said = failedRun && typeof resultText === 'string' && resultText.trim() ? `: ${resultLine(resultText)}` : ''
      const exitReason = `reviewer exit ${code ?? signal}${violation ? ` (${violation.reason})` : ''}${said}`
      if (isClaudeAuthMissing({ state: stream.state, violation })) finish({ ok: false, reason: authReason }, 'auth')
      else if (typed?.failover === 'outage') finish({ ok: false, reason: typed.reason }, 'outage')
      else if (code !== 0) finish({ ok: false, reason: exitReason }, !sawOutput && code !== null ? 'transport' : null)
      else if (violation) finish({ ok: false, reason: `reviewer stream violation: ${violation.reason}${said}` })
      else if (sawResult && typeof resultText === 'string') finish({ ok: true, stdout: resultText })
      else if (sawResult) finish({ ok: false, reason: 'reviewer result frame has no text' })
      else if (overflow) finish({ ok: false, reason: `reviewer stdout exceeded ${MAX_REVIEW_STDOUT_BYTES} bytes` })
      else finish({ ok: true, stdout: out })
    })
    child.stdin.end(prompt)
  })
}

/**
 * A proxy route attempt settles its recorded quota outage (scripts/lib/review-proxy-outage.mts): a result clears it,
 * a typed outage opens / re-stamps it. A state write failure is reported, never fatal to the review.
 */
function settleProxyOutage(env, result, failover) {
  const stateDir = resolveStateDir(env)
  try {
    if (result.ok) {
      if (clearOutage(stateDir, 'proxy')) process.stderr.write('opus-diff-review: proxy outage cleared\n')
    } else if (failover === 'outage') recordOutage(stateDir, 'proxy', result.reason, Date.now())
  } catch (err) {
    process.stderr.write(`opus-diff-review: proxy outage state ${stateDir} not updated (${err?.message ?? err})\n`)
  }
}

/**
 * Run the reviewer: the KOVO_OPUS_REVIEW_CMD stub (`bash -c`), else each route of the run's reviewer router in order
 * (regular Opus first: remote headless `claude` nodes, an authenticated local `claude`; then the Claude proxy custody
 * route; scripts/lib/opus-diff-review-remote.mts). A login failure or a typed quota outage (any route), or a proxy /
 * remote transport failure, fails over to the next route. When none is left the shard defers: `outage` (replayable)
 * when any route answered a typed outage, else `authMissing`; the reason names every failed route. A local crash
 * stays a plain failure.
 */
export async function runReviewer({
  cwd, prompt, promptFile, base, head, stallSec = DEFAULT_STALL_SEC, ceilingSec = DEFAULT_TIMEOUT_SEC, env = process.env, shard = '1/1',
  router = createReviewRouter({ env, claudeArgs: claudeReviewArgs(), killSwitchEnv: CLAUDE_KILL_SWITCH_ENV,
    reviewed: { repoDir: cwd, base, sha: head } }),
}) {
  const stub = env.KOVO_OPUS_REVIEW_CMD || ''
  const childEnv = {
    ...env,
    ...CLAUDE_KILL_SWITCH_ENV,
    KOVO_REVIEW_PROMPT_FILE: promptFile,
    KOVO_REVIEW_BASE: base,
    KOVO_REVIEW_HEAD: head,
    KOVO_REVIEW_SHARD: shard,
  }
  const run = (cmd, args, env = childEnv) => spawnReviewer({ cmd, args, cwd, env, prompt, stallSec, ceilingSec })
  // `transportError`: the reviewer never ran (spawn failure / silent non-zero exit), so a re-run may succeed.
  // `outage`: the reviewer's account is out of quota (typed API error), so a later replay may succeed.
  const settled = ({ result, failover }) => {
    if (result.ok) return result
    if (failover === 'transport') return { ...result, transportError: true }
    if (failover === 'outage') return { ...result, outage: true }
    return result
  }
  if (stub) return settled(await run('bash', ['-c', stub]))
  const { routes, notes } = await router.plan()
  const failures = []
  const failed = new Set()
  for (const route of routes) {
    if (router.hasFailed(route.id)) { failures.push(`${route.id}: failed earlier this run`); continue }
    process.stderr.write(`opus-diff-review: shard ${shard} reviewer ${route.id}\n`)
    const setupError = await route.materialise() // remote: the reviewed head tree, never the node's own checkout
    const attempt = setupError
      ? { result: { ok: false, reason: setupError }, failover: 'transport' }
      : await run(route.cmd, route.args, reviewRouteEnv(route, childEnv)) // proxy: custody in the child env only
    const { result, failover } = attempt
    if (route.kind === 'proxy') settleProxyOutage(env, result, failover)
    if (result.ok || !reviewRouteFailsOver(route, failover)) return settled(attempt)
    router.markFailed(route.id)
    failed.add(failover)
    failures.push(`${route.id}: ${result.reason}`)
    process.stderr.write(`opus-diff-review: shard ${shard} reviewer ${route.id} unavailable (${result.reason})\n`)
  }
  // A typed outage on any route is the class: the remote nodes' standing login failure never masks it.
  const cause = failed.has('outage') ? 'outage' : 'auth'
  const reason = noReviewerReason(notes, failures, cause)
  return cause === 'outage' ? { ok: false, outage: true, reason } : { ok: false, authMissing: true, reason }
}

/** `git merge-base --is-ancestor a b`; an unknown / pruned commit is "not an ancestor" (full review), with a note. */
function isAncestor(cwd, a, b) {
  const r = spawnSync('git', ['merge-base', '--is-ancestor', a, b], { cwd, encoding: 'utf8' })
  if (r.status === 0 || r.status === 1) return r.status === 0
  process.stderr.write(`opus-diff-review: ancestry check ${a.slice(0, 8)}..${b.slice(0, 8)} failed (${r.status}); full review\n`)
  return false
}

/**
 * Review one shard: content-addressed cache hit, else delta re-review (prior P0s + delta diff) when a prior BLOCK
 * of this lineage exists, else a full shard review. Returns `{ shard, label, parsed, reason, source }`.
 */
async function reviewShard({ shard, i, shardCount, ctx }) {
  const { cwd, baseSha, headSha, files, diffStat, tmp, cacheDir, contract, delta, stallSec, timeoutSec, env, router } = ctx
  const label = `${i + 1}/${shardCount}`
  const commitMessages = shard.files.some(inFrameworkHeuristicScope) ? ctx.commitMessages : ''
  // Commit-only evidence can change the R7 verdict even when the production diff stays the same.
  const contractVersion = commitMessages ? sha256(`${contract.contractVersion}\n${commitMessages}`) : contract.contractVersion
  const key = shardCacheKey({ fileDiffs: shard.fileDiffs, ...contract, contractVersion })
  const cached = readShardCache(cacheDir, key)
  if (cached) return { shard, label, parsed: cached, reason: '', source: 'cache' }
  const plan = delta && !commitMessages
    ? planDeltaShard({ shard, delta, deltaFileDiffs: collectFileDiffs(cwd, delta.priorHead, headSha, shard.files) })
    : null
  if (plan?.reuse) return { shard, label, parsed: plan.reuse, reason: '', source: 'delta-unchanged' }
  const useDelta = Boolean(plan) && plan.diffBytes <= MAX_PROMPT_DIFF_BYTES
  const promptFile = join(tmp, `prompt-${i + 1}.md`)
  const prompt = buildPrompt({
    base: baseSha,
    head: headSha,
    allFiles: files,
    diffStat,
    commitMessages,
    shardIndex: i + 1,
    shardCount,
    ...shard,
    priorP0: plan?.priorP0 ?? [],
    ...(useDelta ? { diff: plan.diff, diffBytes: plan.diffBytes, totalDiffBytes: plan.diffBytes, truncatedFiles: [] } : {}),
    ...(useDelta ? { deltaFrom: delta.priorHead, deltaFiles: plan.deltaFiles } : {}),
  })
  writeGeneratedBrief(promptFile, prompt)
  let rr = await runReviewer({
    cwd, prompt, promptFile, base: baseSha, head: headSha, stallSec, ceilingSec: timeoutSec, env, shard: label, router,
  })
  let parsed
  try { if (rr.ok) parsed = parseReviewOutput(rr.stdout, { cwd }) } catch (err) {
    if (!(err instanceof ReviewerEnvelopeError)) rr = { ok: false, reason: `malformed reviewer output: ${err.message}` }
    else if (err.failover === 'auth') rr = { ok: false, reason: err.message, authMissing: true }
    else if (err.failover === 'outage') rr = { ok: false, reason: err.message, outage: true }
    else rr = { ok: false, reason: err.message }
  }
  if (!rr.ok) {
    const failure = {
      reason: rr.reason, authMissing: rr.authMissing === true, transportError: rr.transportError === true, outage: rr.outage === true,
    }
    return { shard, label, parsed: null, ...failure, source: 'review' }
  }
  parsed.findings = parsed.findings.filter((f) => f.ruleId !== 'R7' || inFrameworkHeuristicScope(f.file))
  // A P0-free verdict (full or delta) means the whole shard content is clean: reusable next round.
  writeShardCache(cacheDir, key, { parsed, files: shard.files })
  return { shard, label, parsed, reason: '', source: useDelta ? 'delta' : 'review' }
}

/** Full review over base..head. Never throws for reviewer failures (those degrade); git/usage errors do throw. */
export async function runReview({
  base, head = 'HEAD', cwd = process.cwd(), timeoutSec = DEFAULT_TIMEOUT_SEC, stallSec = DEFAULT_STALL_SEC, queueFile = defaultQueueFile(),
  env = process.env, now = Date.now,
}) {
  const t0 = now()
  const baseSha = git(cwd, ['rev-parse', '--verify', `${base}^{commit}`]).trim()
  const headSha = git(cwd, ['rev-parse', '--verify', `${head}^{commit}`]).trim()
  const files = changedProdFiles(cwd, baseSha, headSha)
  const ts = new Date(t0).toISOString()
  const done = (r) => ({ base: baseSha, head: headSha, files, ...r, reviewerModel: 'opus', elapsedMs: now() - t0 })
  if (!files.length) return done({ verdict: 'PASS', skipped: true, reason: 'no_prod_files', findings: [], overrides: [] })
  const { overrides, rejected } = parseOverrides(cwd, baseSha, headSha)
  for (const r of rejected) process.stderr.write(`opus-diff-review: ignoring Review-override ${r.ruleId} on ${r.commit.slice(0, 8)} (reason must be concrete, >= ${MIN_OVERRIDE_REASON_CHARS} chars)\n`)
  const tmp = mkdtempSync(join(tmpdir(), 'kovo-opus-review-'))
  try {
    const cacheDir = touchesKernelManifest(cwd, baseSha, headSha) ? '' : resolveReviewCacheDir(env)
    const contract = { reviewer: reviewerIdentity(env, REVIEW_MODEL), contractVersion: REVIEW_CONTRACT_VERSION }
    const delta = findDeltaState(cacheDir, { base: baseSha, head: headSha, ...contract, isAncestor: (a, b) => isAncestor(cwd, a, b) })
    const shards = collectDiffShards(cwd, baseSha, headSha, files)
    const diffStat = collectDiffStat(cwd, baseSha, headSha)
    const commitMessages = files.some(inFrameworkHeuristicScope) ? collectFrameworkHeuristicCommitMessages(cwd, baseSha, headSha) : ''
    const router = createReviewRouter({ env, claudeArgs: claudeReviewArgs(), killSwitchEnv: CLAUDE_KILL_SWITCH_ENV,
      reviewed: { repoDir: cwd, base: baseSha, sha: headSha } })
    const ctx = { cwd, baseSha, headSha, files, diffStat, commitMessages, tmp, cacheDir, contract, delta, stallSec, timeoutSec, env,
      router }
    // Every shard starts at once with its own watchdog: no shared deadline, no unstarted shard.
    const results = await Promise.all(shards.map((shard, i) => reviewShard({ shard, i, shardCount: shards.length, ctx })))
    const ok = results.filter((r) => r.parsed)
    const failed = results.filter((r) => !r.parsed)
    const stats = {
      shards: shards.length,
      cachedShards: results.filter((r) => r.source === 'cache').length,
      ...(delta && results.some((r) => r.source === 'delta' || r.source === 'delta-unchanged')
        ? { deltaFrom: delta.priorHead }
        : {}),
    }
    const reason =
      shards.length === 1
        ? failed.map((r) => r.reason).join('')
        : failed.map((r) => `shard ${r.label} (${r.shard.files.join(', ')}): ${r.reason}`).join('; ')
    // A failed shard whose reviewer never ran (spawn / transport) marks the review re-runnable (post-merge retry).
    const transport = failed.some((r) => r.transportError) ? { transportError: true } : {}
    // A failed shard whose reviewer account was out of quota (typed API error) defers replayably, never review_failed.
    const outage = failed.some((r) => r.outage) ? { outage: true } : {}
    const degradedEntries = failed.length
      ? [{ type: 'DEGRADED_ASYNC', base: baseSha, head: headSha, reason, files: failed.flatMap((r) => r.shard.files), ts }]
      : []
    if (!ok.length) {
      appendQueue(queueFile, degradedEntries)
      // No authenticated reviewer anywhere: fail closed (CLI exit AUTH_MISSING_EXIT_CODE), never a silent clean diff.
      const authMissing = failed.every((r) => r.authMissing)
      const flags = authMissing ? { authMissing } : { ...transport, ...outage }
      return done({ verdict: 'DEGRADED_ASYNC', reason, ...flags, findings: [], overrides, ...stats })
    }
    const applied = applyOverrides(mergeShardFindings(ok.map((r) => r.parsed.findings)), overrides)
    const usedOverrides = overrides.filter((o) => applied.findings.some((f) => f.overrideCommit === o.commit && f.ruleId === o.ruleId))
    appendQueue(queueFile, [
      ...degradedEntries,
      ...applied.findings.filter((f) => f.severity === 'P1' && !f.overridden).map((f) => ({ type: 'P1_FINDING', base: baseSha, head: headSha, ...f, ts })),
      ...applied.findings.filter((f) => f.overridden).map((f) => ({ type: 'OVERRIDE', base: baseSha, head: headSha, ...f, ts })),
    ])
    // Only a COMPLETE review anchors the next round's delta re-review (a failed shard was never reviewed).
    if (!failed.length) {
      writeDeltaState(cacheDir, { base: baseSha, head: headSha, ...contract, p0: applied.blocking, findings: applied.findings })
    }
    const reviewerVerdict = ok.some((r) => r.parsed.reviewerVerdict === 'BLOCK') ? 'BLOCK' : 'PASS'
    // A partially failed review still BLOCKs on a confirmed P0; otherwise the unreviewed shards degrade it.
    const verdict = failed.length && applied.verdict !== 'BLOCK' ? 'DEGRADED_ASYNC' : applied.verdict
    return done({
      verdict,
      ...(failed.length ? { reason, ...transport, ...outage } : {}),
      reviewerVerdict,
      findings: applied.findings,
      blocking: applied.blocking,
      overrides: usedOverrides,
      ...stats,
    })
  } finally {
    rmSync(tmp, { recursive: true, force: true })
  }
}

export function parseArgs(argv) {
  const o = {
    base: '', head: 'HEAD', cwd: process.cwd(), timeoutSec: DEFAULT_TIMEOUT_SEC, stallSec: DEFAULT_STALL_SEC,
    queueFile: '', json: false, local: false, help: false,
  }
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i]
    const [flag, inline] = a.startsWith('--') && a.includes('=') ? [a.slice(0, a.indexOf('=')), a.slice(a.indexOf('=') + 1)] : [a, undefined]
    const val = () => { const v = inline ?? argv[++i]; if (!v || (inline === undefined && v.startsWith('--'))) throw new Error(`${flag} requires a value`); return v }
    if (flag === '-h' || flag === '--help') o.help = true
    else if (flag === '--base') o.base = val()
    else if (flag === '--head') o.head = val()
    else if (flag === '--cwd') o.cwd = resolve(val())
    else if (flag === '--queue-file') o.queueFile = resolve(val())
    else if (flag === '--timeout-sec') {
      o.timeoutSec = Number(val())
      if (!Number.isFinite(o.timeoutSec) || o.timeoutSec <= 0) throw new Error('--timeout-sec must be a positive number')
    } else if (flag === '--stall-sec') {
      o.stallSec = Number(val())
      if (!Number.isFinite(o.stallSec) || o.stallSec <= 0) throw new Error('--stall-sec must be a positive number')
    } else if (flag === '--json') o.json = true
    else if (flag === '--local') o.local = true
    else throw new Error(`unknown argument: ${a}`)
  }
  if (!o.help && !o.base) throw new Error('--base <sha> is required')
  return o
}

export function formatText(r) {
  const status = `${r.verdict}${r.skipped ? ` (skipped: ${r.reason})` : r.reason ? ` (${r.reason})` : ''}`
  const range = `${r.base.slice(0, 8)}..${r.head.slice(0, 8)}`
  const shardNote = `${r.shards > 1 ? ` shards=${r.shards}` : ''}${r.cachedShards ? ` cached=${r.cachedShards}` : ''}`
  const deltaNote = r.deltaFrom ? ` delta-from=${r.deltaFrom.slice(0, 8)}` : ''
  const head = `opus-diff-review: ${status} ${range} files=${r.files.length}${shardNote}${deltaNote} in ${(r.elapsedMs / 1000).toFixed(1)}s`
  const lines = r.findings.map((f) => `  ${f.overridden ? 'OVERRIDDEN ' : ''}${f.severity} ${f.ruleId} ${f.file}${f.line ? `:${f.line}` : ''} — ${f.proof}`)
  return `${[head, ...lines].join('\n')}\n`
}

async function main(argv) {
  let o
  try { o = parseArgs(argv) } catch (e) { process.stderr.write(`opus-diff-review: ${e.message}\n${USAGE}`); return 2 }
  if (o.help) { process.stdout.write(USAGE); return 0 }
  let r
  const { base, head, cwd, timeoutSec, stallSec } = o
  const env = o.local ? { ...process.env, [LOCAL_REVIEW_ENV]: '1' } : process.env
  try {
    r = await runReview({ base, head, cwd, timeoutSec, stallSec, queueFile: o.queueFile || defaultQueueFile(), env })
  } catch (e) {
    process.stderr.write(`opus-diff-review: ${e.message}\n`)
    return 2
  }
  process.stdout.write(o.json ? `${JSON.stringify(r)}\n` : formatText(r))
  return r.verdict === 'BLOCK' ? 1 : r.authMissing ? AUTH_MISSING_EXIT_CODE : 0
}

/** SIGTERM (merge-batch backstop / operator): kill every reviewer group (they are detached), then exit 143. */
function exitOnSigterm() {
  for (const pid of liveReviewerGroups) signalGroup(pid, 'SIGTERM')
  const deadline = Date.now() + REVIEWER_KILL_GRACE_MS
  const poll = setInterval(() => {
    if (liveReviewerGroups.size > 0 && Date.now() < deadline) return
    clearInterval(poll)
    for (const pid of liveReviewerGroups) signalGroup(pid, 'SIGKILL')
    process.exit(143)
  }, 50)
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  process.once('SIGTERM', exitOnSigterm)
  main(process.argv.slice(2)).then((code) => { process.exitCode = code }, (err) => {
    process.stderr.write(`opus-diff-review: fatal: ${err?.message ?? err}\n`)
    process.exitCode = 2
  })
}
