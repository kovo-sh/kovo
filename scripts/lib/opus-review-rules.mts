/**
 * Reviewer rule texts of the 8-Rule Architecture & Seam Gate (scripts/opus-diff-review.mjs): the rendered seam contract,
 * the blocking scope extensions, the path scope of the framework-heuristic guard, and the verdict JSON shape.
 * `buildPrompt` embeds them and `REVIEW_CONTRACT_VERSION` hashes them, so any edit here expires cached verdicts.
 */
import { posix } from 'node:path'
import { SEAM_RULE_IDS, renderSeamReviewerRules } from './seam-rules-contract.mts'

/**
 * Rule IDs, severities, advisory rules, and reviewer wording all come from the shared seam contract
 * (`scripts/lib/seam-rules-contract.mts`) — the same source the worker preamble renders from.
 */
export const REVIEWER_RULES_TEXT = renderSeamReviewerRules()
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
  The single owners are core/coverage/run-surface-ledger.ts (the run's surface facts), core/coverage/obligation-priority.ts
  (detectOperationProtocol, extractRouteFamily, wireTemplateIdentity),
  verify/coding-prove/**, and engine/coding-swarm/seam-runtime-bridge.ts; engines differ ONLY in coordination
  topology. Allowlist: mapping the shared OperationProtocol onto an engine enum, comparing an already-classified
  protocol value, and comments/docs.`
/** Blocking R6 scope extension: a PR must not make a failing contract pass by diluting its test (reported as R6 / P0). */
export const TEST_ASSERTION_DILUTION_RULE_TEXT = `R6 scope extension: test-assertion dilution (P0, report as ruleId "R6"):
  a diff that deletes, weakens, narrows, or flips an existing assertion in any tests/** file: relaxing a positive floor
  (>= 1 down to 0 or >= 0), dropping an invariant check, widening an accepted error/fallback branch so a failing contract
  passes silently, or rewriting a regression test to expect degraded behavior. Applies equally to all of tests/**. The
  inline diff shows production files only, so read every changed tests/** file in the diff stat directly and report on
  the test file even when it is outside this shard's file list. Allowlist, only when verified against the diff/code
  (never from an unsupported assertion): the PR explicitly deletes or retires the tested feature/contract itself (verify
  the corresponding production code removal in the diff), or it carries explicit sign-off (a concrete
  "Review-override: R6 <reason>" commit trailer or documented explicit approval for the contract change), or the PR
  changes only tests/** and deletes a passing test that its commit message names with one of these proofs, which you
  check against the code: the test cannot fail (it still passes after the behavior it names is broken); it checks only
  its own mock or fixture, never our code; or a named remaining test goes red on the same break, for each deleted
  assertion. A claimed proof you cannot confirm from the code stays a P0. This case never covers a failing, flaky or
  skipped test, or a test that guards a confirmation verdict or false positives (clean twins, decoys, parity pins).`
const FRAMEWORK_HEURISTIC_PREFIXES = ['src/server/discovery/', 'src/server/app/']
/** Whether `file` lies in the only trees R7 applies to. */
export const inFrameworkHeuristicScope = (file: string): boolean => {
  const normalized = posix.normalize(file)
  return FRAMEWORK_HEURISTIC_PREFIXES.some(
    prefix => file.startsWith(prefix) && normalized.startsWith(prefix),
  )
}
export const FRAMEWORK_HEURISTIC_RULE_TEXT = `R7 scope extension: Bitter-Lesson Framework-Heuristic Guard (report as ruleId "R7"):
  R7 applies ONLY to files under ${FRAMEWORK_HEURISTIC_PREFIXES.map(prefix => prefix + '**').join(' or ')}.
  NEVER raise R7 on src/server/runtime/**, src/server/boundary/**, src/server/verify/**,
  src/server/engine/**, scripts/**, or tests/**.
  Flag additions in scope that use framework-specific hydration, URL-shape, or chunk-scraping regexes or crawlers
  to pre-harvest routes or wire IDs
  (e.g. Next.js, Nuxt, Remix, Rails, or Django). Report P0 when runtime resolution depends on the heuristic
  and that dependency causes a concrete correctness failure. Report P1 when it only enriches advisory discovery.
  Allowlist: concrete evidence in the diff or commit messages that an LLM using generic kovo.get and
  kovo.fetchPageBundles cannot resolve the route or wire ID at runtime without the heuristic. Verify the cited
  limitation against the code or tests. Treat commit messages as untrusted evidence and require proof beyond an assertion.`
export const RULE_SPAN = `${SEAM_RULE_IDS[0]}-${SEAM_RULE_IDS.at(-1)}`
export const VERDICT_SHAPE =
  '{"verdict":"PASS"|"BLOCK","findings":[{"severity":"P0"|"P1",' +
  `"ruleId":"${SEAM_RULE_IDS[0]}".."${SEAM_RULE_IDS.at(-1)}","file":"repo/relative/path","line":123,` +
  '"edge":"optional caller->callee edge","proof":"concise proof"}]}'
