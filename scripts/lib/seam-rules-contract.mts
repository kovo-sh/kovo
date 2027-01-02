/**
 * The ONE canonical 8-Rule seam-review contract (R1–R8) shared by every surface that states the rules:
 *   - the implement-worker seam preamble (`kovo-dispatch-velocity.mjs` `SEAM_CONTRACT_PREAMBLE`),
 *   - the self-repair / auto-repair briefs (cited rules via `renderSeamReviewerRules({ ids })`),
 *   - the Opus pre-merge reviewer prompt (`scripts/opus-diff-review.mjs` renders `renderSeamReviewerRules()`).
 * Rule IDs, severities, and the R3 budget-registry paths are defined here only, so a worker is never told one
 * rule and then bounced by the reviewer for another (`tests/seam-rules-parity.test.ts` pins the parity).
 */
import { posix } from 'node:path'
import { RAW_FACTS_SCOPE_DIRS } from './raw-facts-justification.mts'

/** One seam rule: `worker` is the implementer summary, `reviewer` + `allowlist` the Opus gate wording. */
export interface SeamRule {
  readonly id: string
  readonly severity: 'P0' | 'P1'
  /** Dirs where a finding of this rule may block; anywhere else it is a P1 advisory. `'all'` = every reviewed file. */
  readonly p0Scope: 'all' | readonly string[]
  readonly title: string
  readonly worker: string
  readonly reviewer: string
  readonly allowlist: string
}

/** Wrap options for `wrapContractLine`. */
export interface WrapOptions {
  readonly width?: number
  readonly indent?: string
}

/** Every registry where a non-trivial scan/walk ceiling may live (R3). */
export const SEAM_BUDGET_REGISTRY_PATHS: readonly string[] = Object.freeze([
  'src/server/run-safety-budgets.ts',
  'src/server/core/budgets/*.ts',
])

const BUDGET_PATHS_TEXT = SEAM_BUDGET_REGISTRY_PATHS.map(p => `\`${p}\``).join(' or ')

const RAW_FACTS_PATHS_TEXT = RAW_FACTS_SCOPE_DIRS.map(d => `\`${d}**\``).join(', ')
/** The one exemption of the raw-facts / subtraction clauses (R2 choreography, R5 duplicate helpers + side channels). */
const RAW_FACTS_ALLOWLIST_TEXT =
  'pure wire/auth/CSRF/fork/sensor custody, pure 0.0%-FP confirmation kernel code, and net-deletion refactors'

/** Tier-2/3 and boundary dirs where an over-veto (R8) is a blocking recall loss. */
export const OVER_VETO_SCOPE_DIRS: readonly string[] = Object.freeze([
  'src/server/verify/policy-corroboration/',
  'src/server/verify/leads/',
  'src/server/boundary/auth/',
  'src/server/boundary/custody/',
  'src/server/boundary/transport/',
  'src/server/boundary/egress/',
])
const OVER_VETO_PATHS_TEXT =
  '`src/server/verify/policy-corroboration/**`, `src/server/verify/leads/**`, or ' +
  '`src/server/boundary/{auth,custody,transport,egress}/**`'

/** The one exhaustive kernel reject-code registry non-kernel code classifies through (R8). */
export const REJECT_CODE_REGISTRY_PATH = 'src/server/verify/leads/reject-lattice.ts'

/** Bitter-Lesson safe harbor carried by the R1, R2 and R5 allowlists. */
export const NET_DELETION_SAFE_HARBOR_TEXT =
  'Net-deletion safe harbor: a diff whose net change removes host heuristics, micro-caps, or obsolete fallbacks is ' +
  'NOT P0 unless the deletion breaks a live caller or opens a concrete clean-twin FP or `WithheldField` blindness ' +
  'leak; code the diff adds is still reviewed.'

/** P0 bar of the Opus diff review: a blocking finding is a located, rule-bound, concretely failing path. */
export const SEAM_SEVERITY_CONTRACT_TEXT = `SEVERITY CONTRACT:
- Every P0 MUST cite the exact file:line, the rule ID, and a concrete failing execution path in "proof": the entry
  point or caller, the state or input class that reaches the line, and the wrong result. Qualifying paths: a broken
  live caller, an unregistered silent cap or truncation, a cross-persona or \`WithheldField\` blindness leak, an added
  host heuristic or projection, a silent witness drop, or another broken fail-closed invariant of a cited rule.
- If you cannot name that path, the finding is not P0. Speculative edge cases, style preferences, defensive
  redundancy, refactor or test-helper preferences, and additive Wave-0 primitives with explicit unit or loopback
  tests are P1-P3 advisory. The reply schema has one advisory level: report the evidence-backed ones as "P1" and
  omit the rest; never emit "P2" or "P3".`

/** R6 clause both surfaces state verbatim: a mocked shell never proves a command that runs inside a container. */
const CONTAINER_SHELL_REAL_DOCKER_TEXT =
  'Any PR that authors or modifies shell commands executed inside Docker containers (wipe scripts, mount resets, IPC ' +
  'relays) must include a real-container test (`KOVO_REQUIRE_DOCKER_TESTS=1`) on the real image the command runs in, ' +
  'never trusting mocked shell sessions alone; a missing one is P0.'

/** R6 clause both surfaces state verbatim: a test that fills in one side of a connection by hand never proves it. */
const TWO_SIDED_TEST_TEXT =
  'A diff that adds or changes a connection between two parts of `src/**` or `worker/**` (one part writes, registers ' +
  'or returns a value that another part reads) needs a test that runs the real code of both sides. A test that builds ' +
  'the other side by hand does not count: cut the connecting line, and it must go red. P0 only when no such test ' +
  'exists and you name that line; otherwise advisory.'

/** Wrap width for rendered rule lines (R8: added lines stay <= 140 chars). */
export const SEAM_RULE_WRAP_COLUMNS: number = 116

/**
 * `{ id, severity, p0Scope, title, worker, reviewer, allowlist }` per rule: `worker` is the up-front
 * implementer summary, `reviewer` + `allowlist` the exact gate wording the Opus reviewer applies.
 */
export const SEAM_RULES_CONTRACT: readonly SeamRule[] = Object.freeze(
  (
    [
      {
        id: 'R1',
        severity: 'P0',
        title: 'Hollow wiring & orphan exports',
        worker:
          'No hollow wiring: every new exported function, tool, option, interface field, or return property needs a ' +
          'live production caller/reader in `src/` or `worker/`, and callers never drop a meaningful return field.',
        reviewer:
          'a new export/tool/option/return field with no live production caller in src/ or worker/, or a caller that ' +
          'silently drops a meaningful return field (e.g. redirect, SurfaceDelta, credentialFingerprint, codeLocations).',
        allowlist: `test helpers under tests/; CLI entry points in scripts/. ${NET_DELETION_SAFE_HARBOR_TEXT}`,
      },
      {
        id: 'R2',
        severity: 'P0',
        title: 'Semantic regex / keyword heuristics',
        worker:
          'Zero keyword/wordlist heuristics: never classify authz, tenancy, privilege, roles, sensitivity, PII, or ' +
          'error semantics with English wordlists or name-matching regexes; use AST, ORM/SQL schema declarations, ' +
          'or attested runtime values. Raw facts / subtraction: in ' +
          `${RAW_FACTS_PATHS_TEXT} never add host-side route projection, ranking, link folding, pruning, or ` +
          'multi-step auto-arming choreography when raw host facts + LLM reasoning would suffice; delete it instead ' +
          `(exempt: ${RAW_FACTS_ALLOWLIST_TEXT}).`,
        reviewer:
          'regexes or hardcoded English word lists that guess auth, roles, sensitivity, PII, or error semantics ' +
          '(e.g. matching words like admin/owner/billing/secret, or a path substring check for an admin segment). ' +
          `Raw facts / subtraction: a diff touching ${RAW_FACTS_PATHS_TEXT} that adds host-side route projection, ` +
          'ranking, link folding, pruning, or multi-step auto-arming choreography when raw host facts + LLM reasoning ' +
          'would suffice.',
        allowlist:
          'wire/protocol/syntax parsers (HTTP headers, URL templates, UUID/JWT format, ANSI stripping, AST tokens, ' +
          'git trailers, CLI flags). Raw facts / subtraction: ' +
          `${RAW_FACTS_ALLOWLIST_TEXT}. ${NET_DELETION_SAFE_HARBOR_TEXT}`,
      },
      {
        id: 'R3',
        severity: 'P0',
        title: 'Arbitrary unscaled caps',
        worker:
          'No unregistered magic caps: every non-trivial scan/walk ceiling, `.slice(0, N)`, or truncation in ' +
          `\`src/server/**\` or \`worker/**\` is registered in ${BUDGET_PATHS_TEXT} and emits truncation telemetry ` +
          'or fails closed cleanly.',
        reviewer:
          'magic .slice(0, N), fixed limits, or silent array truncation in src/server/** or worker/** that is not ' +
          'a registered ceiling.',
        allowlist: `ceilings registered in ${BUDGET_PATHS_TEXT} with truncation telemetry (or a clean fail-closed).`,
      },
      {
        id: 'R4',
        severity: 'P0',
        title: 'Target-app heuristics',
        worker:
          'Zero target-app vocabulary in `src/server/**` or `worker/**`: no benchmark/target app names or ' +
          'app-specific enums, flags, routes, tables, or doc examples.',
        reviewer:
          'hardcoded benchmark/target app names or app-specific routes/tables inside src/server/** or worker/**.',
        allowlist: 'benchmarks/**, foundry/**, tests/**.',
      },
      {
        id: 'R5',
        severity: 'P0',
        title: 'Pipeline feature flags & dual paths',
        worker:
          'No pipeline feature flags or dual paths: no new default-OFF stage flag (`KOVO_V*`, `KOVO_ENABLE_*`) and ' +
          'no second implementation beside an existing path; extend the shared primitive and retire the old path. ' +
          `In ${RAW_FACTS_PATHS_TEXT} never add a duplicate helper beside an existing primitive or a new side-channel ` +
          `\`WeakMap\` that carries state across seams (exempt: ${RAW_FACTS_ALLOWLIST_TEXT}).`,
        reviewer:
          'new default-OFF pipeline/stage flags (KOVO_V*, KOVO_ENABLE_*, ...) or a second implementation added ' +
          'beside an existing path instead of replacing it. ' +
          `Also a diff touching ${RAW_FACTS_PATHS_TEXT} that adds a duplicate helper beside an existing primitive, or ` +
          'a new side-channel `WeakMap` that carries state across seams.',
        allowlist:
          'operational config (KOVO_DATA_DIR, timeouts, KOVO_OFFLINE, opt-out kill switches). Duplicate helpers and ' +
          `\`WeakMap\` side channels: ${RAW_FACTS_ALLOWLIST_TEXT}. ${NET_DELETION_SAFE_HARBOR_TEXT}`,
      },
      {
        id: 'R6',
        severity: 'P0',
        title: 'Silent fallbacks',
        worker:
          'Fail closed: no silent `catch {}`, `{}` tool-arg fallback, or unintended fallback; no `string | null` ' +
          'scope, oracle, or class that silently defaults to an access-control or permissive scope (use a closed ' +
          'discriminated union + `assertNever`); never compare or pair exchanges or grants across forks without ' +
          'checking `stateUniverse`. Every new or modified ' +
          '`scripts/**` CLI/harness needs >= 1 real-process test spawning the actual script end to end against a ' +
          'fast (< 5s) loopback boundary (127.0.0.1 server or PATH shim), never only stubbed or `--dry-run` tests. ' +
          `${CONTAINER_SHELL_REAL_DOCKER_TEXT} ${TWO_SIDED_TEST_TEXT}`,
        reviewer:
          'catch {} error erasure or silent {} tool-arg fallback. Also newly added: (a) a silent `string | null` ' +
          'default-scope fallback, where an unknown or null oracle, class, or scope defaults to an access-control or ' +
          'permissive scope instead of a closed discriminated union with `assertNever`; (b) a `StateUniverse`-blind ' +
          'cross-fork comparison that compares or pairs exchanges or grants across forks without checking ' +
          `\`stateUniverse\`. ${CONTAINER_SHELL_REAL_DOCKER_TEXT} ${TWO_SIDED_TEST_TEXT}`,
        allowlist:
          'explicit non-fatal telemetry in telemetry.ts; best-effort cleanup catches with a comment; a `null` arm ' +
          'that rejects, abstains, or stays an explicit unknown; pairs proven to share one `stateUniverse`.',
      },
      {
        id: 'R7',
        severity: 'P0',
        title: 'State / cache / budget leaks',
        worker:
          'Deterministic run-scoped disposal of per-run state (maps, sets, handles, timers): no unbounded per-run ' +
          'maps/buffers, no `messages[0]` mutation (KV prefix drift), no missing `canaryRunId` or cleanup.',
        reviewer:
          'mutating messages[0] (KV prefix drift), unbounded per-run maps/buffers, missing canaryRunId or cleanup ' +
          '(P0 for leaks that grow per run, else P1).',
        allowlist: 'none.',
      },
      {
        id: 'R8',
        severity: 'P0',
        p0Scope: OVER_VETO_SCOPE_DIRS,
        title: 'Tier-2/3 & boundary precision/recall parity; layer creep',
        worker:
          `Precision/recall parity: in ${OVER_VETO_PATHS_TEXT} every added or widened refusal, veto, exclusion, dedup ` +
          'key, cap, or truncation ships BOTH a clean-twin FP/decoy guard AND a TP-twin test for realistic adjacent ' +
          'cases, and never silently drops alternate witnesses, cross-actor board posts, or non-vetoing refusals. ' +
          'Advisory everywhere: no layer or god-file creep: no leaky cross-layer imports or duplicated tool/contract ' +
          'tables; no non-kernel switch, set, or map that re-lists kernel reject codes (use the exhaustive registry ' +
          `\`${REJECT_CODE_REGISTRY_PATH}\`); modified ` +
          'files stay <= 800 effective lines and added lines stay <= 140 chars.',
        reviewer:
          `a diff touching ${OVER_VETO_PATHS_TEXT} that adds or widens a refusal, veto, exclusion, dedup key, cap, or ` +
          'truncation MUST ship BOTH a clean-twin FP/decoy guard AND a TP-twin test for realistic adjacent cases ' +
          '(nested sub-resource routes, non-authz classes, multi-witness alternates, `204`/`303` writes, large cookie ' +
          'jars or storage); read the changed tests/** files in the diff stat to verify. Silently dropping an ' +
          'alternate witness, a cross-actor board post, or a non-vetoing refusal is P0. A missing guard or twin is P0 ' +
          'when you name the adjacent case that now drops or falsely passes, else P1. Cite the production file:line of ' +
          'the veto, never the test file: the host downgrades R8 outside these paths to P1. ' +
          'P1 only, never blocks: leaky cross-layer imports (e.g. engine/ running raw SQL), duplicated tool/contract ' +
          'tables, duplicated non-kernel reject-code tables (an ad-hoc local switch, set, or map over kernel reject ' +
          `codes instead of the canonical exhaustive registry \`${REJECT_CODE_REGISTRY_PATH}\`), new god-functions.`,
        allowlist:
          'a pure move or rename of an existing veto that does not widen it; registering a code in its per-oracle ' +
          '`src/server/verify/leads/reject-codes/*.ts` module, which that registry merges.',
      },
    ] satisfies ReadonlyArray<Omit<SeamRule, 'p0Scope'> & Partial<Pick<SeamRule, 'p0Scope'>>>
  ).map((r): SeamRule => Object.freeze({ p0Scope: 'all', ...r })),
)

export const SEAM_RULE_IDS: readonly string[] = Object.freeze(SEAM_RULES_CONTRACT.map(r => r.id))
/** Host-enforced severity: a P0 claim on a path-scoped rule outside its `p0Scope` is a P1 advisory. */
export function seamFindingSeverity(
  ruleId: string,
  file: string,
  claimed: 'P0' | 'P1',
): 'P0' | 'P1' {
  const scope = SEAM_RULES_CONTRACT.find(r => r.id === ruleId)?.p0Scope ?? 'all'
  if (scope === 'all') return claimed
  const path = posix.normalize(file)
  return scope.some(dir => path.startsWith(dir)) ? claimed : 'P1'
}

/** Production modules whose regressions eject clean members, refuse recovered flakes, or tear the train ledgers. */
export const TRAIN_PRODUCTION_RE =
  /^scripts\/lib\/(?:merge-train|pre-enqueue|merge-batch)-[^/]+\.(?:m?[jt]s|sh)$/

/**
 * Async post-merge review clause (rendered by scripts/opus-diff-review.mjs only when a train path is in the diff).
 * The merge train never blocks on this review.
 */
export const TRAIN_ADVERSARIAL_RULE_TEXT = `Merge-train counterexample-falsification scope (P0 when proven, report as ruleId "R6"):
  this diff changes scripts/lib/merge-train-*, scripts/lib/pre-enqueue-* or scripts/lib/merge-batch-* production
  code. These helper modules are NOT covered by the R6 helper-only allowlist: they drive the live merge train. Trace
  every changed branch for counterexamples and prove or falsify each of these failure modes:
  (a) wrongly-ejected: a clean member is ejected/blamed for a sibling's or infra fault (flake, timeout, lock loss);
  (b) wrongly-refused: a recovered flake or retried member stays permanently refused/held after its cause cleared;
  (c) torn state: an append-only ledger/queue/receipt row is half-written, rewritten in place, or read without
      tolerating a torn trailing row, or a crash between two writes leaves contradictory train state;
  (d) emergency lane: an emergency/critical claim is blocked, queued behind normal members, or silently downgraded.
  Also require that the diff's tests/** changes include a negative-path test (wrong ejection/refusal/hold, torn row,
  or emergency lane) for the changed behavior.`

/**
 * What a user installs and runs: a package's code, shipped assets (a lockfile there picks what npm installs) and
 * manifest, and the install scripts.
 */
export const SHIPPED_CLI_RE =
  /^(?:packages\/[^/]+\/(?:(?:src|bin|assets)\/|package\.json$)|install\/[^/]+\.(?:sh|ps1)$)/

/** Rendered by scripts/opus-diff-review.mjs only when a shipped CLI path is in the diff. */
export const SHIPPED_CLI_RULE_TEXT = `Shipped-CLI scope (P0 when proven, report as ruleId "R6"):
  packages/** and install/** run on a user's own machine, outside our sandbox, often with their Docker or root access.
  Trace every changed command and path, and prove or falsify each of these failure modes:
  (a) data loss: it deletes, overwrites, stops or resets a container, image, volume, network, file, directory, service
      or setting that Kovo did not create, or that the code cannot prove Kovo created;
  (b) weaker isolation: a sandbox, seccomp, capability, mount, port or egress limit is loosened, or a privileged command
      takes a value that is not checked;
  (c) false success: an interrupted, failed or repeated install, update or uninstall is reported as done, or leaves a
      state the next run cannot repair.
  R1 for these files: a live caller in packages/**, install/**, src/, worker/ or scripts/ is a production caller.`

/** Greedy word wrap of `text` behind `prefix`; continuation lines get `indent`. */
export function wrapContractLine(
  prefix: string,
  text: string,
  { width = SEAM_RULE_WRAP_COLUMNS, indent = '  ' }: WrapOptions = {},
): string[] {
  const out: string[] = []
  let line = prefix
  let empty = true
  for (const word of String(text).split(/\s+/).filter(Boolean)) {
    if (!empty && line.length + 1 + word.length > width) {
      out.push(line)
      line = `${indent}${word}`
    } else {
      line += `${empty ? '' : ' '}${word}`
    }
    empty = false
  }
  out.push(line)
  return out
}

/** Rules for `ids` (default: all), in canonical order; an unknown ID throws (no silent drop). */
export function selectSeamRules(ids: Iterable<string> = SEAM_RULE_IDS): SeamRule[] {
  const want = new Set(ids)
  for (const id of want)
    if (!SEAM_RULE_IDS.includes(id)) throw new Error(`unknown seam rule id ${JSON.stringify(id)}`)
  return SEAM_RULES_CONTRACT.filter(r => want.has(r.id))
}

/** Worker-preamble bullet lines (`- R1 ...`), wrapped with a two-space continuation. */
export function renderSeamWorkerRules(ids: Iterable<string> = SEAM_RULE_IDS): string[] {
  return selectSeamRules(ids).flatMap(r => wrapContractLine(`- ${r.id} `, r.worker))
}

/**
 * Reviewer-format rule block (`R1 (P0) Title: body Allowlist: ...`, three-space continuation) — the exact
 * wording the Opus seam gate applies; repair briefs cite only the finding's rules via `ids`.
 */
export function renderSeamReviewerRules({
  ids = SEAM_RULE_IDS,
}: { ids?: Iterable<string> } = {}): string {
  return selectSeamRules(ids)
    .flatMap(r =>
      wrapContractLine(
        `${r.id} (${r.severity}) ${r.title}: `,
        `${r.reviewer} Allowlist: ${r.allowlist}`,
        { indent: '   ' },
      ),
    )
    .join('\n')
}

/** Cited rule IDs among `findings` (`{ ruleId }`), canonical order, unknown IDs ignored. */
export function citedSeamRuleIds(findings: unknown): string[] {
  const list: readonly unknown[] = Array.isArray(findings) ? findings : []
  const cited = new Set(
    list.map(f => (f && typeof f === 'object' && 'ruleId' in f ? f.ruleId : undefined)),
  )
  return SEAM_RULE_IDS.filter(id => cited.has(id))
}
