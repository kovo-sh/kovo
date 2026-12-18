/**
 * Auto-quarantine of FLAKY pure-tooling test cases in tests/QUARANTINE.json (AUTO-QUARANTINE: b, operator-approved).
 *
 *   planAutoQuarantine()   pure: prunes expired auto entries, then adds one per-case entry per qualifying hit
 *                          (`expires` = the calendar day of `autoQuarantine.expiresAt` = +48h, ledger ref). A hit
 *                          qualifies ONLY when its suite is pure tooling (test-execution-tiers.mts
 *                          `isPureToolingTest`: zero product / kernel / safety-gate / opaque reach) AND it failed >= 2
 *                          times within the last 24h on >= 2 distinct base SHAs, while the manifest stays within
 *                          `maxQuarantinedCases` (<= TOOLING_QUARANTINE_MAX_CASES). A merge-batch FLAKY re-run verdict
 *                          (`AutoQuarantineHit`: one base) never qualifies on its own; kernel and product suites never do.
 *                          SYSTEMATIC-HATCHET: c (operator-approved): a `second-strike` candidate (flakyCandidates: a
 *                          case with >= 1 prior `flaky_quarantined` ledger row that qualifies AGAIN on failures dated
 *                          after its latest quarantine) is never re-quarantined: it becomes a `hatchet_delete` action
 *                          (scripts/test-hatchet.mts cuts the case), under the same kernel / pure-tooling preconditions.
 *   commitAutoQuarantine() git plumbing (temp index, no worktree): one commit on top of the landing tip that only
 *                          rewrites tests/QUARANTINE.json.
 *
 * The gate validator (scripts/test-tiers.ts checkQuarantineManifest) re-derives the same rules for EVERY entry, manual
 * or auto (toolingQuarantineErrors): pure tooling only, total cases <= the cap, expired auto entries fail the gate.
 * The TTL and caps live here so test-tiers.ts (which sits in every kernel pre-enqueue closure) keeps a graph-free
 * static closure: the import-graph classifier is loaded at call time, only for a non-empty manifest. Quarantined
 * cases still execute on every run (run-fast-tests.sh reports them as `quarantinedFail`), and any entry at all blocks
 * a release (scripts/check-release-quarantine.mts).
 */
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { createRequire } from 'node:module'
import { join } from 'node:path'
import { resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import type { FlakyRow, FlakyTestRow } from './flaky-test-ledger.mts'

const HOUR_MS = 60 * 60 * 1000
/** AUTO-QUARANTINE: b auto-quarantine lifetime (operator decision: +48h max, then the entry fails the gate). */
export const AUTO_QUARANTINE_TTL_MS = 48 * HOUR_MS // kovo-cap: physical:OPERATOR_FLAKY_QUARANTINE_TTL_48H
/** AUTO-QUARANTINE: b ceiling on quarantined cases, manual + auto (operator decision; pure tooling suites only). */
export const TOOLING_QUARANTINE_MAX_CASES = 10 // kovo-cap: physical:OPERATOR_TOOLING_QUARANTINE_MAX_10
/** Evidence window: the qualifying failures all fall within the last 24h (operator decision). */
export const FLAKY_EVIDENCE_WINDOW_MS = 24 * HOUR_MS // kovo-cap: physical:OPERATOR_FLAKY_EVIDENCE_WINDOW_24H
const MIN_FAILURES = 2
const MIN_DISTINCT_BASES = 2

/** `autoQuarantine` block of an auto (flaky) QUARANTINE.json entry (validated by scripts/test-tiers.ts). */
export interface AutoQuarantineMeta {
  readonly kind: 'flaky'
  readonly quarantinedAt: string
  readonly expiresAt: string
  readonly ledgerRef: string
}

export const QUARANTINE_REL = 'tests/QUARANTINE.json'
export interface QuarantineEntry {
  readonly file: string
  readonly testName: string
  readonly ownerStream: string
  readonly reason: string
  readonly expires: string
  readonly autoQuarantine?: AutoQuarantineMeta
  readonly [k: string]: unknown
}
export interface QuarantineDoc {
  readonly version: number
  readonly maxQuarantinedCases: number
  readonly entries: readonly QuarantineEntry[]
  readonly [k: string]: unknown
}
/** An entry the planner adds: always carries its auto-quarantine lifetime. */
export type AutoQuarantineEntry = QuarantineEntry & { readonly autoQuarantine: AutoQuarantineMeta }
/** merge-batch FLAKY re-run verdict on ONE base sha: never enough evidence to quarantine on its own. */
export interface AutoQuarantineHit {
  readonly test: string
  readonly cases: readonly string[]
  readonly baseSha: string
  readonly fails: number
  readonly runs: number
  readonly ownerStream: string
  readonly ledgerRef: string
}
/** One ledgered failure of a test (flaky-tests.jsonl `flaky_test` row): its base sha and ISO time. */
export interface FlakyFailure {
  readonly baseSha: string
  readonly at: string
}
/** Cross-branch evidence for one test (scripts/auto-quarantine-tooling-tests.mts): every ledgered failure. */
export interface CrossBranchFlakyHit {
  readonly kind: 'cross-branch'
  readonly test: string
  readonly cases: readonly string[]
  readonly ownerStream: string
  readonly ledgerRef: string
  readonly failures: readonly FlakyFailure[]
}
/**
 * SYSTEMATIC-HATCHET: c evidence for ONE case quarantined before: `failures` are only the ledgered failures naming the
 * case dated after its latest `flaky_quarantined` row (`priorQuarantines` >= 1). Never quarantined again.
 */
export interface SecondStrikeFlakyHit {
  readonly kind: 'second-strike'
  readonly test: string
  readonly cases: readonly [string]
  readonly priorQuarantines: number
  readonly ownerStream: string
  readonly ledgerRef: string
  readonly failures: readonly FlakyFailure[]
}
export type QuarantineCandidate = AutoQuarantineHit | CrossBranchFlakyHit | SecondStrikeFlakyHit
/** Cut `cases` of `file` with `scripts/test-hatchet.mts delete` (SYSTEMATIC-HATCHET: c second strike). */
export interface HatchetDeleteAction {
  readonly action: 'hatchet_delete'
  readonly file: string
  readonly cases: readonly string[]
  readonly ledgerRefs: readonly string[]
}
export type QuarantineSkipReason =
  | 'kernel-exempt'
  | 'single-base-evidence'
  | 'not-pure-tooling'
  | 'insufficient-evidence'
  | 'no-case-named'
  | 'already-quarantined'
  | 'cap-full'
export interface AutoQuarantinePlan {
  readonly doc: QuarantineDoc
  readonly added: AutoQuarantineEntry[]
  readonly skipped: { test: string; reason: QuarantineSkipReason }[]
  /** Auto entries dropped because their 48h lifetime ran out (deterministic, before any add). */
  readonly pruned: QuarantineEntry[]
  /** Second-strike cuts, one per test file (never a quarantine entry, never a de-flake dispatch). */
  readonly hatchet: HatchetDeleteAction[]
}

/** True when `e` is an auto entry still inside its lifetime at `nowMs` (malformed timestamps are not live). */
function isLiveAutoEntry(e: QuarantineEntry, nowMs: number): boolean {
  const at = Date.parse(String(e.autoQuarantine?.quarantinedAt))
  const exp = Date.parse(String(e.autoQuarantine?.expiresAt))
  return exp > nowMs && exp > at && exp - at <= AUTO_QUARANTINE_TTL_MS
}

/** >= 2 failures within the last 24h on >= 2 distinct base SHAs (failures dated after `nowMs` never count). */
function crossBranchEvidence(
  failures: readonly FlakyFailure[],
  nowMs: number,
): FlakyFailure[] | null {
  const recent = failures.filter(f => {
    const at = Date.parse(f.at)
    return (
      Number.isFinite(at) &&
      at <= nowMs &&
      nowMs - at <= FLAKY_EVIDENCE_WINDOW_MS &&
      f.baseSha.trim()
    )
  })
  const bases = new Set(recent.map(f => f.baseSha))
  return recent.length >= MIN_FAILURES && bases.size >= MIN_DISTINCT_BASES ? recent : null
}

type PlanCtx = { readonly nowMs: number; readonly isKernelTest: (file: string) => boolean }
type ToolingPlanCtx = PlanCtx & { readonly isPureToolingTest: (file: string) => boolean }

/** merge-batch single-base hits: planned (and refused: `single-base-evidence`) without the graph classifier. */
export function planAutoQuarantine(
  doc: QuarantineDoc,
  hits: readonly AutoQuarantineHit[],
  ctx: PlanCtx,
): AutoQuarantinePlan
/** Cross-branch candidates need the pure-tooling classifier. */
export function planAutoQuarantine(
  doc: QuarantineDoc,
  hits: readonly QuarantineCandidate[],
  ctx: ToolingPlanCtx,
): AutoQuarantinePlan
export function planAutoQuarantine(
  doc: QuarantineDoc,
  hits: readonly QuarantineCandidate[],
  ctx: PlanCtx | ToolingPlanCtx,
): AutoQuarantinePlan {
  const pruned = doc.entries.filter(
    e => e.autoQuarantine !== undefined && !isLiveAutoEntry(e, ctx.nowMs),
  )
  const entries = doc.entries.filter(e => !pruned.includes(e))
  const added: AutoQuarantineEntry[] = []
  const skipped: AutoQuarantinePlan['skipped'] = []
  const cap = Math.min(doc.maxQuarantinedCases, TOOLING_QUARANTINE_MAX_CASES)
  const has = (file: string, testName: string) =>
    entries.some(e => e.file === file && e.testName === testName)
  const quarantinedAt = new Date(ctx.nowMs).toISOString()
  const expiresAt = new Date(ctx.nowMs + AUTO_QUARANTINE_TTL_MS).toISOString()
  const cuts = new Map<string, { cases: string[]; ledgerRefs: string[] }>()
  for (const h of hits) {
    const skip = (reason: QuarantineSkipReason) => skipped.push({ test: h.test, reason })
    if (ctx.isKernelTest(h.test)) {
      skip('kernel-exempt')
      continue
    }
    if (!('kind' in h)) {
      skip('single-base-evidence')
      continue
    }
    if (!('isPureToolingTest' in ctx) || !ctx.isPureToolingTest(h.test)) {
      skip('not-pure-tooling')
      continue
    }
    const evidence = crossBranchEvidence(h.failures, ctx.nowMs)
    if (!evidence) {
      skip('insufficient-evidence')
      continue
    }
    if (!h.cases.length) {
      skip('no-case-named')
      continue
    }
    const fresh = h.cases.filter(c => !has(h.test, c))
    if (!fresh.length) {
      skip('already-quarantined')
      continue
    }
    if (h.kind === 'second-strike') {
      const cut = cuts.get(h.test) ?? { cases: [], ledgerRefs: [] }
      cuts.set(h.test, {
        cases: [...cut.cases, ...fresh],
        ledgerRefs: [...cut.ledgerRefs, h.ledgerRef],
      })
      continue
    }
    if (entries.length + fresh.length > cap) {
      skip('cap-full')
      continue
    }
    const shas = [...new Set(evidence.map(f => f.baseSha.slice(0, 12)))].join(',')
    for (const testName of fresh) {
      const e: AutoQuarantineEntry = {
        file: h.test,
        testName,
        ownerStream: h.ownerStream,
        reason: `auto-quarantine: pure-tooling FLAKY ${evidence.length} failures on base SHAs ${shas} within 24h`,
        expires: expiresAt.slice(0, 10),
        autoQuarantine: { kind: 'flaky', quarantinedAt, expiresAt, ledgerRef: h.ledgerRef },
      }
      entries.push(e)
      added.push(e)
    }
  }
  const hatchet = [...cuts].map(([file, c]): HatchetDeleteAction => ({
    action: 'hatchet_delete',
    file,
    ...c,
  }))
  return { doc: { ...doc, entries }, added, skipped, pruned, hatchet }
}

/**
 * The candidates in flaky-ledger `rows` at `nowMs`: per test with a `flaky_test` failure in the evidence window, one
 * `cross-branch` candidate (first strike) over its never-quarantined cases plus one `second-strike` candidate per case
 * with >= 1 prior `flaky_quarantined` row. A case a `flaky_hatcheted` row already cut is never a candidate again.
 */
export function flakyCandidates(
  rows: readonly FlakyRow[],
  ctx: {
    readonly nowMs: number
    readonly ownerStream: (test: string) => string
    readonly ledgerRef: (row: FlakyTestRow) => string
  },
): Exclude<QuarantineCandidate, AutoQuarantineHit>[] {
  const byTest = new Map<string, FlakyTestRow[]>()
  const quarantinedAt = new Map<string, number[]>()
  const cut = new Set<string>()
  const key = (test: string, c: string) => `${test}\0${c}`
  for (const r of rows) {
    if (r.kind === 'flaky_test') byTest.set(r.test, [...(byTest.get(r.test) ?? []), r])
    if (r.kind === 'flaky_quarantined')
      for (const c of r.cases)
        quarantinedAt.set(key(r.test, c), [
          ...(quarantinedAt.get(key(r.test, c)) ?? []),
          Date.parse(r.ts),
        ])
    if (r.kind === 'flaky_hatcheted') for (const c of r.cases) cut.add(key(r.test, c))
  }
  const failure = (r: FlakyTestRow): FlakyFailure => ({ baseSha: r.baseSha, at: r.ts })
  const out: Exclude<QuarantineCandidate, AutoQuarantineHit>[] = []
  for (const [test, testRows] of [...byTest].sort(([a], [b]) => a.localeCompare(b))) {
    const live = testRows.filter(r => {
      const at = Date.parse(r.ts)
      return at <= ctx.nowMs && ctx.nowMs - at <= FLAKY_EVIDENCE_WINDOW_MS
    })
    if (!live.length) continue
    const cases = [...new Set(live.flatMap(r => r.cases))]
      .sort()
      .filter(c => !cut.has(key(test, c)))
    if (live.some(r => r.cases.length) && !cases.length) continue // every named case is already cut
    const meta = {
      test,
      ownerStream: ctx.ownerStream(test),
      ledgerRef: ctx.ledgerRef(live[live.length - 1]),
    }
    const firstStrike = cases.filter(c => !quarantinedAt.has(key(test, c)))
    if (firstStrike.length || !cases.length)
      out.push({
        kind: 'cross-branch',
        ...meta,
        cases: firstStrike,
        failures: testRows.map(failure),
      })
    for (const c of cases.filter(x => quarantinedAt.has(key(test, x)))) {
      const prior = quarantinedAt.get(key(test, c))!
      const since = Math.max(...prior)
      const after = testRows.filter(r => r.cases.includes(c) && Date.parse(r.ts) > since)
      out.push({
        kind: 'second-strike',
        ...meta,
        cases: [c],
        priorQuarantines: prior.length,
        ledgerRef: after.length ? ctx.ledgerRef(after[after.length - 1]) : meta.ledgerRef,
        failures: after.map(failure),
      })
    }
  }
  return out
}

/**
 * The gate's AUTO-QUARANTINE: b rules over a manifest (test-tiers.ts checkQuarantineManifest): caps within policy
 * (cases <= TOOLING_QUARANTINE_MAX_CASES, kernel verdict cap 0), total entries (manual + auto) within the cap, and
 * every entry's file a pure tooling suite.
 */
export function toolingQuarantineErrors(
  entries: readonly unknown[],
  ctx: {
    readonly label: string
    readonly maxCases: number | null
    readonly maxKernelVerdictCases: number | null
    readonly isPureToolingTest: (file: string) => boolean
  },
): string[] {
  const { label, maxCases } = ctx
  const errs: string[] = []
  if (maxCases !== null && maxCases > TOOLING_QUARANTINE_MAX_CASES)
    errs.push(
      `${label}: maxQuarantinedCases=${maxCases} exceeds the pure-tooling ceiling ${TOOLING_QUARANTINE_MAX_CASES}`,
    )
  if (ctx.maxKernelVerdictCases !== null && ctx.maxKernelVerdictCases !== 0)
    errs.push(
      `${label}: maxKernelVerdictQuarantinedCases must be 0 (kernel tests are never quarantined)`,
    )
  if (maxCases !== null && entries.length > maxCases) {
    errs.push(
      `${label}: quarantine cap exceeded (${entries.length} entries > maxQuarantinedCases=${maxCases}); ` +
        'fix or remove existing quarantined tests instead of growing the cap',
    )
  }
  for (const e of entries) {
    const r = (e ?? {}) as { file?: unknown; testName?: unknown }
    if (typeof r.file !== 'string' || !r.file.trim() || ctx.isPureToolingTest(r.file.trim()))
      continue
    errs.push(
      `${label}: ${r.file} :: ${String(r.testName)} is not a pure tooling test (it reaches product, kernel, ` +
        'safety-gate or opaque code); only pure tooling suites may be quarantined (AUTO-QUARANTINE: b)',
    )
  }
  return errs
}

/**
 * The pure-tooling classifier over tree `root`, loaded at its first call (call-site load: test-execution-tiers.mts
 * pulls the import-graph selector, kept out of test-tiers.ts's static closure). One graph session per classifier.
 */
export function pureToolingClassifier(root: string): (file: string) => boolean {
  let classify: ((file: string) => boolean) | undefined
  return file => {
    if (!classify) {
      const load = createRequire(import.meta.url)
      const tiers = load(
        './test-execution-tiers.mts',
      ) as typeof import('./test-execution-tiers.mts')
      const graphs = (
        load('./test-impact.ts') as typeof import('./test-impact.ts')
      ).importGraphSession()
      classify = f => tiers.isPureToolingTest(f, { root, graphs })
    }
    return classify(file)
  }
}

const git = (repo: string, args: string[], env: NodeJS.ProcessEnv, input?: string) => {
  const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env, input, maxBuffer: 16 << 20 })
  if (r.status !== 0)
    throw new Error(`git ${args[0]} failed (rc=${r.status}): ${(r.stderr || '').trim()}`)
  return r.stdout.trim()
}

export function readQuarantineAt(repo: string, sha: string): QuarantineDoc {
  return JSON.parse(git(repo, ['show', `${sha}:${QUARANTINE_REL}`], process.env)) as QuarantineDoc
}

/** One commit on `parent` whose only change is tests/QUARANTINE.json = `doc`. Returns the new commit sha. */
export function commitAutoQuarantine(
  repo: string,
  parent: string,
  doc: QuarantineDoc,
  message: string,
  identityEnv: NodeJS.ProcessEnv,
): string {
  const dir = mkdtempSync(join(resolveKovoTmpDir(), 'kovo-auto-quarantine-'))
  try {
    const env = { ...process.env, ...identityEnv, GIT_INDEX_FILE: join(dir, 'index') }
    git(repo, ['read-tree', parent], env)
    const blob = git(
      repo,
      ['hash-object', '-w', '--stdin'],
      env,
      `${JSON.stringify(doc, null, 2)}\n`,
    )
    git(repo, ['update-index', '--add', '--cacheinfo', `100644,${blob},${QUARANTINE_REL}`], env)
    const tree = git(repo, ['write-tree'], env)
    return git(repo, ['commit-tree', tree, '-p', parent, '-m', message], env)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}
