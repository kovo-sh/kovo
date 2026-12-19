/**
 * Conditional fast-test execution tiers (Test-Suite 10x W3C), applied by `scripts/run-fast-tests.sh` to its
 * selection (after `--shard` packing, so every shard host still partitions the identical full inventory).
 *
 * Every fast suite belongs to exactly one tier, derived from what the suite exercises (never a hand-kept list):
 *   - `ops-scripts`:   every non-test file the suite (plus its `tests/**` helpers) imports, spawns or reads is under
 *                      `scripts/**`: ops / dispatch / merge-train / fleet tooling, never product code.
 *   - `bench-harness`: the suite drives `scripts/**` harness code AND product modules (`src/**`, `worker/**`) and
 *                      nothing else (arena / bench / replay harnesses importing product modules).
 *   - `product-fast`:  everything else, plus every pinned suite (`isProductFastPinnedTestFile`: sim, kernel-prop,
 *                      chaos, kernel-parity-pin, kernel/critical, `@kernel` / `@fixes`, safety-core names) and every
 *                      suite touching a kernel file or a Golden-Architecture / R3-05 gate script.
 *
 * `product-fast` always runs. The two conditional tiers run in full on every sweep (`KOVO_GATE_FULL=1`,
 * `KOVO_GATE_FORCE_FULL=1`, `--update-timings-seed`, an empty or unreadable diff) and on any diff touching
 * `scripts/**` or `.github/**`. On any other diff a conditional suite runs exactly when the authoritative
 * graph selector (`computeImpactedTests`, closure-lane options) selects it: its closure reaches a changed file, it
 * is opaque, or it is a repo guard / always-on suite. A FULL selector verdict (config, machinery, unroutable
 * change, graph error) runs every tier. Nothing here edits `EXCLUDE_SPECS`: orphan and accounting checks are
 * unchanged, a tier-skipped suite is reported per run, and the post-merge full sweep still runs every tier.
 */
import { existsSync, readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  isProductFastPinnedTestFile,
  normalizeTestRelPath,
  readTestFileTags,
} from '../test-tiers.ts'
import {
  changedFilesSince,
  computeImpactedTests,
  importGraphSession,
  listFastTests,
  type ImportGraphSession,
} from './test-impact.ts'

export type ConditionalTier = 'ops-scripts' | 'bench-harness'

/** Why a suite stays in `product-fast` (reported for every candidate the conditional tiers do not claim). */
type ProductFastReason =
  | 'pinned'
  | 'safety-gate-subject'
  | 'no-scripts-subject'
  | 'product-or-data-subject'

type TierMembership =
  | { readonly tier: 'product-fast'; readonly why: ProductFastReason }
  | { readonly tier: ConditionalTier }

/** The diff a run is judged against: a readable `base...HEAD` + working-tree diff, or a whole-tree sweep. */
export type ChangeSet =
  | { readonly kind: 'diff'; readonly base: string; readonly files: readonly string[] }
  | { readonly kind: 'sweep'; readonly reason: string }

export type TierPlan =
  | { readonly kind: 'all-tiers'; readonly reason: string }
  | {
      readonly kind: 'graph-triggered'
      readonly reason: string
      /** Every conditional-tier member among the candidates. */
      readonly members: ReadonlyMap<string, ConditionalTier>
      /** Members the graph selector did not select for this diff: not run by this invocation. */
      readonly skipped: ReadonlyMap<string, ConditionalTier>
    }

type ProcEnv = Readonly<Record<string, string | undefined>>

/** A diff path under these roots runs both conditional tiers in full. */
const TIER_TRIGGER_RE = /^(?:scripts|\.github)\//
const KERNEL_DIR_RE = /^src\/server\/(?:kernel|proof-kernel)\//
const KERNEL_MANIFEST = 'scripts/kernel-manifest.json'
/** Policy docs naming the Golden-Architecture and R3-05 gate scripts; a suite exercising one stays product-fast. */
const SAFETY_GATE_DOCS = ['AGENTS.md', '.agents/rules/r3-05-kernel-review.md'] as const
const DOC_SCRIPT_PATH_RE = /\bscripts\/[\w./-]+\.(?:ts|mts|mjs|js|sh|json)\b/g
const REPO_ROOT = resolve(fileURLToPath(new URL('../..', import.meta.url)))
const PRODUCT_DIR_RE = /^(?:src|worker)\//

/** Reads the run's diff; an unreadable diff (no base ref, not a git checkout) is a sweep, never an empty diff. */
export function readChangeSet(root: string, base: string, env: ProcEnv): ChangeSet {
  if (env.KOVO_GATE_FULL === '1' || env.KOVO_GATE_FORCE_FULL === '1')
    return { kind: 'sweep', reason: 'forced full sweep (KOVO_GATE_FULL / KOVO_GATE_FORCE_FULL)' }
  if (env.FAST_TEST_UPDATE_TIMINGS_SEED === '1')
    return { kind: 'sweep', reason: '--update-timings-seed needs every suite timed' }
  let files: string[]
  try {
    files = changedFilesSince(root, base)
  } catch (err) {
    return {
      kind: 'sweep',
      reason: `diff vs ${base} unreadable (${err instanceof Error ? err.message.split('\n')[0] : err})`,
    }
  }
  if (files.length === 0) return { kind: 'sweep', reason: `empty diff vs ${base} (tree sweep)` }
  return { kind: 'diff', base, files }
}

/** Policy facts: gate scripts named by the Golden-Architecture / R3-05 docs and the kernel manifest; null = absent. */
function readSafetyGateFiles(root: string): ReadonlySet<string> | null {
  const out = new Set<string>([KERNEL_MANIFEST])
  for (const doc of SAFETY_GATE_DOCS) {
    const abs = resolve(root, doc)
    if (!existsSync(abs)) return null
    for (const m of readFileSync(abs, 'utf8').matchAll(DOC_SCRIPT_PATH_RE)) out.add(m[0])
  }
  const manifestAbs = resolve(root, KERNEL_MANIFEST)
  if (!existsSync(manifestAbs)) return null
  const manifest = JSON.parse(readFileSync(manifestAbs, 'utf8')) as { files?: unknown }
  if (!Array.isArray(manifest.files)) return null
  for (const f of manifest.files) if (typeof f === 'string') out.add(f.trim())
  return out
}

function classify(
  subjects: readonly string[],
  pinned: boolean,
  safetyGateFiles: ReadonlySet<string>,
): TierMembership {
  if (pinned) return { tier: 'product-fast', why: 'pinned' }
  if (subjects.some(f => safetyGateFiles.has(f) || KERNEL_DIR_RE.test(f)))
    return { tier: 'product-fast', why: 'safety-gate-subject' }
  const rest = subjects.filter(f => !f.startsWith('scripts/'))
  if (rest.length === subjects.length) return { tier: 'product-fast', why: 'no-scripts-subject' }
  if (rest.length === 0) return { tier: 'ops-scripts' }
  if (rest.every(f => f.startsWith('src/') || f.startsWith('worker/')))
    return { tier: 'bench-harness' }
  return { tier: 'product-fast', why: 'product-or-data-subject' }
}

/** Non-test files a suite exercises: its forward edges, followed through `tests/**` helpers (never beyond). */
function subjectsOf(
  test: string,
  forward: ReadonlyMap<string, ReadonlyMap<string, unknown>>,
): string[] {
  const seen = new Set([test])
  const subjects = new Set<string>()
  const stack = [test]
  while (stack.length > 0) {
    for (const to of (forward.get(stack.pop()!) ?? new Map()).keys()) {
      if (seen.has(to)) continue
      seen.add(to)
      if (to.startsWith('tests/')) stack.push(to)
      else subjects.add(to)
    }
  }
  return [...subjects].sort()
}

/**
 * Plans which `candidates` (the runner's backend selection) this run executes. Fail-closed: every uncertainty
 * (sweep, missing policy facts, FULL selector verdict, a candidate outside the selector's universe) runs it.
 */
export function planExecutionTiers(input: {
  readonly root: string
  readonly candidates: readonly string[]
  readonly change: ChangeSet
  readonly env: ProcEnv
}): TierPlan {
  const { root, candidates, change } = input
  if (change.kind === 'sweep') return { kind: 'all-tiers', reason: change.reason }
  const trigger = change.files.find(f => TIER_TRIGGER_RE.test(f))
  if (trigger)
    return { kind: 'all-tiers', reason: `diff touches scripts/** or .github/** (${trigger})` }
  const safetyGateFiles = readSafetyGateFiles(root)
  if (!safetyGateFiles)
    return { kind: 'all-tiers', reason: 'tier policy facts unavailable (docs or kernel manifest)' }
  const graphs = importGraphSession()
  const impact = computeImpactedTests(root, change.files, {
    kernelScope: 'pre-enqueue-closure',
    graphs,
    env: input.env,
    changeBase: { kind: 'git', ref: change.base },
  })
  if (impact.mode === 'full')
    return { kind: 'all-tiers', reason: `graph selector FULL: ${impact.reason}` }
  const universe = new Set(listFastTests(root).universe)
  const forward = graphs.forwardFrom(
    root,
    [...universe],
    false,
    new Set(),
    graphs.guards(root).edges,
  )
  const selected = new Set(impact.selectedTests)
  const members = new Map<string, ConditionalTier>()
  const skipped = new Map<string, ConditionalTier>()
  for (const test of candidates) {
    if (!universe.has(test)) continue
    const pinned = isProductFastPinnedTestFile(test, readTestFileTags(test, root))
    const membership = classify(subjectsOf(test, forward), pinned, safetyGateFiles)
    if (membership.tier === 'product-fast') continue
    members.set(test, membership.tier)
    if (!selected.has(test)) skipped.set(test, membership.tier)
  }
  return {
    kind: 'graph-triggered',
    reason: `${change.files.length} changed file(s) vs ${change.base}, none under scripts/** or .github/**`,
    members,
    skipped,
  }
}

/** One-line run banner (stderr) naming the plan, per-tier member / skip counts and the reason. */
export function formatTierPlan(plan: TierPlan): string {
  if (plan.kind === 'all-tiers') return `execution-tiers: all tiers run (${plan.reason})`
  const count = (m: ReadonlyMap<string, ConditionalTier>, tier: ConditionalTier): number =>
    [...m.values()].filter(t => t === tier).length
  const tiers = (['ops-scripts', 'bench-harness'] as const)
    .map(t => `${t} ${count(plan.skipped, t)}/${count(plan.members, t)} skipped`)
    .join(', ')
  return `execution-tiers: product-fast + graph-triggered tiers (${tiers}; ${plan.reason})`
}

/**
 * AUTO-QUARANTINE: b classifier (the only suites tests/QUARANTINE.json may hold): true ONLY when the suite is not
 * product-fast pinned, the ops-scripts tier claims it (>= 1 resolved subject, every non-test subject under
 * `scripts/**`), and its WHOLE transitive closure (imports, spawns, reads, repo-guard edges) reaches no kernel /
 * safety-gate file, no `src/**` or `worker/**` file and no opaque (unresolvable dynamic) import, nor walks an
 * unresolved repo directory. Fail-closed: a missing file, absent policy facts or any unknown reach is `false`.
 * `root`: the tree to classify (default this checkout); `graphs`: a shared import-graph session for batch callers.
 */
export function isPureToolingTest(
  testFile: string,
  opts: { readonly root?: string; readonly graphs?: ImportGraphSession } = {},
): boolean {
  const root = opts.root ?? REPO_ROOT
  const test = normalizeTestRelPath(testFile)
  if (!/^tests\/.+\.test\.ts$/.test(test) || !existsSync(resolve(root, test))) return false
  if (isProductFastPinnedTestFile(test, readTestFileTags(test, root))) return false
  const safetyGateFiles = readSafetyGateFiles(root)
  if (!safetyGateFiles) return false
  const graphs = opts.graphs ?? importGraphSession()
  const guards = graphs.guards(root)
  if (guards.unresolvedWalks.includes(test)) return false
  const graph = graphs.graph(root, [test], false, new Set(), guards.edges)
  const reached = new Set([test])
  const stack = [test]
  while (stack.length > 0) {
    for (const to of (graph.forward.get(stack.pop()!) ?? new Map()).keys()) {
      if (reached.has(to)) continue
      reached.add(to)
      stack.push(to)
    }
  }
  for (const f of reached) {
    if (
      graph.opaque.has(f) ||
      PRODUCT_DIR_RE.test(f) ||
      KERNEL_DIR_RE.test(f) ||
      safetyGateFiles.has(f)
    )
      return false
  }
  return classify(subjectsOf(test, graph.forward), false, safetyGateFiles).tier === 'ops-scripts'
}
