#!/usr/bin/env node
/**
 * Recall Death-Map (`$0` LLM, defensive QA recall-funnel extractor for Council briefs).
 *
 *   node scripts/recall-death-map.mjs --runs-dir <dir> [--sqlite <name>=<path>]... [--ub-json <path>]
 *        [--ground-truth <ledger.jsonl>] [--corpus-manifest <path>] [--json]
 *
 * Opens every `kovo.sqlite` READ-ONLY (node:sqlite) and projects ONLY structured, secret-free funnel
 * counters per target: confirmed findings, harvested 2xx operations, observed tenant headers,
 * agentic 2xx rate, turn spend by tool, and the top rejection reason codes. It never selects request/response bodies, headers, cookies, paths, or event `message` text;
 * every emitted string is a sanitized code (`[A-Za-z0-9_.:-]`, <= 64 chars) or `redacted`.
 * The shared read-only funnel reader supplies the core counts. Rejections are a
 * `(stage, oracle, reasonCode)` histogram (`rejectionHistogram`): `events` verify verdicts, kernel-input snapshots
 * and live verification leads are separate stages, never summed (one attempt lands in all three). `top3Rejections`
 * and the rejection-wall cliff read the `verify` stage only; `topRejectsByOracle` surfaces each oracle's top rejects.
 * `storedLeadRejections` is an independent count of all stored rejected leads by probe status class.
 * Confirmed findings use the product `COUNTED_FINDING_FILTER`; `lifecycle` carries completed / failed / checkpoint,
 * persona-auth degraded / healed, KIS persist-failure and submit_verify_script counters.
 *
 * Ceilings join by EXACT target label only (no substring guessing): `--ub-json` per-app upper bound and
 * `--ground-truth` `kovo.ground-truth/v2` confirmed records (`scripts/lib/ground-truth-schema.mjs`).
 * Without `--ground-truth`, ceilings default to org-bench `<app>/solution.json` counts from the first existing root of
 * `$KOVO_BENCH_SOLUTIONS_DIR`, `~/kovo-bench-solutions/apps`, `~/foundry/benchmarks/org-bench`
 * (`groundTruthSource` reports which; none found leaves ceilings `null`).
 * A readable corpus manifest is required (`--corpus-manifest` or the canonical state-directory manifest).
 * `resolveLabelCohort` firewalls held-out targets, unmatched or ambiguous labels, and held-out clean twins.
 * These rows retain score counters under anonymous labels and are excluded from Council triggers and ranking.
 *
 * Pair roles (`scripts/lib/arena-pair-eligibility.mts`): only `target` cells carry triggers and RANKED_BOTTLENECK
 * candidacy; `clean_twin` cells are negative controls reported in `fp_safety` (`control_cells`), `unknown` cells are
 * counted and excluded. A DB whose `findings` table is missing / unreadable reports `confirmed: null` and increments
 * `findings_unavailable` (never a silent 0): such a twin makes `fp_safety.status` `unavailable`, never `pass`.
 * A missing manifest-declared twin for an observed target or truncated discovery makes the evaluation incomplete.
 * Operator-assisted runs (`--report` / `--focus-endpoint`, stamped `scoredBenchmarkEligible: false`) are not recall
 * cells: `confirmed` and both ceilings are `null`, the raw count moves to `assistedConfirmed`, and no trigger fires.
 * Clean twins keep `confirmed`, because a false positive counts however the run was started.
 * `toolCallsByTool` counts tool CALLS (event `tool` fields + coding-swarm `*.tool.*` counters); `turnsTotal` counts
 * turns only (`null` when no turn source exists) — the two units are never substituted for each other.
 *
 * Objective Recall-Council triggers (see `.agents/room-skills/council-plan/SKILL.md`):
 *   FUNNEL_CLIFF      confirmed === 0 AND (agentic2xxRate < 0.25 OR any single rejection reason
 *                     count >= 10)
 *   LOW_CONVERSION    max(ubCeiling, groundTruthCeiling) > confirmed (needs --ub-json from
 *                     scripts/oracle-upper-bound.ts and/or --ground-truth)
 *   RANKED_BOTTLENECK the #1 highest-leverage funnel cliff across all scanned targets
 */
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs'
import { homedir } from 'node:os'
import { basename, dirname, join, relative, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import { groundTruthCeilingsByLabel, loadGroundTruthLedger } from './lib/ground-truth-schema.mjs'
import { classifyPairMember, PAIR_ROLES } from './lib/arena-pair-eligibility.mts'
import { readStoredLeadRejections } from './lib/bench-trajectory-kernel-gaps.mts'
import {
  DEFAULT_MANIFEST,
  loadManifest,
  repoLabelKeys,
  resolveLabelCohort,
} from './lib/oss-corpus-manifest.mjs'
import {
  readAgentSessions,
  readFunnel,
  REJECTION_STAGES,
  sanitizeLabel,
} from './lib/sqlite-funnel-reader.mjs'

export { sanitizeCode } from './lib/sqlite-funnel-reader.mjs'

export const SCHEMA = 'kovo.recall-death-map/v1'
export const SQLITE_NAME = 'kovo.sqlite'
export const LOW_2XX_RATE = 0.25
export const REJECTION_CLIFF_COUNT = 10
export const TOP_N = 3
export const MAX_MARKDOWN_LINES = 45
/** Finite walk ceilings (OOM guard): the DB cap fails closed as `truncated`; the depth cap is counted telemetry. */
export const MAX_WALK_DEPTH = 12
export const MAX_DBS = 1000

export const USAGE = `Usage:
  node scripts/recall-death-map.mjs --runs-dir <dir> [--sqlite <name>=<path>]... [--ub-json <path>]
       [--ground-truth <ledger.jsonl>] [--corpus-manifest <path>] [--json]
Without --ground-truth, ceilings come from $KOVO_BENCH_SOLUTIONS_DIR / ~/kovo-bench-solutions/apps solution.json.
Requires a readable corpus manifest (defaults to oss-corpus-manifest.json in the Kovo state directory).
(default output: Markdown)`

export class UsageError extends Error {}

const VERIFY_STAGE = REJECTION_STAGES.verify

/** Verify-stage reason codes (summed over oracles WITHIN the stage only) -> top `n`. */
function verifyStageTop(tuples, n = TOP_N) {
  const byCode = new Map()
  for (const t of tuples)
    if (t.stage === VERIFY_STAGE)
      byCode.set(t.reasonCode, (byCode.get(t.reasonCode) ?? 0) + t.count)
  return topEntries(byCode, 'reasonCode', n)
}

/** Per-oracle top rejects across stages (tuples stay distinct per stage); oracle-less rows are `unattributed`. */
function topRejectsByOracle(tuples, n = TOP_N) {
  const groups = new Map()
  for (const t of tuples) {
    const oracle = t.oracle ?? 'unattributed'
    const g = groups.get(oracle) ?? { oracle, total: 0, rejects: [] }
    g.total += t.count
    g.rejects.push({ stage: t.stage, reasonCode: t.reasonCode, count: t.count })
    groups.set(oracle, g)
  }
  return [...groups.values()]
    .sort((a, b) => b.total - a.total || (a.oracle < b.oracle ? -1 : a.oracle > b.oracle ? 1 : 0))
    .map(g => ({ ...g, rejects: g.rejects.slice(0, n) }))
}

function topEntries(map, keyName, n = TOP_N) {
  return [...map.entries()]
    .sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
    .slice(0, n)
    .map(([k, count]) => ({ [keyName]: k, count }))
}

/** Extract one target's secret-free funnel metrics from its kovo.sqlite (+ sibling transcripts). */
export async function extractTarget(target, path) {
  const f = await readFunnel(path)
  const transcripts = await readAgentSessions(dirname(path))
  const ex = f.exchanges
  const toolCalls = [...f.tools.values()].reduce((a, b) => a + b, 0)
  return {
    target: sanitizeLabel(target),
    confirmed: f.confirmed,
    scoredBenchmarkEligible: f.scoredBenchmarkEligible,
    assistedConfirmed: null,
    findingsStatus: f.findings.status,
    findingsUnavailableReason: f.findings.status === 'ok' ? null : f.findings.reason,
    harvested2xxOps: ex?.ops ?? f.harvestEvent ?? f.lifecycle.distinct2xxOps ?? 0,
    tenantHeadersObserved: f.tenantHeaders,
    http2xx: ex?.ok ?? null,
    httpTotal: ex?.total ?? null,
    agentic2xxRate: ex && ex.total > 0 ? round3(ex.ok / ex.total) : null,
    turnsTotal: f.turns ?? f.lifecycle.turnsExecuted ?? null,
    toolCallsTotal: toolCalls,
    firstProve: f.firstProve,
    durableTranscriptTurns: transcripts.turns,
    transcriptSessions: transcripts.sessions,
    stageRows: f.stageRows,
    toolCallsByTool: topEntries(f.tools, 'tool'),
    top3Rejections: verifyStageTop(f.rejections),
    rejectionHistogram: f.rejections,
    topRejectsByOracle: topRejectsByOracle(f.rejections),
    lifecycle: f.lifecycle,
    ubCeiling: null,
    groundTruthCeiling: null,
  }
}

function round3(x) {
  return Math.round(x * 1000) / 1000
}

// ---------------------------------------------------------------------------------------------
// Upper-bound merge + triggers
// ---------------------------------------------------------------------------------------------

/**
 * `oracle-upper-bound.ts` scorecard -> { app: confirmable-vuln-case count }. Same credit rule as its
 * `aggregateUpperBound`: only a ran case's own designated confirmation (`passed`) counts, never a floor-probe `confirmed`.
 */
export function ubCeilingsByApp(scorecard) {
  const out = new Map()
  const cases = Array.isArray(scorecard?.cases) ? scorecard.cases : []
  for (const c of cases) {
    if (!c || typeof c.app !== 'string') continue
    const app = c.app.toLowerCase()
    if (!out.has(app)) out.set(app, 0)
    if (c.expectedConfirmed === true && c.passed === true && c.outcome === 'ran')
      out.set(app, out.get(app) + 1)
  }
  return out
}

/** Exact label join (no substring matching): a target is either the ledger key or unmatched. */
const exactJoin = (target, map) => map?.get(target.toLowerCase()) ?? null

/** Recall ceiling: the larger of the oracle upper bound and the ground-truth v2 confirmed count. */
const ceilingOf = m =>
  m.ubCeiling === null && m.groundTruthCeiling === null
    ? null
    : Math.max(m.ubCeiling ?? 0, m.groundTruthCeiling ?? 0)

/**
 * Take an operator-assisted run out of unassisted recall. The ceilings go too: consumers read a `null` count against
 * a known ceiling as zero found, which would turn the excluded run into a recall miss.
 */
function withholdAssistedCredit(m) {
  if (m.scoredBenchmarkEligible || m.pairRole === PAIR_ROLES.cleanTwin) return m
  return {
    ...m,
    confirmed: null,
    assistedConfirmed: m.confirmed,
    ubCeiling: null,
    groundTruthCeiling: null,
  }
}

/**
 * Cohort firewall: held-out targets keep their score counters but never feed Council tuning
 * (no triggers, cliff reasons, rejection or tool detail, and no RANKED_BOTTLENECK candidacy).
 */
function firewallHeldOut(t, rowNumber) {
  const lifecycle = {
    ...t.lifecycle,
    terminationReason: null,
    failureErrorName: null,
    personaDegradedReasons: [],
    kisPersistFailures: [],
  }
  const withheld = {
    // Keep the control suffix for downstream consumers of the report.
    target: `held-out:${rowNumber}${t.pairRole === PAIR_ROLES.cleanTwin ? '-clean' : ''}`,
    toolCallsByTool: [],
    top3Rejections: [],
    rejectionHistogram: [],
    topRejectsByOracle: [],
    storedLeadRejections: null,
    lifecycle,
    triggers: [],
    cliffReasons: [],
  }
  return { ...t, ...withheld, cliffScore: 0, firewalled: true }
}

/**
 * Per-target trigger evaluation; `cliffScore` (0..3) ranks leverage across targets. The rejection wall reads
 * `top3Rejections` = the verify stage only (kernel-input / lead rows of the same attempts never inflate it).
 */
export function evaluateTriggers(m) {
  // Only a pair's target with a KNOWN confirmed count is a recall cell; twins / unknown / unreadable DBs never trigger.
  if (m.pairRole !== PAIR_ROLES.target || m.confirmed === null)
    return { triggers: [], cliffReasons: [], cliffScore: 0 }
  const reasons = []
  let cliffScore = 0
  if (m.confirmed === 0) {
    if (m.agentic2xxRate !== null && m.agentic2xxRate < LOW_2XX_RATE) {
      reasons.push('low_2xx_rate')
      cliffScore += (LOW_2XX_RATE - m.agentic2xxRate) / LOW_2XX_RATE
    }
    const topRej = m.top3Rejections[0]
    if (topRej && topRej.count >= REJECTION_CLIFF_COUNT) {
      reasons.push(`rejection_wall:${topRej.reasonCode}`)
      cliffScore += Math.min(1, topRej.count / (REJECTION_CLIFF_COUNT * 10))
    }
  }
  const triggers = []
  if (reasons.length) triggers.push('FUNNEL_CLIFF')
  const ceiling = ceilingOf(m)
  if (ceiling !== null && ceiling > m.confirmed) triggers.push('LOW_CONVERSION')
  return { triggers, cliffReasons: reasons, cliffScore: round3(cliffScore) }
}

/** The single highest-leverage cliff: largest cliffScore, then widest UB gap, then most 2xx-starved. */
export function rankBottleneck(targets) {
  const cliffs = targets.filter(
    t => t.pairRole === PAIR_ROLES.target && t.triggers.includes('FUNNEL_CLIFF'),
  )
  if (!cliffs.length) return null
  const gap = t => (ceilingOf(t) ?? 0) - t.confirmed
  const sorted = [...cliffs].sort(
    (a, b) =>
      b.cliffScore - a.cliffScore ||
      gap(b) - gap(a) ||
      (a.target < b.target ? -1 : a.target > b.target ? 1 : 0),
  )
  const top = sorted[0]
  return {
    target: top.target,
    cliff: top.cliffReasons[0],
    cliffReasons: top.cliffReasons,
    cliffScore: top.cliffScore,
  }
}

// ---------------------------------------------------------------------------------------------
// Discovery + rendering
// ---------------------------------------------------------------------------------------------

/** Non-run directory trees (dependency, VCS, venv, and build caches) never hold run cells; never walked. */
const NON_RUN_DIRS = new Set([
  'node_modules',
  'vendor',
  '__pycache__',
  'dist',
  'build',
  'target',
  'coverage',
])

/**
 * Find `kovo.sqlite` files under `root`; the target label is the nearest dir name relative to root.
 * `truncated` (fail-closed) is set ONLY when the `MAX_DBS` ceiling drops candidate DBs. Subtrees deeper than
 * `MAX_WALK_DEPTH` (OOM guard; dirents never follow symlinks) and unreadable dirs are counted as telemetry
 * (`depthCappedDirs`, `unreadableDirs`): a deep app source tree beside the cells must not blind the funnel.
 */
export function discoverSqlite(root) {
  const found = []
  let truncated = false
  let depthCappedDirs = 0
  let unreadableDirs = 0
  const walk = (dir, depth) => {
    let entries
    try {
      entries = readdirSync(dir, { withFileTypes: true })
    } catch (err) {
      if (err && (err.code === 'EACCES' || err.code === 'ENOENT')) {
        unreadableDirs++
        return
      }
      throw err
    }
    for (const e of entries.sort((a, b) => (a.name < b.name ? -1 : 1))) {
      if (truncated) return
      const p = join(dir, e.name)
      if (e.isFile() && e.name === SQLITE_NAME) {
        if (found.length >= MAX_DBS) {
          truncated = true
          return
        }
        const rel = relative(root, dirname(p))
        found.push({
          target: rel
            ? (rel
                .split(/[\\/]/)
                .filter(s => s !== 'data' && s !== 'kovo-data')
                .pop() ?? basename(root))
            : basename(root),
          path: p,
        })
      } else if (e.isDirectory() && !NON_RUN_DIRS.has(e.name) && !e.name.startsWith('.')) {
        if (depth < MAX_WALK_DEPTH) walk(p, depth + 1)
        else depthCappedDirs++
      }
    }
  }
  walk(root, 0)
  return { found, truncated, depthCappedDirs, unreadableDirs }
}

// ---------------------------------------------------------------------------------------------
// Default ground-truth ceilings: org-bench `kovo.org-solution/v1` solution directories
// ---------------------------------------------------------------------------------------------

const ORG_SOLUTION_SCHEMA = 'kovo.org-solution/v1'

/** Candidate solution roots in precedence order (`$KOVO_BENCH_SOLUTIONS_DIR` may name the repo or its `apps/`). */
export function defaultSolutionsDirs(env = process.env, home = homedir()) {
  const out = []
  if (env.KOVO_BENCH_SOLUTIONS_DIR) {
    const d = resolve(env.KOVO_BENCH_SOLUTIONS_DIR)
    out.push(existsSync(join(d, 'apps')) ? join(d, 'apps') : d)
  }
  out.push(
    join(home, 'kovo-bench-solutions', 'apps'),
    join(home, 'foundry', 'benchmarks', 'org-bench'),
  )
  return out
}

/** One solution's ground-truth bug count: listed expected findings + human-adjudicated `real_unlisted` extras. */
function solutionBugCount(sol) {
  if (!sol || sol.schema !== ORG_SOLUTION_SCHEMA || !Array.isArray(sol.expectedFindings))
    return null
  const extras = Array.isArray(sol.adjudicatedExtra) ? sol.adjudicatedExtra : []
  return sol.expectedFindings.length + extras.filter(x => x?.verdict === 'real_unlisted').length
}

/**
 * The FIRST existing solutions root wins (one source, no merge). Each `<app>/solution.json` joins by EXACT label:
 * its directory name and its `repo` slug keys (`repoLabelKeys`). A key claimed by two solutions is dropped
 * (ambiguous, never guessed). Absent roots yield `null` ceilings; malformed files are counted, never fatal.
 */
export function discoverSolutionCeilings(dirs) {
  const root = dirs.find(d => existsSync(d) && statSync(d).isDirectory())
  if (!root) return { ceilings: null, source: { kind: 'none', solutions: 0, invalid: 0 } }
  const claims = new Map()
  let solutions = 0
  let invalid = 0
  for (const app of readdirSync(root, { withFileTypes: true })) {
    if (!app.isDirectory() || app.name.startsWith('_') || app.name.startsWith('.')) continue
    const file = join(root, app.name, 'solution.json')
    if (!existsSync(file)) continue
    let count = null
    let sol = null
    try {
      sol = JSON.parse(readFileSync(file, 'utf8'))
      count = solutionBugCount(sol)
    } catch (err) {
      if (!(err instanceof SyntaxError)) throw err
    }
    if (count === null) {
      invalid++
      continue
    }
    solutions++
    const keys = new Set([app.name.toLowerCase()])
    try {
      for (const k of repoLabelKeys(sol.repo)) keys.add(k)
    } catch (err) {
      if (err.exitCode === undefined) throw err
    }
    for (const k of keys) claims.set(k, [...(claims.get(k) ?? []), count])
  }
  const ceilings = new Map()
  for (const [k, counts] of claims) if (counts.length === 1) ceilings.set(k, counts[0])
  return { ceilings, source: { kind: 'solutions_dir', solutions, invalid } }
}

const fmt = v => (v === null || v === undefined ? '-' : String(v))
const roleTag = t =>
  t.pairRole === PAIR_ROLES.cleanTwin ? '(twin) ' : t.pairRole === PAIR_ROLES.unknown ? '(?) ' : ''
const gtCell = t => (t.groundTruthCeiling === null ? '' : ` gt:${t.groundTruthCeiling}`)

export function renderMarkdown(report) {
  const lines = [
    `### Recall death-map (${report.targets.length} targets, $0 LLM)`,
    '',
    '| target | conf | ub | 2xx ops | 2xx rate | tenant hdrs | turns | top tools | top rejections | triggers |',
    '|---|---|---|---|---|---|---|---|---|---|',
  ]
  for (const t of report.targets) {
    const tools = t.toolCallsByTool.map(x => `${x.tool}:${x.count}`).join(' ') || '-'
    const rej = t.top3Rejections.map(x => `${x.reasonCode}:${x.count}`).join(' ') || '-'
    const rate =
      t.agentic2xxRate === null ? '-' : `${t.agentic2xxRate} (${t.http2xx}/${t.httpTotal})`
    lines.push(
      `| ${roleTag(t)}${t.target} | ${fmt(t.confirmed)} | ${fmt(t.ubCeiling)}${gtCell(t)} | ${t.harvested2xxOps} | ${rate} | ` +
        `${fmt(t.tenantHeadersObserved)} | ${fmt(t.turnsTotal)} | ` +
        `${tools} | ${rej} | ${t.triggers.join(' ') || '-'} |`,
    )
  }
  lines.push('', '**Triggers**')
  const fired = report.targets.filter(t => t.triggers.length)
  if (!fired.length) lines.push('- none (no FUNNEL_CLIFF / LOW_CONVERSION)')
  for (const t of fired) {
    const parts = []
    if (t.triggers.includes('FUNNEL_CLIFF'))
      parts.push(`FUNNEL_CLIFF [${t.cliffReasons.join(', ')}] score=${t.cliffScore}`)
    if (t.triggers.includes('LOW_CONVERSION'))
      parts.push(`LOW_CONVERSION ub=${ceilingOf(t)} > confirmed=${t.confirmed}`)
    lines.push(`- ${t.target}: ${parts.join('; ')}`)
  }
  const b = report.rankedBottleneck
  lines.push(
    b
      ? `- RANKED_BOTTLENECK #1: ${b.target} — ${b.cliff} (score=${b.cliffScore})`
      : '- RANKED_BOTTLENECK: none',
  )
  const fp = report.fp_safety
  lines.push(
    `- FP_SAFETY: ${fp.status} (controls=${fp.control_cells} fp=${fp.fp_cells.join(',') || 0} ` +
      `unavailable=${fp.unavailable_cells.join(',') || 0} missing=${fp.missing_control_cells})`,
  )
  if (report.findings_unavailable)
    lines.push(`- note: findings unavailable in ${report.findings_unavailable} DB(s) (conf = -)`)
  for (const t of report.targets)
    if (!t.scoredBenchmarkEligible)
      lines.push(
        t.pairRole === PAIR_ROLES.cleanTwin
          ? `- note: ${t.target} is an assisted run; its confirmations still count as false positives`
          : `- note: ${t.target} is an assisted run, not scored as recall (assisted conf=${fmt(t.assistedConfirmed)})`,
      )
  const leadLines = []
  for (const { target, storedLeadRejections } of report.targets) {
    if (!storedLeadRejections) continue
    const buckets = Object.entries(storedLeadRejections).map(
      ([bucket, count]) => `${bucket}=${count}`,
    )
    if (buckets.length) leadLines.push(`- ${target}: ${buckets.join(' ')}`)
  }
  if (leadLines.length) lines.push('', '**Stored rejected leads by status**', ...leadLines)
  const oracleLines = report.targets.flatMap(t =>
    t.topRejectsByOracle.length
      ? [
          `- ${t.target}: ${t.topRejectsByOracle
            .slice(0, TOP_N)
            .map(
              g =>
                `${g.oracle}[${g.rejects.map(r => `${r.reasonCode}@${r.stage}:${r.count}`).join(' ')}]`,
            )
            .join('; ')}`,
        ]
      : [],
  )
  if (oracleLines.length) lines.push('', '**Per-oracle top rejects**', ...oracleLines)
  if (report.truncated) lines.push(`- note: discovery truncated (DB ceiling ${MAX_DBS} hit)`)
  if (report.depthCappedDirs)
    lines.push(
      `- note: ${report.depthCappedDirs} dir(s) beyond walk depth ${MAX_WALK_DEPTH} not scanned`,
    )
  if (lines.length > MAX_MARKDOWN_LINES) {
    const keep = lines.slice(0, MAX_MARKDOWN_LINES - 1)
    keep.push(`- … ${lines.length - MAX_MARKDOWN_LINES + 1} more lines omitted (use --json)`)
    return keep.join('\n')
  }
  return lines.join('\n')
}

/** Strict v2 ledger load: any invalid line (incl. static-only records) fails the whole report. */
function loadGroundTruthCeilings(path) {
  const { records, rejected } = loadGroundTruthLedger(resolve(path))
  if (rejected.length) throw new UsageError(`ground_truth_invalid_lines: ${rejected.length}`)
  return groundTruthCeilingsByLabel(records)
}

export async function buildReport({
  runsDir,
  sqlite = [],
  ubJson,
  groundTruth,
  corpusManifest = DEFAULT_MANIFEST,
  solutionsDirs = defaultSolutionsDirs(),
} = {}) {
  let manifest
  try {
    manifest = loadManifest(resolve(corpusManifest), { required: true })
  } catch {
    // Loader diagnostics can include repo slugs, manifest content, and paths.
    throw new UsageError(
      'cannot read a valid OSS corpus manifest. Pass --corpus-manifest <path> or fix the default manifest.',
    )
  }
  const inputs = []
  let truncated = false
  let depthCappedDirs = 0
  let unreadableDirs = 0
  if (runsDir) {
    const root = resolve(runsDir)
    if (!existsSync(root) || !statSync(root).isDirectory())
      throw new UsageError('--runs-dir must point to an existing directory')
    const d = discoverSqlite(root)
    inputs.push(...d.found)
    ;({ truncated, depthCappedDirs, unreadableDirs } = d)
  }
  for (const spec of sqlite) {
    const eq = spec.indexOf('=')
    if (eq <= 0) throw new UsageError('--sqlite expects <name>=<path>')
    const path = resolve(spec.slice(eq + 1))
    if (!existsSync(path)) throw new UsageError('--sqlite must point to an existing database')
    inputs.push({ target: spec.slice(0, eq), path })
  }
  if (!inputs.length)
    throw new UsageError('no kovo.sqlite found (pass --runs-dir <dir> or --sqlite <name>=<path>)')
  const ub = ubJson ? ubCeilingsByApp(JSON.parse(readFileSync(resolve(ubJson), 'utf8'))) : null
  // An explicit v2 ledger is authoritative; otherwise the org-bench solution directories supply the ceilings.
  const discovered = groundTruth ? null : discoverSolutionCeilings(solutionsDirs)
  const gt = groundTruth ? loadGroundTruthCeilings(groundTruth) : discovered.ceilings
  const groundTruthSource = discovered?.source ?? { kind: 'ledger', solutions: null, invalid: 0 }
  const targets = []
  for (const [index, input] of inputs.entries()) {
    const cohort = resolveLabelCohort(manifest, input.target)
    let m
    try {
      m = { ...(await extractTarget(input.target, input.path)), ...cohort }
    } catch (error) {
      if (!cohort.heldOut) throw error
      throw new UsageError('cannot read SQLite telemetry for a held-out target')
    }
    m.ubCeiling = exactJoin(m.target, ub)
    m.groundTruthCeiling = exactJoin(m.target, gt)
    m.pairRole = classifyPairMember({
      target: m.target,
      cohort: m.cohort,
      cleanTwin: m.cleanTwin,
    })
    m = withholdAssistedCredit(m)
    if (m.heldOut) {
      targets.push(firewallHeldOut(m, index + 1))
      continue
    }
    using db = new DatabaseSync(input.path, { readOnly: true })
    m.storedLeadRejections = readStoredLeadRejections(db)
    targets.push({ ...m, ...evaluateTriggers(m) })
  }
  const fpSafety = fpSafetyOf(targets, {
    missingControls: missingControlCount(inputs, targets, manifest),
    truncated,
  })
  return {
    schema: SCHEMA,
    truncated,
    depthCappedDirs,
    unreadableDirs,
    groundTruthSource,
    targets,
    rankedBottleneck: rankBottleneck(targets),
    control_cells: fpSafety.control_cells,
    unknown_pair_cells: targets.filter(t => t.pairRole === PAIR_ROLES.unknown).length,
    findings_unavailable: targets.filter(t => t.findingsStatus !== 'ok').length,
    fp_safety: fpSafety,
  }
}

/** Count declared controls for observed targets. Ambiguous aliases cannot satisfy a control. */
function missingControlCount(inputs, targets, manifest) {
  const { repos } = manifest
  const repoEntries = Object.entries(repos)
  const byLabel = new Map()
  for (const [slug] of repoEntries)
    for (const label of repoLabelKeys(slug)) byLabel.set(label, slug)

  const members = new Set()
  const controls = new Set()
  for (const [index, { target }] of inputs.entries()) {
    const { cohort, pairRole } = targets[index]
    if (cohort === null) continue
    const slug = byLabel.get(target.toLowerCase())
    if (pairRole === PAIR_ROLES.target) members.add(slug)
    if (pairRole === PAIR_ROLES.cleanTwin) controls.add(slug)
  }
  // A declared twin is a required control in every cohort it can be pinned to.
  return repoEntries.filter(
    ([slug, { cleanTwinOf }]) => members.has(cleanTwinOf) && !controls.has(slug),
  ).length
}

/** Confirmed false positives and unreadable controls take precedence over incomplete coverage. */
export function fpSafetyOf(targets, { missingControls = 0, truncated = false } = {}) {
  const twins = targets.filter(t => t.pairRole === PAIR_ROLES.cleanTwin)
  const fpCells = twins.filter(t => t.confirmed !== null && t.confirmed > 0).map(t => t.target)
  const unavailableCells = twins.filter(t => t.confirmed === null).map(t => t.target)
  let status = 'pass'
  if (fpCells.length) status = 'fail'
  else if (unavailableCells.length) status = 'unavailable'
  else if (missingControls || truncated) status = 'incomplete'
  else if (!twins.length) status = 'no_controls'
  return {
    status,
    control_cells: twins.length,
    missing_control_cells: missingControls,
    fp_cells: fpCells,
    unavailable_cells: unavailableCells,
  }
}

export async function main(argv = process.argv.slice(2), write = s => process.stdout.write(s)) {
  try {
    const { values } = parseArgs({
      args: argv,
      options: {
        'runs-dir': { type: 'string' },
        sqlite: { type: 'string', multiple: true },
        'ub-json': { type: 'string' },
        'ground-truth': { type: 'string' },
        'corpus-manifest': { type: 'string' },
        json: { type: 'boolean' },
        help: { type: 'boolean', short: 'h' },
      },
      strict: true,
    })
    if (values.help) {
      write(`${USAGE}\n`)
      return 0
    }
    const report = await buildReport({
      runsDir: values['runs-dir'],
      sqlite: values.sqlite ?? [],
      ubJson: values['ub-json'],
      groundTruth: values['ground-truth'],
      corpusManifest: values['corpus-manifest'],
    })
    write(values.json ? `${JSON.stringify(report)}\n` : `${renderMarkdown(report)}\n`)
    return 0
  } catch (error) {
    if (error instanceof UsageError || error?.code === 'ERR_PARSE_ARGS_UNKNOWN_OPTION') {
      process.stderr.write(`recall-death-map: ${error.message}\n${USAGE}\n`)
      return 2
    }
    if (Number.isInteger(error?.exitCode)) {
      process.stderr.write(`recall-death-map: ${error.message}\n`)
      return 2
    }
    throw error
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().then(code => {
    process.exitCode = code
  })
}
