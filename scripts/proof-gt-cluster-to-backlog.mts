#!/usr/bin/env node
/**
 * proof-gt-cluster-to-backlog (Perpetual Fleet Engine Pillar C2, `$0`, deterministic): turns Foundry's latest
 * Proof-GT replay into lint-clean `recall` / `p0` / `pull` coord-backlog rows, one per miss mechanism.
 *
 * Input (`--input`, default the preferred cohort: `~/runs/proof-gt-rep12-latest.json` when present, else the legacy
 * 45-app `~/runs/proof-gt-latest.json`; value-stream-dbr-cohort.mts): a Foundry org-bench `results.json` (`results` keyed by
 * case id), a flat `cases[]` report, or a nested `apps[].cases[]` report. Each case carries a `verdict` plus an
 * optional structured reason (`rejectedBy` / `rejectReason` / `reject_reason` / `rejected_by` / `mechanism`, else
 * the leading token of `note`). Absent input skips cleanly (exit 0); malformed JSON or shape fails closed (exit 1).
 *
 * Clustering (`clusterProofGtMisses`, pure): every non-decoy case whose verdict is not a pass becomes a miss when it
 * is BLOCKED_KERNEL_OR_SDK / UNMODELED_TRANSPORT / MISSING_PRIMITIVE (reason `unclassified` when none is recorded)
 * or carries a structured reason. Misses group by `(verdict, reason)` into deterministic `pgt-<slug>` ids, ranked by
 * bug count, then distinct app count, then id. Only grammar-checked tokens (verdict, reason, app name) and counts
 * leave this script: never a raw note, error string, HTTP variant_input or fixture path.
 *
 * Routing, per cluster in rank order (first match wins):
 *   already_tracked         the cluster id is already a backlog row (open, claimed or done): re-runs are idempotent
 *   lease_in_flight         the mapped module is already leased by an open or claimed row (e.g. a running C10x
 *                           stream): the mechanism is in flight, so no duplicate row is filed
 *   direct                  the reason code maps (MODULE_BY_REASON) to one existing, non-kernel, non-human-gated
 *                           Guardian module: a `recall` p0 pull row leased to that module
 *   council                 unmapped / mapped-module-missing / gated mechanisms with >= --min-cluster-size bugs: an
 *                           atomic Markdown mini-council brief `<outDir>/cluster-<slug>.md` plus a p0 pull triage row
 *                           leased to the design note `docs/proof-gt-cluster-<slug>.md`
 *   below_min_cluster_size  unmapped clusters smaller than --min-cluster-size
 *   brief_lint_failed       the brief the drainer would dispatch fails `lintDispatchJobs` (fail closed: exit 1)
 *
 * Every report names its cohort (`rep12` / `legacy` / `explicit`), so rep12 rows are never read as stale 45-app ones.
 * Non-dry-run writes happen under the coord-backlog lock; any added row publishes `<state>/drainer-wake.stamp`.
 *
 *   node scripts/proof-gt-cluster-to-backlog.mts [--input <path>] [--dry-run] [--json] [--min-cluster-size <n>]
 *     [--state-dir <path>] [--out-dir <path>]
 *
 * Exit: 0 ok / skip, 1 malformed input, lint failure or IO fault, 2 usage.
 */
import { createHash } from 'node:crypto'
import { existsSync, readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { RECALL_TRACK } from './coord-backlog.mts'
import {
  BACKLOG_FILENAME,
  addItem,
  generatedBrief,
  mutateBacklog,
  readBacklog,
  validateInput,
} from './lib/coord-backlog.mts'
import type { BacklogInput, BacklogItem } from './lib/coord-backlog.mts'
import { signalDrainerWake } from './lib/drainer-wake.mts'
import { resolveKovoStateDir } from './lib/kovo-state-dir.mts'
import { writeGeneratedBrief } from './lib/log-redact.mts'
import { cohortOfInput, proofGtFeedInput } from './lib/value-stream-dbr-cohort.mts'
import type { ProofGtInputCohort } from './lib/value-stream-dbr-cohort.mts'
import { WORKER_SELF_CHECK_VERIFICATION_LINE } from './lib/worker-self-check-contract.mts'

const { lintDispatchJobs } = (await import(
  new URL('./check-worker-brief.mjs', import.meta.url).href
)) as {
  lintDispatchJobs(
    jobs: { stream: string; promptFile: string }[],
    options: { isClaudeJob: () => boolean; readFile: (path: string) => string },
  ): {
    jobs: {
      status: 'pass' | 'allowed' | 'fail' | 'unreadable'
      findings?: { id: string; line: number }[]
    }[]
  }
}
const { loadKernelManifest } = (await import(
  new URL('./lib/kovo-dispatch-kernel-review.mjs', import.meta.url).href
)) as { loadKernelManifest(root: string): Set<string> }

const REPO_DIR = dirname(import.meta.dirname)
const OUTPUT_SCHEMA = 'kovo.proof-gt-cluster-to-backlog/v1'
const SOURCE = 'proof-gt-cluster'
const REF_PREFIX = 'proof-gt-cluster:'
const ID_PREFIX = 'pgt-'
const EXIT_FAIL = 1
const EXIT_USAGE = 2
/** coord-backlog's id grammar (dispatch STREAM_RE): ids longer than this get a hash-suffixed slug. */
const ID_CHARS = 64
const PASS_VERDICTS: ReadonlySet<string> = new Set([
  'PROVABLE_0FP',
  'DECOY_REJECTED_0FP',
  'PASS',
  'CONFIRMED',
])
/** Miss verdicts that cluster even without a recorded reason (as `unclassified`). */
const MISS_VERDICTS: ReadonlySet<string> = new Set([
  'BLOCKED_KERNEL_OR_SDK',
  'UNMODELED_TRANSPORT',
  'MISSING_PRIMITIVE',
])
const VERDICT_SLUG: Readonly<Record<string, string>> = {
  BLOCKED_KERNEL_OR_SDK: 'blocked',
  UNMODELED_TRANSPORT: 'unmodeled',
  MISSING_PRIMITIVE: 'missing-primitive',
  VACUOUS_CLEAN_FAIL: 'vacuous',
}
const REASON_FIELDS = ['rejectedBy', 'rejectReason', 'reject_reason', 'rejected_by', 'mechanism']
const VERDICT_RE = /^[A-Z][A-Z0-9_]{0,63}$/
const TOKEN_RE = /^[a-z][a-z0-9_]{0,79}$/
const APP_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/
const KERNEL_DIRS: readonly string[] = ['src/server/kernel/', 'src/server/proof-kernel/']
/** human-only-decisions.md #2 (Harness Design Laws / agent docs) and #3 (registered budget ceilings). */
const HUMAN_GATED: readonly string[] = [
  '.agents/',
  'src/server/run-safety-budgets.ts',
  'src/server/core/budgets/',
]

/**
 * Reject codes whose host-side premise has exactly one owning Guardian module (the kernel only judges the sealed
 * fact; the producer below attests it). One module per row by construction: a mechanism spanning several modules
 * stays out of this table and reaches the mini-council. A row whose module no longer exists routes to the council.
 */
const MODULE_BY_REASON: Readonly<Record<string, { module: string; mechanism: string }>> = {
  victim_object_binding_missing: {
    module: 'src/server/verify/coding-prove/prove-object-binding-facts.ts',
    mechanism: 'created-ID object binding',
  },
  effect_policy_open: {
    module: 'src/server/verify/coding-prove/projector/authz-core-lane.ts',
    mechanism: 'open authorization policy (Tier 2 review)',
  },
  missing_role_restriction_premise: {
    module: 'src/server/verify/coding-prove/choreography/families/rbac.choreography.ts',
    mechanism: 'RBAC role-restriction premise',
  },
  rbac_probe_not_served: {
    module: 'src/server/verify/coding-prove/choreography/families/rbac.choreography.ts',
    mechanism: 'RBAC probe the target did not serve',
  },
  binding_not_invoked: {
    module: 'src/server/verify/coding-prove/prove-browser-exec-settlement.ts',
    mechanism: 'browser execution sink witness',
  },
  same_tenant_not_cross_tenant: {
    module: 'src/server/verify/coding-prove/prove-peer-tier-topology.ts',
    mechanism: 'tenancy visibility topology',
  },
  probe_target_object_mismatch: {
    module: 'src/server/verify/coding-prove/prove-request-targets.ts',
    mechanism: 'probe target object resolution',
  },
  missing_protocol_state_custody: {
    module: 'src/server/verify/coding-prove/projector/builders/protocol-state.ts',
    mechanism: 'protocol-state custody',
  },
  oob_external_blind_webhook_only: {
    module: 'src/server/verify/coding-prove/oob/host-arms.ts',
    mechanism: 'out-of-band callback custody',
  },
  missing_host_victim_canary: {
    module: 'src/server/verify/coding-prove/support/owner-canary-binding.ts',
    mechanism: 'host-minted owner canary',
  },
  setup_rejected_non2xx: {
    module: 'src/server/verify/coding-prove/support/owner-canary-binding.ts',
    mechanism: 'tenant setup choreography',
  },
  setup_prg_readback_missing: {
    module: 'src/server/verify/coding-prove/support/owner-canary-binding.ts',
    mechanism: 'tenant setup choreography',
  },
}

export interface ProofGtCluster {
  id: string
  verdict: string
  reason: string
  bugCount: number
  appCount: number
  apps: string[]
}
export interface ProofGtClustering {
  cases: number
  misses: number
  excluded: { passed: number; decoys: number; unstructured: number }
  clusters: ProofGtCluster[]
}
type CouncilReason = 'unmapped' | 'mapped_module_missing' | 'kernel_or_human_gate'
type SkipReason =
  | 'already_tracked'
  | 'lease_in_flight'
  | 'below_min_cluster_size'
  | 'brief_lint_failed'
type Outcome =
  | { kind: 'direct'; action: 'added' | 'would_add'; module: string }
  | {
      kind: 'council'
      action: 'added' | 'would_add'
      councilReason: CouncilReason
      briefPath: string
      lease: string
    }
  | { kind: 'skipped'; reason: SkipReason; detail: string | null }
interface Planned {
  cluster: ProofGtCluster
  input: BacklogInput
  brief: { path: string; text: string } | null
}
interface Options {
  input: string
  cohort: ProofGtInputCohort
  dryRun: boolean
  json: boolean
  minClusterSize: number
  stateDir: string
  outDir: string
}

class UsageError extends Error {}
class ReportShapeError extends Error {}
function assertNever(x: never): never {
  throw new Error(`proof-gt-cluster-to-backlog: unhandled variant ${JSON.stringify(x)}`)
}
const isObj = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)
const sha = (text: string, n: number) => createHash('sha256').update(text).digest('hex').slice(0, n)
const under = (file: string, prefix: string) =>
  prefix.endsWith('/') ? file.startsWith(prefix) : file === prefix
const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? '' : 's'}`

/** The structured reason of one case: a reason field, else the leading token(s) of `note`; never a raw string. */
function reasonOf(c: Record<string, unknown>): string | null {
  for (const field of REASON_FIELDS) {
    const v = c[field]
    if (typeof v === 'string' && TOKEN_RE.test(v.trim().toLowerCase()))
      return v.trim().toLowerCase()
  }
  if (typeof c.note !== 'string') return null
  const note = c.note.trim().toLowerCase()
  if (TOKEN_RE.test(note)) return note
  const sep = note.search(/[:=]/)
  if (sep < 1) return null
  const head = note.slice(0, sep)
  const tail = note.slice(sep + 1)
  if (!TOKEN_RE.test(head)) return null
  const joined = `${head}_${tail}`
  return TOKEN_RE.test(tail) && TOKEN_RE.test(joined) ? joined : head
}

/** App labels are echoed only when they obey a plain slug grammar; anything else becomes a stable hash label. */
function appLabel(raw: unknown, where: string): string {
  if (typeof raw !== 'string' || !raw.trim())
    throw new ReportShapeError(`${where}: missing app name`)
  const app = raw.trim()
  return APP_RE.test(app) ? app : `app-${sha(app, 8)}`
}

function clusterId(verdict: string, reason: string): string {
  const stem = `${ID_PREFIX}${VERDICT_SLUG[verdict] ?? verdict.toLowerCase().replaceAll('_', '-')}-`
  const full = `${stem}${reason}`
  if (full.length <= ID_CHARS) return full
  const suffix = `-${sha(`${verdict}:${reason}`, 10)}`
  return `${stem}${reason.slice(0, ID_CHARS - stem.length - suffix.length)}${suffix}`
}

/** `results{}` (Foundry org-bench), `cases[]`, or `apps[].cases[]`: every row with its fallback id and app. */
function caseRows(
  report: unknown,
): { row: unknown; id: string | null; app: unknown; where: string }[] {
  if (!isObj(report)) throw new ReportShapeError('report must be a JSON object')
  const rows: { row: unknown; id: string | null; app: unknown; where: string }[] = []
  let shaped = false
  if (report.results !== undefined) {
    if (!isObj(report.results))
      throw new ReportShapeError('results must be an object keyed by case id')
    shaped = true
    for (const [id, row] of Object.entries(report.results))
      rows.push({ row, id, app: isObj(row) ? row.app : undefined, where: `results.${id}` })
  }
  if (report.cases !== undefined) {
    if (!Array.isArray(report.cases)) throw new ReportShapeError('cases must be an array')
    shaped = true
    report.cases.forEach((row, i) =>
      rows.push({ row, id: null, app: isObj(row) ? row.app : undefined, where: `cases[${i}]` }),
    )
  }
  if (report.apps !== undefined) {
    if (!Array.isArray(report.apps)) throw new ReportShapeError('apps must be an array')
    shaped = true
    report.apps.forEach((app, i) => {
      if (!isObj(app) || !Array.isArray(app.cases))
        throw new ReportShapeError(`apps[${i}].cases must be an array`)
      const name = app.app ?? app.name ?? app.id
      app.cases.forEach((row, j) =>
        rows.push({
          row,
          id: null,
          app: isObj(row) && row.app !== undefined ? row.app : name,
          where: `apps[${i}].cases[${j}]`,
        }),
      )
    })
  }
  if (!shaped)
    throw new ReportShapeError(
      'no results{}, cases[] or apps[].cases[] (point --input at a Proof-GT results file)',
    )
  return rows
}

/** Pure, deterministic clustering of a Proof-GT report's unmet ground-truth findings (throws on a malformed shape). */
export function clusterProofGtMisses(report: unknown): ProofGtClustering {
  const excluded = { passed: 0, decoys: 0, unstructured: 0 }
  const groups = new Map<
    string,
    { verdict: string; reason: string; cases: Set<string>; apps: Set<string> }
  >()
  const seen = new Set<string>()
  const rows = caseRows(report)
  for (const { row, id, app: rawApp, where } of rows) {
    if (!isObj(row)) throw new ReportShapeError(`${where}: case must be an object`)
    const verdict = typeof row.verdict === 'string' ? row.verdict.trim().toUpperCase() : ''
    if (!VERDICT_RE.test(verdict))
      throw new ReportShapeError(`${where}: verdict must be an UPPER_SNAKE token`)
    const app = appLabel(rawApp, where)
    const rawId = row.id ?? row.caseId ?? id ?? row.findingId
    const caseKey = `${app}\u0000${typeof rawId === 'string' && rawId ? rawId : where}`
    if (seen.has(caseKey)) throw new ReportShapeError(`${where}: duplicate case id in app ${app}`)
    seen.add(caseKey)
    if (row.isDecoy === true || row.is_decoy === true) {
      excluded.decoys++
      continue
    }
    if (PASS_VERDICTS.has(verdict)) {
      excluded.passed++
      continue
    }
    const reason = reasonOf(row) ?? (MISS_VERDICTS.has(verdict) ? 'unclassified' : null)
    if (reason === null) {
      excluded.unstructured++
      continue
    }
    const key = `${verdict}:${reason}`
    const g = groups.get(key) ?? {
      verdict,
      reason,
      cases: new Set<string>(),
      apps: new Set<string>(),
    }
    g.cases.add(caseKey)
    g.apps.add(app)
    groups.set(key, g)
  }
  const clusters = [...groups.values()]
    .map(g => ({
      id: clusterId(g.verdict, g.reason),
      verdict: g.verdict,
      reason: g.reason,
      bugCount: g.cases.size,
      appCount: g.apps.size,
      apps: [...g.apps].sort(),
    }))
    .sort((a, b) => b.bugCount - a.bugCount || b.appCount - a.appCount || a.id.localeCompare(b.id))
  return {
    cases: rows.length,
    misses: clusters.reduce((n, c) => n + c.bugCount, 0),
    excluded,
    clusters,
  }
}

function councilBrief(
  c: ProofGtCluster,
  lease: string,
  why: CouncilReason,
  mapped: string | null,
): string {
  const whyLine: Record<CouncilReason, string> = {
    unmapped: 'No single owning Guardian module is mapped for this reject code.',
    mapped_module_missing: `The mapped owning module \`${mapped}\` no longer exists at this HEAD.`,
    kernel_or_human_gate: `The mapped owning module \`${mapped}\` is kernel or human-gated, so it needs a design decision first.`,
  }
  return [
    `# Stream \`${c.id}\`: Proof-GT mini-council (\`${c.verdict}\` / \`${c.reason}\`)`,
    '',
    '## Goal',
    `Foundry's latest Proof-GT replay leaves ${plural(c.bugCount, 'ground-truth bug')} across ` +
      `${plural(c.appCount, 'app')} unconfirmed with verdict \`${c.verdict}\` and reject code \`${c.reason}\`. ` +
      `${whyLine[why]} Convene a mini-council and record one design decision: which universal host primitive or ` +
      'prompt capability closes this mechanism on every framework, with no app-specific patch, wordlist or heuristic table.',
    '',
    '## Cluster facts',
    `- Cluster id: \`${c.id}\` (deterministic; re-runs dedupe on it)`,
    `- Verdict: \`${c.verdict}\``,
    `- Reject code: \`${c.reason}\``,
    `- Ground-truth bugs: ${c.bugCount}`,
    `- Distinct apps: ${c.appCount}`,
    `- Affected apps: ${c.apps.map(a => `\`${a}\``).join(', ')}`,
    '',
    '## Bitter-Lesson design questions',
    '1. Could a strong human researcher with general tools (read source, `kovo.get`, `kovo.browser`, `prove`) ' +
      'confirm these bugs today? If yes, which prompt or primitive gap stops the agent; if no, which ' +
      'framework-agnostic host primitive is missing?',
    `2. Is \`${c.reason}\` absent host-attested evidence (a host producer gap) or a kernel acceptance rule narrower ` +
      'than the oracle spec (a kernel change under R3-05 review)?',
    '3. Which existing shared module should own the fix, and which dual path or heuristic does it retire?',
    '4. Which clean-twin negative control keeps the 0.0% false-positive bar when the fix lands?',
    '',
    '## Strictly Scoped File Lease',
    `- \`${lease}\``,
    '',
    '## Deliverable',
    '- Write the decision to the leased design note: owning module(s), primitive shape, negative controls, and the ' +
      'follow-up `recall` backlog rows to file with `node scripts/coord-backlog.mts add`.',
    '- The note is public: name apps only with synthetic labels (`app-a`, `app-b`); the affected-app list stays in ' +
      'this host-local brief.',
    '- No product code changes in this stream.',
    '',
    '## Verification',
    WORKER_SELF_CHECK_VERIFICATION_LINE,
    `- On landing, the coordinator closes this item: \`node scripts/coord-backlog.mts done ${c.id} --sha <sha>\`.`,
    '',
  ].join('\n')
}

/** The dispatcher's own brief lint (Claude rules, as the drainer applies them to remote Opus jobs). */
function lintBrief(stream: string, text: string): string | null {
  const [verdict] = lintDispatchJobs([{ stream, promptFile: `<${stream}.md>` }], {
    isClaudeJob: () => true,
    readFile: () => text,
  }).jobs
  if (verdict?.status === 'pass') return null
  return `${verdict?.status ?? 'missing'}: ${(verdict?.findings ?? []).map(f => `${f.id}@L${f.line}`).join(', ')}`
}

function planClusters(
  clusters: readonly ProofGtCluster[],
  items: readonly BacklogItem[],
  o: { minClusterSize: number; outDir: string; kernelManifest: ReadonlySet<string>; at: string },
): { outcomes: Outcome[]; planned: Planned[] } {
  const outcomes: Outcome[] = []
  const planned: Planned[] = []
  for (const c of clusters) {
    const tracked = items.find(i => i.id === c.id)
    if (tracked !== undefined) {
      outcomes.push({ kind: 'skipped', reason: 'already_tracked', detail: tracked.status })
      continue
    }
    const base = {
      id: c.id,
      source: SOURCE,
      track: RECALL_TRACK,
      priority: 'p0',
      urgency: 'pull',
      defect: 'missed_finding',
      ref: `${REF_PREFIX}${c.id}`,
    }
    const mapped = MODULE_BY_REASON[c.reason] ?? null
    const gated =
      mapped !== null &&
      (o.kernelManifest.has(mapped.module) ||
        KERNEL_DIRS.some(d => under(mapped.module, d)) ||
        HUMAN_GATED.some(d => under(mapped.module, d)))
    const present = mapped !== null && existsSync(join(REPO_DIR, mapped.module))
    // One live row per owning module: an open/claimed row (or a higher-ranked cluster this run) already holds it.
    const inFlight =
      mapped === null
        ? undefined
        : (items.find(i => i.status !== 'done' && i.files.some(f => under(mapped.module, f)))?.id ??
          planned.find(p => p.input.files.includes(mapped.module))?.cluster.id)
    if (inFlight !== undefined) {
      outcomes.push({ kind: 'skipped', reason: 'lease_in_flight', detail: inFlight })
      continue
    }
    let outcome: Outcome
    let plan: Planned
    if (mapped !== null && present && !gated) {
      const summary =
        `Proof-GT cluster \`${c.id}\`: ${plural(c.bugCount, 'ground-truth bug')} across ${plural(c.appCount, 'app')} ` +
        `end \`${c.verdict}\` with reject code \`${c.reason}\`; strengthen the ${mapped.mechanism} host primitive ` +
        `in \`${mapped.module}\` so it attests this premise on every framework, holding the 0.0% clean-twin FP bar.`
      const input = validateInput({ ...base, files: [mapped.module], summary }, REPO_DIR)
      const text = generatedBrief({
        ...input,
        id: c.id,
        status: 'open',
        createdAt: o.at,
        updatedAt: o.at,
      })
      const lint = lintBrief(c.id, text)
      if (lint !== null) {
        outcomes.push({ kind: 'skipped', reason: 'brief_lint_failed', detail: lint })
        continue
      }
      outcome = { kind: 'direct', action: 'would_add', module: mapped.module }
      plan = { cluster: c, input, brief: null }
    } else {
      if (c.bugCount < o.minClusterSize) {
        outcomes.push({
          kind: 'skipped',
          reason: 'below_min_cluster_size',
          detail: `${c.bugCount} < ${o.minClusterSize}`,
        })
        continue
      }
      const why: CouncilReason =
        mapped === null ? 'unmapped' : present ? 'kernel_or_human_gate' : 'mapped_module_missing'
      const slug = c.id.slice(ID_PREFIX.length)
      const lease = `docs/proof-gt-cluster-${slug}.md`
      const path = join(o.outDir, `cluster-${slug}.md`)
      const text = councilBrief(c, lease, why, mapped?.module ?? null)
      const lint = lintBrief(c.id, text)
      if (lint !== null) {
        outcomes.push({ kind: 'skipped', reason: 'brief_lint_failed', detail: lint })
        continue
      }
      const summary =
        `Proof-GT mini-council \`${c.id}\`: ${plural(c.bugCount, 'ground-truth bug')} across ` +
        `${plural(c.appCount, 'app')} end \`${c.verdict}\` with reject code \`${c.reason}\` (${why}); ` +
        `decide the owning universal host primitive per brief cluster-${slug}.md.`
      const input = validateInput({ ...base, files: [lease], summary, briefPath: path }, REPO_DIR)
      outcome = { kind: 'council', action: 'would_add', councilReason: why, briefPath: path, lease }
      plan = { cluster: c, input, brief: { path, text } }
    }
    outcomes.push(outcome)
    planned.push(plan)
  }
  return { outcomes, planned }
}

type RunResult =
  | { action: 'skip'; reason: 'no_proof_gt_snapshot' }
  | { action: 'ok'; clustering: ProofGtClustering; outcomes: Outcome[]; added: number }

function run(o: Options, now: Date): RunResult {
  let text: string
  try {
    text = readFileSync(o.input, 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT')
      return { action: 'skip', reason: 'no_proof_gt_snapshot' }
    throw err
  }
  let report: unknown
  try {
    report = JSON.parse(text)
  } catch (err) {
    throw new ReportShapeError(
      `malformed Proof-GT JSON: ${err instanceof Error ? err.message : String(err)}`,
    )
  }
  const clustering = clusterProofGtMisses(report)
  const backlog = join(o.stateDir, BACKLOG_FILENAME)
  const plan = {
    minClusterSize: o.minClusterSize,
    outDir: o.outDir,
    kernelManifest: loadKernelManifest(REPO_DIR),
    at: now.toISOString(),
  }
  if (o.dryRun) {
    const { outcomes } = planClusters(clustering.clusters, readBacklog(backlog), plan)
    return { action: 'ok', clustering, outcomes, added: 0 }
  }
  const { outcomes, added } = mutateBacklog(backlog, items => {
    const { outcomes, planned } = planClusters(clustering.clusters, items, plan)
    let next = items
    for (const p of planned) {
      if (p.brief !== null) writeGeneratedBrief(p.brief.path, p.brief.text)
      const res = addItem(next, p.input, plan.at)
      if (res.action !== 'added' || res.item.id !== p.cluster.id)
        throw new Error(
          `coord-backlog ${res.action} cluster ${p.cluster.id} onto ${res.item.id}; expected a new row`,
        )
      next = res.items
    }
    for (const out of outcomes) if (out.kind !== 'skipped') out.action = 'added'
    return { items: planned.length > 0 ? next : null, result: { outcomes, added: planned.length } }
  })
  if (added > 0)
    signalDrainerWake({ stateDir: o.stateDir, reason: `${SOURCE}: ${plural(added, 'row')}` })
  return { action: 'ok', clustering, outcomes, added }
}

const USAGE = `usage: node scripts/proof-gt-cluster-to-backlog.mts [--input <path>] [--dry-run] [--json]
    [--min-cluster-size <n>] [--state-dir <path>] [--out-dir <path>]
  Clusters unmet Proof-GT ground truth by (verdict, reject code) and files recall/p0 pull rows on coord-backlog:
  direct rows for mapped single-module mechanisms, mini-council briefs for the rest. --dry-run writes nothing.`

function parseOptions(argv: readonly string[], env: NodeJS.ProcessEnv): Options | 'help' {
  const { values } = parseArgs({
    args: [...argv],
    options: {
      input: { type: 'string' },
      'dry-run': { type: 'boolean' },
      json: { type: 'boolean' },
      // Operator threshold from the Pillar C2 brief (default 2): smaller unmapped clusters are reported, not filed.
      'min-cluster-size': { type: 'string', default: '2' },
      'state-dir': { type: 'string' },
      'out-dir': { type: 'string' },
      help: { type: 'boolean', short: 'h' },
    },
  })
  if (values.help) return 'help'
  const min = Number(values['min-cluster-size'])
  if (!Number.isInteger(min) || min < 1)
    throw new UsageError('--min-cluster-size must be a positive integer')
  const home = env.HOME?.trim() || homedir()
  const input = resolve(values.input ?? proofGtFeedInput(env).path)
  return {
    input,
    cohort: cohortOfInput(input, env),
    dryRun: values['dry-run'] === true,
    json: values.json === true,
    minClusterSize: min,
    stateDir: resolve(values['state-dir'] ?? resolveKovoStateDir(env)),
    outDir: resolve(values['out-dir'] ?? join(home, 'runs', 'proof-gt-clusters')),
  }
}

function textReport(r: RunResult, o: Options): string {
  const { dryRun } = o
  if (r.action === 'skip') return `proof-gt-cluster: skip (${r.reason}) cohort=${o.cohort}\n`
  const { clustering: k } = r
  const head =
    `proof-gt-cluster: cohort=${o.cohort} ${k.cases} cases, ${k.misses} misses in ${k.clusters.length} clusters, ` +
    `${r.added} rows added${dryRun ? ' (dry-run)' : ''}`
  const lines = k.clusters.map((c, i) => {
    const o = r.outcomes[i]
    const tail =
      o === undefined
        ? 'unplanned'
        : o.kind === 'direct'
          ? `${o.action} direct ${o.module}`
          : o.kind === 'council'
            ? `${o.action} council (${o.councilReason}) brief=${o.briefPath}`
            : `skipped ${o.reason}${o.detail ? ` (${o.detail})` : ''}`
    return `  #${i + 1} ${c.id} bugs=${c.bugCount} apps=${c.appCount} ${tail}`
  })
  return `${[head, ...lines].join('\n')}\n`
}

function jsonReport(r: RunResult, o: Options) {
  if (r.action === 'skip')
    return {
      schema: OUTPUT_SCHEMA,
      action: r.action,
      reason: r.reason,
      cohort: o.cohort,
      dryRun: o.dryRun,
    }
  const clusters = r.clustering.clusters.map((c, i) => ({ ...c, outcome: r.outcomes[i] }))
  const councilPackages = clusters.flatMap(c =>
    c.outcome?.kind === 'council'
      ? [
          {
            id: c.id,
            verdict: c.verdict,
            reason: c.reason,
            bugCount: c.bugCount,
            appCount: c.appCount,
            apps: c.apps,
            councilReason: c.outcome.councilReason,
            briefPath: c.outcome.briefPath,
            lease: c.outcome.lease,
          },
        ]
      : [],
  )
  return {
    schema: OUTPUT_SCHEMA,
    action: r.action,
    cohort: o.cohort,
    dryRun: o.dryRun,
    minClusterSize: o.minClusterSize,
    cases: r.clustering.cases,
    misses: r.clustering.misses,
    excluded: r.clustering.excluded,
    added: r.added,
    clusters,
    councilPackages,
  }
}

async function main(
  argv: readonly string[] = process.argv.slice(2),
  env: NodeJS.ProcessEnv = process.env,
): Promise<number> {
  let o: Options | 'help'
  try {
    o = parseOptions(argv, env)
  } catch (err) {
    const parseErr =
      err instanceof UsageError ||
      (isObj(err) && String((err as { code?: unknown }).code).startsWith('ERR_PARSE_ARGS'))
    if (!parseErr) throw err
    process.stderr.write(
      `proof-gt-cluster: ${err instanceof Error ? err.message : String(err)}\n${USAGE}\n`,
    )
    return EXIT_USAGE
  }
  if (o === 'help') {
    process.stdout.write(`${USAGE}\n`)
    return 0
  }
  let r: RunResult
  try {
    r = run(o, new Date())
  } catch (err) {
    // Malformed report, unreadable backlog / kernel manifest, or an IO fault: surfaced, nothing filed.
    process.stderr.write(`proof-gt-cluster: ${err instanceof Error ? err.message : String(err)}\n`)
    return EXIT_FAIL
  }
  process.stdout.write(o.json ? `${JSON.stringify(jsonReport(r, o), null, 2)}\n` : textReport(r, o))
  if (r.action === 'skip') return 0
  for (const out of r.outcomes) {
    switch (out.kind) {
      case 'direct':
      case 'council':
        break
      case 'skipped':
        if (out.reason === 'brief_lint_failed') return EXIT_FAIL
        break
      default:
        return assertNever(out)
    }
  }
  return 0
}

if (import.meta.main) process.exitCode = await main()
