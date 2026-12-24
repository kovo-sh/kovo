/**
 * `$0 / <5s` offline live-trajectory replay: re-runs recorded live-run prove artifacts (persisted Kernel-Input
 * Snapshots) through THIS worktree's Tier 1 pure kernel and Tier 2 `lead-admission` pipeline (plus an optional Tier 2
 * judge pass) and reports, per app, the exact confirmations, reject-code histogram, and tapped / evaluated / admitted
 * lead counts. Use it before spending a live Flash container sweep on a kernel / admission / attorney change.
 * Core: `scripts/lib/live-trajectory-replay.mts` (it imports the production kernel + admission; nothing duplicated).
 *
 *   node scripts/replay-live-flash-trajectory.mts (--run-dir <dir> | --input <jsonl|dir>)... [--json]
 *     [--out <report.json>] [--diff <baseline.json>] [--fail-on-regression]
 *     [--judge-mode none|stub --repo <dir> [--judge-citations <citations.json>]]
 *
 * `--judge-mode none` (default) is pure and `$0`. `stub` runs the production judged pass (`runTier2JudgedPass`: case
 * file from each replayed capsule, citations resolved at `--repo`'s pinned intake commit via `git show`: its `HEAD`, or a
 * sealed snapshot of a `.git`-less tree deleted on exit) with an in-process
 * attorney that submits `EXPLICIT_RESTRICTION_VIOLATED` citing every `--judge-citations` line (a JSON array of
 * `{path,startLine,endLine}`; the host-gate ceiling). With no citations every lead abstains `no_citation`.
 *
 * Exit 0 ok, 1 when `--fail-on-regression` and `--diff` lost a confirmation or an admitted lead, 2 usage / input error.
 */
import { brandPhase2AbortSignal } from '../src/server/core/lifecycle/phase-signals.ts'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { parseArgs } from 'node:util'
import {
  pinRepoIntake,
  releaseRepoIntake,
  type SpanCitation,
} from '../src/server/verify/policy-corroboration/span-attestor.ts'
import { redact } from '../src/server/redact.ts'
import { atomicWriteJsonSync } from './lib/atomic-json.mts'
import { resolveKovoTmpDir } from './lib/kovo-tmpdir.mjs'
import {
  emptyMetrics,
  type JudgeConfig,
  LIVE_TRAJECTORY_REPLAY_SCHEMA,
  replayLiveTrajectories,
  type ReplayMetrics,
  type ReplayReport,
  stubAttorney,
} from './lib/live-trajectory-replay.mts'

const USAGE =
  'Usage: node scripts/replay-live-flash-trajectory.mts (--run-dir <dir> | --input <jsonl|dir>)... [--json] ' +
  '[--out <report.json>] [--diff <baseline.json>] [--fail-on-regression] [--judge-mode none|stub] ' +
  '[--repo <dir>] [--judge-citations <citations.json>]'

class UsageError extends Error {}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

const JUDGE_MODES = ['none', 'stub'] as const
type JudgeMode = (typeof JUDGE_MODES)[number]
const isJudgeMode = (v: string): v is JudgeMode => (JUDGE_MODES as readonly string[]).includes(v)

/** Fail-closed decode of a `--judge-citations` file (every citation names a path and a 1-based line range). */
function readJudgeCitations(path: string): SpanCitation[] {
  let doc: unknown
  try {
    doc = JSON.parse(readFileSync(path, 'utf8'))
  } catch (err) {
    throw new UsageError(`--judge-citations ${path}: ${(err as Error).message}`)
  }
  if (!Array.isArray(doc)) throw new UsageError(`--judge-citations ${path}: expected a JSON array`)
  return doc.map((c: unknown, i) => {
    const r = c as { path?: unknown; startLine?: unknown; endLine?: unknown } | null
    if (
      typeof r?.path !== 'string' ||
      !Number.isInteger(r.startLine) ||
      !Number.isInteger(r.endLine)
    )
      throw new UsageError(`--judge-citations ${path}[${i}]: expected { path, startLine, endLine }`)
    return { path: r.path, startLine: r.startLine as number, endLine: r.endLine as number }
  })
}

async function judgeConfigOf(values: {
  'judge-mode'?: string
  repo?: string
  'judge-citations'?: string
}): Promise<JudgeConfig> {
  const mode = values['judge-mode'] ?? 'none'
  if (!isJudgeMode(mode)) throw new UsageError(`--judge-mode ${mode}: expected none|stub`)
  if (mode === 'none') {
    if (values.repo !== undefined || values['judge-citations'] !== undefined)
      throw new UsageError('--repo / --judge-citations need --judge-mode stub')
    return { mode }
  }
  if (values.repo === undefined) throw new UsageError(`--judge-mode ${mode} needs --repo <dir>`)
  const pin = await pinRepoIntake(
    resolve(values.repo),
    resolveKovoTmpDir(),
    brandPhase2AbortSignal(new AbortController().signal),
  )
  if (pin.kind === 'unpinned')
    throw new UsageError(`--repo ${values.repo}: no intake commit (${pin.detail})`)
  process.once('exit', () => releaseRepoIntake(pin))
  const citations =
    values['judge-citations'] === undefined ? [] : readJudgeCitations(values['judge-citations'])
  return { mode, attorney: stubAttorney(citations), repo: pin.repo }
}

// ------------------------------------------------------------------------------------------------
// Baseline diff
// ------------------------------------------------------------------------------------------------

const DIFFED_METRICS = [
  'provesTotal',
  'tier1Confirmed',
  'tier1Rejected',
  'unreadableSnapshots',
  'tier2Tapped',
  'tier2Evaluated',
  'tier2Admitted',
  'tier2JudgedConfirmed',
] as const satisfies readonly (keyof ReplayMetrics)[]

interface MetricDelta {
  readonly app: string
  readonly metric: DiffedMetric
  readonly before: number
  readonly after: number
}

interface ReplayDiff {
  readonly baseline: string
  readonly deltas: readonly MetricDelta[]
  readonly newlyConfirmed: readonly string[]
  readonly newlyAdmitted: readonly string[]
  /** Recorded confirmations / admissions the baseline had and the current code no longer produces. */
  readonly lostConfirmed: readonly string[]
  readonly lostAdmitted: readonly string[]
  readonly regressions: number
}

/** Fail-closed decode of a baseline report written by this harness (`--out`). */
function readBaselineText(path: string): string {
  try {
    return readFileSync(path, 'utf8')
  } catch (err) {
    throw new UsageError(`--diff ${path}: ${(err as Error).message}`)
  }
}

/** The fields a baseline row is diffed on (a full `ReplayMetrics` row is one). */
type DiffedMetric = (typeof DIFFED_METRICS)[number]
type DiffRow = Pick<ReplayMetrics, 'app' | DiffedMetric | 'tier1ConfirmedIds' | 'tier2AdmittedIds'>
interface DiffReport {
  readonly apps: readonly DiffRow[]
  readonly overall: DiffRow
}

const stringList = (v: unknown): string[] | null =>
  Array.isArray(v) && v.every(x => typeof x === 'string') ? v : null

/** Fail-closed decode of one metrics row: every diffed count and both id lists must be present and well typed. */
function diffRowOf(v: unknown, where: string): DiffRow {
  const confirmed = isRecord(v) ? stringList(v.tier1ConfirmedIds) : null
  const admitted = isRecord(v) ? stringList(v.tier2AdmittedIds) : null
  if (!isRecord(v) || typeof v.app !== 'string' || !confirmed || !admitted)
    throw new UsageError(`--diff ${where}: malformed metrics row`)
  const count = (k: DiffedMetric): number => {
    const n = v[k]
    if (typeof n !== 'number' || !Number.isInteger(n))
      throw new UsageError(`--diff ${where}: metrics row ${v.app} has no integer ${k}`)
    return n
  }
  const counts = Object.fromEntries(DIFFED_METRICS.map(k => [k, count(k)])) as Record<
    DiffedMetric,
    number
  >
  return { app: v.app, ...counts, tier1ConfirmedIds: confirmed, tier2AdmittedIds: admitted }
}

/** Fail-closed decode of a baseline report written by this harness (`--out`). */
function parseBaselineReport(text: string, where: string): DiffReport {
  let doc: unknown
  try {
    doc = JSON.parse(text)
  } catch (err) {
    throw new UsageError(`--diff ${where}: unreadable report (${(err as Error).message})`)
  }
  if (!isRecord(doc) || doc.schema !== LIVE_TRAJECTORY_REPLAY_SCHEMA)
    throw new UsageError(`--diff ${where}: not a ${LIVE_TRAJECTORY_REPLAY_SCHEMA} report`)
  if (!Array.isArray(doc.apps)) throw new UsageError(`--diff ${where}: report has no apps array`)
  return { apps: doc.apps.map(r => diffRowOf(r, where)), overall: diffRowOf(doc.overall, where) }
}

const minus = (a: readonly string[], b: readonly string[]): string[] => {
  const drop = new Set(b)
  return a.filter(x => !drop.has(x))
}

/** Per-app + overall metric deltas (changed only; the headline Tier 1 / Tier 2 counts always) and id-level churn. */
function diffReports(baselinePath: string, before: DiffReport, after: DiffReport): ReplayDiff {
  const beforeApps = new Map(before.apps.map(a => [a.app, a]))
  const afterApps = new Map(after.apps.map(a => [a.app, a]))
  const names = [...new Set([...beforeApps.keys(), ...afterApps.keys()])].sort()
  const rowOf = (m: ReadonlyMap<string, DiffRow>, n: string): DiffRow => m.get(n) ?? emptyMetrics(n)
  const rows: (readonly [string, DiffRow, DiffRow])[] = [
    ...names.map(n => [n, rowOf(beforeApps, n), rowOf(afterApps, n)] as const),
    ['TOTAL', before.overall, after.overall],
  ]
  const deltas: MetricDelta[] = []
  for (const [app, b, a] of rows) {
    for (const metric of DIFFED_METRICS) {
      const headline =
        app === 'TOTAL' && (metric === 'tier1Confirmed' || metric === 'tier2Admitted')
      if (headline || b[metric] !== a[metric])
        deltas.push({ app, metric, before: b[metric], after: a[metric] })
    }
  }
  const lostConfirmed = minus(before.overall.tier1ConfirmedIds, after.overall.tier1ConfirmedIds)
  const lostAdmitted = minus(before.overall.tier2AdmittedIds, after.overall.tier2AdmittedIds)
  return {
    baseline: baselinePath,
    deltas,
    newlyConfirmed: minus(after.overall.tier1ConfirmedIds, before.overall.tier1ConfirmedIds),
    newlyAdmitted: minus(after.overall.tier2AdmittedIds, before.overall.tier2AdmittedIds),
    lostConfirmed,
    lostAdmitted,
    regressions: lostConfirmed.length + lostAdmitted.length,
  }
}

// ------------------------------------------------------------------------------------------------
// Rendering
// ------------------------------------------------------------------------------------------------

const cell = (v: string | number): string => String(v).replaceAll('|', '\\|')
const row = (cells: readonly (string | number)[]): string => `| ${cells.map(cell).join(' | ')} |`

function appRow(m: ReplayMetrics, judged: boolean): string {
  const top = m.topRejects[0]
  return row([
    m.app,
    m.provesTotal,
    m.tier1Confirmed,
    m.tier1Rejected,
    m.unreadableSnapshots,
    m.unsupportedSnapshots,
    m.tier2Tapped,
    m.tier2Evaluated,
    m.tier2Admitted,
    ...(judged ? [`${m.tier2JudgedConfirmed}/${m.tier2JudgedRejected}`] : []),
    top ? `${top.code} (${top.count})` : '-',
  ])
}

function renderReport(report: ReplayReport): string {
  const judged = report.judgeMode !== 'none'
  const head = [
    'app',
    'proves',
    't1 confirmed',
    't1 rejected',
    'unreadable',
    'unsupported',
    't2 tapped',
    't2 evaluated',
    't2 admitted',
    ...(judged ? ['judged ok/no'] : []),
    'top reject',
  ]
  const lines = [
    `## Live-trajectory replay (judge: ${report.judgeMode}, tier2 witnesses: ${report.tier2WitnessSource}, ` +
      `${report.wallMs} ms)`,
    '',
    row(head),
    row(head.map(() => '---')),
    ...report.apps.map(a => appRow(a, judged)),
    appRow(report.overall, judged),
  ]
  const o = report.overall
  if (o.provesTotal === 0)
    lines.push('', 'No recorded kernel-input snapshots found (nothing to replay).')
  if (o.unreadableSnapshots > 0)
    lines.push('', `UNREADABLE ${o.unreadableSnapshots}: ${JSON.stringify(o.unreadableReasons)}`)
  for (const e of report.inputErrors) lines.push(`INPUT_ERROR ${e.path}: ${e.reason}`)
  if (Object.keys(o.tier2AdmittedByReason).length > 0)
    lines.push('', `t2 admitted by reason: ${JSON.stringify(o.tier2AdmittedByReason)}`)
  if (Object.keys(o.tier2DropReasons).length > 0)
    lines.push(`t2 drop reasons: ${JSON.stringify(o.tier2DropReasons)}`)
  if (judged) lines.push(`judge outcomes: ${JSON.stringify(o.tier2JudgeOutcomes)}`)
  return lines.join('\n')
}

function renderDiff(d: ReplayDiff): string {
  const lines = [
    `## Diff vs ${d.baseline}`,
    '',
    row(['app', 'metric', 'before', 'after', 'delta']),
    row(['---', '---', '---', '---', '---']),
    ...d.deltas.map(x => {
      const delta = x.after - x.before
      return row([x.app, x.metric, x.before, x.after, delta > 0 ? `+${delta}` : String(delta)])
    }),
    '',
  ]
  const ids = (label: string, list: readonly string[]) => {
    if (list.length > 0) lines.push(`${label} (${list.length}):`, ...list.map(id => `  - ${id}`))
  }
  ids('Newly confirmed', d.newlyConfirmed)
  ids('Newly admitted', d.newlyAdmitted)
  ids('REGRESSION lost confirmation', d.lostConfirmed)
  ids('REGRESSION lost admitted lead', d.lostAdmitted)
  lines.push(d.regressions === 0 ? 'No regressions.' : `REGRESSIONS: ${d.regressions}`)
  return lines.join('\n')
}

// ------------------------------------------------------------------------------------------------
// Main
// ------------------------------------------------------------------------------------------------

async function main(): Promise<number> {
  let parsed
  try {
    parsed = parseArgs({
      options: {
        'run-dir': { type: 'string', multiple: true },
        input: { type: 'string', multiple: true },
        'judge-mode': { type: 'string' },
        repo: { type: 'string' },
        'judge-citations': { type: 'string' },
        diff: { type: 'string' },
        out: { type: 'string' },
        json: { type: 'boolean' },
        'fail-on-regression': { type: 'boolean' },
        help: { type: 'boolean', short: 'h' },
      },
    })
  } catch (err) {
    throw new UsageError((err as Error).message)
  }
  const { values } = parsed
  if (values.help) {
    process.stdout.write(`${USAGE}\n`)
    return 0
  }
  const runDirs = values['run-dir'] ?? []
  const inputs = values.input ?? []
  if (runDirs.length + inputs.length === 0)
    throw new UsageError('need at least one --run-dir or --input')
  if (values['fail-on-regression'] && values.diff === undefined)
    throw new UsageError('--fail-on-regression needs --diff <baseline.json>')
  const judge = await judgeConfigOf(values)
  const baseline =
    values.diff === undefined
      ? null
      : parseBaselineReport(readBaselineText(values.diff), values.diff)
  const report = await replayLiveTrajectories({ runDirs, inputs, judge })
  const diff = baseline && values.diff ? diffReports(values.diff, baseline, report) : null
  if (values.out !== undefined) atomicWriteJsonSync(resolve(values.out), report)
  if (values.json) process.stdout.write(`${JSON.stringify(diff ? { ...report, diff } : report)}\n`)
  else process.stdout.write(`${renderReport(report)}${diff ? `\n\n${renderDiff(diff)}` : ''}\n`)
  return values['fail-on-regression'] && diff && diff.regressions > 0 ? 1 : 0
}

try {
  process.exitCode = await main()
} catch (error) {
  const msg = redact(error instanceof Error ? error.message : String(error))
  process.stderr.write(
    `replay-live-flash-trajectory: ${msg}\n${error instanceof UsageError ? `${USAGE}\n` : ''}`,
  )
  process.exitCode = 2
}
