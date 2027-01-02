/**
 * `$0` offline replay of recorded kernel inputs: re-judges every persisted `kernel_input_snapshots` row of retained live
 * runs on THIS worktree's kernel (`lib/kis-replay-core.mts`, read-only) and reports, per app, how many recorded
 * rejections now confirm (flips), how many recorded confirmations now reject (regressions), and which reject code
 * still vetoes the rest (`TOP_REMAINING_VETO`; `vetoShifts` counts rejections whose code changed — a hidden 2nd-layer
 * veto behind a fixed first one). Run it before spending a live Canary smoke on a kernel/prove fix.
 *
 * `outcome` says whether the corpus was fully replayed (`KisReplayOutcome`), `gaps` why not. A round the host refused
 * before any kernel ran (`hostGap`) is no gap; a round a kernel judged whose input was not saved (`capsuleLost`) is.
 *
 * Inputs: `--sqlite <db...>` and/or `--runs-dir <dir>` (every `kovo.sqlite` below it); with neither, the most recently
 * modified canary directory (`lib/kis-canary-runs-dir.mts`).
 *
 * Exits, first match wins: 2 on a usage error or an unreadable database; 1 when `--fail-on-regression` meets a
 * regression, `--fail-on-drift` a flip, regression, veto shift or refused row, or `--fail-on-fp` a clean twin that now
 * confirms; 2 under `--require-complete` (and only then) when `outcome` is not `complete`; else 0. A count of 0 false
 * positives proves nothing without clean twins, so a certifying gate passes `--require-complete --fail-on-fp`.
 *
 * `--db-link-census` instead counts, over the parity corpus plus any `--capsules` / `--sqlite` / `--runs-dir` recording,
 * how many DB brackets the kernel's `actorLinked` guard links, and how many each schema-typing rule would unlink (see
 * `lib/db-link-census.mts`). It edits no kernel and gives no verdict: an unlinked bracket still faces every later guard.
 */
import { lstatSync } from 'node:fs'
import { relative, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { redact } from '../src/server/redact.ts'
import { runDirOf } from './bench-trajectory-digest.mts'
import { dbLinkCensus, renderCensus } from './lib/db-link-census.mts'
import type { KisCapsuleEvaluation } from './lib/kis-capsule-evaluation.mts'
import { latestCanaryRunsDir, runSqliteFiles } from './lib/kis-canary-runs-dir.mts'
import {
  type KisDrift,
  kisDriftOf,
  type KisReplaySource,
  replayKisCorpus,
} from './lib/kis-replay-core.mts'

const USAGE =
  'Usage: node scripts/check-kis-flips.mts [--sqlite <db...>] [--runs-dir <dir>] [--json] ' +
  '[--fail-on-regression] [--fail-on-drift] [--fail-on-fp] [--require-complete]\n' +
  '       node scripts/check-kis-flips.mts --db-link-census [--capsules <file|dir|glob>...] [--sqlite <db...>] ' +
  '[--runs-dir <dir>] [--json]'

interface KisFlipChange {
  readonly app: string
  readonly kind: Exclude<KisDrift, 'none'>
  readonly runId: string | null
  readonly oracle: string
  readonly opId: string | null
  readonly beforeRejectCode: string | null
  readonly afterRejectCode: string | null
}

/** The table's counts of one app; the whole corpus's own are the replay core's totals. */
const appTally = () => ({
  snapshots: 0,
  beforeConfirmed: 0,
  afterConfirmed: 0,
  flips: 0,
  regressions: 0,
  vetoShifts: 0,
  remainingVetoes: {} as Record<string, number>,
})
type AppTally = ReturnType<typeof appTally>

const DRIFT_COUNT = {
  flip: 'flips',
  regression: 'regressions',
  veto_shift: 'vetoShifts',
} as const satisfies Record<KisFlipChange['kind'], keyof AppTally>

const bump = (m: Record<string, number>, key: string, n = 1): void => {
  m[key] = (m[key] ?? 0) + n
}

/** Count one re-judged row; its change, or `null` when the verdict held. */
function tallyEvaluated(
  app: string,
  t: AppTally,
  { before, after, rowId, snapshot }: Extract<KisCapsuleEvaluation, { kind: 'evaluated' }>,
): KisFlipChange | null {
  if (before.kind === 'confirmed') ++t.beforeConfirmed
  if (after.kind === 'confirmed') ++t.afterConfirmed
  else bump(t.remainingVetoes, after.rejectCode)
  const kind = kisDriftOf(before, after)
  if (kind === 'none') return null
  ++t[DRIFT_COUNT[kind]]
  return {
    ...{ app, kind, runId: rowId.runId, oracle: snapshot.oracle, opId: snapshot.opId },
    beforeRejectCode: before.kind === 'rejected' ? before.rejectCode : null,
    afterRejectCode: after.kind === 'rejected' ? after.rejectCode : null,
  }
}

const topVeto = (v: Record<string, number>): string | null =>
  Object.entries(v).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))[0]?.[0] ?? null

async function checkKisFlips(inputs: {
  readonly sqlite: readonly string[]
  readonly runsDir: string | null
}) {
  const sources: Extract<KisReplaySource, { kind: 'sqlite' }>[] = inputs.sqlite.map(p => ({
    kind: 'sqlite',
    path: resolve(p),
    root: process.cwd(),
  }))
  if (inputs.runsDir !== null) {
    const root = resolve(inputs.runsDir)
    for (const path of runSqliteFiles(root)) sources.push({ kind: 'sqlite', path, root })
  }
  const appOf = new Map<string, string>()
  const byApp = new Map<string, AppTally>()
  for (const { path, root } of sources) {
    if (!lstatSync(path, { throwIfNoEntry: false })?.isFile())
      throw new Error(`Not a sqlite file: ${path}`)
    const app = relative(root, runDirOf(path)) || runDirOf(path)
    appOf.set(path, app)
    byApp.set(app, appTally())
  }
  const changes: KisFlipChange[] = []
  const integrityReasons: Record<string, number> = {}
  const unreadable: { source: string; detail: string }[] = []
  const { kind: outcome, report } = await replayKisCorpus(sources, event => {
    if (event.kind === 'input_gap' && event.reason === 'unreadable')
      unreadable.push({ source: event.source, detail: event.detail })
    if (event.kind !== 'capsule') return
    const e = event.evaluation
    const app = appOf.get(e.rowId.source)!
    const t = byApp.get(app)!
    ++t.snapshots
    if (e.kind === 'integrity_rejected') bump(integrityReasons, e.reason)
    if (e.kind !== 'evaluated') return
    const change = tallyEvaluated(app, t, e)
    if (change !== null) changes.push(change)
  })
  const remainingVetoes: Record<string, number> = {}
  const apps = [...byApp.keys()].sort().map(app => {
    const t = byApp.get(app)!
    for (const [code, n] of Object.entries(t.remainingVetoes)) bump(remainingVetoes, code, n)
    return { app, ...t, topRemainingVeto: topVeto(t.remainingVetoes) }
  })
  return {
    replayUnit: 'kernel_input_snapshot',
    outcome,
    gaps: report.gaps,
    apps,
    cohorts: report.cohorts,
    totals: { ...report.totals, remainingVetoes, topRemainingVeto: topVeto(remainingVetoes) },
    integrityReasons,
    unreadable: unreadable.map(u => ({ ...u, isDatabase: appOf.has(u.source) })),
    changes,
  } as const
}

type Report = Awaited<ReturnType<typeof checkKisFlips>>

function render(report: Report): string {
  const head = [
    'APP',
    'SNAPSHOTS',
    'BEFORE_CONFIRMED',
    'AFTER_CONFIRMED',
    'FLIPPED',
    'REGRESSIONS',
    'TOP_REMAINING_VETO',
  ]
  const row = (label: string, c: AppTally & { readonly topRemainingVeto: string | null }) => {
    const veto =
      c.topRemainingVeto === null
        ? '-'
        : `${c.topRemainingVeto} (${c.remainingVetoes[c.topRemainingVeto]})`
    return [
      label,
      c.snapshots,
      c.beforeConfirmed,
      c.afterConfirmed,
      c.flips,
      c.regressions,
      veto,
    ].map(String)
  }
  const rows = [head, ...report.apps.map(a => row(a.app, a)), row('TOTAL', report.totals)]
  const widths = head.map((_, i) => Math.max(...rows.map(r => r[i]!.length)))
  const lines = rows.map(r =>
    r
      .map((cell, i) => cell.padEnd(widths[i]!))
      .join('  ')
      .trimEnd(),
  )
  const { totals } = report
  if (totals.snapshots === 0)
    lines.push('No kernel_input_snapshots rows found (nothing to replay).')
  if (totals.integrityRejected + totals.unsupportedOracle > 0) {
    const reasons = Object.entries(report.integrityReasons).map(([reason, n]) => `${reason} ${n}`)
    lines.push(
      `Not replayed: ${totals.integrityRejected} refused (${reasons.join(', ') || 'none'}), ` +
        `${totals.unsupportedOracle} unsupported snapshots.`,
    )
  }
  if (totals.hostGap > 0)
    lines.push(`Host gaps (no kernel verdict to replay): ${totals.hostGap} snapshots.`)
  if (totals.kernelDirect > 0)
    lines.push(
      `Codec-less kernel rounds (no recorded input to replay): ${totals.kernelDirect} snapshots.`,
    )
  if (totals.capsuleLost > 0)
    lines.push(`Kernel rounds whose capsule was not saved: ${totals.capsuleLost} snapshots.`)
  for (const c of report.changes) {
    lines.push(
      `${c.kind.toUpperCase()} ${c.app} ${c.oracle} ${c.opId ?? '-'}: ${c.beforeRejectCode ?? 'confirmed'} -> ` +
        `${c.afterRejectCode ?? 'confirmed'}`,
    )
  }
  for (const u of report.unreadable) lines.push(`Unreadable: ${u.source}: ${u.detail}`)
  const perCohort = report.cohorts.map(
    c => `${c.cohort} ${c.cleanTwinFPs}/${c.cleanTwinSnapshotsEvaluated}`,
  )
  lines.push(
    `Clean-twin false positives: ${totals.cleanTwinFPs}/${totals.cleanTwinSnapshotsEvaluated} ` +
      `(${perCohort.join(', ') || 'no cohort'})`,
    `Replay outcome: ${report.outcome}${report.gaps.length > 0 ? ` (${report.gaps.join(', ')})` : ''}`,
  )
  return lines.join('\n')
}

interface Gates {
  readonly failOnRegression: boolean
  readonly failOnDrift: boolean
  readonly failOnFp: boolean
  readonly requireComplete: boolean
}

function exitCodeOf({ totals, changes, outcome, unreadable }: Report, gates: Gates): 0 | 1 | 2 {
  // A database that cannot be read is an input error, with or without a gate.
  if (unreadable.some(u => u.isDatabase)) return 2
  if (gates.failOnDrift && changes.length + totals.integrityRejected > 0) return 1
  if (gates.failOnRegression && totals.regressions > 0) return 1
  if (gates.failOnFp && totals.cleanTwinFPs > 0) return 1
  return gates.requireComplete && outcome !== 'complete' ? 2 : 0
}

async function run(args: string[]): Promise<number> {
  const { values, positionals } = parseArgs({
    args,
    options: {
      sqlite: { type: 'string', multiple: true },
      'runs-dir': { type: 'string' },
      json: { type: 'boolean' },
      'fail-on-regression': { type: 'boolean' },
      'fail-on-drift': { type: 'boolean' },
      'fail-on-fp': { type: 'boolean' },
      'require-complete': { type: 'boolean' },
      'db-link-census': { type: 'boolean' },
      capsules: { type: 'string', multiple: true },
      help: { type: 'boolean', short: 'h' },
    },
    allowPositionals: true,
  })
  if (values.help) {
    process.stdout.write(
      `${USAGE}\nReplays persisted kernel-input snapshots against the current kernel at $0.\n`,
    )
    return 0
  }
  const gates: Gates = {
    failOnRegression: values['fail-on-regression'] === true,
    failOnDrift: values['fail-on-drift'] === true,
    failOnFp: values['fail-on-fp'] === true,
    requireComplete: values['require-complete'] === true,
  }
  // `--sqlite a b` (shell-glob friendly): bare positionals are sqlite paths too.
  const sqlite = [...(values.sqlite ?? []), ...positionals]
  let runsDir = values['runs-dir'] ?? null
  if (values['db-link-census']) {
    if (Object.values(gates).includes(true))
      throw new Error(
        '--db-link-census reports counts only: it takes no --fail-on-* or --require-complete gate',
      )
    const paths = [...sqlite, ...(runsDir === null ? [] : [runsDir]), ...(values.capsules ?? [])]
    const census = dbLinkCensus(paths)
    process.stdout.write(`${values.json ? JSON.stringify(census) : renderCensus(census)}\n`)
    return 0
  }
  if (values.capsules !== undefined) throw new Error('--capsules needs --db-link-census')
  if (sqlite.length === 0 && runsDir === null) {
    runsDir = latestCanaryRunsDir()
    if (runsDir === null)
      throw new Error('no --sqlite/--runs-dir given and no canary run directory')
  }
  const report = await checkKisFlips({ sqlite, runsDir })
  process.stdout.write(`${values.json ? JSON.stringify({ runsDir, ...report }) : render(report)}\n`)
  for (const u of report.unreadable)
    process.stderr.write(`check-kis-flips: unreadable ${redact(`${u.source}: ${u.detail}`)}\n`)
  return exitCodeOf(report, gates)
}

/** The CLI on `argv`; returns its exit code. */
export async function main(argv: readonly string[]): Promise<number> {
  try {
    return await run([...argv])
  } catch (error) {
    process.stderr.write(
      `check-kis-flips: ${redact(error instanceof Error ? error.message : String(error))}\n${USAGE}\n`,
    )
    return 2
  }
}

if (import.meta.main) process.exitCode = await main(process.argv.slice(2))
