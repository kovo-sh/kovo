/**
 * `$0 / <5s` live-KIS counterfactual flip-check: replays every persisted `kernel_input_snapshots` row from retained
 * live runs against THIS worktree's kernel (`evaluateSnapshot`, read-only) and reports, per app, how many recorded
 * rejections now confirm (flips), how many recorded confirmations now reject (regressions), and which reject code
 * still vetoes the rest (`TOP_REMAINING_VETO`; `vetoShifts` counts rejections whose code changed — a hidden 2nd-layer
 * veto behind a fixed first one). Run it before spending a live Canary smoke on a kernel/prove fix.
 *
 * Inputs: `--sqlite <db...>` and/or `--runs-dir <dir>` (every `kovo.sqlite` below it); with neither, the most recently
 * modified canary directory (`lib/kis-canary-runs-dir.mts`). Exit 0 ok, 1 regression under `--fail-on-regression`, 1 any
 * drift under `--fail-on-drift` (a flip, regression or veto shift, or a snapshot that no longer reads), 2 error.
 *
 * `--db-link-census` instead counts, over the parity corpus plus any `--capsules` / `--sqlite` / `--runs-dir` recording,
 * how many DB brackets the kernel's `actorLinked` guard links, and how many each schema-typing rule would unlink (see
 * `lib/db-link-census.mts`). It edits no kernel and gives no verdict: an unlinked bracket still faces every later guard.
 */
import { lstatSync } from 'node:fs'
import { relative, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { parseArgs } from 'node:util'
import { redact } from '../src/server/redact.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import { readKernelInputSnapshot } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { sqliteKisExchangeResolvers } from '../src/server/verify/replay/kis-v3-store-codec.ts'
import { runDirOf } from './bench-trajectory-digest.mts'
import { dbLinkCensus, renderCensus } from './lib/db-link-census.mts'
import { hasTable, latestCanaryRunsDir, runSqliteFiles } from './lib/kis-canary-runs-dir.mts'

const USAGE =
  'Usage: node scripts/check-kis-flips.mts [--sqlite <db...>] [--runs-dir <dir>] [--json] ' +
  '[--fail-on-regression] [--fail-on-drift]\n' +
  '       node scripts/check-kis-flips.mts --db-link-census [--capsules <file|dir|glob>...] [--sqlite <db...>] ' +
  '[--runs-dir <dir>] [--json]'

interface KisFlipChange {
  readonly kind: 'flip' | 'regression' | 'veto_shift'
  readonly runId: string
  readonly oracle: string
  readonly opId: string | null
  readonly beforeRejectCode: string | null
  readonly afterRejectCode: string | null
}

function tally() {
  return {
    databases: 0,
    snapshots: 0,
    replayed: 0,
    beforeConfirmed: 0,
    afterConfirmed: 0,
    flipped: 0,
    regressions: 0,
    vetoShifts: 0,
    invalidSnapshots: 0,
    /** c111 W0-B: v3 rows refused because a content-addressed body is missing or fails its SHA-256 digest. */
    integrityRejectedSnapshots: 0,
    /** Legacy v1 (plain) / v2 (`kis-tagged/v1`) rows upcast on read by the single reader. */
    legacyUpcastSnapshots: 0,
    unsupportedSnapshots: 0,
    /** `custody: 'host_gap'` rows: rounds the host rejected before any kernel ran, so there is no verdict to replay. */
    hostGapSnapshots: 0,
    /** `custody: 'kernel_direct'` rows: rounds a codec-less kernel judged, so there is no recorded input to replay. */
    kernelDirectSnapshots: 0,
    /** `custody: 'kernel_capsule_lost'` rows: rounds a kernel judged whose own capsule the store did not keep. */
    kernelCapsuleLostSnapshots: 0,
    remainingVetoes: {} as Record<string, number>,
  }
}
type Tally = ReturnType<typeof tally>

function replayDatabase(path: string, t: Tally, changes: KisFlipChange[]): void {
  using db = new DatabaseSync(path, { readOnly: true })
  ++t.databases
  if (!hasTable(db, 'kernel_input_snapshots')) return
  const exchangesOf = sqliteKisExchangeResolvers(db)
  const rows = db.prepare(
    'SELECT run_id, oracle, outcome, snapshot_json FROM kernel_input_snapshots ORDER BY run_id, attempt_index, id',
  )
  for (const row of rows.iterate()) {
    ++t.snapshots
    const runId = String(row.run_id)
    const read =
      typeof row.snapshot_json === 'string'
        ? readKernelInputSnapshot(row.snapshot_json, exchangesOf(runId))
        : null
    if (
      read !== null &&
      !read.ok &&
      (read.reason === 'missing_exchange' || read.reason === 'digest_mismatch')
    )
      ++t.integrityRejectedSnapshots
    const s = read?.ok ? read.snapshot : null
    if (!s || s.oracle !== row.oracle || s.outcome !== row.outcome) {
      ++t.invalidSnapshots
      continue
    }
    if (read?.ok && read.storage !== 'v3_content_addressed') ++t.legacyUpcastSnapshots
    const after = evaluateSnapshot(s)
    if (after === null) {
      if (s.custody === 'host_gap') ++t.hostGapSnapshots
      else if (s.custody === 'kernel_direct') ++t.kernelDirectSnapshots
      else if (s.custody === 'kernel_capsule_lost') ++t.kernelCapsuleLostSnapshots
      else ++t.unsupportedSnapshots
      continue
    }
    ++t.replayed
    const before = s.verdict.confirmed
    const beforeCode = before
      ? null
      : (s.verdict.rejectedBy ?? s.verdict.reasonCode ?? s.reasonCode)
    const afterCode = after.confirmed ? null : (after.rejectedBy ?? after.reasonCode ?? 'unknown')
    if (before) ++t.beforeConfirmed
    if (after.confirmed) ++t.afterConfirmed
    else t.remainingVetoes[afterCode!] = (t.remainingVetoes[afterCode!] ?? 0) + 1
    const kind: KisFlipChange['kind'] | null =
      !before && after.confirmed
        ? 'flip'
        : before && !after.confirmed
          ? 'regression'
          : !before && beforeCode !== afterCode
            ? 'veto_shift'
            : null
    if (kind === null) continue
    if (kind === 'flip') ++t.flipped
    else if (kind === 'regression') ++t.regressions
    else ++t.vetoShifts
    changes.push({
      kind,
      runId,
      oracle: s.oracle,
      opId: s.opId,
      beforeRejectCode: beforeCode,
      afterRejectCode: afterCode,
    })
  }
}

const topVeto = (v: Record<string, number>): string | null =>
  Object.entries(v).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))[0]?.[0] ?? null

function checkKisFlips(inputs: {
  readonly sqlite: readonly string[]
  readonly runsDir: string | null
}) {
  const targets: { path: string; root: string }[] = inputs.sqlite.map(p => ({
    path: resolve(p),
    root: process.cwd(),
  }))
  if (inputs.runsDir !== null) {
    const root = resolve(inputs.runsDir)
    for (const path of runSqliteFiles(root)) targets.push({ path, root })
  }
  const byApp = new Map<string, Tally>()
  const changes: (KisFlipChange & { app: string })[] = []
  for (const { path, root } of targets) {
    if (!lstatSync(path, { throwIfNoEntry: false })?.isFile())
      throw new Error(`Not a sqlite file: ${path}`)
    const app = relative(root, runDirOf(path)) || runDirOf(path)
    let t = byApp.get(app)
    if (!t) byApp.set(app, (t = tally()))
    const local: KisFlipChange[] = []
    replayDatabase(path, t, local)
    for (const c of local) changes.push({ app, ...c })
  }
  const totals = tally()
  const apps = [...byApp.keys()].sort().map(app => {
    const t = byApp.get(app)!
    for (const k of Object.keys(totals) as (keyof Tally)[]) {
      if (k === 'remainingVetoes') {
        for (const [code, n] of Object.entries(t.remainingVetoes))
          totals.remainingVetoes[code] = (totals.remainingVetoes[code] ?? 0) + n
      } else totals[k] += t[k]
    }
    return { app, ...t, topRemainingVeto: topVeto(t.remainingVetoes) }
  })
  return {
    replayUnit: 'kernel_input_snapshot',
    apps,
    totals: { ...totals, topRemainingVeto: topVeto(totals.remainingVetoes) },
    changes,
  } as const
}

type Report = ReturnType<typeof checkKisFlips>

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
  const row = (label: string, c: Report['totals']) => {
    const veto =
      c.topRemainingVeto === null
        ? '-'
        : `${c.topRemainingVeto} (${c.remainingVetoes[c.topRemainingVeto]})`
    return [
      label,
      c.snapshots,
      c.beforeConfirmed,
      c.afterConfirmed,
      c.flipped,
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
  if (totals.invalidSnapshots + totals.unsupportedSnapshots > 0) {
    lines.push(
      `Not replayed: ${totals.invalidSnapshots} invalid (${totals.integrityRejectedSnapshots} kis_exchanges integrity), ` +
        `${totals.unsupportedSnapshots} unsupported snapshots.`,
    )
  }
  if (totals.hostGapSnapshots > 0)
    lines.push(`Host gaps (no kernel verdict to replay): ${totals.hostGapSnapshots} snapshots.`)
  if (totals.kernelDirectSnapshots > 0)
    lines.push(
      `Codec-less kernel rounds (no recorded input to replay): ${totals.kernelDirectSnapshots} snapshots.`,
    )
  if (totals.kernelCapsuleLostSnapshots > 0)
    lines.push(
      `Kernel rounds whose capsule was not saved: ${totals.kernelCapsuleLostSnapshots} snapshots.`,
    )
  for (const c of report.changes) {
    lines.push(
      `${c.kind.toUpperCase()} ${c.app} ${c.oracle} ${c.opId ?? '-'}: ${c.beforeRejectCode ?? 'confirmed'} -> ` +
        `${c.afterRejectCode ?? 'confirmed'}`,
    )
  }
  return lines.join('\n')
}

function run(args: string[]): number {
  const { values, positionals } = parseArgs({
    args,
    options: {
      sqlite: { type: 'string', multiple: true },
      'runs-dir': { type: 'string' },
      json: { type: 'boolean' },
      'fail-on-regression': { type: 'boolean' },
      'fail-on-drift': { type: 'boolean' },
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
  // `--sqlite a b` (shell-glob friendly): bare positionals are sqlite paths too.
  const sqlite = [...(values.sqlite ?? []), ...positionals]
  let runsDir = values['runs-dir'] ?? null
  if (values['db-link-census']) {
    if (values['fail-on-regression'] || values['fail-on-drift'])
      throw new Error('--db-link-census reports counts only: it takes no --fail-on-* gate')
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
  const report = checkKisFlips({ sqlite, runsDir })
  process.stdout.write(`${values.json ? JSON.stringify({ runsDir, ...report }) : render(report)}\n`)
  if (values['fail-on-drift'] && report.changes.length + report.totals.invalidSnapshots > 0)
    return 1
  return values['fail-on-regression'] && report.totals.regressions > 0 ? 1 : 0
}

/** The CLI on `argv`; returns its exit code. */
export function main(argv: readonly string[]): number {
  try {
    return run([...argv])
  } catch (error) {
    process.stderr.write(
      `check-kis-flips: ${redact(error instanceof Error ? error.message : String(error))}\n${USAGE}\n`,
    )
    return 2
  }
}

if (import.meta.main) process.exitCode = main(process.argv.slice(2))
