/**
 * warm-farm-cassette-replay's scoring: the secret-free death-map metrics of one run dir, the baseline comparison with
 * its fail-closed verdicts, and the Markdown report.
 */
import { buildReport, discoverSqlite, sanitizeCode } from '../recall-death-map.mjs'
import { EXIT, isCleanTwinTarget, isDir } from './warm-farm-replay-args.mts'
import type { TwinMarker } from './warm-farm-replay-args.mts'

export interface RejectionCount {
  reasonCode: string
  count: number
}

/** The counters `scoreDelta` compares; a `null` count is unknown, never zero. */
export interface ScoredMetrics {
  confirmed: number | null
  rejectedTop: number | null
  rejections?: RejectionCount[]
}

export interface DeathMapMetrics extends ScoredMetrics {
  rejections: RejectionCount[]
  heldOutTargets: number
  sqliteCount: number
}

export interface DeltaRow {
  target: string
  kind: 'clean_twin' | 'vuln'
  confirmedBefore: number | null
  confirmedAfter: number | null
  confirmedDelta: number | null
  rejectedBefore: number | null
  rejectedAfter: number | null
  rejectedDelta: number | null
  rejectionDeltas: { reasonCode: string; before: number; after: number; delta: number }[]
  status:
    | 'flat'
    | 'scan_failed'
    | 'replay_missing'
    | 'twin_fp_unknown'
    | 'twin_fp'
    | 'confirmed_unknown'
    | 'no_baseline'
    | 'fp_cleared'
    | 'regression'
    | 'lift'
  failure?: string
  stderr?: string
}

export interface DeltaScore {
  targets: DeltaRow[]
  totals: {
    confirmedBefore: number | null
    confirmedAfter: number | null
    confirmedLift: number
    rejectedDelta: number
    cleanTwinFp: number | null
    cleanTwinFpCleared: number
  }
  failures: string[]
  verdict: 'REGRESSION' | 'PASS'
  exitCode: number
}

export interface BaselineManifest {
  targets?: Record<string, TwinMarker & { baseline?: ScoredMetrics | null }>
}

const addConfirmed = (total: number | null, count: number | null): number | null =>
  total === null || count === null ? null : total + count

/**
 * Merge every `recall-death-map` target under `dir` into one secret-free baseline (null if no DB).
 * A missing findings count makes the confirmed total unknown. The canonical corpus manifest is
 * required. Held-out, unmatched, or ambiguous targets make `rejectedTop` unknown and count toward `heldOutTargets`.
 */
export async function deathMapMetrics(dir: string): Promise<DeathMapMetrics | null> {
  if (!isDir(dir) || discoverSqlite(dir).found.length === 0) return null
  const report = await buildReport({ runsDir: dir })
  const rejections = new Map<string, number>()
  let confirmed: number | null = 0
  let heldOutTargets = 0
  for (const t of report.targets) {
    confirmed = addConfirmed(confirmed, t.confirmed)
    if (t.heldOut) heldOutTargets++
    for (const r of t.top3Rejections)
      rejections.set(r.reasonCode, (rejections.get(r.reasonCode) ?? 0) + r.count)
  }
  const top = [...rejections.entries()]
    .sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1))
    .map(([reasonCode, count]) => ({ reasonCode, count }))
  return {
    confirmed,
    rejectedTop: heldOutTargets ? null : top.reduce((a, r) => a + r.count, 0),
    rejections: top,
    heldOutTargets,
    sqliteCount: report.targets.length,
  }
}

/**
 * Score confirmed lift, top-rejection drop, and fail-closed verdicts per target.
 * Exit 1 on `twin_fp`, `twin_fp_unknown`, `confirmed_unknown`, `regression`, `scan_failed`, or
 * `replay_missing`.
 */
export function scoreDelta(
  manifest: BaselineManifest,
  after: Record<string, ScoredMetrics | null | undefined>,
  scanFailures: Record<string, string> = {},
  scanStderr: Record<string, string | null> = {},
): DeltaScore {
  const rows: DeltaRow[] = []
  for (const target of Object.keys(after).sort()) {
    const base = manifest.targets?.[target]?.baseline ?? null
    const now = after[target]
    const twin = isCleanTwinTarget(target, manifest.targets?.[target])
    const row: DeltaRow = {
      target,
      kind: twin ? 'clean_twin' : 'vuln',
      confirmedBefore: base?.confirmed ?? null,
      confirmedAfter: now?.confirmed ?? null,
      confirmedDelta: null,
      rejectedBefore: base?.rejectedTop ?? null,
      rejectedAfter: now?.rejectedTop ?? null,
      rejectedDelta: null,
      rejectionDeltas: [],
      status: 'flat',
    }
    if (row.confirmedBefore !== null && row.confirmedAfter !== null)
      row.confirmedDelta = row.confirmedAfter - row.confirmedBefore
    if (row.rejectedBefore !== null && row.rejectedAfter !== null)
      row.rejectedDelta = row.rejectedAfter - row.rejectedBefore
    const codes = new Map<string, [number, number]>()
    for (const r of base?.rejections ?? []) codes.set(r.reasonCode, [r.count, 0])
    for (const r of now?.rejections ?? [])
      codes.set(r.reasonCode, [codes.get(r.reasonCode)?.[0] ?? 0, r.count])
    row.rejectionDeltas = [...codes.entries()]
      .map(([reasonCode, [before, afterCount]]) => ({
        reasonCode,
        before,
        after: afterCount,
        delta: afterCount - before,
      }))
      .filter(d => d.delta !== 0)
      .sort((a, b) => a.delta - b.delta || (a.reasonCode < b.reasonCode ? -1 : 1))
    if (scanFailures[target]) row.status = 'scan_failed'
    else if (now === null || now === undefined) row.status = 'replay_missing'
    else if (twin && row.confirmedAfter === null) row.status = 'twin_fp_unknown'
    else if (twin && row.confirmedAfter !== 0) row.status = 'twin_fp'
    // An unreadable replay findings count can hide a vuln-target recall drop: fail closed.
    else if (row.confirmedAfter === null) row.status = 'confirmed_unknown'
    else if (row.confirmedBefore === null) row.status = 'no_baseline'
    // Inverted polarity: a clean-twin confirm drop (e.g. 1 -> 0) is an FP cleared, never a regression.
    else if (twin) row.status = (row.confirmedDelta ?? 0) < 0 ? 'fp_cleared' : 'flat'
    else if ((row.confirmedDelta ?? 0) < 0) row.status = 'regression'
    else if ((row.confirmedDelta ?? 0) > 0) row.status = 'lift'
    if (scanFailures[target]) row.failure = sanitizeCode(scanFailures[target])
    if (scanFailures[target] && scanStderr[target]) row.stderr = scanStderr[target]
    rows.push(row)
  }
  const failing = new Set<DeltaRow['status']>([
    'scan_failed',
    'replay_missing',
    'twin_fp',
    'twin_fp_unknown',
    'confirmed_unknown',
    'regression',
  ])
  const sumConfirmed = (key: 'confirmedBefore' | 'confirmedAfter') =>
    rows.reduce<number | null>((total, row) => addConfirmed(total, row[key]), 0)
  const vuln = rows.filter(r => r.kind === 'vuln') // twin drops are FP fixes, not lost recall
  const failures = rows.filter(r => failing.has(r.status)).map(r => `${r.target}:${r.status}`)
  const cleanTwinFp = rows.filter(r => r.status === 'twin_fp').length
  return {
    targets: rows,
    totals: {
      confirmedBefore: sumConfirmed('confirmedBefore'),
      confirmedAfter: sumConfirmed('confirmedAfter'),
      confirmedLift: vuln.reduce((a, r) => a + (r.confirmedDelta ?? 0), 0),
      rejectedDelta: rows.reduce((a, r) => a + (r.rejectedDelta ?? 0), 0),
      cleanTwinFp: cleanTwinFp || (rows.some(r => r.status === 'twin_fp_unknown') ? null : 0),
      cleanTwinFpCleared: rows.filter(r => r.status === 'fp_cleared').length,
    },
    failures,
    verdict: failures.length ? 'REGRESSION' : 'PASS',
    exitCode: failures.length ? EXIT.REGRESSION : EXIT.PASS,
  }
}

const cell = (v: number | null | undefined): string =>
  v === null || v === undefined ? '-' : String(v)
const signed = (v: number | null | undefined): string =>
  v === null || v === undefined ? '-' : v > 0 ? `+${v}` : String(v)

export function renderDeltaMarkdown(score: DeltaScore): string {
  const lines = [
    `### Warm-farm cassette replay delta (${score.targets.length} targets, $0 LLM) — ${score.verdict}`,
    '',
    '| target | kind | confirmed | Δconf | top rejections | Δrej | top Δ reasons | status |',
    '|---|---|---|---|---|---|---|---|',
  ]
  for (const r of score.targets) {
    const reasons =
      r.rejectionDeltas
        .slice(0, 3)
        .map(d => `${d.reasonCode}:${signed(d.delta)}`)
        .join(' ') || '-' // kovo-cap: render:lane=delta-table
    lines.push(
      `| ${r.target} | ${r.kind} | ${cell(r.confirmedBefore)}→${cell(r.confirmedAfter)} | ${signed(r.confirmedDelta)} | ` +
        `${cell(r.rejectedBefore)}→${cell(r.rejectedAfter)} | ${signed(r.rejectedDelta)} | ${reasons} | ${r.status} |`,
    )
  }
  const t = score.totals
  lines.push(
    '',
    `- totals: confirmed ${cell(t.confirmedBefore)}→${cell(t.confirmedAfter)} (${signed(t.confirmedLift)}), ` +
      `top-rejections Δ ${signed(t.rejectedDelta)}, clean-twin FP targets ${cell(t.cleanTwinFp)}`,
  )
  if (score.failures.length) lines.push(`- failures: ${score.failures.join(', ')}`)
  for (const r of score.targets)
    if (r.failure)
      lines.push(`- ${r.target}: ${r.failure}${r.stderr ? ` — stderr: ${r.stderr}` : ''}`)
  return lines.join('\n')
}
