/**
 * Markdown renderers for the `kovo.recall-funnel/v1` snapshot of `scripts/recall-cliff-detector.mts`: the detector's
 * `## Top 3 Recall Cliffs ($0)` body and the live-status / read-mode `### Recall Funnel` block (sync-priorities.mjs).
 */
import type { RecallFunnelSnapshot, SnapshotRead } from '../recall-cliff-detector.mts'

export const STAGE_LABEL = {
  seeder_refused: 'Stage 0 seeder-refused',
  unreachable: 'Stage 1 unreachable',
  never_requested: 'Stage 2 never-requested',
  requested_never_proved: 'Stage 3 requested-never-proved',
  wrong_oracle: 'Stage 4 wrong-oracle',
  right_oracle_rejected: 'Stage 5 right-oracle-rejected',
  sealed_oracle_withheld: 'Stage 4/5 sealed (oracle split withheld)',
  confirmed: 'Stage 6 confirmed',
} as const

type RejectCount = { code: string; count: number }

function assertNever(x: never): never {
  throw new Error(`unreachable: ${JSON.stringify(x)}`)
}

export const pct = (share: number | null) => (share === null ? '—' : `${(share * 100).toFixed(1)}%`)
const codesCell = (codes: readonly RejectCount[]) =>
  codes.map(c => `\`${c.code}\` ×${c.count}`).join(', ') || '—'

function funnelTable(s: RecallFunnelSnapshot): string[] {
  return [
    '| Stage | Bugs | Share of missed | Cells | Sealed bugs | Top reject codes |',
    '| :--- | ---: | ---: | ---: | ---: | :--- |',
    ...s.funnel.map(
      r =>
        `| ${STAGE_LABEL[r.stage]} | ${r.bugs} | ${pct(r.share)} | ${r.cells} | ${r.sealedBugs} | ${codesCell(r.topRejectCodes)} |`,
    ),
  ]
}

function cliffLines(s: RecallFunnelSnapshot): string[] {
  if (!s.cliffs.length) return ['- _No recall cliffs (no missed bugs on rankable cells)._']
  return s.cliffs.map(
    (c, i) =>
      `${i + 1}. \`${c.mode}\` (${STAGE_LABEL[c.stage]}): ${c.bugsLost} bug(s) lost, ${pct(c.share)} of missed` +
      `${c.councilCandidate ? ' · **council candidate**' : ''}`,
  )
}

function councilLine(s: RecallFunnelSnapshot): string {
  const c = s.council
  const t = pct(c.threshold)
  switch (c.status) {
    case 'none':
      return `- Recall Council (>= ${t} of missed): none`
    case 'new':
      return (
        `- Recall Council (>= ${t} of missed): **RECOMMENDED** 3-seat Bitter-Lesson council for ` +
        `${c.modes.map(m => `\`${m}\``).join(', ')} (fingerprint \`${c.fingerprint}\`)`
      )
    case 'unchanged':
      return `- Recall Council (>= ${t} of missed): unchanged since last wave (fingerprint \`${c.fingerprint}\`); no re-trigger`
    default:
      return assertNever(c.status)
  }
}

function headerLine(s: RecallFunnelSnapshot): string {
  return (
    `- Snapshot ${s.generatedAt} · run \`${s.runKey ?? '—'}\` · ${s.scoredCells} scored cell(s) (${s.sealedCells} sealed)` +
    ` · ${s.unscoredCells} unscored · ${s.controlCells} control · missed ${s.missedBugs} of ${s.totalBugs} bug(s)` +
    `${s.inputTruncated ? ' · **death-map discovery truncated**' : ''}`
  )
}

export const bodyLines = (s: RecallFunnelSnapshot) => [
  headerLine(s),
  '',
  ...funnelTable(s),
  '',
  ...cliffLines(s),
  councilLine(s),
]
const LIVE_HEADING = '### Recall Funnel (Stage 0–6) & Top Cliffs'

/** The live-status `### Recall Funnel` block; `[]` when no snapshot exists (fail-open), a note when unreadable. */
export function renderRecallFunnelLines(read: SnapshotRead): string[] {
  switch (read.kind) {
    case 'absent':
      return []
    case 'invalid':
      return ['', LIVE_HEADING, `_Snapshot unreadable: ${read.reason}_`]
    case 'ok':
      return ['', LIVE_HEADING, ...bodyLines(read.snapshot)]
    default:
      return assertNever(read)
  }
}
