// Report document sections split out of `report.tsx`: header tiles, definition rows, triage tallies, and the
// baseline-check, coverage, threat-model and open-proof-gap tables. Evidence opens in the inspector.
import { Fragment, useState } from 'react'
import type { ReactNode } from 'react'
import type { TriageBucketCounts } from '../../../findings-view.ts'
import { checkLabels, owaspCategoryTitles } from '../../../report-summary.ts'
import { useRun } from '../data.tsx'
import { Tag } from '../display.tsx'
import { fmtN, host } from '../format.ts'
import { CovSwatch, StatusGlyph, TierBars } from '../glyphs.tsx'
import { Icon } from '../icons.tsx'
import { CATS, COV_L, prettyCat, RISKL } from '../meta.ts'
import type { RiskTier } from '../meta.ts'
import { useLinks } from '../nav.tsx'
import { cn } from '../tw.ts'
import { safeReportText } from './report-text.ts'
import {
  BL,
  H2,
  LEG,
  LEGS,
  LINK_NONE,
  MONO_12,
  ROW_BTN,
  ROW_HOVER,
  ROW_TOP,
  TBL,
  TD_B,
  TD_C,
  TD_Y,
  TH_B,
  TILE_L,
  TILE_V,
  XS_BTN,
} from './report-styles.ts'

export type Rep = ReturnType<typeof useRun>['detail']['reports'][number]
type Detail = ReturnType<typeof useRun>['detail']
type CoverageRow =
  | NonNullable<Rep['body']['owaspCoverage']>[number]
  | Detail['coverageEntries'][number]
type ThreatRow =
  | NonNullable<Rep['body']['threatModel']>[number]
  | NonNullable<Detail['threatModel']>['entries'][number]
type ProofGapRow = NonNullable<Rep['body']['openProofGaps']>[number]

export const Tile = ({ l, v, s }: { l: string; v: ReactNode; s?: ReactNode }) => (
  <div className="py-2.5">
    <div className={TILE_L}>{l}</div>
    <div className={TILE_V}>
      {v}
      {s && <span className="text-[12px] font-normal tracking-normal text-fg-subtle">{s}</span>}
    </div>
  </div>
)
export const Dl = ({ k, v, mono }: { k: string; v: ReactNode; mono?: boolean }) =>
  v ? (
    <>
      <dt>{k}</dt>
      <dd className={mono ? MONO_12 : undefined}>{v}</dd>
    </>
  ) : null

/** Projection-backed triage tallies (same buckets as the Findings tabs): confirmed · needs review · dismissed · suppressed. */
export function TriageCounts({ counts }: { counts: TriageBucketCounts }) {
  const parts: [keyof TriageBucketCounts, string][] = [
    ['confirmed', 'confirmed'],
    ['needs_review', 'needs review'],
    ['dismissed', 'dismissed'],
    ['suppressed', 'suppressed'],
  ]
  return (
    <p
      data-slot="report-triage-counts"
      className="m-0 mt-1 text-[12px] leading-[19px] tabular-nums text-fg-subtle"
    >
      {parts.map(([k, l], i) => (
        <Fragment key={k}>
          {i > 0 && ' · '}
          <span data-count={k}>{fmtN(counts[k])}</span> {l}
        </Fragment>
      ))}
    </p>
  )
}

const CHECK_SHORT: Record<string, string> = {
  hsts: 'HSTS',
  nosniff: 'nosniff',
  'referrer-policy': 'Referrer',
  'content-security-policy': 'CSP',
  'frame-protection': 'Frames',
  'server-disclosure': 'Server',
  'cors-policy': 'CORS',
  'error-exposure': 'Errors',
  'session-cookie': 'Cookies',
  'access-policy': 'Access',
}
const checkGlyph = (st: string) =>
  st === 'met'
    ? 'complete'
    : st === 'gap'
      ? 'needs_follow_up'
      : st === 'inconclusive'
        ? 'inconclusive'
        : st === 'untested'
          ? 'untested'
          : 'not_applicable'

export function ReportBaselineChecks({
  checks,
  checkRows,
  ev,
}: {
  checks: string[]
  checkRows: Rep['body']['coverage']
  ev: (id: string) => void
}) {
  return (
    <>
      <h2 className={H2}>Baseline checks by origin</h2>
      <div className="overflow-x-auto">
        <table className={TBL}>
          <thead>
            <tr>
              <th className={cn(TH_B, 'text-left')}>Origin</th>
              {checks.map(c => (
                <th key={c} className={cn(TH_B, 'text-center')}>
                  {CHECK_SHORT[c] ?? c}
                </th>
              ))}
              <th className={cn(TH_B, 'text-right')}>Evidence</th>
            </tr>
          </thead>
          <tbody>
            {checkRows.map(cv => {
              const map = new Map(
                (Array.isArray(cv.checks) ? cv.checks : [])
                  .filter(Boolean)
                  .map(ch => [ch.id as string, ch]),
              )
              return (
                <tr key={cv.origin}>
                  <td
                    className={cn(
                      TD_B,
                      'max-w-[220px] truncate text-left font-mono text-[12px] text-fg-muted',
                    )}
                  >
                    {cv.origin ? host(cv.origin) : 'unknown'}
                  </td>
                  {checks.map(id => {
                    const ch = map.get(id)
                    const st = ch?.status ?? 'not-applicable'
                    return (
                      <td
                        key={id}
                        className={cn(TD_B, 'text-center')}
                        title={`${safeReportText(ch?.title, id)}: ${checkLabels[st as keyof typeof checkLabels] ?? st}${ch?.observed != null ? ' — observed ' + safeReportText(ch.observed) : ''}${ch ? '\nExpected: ' + safeReportText(ch.expected) + '\n' + safeReportText(ch.reason) : ''}`}
                      >
                        <span className="mx-auto inline-flex size-3.5 items-center justify-center">
                          <StatusGlyph status={checkGlyph(st)} />
                        </span>
                      </td>
                    )
                  })}
                  <td className={cn(TD_B, 'text-right')}>
                    {cv.evidenceId && (
                      <button
                        type="button"
                        className={XS_BTN}
                        title="Open evidence"
                        onClick={() => ev(cv.evidenceId!)}
                      >
                        <Icon name="fact" />
                      </button>
                    )}
                    {cv.analysisEvidenceId && (
                      <button
                        type="button"
                        className={XS_BTN}
                        title="Derived evidence"
                        onClick={() => ev(cv.analysisEvidenceId!)}
                      >
                        <Icon name="sparkle" />
                      </button>
                    )}
                    {cv.accessEvidence && (
                      <button
                        type="button"
                        className={XS_BTN}
                        title={
                          'Access records' +
                          (cv.accessEvidence.recordedAt ? ' · ' + cv.accessEvidence.recordedAt : '')
                        }
                        onClick={() => ev(cv.accessEvidence!.id)}
                      >
                        <Icon name="lock" />
                      </button>
                    )}
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
      <div className={LEGS}>
        {(
          [
            ['complete', 'Met'],
            ['needs_follow_up', 'Gap'],
            ['inconclusive', 'Inconclusive'],
            ['not_applicable', 'Not applicable'],
          ] as const
        ).map(([s, l]) => (
          <span key={s} className={LEG}>
            <StatusGlyph status={s} />
            {l}
          </span>
        ))}
      </div>
    </>
  )
}

export function ReportCoverageByCategory({
  covHosts,
}: {
  covHosts: [string, Map<string, CoverageRow>][]
}) {
  const links = useLinks()
  return (
    <>
      <h2 className={H2}>Coverage by category</h2>
      <div className="overflow-x-auto">
        <table className={TBL}>
          <thead>
            <tr>
              <th className={cn(TH_B, 'text-left')}>Origin</th>
              {CATS.map(c => (
                <th key={c[0]} className={cn(TH_B, 'text-center')} title={c[1]}>
                  {c[2]}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {covHosts.map(([o, cats]) => (
              <tr key={o}>
                <td
                  className={cn(
                    TD_C,
                    'max-w-[220px] truncate text-left font-mono text-[12px] text-fg-muted',
                  )}
                >
                  {host(o)}
                </td>
                {CATS.map(c => {
                  const x = cats.get(c[0])
                  const st = x?.status ?? 'untested'
                  const cellLabel = `${c[1]} on ${host(o) || 'unknown host'}: ${COV_L[st] ?? (safeReportText(st) || 'Not yet charted')}`
                  return (
                    <td
                      key={c[0]}
                      className={cn(TD_C, 'text-center')}
                      title={`${c[1]}: ${COV_L[st]}${x ? '\n' + safeReportText(x.summary) : ''}${x?.enforcingControl ? '\nControl: ' + safeReportText(x.enforcingControl) : ''}${x?.proofGapReason ? '\nProof gap: ' + safeReportText(x.proofGapReason) : ''}`}
                    >
                      <button
                        type="button"
                        className="inline-grid h-auto cursor-pointer place-items-center rounded-[4px] border-0 bg-transparent p-0.5 shadow-none transition-transform duration-[var(--d1)] ease-kovo hover:-translate-y-px hover:bg-transparent"
                        aria-label={cellLabel}
                        onClick={() => links.cell(o, c[0])}
                      >
                        <CovSwatch status={st} size={[16, 12]} />
                      </button>
                    </td>
                  )
                })}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className={LEGS}>
        {(
          ['reported', 'needs_follow_up', 'no_issue_found', 'ruled_out', 'not_applicable'] as const
        ).map(s => (
          <span key={s} className={LEG}>
            <CovSwatch status={s} size={[14, 11]} />
            {COV_L[s]}
          </span>
        ))}
      </div>
    </>
  )
}

export function ReportThreatRanking({ threat }: { threat: ThreatRow[] }) {
  const links = useLinks()
  const [allT, setAllT] = useState(false)
  const [expandedTags, setExpandedTags] = useState<Record<string, boolean>>({})
  return (
    <>
      <h2 className={H2}>Threat model ranking</h2>
      <table className={TBL}>
        <tbody>
          {(allT ? threat : threat.slice(0, 8)).map((e, i) => {
            const tags = Array.isArray(e.surfaceTags) ? e.surfaceTags.filter(Boolean) : []
            const key = e.origin ?? String(i)
            const openHost = () => {
              if (e.origin) links.host(e.origin)
            }
            return (
              <tr
                key={key}
                data-threat-row={key}
                className={e.origin ? ROW_HOVER : undefined}
                onClick={openHost}
              >
                <td
                  className={cn(
                    'w-[22px] pb-[7px] pt-[9px] align-top text-[11.5px] tabular-nums text-fg-subtle',
                    BL,
                  )}
                >
                  {i + 1}
                </td>
                <td className={cn(ROW_TOP, BL)}>
                  <TierBars tier={e.riskTier as RiskTier} />
                </td>
                <td className={TD_Y}>
                  <div className="text-fg">
                    {e.origin ? (
                      <button
                        type="button"
                        data-slot="report-row-open"
                        className={cn(ROW_BTN, 'inline w-auto font-mono text-[12px] text-fg')}
                        title={`Open ${host(e.origin)} in Surface`}
                        onClick={evClick => {
                          evClick.stopPropagation()
                          openHost()
                        }}
                      >
                        {host(e.origin)}
                      </button>
                    ) : (
                      <span className="font-mono text-[12px]">unknown</span>
                    )}{' '}
                    <span className="text-fg-subtle">
                      · {RISKL[e.riskTier as RiskTier] ?? safeReportText(e.riskTier)}
                    </span>
                  </div>
                  <div className="mt-0.5 text-[12px] leading-[18px] text-fg-subtle">
                    {safeReportText(e.rationale)}
                  </div>
                  {tags.length > 0 && (
                    <div className="mb-0.5 mt-1.5 flex flex-wrap items-center gap-[5px]">
                      {(expandedTags[key] ? tags : tags.slice(0, 6)).map(t => (
                        <Tag key={safeReportText(t)}>{safeReportText(t)}</Tag>
                      ))}
                      {tags.length > 6 && (
                        <button
                          type="button"
                          className={cn(LINK_NONE, 'text-[11.5px]')}
                          onClick={evClick => {
                            evClick.stopPropagation()
                            setExpandedTags(prev => ({ ...prev, [key]: !prev[key] }))
                          }}
                        >
                          {expandedTags[key] ? 'Show first 6' : `Show all ${tags.length} items`}
                        </button>
                      )}
                    </div>
                  )}
                </td>
              </tr>
            )
          })}
        </tbody>
      </table>
      {threat.length > 8 && (
        <button type="button" className={cn(LINK_NONE, 'mt-1')} onClick={() => setAllT(v => !v)}>
          {allT ? 'Show the top 8' : `Show all ${threat.length} ranked hosts`}
        </button>
      )}
    </>
  )
}

export function ReportOpenProofGaps({ gapsOpen }: { gapsOpen: ProofGapRow[] }) {
  const links = useLinks()
  return (
    <>
      <h2 className={H2}>Open proof gaps</h2>
      <table className={TBL}>
        <tbody>
          {gapsOpen.map((g, i) => (
            <tr
              key={safeReportText(g.origin) + safeReportText(g.category) + i}
              data-gap-row=""
              className={ROW_HOVER}
              onClick={() => links.cell(g.origin, g.category)}
            >
              <td className={cn(ROW_TOP, BL)}>
                <StatusGlyph status="needs_follow_up" />
              </td>
              <td className={TD_Y}>
                <button
                  type="button"
                  data-slot="report-row-open"
                  className={cn(ROW_BTN, 'text-fg')}
                  onClick={evClick => {
                    evClick.stopPropagation()
                    links.cell(g.origin, g.category)
                  }}
                >
                  {safeReportText(g.proofGapReason)}
                </button>
                <div className="text-[12px] text-fg-subtle">
                  <span className="font-mono">{g.origin ? host(g.origin) : 'unknown'}</span> ·{' '}
                  {owaspCategoryTitles[g.category as keyof typeof owaspCategoryTitles] ??
                    prettyCat(g.category)}
                  {g.summary && g.summary !== g.proofGapReason
                    ? ' · ' + safeReportText(g.summary)
                    : ''}
                </div>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  )
}
