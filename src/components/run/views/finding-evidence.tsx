// Evidence building blocks shared by the finding views: replay-failure callout, code locations,
// "found by" / surface cross-links, and the redacted cURL / reproduction clipboard text.
import { findingReproductionsAction } from '../../../actions.ts'
import { formatExchangeAsCurl } from '../../curl-parser.ts'
import { loadExchange, useRunModel } from '../data.tsx'
import { LinkRow, Section } from '../display.tsx'
import { host, operatorErrorCopy, plural } from '../format.ts'
import { CovSwatch, StatusGlyph } from '../glyphs.tsx'
import { Icon } from '../icons.tsx'
import { COV_L, normFStatus, PHASE_LABEL, prettyCat } from '../meta.ts'
import type { Exchange, FindingRow } from '../model.ts'
import { useLinks } from '../nav.tsx'
import { cn, RW } from '../tw.ts'
import { redactHeaders } from './finding-redaction.ts'

const REPLAY_INFRA_ERROR_RE =
  /(?:Replay execution failed:|Worker session|timed out|timeout|ECONNREFUSED|ENOTFOUND|ETIMEDOUT|EHOSTUNREACH|socket hang up|Live replay verification is disabled|Tier 3 (?:approval|Safety Judge)|Replay jq assertion did not emit valid JSON|Invalid DeclarativeReplaySpec|Persisted proof script integrity|Legacy Python agent_script proof|not in approved scope|circuit breaker|BrokerDenied|execution error|sandbox|infrastructure)/i

function unwrapReplayVerificationText(raw: string): string {
  const trimmed = raw.trim()
  const observedMatch = /observed:\s*(.+?)\)\.?$/i.exec(trimmed)
  if (observedMatch?.[1]) return observedMatch[1].trim()
  return trimmed
}

/**
 * Extract a concise replay execution / infrastructure failure reason for unconfirmed or inconclusive
 * findings so the UI can show an amber inline callout below "What happened" without replacing the
 * vulnerability description itself.
 */
export function extractReplayInfraFailure(
  finding: { status?: string; verification?: string | null },
  replayDiff?: unknown,
): string | null {
  const norm = normFStatus(finding.status ?? '')
  if (norm === 'confirmed' || norm === 'dismissed' || finding.status === 'static_verified') {
    return null
  }
  const candidates: string[] = []
  if (replayDiff && typeof replayDiff === 'object') {
    const summary = (replayDiff as { assertionSummary?: { reason?: unknown; observed?: unknown } })
      .assertionSummary
    if (typeof summary?.reason === 'string' && summary.reason.trim())
      candidates.push(summary.reason.trim())
    if (typeof summary?.observed === 'string' && summary.observed.trim())
      candidates.push(summary.observed.trim())
  } else if (typeof replayDiff === 'string' && replayDiff.trim()) {
    candidates.push(replayDiff.trim())
  }
  if (typeof finding.verification === 'string' && finding.verification.trim()) {
    candidates.push(unwrapReplayVerificationText(finding.verification))
  }
  for (const candidate of candidates) {
    if (REPLAY_INFRA_ERROR_RE.test(candidate)) {
      return candidate
    }
  }
  return null
}

/** Compact amber inline callout rendered below "What happened" when live verification could not run. */
export function ReplayFailureCallout({ reason }: { reason: string }) {
  return (
    <div
      className="mb-3 flex items-start gap-2 rounded-[7px] bg-warn-soft px-2.5 py-2 text-[12px] leading-[17px] text-fg-muted shadow-[inset_0_0_0_1px_var(--warn-line)]"
      role="status"
      data-testid="replay-failure-callout"
    >
      <Icon name="alert" className="mt-0.5 flex-none text-warn" />
      <div className="min-w-0">
        <div className="font-medium text-fg">Live verification couldn&apos;t run</div>
        <p className="m-0! mt-0.5! break-words text-[12px]! leading-[17px]! text-fg-muted!">
          {reason}
        </p>
      </div>
    </div>
  )
}

/** Code locations list of a finding. */
export function CodeLocations({
  codeLocs,
}: {
  codeLocs: NonNullable<FindingRow['codeLocations']>
}) {
  if (!codeLocs.length) return null
  return (
    <div className="mt-1.5">
      {codeLocs.map((c, i) => (
        <div key={i} className="mb-2.5">
          <div className="flex min-h-6 items-center gap-2 font-mono text-[11.5px] text-fg-muted">
            <Icon name="node" className="flex-none text-fg-subtle" />
            <span className="min-w-0 flex-1 truncate">
              {c.repo}/{c.file}
            </span>
            <span className="flex-none tabular-nums text-fg-subtle">
              L{c.startLine}
              {c.endLine !== c.startLine ? '–' + c.endLine : ''}
            </span>
          </div>
          {c.label && <div className="mb-1 ml-[22px] text-[12px] text-fg-subtle">{c.label}</div>}
          {c.snippet && <pre className={cn(RW.pre, 'mt-1 max-h-[200px]')}>{c.snippet}</pre>}
        </div>
      ))}
    </div>
  )
}

export function FoundBy({
  workers,
  title = 'Found by',
}: {
  workers: readonly string[]
  title?: string
}) {
  const model = useRunModel()
  const links = useLinks()
  const ws = workers.map(w => model.workerById.get(w)).filter(Boolean)
  if (!ws.length) return null
  return (
    <Section
      title={title}
      right={<span className="tabular-nums">{plural(ws.length, 'worker')}</span>}
    >
      {ws.slice(0, 6).map(a => (
        <LinkRow
          key={a!.id}
          glyph={<StatusGlyph status={a!.status} />}
          right={PHASE_LABEL[a!.phase] ?? a!.phase}
          trailing="workflow"
          onClick={() => links.worker(a!.id)}
        >
          {a!.title}
        </LinkRow>
      ))}
      {ws.length > 6 && (
        <p className="mb-2! mt-1! text-[12px]! text-fg-subtle!">+{ws.length - 6} more</p>
      )}
    </Section>
  )
}

export function OnSurface({ origin, category }: { origin: string; category: string }) {
  const model = useRunModel()
  const links = useLinks()
  const cv = model.surface.cov[origin]?.[category]
  const st = cv?.status ?? 'untested'
  return (
    <Section title="On the surface map">
      <LinkRow
        glyph={<CovSwatch status={st} size={[16, 12]} />}
        right={COV_L[st]}
        trailing="surface"
        onClick={() => links.cell(origin, category)}
      >
        <span className="font-mono text-[12px]">{host(origin)}</span> · {prettyCat(category)}
      </LinkRow>
    </Section>
  )
}

export type RedactedCurl =
  | { kind: 'full' | 'summary_only'; curl: string }
  | { kind: 'unread'; why: string }

/** The reason as one line: a second one would leave the shell comment it is printed in. */
const oneLine = (e: unknown) => operatorErrorCopy(e).replace(/\s+/g, ' ')

/**
 * The one cURL clipboard path (Finding footer, Exchanges drawer): sensitive request headers are
 * masked before formatting, so a copied command never carries a live credential. When the recorded request cannot be read, its
 * summary gives a command without headers that says so in a comment (`summary_only`); without one there is no command.
 */
export async function redactedCurlFor(
  runId: string,
  exchangeId: string,
  summary?: Exchange,
): Promise<RedactedCurl> {
  const read = await loadExchange(runId, exchangeId).then(
    full => ({ kind: 'full' as const, full }),
    (e: unknown) => ({
      kind: 'unread' as const,
      why: `Kovo could not read the recorded request: ${oneLine(e)}`,
    }),
  )
  if (read.kind === 'full') {
    const { method, origin, pathAndQuery, reqHeaders, personaHandle } = read.full
    const curl = formatExchangeAsCurl({
      method,
      origin,
      pathAndQuery,
      reqHeaders: redactHeaders(reqHeaders),
      personaHandle,
    })
    return { kind: 'full', curl }
  }
  if (!summary) return read
  const { method, origin, pathAndQuery, personaHandle } = summary
  const curl = formatExchangeAsCurl({ method, origin, pathAndQuery, personaHandle })
  return { kind: 'summary_only', curl: `# The request headers are missing. ${read.why}\n${curl}` }
}

/**
 * How to repeat a finding, as the report prints it: every step as one commented script. Where the evidence lacks a step or
 * the server gives none, the cited request alone, under the reason. Throws when that one cannot be read either.
 */
export async function reproScriptFor(
  runId: string,
  findingId: string,
  exchangeId: string,
  summary?: Exchange,
): Promise<string> {
  const read = await findingReproductionsAction({ data: { runId, findingId } }).then(
    ([found]) =>
      found?.reproduction ?? { kind: 'incomplete' as const, why: 'Kovo has no steps on record.' },
    (e: unknown) => ({
      kind: 'incomplete' as const,
      why: `The Kovo server gave no steps: ${oneLine(e)}`,
    }),
  )
  if (read.kind === 'steps') return read.script
  const one = await redactedCurlFor(runId, exchangeId, summary)
  if (one.kind === 'unread') throw new Error(one.why)
  return `# ${read.why}\n${one.curl}`
}
