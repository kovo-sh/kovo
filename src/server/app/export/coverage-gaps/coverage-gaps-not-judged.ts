/**
 * The pages a proof left unjudged: the host read the page with made-up credentials, to learn whether any cookie opens it,
 * and got a `429`, a `5xx` or no answer. Read from the run log's `coding_prove.page_not_judged` events; a later
 * `coding_prove.page_judged` for the same page and claim closes the gap (`seam-run-events.ts` writes both).
 */
import { redactExportText, type RedactionPolicy } from '../../../redact.ts'
import { projectRedactedPath } from '../../../core/redact/redact-path-projection.ts'
import type { RunCoverageTelemetry } from '../../../storage/repos/run-telemetry-rows.ts'
import { createGapBuckets, formatRouteLabel } from './coverage-gaps-capped.ts'
import type { CoverageGapEntry } from './coverage-gaps.ts'

type RunEvent = RunCoverageTelemetry['events'][number]

const textOf = (value: unknown): string => (typeof value === 'string' ? value : '')

const pageKeyOf = ({ detail }: RunEvent): string =>
  JSON.stringify([detail?.claim, detail?.origin, detail?.method, detail?.path])

/** One gap per page and claim still unjudged; `originOf` answers `null` for an event out of the report's scope. */
export function notJudgedGaps(
  events: readonly RunEvent[],
  originOf: (ev: RunEvent) => string | null,
  policy: RedactionPolicy,
): CoverageGapEntry[] {
  const judgedAt = new Map<string, number>()
  for (const ev of events)
    if (ev.kind === 'coding_prove.page_judged')
      judgedAt.set(pageKeyOf(ev), Math.max(ev.id, judgedAt.get(pageKeyOf(ev)) ?? 0))
  const buckets = createGapBuckets(policy)
  for (const ev of events) {
    if (ev.kind !== 'coding_prove.page_not_judged') continue
    const key = pageKeyOf(ev)
    const origin = originOf(ev)
    if (origin === null || ev.id < (judgedAt.get(key) ?? 0)) continue
    const { method, path, claim, status, noResponse } = ev.detail ?? {}
    const route = redactExportText(
      formatRouteLabel(textOf(method), projectRedactedPath(textOf(path), policy.secrets)),
      policy,
    )
    const reason =
      typeof status === 'number' ? `HTTP ${status}` : `no answer (${textOf(noResponse)})`
    const scope = { origin, method: textOf(method), route, vulnClass: textOf(claim) }
    buckets.note(key, scope, { count: 1, eventId: ev.id, reason })
  }
  return buckets.emit(
    'not_judged',
    (b, extra) =>
      `${b.scope.route} was not judged for ${b.scope.vulnClass}: Kovo read the page as a visitor without an account to ` +
      `check whether it is public, and got no usable answer${extra}. Prove it again once the target answers.`,
  )
}
