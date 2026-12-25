/**
 * Scrub / route-normalization / gap-bucket primitives every `coverage-gaps.ts` classifier shares.
 */
import { operationRoutePattern } from './coverage-gaps-operation.ts'
import { redact, redactZdr } from '../../../redact.ts'
import type { NamedSecret } from '../../../redact.ts'
import type { CoverageGapEntry, CoverageGapKind } from './coverage-gaps.ts'

export function scrub(text: string, secrets: readonly NamedSecret[], zdr: boolean): string {
  return zdr ? redactZdr(text, secrets) : redact(text, secrets)
}

export function normalizeMethodAndRoute(
  rawMethod: unknown,
  rawRoute: unknown,
): { method: string; route: string; normalizedPath: string } {
  let method =
    typeof rawMethod === 'string' && rawMethod.trim() ? rawMethod.trim().toUpperCase() : 'ANY'
  let route = typeof rawRoute === 'string' && rawRoute.trim() ? rawRoute.trim() : '*'
  // @syntactic-regex: rfc RFC 9110 §9 method token + SP route label — plus the host-emitted ANY wildcard.
  const embedded = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|ANY)\s+(.+)$/i.exec(route)
  if (embedded) {
    if (method === 'ANY') method = embedded[1]!.toUpperCase()
    route = embedded[2]!.trim()
  }
  const normalizedPath = route === '*' ? '*' : operationRoutePattern(route)
  return { method, route, normalizedPath }
}

export function formatRouteLabel(method: string, route: string): string {
  if (route === '*') return method === 'ANY' ? '*' : `${method} *`
  return `${method} ${route}`
}

/** Identity fields a gap bucket carries into its `CoverageGapEntry` (absent keys stay absent). */
export type GapScope = Pick<
  CoverageGapEntry,
  'origin' | 'method' | 'route' | 'vulnClass' | 'precondition'
>

/** One accumulating gap bucket; every classifier keys its own `(origin, …)` identity onto the same shape. */
export interface GapBucket {
  readonly scope: GapScope
  count: number
  readonly exchangeIds: string[]
  readonly eventIds: number[]
  readonly statuses: Set<number>
  readonly reasons: Set<string>
}

/** One piece of telemetry evidence noted into a bucket. */
export interface GapCitation {
  readonly count: number
  readonly exchangeId?: string | undefined
  readonly eventId?: number | undefined
  readonly status?: number | undefined
  readonly reason?: string | undefined
}

export interface GapBuckets {
  readonly note: (key: string, scope: GapScope, cite: GapCitation) => void
  /** Render every bucket as one `kind` gap; `summary(bucket, extra)` gets `extra` = `: <reasons>` or `''`. */
  readonly emit: (
    kind: CoverageGapKind,
    summary: (b: GapBucket, extra: string) => string,
  ) => CoverageGapEntry[]
}

/** The single bucket builder behind every coverage-gap classifier (scrubbed reasons, bounded render citations). */
export function createGapBuckets(secrets: readonly NamedSecret[], zdr: boolean): GapBuckets {
  const byKey = new Map<string, GapBucket>()
  const note = (key: string, scope: GapScope, cite: GapCitation): void => {
    let b = byKey.get(key)
    if (!b) {
      b = {
        scope,
        count: 0,
        exchangeIds: [],
        eventIds: [],
        statuses: new Set(),
        reasons: new Set(),
      }
      byKey.set(key, b)
    }
    b.count += cite.count
    if (cite.exchangeId !== undefined) b.exchangeIds.push(cite.exchangeId)
    if (cite.eventId !== undefined) b.eventIds.push(cite.eventId)
    if (cite.status !== undefined) b.statuses.add(cite.status)
    // kovo-cap: render:gap-reason-chars
    if (cite.reason) b.reasons.add(scrub(cite.reason, secrets, zdr).slice(0, 180))
  }
  const emit: GapBuckets['emit'] = (kind, summary) =>
    [...byKey.values()].map(b => {
      // kovo-cap: render:gap-summary-reasons
      const reasons = [...b.reasons].slice(0, 2).join('; ')
      return {
        kind,
        ...b.scope,
        count: b.count,
        summary: scrub(summary(b, reasons ? `: ${reasons}` : ''), secrets, zdr),
        // kovo-cap: render:gap-exchange-id-citations
        exchangeIds: [...new Set(b.exchangeIds)].slice(0, 25),
        // kovo-cap: render:gap-event-id-citations
        eventIds: [...new Set(b.eventIds)].slice(0, 25),
        ...(b.statuses.size ? { sampleStatuses: [...b.statuses].sort((x, y) => x - y) } : {}),
      }
    })
  return { note, emit }
}
