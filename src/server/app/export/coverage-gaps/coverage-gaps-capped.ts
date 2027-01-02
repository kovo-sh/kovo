/**
 * Route-normalization / gap-bucket primitives every `coverage-gaps.ts` classifier shares.
 */
import { operationRoutePattern } from './coverage-gaps-operation.ts'
import { redactExportText, type RedactionPolicy } from '../../../redact.ts'
import type { CoverageGapEntry, CoverageGapKind } from './coverage-gaps.ts'

export function normalizeMethodAndRoute(
  rawMethod: unknown,
  rawRoute: unknown,
  keyOf: (route: string) => string,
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
  route = keyOf(route)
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
  readonly eventIds: number[]
  readonly reasons: Set<string>
}

/** One piece of telemetry evidence noted into a bucket. */
export interface GapCitation {
  readonly count: number
  readonly eventId?: number | undefined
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

/** The single bucket builder behind every coverage-gap classifier (scrubbed reasons, every citation). */
export function createGapBuckets(policy: RedactionPolicy): GapBuckets {
  const byKey = new Map<string, GapBucket>()
  const note = (key: string, scope: GapScope, cite: GapCitation): void => {
    let b = byKey.get(key)
    if (!b) {
      b = {
        scope,
        count: 0,
        eventIds: [],
        reasons: new Set(),
      }
      byKey.set(key, b)
    }
    b.count += cite.count
    if (cite.eventId !== undefined) b.eventIds.push(cite.eventId)
    if (cite.reason) b.reasons.add(redactExportText(cite.reason, policy))
  }
  const emit: GapBuckets['emit'] = (kind, summary) =>
    [...byKey.values()].map(b => {
      const reasons = [...b.reasons].join('; ')
      return {
        kind,
        ...b.scope,
        count: b.count,
        summary: redactExportText(summary(b, reasons ? `: ${reasons}` : ''), policy),
        exchangeIds: [],
        eventIds: [...new Set(b.eventIds)],
      }
    })
  return { note, emit }
}
