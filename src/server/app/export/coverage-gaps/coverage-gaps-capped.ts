/**
 * `capped_out` coverage-gap classification (structured floor/planner cap events keyed per
 * `(origin, method, route, class, stage)`, enriched with persisted unprobed-tail facts), plus the
 * scrub / route-normalization / gap-bucket primitives every `coverage-gaps.ts` classifier shares.
 */
import { operationRoutePattern } from './coverage-gaps-operation.ts'
import { redact, redactZdr } from '../../../redact.ts'
import type { NamedSecret } from '../../../redact.ts'
import type { RunCoverageTelemetry } from '../../../storage/repos/run-telemetry-rows.ts'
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
  'origin' | 'method' | 'route' | 'vulnClass' | 'precondition' | 'stage'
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

interface CappedNote {
  origin: string
  method: string
  route: string
  normalizedPath: string
  vulnClass: string
  stage: string
  count: number
  eventId?: number
  reason?: string
}

interface CappedOutInput {
  runEvents: RunCoverageTelemetry['events']
  runFacts: RunCoverageTelemetry['facts']
  inScope: (origin: string | null | undefined) => boolean
  defaultOrigin: string
  secrets: readonly NamedSecret[]
  zdr: boolean
}

/**
 * Note one capped-out event's gaps; returns whether `ev` is a capped-out event. `matchedTailIds` is run-scoped, so a
 * tail fact already attributed by an earlier event (multi-origin runs) is never counted again.
 */
function noteCappedEvent(
  ev: RunCoverageTelemetry['events'][number],
  unprobedTailFacts: RunCoverageTelemetry['facts'],
  matchedTailIds: Set<string>,
  input: CappedOutInput,
  noteCapped: (entry: CappedNote) => void,
): boolean {
  const { inScope, defaultOrigin } = input
  if (
    ev.kind !== 'deterministic_engine.capped_out' &&
    ev.kind !== 'coverage.capped_out' &&
    !ev.kind.endsWith('.capped_out')
  ) {
    return false
  }
  const detail = ev.detail ?? {}
  const eventOrigin =
    typeof detail.origin === 'string' && detail.origin.trim() ? detail.origin.trim() : defaultOrigin
  const rawRecords = Array.isArray(detail.cappedOut) ? detail.cappedOut : []

  for (const raw of rawRecords) {
    if (!raw || typeof raw !== 'object') continue
    const rec = raw as Record<string, unknown>
    const dropped = typeof rec.dropped === 'number' ? Math.floor(rec.dropped) : 0
    if (dropped <= 0) continue
    const vulnClass =
      typeof rec.class === 'string' && rec.class.trim()
        ? rec.class.trim()
        : typeof rec.vulnClass === 'string' && rec.vulnClass.trim()
          ? rec.vulnClass.trim()
          : 'general'
    const stage = typeof rec.stage === 'string' && rec.stage.trim() ? rec.stage.trim() : 'capped'
    const recOrigin =
      typeof rec.origin === 'string' && rec.origin.trim() ? rec.origin.trim() : eventOrigin

    if (typeof rec.route === 'string' && rec.route.trim()) {
      if (!inScope(recOrigin === 'run' ? null : recOrigin)) continue
      const norm = normalizeMethodAndRoute(rec.method, rec.route)
      noteCapped({
        origin: recOrigin,
        method: norm.method,
        route: norm.route,
        normalizedPath: norm.normalizedPath,
        vulnClass,
        stage,
        count: dropped,
        eventId: ev.id,
        reason:
          typeof rec.reason === 'string'
            ? rec.reason
            : `stage=${stage}, cap=${String(rec.cap ?? '?')}, dropped=${dropped}`,
      })
      continue
    }

    // Enrich class-level cappedOut records with persisted per-route unprobed tail facts when present.
    const matchingTail = unprobedTailFacts.filter(f => {
      const intent = typeof f.data?.intent === 'string' ? f.data.intent : ''
      const probeClass = typeof f.data?.probeClass === 'string' ? f.data.probeClass : ''
      const factStage = typeof f.data?.cappedOutStage === 'string' ? f.data.cappedOutStage : ''
      return (
        (intent === vulnClass || probeClass === vulnClass) && (!factStage || factStage === stage)
      )
    })
    if (matchingTail.length > 0) {
      for (const f of matchingTail) {
        if (matchedTailIds.has(f.id)) continue
        matchedTailIds.add(f.id)
        if (!inScope(f.origin)) continue
        const norm = normalizeMethodAndRoute(f.data?.method, f.data?.endpoint)
        const factClass =
          typeof f.data?.probeClass === 'string' && f.data.probeClass.trim()
            ? f.data.probeClass.trim()
            : vulnClass
        noteCapped({
          origin: f.origin,
          method: norm.method,
          route: norm.route,
          normalizedPath: norm.normalizedPath,
          vulnClass: factClass,
          stage,
          count: 1,
          eventId: ev.id,
          reason: typeof f.data?.reason === 'string' ? f.data.reason : `stage=${stage}`,
        })
      }
    } else {
      if (!inScope(recOrigin === 'run' ? null : recOrigin)) continue
      const norm = normalizeMethodAndRoute(detail.method, detail.route)
      noteCapped({
        origin: recOrigin,
        method: norm.method,
        route: norm.route,
        normalizedPath: norm.normalizedPath,
        vulnClass,
        stage,
        count: dropped,
        eventId: ev.id,
        reason: `stage=${stage}, cap=${String(rec.cap ?? '?')}, kept=${String(rec.kept ?? 0)}, dropped=${dropped}`,
      })
    }
  }

  // Support direct single-record coverage.capped_out events without a `cappedOut` array.
  if (rawRecords.length === 0) {
    if (inScope(eventOrigin === 'run' ? null : eventOrigin)) {
      const vulnClass =
        typeof detail.vulnClass === 'string' && detail.vulnClass.trim()
          ? detail.vulnClass.trim()
          : typeof detail.class === 'string' && detail.class.trim()
            ? detail.class.trim()
            : 'general'
      const stage =
        typeof detail.stage === 'string' && detail.stage.trim() ? detail.stage.trim() : 'capped'
      const dropped =
        typeof detail.dropped === 'number' && detail.dropped > 0 ? Math.floor(detail.dropped) : 1
      const norm = normalizeMethodAndRoute(detail.method, detail.route)
      noteCapped({
        origin: eventOrigin,
        method: norm.method,
        route: norm.route,
        normalizedPath: norm.normalizedPath,
        vulnClass,
        stage,
        count: dropped,
        eventId: ev.id,
        reason: ev.message,
      })
    }
  }

  return true
}

/** Unprobed tail facts no class record attributed, surfaced exactly once per run (cited to the first capped event). */
function noteUnmatchedTailFacts(
  unprobedTailFacts: RunCoverageTelemetry['facts'],
  matchedTailIds: ReadonlySet<string>,
  inScope: CappedOutInput['inScope'],
  eventId: number,
  noteCapped: (entry: CappedNote) => void,
): void {
  for (const f of unprobedTailFacts) {
    if (matchedTailIds.has(f.id) || !inScope(f.origin)) continue
    const norm = normalizeMethodAndRoute(f.data?.method, f.data?.endpoint)
    const factClass =
      typeof f.data?.probeClass === 'string' && f.data.probeClass.trim()
        ? f.data.probeClass.trim()
        : typeof f.data?.intent === 'string' && f.data.intent.trim()
          ? f.data.intent.trim()
          : 'general'
    const stage =
      typeof f.data?.cappedOutStage === 'string' && f.data.cappedOutStage.trim()
        ? f.data.cappedOutStage.trim()
        : 'capped'
    noteCapped({
      origin: f.origin,
      method: norm.method,
      route: norm.route,
      normalizedPath: norm.normalizedPath,
      vulnClass: factClass,
      stage,
      count: 1,
      eventId,
      reason: typeof f.data?.reason === 'string' ? f.data.reason : f.summary,
    })
  }
}

/** `capped_out` gaps for one run's events/facts, one entry per capped `(origin, method, route, class, stage)`. */
export function collectCappedOutGaps(input: CappedOutInput): CoverageGapEntry[] {
  const unprobedTailFacts = input.runFacts.filter(
    f => f.data?.subkind === 'deterministic_engine_unprobed_tail',
  )
  const buckets = createGapBuckets(input.secrets, input.zdr)
  const noteCapped = (entry: CappedNote) => {
    const { origin, method, vulnClass, stage } = entry
    buckets.note(
      `${origin}\0${method}\0${entry.normalizedPath}\0${vulnClass}\0${stage}`,
      { origin, method, route: formatRouteLabel(method, entry.route), vulnClass, stage },
      { count: Math.max(1, entry.count), eventId: entry.eventId, reason: entry.reason },
    )
  }
  const matchedTailIds = new Set<string>()
  let firstCappedEventId: number | null = null
  for (const ev of input.runEvents) {
    if (noteCappedEvent(ev, unprobedTailFacts, matchedTailIds, input, noteCapped))
      firstCappedEventId ??= ev.id
  }
  if (firstCappedEventId !== null) {
    noteUnmatchedTailFacts(
      unprobedTailFacts,
      matchedTailIds,
      input.inScope,
      firstCappedEventId,
      noteCapped,
    )
  }
  return buckets.emit(
    'capped_out',
    (b, extra) =>
      `Capped out (${b.scope.stage}) dropped ${b.count} ${b.scope.vulnClass} hypothesis(es) on ${b.scope.route}${extra}.`,
  )
}
