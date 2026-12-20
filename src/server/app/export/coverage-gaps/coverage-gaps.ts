/**
 * v7 M4 Production Operations + R2-14 — Honest Coverage-Gap Reporting.
 *
 * Classifies real operational coverage gaps strictly from persisted run telemetry
 * (exchanges, events, endpoints, facts, coverage entries, open proof gaps, OOB subscriptions).
 * Gaps are NEVER fabricated or hidden: if authentication failed, a WAF blocked requests,
 * prod_readonly refused mutations, OOB was unreachable, preconditions emptied a class queue,
 * hypotheses were capped out, hosts were skipped/quarantined, or discovered `(method, route, class)`
 * tuples went untested, the report states it plainly with exchange/event counts.
 */
import {
  categoryToOwaspCoverageCategory,
  extractCoverageEvidenceMetadata,
  normalizeOriginForCoverage,
} from '../../../coverage-category.ts'
import type { NamedSecret } from '../../../redact.ts'
import { routePatternForPath } from '../../../core/scope/policy.ts'
import { splitOperationSuffix, withOperationSuffix } from '../../../protocol/operation-key.ts'
import { erasedRoute, kernelRoute, matchesTemplate } from '../../../core/url/route-shape.ts'
import { collectCappedOutGaps, createGapBuckets, formatRouteLabel, normalizeMethodAndRoute, scrub } from './coverage-gaps-capped.ts'
import { exchangeOperationId, operationRoutePattern } from './coverage-gaps-operation.ts'
import type { Store } from '../../../store.ts'
import type { RunCoverageTelemetry } from '../../../storage/repos/run-telemetry-rows.ts'

export const coverageGapKinds = [
  'auth_failed',
  'waf_blocked',
  'prod_readonly_skipped',
  'oob_unreachable',
  'uncovered_routes',
  'precondition_unmet',
  'capped_out',
  'host_skipped',
] as const
export type CoverageGapKind = typeof coverageGapKinds[number]

export interface CoverageGapEntry {
  kind: CoverageGapKind
  origin: string
  method?: string
  route?: string
  vulnClass?: string
  precondition?: string
  stage?: string
  count: number
  summary: string
  exchangeIds: string[]
  eventIds: number[]
  sampleStatuses?: number[]
}

export interface CoverageGapReport {
  runId: string
  generatedAt: string
  totalGaps: number
  countsByKind: Record<CoverageGapKind, number>
  gaps: CoverageGapEntry[]
  honestSummary: string
  /** Structured join / decode counters (`coverage.template_join.matched`, `coverage.operation_decode.*`); non-zero only. */
  counters?: Readonly<Record<string, number>>
}

export interface BuildCoverageGapOptions {
  approvedOrigins?: ReadonlySet<string>
  secrets?: readonly NamedSecret[]
  zdr?: boolean
  now?: number
}

/**
 * Structured event kinds (never English message text) that mark each per-origin gap class. Auth: persona login
 * failure, cross-persona session state, and custody-confirmed unrecoverable session death. WAF: broker circuit-open
 * audits and target-throttle load events. OOB: canary relay stage faults.
 */
// @syntactic-regex: host-emitted structured event-kind discriminants (closed internal enum), never message text
const authGapEventKinds: ReadonlySet<string> = new Set([
  'persona.auth_failed',
  'broker.persona_scope_mismatch',
  'broker.persona_auth.degraded',
])
// @syntactic-regex: host-emitted structured event-kind discriminants (closed internal enum), never message text
const wafGapEventKinds: ReadonlySet<string> = new Set(['broker.circuit_open', 'broker.target_throttled'])
// @syntactic-regex: host-emitted structured event-kind discriminants (closed internal enum), never message text
const oobGapEventKinds: ReadonlySet<string> = new Set(['canary.stage_degraded'])

type RunEvent = RunCoverageTelemetry['events'][number]

/**
 * A mutation refused by the read-only environment: a persisted `broker.denied` audit whose structured admission
 * `reasonCode` is `readonly_environment`, or a v9 state-change denial in a `prod_readonly` run (whose denial is always
 * the read-only refusal).
 */
function isReadonlyRefusal(ev: RunEvent, environmentMode: string): boolean {
  if (ev.kind === 'broker.denied' && ev.detail?.reasonCode === 'readonly_environment') return true
  return ev.kind === 'v9.state_change_denied' && environmentMode === 'prod_readonly'
}

/** Trimmed non-empty string field of an event `detail`, else `undefined`. */
function detailText(detail: Record<string, unknown> | null | undefined, key: string): string | undefined {
  const value = detail?.[key]
  return typeof value === 'string' && value.trim() ? value.trim() : undefined
}

/**
 * Status / structured block classification (no vendor body or header vocabulary): `429 Too Many Requests` always, and
 * a `403` / `406` / `503` refusal that carries the standard `Retry-After` back-off header (RFC 9110 section 10.2.3).
 */
function isWafBlockedExchange(status: number, respHeaders: Record<string, string>): boolean {
  if (status === 429) return true
  if (status !== 403 && status !== 406 && status !== 503) return false
  return Object.keys(respHeaders).some(name => name.toLowerCase() === 'retry-after')
}

/**
 * `capped_out` / `auditor_missions_incomplete`: a USD or wall-clock cutoff stopped the Code-Auditor mission scheduler
 * with Tier A/B/C/D missions still unaudited (`auditor.missions_incomplete` events). One gap per cutoff kind.
 */
function collectAuditorMissionGaps(
  runEvents: readonly RunEvent[],
  defaultOrigin: string,
  secrets: readonly NamedSecret[],
  zdr: boolean,
): CoverageGapEntry[] {
  const byCutoff = new Map<string, { missions: number; eventIds: number[]; tiers: Map<string, number> }>()
  for (const ev of runEvents) {
    if (ev.kind !== 'auditor.missions_incomplete') continue
    const detail = ev.detail ?? {}
    const cutoff = typeof detail.cutoff === 'string' && detail.cutoff.trim() ? detail.cutoff.trim() : 'budget'
    const bucket = byCutoff.get(cutoff) ?? { missions: 0, eventIds: [], tiers: new Map<string, number>() }
    const missions = typeof detail.missions === 'number' && detail.missions > 0 ? Math.floor(detail.missions) : 1
    bucket.missions += missions
    bucket.eventIds.push(ev.id)
    const byTier = detail.byTier && typeof detail.byTier === 'object' ? detail.byTier as Record<string, unknown> : {}
    for (const [tier, n] of Object.entries(byTier)) {
      if (typeof n === 'number' && n > 0) bucket.tiers.set(tier, (bucket.tiers.get(tier) ?? 0) + n)
    }
    byCutoff.set(cutoff, bucket)
  }
  return [...byCutoff].map(([cutoff, b]) => {
    const tiers = [...b.tiers].sort().map(([tier, n]) => `tier ${tier}=${n}`).join(', ')
    return {
      kind: 'capped_out' as const,
      origin: defaultOrigin,
      vulnClass: 'all',
      stage: 'auditor_missions_incomplete',
      count: b.missions,
      summary: scrub(
        `Code auditor left ${b.missions} mission(s) unaudited at the ${cutoff} cutoff${tiers ? ` (${tiers})` : ''}.`,
        secrets,
        zdr,
      ),
      exchangeIds: [],
      eventIds: [...new Set(b.eventIds)],
    }
  })
}

/**
 * Derive an honest, structured `CoverageGapReport` from real persisted run telemetry.
 * Every reported gap cites actual exchange IDs, event IDs, or discovered endpoint records.
 */
export function buildCoverageGapReport(
  storage: Store,
  runId: string,
  options: BuildCoverageGapOptions = {},
): CoverageGapReport {
  storage.flushNow()
  const run = storage.run(runId)
  const secrets = options.secrets ?? []
  const zdr = options.zdr ?? false
  const approved = options.approvedOrigins

  const inScope = (origin: string | null | undefined): boolean => {
    if (!origin) return true
    if (!approved || approved.size === 0) return true
    return approved.has(origin)
  }

  const telemetry = storage.runTelemetryRows.coverageTelemetry(run.id)
  const runExchanges = telemetry.exchanges.filter(ex => inScope(ex.origin))
  const runEvents = telemetry.events
  const runEndpoints = telemetry.endpoints.filter(ep => inScope(ep.origin))
  const runCoverage = telemetry.coverage.filter(c => inScope(c.origin))
  const runFindings = telemetry.findings
  const runFacts = telemetry.facts.filter(f => inScope(f.origin))
  const defaultOrigin = run.approved[0] ?? 'run'

  const gaps: CoverageGapEntry[] = []
  /** The event's in-scope origin (`detail.origin`, else the run default), or `null` when out of scope. */
  const eventOrigin = (ev: RunEvent): string | null => {
    const origin = detailText(ev.detail, 'origin') ?? defaultOrigin
    return inScope(origin === 'run' ? null : origin) ? origin : null
  }

  // 1-4. Per-origin operational gaps, classified from exchange statuses and structured event kinds only.
  const auth = createGapBuckets(secrets, zdr)
  const waf = createGapBuckets(secrets, zdr)
  const readonly = createGapBuckets(secrets, zdr)
  const oob = createGapBuckets(secrets, zdr)
  for (const ex of runExchanges) {
    const cite = { count: 1, exchangeId: ex.id, status: ex.status }
    if (isWafBlockedExchange(ex.status, ex.respHeaders)) waf.note(ex.origin, { origin: ex.origin }, cite)
    else if (ex.personaHandle && (ex.status === 401 || ex.status === 403)) auth.note(ex.origin, { origin: ex.origin }, cite)
  }
  for (const ev of runEvents) {
    const target = authGapEventKinds.has(ev.kind) ? auth
      : wafGapEventKinds.has(ev.kind) ? waf
        : oobGapEventKinds.has(ev.kind) ? oob
          : isReadonlyRefusal(ev, run.environmentMode) ? readonly
            : null
    const origin = target && eventOrigin(ev)
    if (!target || !origin) continue
    target.note(origin, { origin }, { count: 1, eventId: ev.id, ...(target === waf ? {} : { reason: ev.message }) })
  }
  for (const row of runFindings) {
    if (row.verificationClass !== 'pending_oob') continue
    const origin = row.finding.origin || defaultOrigin
    if (!inScope(origin === 'run' ? null : origin)) continue
    oob.note(origin, { origin }, { count: 1, reason: row.finding.runtimeProofGap ?? undefined })
  }
  gaps.push(...auth.emit('auth_failed', (b, extra) =>
    `Authentication failed or persona session rejected (${b.exchangeIds.length} exchange(s), `
    + `${b.eventIds.length} event(s))${extra}.`))
  gaps.push(...waf.emit('waf_blocked', b =>
    `WAF or rate limiting blocked ${b.exchangeIds.length} exchange(s) (${b.eventIds.length} circuit/throttle event(s)); `
    + 'affected routes could not be fully probed.'))
  gaps.push(...readonly.emit('prod_readonly_skipped', (b, extra) =>
    `State-changing probes skipped due to read-only environment policy (${b.count} refusal/skip record(s))${extra}.`))
  gaps.push(...oob.emit('oob_unreachable', (b, extra) =>
    `Out-of-band verification could not confirm delivery (${b.count - b.eventIds.length} pending OOB finding(s), `
    + `${b.eventIds.length} relay error event(s))${extra}.`))

  // 5. precondition_unmet: structured observational events when tier, persona, browser, or canary guards skip a queue.
  const precond = createGapBuckets(secrets, zdr)
  for (const ev of runEvents) {
    if (ev.kind !== 'coverage.precondition_unmet') continue
    const origin = eventOrigin(ev)
    if (!origin) continue
    const detail = ev.detail ?? {}
    const precondition = detailText(detail, 'precondition') ?? 'precondition'
    const classes: string[] = Array.isArray(detail.classes) && detail.classes.length > 0
      ? detail.classes.map(c => String(c).trim()).filter(Boolean)
      : [detailText(detail, 'vulnClass') ?? detailText(detail, 'class') ?? detailText(detail, 'category') ?? 'general']
    const routes = Array.isArray(detail.routes) && detail.routes.length > 0
      ? detail.routes.map(r => normalizeMethodAndRoute(detail.method, r))
      : [normalizeMethodAndRoute(detail.method, detail.route)]
    const skippedCount = typeof detail.skippedCount === 'number' && detail.skippedCount > 0 ? Math.floor(detail.skippedCount) : 1
    const required = typeof detail.required === 'string' ? detail.required : ''
    const observed = typeof detail.observed === 'string' ? detail.observed : ''
    const reason = required || observed ? `${precondition} (need ${required || '?'}, got ${observed || '?'})` : ev.message
    for (const r of routes) {
      for (const vulnClass of classes) {
        precond.note(
          `${origin}\0${r.method}\0${r.normalizedPath}\0${vulnClass}\0${precondition}`,
          { origin, method: r.method, route: formatRouteLabel(r.method, r.route), vulnClass, precondition },
          { count: skippedCount, eventId: ev.id, reason },
        )
      }
    }
  }
  gaps.push(...precond.emit('precondition_unmet', (b, extra) =>
    `Precondition unmet (${b.scope.precondition}) skipped ${b.scope.vulnClass} on ${b.scope.route} (${b.count} item(s))${extra}.`))

  // 6. capped_out: structured floor/planner cap events keyed per (origin, method, route, class).
  gaps.push(...collectCappedOutGaps({ runEvents, runFacts, inScope, defaultOrigin, secrets, zdr }))
  gaps.push(...collectAuditorMissionGaps(runEvents, defaultOrigin, secrets, zdr))
  // 7. host_skipped: structured host skip / origin quarantine events keyed per (origin, method, route, class).
  const hostSkipped = createGapBuckets(secrets, zdr)
  for (const ev of runEvents) {
    if (ev.kind !== 'coverage.host_skipped' && ev.kind !== 'planner.origin_quarantined' && !ev.kind.endsWith('.host_skipped')) continue
    const origin = eventOrigin(ev)
    if (!origin) continue
    const norm = normalizeMethodAndRoute(ev.detail?.method, ev.detail?.route)
    const vulnClass = detailText(ev.detail, 'vulnClass') ?? detailText(ev.detail, 'class') ?? 'all'
    const why = detailText(ev.detail, 'reason')
    hostSkipped.note(
      `${origin}\0${norm.method}\0${norm.normalizedPath}\0${vulnClass}`,
      { origin, method: norm.method, route: formatRouteLabel(norm.method, norm.route), vulnClass },
      { count: 1, eventId: ev.id, reason: why ? `${why}: ${ev.message}` : ev.message },
    )
  }
  gaps.push(...hostSkipped.emit('host_skipped', (b, extra) =>
    `Host skipped/quarantined for ${b.scope.vulnClass} on ${b.scope.route} (${b.count} event(s))${extra}.`))

  // 8. uncovered_routes: keyed per (origin, method, route, class) — never marks a route covered
  //    across HTTP methods or untested sink classes after a single unrelated exchange.
  //    Templated routes (`/orgs/{orgId}/items/:itemId`) join concrete exchanges (`/orgs/42/items/99`) through
  //    `matchesTemplate` over each (origin, method, protocol opId)'s distinct kernel-view exchange paths.
  //    Multiplexed operation rows (`POST /graphql#gql:mutation:x`) keep their opId: only an exchange whose decoded
  //    request carries that opId covers them; a bare transport exchange covers only the transport row.
  const exchangeOriginById = new Map<string, string>()
  const testedMethodRouteKeys = new Set<string>()
  const testedKernelPaths = new Map<string, Set<string>>()
  const addPath = (index: Map<string, Set<string>>, key: string, path: string, opId = splitOperationSuffix(path).opId) => {
    const opKey = `${key}\0${opId}`
    const paths = index.get(opKey) ?? new Set<string>()
    paths.add(kernelRoute(splitOperationSuffix(path).path))
    index.set(opKey, paths)
  }
  const multiplexedMethodKeys = new Set(runEndpoints
    .filter(ep => splitOperationSuffix(ep.pathTemplate).opId !== '')
    .map(ep => `${normalizeOriginForCoverage(ep.origin)}\0${ep.method.toUpperCase()}`))
  let requestBodyUnreadable = 0
  for (const ex of runExchanges) {
    const normOrigin = normalizeOriginForCoverage(ex.origin)
    const method = ex.method.toUpperCase()
    const transport = routePatternForPath(ex.pathAndQuery)
    exchangeOriginById.set(ex.id, normOrigin)
    testedMethodRouteKeys.add(`${normOrigin}\0${method}\0${transport}`)
    addPath(testedKernelPaths, `${normOrigin}\0${method}`, ex.pathAndQuery, '')
    if (!multiplexedMethodKeys.has(`${normOrigin}\0${method}`)) continue
    const op = exchangeOperationId(storage, run.id, ex)
    if (op.kind === 'request_body_unreadable') {
      requestBodyUnreadable += 1
      continue
    }
    if (op.opId === '') continue
    testedMethodRouteKeys.add(`${normOrigin}\0${method}\0${withOperationSuffix(transport, op.opId)}`)
    addPath(testedKernelPaths, `${normOrigin}\0${method}`, ex.pathAndQuery, op.opId)
  }
  let templateJoinMatched = 0
  const joinsTemplate = (index: Map<string, Set<string>>, key: string, template: string): boolean => {
    const split = splitOperationSuffix(template)
    for (const path of index.get(`${key}\0${split.opId}`) ?? []) {
      if (matchesTemplate(split.path, path)) return true
    }
    return false
  }

  // Index verified route-scoped coverage entries (origin + route + OWASP category).
  const verifiedRouteClassKeys = new Set<string>()
  const verifiedRouteClassPaths = new Map<string, Set<string>>()
  for (const cov of runCoverage) {
    const normOrigin = normalizeOriginForCoverage(cov.origin)
    const meta = extractCoverageEvidenceMetadata(cov)
    const hasVerifiedEvidence = cov.status === 'reported'
      || ((cov.status === 'ruled_out' || cov.status === 'no_issue_found')
        && meta.exchangeIds.some(id => exchangeOriginById.get(id) === normOrigin))
    if (!hasVerifiedEvidence) continue
    for (const r of meta.routes) {
      const norm = normalizeMethodAndRoute(undefined, r)
      verifiedRouteClassKeys.add(`${normOrigin}\0${norm.method}\0${norm.normalizedPath}\0${cov.category}`)
      if (norm.method === 'ANY') {
        verifiedRouteClassKeys.add(`${normOrigin}\0ANY\0${norm.normalizedPath}\0${cov.category}`)
      }
      if (norm.route !== '*') {
        addPath(verifiedRouteClassPaths, `${normOrigin}\0${norm.method}\0${cov.category}`, norm.route)
      }
    }
  }

  const seenUncovered = new Set<string>()
  for (const ep of runEndpoints) {
    const method = ep.method.toUpperCase()
    const normOrigin = normalizeOriginForCoverage(ep.origin)
    const normalized = operationRoutePattern(ep.pathTemplate)
    // Gap identity is placeholder-spelling-free (`/orgs/{orgId}` and `/orgs/:orgId` are one route) and keeps the
    // protocol opId, so distinct multiplexed operations on one transport stay distinct gaps.
    const split = splitOperationSuffix(normalized)
    const uncoveredKey = `${normOrigin}\0${method}\0${withOperationSuffix(erasedRoute(split.path), split.opId)}`
    const routeLabel = `${method} ${ep.pathTemplate}`
    const sinkClasses = Array.isArray(ep.sinkKinds)
      ? [...new Set(ep.sinkKinds.map(c => c.trim()).filter(Boolean))]
      : []

    if (sinkClasses.length > 0) {
      const testedSet = new Set(
        (Array.isArray(ep.testedClasses) ? ep.testedClasses : [])
          .flatMap(c => {
            const raw = c.trim().toLowerCase()
            const mapped = categoryToOwaspCoverageCategory(raw)
            return mapped ? [raw, mapped] : [raw]
          })
          .filter(Boolean),
      )
      for (const sinkClass of sinkClasses) {
        const lowerClass = sinkClass.toLowerCase()
        const mappedOwasp = categoryToOwaspCoverageCategory(sinkClass)
        const isTestedOnEndpoint = testedSet.has(lowerClass) || (mappedOwasp ? testedSet.has(mappedOwasp) : false)
        const isVerifiedInCoverage = mappedOwasp
          ? (verifiedRouteClassKeys.has(`${normOrigin}\0${method}\0${normalized}\0${mappedOwasp}`)
            || verifiedRouteClassKeys.has(`${normOrigin}\0ANY\0${normalized}\0${mappedOwasp}`))
          : false
        if (isTestedOnEndpoint || isVerifiedInCoverage) continue
        if (
          mappedOwasp
          && [method, 'ANY'].some(m =>
            joinsTemplate(verifiedRouteClassPaths, `${normOrigin}\0${m}\0${mappedOwasp}`, ep.pathTemplate))
        ) {
          templateJoinMatched += 1
          continue
        }
        const dedupeKey = `${uncoveredKey}\0${lowerClass}`
        if (seenUncovered.has(dedupeKey)) continue
        seenUncovered.add(dedupeKey)
        gaps.push({
          kind: 'uncovered_routes',
          origin: ep.origin,
          method,
          route: routeLabel,
          vulnClass: sinkClass,
          count: 1,
          summary: scrub(
            `Discovered route ${routeLabel} (source: ${ep.source}) had no verified ${sinkClass} probe coverage.`,
            secrets,
            zdr,
          ),
          exchangeIds: [],
          eventIds: [],
        })
      }
      continue
    }

    const methodRouteKey = `${normOrigin}\0${method}\0${normalized}`
    if (testedMethodRouteKeys.has(methodRouteKey) || seenUncovered.has(uncoveredKey)) continue
    if (joinsTemplate(testedKernelPaths, `${normOrigin}\0${method}`, ep.pathTemplate)) {
      templateJoinMatched += 1
      continue
    }
    seenUncovered.add(uncoveredKey)
    gaps.push({
      kind: 'uncovered_routes',
      origin: ep.origin,
      method,
      route: routeLabel,
      vulnClass: 'all',
      count: 1,
      summary: scrub(
        `Discovered route ${routeLabel} (source: ${ep.source}) had no recorded live probe exchange.`,
        secrets,
        zdr,
      ),
      exchangeIds: [],
      eventIds: [],
    })
  }

  const countsByKind: Record<CoverageGapKind, number> = {
    auth_failed: 0,
    waf_blocked: 0,
    prod_readonly_skipped: 0,
    oob_unreachable: 0,
    uncovered_routes: 0,
    precondition_unmet: 0,
    capped_out: 0,
    host_skipped: 0,
  }
  for (const gap of gaps) {
    countsByKind[gap.kind] += 1
  }

  const totalGaps = gaps.length
  const activeKinds = coverageGapKinds.filter(k => countsByKind[k] > 0)
  const honestSummary = totalGaps === 0
    ? 'No operational coverage gaps (auth failures, WAF blocks, read-only skips, OOB unreachability, unmet preconditions, capped-out hypotheses, skipped hosts, or untested discovered routes) were recorded in run telemetry.'
    : `Recorded ${totalGaps} operational coverage gap(s) across ${activeKinds.map(k => `${k}=${countsByKind[k]}`).join(', ')}. Absent findings in these areas must not be interpreted as clean passes.`

  return {
    runId: run.id,
    generatedAt: new Date(options.now ?? Date.now()).toISOString(),
    totalGaps,
    countsByKind,
    gaps,
    honestSummary,
    ...(templateJoinMatched > 0 || requestBodyUnreadable > 0
      ? {
          counters: {
            ...(templateJoinMatched > 0 ? { 'coverage.template_join.matched': templateJoinMatched } : {}),
            ...(requestBodyUnreadable > 0 ? { 'coverage.operation_decode.request_body_unreadable': requestBodyUnreadable } : {}),
          },
        }
      : {}),
  }
}

export function formatCoverageGapMarkdown(report: CoverageGapReport): string {
  const lines = [
    '## Operational coverage gaps',
    '',
    report.honestSummary,
    '',
  ]
  const counters = Object.entries(report.counters ?? {})
  if (counters.length > 0) lines.push(`Coverage join counters: ${counters.map(([k, n]) => `\`${k}\`=${n}`).join(', ')}.`, '')
  if (report.totalGaps === 0) return lines.join('\n')
  lines.push(
    '| Gap category | Origin | Route / Scope | Count | Details |',
    '| :--- | :--- | :--- | ---: | :--- |',
  )
  for (const gap of report.gaps) {
    const safeSummary = gap.summary
      .replace(
        // @syntactic-regex: Escape literal Markdown table cell separators.
        /\|/g,
        '\\|',
      )
      .replace(
        // @syntactic-regex: Fold whitespace to keep the Markdown cell on one line.
        /\s+/g,
        ' ',
      )
    const classSuffix =
      gap.vulnClass && gap.vulnClass !== 'all'
        ? ` [${gap.vulnClass.replace(
            // @syntactic-regex: Escape literal pipes in the Markdown class suffix.
            /\|/g,
            '\\|',
          )}]`
        : ''
    const routeCol = gap.route
      ? `\`${gap.route.replace(
          // @syntactic-regex: Escape literal pipes in the Markdown route cell.
          /\|/g,
          '\\|',
        )}\`${classSuffix}`
      : (classSuffix ? classSuffix.trim() : '—')
    lines.push(`| \`${gap.kind}\` | ${gap.origin} | ${routeCol} | ${gap.count} | ${safeSummary} |`)
  }
  lines.push('')
  return lines.join('\n')
}
