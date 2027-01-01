/**
 * v7 M4 Production Operations + R2-14 — Honest Coverage-Gap Reporting.
 *
 * Classifies real operational coverage gaps strictly from persisted run telemetry
 * (exchanges, events, endpoints, facts, coverage entries, open proof gaps, OOB subscriptions).
 * Gaps are NEVER fabricated or hidden: if authentication failed, the broker throttled or opened a circuit,
 * prod_readonly refused mutations, OOB was unreachable, preconditions emptied a class queue,
 * a proof left a page unjudged, hosts were skipped/quarantined, or discovered `(method, route, class)`
 * tuples went untested, the report states it plainly with exchange/event counts.
 */
import type { ScopePolicy } from '../../../core/scope/policy.ts'
import {
  categoryToOwaspCoverageCategory,
  extractCoverageEvidenceMetadata,
  normalizeOriginForCoverage,
} from '../../../coverage-category.ts'
import { type NamedSecret, redactExportText, type RedactionPolicy } from '../../../redact.ts'
import { projectRedactedPath } from '../../../core/redact/redact-path-projection.ts'
import { routePatternForPath } from '../../../core/scope/policy.ts'
import { splitOperationSuffix, withOperationSuffix } from '../../../protocol/operation-key.ts'
import { erasedRoute, kernelRoute, matchesTemplate } from '../../../core/url/route-shape.ts'
import { createGapBuckets, formatRouteLabel, normalizeMethodAndRoute } from './coverage-gaps-capped.ts'
import { notJudgedGaps } from './coverage-gaps-not-judged.ts'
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
  'host_skipped',
  'not_judged',
] as const
export type CoverageGapKind = typeof coverageGapKinds[number]

export interface CoverageGapEntry {
  kind: CoverageGapKind
  origin: string
  method?: string
  route?: string
  vulnClass?: string
  precondition?: string
  count: number
  summary: string
  exchangeIds: string[]
  eventIds: number[]
}

export interface CoverageGapReport {
  runId: string
  generatedAt: string
  totalGaps: number
  countsByKind: Record<CoverageGapKind, number>
  gaps: CoverageGapEntry[]
  honestSummary: string
  /** Writes of a run event the store refused; non-zero only. */
  unstoredEvents?: number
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
type GapEventBucket = 'auth' | 'waf' | 'oob'
/** Bucket of a host-emitted structured event-kind discriminant (exact match, never message text). */
function gapEventBucketOf(kind: string): GapEventBucket | null {
  switch (kind) {
    case 'persona.auth_failed':
    case 'broker.persona_scope_mismatch':
    case 'broker.persona_auth.degraded':
      return 'auth'
    case 'broker.circuit_open':
    case 'broker.target_throttled':
      return 'waf'
    case 'canary.stage_degraded':
      return 'oob'
    default:
      return null
  }
}

/** How many gaps of each kind `gaps` holds. */
export function countGapsByKind(gaps: readonly CoverageGapEntry[]): Record<CoverageGapKind, number> {
  const counts: Record<CoverageGapKind, number> = {
    auth_failed: 0,
    waf_blocked: 0,
    prod_readonly_skipped: 0,
    oob_unreachable: 0,
    uncovered_routes: 0,
    precondition_unmet: 0,
    host_skipped: 0,
    not_judged: 0,
  }
  for (const gap of gaps) counts[gap.kind] += 1
  return counts
}

/** `report`, saying so when events of its run were lost: each of them may have been a gap. */
export function withUnstoredEvents(storage: Store, report: CoverageGapReport): CoverageGapReport {
  const unstoredEvents = storage.unstoredEvents(report.runId)
  if (unstoredEvents === 0) return report
  const note = `${unstoredEvents} write(s) of a run event failed, so gaps may be missing from this report.`
  return { ...report, unstoredEvents, honestSummary: `${report.honestSummary} ${note}` }
}

/** Origin label of a gap that belongs to the whole run (sign-in, session, relay), not to one target origin. */
const RUN_WIDE_ORIGIN = 'run'

type RunEvent = RunCoverageTelemetry['events'][number]

/**
 * A mutation refused by the read-only environment: a persisted `broker.denied` audit whose structured admission
 * `reasonCode` is `readonly_environment`, or a v9 state-change denial in a `prod_readonly` run (whose denial is always
 * the read-only refusal).
 */
function isReadonlyRefusal(ev: RunEvent, scopeMode: ScopePolicy['mode']): boolean {
  if (ev.kind === 'broker.denied' && ev.detail?.reasonCode === 'readonly_environment') return true
  return ev.kind === 'v9.state_change_denied' && scopeMode === 'prod_readonly'
}

/** Trimmed non-empty string field of an event `detail`, else `undefined`. */
function detailText(detail: Record<string, unknown> | null | undefined, key: string): string | undefined {
  const value = detail?.[key]
  return typeof value === 'string' && value.trim() ? value.trim() : undefined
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
  const scopeMode = storage.scopePolicy(run).mode
  const policy: RedactionPolicy = { zdr: options.zdr ?? false, secrets: options.secrets ?? [] }
  /** Exchange paths, endpoint templates and coverage routes join on this one spelling, and every label shows it. */
  const keyOf = (path: string): string => projectRedactedPath(path, policy.secrets)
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

  const gaps: CoverageGapEntry[] = []
  /** The recorded origin when in scope, `null` when out of scope; a gap recorded without one is run-wide and always kept. */
  const gapOrigin = (recorded: string | undefined): string | null => {
    if (!recorded) return RUN_WIDE_ORIGIN
    return inScope(recorded) ? recorded : null
  }
  const eventOrigin = (ev: RunEvent): string | null => gapOrigin(detailText(ev.detail, 'origin'))

  // 1-4. Per-origin operational gaps, classified from host-emitted structured event kinds only.
  const auth = createGapBuckets(policy)
  const waf = createGapBuckets(policy)
  const readonly = createGapBuckets(policy)
  const oob = createGapBuckets(policy)
  for (const ev of runEvents) {
    const bucket = gapEventBucketOf(ev.kind)
    const target = bucket === 'auth' ? auth
      : bucket === 'waf' ? waf
        : bucket === 'oob' ? oob
          : isReadonlyRefusal(ev, scopeMode) ? readonly
            : null
    const origin = target && eventOrigin(ev)
    if (!target || !origin) continue
    target.note(origin, { origin }, { count: 1, eventId: ev.id, ...(target === waf ? {} : { reason: ev.message }) })
  }
  for (const row of runFindings) {
    if (row.verificationClass !== 'pending_oob') continue
    const origin = gapOrigin(row.finding.origin)
    if (!origin) continue
    oob.note(origin, { origin }, { count: 1, reason: row.finding.runtimeProofGap ?? undefined })
  }
  gaps.push(...auth.emit('auth_failed', (b, extra) =>
    `Authentication failed or persona session rejected (${b.eventIds.length} event(s))${extra}.`))
  gaps.push(...waf.emit('waf_blocked', b =>
    `WAF or rate limiting interrupted probing (${b.eventIds.length} circuit/throttle event(s)); `
    + 'affected routes could not be fully probed.'))
  gaps.push(...readonly.emit('prod_readonly_skipped', (b, extra) =>
    `State-changing probes skipped due to read-only environment policy (${b.count} refusal/skip record(s))${extra}.`))
  gaps.push(...oob.emit('oob_unreachable', (b, extra) =>
    `Out-of-band verification could not confirm delivery (${b.count - b.eventIds.length} pending OOB finding(s), `
    + `${b.eventIds.length} relay error event(s))${extra}.`))

  // 5. precondition_unmet: structured observational events when tier, persona, browser, or canary guards skip a queue.
  const precond = createGapBuckets(policy)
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
      ? detail.routes.map(r => normalizeMethodAndRoute(detail.method, r, keyOf))
      : [normalizeMethodAndRoute(detail.method, detail.route, keyOf)]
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

  // 6. host_skipped: broker tarpit quarantines, keyed per origin (a quarantine refuses every route and class).
  //    A quarantined lab fork (`forkLane`) skipped nothing on the live origin.
  const hostSkipped = createGapBuckets(policy)
  for (const ev of runEvents) {
    if (ev.kind !== 'broker.origin_quarantined' || detailText(ev.detail, 'forkLane') !== undefined) continue
    const origin = eventOrigin(ev)
    if (!origin) continue
    hostSkipped.note(origin, { origin, route: '*', vulnClass: 'all' }, { count: 1, eventId: ev.id, reason: ev.message })
  }
  gaps.push(...hostSkipped.emit('host_skipped', (b, extra) =>
    `Host quarantined (${b.count} event(s))${extra}.`))

  // 7. not_judged: pages whose claim a proof left open, since the host's read with made-up credentials got no usable answer.
  gaps.push(...notJudgedGaps(runEvents, eventOrigin, policy))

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
    const path = keyOf(ex.pathAndQuery)
    const transport = routePatternForPath(path)
    exchangeOriginById.set(ex.id, normOrigin)
    testedMethodRouteKeys.add(`${normOrigin}\0${method}\0${transport}`)
    addPath(testedKernelPaths, `${normOrigin}\0${method}`, path, '')
    if (!multiplexedMethodKeys.has(`${normOrigin}\0${method}`)) continue
    const op = exchangeOperationId(storage, run.id, ex)
    if (op.kind === 'request_body_unreadable') {
      requestBodyUnreadable += 1
      continue
    }
    if (op.opId === '') continue
    testedMethodRouteKeys.add(`${normOrigin}\0${method}\0${withOperationSuffix(transport, op.opId)}`)
    addPath(testedKernelPaths, `${normOrigin}\0${method}`, path, op.opId)
  }
  let templateJoinMatched = 0
  const joinsTemplate = (index: Map<string, Set<string>>, key: string, template: string): boolean => {
    const split = splitOperationSuffix(template)
    for (const path of index.get(`${key}\0${split.opId}`) ?? []) {
      // A declared operation whose transport is unknown names no path: its opId alone identifies it.
      if (split.path === '' || matchesTemplate(split.path, path)) return true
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
      const norm = normalizeMethodAndRoute(undefined, r, keyOf)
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
    const pathTemplate = keyOf(ep.pathTemplate)
    const normalized = operationRoutePattern(pathTemplate)
    // Gap identity is placeholder-spelling-free (`/orgs/{orgId}` and `/orgs/:orgId` are one route) and keeps the
    // protocol opId, so distinct multiplexed operations on one transport stay distinct gaps.
    const split = splitOperationSuffix(normalized)
    const uncoveredKey = `${normOrigin}\0${method}\0${withOperationSuffix(erasedRoute(split.path), split.opId)}`
    const routeLabel = `${method} ${pathTemplate}`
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
            joinsTemplate(verifiedRouteClassPaths, `${normOrigin}\0${m}\0${mappedOwasp}`, pathTemplate))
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
          summary: redactExportText(
            `Discovered route ${routeLabel} (source: ${ep.source}) had no verified ${sinkClass} probe coverage.`,
            policy,
          ),
          exchangeIds: [],
          eventIds: [],
        })
      }
      continue
    }

    const methodRouteKey = `${normOrigin}\0${method}\0${normalized}`
    if (testedMethodRouteKeys.has(methodRouteKey) || seenUncovered.has(uncoveredKey)) continue
    if (joinsTemplate(testedKernelPaths, `${normOrigin}\0${method}`, pathTemplate)) {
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
      summary: redactExportText(
        `Discovered route ${routeLabel} (source: ${ep.source}) had no recorded live probe exchange.`,
        policy,
      ),
      exchangeIds: [],
      eventIds: [],
    })
  }

  const countsByKind = countGapsByKind(gaps)
  const totalGaps = gaps.length
  const activeKinds = coverageGapKinds.filter(k => countsByKind[k] > 0)
  const honestSummary = totalGaps === 0
    ? 'No operational coverage gaps (auth failures, WAF blocks, read-only skips, OOB unreachability, unmet preconditions, skipped hosts, pages not judged, or untested discovered routes) were recorded in run telemetry.'
    : `Recorded ${totalGaps} operational coverage gap(s) across ${activeKinds.map(k => `${k}=${countsByKind[k]}`).join(', ')}. Absent findings in these areas must not be interpreted as clean passes.`

  return withUnstoredEvents(storage, {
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
  })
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
      .replaceAll('|', '\\|')
      .replace(
        // Fold whitespace to keep the Markdown cell on one line.
        /\s+/g,
        ' ',
      )
    const classSuffix =
      gap.vulnClass && gap.vulnClass !== 'all'
        ? ` [${gap.vulnClass.replaceAll('|', '\\|')}]`
        : ''
    const routeCol = gap.route
      ? `\`${gap.route.replaceAll('|', '\\|')}\`${classSuffix}`
      : (classSuffix ? classSuffix.trim() : '—')
    lines.push(`| \`${gap.kind}\` | ${gap.origin} | ${routeCol} | ${gap.count} | ${safeSummary} |`)
  }
  lines.push('')
  return lines.join('\n')
}
