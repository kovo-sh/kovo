/**
 * Open chain hypotheses (zero LLM, read-only): audit / LLM chain suspects whose declared
 * `Hop 1 -> Hop 2 -> ...` trajectory exceeds the max host-verified CapabilityLedger hop, plus the
 * priority-ordered suspect queue and open-chain stop hold used by assignment dispatch.
 */
import { isTerminalStepStatus } from '../../../step-status.ts'
import { DEAD_END_STRIKE_LIMIT } from '../../core/ports/discovery-misc.ts'
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'
import type { Run, Store } from '../../store.ts'

const OPEN_CHAIN_SUSPECT_SAMPLE_LIMIT = 500
const MAX_PARSED_HOPS = 12
const HOP_MARKER_RE = /\bhop\s*(\d{1,2})\b/gi
const HOP_ROUTE_RE = /(?:^|[\s(,])(?:(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+)?(\/[A-Za-z0-9_\-.~:{}[\]/]*)/i

/** Bounded open chain hypothesis: declared hops exceed max host-verified hop depth. */
export interface WorldGraphOpenChain {
  /** Audit suspect fact id (cite it in `dependsOnFactIds` when proposing the next hop). */
  id: string; origin: string; declaredHops: number; maxVerifiedHop: number
  stalledEndpoint?: string; nextHop?: string; attempts: number
}

export interface WorldGraphFactInput { id: string; origin: string; kind: string; summary: string; data?: Record<string, unknown> | null }
export interface OpenChainStepInput { status: string; dependsOnFactIds: readonly string[] }

function cleanText(text: string, max: number): string {
  const flat = text.replace(/[\u0000-\u001f\u007f]+/g, ' ').replace(/\s+/g, ' ').trim()
  return flat.length <= max ? flat : `${flat.slice(0, Math.max(0, max - 1)).trimEnd()}…`
}

export interface DeclaredChainHop { hop: number; method?: string; endpoint?: string; label: string }

/**
 * Parse the audit's generic `Hop 1 (METHOD /path, file:line, sink) -> Hop 2 (...)` / `Hop N`
 * trajectory format into ordered hops (first occurrence of each hop number wins).
 */
export function parseDeclaredChainHops(text: string): DeclaredChainHop[] {
  const flat = text.replace(/[\u0000-\u001f\u007f]+/g, ' ')
  const markers = [...flat.matchAll(HOP_MARKER_RE)]
  const hops = new Map<number, DeclaredChainHop>()
  markers.forEach((marker, i) => {
    const hop = Number(marker[1])
    if (!Number.isInteger(hop) || hop < 1 || hop > MAX_PARSED_HOPS || hops.has(hop)) return
    const segment = flat.slice((marker.index ?? 0) + marker[0].length, markers[i + 1]?.index ?? flat.length)
      .replace(/^[\s:(]+/, '').replace(/[\s)>,;→-]+$/, '')
    const route = HOP_ROUTE_RE.exec(segment)
    const endpoint = route?.[2] && route[2].length > 1 ? normalizeRouteTemplate(route[2]) : undefined
    hops.set(hop, {
      hop, ...(route?.[1] ? { method: route[1].toUpperCase() } : {}), ...(endpoint ? { endpoint } : {}), label: cleanText(segment, 64),
    })
  })
  return [...hops.values()].sort((a, b) => a.hop - b.hop)
}

const hopRoute = (hop: DeclaredChainHop): string => [hop.method, hop.endpoint].filter(Boolean).join(' ')

function factHopSource(fact: Pick<WorldGraphFactInput, 'summary' | 'data'>): string {
  const hypothesis = typeof fact.data?.hypothesis === 'string' ? fact.data.hypothesis : ''
  return `${fact.summary} ${hypothesis}`
}

export interface OpenChainHypothesis extends WorldGraphOpenChain { converted: boolean; active: boolean; exhausted: boolean }

/**
 * Derive open chain hypotheses: audit suspects whose declared hop count exceeds the max hop whose
 * endpoint matches a host-verified CapabilityLedger hop. A converted hypothesis is exhausted once
 * `attemptLimit` dependent steps reached a terminal state with none still in flight.
 */
export function deriveOpenChainHypotheses(input: {
  suspects: readonly WorldGraphFactInput[]; verifiedEndpoints: Iterable<string>
  steps?: readonly OpenChainStepInput[]; attemptLimit?: number
}): OpenChainHypothesis[] {
  const verified = new Set([...input.verifiedEndpoints].map(e => normalizeRouteTemplate(e)))
  const limit = Math.max(1, Math.floor(input.attemptLimit ?? DEAD_END_STRIKE_LIMIT))
  const out: OpenChainHypothesis[] = []
  const seen = new Set<string>()
  for (const fact of input.suspects) {
    if (seen.has(fact.id)) continue
    seen.add(fact.id)
    const hops = parseDeclaredChainHops(factHopSource(fact))
    const declaredHops = hops.reduce((max, h) => Math.max(max, h.hop), 0)
    const maxVerifiedHop = hops.reduce((max, h) => (h.endpoint && verified.has(h.endpoint) ? Math.max(max, h.hop) : max), 0)
    if (declaredHops < 1 || maxVerifiedHop >= declaredHops) continue
    const deps = (input.steps ?? []).filter(step => step.dependsOnFactIds.includes(fact.id))
    const attempts = deps.filter(step => isTerminalStepStatus(step.status)).length
    const active = deps.some(step => !isTerminalStepStatus(step.status))
    const stalled = hops.find(h => h.hop > maxVerifiedHop)
    const stalledEndpoint = stalled ? hopRoute(stalled) : ''
    out.push({
      id: fact.id, origin: fact.origin, declaredHops, maxVerifiedHop,
      ...(stalledEndpoint ? { stalledEndpoint: cleanText(stalledEndpoint, 72) } : {}),
      ...(stalled?.label ? { nextHop: cleanText(stalled.label, 64) } : {}),
      attempts, converted: deps.length > 0, active, exhausted: !active && attempts >= limit,
    })
  }
  return out.sort((a, b) => Number(a.exhausted) - Number(b.exhausted) || b.maxVerifiedHop - a.maxVerifiedHop ||
    b.declaredHops - a.declaredHops || a.id.localeCompare(b.id))
}

/** Endpoint a host-verified ledger hop landed on (edge metadata first, then its postcondition capability). */
function ledgerEdgeEndpoint(...sources: Array<Record<string, unknown> | null | undefined>): string | undefined {
  for (const meta of sources) {
    for (const key of ['endpoint', 'targetRoute', 'route', 'path']) {
      const value = meta?.[key]
      if (typeof value === 'string' && value.trim().startsWith('/')) return value.trim()
    }
  }
  return undefined
}

/**
 * Store-backed open chain hypotheses for the stop guard: every untainted audit or LLM chain
 * hypothesis of the run (bounded page), matched against every host-verified CapabilityLedger hop.
 */
export function collectOpenChainHypotheses(storage: Store, run: Pick<Run, 'id' | 'goalRevision'>): OpenChainHypothesis[] {
  const suspects = [
    ...storage.listFacts(run.id, { includeTainted: false, kind: 'code_audit_suspect', limit: OPEN_CHAIN_SUSPECT_SAMPLE_LIMIT }),
    ...storage.listFacts(run.id, { includeTainted: false, kind: 'chain_hypothesis', limit: OPEN_CHAIN_SUSPECT_SAMPLE_LIMIT }),
  ]
  if (!suspects.length) return []
  const ledger = storage.capabilityLedger(run.id)
  const verifiedEndpoints = ledger.listCausalEdges().flatMap(edge => {
    const post = edge.postconditionCapId ? ledger.getCapability(edge.postconditionCapId) : null
    const endpoint = ledgerEdgeEndpoint(edge.metadata, post?.metadata)
    return endpoint ? [endpoint] : []
  })
  return deriveOpenChainHypotheses({ suspects, verifiedEndpoints, steps: storage.listChainSteps(run.id, run.goalRevision) })
}

// ---------------------------------------------------------------------------
// Recall Lever 1: Priority-Ordered Suspect Queue & Open-Chain Stop Hold
// ---------------------------------------------------------------------------

/** Wall-clock reserve below which open chain hypotheses no longer hold the run open. */
export const OPEN_CHAIN_WALL_RESERVE_MS = 60_000
/** Reserve share of `maxDurationMs` (the smaller of the two reserves applies). */
export const OPEN_CHAIN_WALL_RESERVE_SHARE = 0.1

export interface SuspectRankKey { priority: number; declaredHops: number; index: number }

/** Deterministic suspect order: priority desc, declared chain hops desc, then record order (`index`). */
export function rankSuspectsByPriority<T extends SuspectRankKey>(items: readonly T[]): T[] {
  return [...items].sort((a, b) => b.priority - a.priority || b.declaredHops - a.declaredHops || a.index - b.index)
}

export interface OpenChainHoldInput {
  /** Converted chain hypotheses whose declared hops exceed their max verified hop (not exhausted). */
  openChainCount: number
  /** Unconverted deferred/overflow audit suspects still awaiting dispatch. */
  deferredSuspectCount: number
  elapsedMs?: number; maxDurationMs?: number
  budgetUsdSpent?: number; budgetUsdLimit?: number
  requestsSpent?: number; requestBudget?: number
}

export type OpenChainHoldReason =
  | 'open_chain_hypotheses' | 'deferred_suspects' | 'no_open_work'
  | 'wall_reserve_exhausted' | 'budget_exhausted' | 'request_budget_exhausted'

export interface OpenChainHoldDecision { hold: boolean; reason: OpenChainHoldReason }

/**
 * Should open chain hypotheses / deferred suspects keep the high-priority queue "non-empty"?
 * Holds only while run budget, request budget, and a wall-clock reserve remain, so a run with
 * unresolvable hypotheses still terminates cleanly at its bounds (no infinite planner loop).
 */
export function evaluateOpenChainHold(input: OpenChainHoldInput): OpenChainHoldDecision {
  const openChains = Math.max(0, Math.floor(input.openChainCount || 0))
  const deferred = Math.max(0, Math.floor(input.deferredSuspectCount || 0))
  if (openChains + deferred === 0) return { hold: false, reason: 'no_open_work' }
  if ((input.budgetUsdLimit ?? 0) > 0 && (input.budgetUsdSpent ?? 0) >= input.budgetUsdLimit!) return { hold: false, reason: 'budget_exhausted' }
  if ((input.requestBudget ?? 0) > 0 && (input.requestsSpent ?? 0) >= input.requestBudget!) return { hold: false, reason: 'request_budget_exhausted' }
  const maxMs = input.maxDurationMs ?? 0
  if (maxMs > 0) {
    const reserve = Math.min(OPEN_CHAIN_WALL_RESERVE_MS, Math.floor(maxMs * OPEN_CHAIN_WALL_RESERVE_SHARE))
    if (maxMs - Math.max(0, input.elapsedMs ?? 0) <= reserve) return { hold: false, reason: 'wall_reserve_exhausted' }
  }
  return { hold: true, reason: deferred > 0 ? 'deferred_suspects' : 'open_chain_hypotheses' }
}
