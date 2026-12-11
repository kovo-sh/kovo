/**
 * Open chain hypotheses (zero LLM, read-only): audit / LLM chain suspects declaring a
 * `Hop 1 -> Hop 2 -> ...` trajectory.
 */
import { isTerminalStepStatus } from '../../../step-status.ts'
import { DEAD_END_STRIKE_LIMIT } from '../../core/ports/discovery-misc.ts'
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'

const MAX_PARSED_HOPS = 12
const HOP_MARKER_RE = /\bhop\s*(\d{1,2})\b/gi
const HOP_ROUTE_RE = /(?:^|[\s(,])(?:(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+)?(\/[A-Za-z0-9_\-.~:{}[\]/]*)/i

/** Bounded open chain hypothesis: a suspect declaring at least one chain hop. */
export interface WorldGraphOpenChain {
  /** Audit suspect fact id (cite it in `dependsOnFactIds` when proposing the next hop). */
  id: string; origin: string; declaredHops: number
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
 * Derive open chain hypotheses: audit suspects declaring at least one chain hop; the stalled hop is
 * the first declared one. A converted hypothesis is exhausted once `attemptLimit` dependent steps
 * reached a terminal state with none still in flight.
 */
export function deriveOpenChainHypotheses(input: {
  suspects: readonly WorldGraphFactInput[]; steps?: readonly OpenChainStepInput[]; attemptLimit?: number
}): OpenChainHypothesis[] {
  const limit = Math.max(1, Math.floor(input.attemptLimit ?? DEAD_END_STRIKE_LIMIT))
  const out: OpenChainHypothesis[] = []
  const seen = new Set<string>()
  for (const fact of input.suspects) {
    if (seen.has(fact.id)) continue
    seen.add(fact.id)
    const hops = parseDeclaredChainHops(factHopSource(fact))
    const declaredHops = hops.reduce((max, h) => Math.max(max, h.hop), 0)
    if (declaredHops < 1) continue
    const deps = (input.steps ?? []).filter(step => step.dependsOnFactIds.includes(fact.id))
    const attempts = deps.filter(step => isTerminalStepStatus(step.status)).length
    const active = deps.some(step => !isTerminalStepStatus(step.status))
    const stalled = hops[0]
    const stalledEndpoint = stalled ? hopRoute(stalled) : ''
    out.push({
      id: fact.id, origin: fact.origin, declaredHops,
      ...(stalledEndpoint ? { stalledEndpoint: cleanText(stalledEndpoint, 72) } : {}),
      ...(stalled?.label ? { nextHop: cleanText(stalled.label, 64) } : {}),
      attempts, converted: deps.length > 0, active, exhausted: !active && attempts >= limit,
    })
  }
  return out.sort((a, b) => Number(a.exhausted) - Number(b.exhausted) || b.declaredHops - a.declaredHops ||
    a.id.localeCompare(b.id))
}
