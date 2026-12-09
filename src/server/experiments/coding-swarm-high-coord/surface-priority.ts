/**
 * Experiment `coding-swarm-high-coord` — target-agnostic surface prioritization for the LeadCoordinator digest,
 * host-projected lead dispatch, and worker lead claims.
 *
 * Host wire templates arrive in raw discovery order, so one large crawled block (a single API version, an auth
 * router, or frontend build chunks) used to fill every early worker wave and — because byte-bounded digests keep
 * the NEWEST lines — push the earliest-discovered namespaces out of the planner's view. This module:
 *   - drops persona-invariant frontend build assets through the shared structural classifier
 *     (`hasStaticAssetExtension`, the same table discovery, Autorize replay, and the accelerated swarm use), so every
 *     engine keeps or drops the same path;
 *   - ranks every remaining route into structural signal tiers (API-shaped vs. not — a versioned namespace or a
 *     nested path, never a segment wordlist — and object-scoped or mutating vs. bare collection read) and, inside
 *     each tier, interleaves round-robin across namespaces (leading segments through the first version segment, or
 *     the first segment) and, inside each namespace, across resource families (the shared `extractRouteFamily`);
 *   - lets workers claim leads on resource families no other active worker session is probing yet.
 * When the run's one-call model route triage (`core/coverage/llm-route-triage.ts`) produced a family ranking
 * (`FamilyPriorityRanks`, keyed by the shared `extractRouteFamily`), that rank is the primary order: the structural
 * tier / interleave order above only breaks ties (and is the whole order under `--no-llm` or a triage fallback).
 * Static-asset filtering and the anti-pileup family spread (`takeFamilyDiverse`, `FamilyAwareLeadQueue`) still apply.
 * Pure ordering and filtering: no route is truncated here, and no numeric ceiling is introduced.
 */
import { hasStaticAssetExtension } from '../../core/discovery/harvest-route-class.ts'
import {
  extractRouteFamily,
  type FamilyPriorityRanks,
} from '../../core/coverage/obligation-priority.ts'
import type { RuntimeWireTemplate } from '../../core/ports/kovo-scan-runtime.ts'
import type { EscalationBoard, VerificationLead } from './lead-planner.ts'

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS'])
/** Signal tiers: API-shaped object/mutating, API-shaped collection read, then the same split for other routes. */
const SIGNAL_TIERS = 4

const VERSION_SEGMENT = /^v\d+(?:\.\d+)*$/i
const UUID_SEGMENT = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

/** Path-parameter placeholder (`[id]`, `[[...slug]]`, `:id`, `{id}`, `<id>`) or a concrete numeric / UUID id. */
function isParamSegment(seg: string): boolean {
  return (
    (seg.startsWith('[') && seg.endsWith(']')) ||
    seg.startsWith(':') ||
    (seg.startsWith('{') && seg.endsWith('}')) ||
    (seg.startsWith('<') && seg.endsWith('>')) ||
    /^\d+$/.test(seg) ||
    UUID_SEGMENT.test(seg)
  )
}

function pathSegments(pathTemplate: string): string[] {
  const path = pathTemplate.split(/[?#]/, 1)[0] ?? ''
  return path.split('/').filter(Boolean)
}

interface SurfaceKey {
  /** Leading mount: segments through the first version segment (`/api/v1`), else the bare first segment. */
  readonly namespace: string
  /** Structural API shape: a versioned namespace or a nested path (no root-segment wordlist). */
  readonly apiShaped: boolean
  readonly objectScoped: boolean
}

function surfaceKey(pathTemplate: string): SurfaceKey {
  const segs = pathSegments(pathTemplate)
  const firstParam = segs.findIndex(isParamSegment)
  const staticHead = firstParam < 0 ? segs : segs.slice(0, firstParam)
  const version = staticHead.findIndex(s => VERSION_SEGMENT.test(s))
  const nsLength = version >= 0 ? version + 1 : Math.min(1, staticHead.length)
  return {
    namespace: `/${staticHead.slice(0, nsLength).join('/')}`,
    apiShaped: version >= 0 || segs.length > 1,
    objectScoped: firstParam >= 0,
  }
}

/** 0 = API-shaped object-scoped / mutating, 1 = API-shaped collection read, 2 / 3 = the same split otherwise. */
function signalTier(method: string, key: SurfaceKey): number {
  const highSignal = key.objectScoped || !SAFE_METHODS.has(method.toUpperCase())
  return (key.apiShaped ? 0 : 2) + (highSignal ? 0 : 1)
}

/** Round-robin across namespaces (first-seen order), and across each namespace's families in turn. */
function interleave<T>(byNamespace: Map<string, Map<string, T[]>>): T[] {
  const cursors = [...byNamespace.values()].map(fams => ({ queues: [...fams.values()], next: 0 }))
  let left = cursors.reduce((n, c) => n + c.queues.reduce((m, q) => m + q.length, 0), 0)
  const out: T[] = []
  while (left > 0) {
    for (const c of cursors) {
      for (let i = 0; i < c.queues.length; i += 1) {
        const idx = (c.next + i) % c.queues.length
        const item = c.queues[idx]!.shift()
        if (item === undefined) continue
        out.push(item)
        left -= 1
        c.next = (idx + 1) % c.queues.length
        break
      }
    }
  }
  return out
}

const NO_RANKS: FamilyPriorityRanks = new Map()

/** Model rank of a route's family (`0` = highest); families the triage did not see sort after every ranked one. */
function familyRank(ranks: FamilyPriorityRanks, route: RuntimeWireTemplate): number {
  return ranks.get(leadFamilyOf(route)) ?? ranks.size
}

/**
 * Drop frontend build assets, then order every remaining route by signal tier, interleaving each tier round-robin
 * across API namespaces and resource families (host order kept inside a family). With a non-empty model family
 * ranking, routes are ordered by family rank ascending and that structural order only breaks ties. Every non-asset
 * route survives.
 */
export function prioritizeSurface<T extends RuntimeWireTemplate>(
  templates: readonly T[],
  familyPriorityRanks: FamilyPriorityRanks = NO_RANKS,
): T[] {
  const structural = structuralOrder(templates)
  if (familyPriorityRanks.size === 0) return structural
  return structural
    .map((t, i) => ({ t, i, rank: familyRank(familyPriorityRanks, t) }))
    .sort((a, b) => a.rank - b.rank || a.i - b.i)
    .map(e => e.t)
}

function structuralOrder<T extends RuntimeWireTemplate>(templates: readonly T[]): T[] {
  const tiers = Array.from({ length: SIGNAL_TIERS }, () => new Map<string, Map<string, T[]>>())
  for (const t of templates) {
    if (hasStaticAssetExtension(t.pathTemplate)) continue
    const key = surfaceKey(t.pathTemplate)
    const byNamespace = tiers[signalTier(t.method, key)]!
    const fams = byNamespace.get(key.namespace) ?? new Map<string, T[]>()
    byNamespace.set(key.namespace, fams)
    const family = leadFamilyOf(t)
    const list = fams.get(family) ?? []
    fams.set(family, list)
    list.push(t)
  }
  return tiers.flatMap(interleave)
}

/**
 * Digest order for byte-bounded sections that keep the NEWEST (tail) lines: highest-priority entries go last, so a
 * truncated digest omits the lowest-signal routes instead of whole early-discovered namespaces.
 */
export function tailPriorityOrder<T>(prioritized: readonly T[]): T[] {
  return [...prioritized].reverse()
}

/**
 * Resource family of a route or lead: the shared opId-aware `extractRouteFamily` key, the SAME key the triage ranks
 * (`familyRank`) use, so the anti-pileup load bucket, the structural interleave, and the rank order never disagree
 * (a Server Action / RPC op multiplexed on a page path is its own family, never the page's load bucket).
 */
export const leadFamilyOf = (route: {
  readonly pathTemplate: string
  readonly opId?: string | undefined
}): string => extractRouteFamily(route.pathTemplate, route.opId)

/**
 * Remove and return the earliest queued route whose anti-pileup family is not in `busyFamilies` (falling back to the
 * earliest route when every family is busy), so a rank-ordered queue still spreads one wave across families.
 */
export function takeFamilyDiverse<T extends RuntimeWireTemplate>(
  queue: T[],
  busyFamilies: ReadonlySet<string>,
): T | undefined {
  const idx = queue.findIndex(t => !busyFamilies.has(leadFamilyOf(t)))
  return queue.splice(Math.max(idx, 0), 1)[0]
}

/**
 * Run-scoped worker lead queue: a claim prefers an open lead whose resource family no active worker session is
 * probing (then the least-loaded family), so concurrent workers spread across families instead of piling onto one
 * block; among equally loaded leads the model family rank (the board's triage ranking by default) wins, then queue
 * order. Active counts live only while a session runs (`run`), so the map drains with the pool.
 */
export class FamilyAwareLeadQueue {
  private readonly leads: VerificationLead[]
  private readonly active = new Map<string, number>()
  private readonly ranks: FamilyPriorityRanks

  constructor(
    board: EscalationBoard,
    familyPriorityRanks: FamilyPriorityRanks = board.familyPriorityRanks,
  ) {
    this.leads = [...board.leads.values()].filter(l => l.status === 'open')
    this.ranks = familyPriorityRanks
  }

  push(lead: VerificationLead): void {
    this.leads.push(lead)
  }

  claim(): VerificationLead | undefined {
    let best = -1
    let bestLoad = Infinity
    let bestRank = Infinity
    for (let i = 0; i < this.leads.length; i += 1) {
      const lead = this.leads[i]!
      const load = this.active.get(leadFamilyOf(lead)) ?? 0
      if (load > bestLoad) continue
      const rank = this.ranks.size > 0 ? familyRank(this.ranks, lead) : 0
      if (load < bestLoad || rank < bestRank) [best, bestLoad, bestRank] = [i, load, rank]
    }
    return best < 0 ? undefined : this.leads.splice(best, 1)[0]
  }

  /** Count `lead`'s family as active while `session` runs (claim + run happen without an await in between). */
  async run<T>(lead: VerificationLead, session: () => Promise<T>): Promise<T> {
    const family = leadFamilyOf(lead)
    this.active.set(family, (this.active.get(family) ?? 0) + 1)
    try {
      return await session()
    } finally {
      const n = (this.active.get(family) ?? 1) - 1
      if (n > 0) this.active.set(family, n)
      else this.active.delete(family)
    }
  }
}
