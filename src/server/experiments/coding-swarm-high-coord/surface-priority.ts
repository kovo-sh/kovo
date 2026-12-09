/**
 * Experiment `coding-swarm-high-coord` — target-agnostic surface prioritization for the LeadCoordinator digest,
 * host-projected lead dispatch, and worker lead claims.
 *
 * Host wire templates arrive in raw discovery order, so one large crawled block (a single API version, an auth
 * router, or frontend build chunks) used to fill every early worker wave and — because byte-bounded digests keep
 * the NEWEST lines — push the earliest-discovered namespaces out of the planner's view. This module:
 *   - drops frontend build assets (framework build output, script / style / source-map / image / font files) that
 *     are never server-side verification surfaces; routes under an API namespace are always kept;
 *   - ranks every remaining route into structural signal tiers (API vs. non-API, object-scoped or mutating vs.
 *     bare collection read) and, inside each tier, interleaves round-robin across API namespaces (`/api/v1`,
 *     `/api/v2`, `/rest`, `/graphql`, ...) and, inside each namespace, across resource families;
 *   - lets workers claim leads on resource families no other active worker session is probing yet.
 * Pure ordering and filtering: no route is truncated here, and no numeric ceiling is introduced.
 */
import type { RuntimeWireTemplate } from '../../core/ports/kovo-scan-runtime.ts'
import type { EscalationBoard, VerificationLead } from './lead-planner.ts'

/** Framework build-output prefixes served as static bundles (never server handlers). */
const BUILD_OUTPUT_PREFIXES = ['/_next/static/', '/_next/image']
/** File extensions of client-side build assets (scripts, styles, source maps, images, fonts). */
const STATIC_ASSET_EXTENSIONS = new Set([
  'js',
  'mjs',
  'cjs',
  'css',
  'map',
  'png',
  'jpg',
  'jpeg',
  'gif',
  'svg',
  'webp',
  'avif',
  'ico',
  'bmp',
  'woff',
  'woff2',
  'ttf',
  'otf',
  'eot',
])
/** Conventional root segments of API protocol mounts (REST / GraphQL / RPC), independent of any target app. */
const API_ROOT_SEGMENTS = new Set(['api', 'rest', 'graphql', 'trpc', 'rpc'])
const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS'])
/** Signal tiers: API object/mutating, API collection read, non-API object/mutating, non-API read. */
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
  /** Leading mount (`/api/v1`, `/rest/v2`, `/graphql`, `/api`, or a bare first segment). */
  readonly namespace: string
  /** Static segments after the namespace up to the first path parameter (collection + item + sub-resources). */
  readonly family: string
  readonly api: boolean
  readonly objectScoped: boolean
}

function surfaceKey(pathTemplate: string): SurfaceKey {
  const segs = pathSegments(pathTemplate)
  const firstParam = segs.findIndex(isParamSegment)
  const staticHead = firstParam < 0 ? segs : segs.slice(0, firstParam)
  const version = staticHead.findIndex(s => VERSION_SEGMENT.test(s))
  const nsLength = version >= 0 ? version + 1 : Math.min(1, staticHead.length)
  const root = (segs[0] ?? '').toLowerCase()
  return {
    namespace: `/${staticHead.slice(0, nsLength).join('/')}`,
    family: staticHead.slice(nsLength).join('/'),
    api: version >= 0 || API_ROOT_SEGMENTS.has(root),
    objectScoped: firstParam >= 0,
  }
}

/** True for frontend build assets: framework build output, or a non-API path ending in an asset extension. */
function isStaticAssetPath(pathTemplate: string): boolean {
  const path = pathTemplate.split(/[?#]/, 1)[0] ?? ''
  if (BUILD_OUTPUT_PREFIXES.some(p => path.startsWith(p))) return true
  if (surfaceKey(path).api) return false
  const last = pathSegments(path).at(-1) ?? ''
  const dot = last.lastIndexOf('.')
  return dot > 0 && STATIC_ASSET_EXTENSIONS.has(last.slice(dot + 1).toLowerCase())
}

/** 0 = API object-scoped / mutating, 1 = API collection read, 2 / 3 = the same split for non-API routes. */
function signalTier(method: string, key: SurfaceKey): number {
  const highSignal = key.objectScoped || !SAFE_METHODS.has(method.toUpperCase())
  return (key.api ? 0 : 2) + (highSignal ? 0 : 1)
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

/**
 * Drop frontend build assets, then order every remaining route by signal tier, interleaving each tier round-robin
 * across API namespaces and resource families (host order kept inside a family). Every non-asset route survives.
 */
export function prioritizeSurface<T extends RuntimeWireTemplate>(templates: readonly T[]): T[] {
  const tiers = Array.from({ length: SIGNAL_TIERS }, () => new Map<string, Map<string, T[]>>())
  for (const t of templates) {
    if (isStaticAssetPath(t.pathTemplate)) continue
    const key = surfaceKey(t.pathTemplate)
    const byNamespace = tiers[signalTier(t.method, key)]!
    const fams = byNamespace.get(key.namespace) ?? new Map<string, T[]>()
    byNamespace.set(key.namespace, fams)
    const list = fams.get(key.family) ?? []
    fams.set(key.family, list)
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

const familyOf = (pathTemplate: string): string => {
  const key = surfaceKey(pathTemplate)
  return `${key.namespace} ${key.family}`
}

/**
 * Run-scoped worker lead queue: a claim prefers the earliest open lead whose resource family no active worker
 * session is probing (then the least-loaded family), so concurrent workers spread across families instead of
 * piling onto one block. Active counts live only while a session runs (`run`), so the map drains with the pool.
 */
export class FamilyAwareLeadQueue {
  private readonly leads: VerificationLead[]
  private readonly active = new Map<string, number>()

  constructor(board: EscalationBoard) {
    this.leads = [...board.leads.values()].filter(l => l.status === 'open')
  }

  push(lead: VerificationLead): void {
    this.leads.push(lead)
  }

  claim(): VerificationLead | undefined {
    let best = -1
    let bestLoad = Infinity
    for (let i = 0; i < this.leads.length && bestLoad > 0; i += 1) {
      const load = this.active.get(familyOf(this.leads[i]!.pathTemplate)) ?? 0
      if (load < bestLoad) [best, bestLoad] = [i, load]
    }
    return best < 0 ? undefined : this.leads.splice(best, 1)[0]
  }

  /** Count `lead`'s family as active while `session` runs (claim + run happen without an await in between). */
  async run<T>(lead: VerificationLead, session: () => Promise<T>): Promise<T> {
    const family = familyOf(lead.pathTemplate)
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
