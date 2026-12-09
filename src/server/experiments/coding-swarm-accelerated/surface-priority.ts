/**
 * `coding-swarm-accelerated` structural surface prioritization (target-agnostic, no caps, no wordlists).
 *
 * - `isStaticAssetOp`: persona-invariant frontend build assets (bundles, styles, fonts, media) never become swarm ops.
 *   Classified only by the shared structural static-asset extension table (`hasStaticAssetExtension`), so a
 *   real application endpoint under an `/assets/` or `/static/` prefix stays seeded.
 * - `stratifyOps`: one deterministic order for area packets, shards, and frontier slices. Every distinct API namespace
 *   (leading path segments through the first version segment, e.g. `/api/v1` vs `/api/v2`, or the protocol for
 *   GraphQL / tRPC / Next-Action) contributes its best op to a head round, then the rest are dealt by structural tier
 *   (object-scoped + mutating API ops first; unparameterized collection reads, anonymous entry points, and non-API
 *   routes last), round-robin across namespaces and, within a namespace, across resource families (path with
 *   parameter segments collapsed and trailing parameters dropped). With a model route-family ranking
 *   (`familyPriorityRanks`, shared 1-call triage `rankRouteFamiliesWithLlm`, keyed by `extractRouteFamily`) the
 *   ranked families lead in rank order, dealt round-robin one family at a time so concurrent area workers / shards
 *   start on distinct families; structural order applies only within a family, to unranked ops, or when the map is
 *   empty (`--no-llm`, skipped or failed triage).
 * - `renderTopWithinBytes`: byte-bounded rendering that keeps the HEAD of a prioritized list (the newest-kept
 *   renderer would keep the lowest-priority tail).
 */
import { hasStaticAssetExtension } from '../../core/discovery/harvest-route-class.ts'
import {
  extractRouteFamily,
  type FamilyPriorityRanks,
} from '../../core/coverage/obligation-priority.ts'

/** Structural fields of a seeded surface op the prioritizer reads. */
export interface PrioritizableOp {
  readonly opId: string
  readonly method: string
  readonly pathTemplate: string
  readonly protocol: string
  readonly personas: readonly string[]
  readonly roleDenials: readonly unknown[]
}

const READ_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS'])
/** Version segment: `v1`, `v2.1`, `v1beta`, or a date-pinned version (`2024-01-01`). */
const VERSION_SEGMENT_RE = /^(?:v\d+(?:\.\d+)*(?:[a-z]+\d*)?|\d{4}-\d{2}(?:-\d{2})?)$/i

const isParamSegment = (seg: string): boolean =>
  seg.startsWith(':') || seg === '*' || (seg.startsWith('{') && seg.endsWith('}'))

const segmentsOf = (pathTemplate: string): string[] =>
  (pathTemplate.split('?')[0] ?? '').split('/').filter(Boolean)

/** A persona-invariant frontend build asset (never seeded): structural file-extension classification only. */
export function isStaticAssetOp(op: Pick<PrioritizableOp, 'pathTemplate' | 'protocol'>): boolean {
  return op.protocol === 'rest' && hasStaticAssetExtension(op.pathTemplate)
}

interface RouteShape {
  readonly namespace: string
  readonly family: string
  /** Lexicographic structural tier (lower = earlier): entry/non-API, then collection, then read. */
  readonly tier: number
  readonly versioned: boolean
}

/** API namespace + resource family + structural tier of one op. */
function routeShapeOf(op: PrioritizableOp, anonymous: ReadonlySet<string>): RouteShape {
  const segs = segmentsOf(op.pathTemplate)
  const objectScoped = segs.some(isParamSegment)
  const mutating = !READ_METHODS.has(op.method)
  let namespace: string
  let rest: string[]
  let versioned = false
  if (op.protocol !== 'rest') {
    namespace = op.protocol
    rest = [op.opId]
  } else {
    const leadingLiterals = segs.findIndex(isParamSegment)
    const literalRun = leadingLiterals < 0 ? segs : segs.slice(0, leadingLiterals)
    const version = literalRun.findIndex(s => VERSION_SEGMENT_RE.test(s))
    versioned = version >= 0
    const cut = versioned ? version + 1 : Math.min(1, segs.length)
    namespace = `/${segs.slice(0, cut).join('/')}`
    rest = segs.slice(cut)
  }
  const collapsed = rest.map(s => (isParamSegment(s) ? '{}' : s))
  while (collapsed.length > 0 && collapsed[collapsed.length - 1] === '{}') collapsed.pop()
  const family = `${namespace}|${collapsed.join('/')}`
  // API-shaped: an RPC protocol, a versioned namespace, or a nested route under a shared namespace root.
  const apiShaped = op.protocol !== 'rest' || versioned || segs.length > 1
  // Anonymous entry point: an unparameterized op the host saw an unauthenticated persona reach with a 2xx.
  const anonEntry = !objectScoped && op.personas.some(p => anonymous.has(p))
  const hasDenial = op.roleDenials.length > 0
  const entryOrNonApi = (!apiShaped || anonEntry) && !hasDenial
  const tier = (entryOrNonApi ? 4 : 0) + (objectScoped || hasDenial ? 0 : 2) + (mutating ? 0 : 1)
  return { namespace, family, tier, versioned }
}

/** Round-robin interleave of ordered queues (first item of each queue, then the second, ...). */
function interleave<T>(queues: readonly (readonly T[])[]): T[] {
  const out: T[] = []
  for (let round = 0; queues.some(q => round < q.length); round += 1) {
    for (const q of queues) if (round < q.length) out.push(q[round]!)
  }
  return out
}

const NO_RANKS: FamilyPriorityRanks = new Map()

/**
 * Deterministic stratified order (see module doc). A permutation of `ops`: nothing is dropped, so every downstream
 * consumer (packet, shard deal, frontier slice) still covers the whole surface — only the order changes. A non-empty
 * `familyPriorityRanks` (rank `0` = highest) puts model-ranked route families first: one op per family per round in
 * rank order (each family's ops in structural order), then every unranked op in structural order.
 */
export function stratifyOps<T extends PrioritizableOp>(
  ops: readonly T[],
  anonymous: ReadonlySet<string>,
  familyPriorityRanks: FamilyPriorityRanks = NO_RANKS,
): T[] {
  if (familyPriorityRanks.size === 0) return stratifyStructural(ops, anonymous)
  const ranked = new Map<number, T[]>()
  const unranked: T[] = []
  for (const op of ops) {
    const rank = familyPriorityRanks.get(extractRouteFamily(op.pathTemplate, op.opId))
    if (rank === undefined) {
      unranked.push(op)
      continue
    }
    const family = ranked.get(rank) ?? []
    family.push(op)
    ranked.set(rank, family)
  }
  const families = [...ranked.entries()]
    .sort(([a], [b]) => a - b)
    .map(([, family]) => stratifyStructural(family, anonymous))
  return [...interleave(families), ...stratifyStructural(unranked, anonymous)]
}

/** Structural-only stratified order (namespace head round, then tiers round-robin across namespaces / families). */
function stratifyStructural<T extends PrioritizableOp>(
  ops: readonly T[],
  anonymous: ReadonlySet<string>,
): T[] {
  const shaped = ops
    .map(op => ({ op, shape: routeShapeOf(op, anonymous) }))
    .sort((a, b) => a.shape.tier - b.shape.tier || a.op.opId.localeCompare(b.op.opId))
  type Shaped = (typeof shaped)[number]
  const namespaces = new Map<string, Shaped[]>()
  for (const s of shaped) {
    const list = namespaces.get(s.shape.namespace) ?? []
    list.push(s)
    namespaces.set(s.shape.namespace, list)
  }
  // Head round: each namespace's best op, best tier first (versioned API namespaces before unversioned on ties).
  const heads = [...namespaces.values()]
    .map(list => list[0]!)
    .sort(
      (a, b) =>
        a.shape.tier - b.shape.tier ||
        Number(b.shape.versioned) - Number(a.shape.versioned) ||
        a.shape.namespace.localeCompare(b.shape.namespace),
    )
  const nsOrder = heads.map(h => h.shape.namespace)
  const headSet = new Set(heads)
  const out: T[] = heads.map(h => h.op)
  const tiers = [...new Set(shaped.map(s => s.shape.tier))].sort((a, b) => a - b)
  for (const tier of tiers) {
    const perNamespace = nsOrder.map(ns => {
      const families = new Map<string, T[]>()
      for (const s of namespaces.get(ns)!) {
        if (s.shape.tier !== tier || headSet.has(s)) continue
        const fam = families.get(s.shape.family) ?? []
        fam.push(s.op)
        families.set(s.shape.family, fam)
      }
      return interleave([...families.values()])
    })
    out.push(...interleave(perNamespace))
  }
  return out
}

/**
 * Byte-bounded rendering that keeps the HEAD (highest-priority lines) of an ordered list; dropped lines are summarised
 * by one trailing marker naming where the full list lives.
 */
export function renderTopWithinBytes(
  lines: readonly string[],
  maxBytes: number,
  omittedHint = '',
): { readonly text: string; readonly omitted: number } {
  const kept: string[] = []
  let used = 0
  for (const line of lines) {
    const bytes = Buffer.byteLength(line, 'utf8') + 1
    if (used + bytes > maxBytes) break
    kept.push(line)
    used += bytes
  }
  const omitted = lines.length - kept.length
  if (omitted === 0) return { text: kept.join('\n'), omitted }
  const marker = `…${omitted} lower-priority entries omitted${omittedHint ? ` (${omittedHint})` : ''}`
  return { text: [...kept, marker].join('\n'), omitted }
}
