/**
 * Within-tier work ordering for the host earned-completion ledger: route-family diversity, so concurrent workers
 * spread across every resource family / API namespace instead of all receiving the alphabetically first route for the
 * whole run.
 *
 * Everything here is structural over the obligation signature (path segment shapes, HTTP method safety, attempt and
 * lease counts) — never target names, semantic words, or numeric caps. Without a model ranking, tier semantics are
 * preserved: diversity only reorders rows inside one impact tier. An optional model-ranked family order
 * (`FamilyPriorityRanks`, produced once per run by `llm-route-triage.ts`) becomes the primary key right after the
 * anti-pileup family / protocol lease tallies, ahead of the keyword tier and attempt tallies; the structural order is
 * then only the unranked tie-breaker (and the whole `--no-llm` order). Static build-asset exclusion is not decided
 * here: every coverage caller routes through the shared structural classifier (`core/discovery/harvest-route-class.ts`).
 *
 * Pure, synchronous, zero I/O, zero module-level mutable state (per-call memo maps only).
 */
import { protocolOpIdOf, splitOperationSuffix } from '../../protocol/operation-key.ts'
import type { ObligationTier } from '../ports/kovo-scan-runtime.ts'
import type { OperationKey, OperationProtocol, RouteFamilyKey } from '../ports/surface-types.ts'
import { normalizeRouteTemplate } from '../url/route-template.ts'

/** RFC 9110 safe methods plus the GraphQL read operation; anything else (incl. `ALL` / `EVENT`) may change state. */
export const SAFE_METHODS: ReadonlySet<string> = new Set([
  'GET',
  'HEAD',
  'OPTIONS',
  'TRACE',
  'QUERY',
])

export const byString = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)

/** The obligation fields ordering reads (structural subset of `CoverageObligation`). */
export interface PrioritizedObligation {
  readonly key: string
  readonly method: string
  readonly pathTemplate: string
  readonly tier: ObligationTier
  readonly attempts: number
}

const pathOnly = (path: string): string => {
  const cut = path.search(/[?#]/)
  return cut === -1 ? path : path.slice(0, cut)
}

// ---- branded identity constructors (sole mint sites for OperationKey / RouteFamilyKey) ------------------------

/** Non-blank `METHOD` token, one space, then the (possibly `#<opId>`-suffixed) path on a single line. */
const OPERATION_KEY_RE = /^\S+ [^\r\n]*$/

/** Fail-closed: throws on a malformed key instead of branding it. */
function toOperationKey(raw: string): OperationKey {
  if (!OPERATION_KEY_RE.test(raw)) throw new TypeError('malformed operation key')
  return raw as OperationKey
}

/** Fail-closed: a route family is always an absolute path (optionally `#<protocol>`-marked). */
function toRouteFamilyKey(raw: string): RouteFamilyKey {
  if (!raw.startsWith('/')) throw new TypeError('malformed route family key')
  return raw as RouteFamilyKey
}

// ---- operation protocol identity -----------------------------------------------------------------------------

/** Canonical protocol union lives at the ports boundary (`surface-types.ts`); re-exported for existing importers. */
export type { OperationProtocol }

/**
 * Multiplexed-operation opId prefix -> protocol: the canonical `operation-key.ts` prefixes plus the route-IR static
 * Server Action symbol (`#action:<export>`) and the long-form GraphQL prefix (`#graphql:<op>`).
 */
const OP_ID_PROTOCOLS: ReadonlyMap<string, OperationProtocol> = new Map([
  ['next-action', 'next-action'],
  ['action', 'next-action'],
  ['gql', 'graphql'],
  ['graphql', 'graphql'],
  ['trpc', 'trpc'],
  ['jsonrpc', 'jsonrpc'],
])
/** Transport endpoint segment (`/graphql`, `/api/trpc/<proc>`, `/jsonrpc`) -> protocol. */
const SEGMENT_PROTOCOLS: ReadonlyMap<string, OperationProtocol> = new Map([
  ['graphql', 'graphql'],
  ['trpc', 'trpc'],
  ['jsonrpc', 'jsonrpc'],
])

/** `<prefix>:<id>` when `candidate` is one whitespace-free opId whose prefix is a known multiplexed protocol. */
const multiplexedOpId = (candidate: string): string => {
  const colon = candidate.indexOf(':')
  const ok = colon > 0 && colon < candidate.length - 1 && !/\s/.test(candidate)
  return ok && OP_ID_PROTOCOLS.has(candidate.slice(0, colon)) ? candidate : ''
}

/** A bare multiplexed opId, else the first `#<prefix>:<id>` fragment (up to the next `#` / `?`) of a key / template. */
function multiplexedFragmentOpId(s: string): string {
  const bare = s.includes('#') ? '' : multiplexedOpId(s.trim())
  if (bare) return bare
  for (const fragment of s.split('#').slice(1)) {
    const id = multiplexedOpId(fragment.split('?', 1)[0] ?? '')
    if (id) return id
  }
  return ''
}

/**
 * The protocol opId (`next-action:<id>`, `action:<export>`, `gql:…`) carried by an operation, read from the explicit
 * `opId` first (full `METHOD /path#<opId>` key or a bare opId), then the template's `#<opId>` suffix; `''` for REST.
 * Canonical `operation-key.ts` opIds win; a non-canonical multiplexed prefix (`OP_ID_PROTOCOLS`) is the fallback.
 */
export function operationProtocolOpId(pathTemplate: string, opId?: string): string {
  for (const s of [opId ?? '', pathTemplate]) {
    const id = splitOperationSuffix(s).opId || protocolOpIdOf(s) || multiplexedFragmentOpId(s)
    if (id) return id
  }
  return ''
}

const suffixProtocolOf = (protocolOpId: string): OperationProtocol | undefined =>
  OP_ID_PROTOCOLS.get(protocolOpId.slice(0, protocolOpId.indexOf(':')))

/**
 * Protocol of an operation: its protocol opId (explicit `opId` or `#<opId>` template suffix) wins, so
 * `POST /page#next-action:<id>` is always `next-action`, never a page POST; else a transport endpoint segment.
 */
export function detectOperationProtocol(pathTemplate: string, opId?: string): OperationProtocol {
  const fromOpId = suffixProtocolOf(operationProtocolOpId(pathTemplate, opId))
  if (fromOpId) return fromOpId
  for (const seg of segmentsOf(pathTemplate)) {
    const p = SEGMENT_PROTOCOLS.get(seg.toLowerCase())
    if (p) return p
  }
  return 'rest'
}

/** Protocols a minted family / namespace key may carry as its trailing `#<protocol>` marker. */
const FAMILY_KEY_PROTOCOLS: ReadonlySet<string> = new Set(OP_ID_PROTOCOLS.values())

/**
 * `#<protocol>` marker for an operation multiplexed behind its URL by a protocol opId (`''` otherwise). An input
 * that is already a minted family / namespace key (`/page#next-action`, `/graphql#graphql`) keeps its marker, so
 * re-keying a family (focus families, board areas) is idempotent instead of collapsing it into the page family.
 */
const multiplexMarker = (pathTemplate: string, opId: string | undefined): string => {
  const p = suffixProtocolOf(operationProtocolOpId(pathTemplate, opId))
  if (p) return `#${p}`
  const hash = pathTemplate.lastIndexOf('#')
  const keyMarker = hash === -1 ? '' : pathTemplate.slice(hash + 1)
  return FAMILY_KEY_PROTOCOLS.has(keyMarker) ? `#${keyMarker}` : ''
}

/**
 * Identity of a runtime wire template for de-duplication: `METHOD path` plus its protocol opId, so distinct
 * multiplexed operations on one URL (Server Actions, GraphQL / tRPC / JSON-RPC ops) never collapse into one row,
 * while REST rows keep their `METHOD path` identity (equal across catalog / vault / seed producers).
 */
export function wireTemplateIdentity(t: {
  readonly method: string
  readonly pathTemplate: string
  readonly opId?: string
}): OperationKey {
  const opId = operationProtocolOpId(t.pathTemplate, t.opId)
  const path = splitOperationSuffix(t.pathTemplate).path
  return toOperationKey(`${t.method.toUpperCase()} ${path}${opId ? `#${opId}` : ''}`)
}

// ---- route family / namespace --------------------------------------------------------------------------------

/** Template placeholders: `:id`, `[id]`, `[...slug]`, `[[...slug]]`, `{id}`, `<id>`, `*` / `*rest`. */
const TEMPLATE_PARAM_RE = /^(?::.+|\[{1,2}[^\]]+\]{1,2}|\{[^}]+\}|<[^>]+>|\*.*)$/
/** API version segment (`v1`, `v2beta`, `v1.2`). */
const VERSION_SEGMENT_RE = /^v\d+(?:[.\w-]*)$/i

/**
 * Template placeholder, or a concrete object identifier per the canonical route normalizer (UUIDs, ULIDs, CUIDs and
 * other opaque tokens, numeric / hex / prefixed ids), so every producer's concrete ids fold into one route family.
 */
const isObjectIdSegment = (s: string): boolean =>
  TEMPLATE_PARAM_RE.test(s) || normalizeRouteTemplate(`/${s}`) === '/:id'
function segmentsOf(pathTemplate: string): string[] {
  return pathOnly(pathTemplate)
    .split('/')
    .filter(s => s.length > 0)
}

/** Route shape: every object-id segment replaced by `{id}` (concrete ids and template syntaxes collapse together). */
export function normalizeRouteShape(pathTemplate: string): string {
  return `/${segmentsOf(pathTemplate)
    .map(s => (isObjectIdSegment(s) ? '{id}' : s))
    .join('/')}`
}

/**
 * Resource family of a route: the path with every object-id segment removed, so a collection and its per-object
 * routes share one family (`/x/items` and `/x/items/[itemId]`) while nested sub-resources stay distinct. A
 * protocol-multiplexed operation (`#next-action:` / `#gql:` / `#trpc:` / `#jsonrpc:` opId) gets a `#<protocol>`
 * marker, so Server Actions / RPC ops form their own family instead of hiding inside the page's family.
 * `opId` is deliberately required (`undefined` only when the operation's opId already rides in `pathTemplate` or the
 * input is a family key): a multiplexed row (`{ pathTemplate: '/graphql', opId: 'gql:…' }`) keyed without its opId
 * collapses into the transport family and misses its triage rank, so `tsc` flags every call site that drops it.
 */
export function extractRouteFamily(pathTemplate: string, opId: string | undefined): RouteFamilyKey {
  const family = `/${segmentsOf(pathTemplate)
    .filter(s => !isObjectIdSegment(s))
    .join('/')}`
  return toRouteFamilyKey(`${family}${multiplexMarker(pathTemplate, opId)}`)
}

/** API namespace: first segment plus a following version segment (`/api/v1`, `/rest`, `/`), `#<protocol>`-marked. */
export function extractApiNamespace(pathTemplate: string, opId: string | undefined): string {
  const marker = multiplexMarker(pathTemplate, opId)
  const [first, second] = segmentsOf(pathTemplate)
  if (first === undefined || isObjectIdSegment(first)) return `/${marker}`
  return second !== undefined && VERSION_SEGMENT_RE.test(second)
    ? `/${first}/${second}${marker}`
    : `/${first}${marker}`
}

/**
 * Within-tier structural risk (higher = earlier): one point each for an object-id segment (template placeholder or
 * concrete id syntax), a state-changing method (RFC 9110 method safety), and a protocol-multiplexed operation (a
 * decoded `#<opId>` RPC / Server Action whose arguments ride in the body, never below a bare page read).
 * Parameterized / mutating routes therefore rank ahead of unparameterized collection GETs. Never reads path words:
 * segment names carry no risk.
 */
export function computeObligationRiskScore(
  o: Pick<PrioritizedObligation, 'method' | 'pathTemplate'>,
): number {
  const parameterized = segmentsOf(o.pathTemplate).some(isObjectIdSegment)
  const mutating = !SAFE_METHODS.has(o.method.trim().toUpperCase())
  const multiplexed = multiplexMarker(o.pathTemplate, undefined) !== ''
  return Number(parameterized) + Number(mutating) + Number(multiplexed)
}

/** Route family -> priority rank (`0` = highest). Empty = unranked (structural risk ordering only). */
export type FamilyPriorityRanks = ReadonlyMap<string, number>
const NO_RANKS: FamilyPriorityRanks = new Map()

// ---- diversity index -----------------------------------------------------------------------------------------

interface RouteShape {
  readonly family: string
  readonly namespace: string
  readonly protocol: OperationProtocol
  readonly risk: number
}

/** Per-call family / namespace / protocol attempt and lease tallies (memoised shapes; dropped when the call returns). */
class DiversityIndex {
  private readonly shapes = new Map<string, RouteShape>()
  readonly familyAttempts = new Map<string, number>()
  readonly namespaceAttempts = new Map<string, number>()
  readonly familyLeases = new Map<string, number>()
  readonly namespaceLeases = new Map<string, number>()
  readonly protocolLeases = new Map<string, number>()

  readonly ranks: FamilyPriorityRanks

  constructor(
    all: Iterable<PrioritizedObligation>,
    leases: Iterable<PrioritizedObligation> = [],
    ranks: FamilyPriorityRanks = NO_RANKS,
  ) {
    this.ranks = ranks
    for (const o of all) {
      const s = this.shape(o)
      bump(this.familyAttempts, s.family, o.attempts)
      bump(this.namespaceAttempts, s.namespace, o.attempts)
    }
    for (const o of leases) {
      const s = this.shape(o)
      bump(this.familyLeases, s.family, 1)
      bump(this.namespaceLeases, s.namespace, 1)
      bump(this.protocolLeases, s.protocol, 1)
    }
  }

  shape(o: PrioritizedObligation): RouteShape {
    const memoKey = `${o.method}\u0000${o.pathTemplate}`
    let s = this.shapes.get(memoKey)
    if (s === undefined) {
      s = {
        // Ledger obligations carry their protocol opId inside `pathTemplate` (`METHOD /path#<opId>` identity).
        family: extractRouteFamily(o.pathTemplate, undefined),
        namespace: extractApiNamespace(o.pathTemplate, undefined),
        protocol: detectOperationProtocol(o.pathTemplate, undefined),
        risk: computeObligationRiskScore(o),
      }
      this.shapes.set(memoKey, s)
    }
    return s
  }

  /** Lower = handed out first (see `selectDiverseNextObligation` for the key order). */
  compare(a: PrioritizedObligation, b: PrioritizedObligation): number {
    const sa = this.shape(a)
    const sb = this.shape(b)
    const leases = tally(this.familyLeases, sa.family) - tally(this.familyLeases, sb.family)
    // Protocol spread: an operation protocol no active lease holds first, so a parallel wave covers REST and every
    // multiplexed RPC protocol with open work instead of piling onto the protocol with the most families.
    const protocolHeld =
      Number(tally(this.protocolLeases, sa.protocol) > 0) -
      Number(tally(this.protocolLeases, sb.protocol) > 0)
    // Model triage ranked: anti-pileup, then the LLM rank, ahead of keyword tier and round-robin attempt tallies.
    if (this.ranks.size > 0) {
      const ranked = leases || protocolHeld || this.rank(sa.family) - this.rank(sb.family)
      if (ranked !== 0) return ranked
    }
    return (
      a.tier - b.tier ||
      leases ||
      protocolHeld ||
      tally(this.familyAttempts, sa.family) - tally(this.familyAttempts, sb.family) ||
      tally(this.namespaceLeases, sa.namespace) - tally(this.namespaceLeases, sb.namespace) ||
      tally(this.namespaceAttempts, sa.namespace) - tally(this.namespaceAttempts, sb.namespace) ||
      a.attempts - b.attempts ||
      sb.risk - sa.risk ||
      byString(a.key, b.key)
    )
  }

  /** Model rank of a family; an unranked family sorts after every ranked one (all-equal when no ranks are set). */
  rank(family: string): number {
    return this.ranks.size === 0 ? 0 : (this.ranks.get(family) ?? Number.MAX_SAFE_INTEGER)
  }
}

const tally = (m: ReadonlyMap<string, number>, k: string): number => m.get(k) ?? 0
const bump = (m: Map<string, number>, k: string, by: number): void => {
  m.set(k, tally(m, k) + by)
}

/**
 * The next obligation to hand a worker from `candidates` (claimable rows), given every ledger obligation (attempt
 * history) and the obligations other workers currently hold (`activeLeases`). With a non-empty `familyPriorityRanks`
 * (LLM route triage) the order starts with fewest active leases on the route family (never pile two workers on one
 * family while an unleased family exists), then an operation protocol no active lease holds (REST / Server Action /
 * GraphQL / tRPC / JSON-RPC spread across the parallel wave), then model family rank, so neither the keyword tier nor
 * round-robin attempt tallies demote the model's top family after one exploratory attempt. The rest (and the whole
 * `--no-llm` order) is structural: tier; fewest family leases; unheld protocol; fewest attempts across the family;
 * fewest leases / attempts across the API namespace; fewest attempts on the row; highest structural risk; obligation
 * key (final stable tie-break only).
 */
export function selectDiverseNextObligation<O extends PrioritizedObligation>(
  candidates: readonly O[],
  allObligations: Iterable<PrioritizedObligation>,
  activeLeases: Iterable<PrioritizedObligation>,
  familyPriorityRanks: FamilyPriorityRanks = NO_RANKS,
): O | undefined {
  const index = new DiversityIndex(allObligations, activeLeases, familyPriorityRanks)
  let best: O | undefined
  for (const c of candidates) if (best === undefined || index.compare(c, best) < 0) best = c
  return best
}

/**
 * Whether serving `chosen` put the model's ranking ahead of round-robin: `chosen`'s family is LLM-ranked and some
 * other `owed` row sits in an unranked or lower-ranked family with fewer family attempts (which the structural
 * order would have served first). Family attempt tallies come from `chosen` plus `owed` (the open frontier).
 * Always `false` without ranks (`--no-llm`). Feeds the `coverage.llm_rank_served_first` counter.
 */
export function llmRankServedFirst(
  chosen: PrioritizedObligation,
  owed: Iterable<PrioritizedObligation>,
  familyPriorityRanks: FamilyPriorityRanks,
): boolean {
  if (familyPriorityRanks.size === 0) return false
  const rows = [...owed]
  const index = new DiversityIndex(
    rows.some(o => o.key === chosen.key) ? rows : [chosen, ...rows],
    [],
    familyPriorityRanks,
  )
  const family = index.shape(chosen).family
  if (!familyPriorityRanks.has(family)) return false
  const rank = index.rank(family)
  const attempts = tally(index.familyAttempts, family)
  return rows.some(o => {
    const other = index.shape(o).family
    return index.rank(other) > rank && tally(index.familyAttempts, other) < attempts
  })
}

/**
 * Route-family-interleaved order for frontier rendering and work listing: inside each tier, round `r` lists the
 * `r`-th best row of every family, families ordered by attempt history and alternated across API namespaces, so the
 * head of the list spans every resource family rather than one family's rows. With non-empty `familyPriorityRanks`
 * the list mirrors the claim order: one bucket in model-rank family order (the LLM rank outranks the keyword tier,
 * no namespace alternation overriding the ranking).
 */
export function orderObligationsByDiversity<O extends PrioritizedObligation>(
  obligations: readonly O[],
  allObligations: Iterable<PrioritizedObligation> = obligations,
  familyPriorityRanks: FamilyPriorityRanks = NO_RANKS,
): O[] {
  const index = new DiversityIndex(allObligations, [], familyPriorityRanks)
  const byTier = new Map<ObligationTier, Map<string, O[]>>() // one bucket (`0`) when ranked
  const ranked = index.ranks.size > 0
  for (const o of [...obligations].sort((a, b) => index.compare(a, b))) {
    const bucket = ranked ? 0 : o.tier
    const families = byTier.get(bucket) ?? new Map<string, O[]>()
    byTier.set(bucket, families)
    const family = index.shape(o).family
    const rows = families.get(family)
    if (rows) rows.push(o)
    else families.set(family, [o])
  }
  const out: O[] = []
  for (const tier of [...byTier.keys()].sort((a, b) => a - b)) {
    const rows = [...byTier.get(tier)!.values()]
    const families = ranked ? rows : interleaveByNamespace(rows, index)
    for (let round = 0, emitted = true; emitted; round++) {
      emitted = false
      for (const rows of families) {
        const row = rows[round]
        if (row === undefined) continue
        out.push(row)
        emitted = true
      }
    }
  }
  return out
}

/** Families (each already in best-first row order, list in best-first family order) alternated across namespaces. */
function interleaveByNamespace<O extends PrioritizedObligation>(
  families: readonly O[][],
  index: DiversityIndex,
): O[][] {
  const byNamespace = new Map<string, O[][]>()
  for (const rows of families) {
    const ns = index.shape(rows[0]!).namespace
    const group = byNamespace.get(ns)
    if (group) group.push(rows)
    else byNamespace.set(ns, [rows])
  }
  const groups = [...byNamespace.values()]
  const out: O[][] = []
  for (let round = 0; out.length < families.length; round++) {
    for (const group of groups) {
      const rows = group[round]
      if (rows !== undefined) out.push(rows)
    }
  }
  return out
}
