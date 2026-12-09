/**
 * Shared 1-call model route-family triage (`LLM-ROUTE-PRIORITY: a`) for every coding-swarm engine.
 *
 * The host builds a compact, static-asset-free route-family catalog (`buildCompactRouteCatalog`) and asks the bound
 * model ONCE (no tools) to rank every family by multi-tenant verification priority. The validated ranking
 * (`familyPriorityRanks`, rank `0` = highest) becomes the within-tier primary claim key of the host completion gate
 * (`HostCompletionGate.setFamilyPriorityRanks`), right after the deterministic anti-pileup lease / attempt tallies.
 * Static-asset filtering, family grouping, validation, and leasing stay deterministic in the host: the model only
 * orders families that already exist in the catalog (unknown strings are dropped, omitted families are appended in
 * stable catalog order).
 *
 * Fail-soft, never silent: a trivial catalog skips the call (`skippedReason`); a thrown / unparseable / empty reply
 * returns `ok: false` with a structured `fallbackReason` and an empty rank map (structural ordering stays in force).
 */
import { isStateChangingMethod } from '../http/method-semantics.ts'
import type { OpenFrontierSnapshot } from '../ports/kovo-scan-runtime.ts'
import { hasStaticAssetExtension } from '../discovery/harvest-route-class.ts'
import { canonicalRoute, erasedRoute } from '../url/route-shape.ts'
import {
  byString,
  detectOperationProtocol,
  extractApiNamespace,
  extractRouteFamily,
  operationProtocolOpId,
  type FamilyPriorityRanks,
  type OperationProtocol,
} from './obligation-priority.ts'

/** One route family of the compact catalog (every distinct family is listed; no truncation). */
export interface RouteCatalogEntry {
  readonly family: string
  readonly namespace: string
  readonly methods: string[]
  /** Distinct param-preserving route shapes (`canonicalRoute`: `{orgId}` / `:itemId` kept, concrete ids -> `{id}`). */
  readonly samplePaths: string[]
  readonly parameterized: boolean
  readonly routeCount: number
  readonly sourceFiles?: string[]
  /** Operation protocol (`detectOperationProtocol`); non-`rest` = multiplexed RPC / Server Action operations. */
  readonly protocol: OperationProtocol
  /** Distinct protocol opIds (`next-action:<id>`, `gql:…`) in the family; every one is listed (no truncation). */
  readonly operationIds?: string[]
}

export interface RouteCatalogInput {
  readonly method?: string
  readonly pathTemplate: string
  /** Operation identity (`METHOD /path#<opId>` key or bare protocol opId) when distinct from the path. */
  readonly opId?: string
  readonly sourceFile?: string
}

interface CatalogGroup {
  readonly methods: Set<string>
  readonly shapes: Set<string>
  readonly files: Set<string>
  readonly opIds: Set<string>
  readonly protocols: Set<OperationProtocol>
  count: number
}

/** Namespace of a family string, keeping its `#<protocol>` multiplex marker (family keys re-key idempotently). */
const familyNamespace = (family: string): string => extractApiNamespace(family, undefined)

/** A family's protocol: its single non-REST protocol, `rest` when none (or when RPC transports are mixed). */
const familyProtocol = (protocols: ReadonlySet<OperationProtocol>): OperationProtocol => {
  const rpc = [...protocols].filter(p => p !== 'rest')
  return rpc.length === 1 ? rpc[0]! : 'rest'
}

/** Static-asset-free route families, grouped by `extractRouteFamily`, sorted by family (stable prompt bytes). */
export function buildCompactRouteCatalog(
  routes: readonly RouteCatalogInput[],
): RouteCatalogEntry[] {
  const groups = new Map<string, CatalogGroup>()
  for (const r of routes) {
    if (r.pathTemplate.length === 0 || hasStaticAssetExtension(r.pathTemplate)) continue
    const family = extractRouteFamily(r.pathTemplate, r.opId)
    let g = groups.get(family)
    if (g === undefined) {
      g = {
        methods: new Set(),
        shapes: new Set(),
        files: new Set(),
        opIds: new Set(),
        protocols: new Set(),
        count: 0,
      }
      groups.set(family, g)
    }
    g.count += 1
    const method = r.method?.trim().toUpperCase()
    if (method) g.methods.add(method)
    g.shapes.add(canonicalRoute(r.pathTemplate))
    if (r.sourceFile) g.files.add(r.sourceFile)
    g.protocols.add(detectOperationProtocol(r.pathTemplate, r.opId))
    const opId = operationProtocolOpId(r.pathTemplate, r.opId)
    if (opId) g.opIds.add(opId)
  }
  return [...groups.entries()]
    .sort((a, b) => byString(a[0], b[0]))
    .map(([family, g]) => {
      const samplePaths = [...g.shapes].sort(byString)
      const parameterized = samplePaths.some(p => erasedRoute(p).split('/').includes('{id}'))
      return {
        family,
        namespace: familyNamespace(family),
        methods: [...g.methods].sort(byString),
        samplePaths,
        parameterized,
        routeCount: g.count,
        ...(g.files.size > 0 ? { sourceFiles: [...g.files].sort(byString) } : {}),
        protocol: familyProtocol(g.protocols),
        ...(g.opIds.size > 0 ? { operationIds: [...g.opIds].sort(byString) } : {}),
      }
    })
}

/** Engine-agnostic single completion: system + user prompt in, raw model text out. */
export type RouteTriageCaller = (prompt: { system: string; user: string }) => Promise<string>

/** The structural subset of a coding-swarm LLM port the triage needs (`SwarmLlmPort` satisfies it). */
export interface RouteTriageCompletionPort {
  complete(req: {
    readonly messages: readonly { readonly role: 'system' | 'user'; readonly content: string }[]
    /** One-shot conversation of its own: the seam port serves every turn on a conversation branch. */
    readonly conversation?: { readonly id: string; readonly turn: number }
  }): Promise<{ readonly text: string }>
}

/**
 * Adapt an engine's existing LLM port: one tool-less two-message completion, reply text only. Every call opens its
 * own replay-stable conversation (`route-triage.<n>`, turn 0), never a worker's branch.
 */
export function createRouteTriageCallerFromSwarmLlm(
  llm: RouteTriageCompletionPort,
): RouteTriageCaller {
  let calls = 0
  return async ({ system, user }) => {
    const res = await llm.complete({
      messages: [
        { role: 'system', content: system },
        { role: 'user', content: user },
      ],
      conversation: { id: `route-triage.${++calls}`, turn: 0 },
    })
    return res.text
  }
}

export interface LlmRouteTriageInput {
  readonly catalog: readonly RouteCatalogEntry[]
  readonly callLlm: RouteTriageCaller
  /** Injectable clock (tests); defaults to `Date.now`. */
  readonly now?: () => number
}

export type RouteTriageFallbackReason =
  | 'llm_error'
  | 'unparseable_response'
  | 'empty_ranking'
  | 'no_valid_families'

export interface LlmRouteTriageResult {
  readonly ok: boolean
  /** Every catalog family -> rank (`0` = highest) when `ok`; empty otherwise. */
  readonly familyPriorityRanks: FamilyPriorityRanks
  /** Valid, distinct catalog families the model itself ranked (omitted families are appended after these). */
  readonly rankedCount: number
  readonly totalFamilies: number
  /** Returned strings that are not catalog families (hallucinated / malformed; dropped). */
  readonly unknownFamilies: number
  readonly durationMs: number
  readonly skippedReason?: 'trivial_catalog'
  readonly fallbackReason?: RouteTriageFallbackReason
}

/** Prompt copy only (never a classifier): the model ranks; the host validates every family against the catalog. */
export const ROUTE_TRIAGE_SYSTEM_PROMPT = `You are a defensive QA planner for an authorized multi-tenant API verification run.
You receive a catalog of route families observed on the application under test.
Rank EVERY listed route family from highest to lowest verification priority, considering:
multi-tenant object ownership (cross-tenant object references), cross-role privilege boundaries,
mutating management or administration APIs, sensitive data export or configuration endpoints,
and authentication / session boundaries. A family with protocol=next-action|graphql|trpc|jsonrpc holds
multiplexed RPC operations (server actions / RPC procedures whose arguments ride in the request body), not a page
read; operations= counts its distinct operations. Use only family strings exactly as listed.
Reply with strict JSON only: {"rankedFamilies": ["<family>", "..."]}`

/** The user turn: one line per family (compact; every family included). */
export function renderRouteCatalogPrompt(catalog: readonly RouteCatalogEntry[]): string {
  const lines = catalog.map(e => {
    const mutating = e.methods.some(m => isStateChangingMethod(m))
    const files = e.sourceFiles?.length ? ` files=${e.sourceFiles.join(',')}` : ''
    const ops = e.operationIds ?? []
    const rpc =
      e.protocol === 'rest' && ops.length === 0
        ? ''
        : ` | protocol=${e.protocol} | operations=${ops.length}${ops.length ? ` | ops=${ops.join(',')}` : ''}`
    return (
      `${e.family} | ns=${e.namespace} | methods=${e.methods.join(',') || '?'} | routes=${e.routeCount}` +
      ` | objectRoutes=${e.parameterized} | mutating=${mutating}${rpc} | shapes=${e.samplePaths.join(',')}${files}`
    )
  })
  return `Route families (${catalog.length}):\n${lines.join('\n')}`
}

/** Extract the `rankedFamilies` string list from a reply (fenced / prose-wrapped JSON tolerated); `null` if absent. */
export function parseRankedFamilies(text: string): string[] | null {
  const fenced = /```(?:json)?\s*([\s\S]*?)```/i.exec(text)?.[1] ?? text
  const start = fenced.indexOf('{')
  const end = fenced.lastIndexOf('}')
  if (start === -1 || end <= start) return null
  let parsed: unknown
  try {
    parsed = JSON.parse(fenced.slice(start, end + 1))
  } catch {
    return null // structured: the caller reports `unparseable_response`
  }
  if (typeof parsed !== 'object' || parsed === null) return null
  const list = (parsed as { rankedFamilies?: unknown }).rankedFamilies
  if (!Array.isArray(list)) return null
  return list.filter((f): f is string => typeof f === 'string')
}

/** One tool-less model call ranking the catalog's families; fail-soft with a structured reason (never throws). */
export async function rankRouteFamiliesWithLlm(
  input: LlmRouteTriageInput,
): Promise<LlmRouteTriageResult> {
  const now = input.now ?? Date.now
  const started = now()
  const totalFamilies = input.catalog.length
  const fail = (
    fallbackReason: RouteTriageFallbackReason,
    unknownFamilies = 0,
  ): LlmRouteTriageResult => ({
    ok: false,
    familyPriorityRanks: new Map(),
    rankedCount: 0,
    totalFamilies,
    unknownFamilies,
    durationMs: now() - started,
    fallbackReason,
  })
  if (totalFamilies <= 1) {
    return {
      ok: false,
      familyPriorityRanks: new Map(),
      rankedCount: 0,
      totalFamilies,
      unknownFamilies: 0,
      durationMs: 0,
      skippedReason: 'trivial_catalog',
    }
  }
  let reply: string
  try {
    reply = await input.callLlm({
      system: ROUTE_TRIAGE_SYSTEM_PROMPT,
      user: renderRouteCatalogPrompt(input.catalog),
    })
  } catch {
    return fail('llm_error') // fail-soft: structural ordering stays in force; the reason is reported
  }
  const returned = parseRankedFamilies(reply)
  if (returned === null) return fail('unparseable_response')
  if (returned.length === 0) return fail('empty_ranking')
  const known = new Set(input.catalog.map(e => e.family))
  const ranked: string[] = []
  const seen = new Set<string>()
  let unknownFamilies = 0
  for (const raw of returned) {
    const family = raw.trim()
    if (!known.has(family)) unknownFamilies += 1
    else if (!seen.has(family)) {
      seen.add(family)
      ranked.push(family)
    }
  }
  if (ranked.length === 0) return fail('no_valid_families', unknownFamilies)
  const rankedCount = ranked.length
  for (const e of input.catalog) if (!seen.has(e.family)) ranked.push(e.family)
  return {
    ok: true,
    familyPriorityRanks: new Map(ranked.map((family, rank) => [family, rank])),
    rankedCount,
    totalFamilies,
    unknownFamilies,
    durationMs: now() - started,
  }
}

/** A coverage port that accepts a model family ranking (the hosted completion gate). */
export interface FamilyRankSink {
  setFamilyPriorityRanks(ranks: FamilyPriorityRanks): void
}

export const acceptsFamilyRanks = (port: object): port is FamilyRankSink =>
  'setFamilyPriorityRanks' in port && typeof port.setFamilyPriorityRanks === 'function'

/** A coverage port whose open frontier the triage reads (`rt.coverage`). */
export interface RouteTriageCoverage {
  frontier(): OpenFrontierSnapshot
}

/**
 * Engine entry point: triage the open frontier's route families once and install the ranking on a rank-accepting
 * coverage port. `null` when the port cannot accept ranks (no call spent). Structured counters under `route_triage.*`.
 */
export async function applyLlmRouteTriage(opts: {
  readonly coverage: RouteTriageCoverage
  readonly llm: RouteTriageCompletionPort
  readonly counter: (name: string, delta?: number) => void
}): Promise<LlmRouteTriageResult | null> {
  const { coverage, counter } = opts
  if (!acceptsFamilyRanks(coverage)) {
    counter('route_triage.skipped.no_rank_sink')
    return null
  }
  const { pending, blocked } = coverage.frontier()
  const catalog = buildCompactRouteCatalog([...pending, ...blocked])
  const result = await rankRouteFamiliesWithLlm({
    catalog,
    callLlm: createRouteTriageCallerFromSwarmLlm(opts.llm),
  })
  counter('route_triage.families_total', result.totalFamilies)
  if (result.skippedReason !== undefined) counter(`route_triage.skipped.${result.skippedReason}`)
  if (result.fallbackReason !== undefined) counter(`route_triage.fallback.${result.fallbackReason}`)
  if (result.unknownFamilies > 0) counter('route_triage.unknown_families', result.unknownFamilies)
  if (result.ok && result.familyPriorityRanks.size > 0) {
    coverage.setFamilyPriorityRanks(result.familyPriorityRanks)
    counter('route_triage.applied')
    counter('route_triage.families_ranked', result.rankedCount)
    counter('route_triage.duration_ms', result.durationMs)
  }
  return result
}

/** Concise run diagnostic (ranked order first; zero secrets, family strings only). */
export function describeRouteTriage(result: LlmRouteTriageResult): string {
  if (result.skippedReason !== undefined) {
    return `route triage skipped (${result.skippedReason}): ${result.totalFamilies} route family(ies)`
  }
  if (!result.ok) {
    return `route triage fallback (${result.fallbackReason ?? 'unknown'}) after ${result.durationMs}ms: structural ordering kept`
  }
  const order = [...result.familyPriorityRanks.entries()]
    .sort((a, b) => a[1] - b[1])
    .map(([family]) => family)
  return (
    `route triage ranked ${result.rankedCount}/${result.totalFamilies} families in ${result.durationMs}ms; ` +
    `claim priority: ${order.join(' > ')}`
  )
}
