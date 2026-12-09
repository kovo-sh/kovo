/**
 * `coding-swarm-accelerated` $0 surface seeder: folds the host's advisory surface into DISJOINT area-and-oracle work
 * packets so no single specialist tunnel-visions on one oracle family and starves AuthZ or non-AuthZ.
 *
 * Sources (all host-owned; the seeder parses no `/surface/` file itself):
 *   - `rt.surface.read()` — the host's validated read-back of the projected `/surface/` directory: wire templates
 *     (+ provenance and live 2xx personas), role-denial pairs, repo-test routes, and `priorityHints` (the projected
 *     `git-priority-hints.json` focus list + `ghsa-variant-leads.json` unedited variant siblings, when present);
 *   - `rt.vault.listTemplates()` — broker-observed wire templates;
 *   - `rt.coverage.frontier()` — the coverage ledger's open obligations (repo route IR, sink hypotheses, black-box
 *     response edges such as `#next-action:<id>` ops), via the shared `coverageFrontierTemplates`;
 *   - `rt.personas` — secret-free persona metadata.
 *
 * Partitioning is structural only (no wordlists): object-id path parameters, paired role-denial observations, persona
 * reach, method mutability, and protocol shape (GraphQL / Next-Action op ids, tRPC paths via the shared codec). Oracle
 * focus comes from the host's authoritative oracle-family tables. Static frontend build assets never become ops, and
 * every op list (packets, frontier slices) is stratified across API namespaces and resource families
 * (`surface-priority.ts`) so one namespace can never crowd out another. In agentic mode one tool-less model call
 * (`triageSeededSurface`, shared `rankRouteFamiliesWithLlm`) ranks the static-asset-free route families before any
 * area worker starts; the ranking leads packet and frontier order, structural order stays the tie-break / fallback.
 * Black-box runs (`repo === null`) and runs the host has not projected yet (`surface.read() === null`) seed from the
 * vault alone.
 */
import type {
  KovoScanRuntime,
  RuntimeSurfacePriorityHints,
  RuntimeSurfaceRoleDenial,
} from '../../core/ports/kovo-scan-runtime.ts'
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'
import { accessKey } from '../../discovery/explorer/access-verdict.ts'
import { trpcProceduresOf } from '../../protocol/codecs/trpc.ts'
import { NON_AUTHZ_ORACLE_FAMILY } from '../../verify/compiler/non-authz-trace-verify.ts'
import {
  HOST_CLAIM_ORACLES,
  WITNESS_KERNEL_ORACLES,
} from '../../verify/compiler/trace-to-kernel.ts'
import type { NonAuthzOracleFamily } from '../../verify/inline/non-authz-dispatch.ts'
import {
  detectOperationProtocol,
  type FamilyPriorityRanks,
  type OperationProtocol,
} from '../../core/coverage/obligation-priority.ts'
import {
  buildCompactRouteCatalog,
  rankRouteFamiliesWithLlm,
  type RouteTriageCaller,
} from '../../core/coverage/llm-route-triage.ts'
import { coverageFrontierTemplates } from '../../engine/runtime-coverage-binding.ts'
import { isStaticAssetOp, stratifyOps } from './surface-priority.ts'

export type AreaFamily = 'authz_tenancy' | 'query_and_expr' | 'file_and_oob' | 'session_and_state'
const AREA_FAMILIES: readonly AreaFamily[] = Object.freeze([
  'authz_tenancy',
  'query_and_expr',
  'file_and_oob',
  'session_and_state',
])

type SurfaceProtocol = 'rest' | 'graphql' | 'trpc' | 'jsonrpc' | 'next_action'
/** Shared operation-protocol identity (`detectOperationProtocol`) -> the seeder's surface protocol enum. */
const SURFACE_PROTOCOL: Readonly<Record<OperationProtocol, SurfaceProtocol>> = {
  'next-action': 'next_action',
  graphql: 'graphql',
  trpc: 'trpc',
  jsonrpc: 'jsonrpc',
  rest: 'rest',
}
/** Where an op came from: the broker vault, a projected template source, a mined repo-test route, or the ledger frontier. */
type SurfaceSource =
  | 'vault'
  | 'captured'
  | 'repo_test'
  | 'replay_2xx'
  | 'test_route'
  | 'role_denial'
  | 'coverage_frontier'

/** Secret-free persona metadata (`RuntimePersonaSummary` on the hosted runtime). */
export interface SurfacePersona {
  readonly id: string
  readonly tenant: string | null
  readonly role: string | null
  readonly authenticated: boolean
}

interface RoleDenialObservation {
  readonly allowedPersona: string
  readonly deniedPersona: string
  readonly deniedStatus: number
}

interface SurfaceOp {
  readonly opId: string
  readonly method: string
  readonly pathTemplate: string
  readonly protocol: SurfaceProtocol
  readonly sources: readonly SurfaceSource[]
  /** Personas the host observed reaching this op with a 2xx. */
  readonly personas: readonly string[]
  readonly roleDenials: readonly RoleDenialObservation[]
}

/** One repo file to review first: a git-priority focus file and/or an unedited advisory variant sibling. */
interface PriorityLead {
  readonly path: string
  /** Position in the host's ordered review focus (focus files first, then variant siblings by score). */
  readonly rank: number
  readonly inGitFocus: boolean
  /** Repo file the advisory fix patched (`null` unless this path is a projected variant lead). */
  readonly variantOf: string | null
  readonly variantStatus: string | null
  readonly variantScore: number | null
}

export interface AreaPacket {
  readonly area: AreaFamily
  readonly ops: readonly SurfaceOp[]
  /** Catalog oracles whose authoritative family maps onto this area (every worker still sees the full catalog). */
  readonly focusOracles: readonly string[]
  /** This area's disjoint share of the priority leads, dealt round-robin in rank order. */
  readonly priority: readonly PriorityLead[]
  /** Ops moved into this packet by the starvation repair pass. */
  readonly rebalancedIn: number
}

export interface SeededSurface {
  readonly mode: 'white_box' | 'black_box'
  readonly packets: readonly AreaPacket[]
  readonly oracleCatalog: readonly string[]
  readonly personas: readonly SurfacePersona[]
  /** `false` when the host had not projected `/surface/` (vault-only seeding). */
  readonly surfaceProjected: boolean
  /** Model route-family ranking (`triageSeededSurface`); empty = structural order (`--no-llm` / failed triage). */
  readonly familyPriorityRanks: FamilyPriorityRanks
}

/** Runtime fields the seeder reads beyond the base port (`HostedKovoScanRuntime` satisfies them structurally). */
export interface SeederRuntime extends KovoScanRuntime {
  readonly personas?: readonly SurfacePersona[]
}

const READ_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS'])
const AUTHZ_ORACLE_SET: ReadonlySet<string> = new Set<string>([
  ...WITNESS_KERNEL_ORACLES,
  ...HOST_CLAIM_ORACLES,
])
/** Host non-AuthZ custody family -> swarm area (exhaustive over the `NonAuthzOracleFamily` enum). */
const NON_AUTHZ_FAMILY_AREA: Readonly<Record<NonAuthzOracleFamily, AreaFamily>> = Object.freeze({
  compute_expr: 'query_and_expr',
  query_differential: 'query_and_expr',
  timing_dose: 'query_and_expr',
  browser_exec: 'query_and_expr',
  oob_custody: 'file_and_oob',
  protocol_state: 'session_and_state',
})
const isFamily = (v: string): v is NonAuthzOracleFamily =>
  Object.prototype.hasOwnProperty.call(NON_AUTHZ_FAMILY_AREA, v)

/**
 * Authoritative area of one kernel oracle id: AuthZ witness / host-claim oracles, then non-AuthZ oracles (by id or by
 * custody-family dialect name). `null` = outside every host family table (catalog-only, never scored as non-AuthZ).
 */
function areaOfOracle(oracle: string): AreaFamily | null {
  if (AUTHZ_ORACLE_SET.has(oracle)) return 'authz_tenancy'
  const family = Object.prototype.hasOwnProperty.call(NON_AUTHZ_ORACLE_FAMILY, oracle)
    ? NON_AUTHZ_ORACLE_FAMILY[oracle]
    : isFamily(oracle)
      ? oracle
      : undefined
  return family ? NON_AUTHZ_FAMILY_AREA[family] : null
}

const isParamSegment = (seg: string): boolean =>
  seg.startsWith(':') || (seg.startsWith('{') && seg.endsWith('}'))

// ---------------------------------------------------------------------------------------------------------------
// Operation folding
// ---------------------------------------------------------------------------------------------------------------

interface OpDraft {
  readonly op: Omit<SurfaceOp, 'sources' | 'personas' | 'roleDenials'>
  readonly sources: Set<SurfaceSource>
  readonly personas: Set<string>
  readonly roleDenials: Map<string, RoleDenialObservation>
}

class OpFolder {
  private readonly byId = new Map<string, OpDraft>()
  /** `accessKey` (method + discovery template) -> op id, so role-denial pairs join structurally. */
  private readonly byAccessKey = new Map<string, string>()

  add(
    method: string,
    rawPath: string,
    opId: string | undefined,
    sources: readonly SurfaceSource[],
    personas: readonly string[] = [],
  ): OpDraft {
    const upper = method.toUpperCase()
    const bare = rawPath.split('?')[0] || '/'
    const pathTemplate = normalizeRouteTemplate(bare)
    const procs = trpcProceduresOf(bare)
    // Shared detector reads bare (`next-action:<id>`) and full (`POST /page#next-action:<id>`) protocol opIds alike.
    const detected = SURFACE_PROTOCOL[detectOperationProtocol(bare, opId)]
    const protocol: SurfaceProtocol = detected === 'rest' && procs ? 'trpc' : detected
    const id = opId ?? (procs ? `trpc:${procs.join(',')}` : `${upper} ${pathTemplate}`)
    let draft = this.byId.get(id)
    if (!draft) {
      draft = {
        op: { opId: id, method: upper, pathTemplate, protocol },
        sources: new Set(),
        personas: new Set(),
        roleDenials: new Map(),
      }
      this.byId.set(id, draft)
    }
    for (const s of sources) draft.sources.add(s)
    for (const p of personas) draft.personas.add(p)
    this.byAccessKey.set(accessKey(upper, bare), id)
    return draft
  }

  /** Join a live role-denial pair onto its op; an unmatched pair seeds its own op (the denial IS live surface). */
  noteRoleDenial(d: RuntimeSurfaceRoleDenial): boolean {
    const known = this.byAccessKey.get(accessKey(d.method, d.path))
    const draft =
      (known && this.byId.get(known)) || this.add(d.method, d.path, undefined, ['role_denial'])
    const obs = {
      allowedPersona: d.allowedPersona,
      deniedPersona: d.deniedPersona,
      deniedStatus: d.deniedStatus,
    }
    draft.roleDenials.set(`${obs.allowedPersona}|${obs.deniedPersona}|${obs.deniedStatus}`, obs)
    return known !== undefined
  }

  freeze(): SurfaceOp[] {
    return [...this.byId.values()]
      .map(d => ({
        ...d.op,
        sources: [...d.sources].sort(),
        personas: [...d.personas].sort(),
        roleDenials: [...d.roleDenials.values()],
      }))
      .sort((a, b) => a.opId.localeCompare(b.opId))
  }
}

/** Ordered priority leads: projected focus files first, then variant siblings by score (merged per path). */
function priorityLeadsOf(hints: RuntimeSurfacePriorityHints): PriorityLead[] {
  const byPath = new Map<string, PriorityLead>()
  for (const path of hints.focus) {
    if (byPath.has(path)) continue
    const lead = { path, rank: byPath.size, inGitFocus: true }
    byPath.set(path, { ...lead, variantOf: null, variantStatus: null, variantScore: null })
  }
  const variants = [...hints.variantLeads].sort(
    (a, b) => b.score - a.score || a.sibling.localeCompare(b.sibling),
  )
  for (const v of variants) {
    const prior = byPath.get(v.sibling)
    if (prior?.variantOf) continue
    byPath.set(v.sibling, {
      path: v.sibling,
      rank: prior?.rank ?? byPath.size,
      inGitFocus: prior?.inGitFocus ?? false,
      variantOf: v.patchedFile,
      variantStatus: v.status,
      variantScore: v.score,
    })
  }
  return [...byPath.values()].sort((a, b) => a.rank - b.rank)
}

// ---------------------------------------------------------------------------------------------------------------
// Structural partitioning
// ---------------------------------------------------------------------------------------------------------------

/** Structural affinity of one op to each area (path shape, persona reach, mutability, protocol). */
function areaAffinity(
  op: SurfaceOp,
  anonymousPersonas: ReadonlySet<string>,
): Readonly<Record<AreaFamily, number>> {
  const objectParam = op.pathTemplate.split('/').some(isParamSegment)
  const mutating = !READ_METHODS.has(op.method)
  const multiPersona = op.personas.length > 1
  const anonReach = op.personas.some(p => anonymousPersonas.has(p))
  const rpcShaped = op.protocol === 'graphql' || op.protocol === 'trpc'
  return {
    authz_tenancy:
      (objectParam ? 2 : 0) + (op.roleDenials.length > 0 ? 3 : 0) + (multiPersona ? 1 : 0),
    query_and_expr: (rpcShaped ? 3 : 0) + (!mutating && !objectParam ? 1 : 0),
    file_and_oob: (mutating && !objectParam ? 2 : 0) + (mutating && rpcShaped ? 1 : 0),
    session_and_state:
      (anonReach && mutating ? 3 : 0) +
      (op.protocol === 'next_action' ? 2 : 0) +
      (anonReach ? 1 : 0),
  }
}

/**
 * Disjoint partition: every op lands in exactly one packet (argmax affinity; ties go to the least-loaded candidate),
 * then a starvation repair pass moves the best-fitting op from a multi-op packet into every empty area so each oracle
 * family gets live surface whenever there are at least as many ops as areas. Priority leads are dealt round-robin in
 * rank order so each area reviews a disjoint share of the hottest code.
 */
function partitionSurface(
  ops: readonly SurfaceOp[],
  oracleCatalog: readonly string[],
  leads: readonly PriorityLead[],
  anonymousPersonas: ReadonlySet<string>,
): AreaPacket[] {
  const assigned = new Map<AreaFamily, SurfaceOp[]>(AREA_FAMILIES.map(a => [a, []]))
  const affinity = new Map(ops.map(op => [op.opId, areaAffinity(op, anonymousPersonas)]))
  const aff = (op: SurfaceOp) => affinity.get(op.opId)!
  const best = (op: SurfaceOp): number => Math.max(...AREA_FAMILIES.map(a => aff(op)[a]))
  const ordered = [...ops].sort((a, b) => best(b) - best(a) || a.opId.localeCompare(b.opId))
  for (const op of ordered) {
    const top = best(op)
    const candidates = AREA_FAMILIES.filter(a => aff(op)[a] === top)
    const pick = candidates.reduce((lo, a) =>
      assigned.get(a)!.length < assigned.get(lo)!.length ? a : lo,
    )
    assigned.get(pick)!.push(op)
  }
  const rebalancedIn = new Map<AreaFamily, number>(AREA_FAMILIES.map(a => [a, 0]))
  for (const empty of AREA_FAMILIES) {
    if (assigned.get(empty)!.length > 0) continue
    let move: { from: AreaFamily; op: SurfaceOp; gain: number } | null = null
    for (const from of AREA_FAMILIES) {
      const pool = assigned.get(from)!
      if (pool.length < 2) continue
      for (const op of pool) {
        const gain = aff(op)[empty] - aff(op)[from]
        const better =
          !move ||
          gain > move.gain ||
          (gain === move.gain && pool.length > assigned.get(move.from)!.length)
        if (better) move = { from, op, gain }
      }
    }
    if (!move) continue
    const pool = assigned.get(move.from)!
    pool.splice(pool.indexOf(move.op), 1)
    assigned.get(empty)!.push(move.op)
    rebalancedIn.set(empty, rebalancedIn.get(empty)! + 1)
  }
  const focusOracles = new Map<AreaFamily, string[]>(AREA_FAMILIES.map(a => [a, []]))
  for (const oracle of oracleCatalog) {
    const area = areaOfOracle(oracle)
    if (area) focusOracles.get(area)!.push(oracle)
  }
  const share = new Map<AreaFamily, PriorityLead[]>(AREA_FAMILIES.map(a => [a, []]))
  leads.forEach((lead, i) => share.get(AREA_FAMILIES[i % AREA_FAMILIES.length]!)!.push(lead))
  return AREA_FAMILIES.map(area => ({
    area,
    ops: stratifyOps(assigned.get(area)!, anonymousPersonas),
    focusOracles: focusOracles.get(area)!,
    priority: share.get(area)!,
    rebalancedIn: rebalancedIn.get(area)!,
  }))
}

// ---------------------------------------------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------------------------------------------

/** One $0 fold of the host's advisory surface (vault + `/surface/` read-back); re-run by the frontier on refill. */
function foldSurface(rt: SeederRuntime): {
  readonly ops: SurfaceOp[]
  readonly leads: PriorityLead[]
  readonly projected: boolean
  readonly unmatchedDenials: number
  /** Persona-invariant frontend build assets folded out of the surface (`isStaticAssetOp`). */
  readonly staticAssets: number
} {
  const folder = new OpFolder()
  const vault = rt.vault.listTemplates()
  for (const t of vault) folder.add(t.method, t.pathTemplate, t.opId, ['vault'])
  const snapshot = rt.surface.read()
  for (const t of snapshot?.templates ?? []) {
    folder.add(t.method, t.pathTemplate, t.opId, t.sources, t.personas2xx)
  }
  for (const r of snapshot?.testRoutes ?? []) {
    folder.add(r.method, r.path, undefined, ['test_route'], r.live2xxPersonas)
  }
  for (const t of coverageFrontierTemplates(rt.coverage, [
    ...vault,
    ...(snapshot?.templates ?? []),
  ])) {
    folder.add(t.method, t.pathTemplate, t.opId, ['coverage_frontier'])
  }
  let unmatchedDenials = 0
  for (const d of snapshot?.roleDenials ?? []) if (!folder.noteRoleDenial(d)) unmatchedDenials += 1
  const leads = snapshot ? priorityLeadsOf(snapshot.priorityHints) : []
  const folded = folder.freeze()
  const ops = folded.filter(op => !isStaticAssetOp(op))
  const staticAssets = folded.length - ops.length
  return { ops, leads, projected: snapshot !== null, unmatchedDenials, staticAssets }
}

/** Seed the run's surface from the host's $0 advisory sources and partition it into disjoint area packets. */
export function seedSurface(rt: SeederRuntime): SeededSurface {
  const counter = (name: string, delta = 1) =>
    rt.telemetry.recordCounter(`coding_swarm_accelerated.seed.${name}`, delta)
  const { ops, leads, projected, unmatchedDenials, staticAssets } = foldSurface(rt)
  if (!projected) counter('surface_unprojected')
  if (staticAssets > 0) counter('static_assets_dropped', staticAssets)
  if (unmatchedDenials > 0) counter('role_denial_own_op', unmatchedDenials)
  counter('priority_leads', leads.length)
  counter('variant_leads', leads.filter(l => l.variantOf !== null).length)

  const personas = [...(rt.personas ?? [])].sort((a, b) => a.id.localeCompare(b.id))
  const anonymous = anonymousOf(personas)
  const oracleCatalog = [...(rt.kernel.listOracles?.() ?? [])].sort()
  const packets = partitionSurface(ops, oracleCatalog, leads, anonymous)
  counter('ops', ops.length)
  for (const p of packets) {
    counter(`packet.${p.area}`, p.ops.length)
    if (p.rebalancedIn > 0) counter('starvation_repair', p.rebalancedIn)
  }
  return {
    mode: rt.repo ? 'white_box' : 'black_box',
    packets,
    oracleCatalog,
    personas,
    surfaceProjected: projected,
    familyPriorityRanks: new Map(),
  }
}

const anonymousOf = (personas: readonly SurfacePersona[]): Set<string> =>
  new Set(personas.filter(p => !p.authenticated).map(p => p.id))

/**
 * One tool-less model call ranking the seeded surface's static-asset-free route families (shared
 * `rankRouteFamiliesWithLlm`; never throws). An applied ranking re-orders every packet (same disjoint partition) and
 * the continuation frontier; a skipped / failed triage returns `seeded` unchanged (structural order) with the reason
 * recorded under `seed.route_triage.*`.
 */
export async function triageSeededSurface(
  rt: SeederRuntime,
  callLlm: RouteTriageCaller,
  seeded: SeededSurface,
): Promise<SeededSurface> {
  const counter = (name: string, delta = 1) =>
    rt.telemetry.recordCounter(`coding_swarm_accelerated.seed.route_triage.${name}`, delta)
  const catalog = buildCompactRouteCatalog(seeded.packets.flatMap(p => p.ops))
  const triage = await rankRouteFamiliesWithLlm({ catalog, callLlm })
  counter('families_total', triage.totalFamilies)
  counter('duration_ms', triage.durationMs)
  if (triage.skippedReason !== undefined) counter(`skipped.${triage.skippedReason}`)
  if (triage.fallbackReason !== undefined) counter(`fallback.${triage.fallbackReason}`)
  if (triage.unknownFamilies > 0) counter('unknown_families', triage.unknownFamilies)
  const ranks = triage.familyPriorityRanks
  if (!triage.ok || ranks.size === 0) return seeded
  counter('applied')
  counter('families_ranked', triage.rankedCount)
  // Model-ranked families in rank order (1-based delta; appended unranked catalog families are not listed).
  for (const [family, rank] of ranks)
    if (rank < triage.rankedCount) counter(`family_rank.${family}`, rank + 1)
  const anonymous = anonymousOf(seeded.personas)
  return {
    ...seeded,
    packets: seeded.packets.map(p => ({ ...p, ops: stratifyOps(p.ops, anonymous, ranks) })),
    familyPriorityRanks: ranks,
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Continuation frontier (budget-driven multi-pass refill)
// ---------------------------------------------------------------------------------------------------------------

/** A kernel-receipted confirmation one area worker posted to the shared facts board. */
export interface FrontierFact {
  readonly area: AreaFamily
  readonly oracle: string
  readonly receiptId: string
  readonly opId: string | null
  readonly pathTemplate: string | null
}

/** One unit of continuation work: an op or priority lead under one area lens, or a sibling's confirmed fact. */
export type FrontierItem =
  | { readonly kind: 'op'; readonly lens: AreaFamily; readonly op: SurfaceOp }
  | { readonly kind: 'lead'; readonly lens: AreaFamily; readonly lead: PriorityLead }
  | { readonly kind: 'follow_up'; readonly fact: FrontierFact }

/** The single rendering of a frontier item (slice byte accounting and the worker's prompt share it). */
export function renderFrontierItem(item: FrontierItem): string {
  switch (item.kind) {
    case 'op':
      return JSON.stringify({ lens: item.lens, op: item.op })
    case 'lead':
      return JSON.stringify({ lens: item.lens, sourceFile: item.lead })
    case 'follow_up':
      return JSON.stringify({ siblingConfirmed: item.fact })
  }
}

/**
 * Run-shared continuation frontier. Coverage is the (item, area-lens) pair: the seeded packets cover each op / lead
 * under exactly one lens, so every other lens is still uncovered surface (a state-mutating op partitioned into AuthZ
 * was never examined for non-AuthZ sinks). Each claim first re-folds the host's $0 surface so ops the broker observed
 * since seeding join as fresh surface, then deals unseen sibling confirmations (follow-ups: sibling variants of a proven
 * pattern; each dealt once to every other area), then the claimant's own-lens pairs by structural affinity / lead
 * rank, then (own lens drained) the most-loaded other lens. Op / lead pairs are dealt exclusively run-wide. Slices
 * are bounded only by the caller's byte budget; the frontier is finite (lenses x folded surface), so a drained
 * frontier is what lets a worker signal exhaustion.
 */
export class SurfaceFrontier {
  private readonly rt: SeederRuntime
  private readonly anonymous: ReadonlySet<string>
  private readonly ranks: FamilyPriorityRanks
  private readonly ops = new Map<string, SurfaceOp>()
  private readonly leads = new Map<string, PriorityLead>()
  private readonly covered = new Set<string>()
  private readonly facts: FrontierFact[] = []
  private readonly factCursor = new Map<AreaFamily, number>()

  constructor(rt: SeederRuntime, seeded: SeededSurface) {
    this.rt = rt
    this.anonymous = anonymousOf(seeded.personas)
    this.ranks = seeded.familyPriorityRanks
    for (const packet of seeded.packets) {
      for (const op of packet.ops) {
        this.ops.set(op.opId, op)
        this.covered.add(pairKey(packet.area, 'op', op.opId))
      }
      for (const lead of packet.priority) {
        this.leads.set(lead.path, lead)
        this.covered.add(pairKey(packet.area, 'lead', lead.path))
      }
    }
  }

  /** Post a kernel-receipted confirmation; every OTHER area worker is dealt it once as a follow-up. */
  noteConfirmed(fact: FrontierFact): void {
    this.facts.push(fact)
    this.counter('follow_ups')
  }

  /** Claim the next uncovered slice for `area` within `budgetBytes` (always at least one item when any remains). */
  claim(area: AreaFamily, budgetBytes: number): { items: FrontierItem[]; adopted: boolean } {
    this.refresh()
    const items: FrontierItem[] = []
    let used = 0
    const take = (item: FrontierItem): boolean => {
      const bytes = Buffer.byteLength(renderFrontierItem(item), 'utf8') + 1
      if (items.length > 0 && used + bytes > budgetBytes) return false
      items.push(item)
      used += bytes
      return true
    }
    let cursor = this.factCursor.get(area) ?? 0
    for (; cursor < this.facts.length; cursor += 1) {
      const fact = this.facts[cursor]!
      if (fact.area !== area && !take({ kind: 'follow_up', fact })) break
    }
    this.factCursor.set(area, cursor)
    let pool = this.uncovered(area)
    const adopted = pool.length === 0
    if (adopted) {
      const lens = AREA_FAMILIES.map(a => ({ a, n: this.uncovered(a).length })).reduce((hi, x) =>
        x.n > hi.n ? x : hi,
      )
      pool = this.uncovered(lens.a)
    }
    for (const item of pool) {
      if (!take(item)) break
      if (item.kind !== 'follow_up') this.covered.add(itemKey(item))
    }
    return { items, adopted: adopted && pool.length > 0 }
  }

  /** Drop all run-scoped state (called once every worker settled). */
  dispose(): void {
    this.ops.clear()
    this.leads.clear()
    this.covered.clear()
    this.facts.length = 0
    this.factCursor.clear()
  }

  private counter(name: string, delta = 1): void {
    this.rt.telemetry.recordCounter(`coding_swarm_accelerated.frontier.${name}`, delta)
  }

  /** Fold newly observed surface in ($0 host read-back); new ops / leads are uncovered under every lens. */
  private refresh(): void {
    const { ops, leads } = foldSurface(this.rt)
    let newOps = 0
    for (const op of ops) {
      if (!this.ops.has(op.opId)) newOps += 1
      this.ops.set(op.opId, op)
    }
    let newLeads = 0
    for (const lead of leads) {
      if (!this.leads.has(lead.path)) newLeads += 1
      this.leads.set(lead.path, lead)
    }
    if (newOps > 0) this.counter('new_ops', newOps)
    if (newLeads > 0) this.counter('new_leads', newLeads)
  }

  /**
   * Uncovered pairs under one lens: ops by that lens' structural affinity (each affinity band led by model-ranked
   * route families, then stratified across API namespaces and resource families), then leads by rank.
   */
  private uncovered(lens: AreaFamily): FrontierItem[] {
    const bands = new Map<number, SurfaceOp[]>()
    for (const op of this.ops.values()) {
      if (this.covered.has(pairKey(lens, 'op', op.opId))) continue
      const score = areaAffinity(op, this.anonymous)[lens]
      const band = bands.get(score)
      if (band) band.push(op)
      else bands.set(score, [op])
    }
    const ops = [...bands.entries()]
      .sort(([a], [b]) => b - a)
      .flatMap(([, band]) => stratifyOps(band, this.anonymous, this.ranks))
      .map((op): FrontierItem => ({ kind: 'op', lens, op }))
    const leads = [...this.leads.values()]
      .filter(lead => !this.covered.has(pairKey(lens, 'lead', lead.path)))
      .sort((a, b) => a.rank - b.rank)
      .map((lead): FrontierItem => ({ kind: 'lead', lens, lead }))
    return [...ops, ...leads]
  }
}

const pairKey = (lens: AreaFamily, kind: 'op' | 'lead', id: string): string =>
  `${lens}\u0000${kind}\u0000${id}`

const itemKey = (item: Exclude<FrontierItem, { kind: 'follow_up' }>): string =>
  item.kind === 'op'
    ? pairKey(item.lens, 'op', item.op.opId)
    : pairKey(item.lens, 'lead', item.lead.path)
