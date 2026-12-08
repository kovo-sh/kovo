/**
 * `coding-swarm-accelerated` $0 surface seeder: folds the host's advisory surface into DISJOINT area-and-oracle work
 * packets so no single specialist tunnel-visions on one oracle family and starves AuthZ or non-AuthZ.
 *
 * Sources (all host-owned; the seeder parses no `/surface/` file itself):
 *   - `rt.surface.read()` — the host's validated read-back of the projected `/surface/` directory: wire templates
 *     (+ provenance and live 2xx personas), role-denial pairs, repo-test routes, and `priorityHints` (the projected
 *     `git-priority-hints.json` focus list + `ghsa-variant-leads.json` unedited variant siblings, when present);
 *   - `rt.vault.listTemplates()` — broker-observed wire templates;
 *   - `rt.personas` — secret-free persona metadata.
 *
 * Partitioning is structural only (no wordlists): object-id path parameters, paired role-denial observations, persona
 * reach, method mutability, and protocol shape (GraphQL / Next-Action op ids, tRPC paths via the shared codec). Oracle
 * focus comes from the host's authoritative oracle-family tables. Black-box runs (`repo === null`) and runs the host
 * has not projected yet (`surface.read() === null`) seed from the vault alone.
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

export type AreaFamily = 'authz_tenancy' | 'query_and_expr' | 'file_and_oob' | 'session_and_state'
const AREA_FAMILIES: readonly AreaFamily[] = Object.freeze([
  'authz_tenancy',
  'query_and_expr',
  'file_and_oob',
  'session_and_state',
])

type SurfaceProtocol = 'rest' | 'graphql' | 'trpc' | 'next_action'
/** Where an op came from: the broker vault, a projected template source, or a mined repo-test route. */
type SurfaceSource =
  | 'vault'
  | 'captured'
  | 'repo_test'
  | 'replay_2xx'
  | 'test_route'
  | 'role_denial'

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
export function areaOfOracle(oracle: string): AreaFamily | null {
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
    const protocol: SurfaceProtocol = opId?.startsWith('gql:')
      ? 'graphql'
      : opId?.startsWith('next-action:')
        ? 'next_action'
        : procs
          ? 'trpc'
          : 'rest'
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
    ops: [...assigned.get(area)!].sort((a, b) => a.opId.localeCompare(b.opId)),
    focusOracles: focusOracles.get(area)!,
    priority: share.get(area)!,
    rebalancedIn: rebalancedIn.get(area)!,
  }))
}

// ---------------------------------------------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------------------------------------------

/** Seed the run's surface from the host's $0 advisory sources and partition it into disjoint area packets. */
export function seedSurface(rt: SeederRuntime): SeededSurface {
  const counter = (name: string, delta = 1) =>
    rt.telemetry.recordCounter(`coding_swarm_accelerated.seed.${name}`, delta)
  const folder = new OpFolder()
  for (const t of rt.vault.listTemplates()) folder.add(t.method, t.pathTemplate, t.opId, ['vault'])
  const snapshot = rt.surface.read()
  if (!snapshot) counter('surface_unprojected')
  for (const t of snapshot?.templates ?? []) {
    folder.add(t.method, t.pathTemplate, t.opId, t.sources, t.personas2xx)
  }
  for (const r of snapshot?.testRoutes ?? []) {
    folder.add(r.method, r.path, undefined, ['test_route'], r.live2xxPersonas)
  }
  let unmatchedDenials = 0
  for (const d of snapshot?.roleDenials ?? []) if (!folder.noteRoleDenial(d)) unmatchedDenials += 1
  if (unmatchedDenials > 0) counter('role_denial_own_op', unmatchedDenials)
  const leads = snapshot ? priorityLeadsOf(snapshot.priorityHints) : []
  counter('priority_leads', leads.length)
  counter('variant_leads', leads.filter(l => l.variantOf !== null).length)

  const personas = [...(rt.personas ?? [])].sort((a, b) => a.id.localeCompare(b.id))
  const anonymous = new Set(personas.filter(p => !p.authenticated).map(p => p.id))
  const ops = folder.freeze()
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
    surfaceProjected: snapshot !== null,
  }
}
