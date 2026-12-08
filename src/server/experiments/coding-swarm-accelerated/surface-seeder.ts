/**
 * `coding-swarm-accelerated` $0 surface seeder: folds every advisory surface source the host already harvested
 * (`rt.surface.read()` snapshot, the `/surface:ro` JSON maps — `openapi.json`, `graphql-schema.json`,
 * `graphql-metadata.json`, `js-routes.json`, `next-actions.json`, `ui-templates.json`, `wire-templates.json`,
 * `role-denials.json`, `route-sink-map.json`, `personas.json` — broker-mined vault wire templates, seeded
 * persona metadata, and, in white-box mode, release-diff + fix-commit variant-sibling hints from
 * `buildGitPrioritySurface`) into one deduplicated operation list, then partitions it into DISJOINT
 * area-and-oracle work packets so no single specialist tunnel-visions on one oracle family and starves AuthZ
 * or non-AuthZ.
 *
 * Partitioning is structural only (no wordlists): object-id path parameters, paired role-denial observations,
 * persona reach, method mutability, and protocol shape (GraphQL / tRPC / Next-Action op ids from the shared
 * codecs). Oracle focus comes from the host's authoritative oracle-family tables. Black-box (`repo === null`)
 * runs seed from the live surface packets alone; a missing artifact is normal, a malformed one is counted.
 */
import { readFile } from 'node:fs/promises'
import { join } from 'node:path'
import type { KovoScanRuntime, RuntimeSurfaceSnapshot } from '../../core/ports/kovo-scan-runtime.ts'
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'
import { accessKey } from '../../discovery/explorer/access-verdict.ts'
import { buildGitPrioritySurface } from '../../discovery/git-diff-variant-hints.ts'
import type { GitHintsReason, GitPrioritySurface } from '../../discovery/git-diff-variant-hints.ts'
import { trpcProceduresOf } from '../../protocol/codecs/trpc.ts'
import { NON_AUTHZ_ORACLE_FAMILY } from '../../verify/compiler/non-authz-trace-verify.ts'
import {
  HOST_CLAIM_ORACLES,
  WITNESS_KERNEL_ORACLES,
} from '../../verify/compiler/trace-to-kernel.ts'

export type AreaFamily = 'authz_tenancy' | 'query_and_expr' | 'file_and_oob' | 'session_and_state'
export const AREA_FAMILIES: readonly AreaFamily[] = Object.freeze([
  'authz_tenancy',
  'query_and_expr',
  'file_and_oob',
  'session_and_state',
])

export type SurfaceProtocol = 'rest' | 'graphql' | 'trpc' | 'next_action'
export type SurfaceSource =
  | 'openapi'
  | 'graphql_sdl'
  | 'graphql_metadata'
  | 'js_routes'
  | 'next_actions'
  | 'ui_templates'
  | 'surface_snapshot'
  | 'wire_templates'
  | 'route_sink_map'
  | 'vault'

export interface SurfacePersona {
  readonly id: string
  readonly tenant: string | null
  readonly role: string | null
  readonly authenticated: boolean
}

export interface RoleDenialObservation {
  readonly allowedPersona: string
  readonly deniedPersona: string
  readonly deniedStatus: number
}

export interface SurfaceOp {
  readonly opId: string
  readonly method: string
  readonly pathTemplate: string
  readonly protocol: SurfaceProtocol
  readonly params: readonly string[]
  readonly sources: readonly SurfaceSource[]
  readonly personas: readonly string[]
  readonly roleDenials: readonly RoleDenialObservation[]
}

export interface GitFocusHint {
  readonly path: string
  readonly kind: 'release_diff' | 'fix_variant'
  readonly score: number
  readonly symbols: readonly string[]
  readonly fixedPaths: readonly string[]
  readonly advisoryIds: readonly string[]
}

export interface AreaPacket {
  readonly area: AreaFamily
  readonly ops: readonly SurfaceOp[]
  /** Catalog oracles whose authoritative family maps onto this area (every worker still sees the full catalog). */
  readonly focusOracles: readonly string[]
  readonly gitFocus: readonly GitFocusHint[]
  /** Ops moved into this packet by the starvation repair pass. */
  readonly rebalancedIn: number
}

export interface SeededSurface {
  readonly mode: 'white_box' | 'black_box'
  readonly ops: readonly SurfaceOp[]
  readonly packets: readonly AreaPacket[]
  readonly oracleCatalog: readonly string[]
  readonly personas: readonly SurfacePersona[]
  readonly artifactsRead: readonly string[]
  readonly artifactErrors: readonly { readonly artifact: string; readonly reason: string }[]
  readonly git: {
    readonly ok: boolean
    readonly reason: GitHintsReason | null
    readonly focusFiles: number
    readonly truncatedStages: readonly string[]
  } | null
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
/** Host non-AuthZ custody family -> swarm area (an enum projection of `NonAuthzOracleFamily`, not a wordlist). */
const NON_AUTHZ_FAMILY_AREA: Readonly<Record<string, AreaFamily>> = Object.freeze({
  compute_expr: 'query_and_expr',
  query_differential: 'query_and_expr',
  timing_dose: 'query_and_expr',
  browser_exec: 'query_and_expr',
  oob_custody: 'file_and_oob',
  protocol_state: 'session_and_state',
})
/** Authoritative `CodingProveHost` dialect & kernel terminal oracle class -> swarm area. */
const KERNEL_CLASS_AREA: Readonly<Record<string, AreaFamily>> = Object.freeze({
  intra_tenant_rbac: 'authz_tenancy',
  auth_bypass: 'authz_tenancy',
  dual_tenant_abac: 'authz_tenancy',
  temporal_revocation: 'authz_tenancy',
  status_differential: 'authz_tenancy',
  cross_surface_pivot: 'authz_tenancy',
  boolean: 'query_and_expr',
  timing: 'query_and_expr',
  browser: 'query_and_expr',
  impact: 'query_and_expr',
  file_boundary: 'file_and_oob',
  oob: 'file_and_oob',
  webhook: 'file_and_oob',
  redirect: 'file_and_oob',
  auth_state_machine: 'session_and_state',
  conserved_balance: 'session_and_state',
  economic_conservation: 'session_and_state',
  cryptographic_scope_replay: 'session_and_state',
  parser_cache_differential: 'session_and_state',
})

/** Authoritative area of one kernel oracle id; `null` = outside every host family table (catalog-only). */
export function areaOfOracle(oracle: string): AreaFamily | null {
  if (AUTHZ_ORACLE_SET.has(oracle)) return 'authz_tenancy'
  if (Object.prototype.hasOwnProperty.call(NON_AUTHZ_FAMILY_AREA, oracle)) {
    return NON_AUTHZ_FAMILY_AREA[oracle] ?? null
  }
  if (Object.prototype.hasOwnProperty.call(KERNEL_CLASS_AREA, oracle)) {
    return KERNEL_CLASS_AREA[oracle] ?? null
  }
  const family = Object.prototype.hasOwnProperty.call(NON_AUTHZ_ORACLE_FAMILY, oracle)
    ? NON_AUTHZ_ORACLE_FAMILY[oracle]
    : undefined
  return family ? (NON_AUTHZ_FAMILY_AREA[family] ?? null) : null
}

// ---------------------------------------------------------------------------------------------------------------
// Artifact readers (advisory JSON; missing = normal, malformed = counted)
// ---------------------------------------------------------------------------------------------------------------

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)
const strings = (v: unknown): string[] =>
  Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string' && x !== '') : []
const records = (v: unknown): Record<string, unknown>[] =>
  Array.isArray(v) ? v.filter(isRecord) : []

interface ArtifactLog {
  readonly read: string[]
  readonly errors: { artifact: string; reason: string }[]
}

async function readArtifact(
  dir: string,
  name: string,
  log: ArtifactLog,
): Promise<Record<string, unknown> | null> {
  let raw: string
  try {
    raw = await readFile(join(dir, name), 'utf8')
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code
    if (code === 'ENOENT' || code === 'ENOTDIR') return null
    log.errors.push({ artifact: name, reason: `read_failed:${code ?? 'unknown'}` })
    return null
  }
  try {
    const parsed: unknown = JSON.parse(raw)
    if (!isRecord(parsed)) {
      log.errors.push({ artifact: name, reason: 'not_an_object' })
      return null
    }
    log.read.push(name)
    return parsed
  } catch {
    log.errors.push({ artifact: name, reason: 'invalid_json' })
    return null
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Operation folding
// ---------------------------------------------------------------------------------------------------------------

interface OpDraft {
  opId: string
  method: string
  pathTemplate: string
  protocol: SurfaceProtocol
  params: Set<string>
  sources: Set<SurfaceSource>
  personas: Set<string>
  roleDenials: RoleDenialObservation[]
  roleDenialKeys: Set<string>
}

class OpFolder {
  private readonly byId = new Map<string, OpDraft>()
  /** `accessKey` (method + discovery template) -> op id, so role-denial pairs join structurally. */
  private readonly byAccessKey = new Map<string, string>()

  addRest(
    method: string,
    rawPath: string,
    source: SurfaceSource,
    params: readonly string[] = [],
  ): OpDraft {
    const upper = method.toUpperCase()
    const bare = rawPath.split('?')[0] || '/'
    const procs = trpcProceduresOf(bare)
    const pathTemplate = normalizeRouteTemplate(bare)
    const protocol: SurfaceProtocol = procs ? 'trpc' : 'rest'
    const opId = procs ? `trpc:${procs.join(',')}` : `${upper} ${pathTemplate}`
    const draft = this.upsert(opId, upper, pathTemplate, protocol, source)
    for (const p of params) draft.params.add(p)
    for (const q of new URLSearchParams(rawPath.split('?')[1] ?? '').keys()) draft.params.add(q)
    this.byAccessKey.set(accessKey(upper, bare), opId)
    this.byAccessKey.set(accessKey(upper, pathTemplate), opId)
    return draft
  }

  addOpaque(
    opId: string,
    method: string,
    pathTemplate: string,
    protocol: SurfaceProtocol,
    source: SurfaceSource,
  ): OpDraft {
    return this.upsert(opId, method.toUpperCase(), pathTemplate, protocol, source)
  }

  addTemplate(
    method: string,
    pathTemplate: string,
    opId: string | undefined,
    source: SurfaceSource,
    personas: readonly string[] = [],
  ): OpDraft {
    const id = opId ?? ''
    let draft: OpDraft
    if (id.startsWith('gql:')) {
      draft = this.addOpaque(id, method, normalizeRouteTemplate(pathTemplate), 'graphql', source)
    } else if (id.startsWith('next-action:')) {
      draft = this.addOpaque(
        id,
        method,
        normalizeRouteTemplate(pathTemplate),
        'next_action',
        source,
      )
    } else {
      draft = this.addRest(method, pathTemplate, source)
    }
    for (const persona of personas) {
      if (persona) draft.personas.add(persona)
    }
    return draft
  }

  noteRoleDenial(key: string, obs: RoleDenialObservation): boolean {
    const opId = this.byAccessKey.get(key)
    const draft = opId ? this.byId.get(opId) : undefined
    if (!draft) return false
    this.pushDenial(draft, obs)
    return true
  }

  noteRoleDenialByRoute(
    method: string,
    rawPath: string,
    obs: RoleDenialObservation,
    source: SurfaceSource,
  ): void {
    const key = accessKey(method.toUpperCase(), rawPath)
    if (this.noteRoleDenial(key, obs)) return
    const draft = this.addRest(method, rawPath, source)
    draft.personas.add(obs.allowedPersona)
    draft.personas.add(obs.deniedPersona)
    this.pushDenial(draft, obs)
  }

  freeze(): SurfaceOp[] {
    return [...this.byId.values()]
      .map(d => ({
        opId: d.opId,
        method: d.method,
        pathTemplate: d.pathTemplate,
        protocol: d.protocol,
        params: [...d.params].sort(),
        sources: [...d.sources].sort(),
        personas: [...d.personas].sort(),
        roleDenials: d.roleDenials,
      }))
      .sort((a, b) => a.opId.localeCompare(b.opId))
  }

  private pushDenial(draft: OpDraft, obs: RoleDenialObservation): void {
    const sig = `${obs.allowedPersona}|${obs.deniedPersona}|${obs.deniedStatus}`
    if (draft.roleDenialKeys.has(sig)) return
    draft.roleDenialKeys.add(sig)
    draft.roleDenials.push(obs)
  }

  private upsert(
    opId: string,
    method: string,
    pathTemplate: string,
    protocol: SurfaceProtocol,
    source: SurfaceSource,
  ): OpDraft {
    let draft = this.byId.get(opId)
    if (!draft) {
      draft = {
        opId,
        method,
        pathTemplate,
        protocol,
        params: new Set(),
        sources: new Set(),
        personas: new Set(),
        roleDenials: [],
        roleDenialKeys: new Set(),
      }
      this.byId.set(opId, draft)
    }
    draft.sources.add(source)
    return draft
  }
}

/** Path of an absolute-path or absolute-URL endpoint; anything else is not a routable endpoint (`null`). */
function endpointPath(endpoint: string): string | null {
  if (endpoint.startsWith('/')) return endpoint
  return URL.canParse(endpoint) ? new URL(endpoint).pathname : null
}

function foldGraphqlDoc(
  folder: OpFolder,
  doc: Record<string, unknown> | null,
  source: SurfaceSource,
  defaultEndpoint: string,
): void {
  if (!doc) return
  const rawEndpoint =
    typeof doc.endpoint === 'string' ? endpointPath(doc.endpoint) : defaultEndpoint
  if (!rawEndpoint) return
  const endpoint = normalizeRouteTemplate(rawEndpoint)
  const opNames = new Set<string>([
    ...strings(doc.operations),
    ...strings(doc.queries),
    ...strings(doc.mutations),
    ...strings(doc.subscriptions),
  ])
  for (const table of records(doc.tables)) {
    const name = typeof table.name === 'string' ? table.name : null
    if (name) opNames.add(name)
  }
  for (const name of opNames) {
    const opId = name.startsWith('gql:') ? name : `gql:${name}`
    folder.addOpaque(opId, 'POST', endpoint, 'graphql', source)
  }
}

function foldNextActions(
  folder: OpFolder,
  rawEntries: unknown,
  defaultEndpoint: string,
  source: SurfaceSource,
): void {
  if (!Array.isArray(rawEntries)) return
  for (const item of rawEntries) {
    if (typeof item === 'string' && item !== '') {
      const opId = item.startsWith('next-action:') ? item : `next-action:${item}`
      folder.addOpaque(opId, 'POST', normalizeRouteTemplate(defaultEndpoint), 'next_action', source)
    } else if (isRecord(item)) {
      const hash =
        typeof item.hash === 'string'
          ? item.hash
          : typeof item.id === 'string'
            ? item.id
            : typeof item.actionId === 'string'
              ? item.actionId
              : null
      if (!hash) continue
      const pathRaw =
        typeof item.path === 'string'
          ? item.path
          : typeof item.endpoint === 'string'
            ? (endpointPath(item.endpoint) ?? defaultEndpoint)
            : defaultEndpoint
      const opId = hash.startsWith('next-action:') ? hash : `next-action:${hash}`
      folder.addOpaque(opId, 'POST', normalizeRouteTemplate(pathRaw), 'next_action', source)
    }
  }
}

function foldSurfaceSnapshot(folder: OpFolder, snapshot: RuntimeSurfaceSnapshot | null): void {
  if (!snapshot) return
  for (const tpl of snapshot.templates) {
    folder.addTemplate(tpl.method, tpl.pathTemplate, tpl.opId, 'surface_snapshot', tpl.personas2xx)
  }
  for (const route of snapshot.testRoutes) {
    const draft = folder.addRest(route.method, route.path, 'route_sink_map')
    for (const p of route.live2xxPersonas) draft.personas.add(p)
  }
  for (const pair of snapshot.roleDenials) {
    folder.noteRoleDenialByRoute(
      pair.method,
      pair.path,
      {
        allowedPersona: pair.allowedPersona,
        deniedPersona: pair.deniedPersona,
        deniedStatus: pair.deniedStatus,
      },
      'surface_snapshot',
    )
  }
}

interface SurfaceDocs {
  readonly openapi: Record<string, unknown> | null
  readonly graphql: Record<string, unknown> | null
  readonly graphqlMetadata: Record<string, unknown> | null
  readonly jsRoutes: Record<string, unknown> | null
  readonly nextActions: Record<string, unknown> | null
  readonly uiTemplates: Record<string, unknown> | null
  readonly wireTemplates: Record<string, unknown> | null
  readonly roleDenials: Record<string, unknown> | null
  readonly routeSinkMap: Record<string, unknown> | null
  readonly personasDoc: Record<string, unknown> | null
}

function foldArtifacts(
  folder: OpFolder,
  docs: SurfaceDocs,
): { readonly unmatchedRoleDenials: number } {
  for (const op of records(docs.openapi?.operations)) {
    if (typeof op.method !== 'string' || typeof op.path !== 'string') continue
    folder.addRest(op.method, op.path, 'openapi', strings(op.parameters))
  }
  foldGraphqlDoc(folder, docs.graphql, 'graphql_sdl', '/graphql')
  foldGraphqlDoc(folder, docs.graphqlMetadata, 'graphql_metadata', '/metadata')
  if (docs.jsRoutes) {
    for (const route of [...strings(docs.jsRoutes.routes), ...strings(docs.jsRoutes.callPaths)]) {
      if (route.startsWith('/')) folder.addRest('GET', route, 'js_routes')
    }
    foldNextActions(folder, docs.jsRoutes.nextActions, '/', 'js_routes')
  }
  if (docs.nextActions) {
    const ep =
      typeof docs.nextActions.endpoint === 'string'
        ? (endpointPath(docs.nextActions.endpoint) ?? '/')
        : '/'
    foldNextActions(folder, docs.nextActions.actions, ep, 'next_actions')
    foldNextActions(folder, docs.nextActions.hashes, ep, 'next_actions')
  }
  if (docs.wireTemplates) {
    for (const tpl of records(docs.wireTemplates.templates)) {
      if (typeof tpl.method !== 'string' || typeof tpl.pathTemplate !== 'string') continue
      folder.addTemplate(
        tpl.method,
        tpl.pathTemplate,
        typeof tpl.opId === 'string' ? tpl.opId : undefined,
        'wire_templates',
        strings(tpl.personas2xx),
      )
    }
  }
  if (docs.routeSinkMap) {
    for (const route of records(docs.routeSinkMap.testRoutes ?? docs.routeSinkMap.routes)) {
      if (typeof route.method !== 'string' || typeof route.path !== 'string') continue
      const draft = folder.addRest(route.method, route.path, 'route_sink_map')
      for (const p of strings(route.live2xxPersonas)) draft.personas.add(p)
    }
  }
  let unmatchedRoleDenials = 0
  if (docs.uiTemplates) {
    for (const t of records(docs.uiTemplates.templates)) {
      if (typeof t.method !== 'string' || typeof t.pathTemplate !== 'string') continue
      const draft = folder.addRest(t.method, t.pathTemplate, 'ui_templates')
      if (typeof t.persona === 'string') draft.personas.add(t.persona)
    }
    for (const pair of records(docs.uiTemplates.roleDenialPairs)) {
      const { key, allowedPersona, deniedPersona, deniedStatus } = pair
      if (typeof key !== 'string' || typeof allowedPersona !== 'string') continue
      if (typeof deniedPersona !== 'string' || typeof deniedStatus !== 'number') continue
      if (!folder.noteRoleDenial(key, { allowedPersona, deniedPersona, deniedStatus })) {
        unmatchedRoleDenials += 1
      }
    }
  }
  if (docs.roleDenials) {
    const list = records(docs.roleDenials.pairs ?? docs.roleDenials.roleDenials)
    for (const pair of list) {
      const { method, path, allowedPersona, deniedPersona, deniedStatus } = pair
      if (
        typeof method !== 'string' ||
        typeof path !== 'string' ||
        typeof allowedPersona !== 'string' ||
        typeof deniedPersona !== 'string' ||
        typeof deniedStatus !== 'number'
      ) {
        continue
      }
      folder.noteRoleDenialByRoute(
        method,
        path,
        { allowedPersona, deniedPersona, deniedStatus },
        'wire_templates',
      )
    }
  }
  return { unmatchedRoleDenials }
}

function foldVaultTemplates(folder: OpFolder, rt: KovoScanRuntime): void {
  for (const tpl of rt.vault.listTemplates()) {
    folder.addTemplate(tpl.method, tpl.pathTemplate, tpl.opId, 'vault')
  }
}

function mergePersonas(
  runtimePersonas: readonly SurfacePersona[] | undefined,
  personasDoc: Record<string, unknown> | null,
): SurfacePersona[] {
  const byId = new Map<string, SurfacePersona>()
  for (const p of runtimePersonas ?? []) {
    if (!p.id) continue
    byId.set(p.id, {
      id: p.id,
      tenant: p.tenant ?? null,
      role: p.role ?? null,
      authenticated: Boolean(p.authenticated),
    })
  }
  if (personasDoc) {
    for (const row of records(personasDoc.personas)) {
      const id =
        typeof row.id === 'string' ? row.id : typeof row.name === 'string' ? row.name : null
      if (!id || byId.has(id)) continue
      byId.set(id, {
        id,
        tenant: typeof row.tenant === 'string' ? row.tenant : null,
        role: typeof row.role === 'string' ? row.role : null,
        authenticated: Boolean(row.authenticated),
      })
    }
  }
  return [...byId.values()].sort((a, b) => a.id.localeCompare(b.id))
}

// ---------------------------------------------------------------------------------------------------------------
// Structural partitioning
// ---------------------------------------------------------------------------------------------------------------

/** Structural affinity of one op to each area (path shape, persona reach, mutability, protocol). */
export function areaAffinity(
  op: SurfaceOp,
  anonymousPersonas: ReadonlySet<string>,
): Readonly<Record<AreaFamily, number>> {
  const objectParam = op.pathTemplate.split('/').some(seg => seg.startsWith(':'))
  const mutating = !READ_METHODS.has(op.method)
  const multiPersona = op.personas.length > 1
  const anonReach = op.personas.some(p => anonymousPersonas.has(p))
  const inputBearing = op.params.length > 0 || op.protocol === 'graphql' || op.protocol === 'trpc'
  return {
    authz_tenancy:
      (objectParam ? 2 : 0) + (op.roleDenials.length > 0 ? 3 : 0) + (multiPersona ? 1 : 0),
    query_and_expr:
      (inputBearing ? 2 : 0) +
      (op.protocol === 'graphql' || op.protocol === 'trpc' ? 1 : 0) +
      (!mutating && !objectParam ? 1 : 0),
    file_and_oob: (mutating && !objectParam ? 2 : 0) + (mutating && inputBearing ? 1 : 0),
    session_and_state:
      (anonReach && mutating ? 3 : 0) +
      (op.protocol === 'next_action' ? 2 : 0) +
      (anonReach ? 1 : 0),
  }
}

/**
 * Disjoint partition: every op lands in exactly one packet (argmax affinity; ties and zero-affinity ops go to the
 * least-loaded candidate), then a starvation repair pass moves the best-fitting op from a multi-op packet into
 * every empty area so each oracle family gets live surface whenever there are at least as many ops as areas.
 * Git focus files are dealt round-robin in score order so each area reviews a disjoint share of the hottest code.
 */
export function partitionSurface(
  ops: readonly SurfaceOp[],
  oracleCatalog: readonly string[],
  gitFocus: readonly GitFocusHint[],
  anonymousPersonas: ReadonlySet<string>,
): AreaPacket[] {
  const assigned = new Map<AreaFamily, SurfaceOp[]>(AREA_FAMILIES.map(a => [a, []]))
  const affinity = new Map(ops.map(op => [op.opId, areaAffinity(op, anonymousPersonas)]))
  const best = (op: SurfaceOp): number =>
    Math.max(...AREA_FAMILIES.map(a => affinity.get(op.opId)![a]))
  const ordered = [...ops].sort((a, b) => best(b) - best(a) || a.opId.localeCompare(b.opId))
  for (const op of ordered) {
    const aff = affinity.get(op.opId)!
    const top = best(op)
    const candidates = AREA_FAMILIES.filter(a => aff[a] === top)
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
        const aff = affinity.get(op.opId)!
        const gain = aff[empty] - aff[from]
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
  for (const oracle of [...oracleCatalog].sort()) {
    const area = areaOfOracle(oracle)
    if (area) focusOracles.get(area)!.push(oracle)
  }
  const gitShare = new Map<AreaFamily, GitFocusHint[]>(AREA_FAMILIES.map(a => [a, []]))
  ;[...gitFocus]
    .sort((a, b) => b.score - a.score || a.path.localeCompare(b.path))
    .forEach((hint, i) => gitShare.get(AREA_FAMILIES[i % AREA_FAMILIES.length]!)!.push(hint))
  return AREA_FAMILIES.map(area => ({
    area,
    ops: [...assigned.get(area)!].sort((a, b) => a.opId.localeCompare(b.opId)),
    focusOracles: focusOracles.get(area)!,
    gitFocus: gitShare.get(area)!,
    rebalancedIn: rebalancedIn.get(area)!,
  }))
}

function gitFocusOf(surface: GitPrioritySurface): GitFocusHint[] {
  const out = new Map<string, GitFocusHint>()
  for (const f of surface.releaseDiff.files) {
    out.set(f.path, {
      path: f.path,
      kind: 'release_diff',
      score: f.score,
      symbols: f.symbols,
      fixedPaths: [],
      advisoryIds: [],
    })
  }
  const advisoriesOf = (commits: readonly string[]): string[] => [
    ...new Set(
      surface.fixVariants.fixCommits
        .filter(c => commits.includes(c.commit))
        .flatMap(c => c.advisoryIds),
    ),
  ]
  for (const s of surface.fixVariants.siblings) {
    if (out.has(s.path)) continue
    out.set(s.path, {
      path: s.path,
      kind: 'fix_variant',
      score: s.score,
      symbols: [],
      fixedPaths: s.fixedPaths,
      advisoryIds: advisoriesOf(s.commits),
    })
  }
  return [...out.values()]
}

// ---------------------------------------------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------------------------------------------

/** Seed the run's surface from every $0 advisory source and partition it into disjoint area packets. */
export async function seedSurface(
  rt: SeederRuntime,
  opts: { readonly signal?: AbortSignal } = {},
): Promise<SeededSurface> {
  const log: ArtifactLog = { read: [], errors: [] }
  const folder = new OpFolder()
  const dir = rt.surfaceDir ?? null
  const docs: SurfaceDocs = dir
    ? {
        openapi: await readArtifact(dir, 'openapi.json', log),
        graphql: await readArtifact(dir, 'graphql-schema.json', log),
        graphqlMetadata: await readArtifact(dir, 'graphql-metadata.json', log),
        jsRoutes: await readArtifact(dir, 'js-routes.json', log),
        nextActions: await readArtifact(dir, 'next-actions.json', log),
        uiTemplates: await readArtifact(dir, 'ui-templates.json', log),
        wireTemplates: await readArtifact(dir, 'wire-templates.json', log),
        roleDenials: await readArtifact(dir, 'role-denials.json', log),
        routeSinkMap: await readArtifact(dir, 'route-sink-map.json', log),
        personasDoc: await readArtifact(dir, 'personas.json', log),
      }
    : {
        openapi: null,
        graphql: null,
        graphqlMetadata: null,
        jsRoutes: null,
        nextActions: null,
        uiTemplates: null,
        wireTemplates: null,
        roleDenials: null,
        routeSinkMap: null,
        personasDoc: null,
      }

  foldVaultTemplates(folder, rt)
  foldSurfaceSnapshot(folder, rt.surface?.read?.() ?? null)
  const { unmatchedRoleDenials } = foldArtifacts(folder, docs)
  if (unmatchedRoleDenials > 0) {
    rt.telemetry.recordCounter(
      'coding_swarm_accelerated.seed.role_denial_unmatched',
      unmatchedRoleDenials,
    )
  }
  for (const e of log.errors) {
    rt.telemetry.recordCounter(`coding_swarm_accelerated.seed.artifact_${e.reason}`)
  }

  let git: SeededSurface['git'] = null
  let gitFocus: GitFocusHint[] = []
  if (rt.repo) {
    const surface = await buildGitPrioritySurface(
      rt.repo.rootDir,
      opts.signal ? { signal: opts.signal } : {},
    )
    gitFocus = gitFocusOf(surface)
    const truncatedStages = [
      ...surface.releaseDiff.truncated,
      ...surface.fixVariants.truncated,
    ].map(t => t.stage)
    git = {
      ok: surface.releaseDiff.ok || surface.fixVariants.ok,
      reason: surface.releaseDiff.reason ?? surface.fixVariants.reason ?? null,
      focusFiles: gitFocus.length,
      truncatedStages,
    }
    if (truncatedStages.length > 0) {
      rt.telemetry.recordCounter(
        'coding_swarm_accelerated.seed.git_truncated',
        truncatedStages.length,
      )
    }
  }

  const personas = mergePersonas(rt.personas, docs.personasDoc)
  const anonymous = new Set(['anonymous', ...personas.filter(p => !p.authenticated).map(p => p.id)])
  const ops = folder.freeze()
  const oracleCatalog = [...(rt.kernel.listOracles?.() ?? [])].sort()
  const packets = partitionSurface(ops, oracleCatalog, gitFocus, anonymous)
  rt.telemetry.recordCounter('coding_swarm_accelerated.seed.ops', ops.length)
  for (const p of packets) {
    rt.telemetry.recordCounter(`coding_swarm_accelerated.seed.packet.${p.area}`, p.ops.length)
    if (p.rebalancedIn > 0) {
      rt.telemetry.recordCounter('coding_swarm_accelerated.seed.starvation_repair', p.rebalancedIn)
    }
  }
  return {
    mode: rt.repo ? 'white_box' : 'black_box',
    ops,
    packets,
    oracleCatalog,
    personas,
    artifactsRead: log.read,
    artifactErrors: log.errors,
    git,
  }
}
