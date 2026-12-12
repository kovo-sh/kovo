/**
 * The values a recorded prove exchange's request targets (`layer: verify`): path segments, query values, JSON string
 * leaves, and the shared protocol decoder's argument values (tRPC `?input={"json":{...}}`, GraphQL inline literals
 * such as `item(id: "...")` and variables, REST / Server Action args), plus the attested actor predicates and the
 * targeted-id facts notes that compare those targets with earlier responses. Pure reads of the host-recorded
 * exchanges; the kernel still judges every binding these targets feed.
 */
import {
  decodeProtocolRequest,
  decodeRequestArgsMeta,
  extractSelectorValues,
  type ProtocolRequestInput,
} from '../../protocol/operation-ir.ts'
import {
  baselineIdIneligibility,
  baselineIdKeyKind,
  extractBaselineObjectIds,
  isNamedTenant,
  norm,
  walkJsonBfs,
} from '../inline/live-tenancy-baseline-helpers.ts'
import { toAuthenticatedPersona } from './persona-aliases.ts'
import { queryPairsOfPathAndQuery, wireRequestBodyOf } from './prove-exchange-views.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { tryParseJson } from './prove-sandbox-api.ts'

const protocolRequestOf = (ex: RecordedProveExchange): ProtocolRequestInput => ({
  origin: ex.origin,
  method: ex.method,
  path: ex.path,
  query: ex.query,
  headers: ex.requestHeaders,
  body: wireRequestBodyOf(ex),
})

/** Every query value the wire request carried, repeated keys included, in wire order. */
const queryValuesOf = (ex: RecordedProveExchange): string[] =>
  queryPairsOfPathAndQuery(ex.pathAndQuery).map(([, v]) => v)

/** The shared protocol decoder's view of a recorded exchange (`next-action` / GraphQL / tRPC / REST). */
export const decodedRequestOf = (ex: RecordedProveExchange) =>
  decodeProtocolRequest(protocolRequestOf(ex))

/** URI-decoded path segments (a malformed escape keeps its raw segment). */
export const pathSegmentsOf = (path: string): string[] =>
  path.split('/').flatMap(s => {
    try {
      return [decodeURIComponent(s)]
    } catch {
      return [s]
    }
  })

/** JSON string leaves of the request body; an exhausted walk yields none (never a partial target set). */
export function requestStringLeaves(ex: RecordedProveExchange): string[] {
  const json = ex.requestJson ?? tryParseJson(ex.requestBody)
  if (typeof json === 'string') return [json]
  if (!json || typeof json !== 'object') return []
  const leaves: string[] = []
  const walk = walkJsonBfs(json, node => {
    for (const value of Object.values(node)) if (typeof value === 'string') leaves.push(value)
  })
  return walk.exhausted ? [] : leaves
}

/**
 * The decoder's argument values (protocol envelopes unwrapped, GraphQL inline literals included). A request the
 * decoder cannot fully attribute (`decodeSucceeded: false`) or whose args overflow the decoder's selector ceiling
 * contributes no decoded targets.
 */
function decodedArgTargets(ex: RecordedProveExchange): readonly string[] {
  const req = protocolRequestOf(ex)
  const meta = decodeRequestArgsMeta(req, decodeProtocolRequest(req))
  return extractSelectorValues(meta.args, meta.decodeSucceeded) ?? []
}

/** The values an exchange's request targets: path segments, query values, JSON string leaves, decoded args. */
export const requestTargetsOf = (ex: RecordedProveExchange): string[] => [
  ...pathSegmentsOf(ex.path),
  ...queryValuesOf(ex),
  ...requestStringLeaves(ex),
  ...decodedArgTargets(ex),
]

type ActorView = Pick<
  RecordedProveExchange,
  'actorPersona' | 'actorTenant' | 'credentialFingerprint'
>

/** True for a host-credentialed (authenticated) persona, whatever its tenant. */
export function isAuthenticatedActor(ex: ActorView): boolean {
  return toAuthenticatedPersona(ex.actorPersona) !== null && ex.credentialFingerprint !== null
}

/** True for a host-credentialed persona with a named (non-public) configured tenant. */
export function isTenantAttributedActor(ex: ActorView): boolean {
  return isAuthenticatedActor(ex) && isNamedTenant(ex.actorTenant)
}

export const isHttp2xx = (status: number): boolean => status >= 200 && status < 300

/** `#n [role] HTTP status` of an exchange, numbered like the rejection `trace`. */
export const stepOf = (
  exchanges: readonly RecordedProveExchange[],
  ex: RecordedProveExchange,
): string => `#${exchanges.indexOf(ex) + 1} [${ex.roleTag ?? '-'}] HTTP ${ex.status}`

/** Scalar values under id-classified keys (`baselineIdKeyKind`) of a response, numeric ones included. */
function responseIdValues(json: unknown): string[] {
  const out: string[] = []
  if (!json || typeof json !== 'object') return out
  walkJsonBfs(json, node => {
    for (const [k, v] of Object.entries(node))
      if ((typeof v === 'string' || typeof v === 'number') && baselineIdKeyKind(k) !== null)
        out.push(String(v).trim())
  })
  return out
}

/**
 * Facts for an unbound victim: each id the `role: 'probe'`-tagged cross-tenant exchange targeted that another named
 * tenant's earlier authenticated 2xx response returned, but the kernel's baseline-id rule refuses (step + refusing
 * rule, e.g. `numeric_id_ineligible`), so even `kovo.adopt` could not bind it. Facts only; never a binding. Empty
 * when none.
 */
export function ineligibleTargetedIdNote(exchanges: readonly RecordedProveExchange[]): string {
  const attributed = exchanges.filter(isTenantAttributedActor)
  const lines = new Set<string>()
  for (const probe of attributed.filter(e => e.roleTag === 'probe')) {
    const targets = new Set(requestTargetsOf(probe))
    for (const owner of attributed) {
      if (owner.seq >= probe.seq || !isHttp2xx(owner.status)) continue
      if (norm(owner.actorTenant) === norm(probe.actorTenant)) continue
      for (const id of responseIdValues(owner.responseJson)) {
        const why = targets.has(id) ? baselineIdIneligibility(id) : null
        if (why === null) continue
        lines.add(
          `probe ${stepOf(exchanges, probe)} targeted id ${JSON.stringify(id)} returned by ` +
            `${owner.actorPersona} (tenant ${owner.actorTenant}) on ${stepOf(exchanges, owner)}: ${why}`,
        )
      }
    }
  }
  return lines.size > 0
    ? `Unbindable victim ids (the baseline-id rule refuses them, kovo.adopt included): ${[...lines].join('; ')}. `
    : ''
}

/**
 * Write settlement bound no `mutationCanary`, yet the authenticated cross-tenant probe's JSON body carries an object
 * id that another named tenant's earlier authenticated 2xx response returned, and the probe path / query never
 * targets it: the write links another tenant's object by reference (foreign key) rather than mutating it, which the
 * `secondary_fk_write` mode settles. One factual hint line; the kernel's rejection stands.
 */
export function secondaryFkModeNote(
  exchanges: readonly RecordedProveExchange[],
  probe: RecordedProveExchange,
): string {
  if (!isTenantAttributedActor(probe)) return ''
  const bodyLeaves = new Set(requestStringLeaves(probe))
  const targeted = new Set([...pathSegmentsOf(probe.path), ...queryValuesOf(probe)])
  for (const owner of exchanges) {
    if (owner.seq >= probe.seq || !isTenantAttributedActor(owner) || !isHttp2xx(owner.status))
      continue
    if (norm(owner.actorTenant) === norm(probe.actorTenant)) continue
    const linked = extractBaselineObjectIds(owner.responseJson).some(
      id => bodyLeaves.has(id) && !targeted.has(id),
    )
    if (!linked) continue
    return (
      `\nsecondary_fk_write_candidate: the probe ${stepOf(exchanges, probe)} body carries an object id that tenant ` +
      `${owner.actorTenant}'s ${stepOf(exchanges, owner)} response returned, without a mutationCanary — if this write ` +
      "links another tenant's object by reference, settle with --mode secondary_fk_write: kovo.adopt(res, " +
      "'/id') (root-relative pointer, e.g. '/data/0/id') the id from that response and kovo.bind({ fkLeafPath }) " +
      'the probe body leaf carrying it'
    )
  }
  return ''
}

/** `key=value` id-classified scalars (`baselineIdKeyKind`) of the smallest response object holding `canary`. */
function anchorObjectIdKeys(json: unknown, canary: string): string[] {
  let holder: object | undefined
  walkJsonBfs(json, node => {
    if (Array.isArray(node)) return
    if (Object.values(node).some(v => typeof v === 'string' && v.includes(canary))) holder = node
    return holder !== undefined
  })
  const scope = holder ?? (isPlainObjectNode(json) ? json : undefined)
  if (!scope) return []
  return Object.entries(scope).flatMap(([k, v]) =>
    (typeof v === 'string' || typeof v === 'number') && baselineIdKeyKind(k) !== null
      ? [`${k}=${JSON.stringify(v)}`]
      : [],
  )
}

const isPlainObjectNode = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

/** The anchor's resolved wire request (path + query, body) carries the canary literal; request headers are never read. */
const anchorSentCanary = (anchor: RecordedProveExchange, canary: string): boolean =>
  anchor.pathAndQuery.includes(canary) || (anchor.requestBody ?? '').includes(canary)

/** Rejections the anchor facts serve, keyed to their host counter. */
export const TENANCY_ANCHOR_DIAG_COUNTERS: ReadonlyMap<string, string> = new Map([
  ['probe_target_object_mismatch', 'coding_prove.diag.target_mismatch'],
  ['victim_anchor_unverified', 'coding_prove.diag.anchor_unverified'],
])

/**
 * Facts for a `probe_target_object_mismatch` / `victim_anchor_unverified` rejection: the anchor step (`anchor=#k`, its
 * status, whether its wire request sent and its response echoed the canary literal), the bound object id (a baseline
 * binding's own id, else the seed canary the kernel derives it from), the id-classified keys of the anchor object
 * holding the canary, the ids the probe targeted that any earlier authenticated 2xx response returned, and the earlier
 * owner 2xx steps whose response echoed the canary. Facts only; the kernel's rejection stands.
 */
export function tenancyAnchorFactsNote(
  exchanges: readonly RecordedProveExchange[],
  anchor: RecordedProveExchange | undefined,
  probe: RecordedProveExchange,
  canary: string,
  boundObjectId: string | null,
  code: string,
): string {
  const anchorStep = anchor
    ? `anchor=${stepOf(exchanges, anchor)} ${anchor.actorPersona} (tenant ${anchor.actorTenant ?? 'none'}) ` +
      `sentCanary=${anchorSentCanary(anchor, canary)} echoedCanary=${anchor.responseBody.includes(canary)}`
    : 'anchor=none recorded'
  const bound =
    boundObjectId === null ? 'seed canary (kernel-derived object)' : JSON.stringify(boundObjectId)
  const keys = anchor ? anchorObjectIdKeys(anchor.responseJson, canary) : []
  const earlier = exchanges.filter(
    e => e.seq < probe.seq && isAuthenticatedActor(e) && isHttp2xx(e.status),
  )
  const returnedIds = new Set(earlier.flatMap(e => responseIdValues(e.responseJson)))
  if (boundObjectId !== null) returnedIds.add(boundObjectId)
  const targeted = [...new Set(requestTargetsOf(probe))].filter(t => returnedIds.has(t))
  const echoes = earlier.filter(
    e =>
      isTenantAttributedActor(e) &&
      norm(e.actorTenant) === norm(anchor?.actorTenant ?? null) &&
      e.responseBody.includes(canary),
  )
  const repair =
    code === 'probe_target_object_mismatch'
      ? targetMismatchRepair(exchanges, anchor, probe, canary, boundObjectId)
      : ''
  return (
    `\n${code}_facts: ${anchorStep} boundObjectId=${bound} anchorIdKeys=[${keys.join(', ')}] ` +
    `probe ${stepOf(exchanges, probe)} targetedIds=[${targeted.map(t => JSON.stringify(t)).join(', ')}] ` +
    `ownerCanaryEchoes=[${echoes.map(e => stepOf(exchanges, e)).join(', ')}]${repair}`
  )
}

/** The own (`self`-kind) id of the smallest anchor response object holding `canary`, else `null`. */
function anchorObjectOwnId(json: unknown, canary: string): string | null {
  let holder: Record<string, unknown> | undefined
  walkJsonBfs(json, node => {
    if (Array.isArray(node)) return
    if (Object.values(node).some(v => typeof v === 'string' && v.includes(canary)))
      holder = node as Record<string, unknown>
    return holder !== undefined
  })
  const own = Object.entries(holder ?? {}).find(
    ([k, v]) => (typeof v === 'string' || typeof v === 'number') && baselineIdKeyKind(k) === 'self',
  )
  return own ? String(own[1]).trim() : null
}

/**
 * Concrete repair of a `probe_target_object_mismatch` whose probe response already returned the canary: the probe
 * read the victim's data through an object id other than the one the kernel bound to the anchor. Names the bound id
 * (a baseline binding's own id, else the anchor canary object's own id) and, when an earlier tenant-attributed 2xx
 * response returned an id the probe targeted, that step — so the next round either addresses the bound id or binds
 * the id the probe uses. Empty when the probe did not return the canary (that miss is a different repair).
 */
function targetMismatchRepair(
  exchanges: readonly RecordedProveExchange[],
  anchor: RecordedProveExchange | undefined,
  probe: RecordedProveExchange,
  canary: string,
  boundObjectId: string | null,
): string {
  if (!probe.responseBody.includes(canary)) return ''
  const boundId = boundObjectId ?? (anchor ? anchorObjectOwnId(anchor.responseJson, canary) : null)
  const targets = new Set(requestTargetsOf(probe))
  const source = exchanges.findLast(
    e =>
      e.seq < probe.seq &&
      e !== anchor &&
      isTenantAttributedActor(e) &&
      isHttp2xx(e.status) &&
      responseIdValues(e.responseJson).some(id => id !== boundId && targets.has(id)),
  )
  const usedId = source
    ? responseIdValues(source.responseJson).find(id => id !== boundId && targets.has(id))
    : undefined
  const address =
    boundId === null
      ? "address the anchor object's own id (anchorIdKeys above)"
      : `address bound id ${JSON.stringify(boundId)}`
  const head =
    `\nprobe_target_object_mismatch_repair: probe ${stepOf(exchanges, probe)} already returned the ` +
    `victimCanary but addressed another object than the bound anchor; ${address} in the probe path / query`
  const used = usedId !== undefined ? JSON.stringify(usedId) : ''
  if (source && norm(source.actorTenant) === norm(probe.actorTenant))
    return (
      `${head} (the targeted ${used} came from ${stepOf(exchanges, source)} ${source.actorPersona}, the ` +
      "prober's own tenant: only the victim tenant's object id can settle)"
    )
  const owner = anchor ? `${anchor.actorPersona}'s` : "the victim owner's"
  const bindUsed = source
    ? `bind the id the probe uses (${used}, returned by ${stepOf(exchanges, source)} ` +
      `${source.actorPersona}): tag that create / readback role:'victimSetup' so it is the anchor`
    : `bind the id the probe uses from ${owner} create / readback: tag the exchange that returned it ` +
      "role:'victimSetup' so it is the anchor"
  return `${head}, or ${bindUsed}`
}
