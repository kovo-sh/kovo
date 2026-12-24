/**
 * The values a recorded prove exchange's request targets (`layer: verify`): path segments, query values, JSON string
 * leaves, and the shared protocol decoder's argument values (tRPC `?input={"json":{...}}`, GraphQL inline literals
 * such as `item(id: "...")` and variables, REST / Server Action args), plus the attested actor predicates and the
 * targeted-id facts notes that compare those targets with earlier responses. Pure reads of the host-recorded
 * exchanges; the kernel still judges every binding these targets feed.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { dispatchQueryOf, effectiveMethodOf } from '../../core/http/request-dispatch-identity.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { canaryEntityIds } from '../../kernel/oracles/tenancy-context-swap.ts'
import { canaryMayBeListed } from '../../kernel/support/tenancy-context-helpers.ts'
import { isSmallIntKey } from '../../kernel/support/object-binding-scope.ts'
import { stripErrorSubtrees } from '../../kernel/oracles/tenancy-secondary-fk.ts'
import { exchangeNamesCreatedLocation } from '../../kernel/support/typed-outcome.ts'
import {
  decodeProtocolRequest,
  decodeRequestArgsMeta,
  extractSelectorValues,
  type ProtocolRequestInput,
} from '../../protocol/operation-ir.ts'
import { splitOperationSuffix } from '../../protocol/operation-key.ts'
import {
  baselineIdIneligibility,
  baselineIdKeyKind,
  extractBaselineObjectIds,
  isNamedTenant,
  norm,
  walkJsonBfs,
} from '../inline/live-tenancy-baseline-helpers.ts'
import { toAuthenticatedPersona } from './persona-aliases.ts'
import { withParentCollectionQuery } from './parent-collection-query.ts'
import { requestJsonOf } from './prove-csrf-token-carrier.ts'
import { queryPairsOfPathAndQuery, wireRequestBodyOf } from './prove-exchange-views.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { tryParseJson } from './prove-handle-subst.ts'

/** The recorded request fields the shared protocol decoder reads (no response, actor or custody fields). */
export type DecodableRequest = Pick<
  RecordedProveExchange,
  'origin' | 'method' | 'path' | 'query' | 'requestHeaders' | 'requestBody' | 'requestJson'
>

const protocolRequestOf = (ex: DecodableRequest): ProtocolRequestInput => ({
  origin: ex.origin,
  method: ex.method,
  path: ex.path,
  query: ex.query,
  headers: ex.requestHeaders,
  body: wireRequestBodyOf(ex),
})

/** The shared protocol decoder's view of a recorded exchange (`next-action` / GraphQL / tRPC / REST). */
export const decodedRequestOf = (ex: DecodableRequest) =>
  decodeProtocolRequest(protocolRequestOf(ex))

/** The shared protocol decoder's read / write class of a recorded request (REST: the replay-safe method rule). */
export const isReadOperationRequest = (ex: DecodableRequest): boolean =>
  decodedRequestOf(ex).isReadOperation

/**
 * A protocol read carried over a non-replay-safe HTTP method (a `POST /graphql` `query`): the decoder, not the method,
 * makes it a read round.
 */
export const isProtocolReadOverWriteMethod = (ex: DecodableRequest): boolean =>
  !isReplaySafeReadMethod(ex.method) && isReadOperationRequest(ex)

/** The protocol operation a recorded exchange decodes to (`gql:query:x`), `null` for a plain REST request. */
export const protocolOpOf = (ex: DecodableRequest): string | null =>
  splitOperationSuffix(decodedRequestOf(ex).operationKey).opId || null

/** The request facts the hop tap keys an operation by beyond its route (`request-dispatch-identity.ts`). */
export type DispatchRequest = Pick<
  RecordedProveExchange,
  'origin' | 'method' | 'pathAndQuery' | 'rawRequestUrl' | 'requestHeaders' | 'requestBody'
>

/**
 * The effective method (the sent `POST`'s override verb) and dispatch query of a recorded exchange, exactly as the hop
 * tap keys the same sent request. A dispatch pair the host's egress substitution rewrote (script and sent queries
 * disagree) is dropped (`''`), as the hop tap drops one carrying a round mint: a handle or plaintext never leaves.
 */
export function dispatchIdentityOf(ex: DispatchRequest): { method: string; dispatch: string } {
  const url = new URL(ex.pathAndQuery, ex.origin)
  const body = ex.requestBody ?? null
  const method = effectiveMethodOf({
    method: ex.method,
    url: url.href,
    headers: ex.requestHeaders,
    body,
  })
  const sent = dispatchQueryOf(method, url)
  let script: string
  try {
    script = dispatchQueryOf(method, new URL(ex.rawRequestUrl, ex.origin))
  } catch {
    script = ''
  }
  return { method, dispatch: sent === script ? sent : '' }
}

/** URI-decoded path segments (a malformed escape keeps its raw segment). */
export const pathSegmentsOf = (path: string): string[] =>
  path.split('/').flatMap(s => {
    try {
      return [decodeURIComponent(s)]
    } catch {
      return [s]
    }
  })

/**
 * String leaves of the request body: JSON, else url-encoded form or `multipart/form-data` named fields (a repeated
 * field keeps every value); an exhausted walk yields none (never a partial target set).
 */
export function requestStringLeaves(ex: RecordedProveExchange): string[] {
  const json = requestJsonOf(ex) ?? tryParseJson(ex.requestBody)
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

/**
 * Every decoded query value of the resolved request, a repeated key (`?id=1&id=2`) keeping each value (the recorded
 * `query` record keeps only one value per key).
 */
export const queryValuesOf = (ex: Pick<RecordedProveExchange, 'pathAndQuery'>): string[] =>
  queryPairsOfPathAndQuery(ex.pathAndQuery).map(([, v]) => v)

/**
 * The values an exchange's request targets: path segments, every query value, body string leaves (JSON, form or
 * multipart fields), decoded args.
 */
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

/** A `'METHOD /url'` verb-form request target: upper-cased method token + url (`null` when not verb-form). */
export function parseMethodAndUrl(
  text: string,
): { readonly method: string; readonly url: string } | null {
  // @syntactic-regex: rfc RFC 9112 §3 request-line `method SP request-target`
  const verb = /^([A-Za-z]+)\s+(\S.*)$/.exec(text.trim())
  return verb ? { method: verb[1]!.toUpperCase(), url: verb[2]! } : null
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
 * Facts for an unbound owner: each id the `role: 'probe'`-tagged cross-tenant exchange targeted that another named
 * tenant's earlier authenticated 2xx response returned, but the kernel's baseline-id rule refuses (step + refusing
 * rule, e.g. `numeric_id_ineligible`), so even `adoptRecordedValue` could not bind it. Facts only; never a binding. Empty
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
    ? `Unbindable victim ids (the baseline-id rule refuses them, adopted ids included): ${[...lines].join('; ')}. `
    : ''
}

/** Small-int (`isSmallIntKey`) scalars under id-classified keys of a response: an owner-returned small-int id. */
export const smallIntIdValues = (json: unknown): string[] =>
  responseIdValues(json).filter(isSmallIntKey)

/** Request body scalar leaves: string leaves plus JSON integer leaves (a small-int FK is often a JSON number). */
export function requestScalarLeaves(ex: RecordedProveExchange): string[] {
  const json = requestJsonOf(ex) ?? tryParseJson(ex.requestBody)
  const ints: string[] = []
  if (json && typeof json === 'object') {
    const walk = walkJsonBfs(json, node => {
      for (const v of Object.values(node)) if (Number.isSafeInteger(v)) ints.push(String(v))
    })
    if (walk.exhausted) return []
  }
  return [...requestStringLeaves(ex), ...ints]
}

/** A prober write's body id another named tenant's earlier authenticated 2xx response returned (path / query untouched). */
interface FkLink {
  readonly write: RecordedProveExchange
  readonly owner: RecordedProveExchange
  readonly smallInt: boolean
}

function writeFkLinkOf(
  exchanges: readonly RecordedProveExchange[],
  write: RecordedProveExchange,
): FkLink | null {
  const bodyLeaves = new Set(requestScalarLeaves(write))
  const targeted = new Set([...pathSegmentsOf(write.path), ...queryValuesOf(write)])
  const carried = (id: string) => bodyLeaves.has(id) && !targeted.has(id)
  for (const owner of exchanges) {
    if (owner.seq >= write.seq || !isTenantAttributedActor(owner) || !isHttp2xx(owner.status))
      continue
    if (norm(owner.actorTenant) === norm(write.actorTenant)) continue
    if (extractBaselineObjectIds(owner.responseJson).some(carried))
      return { write, owner, smallInt: false }
    if (smallIntIdValues(owner.responseJson).some(carried)) return { write, owner, smallInt: true }
  }
  return null
}

/**
 * Write settlement bound no `mutationCanary` (or a `read` round refused), yet an authenticated cross-tenant prober
 * write's body carries an object id (a baseline id, or a small-int id under an id-classified response key) that
 * another named tenant's earlier authenticated 2xx response returned, and that write's path / query never targets it:
 * the write links another tenant's object by reference (foreign key) rather than mutating it, which the
 * `secondary_fk_write` mode (or `derived_copy` for a copy) settles on the write operation. The write is the probe
 * itself on a write round, else the latest earlier write of the probe's persona + tenant. One factual hint line; the
 * kernel's rejection stands. Empty when no such earlier prober write carried an owner-returned id. Read vs write is the
 * shared protocol decoder's operation class (`isReadOperation`), never the HTTP method: a `POST /graphql` `query` is a
 * read round (no write hint), a GraphQL `mutation` is a write; REST keeps the replay-safe method rule.
 */
export function secondaryFkModeNote(
  exchanges: readonly RecordedProveExchange[],
  probe: RecordedProveExchange,
): string {
  if (!isTenantAttributedActor(probe)) return ''
  const readRound = isReadOperationRequest(probe)
  const writes = readRound
    ? exchanges.filter(
        w =>
          w.seq < probe.seq &&
          !isReadOperationRequest(w) &&
          isTenantAttributedActor(w) &&
          norm(w.actorPersona) === norm(probe.actorPersona) &&
          norm(w.actorTenant) === norm(probe.actorTenant),
      )
    : [probe]
  const link = writes
    .toReversed()
    .map(w => writeFkLinkOf(exchanges, w))
    .find(l => l !== null)
  if (!link) return ''
  const { write, owner } = link
  const kind = link.smallInt ? 'a small-int object id' : 'an object id'
  const where = readRound
    ? `the read probe ${stepOf(exchanges, probe)} refused, but the earlier prober write ${stepOf(exchanges, write)} ` +
      `(${write.method} ${normalizePathTemplate(write.path)}) body carries ${kind}`
    : `the probe ${stepOf(exchanges, probe)} body carries ${kind}`
  return (
    `\nsecondary_fk_write_candidate: ${where} that tenant ${owner.actorTenant}'s ${stepOf(exchanges, owner)} ` +
    `response returned${readRound ? '' : ', without a mutationCanary'} — if this write links another tenant's ` +
    'object by reference, settle that write operation with --mode secondary_fk_write (--mode derived_copy when it ' +
    'copies the object): kovo.bind({ victimSetup: res }) the response that returned the id and kovo.bind({ ' +
    'fkLeafPath }) the write body leaf carrying it'
  )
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

/**
 * Two-line recovery hint for a `canary_reflected_from_request` rejection: where the probe's own wire request carried the
 * owner's canary (an echo of it proves nothing), then the fix. Facts only; the kernel's rejection stands.
 */
export function canaryReflectedNote(
  exchanges: readonly RecordedProveExchange[],
  probe: RecordedProveExchange,
  canary: string,
): string {
  const where = [
    probe.pathAndQuery.includes(canary) ? 'path/query' : '',
    (probe.requestBody ?? '').includes(canary) ? 'body' : '',
  ].filter(Boolean)
  return (
    `\ncanary_reflected_from_request: probe ${stepOf(exchanges, probe)} sent the owner's victimCanary in its own ` +
    `request (${where.join(' + ') || 'headers'}), so its echo is a reflection, not a cross-tenant read.` +
    "\nrecovery: address the owner's object by the id its 2xx setup / readback returned, never the canary; when the " +
    "canary IS the object's key (slug / email), mint it formatted: kovo.mint.canary({ kind: 'owner', format: 'slug' })."
  )
}

/** Rejections the anchor facts serve, keyed to their host counter. */
export const TENANCY_ANCHOR_DIAG_COUNTERS: ReadonlyMap<string, string> = new Map([
  ['probe_target_object_mismatch', 'coding_prove.diag.target_mismatch'],
  ['victim_anchor_unverified', 'coding_prove.diag.anchor_unverified'],
])

/**
 * Facts for a `probe_target_object_mismatch` / `victim_anchor_unverified` rejection: the anchor step (`anchor=#k`, its
 * status, whether its wire request sent and its response echoed the canary literal), the bound object id (a baseline
 * binding's own id, else the seed canary the kernel derives it from, with the recorded anchor object id when the
 * anchor's JSON record or created `Location` names one; a read path is never a binding), the id-classified keys of the anchor
 * object holding the canary, the kernel's other nested entity id candidates (`nestedEntityIds`: containment-chain
 * ancestor ids and the canary record's own entity FKs), the ids the probe targeted that any earlier authenticated 2xx response issued (JSON id
 * keys, created `Location` segments, HTML / non-JSON path links), the expected id vs every id the probe addressed, the
 * probe ids no earlier authenticated 2xx response of the anchor's own tenant issued (an external reference id
 * linked only on a prober / anonymous page, not the owner's record id), and the earlier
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
  const ref = boundObjectRef(exchanges, anchor, canary, boundObjectId)
  const bound =
    boundObjectId !== null
      ? JSON.stringify(boundObjectId)
      : ref === null
        ? 'seed canary (kernel-derived object; no JSON record / Location id recorded)'
        : `seed canary (kernel-derived object; recorded anchor object id ${JSON.stringify(ref.id)} from ${ref.from})`
  const keys = anchor ? anchorObjectIdKeys(anchor.responseJson, canary) : []
  const chain = anchor ? canaryEntityIds(stripErrorSubtrees(anchor.responseJson), canary) : null
  const nested = chain ? [...chain.chain.slice(1), ...chain.fks] : []
  const earlier = exchanges.filter(e => e.seq < probe.seq)
  const issuing = earlier.filter(e => isAuthenticatedActor(e) && isHttp2xx(e.status))
  const probeIds = probeIdTargets(probe, ref, canary)
  const returnedIds = new Set(issuing.flatMap(e => issuedIdsOf(e, probeIds)))
  if (ref !== null) returnedIds.add(ref.id)
  const targeted = [...new Set(requestTargetsOf(probe))].filter(t => returnedIds.has(t))
  const anchorTenantIssuing = anchor
    ? issuing.filter(
        e => isTenantAttributedActor(e) && norm(e.actorTenant) === norm(anchor.actorTenant),
      )
    : []
  // Only the anchor tenant's own authenticated 2xx responses issue an owner-instance id: a catalog id linked on a
  // prober / anonymous page is still external. Without an anchor there is no owner tenant to scope to, so none is
  // flagged.
  const issuedToAnchorTenant = serverIssuedIds(earlier, anchor, anchorTenantIssuing, probeIds)
  const unissued = anchor ? probeIds.filter(t => t !== ref?.id && !issuedToAnchorTenant.has(t)) : []
  const echoes = anchorTenantIssuing.filter(e => e.responseBody.includes(canary))
  const repair =
    code === 'probe_target_object_mismatch'
      ? targetMismatchRepair(exchanges, anchor, probe, canary, ref, keys)
      : ''
  const ids = (xs: readonly string[]) => xs.map(t => JSON.stringify(t)).join(', ')
  const expected = ref === null ? 'unrecorded' : JSON.stringify(ref.id)
  const external =
    unissued.length > 0
      ? ` unissuedProbeIds=[${ids(unissued)}] (no recorded app response before the probe issued them in the ` +
        "anchor tenant's authenticated 2xx responses: an external catalog / media / reference id, not the " +
        "victim's record id)"
      : ''
  return (
    `\n${code}_facts: ${anchorStep} boundObjectId=${bound} anchorIdKeys=[${keys.join(', ')}] ` +
    `probe ${stepOf(exchanges, probe)} targetedIds=[${ids(targeted)}] ` +
    `expectedId=${expected} probeIds=[${ids(probeIds)}]${external} ` +
    (nested.length > 0
      ? `nestedEntityIds=[${ids(nested)}] (ancestor record / own <noun>_id of the canary record: the kernel ` +
        'binds one only when the probe addresses it and the read anchor addresses it or the anchor minted it) ' +
        nestedBindingRefusalNote(anchor, probe, canary, nested, chain?.fks ?? [])
      : '') +
    `ownerCanaryEchoes=[${echoes.map(e => stepOf(exchanges, e)).join(', ')}]${repair}` +
    (code === 'probe_target_object_mismatch'
      ? externalIdPivot(stepOf(exchanges, probe), unissued, ref)
      : '')
  )
}

/**
 * Host-observable structural reasons the kernel's nested-entity `anchorBinding` cannot bind any `nestedEntityIds` entry
 * (fixed labels, `''` when none applies): `probeNonJsonOrArray` (the probe's response is no plain JSON object or lists
 * the canary under an array: only the innermost id binds), `probeAddressesNoNestedId` (no nested id is among the probe's
 * request targets), `anchorIsReadOp` (a read anchor never server-mints an id and its request addresses no nested id),
 * `multipleNestedFks` (more than one own `<noun>_id` FK: uniqueness refuses them). Facts only; the kernel decides.
 */
function nestedBindingRefusalNote(
  anchor: RecordedProveExchange | undefined,
  probe: RecordedProveExchange,
  canary: string,
  nested: readonly string[],
  fks: readonly string[],
): string {
  const addresses = (e: RecordedProveExchange): boolean => {
    const targets = new Set(requestTargetsOf(e))
    return nested.some(id => targets.has(id))
  }
  const reasons = [
    canaryMayBeListed(probe.responseJson, canary) ? 'probeNonJsonOrArray' : null,
    addresses(probe) ? null : 'probeAddressesNoNestedId',
    anchor && decodedRequestOf(anchor).isReadOperation && !addresses(anchor)
      ? 'anchorIsReadOp'
      : null,
    new Set(fks).size > 1 ? 'multipleNestedFks' : null,
  ].filter((r): r is string => r !== null)
  if (reasons.length === 0) return ''
  return (
    `nestedEntityBindingRefused=[${reasons.join(', ')}] (structural requirement the probe / anchor fails, so no ` +
    'nested id binds and an unchanged re-run repeats this veto; fix that requirement or address the innermost id) '
  )
}

/**
 * Terminal pivot for a `probe_target_object_mismatch` whose probe addressed ids no anchor-tenant app response issued (an
 * external catalog / media / reference id): the kernel binds only the server-minted instance id, so re-running the
 * same probe repeats the veto. Names the server-minted id to address ({@link boundObjectRef}) or the write-mode pivot.
 * Advisory text only; `''` when the anchor tenant's app responses issued every probe id.
 */
function externalIdPivot(
  probeStep: string,
  unissued: readonly string[],
  ref: BoundObjectRef | null,
): string {
  if (unissued.length === 0) return ''
  const address =
    ref === null
      ? "address the server-minted instance id the victim owner's create / readback issued (its JSON record id, " +
        'or created Location id; create the instance first when none is recorded)'
      : `address the server-minted instance id ${JSON.stringify(ref.id)} (from ${ref.from})`
  return (
    `\nprobe_target_external_id_pivot: probe ${probeStep} addressed ` +
    `[${unissued.map(t => JSON.stringify(t)).join(', ')}], which no authenticated 2xx response of the anchor tenant issued (an external ` +
    "catalog / reference id, not the victim's server-minted instance); the kernel binds only the server-minted " +
    'instance id, so an unchanged re-run with this id repeats this veto every round: stop retrying it; ' +
    `${address} in the probe path / query, or pivot to write mode (a write / delete on that server-minted instance)`
  )
}

/** The recorded object id the kernel's bound anchor names, the step / source naming it, and its path when path-shaped. */
interface BoundObjectRef {
  readonly id: string
  readonly from: string
  readonly path: readonly string[] | null
}

const nonEmptyPathSegments = (path: string): string[] =>
  pathSegmentsOf(path.split('?')[0] ?? '').filter(s => s.length > 0)

/** A value the shared route-shape normalizer folds to `:id` (UUID / pure-numeric / long-hex token). */
const isIdShaped = (v: string): boolean =>
  v.length > 0 &&
  !v.includes('/') &&
  !v.includes('?') &&
  !v.includes('#') &&
  normalizePathTemplate(`/${v}`) === '/:id'

/**
 * The segments a write's created `Location` (the kernel's `exchangeNamesCreatedLocation`: a `201` / PRG `302` / `303`)
 * names past its common prefix with the write's own path, plus the whole resolved Location path; `null` without one.
 */
function createdLocationSegments(
  ex: RecordedProveExchange,
): { readonly path: string[]; readonly fresh: string[] } | null {
  const named = exchangeNamesCreatedLocation(ex)
  if (named === null) return null
  const path = pathSegmentsOf(named.target.pathname).filter(s => s.length > 0)
  const own = nonEmptyPathSegments(ex.path)
  let shared = 0
  while (shared < path.length && path[shared] === own[shared]) shared++
  return { path, fresh: path.slice(shared) }
}

/**
 * The anchor object id the recorded exchanges name, in the order the kernel's created-object binding reads them: a
 * baseline binding's own id, the kernel's innermost canary record id (`canaryEntityIds`, the id `victimId` falls back to
 * when the probe addresses no other chain id), the created `Location`'s fresh id segment (the last
 * id-shaped one, else the first fresh one). A read path's id-shaped segment is never a binding: the kernel's created-
 * object freshness / uniqueness checks do not run on it, so naming it would guess. When the anchor itself names none (a
 * write-mode `beforeRead` HTML show page), two recorded facts still name it: the created `Location` id of the anchor
 * tenant's earlier `victimSetup` exchange that sent the canary (PRG create -> show page), else the anchor's own
 * id-shaped path segment when its non-JSON response echoes the canary and an earlier anchor-tenant write targeted the
 * collection path in front of that segment. `null` when none names one.
 */
function boundObjectRef(
  exchanges: readonly RecordedProveExchange[],
  anchor: RecordedProveExchange | undefined,
  canary: string,
  boundObjectId: string | null,
): BoundObjectRef | null {
  if (boundObjectId !== null) return { id: boundObjectId, from: 'baseline binding', path: null }
  if (!anchor) return null
  const step = stepOf(exchanges, anchor)
  const own = canaryEntityIds(stripErrorSubtrees(anchor.responseJson), canary)?.chain[0] ?? null
  if (own !== null) return { id: own, from: `${step} JSON record`, path: null }
  const located = createdLocationRef(step, anchor, canary)
  if (located !== null) return located
  const anchorTenant = norm(anchor.actorTenant)
  const sameTenantEarlier = exchanges.filter(
    e =>
      e.seq < anchor.seq &&
      isTenantAttributedActor(e) &&
      isNamedTenant(anchor.actorTenant) &&
      norm(e.actorTenant) === anchorTenant,
  )
  const setup = sameTenantEarlier.findLast(
    e =>
      e.roleTag === 'victimSetup' &&
      anchorSentCanary(e, canary) &&
      createdLocationRef(stepOf(exchanges, e), e, canary) !== null,
  )
  if (setup) return createdLocationRef(`${stepOf(exchanges, setup)} victimSetup`, setup, canary)
  return createdCollectionPathRef(exchanges, anchor, canary, sameTenantEarlier)
}

/** The created `Location`'s fresh id segment of `ex` (the last id-shaped one, else the first fresh one); `null` without. */
function createdLocationRef(
  from: string,
  ex: RecordedProveExchange,
  canary: string,
): BoundObjectRef | null {
  const created = createdLocationSegments(ex)
  const fresh = created?.fresh.filter(s => !s.includes(canary)) ?? []
  const locationId = fresh.findLast(isIdShaped) ?? fresh[0]
  if (!created || locationId === undefined) return null
  const shown = `/${created.path.join('/')}`.split(canary).join('<victimCanary>')
  return { id: locationId, from: `${from} Location ${shown}`, path: created.path }
}

/**
 * A non-JSON anchor echoing the canary on a path whose last id-shaped segment sits right after a collection path an
 * earlier anchor-tenant (non-read, non-error) write targeted: the show page of the object that write created. `null`
 * otherwise (a bare read path is never a binding).
 */
function createdCollectionPathRef(
  exchanges: readonly RecordedProveExchange[],
  anchor: RecordedProveExchange,
  canary: string,
  sameTenantEarlier: readonly RecordedProveExchange[],
): BoundObjectRef | null {
  const nonJson = anchor.responseJson === undefined || anchor.responseJson === null
  if (!nonJson || !anchor.responseBody.includes(canary)) return null
  const segs = nonEmptyPathSegments(anchor.path)
  const at = segs.findLastIndex(s => isIdShaped(s) && !s.includes(canary))
  if (at < 1) return null
  const collection = `/${segs.slice(0, at).join('/')}`
  const create = sameTenantEarlier.findLast(
    e =>
      e.status < 400 &&
      !decodedRequestOf(e).isReadOperation &&
      `/${nonEmptyPathSegments(e.path).join('/')}` === collection,
  )
  if (!create) return null
  return {
    id: segs[at]!,
    from: `${stepOf(exchanges, anchor)} path (owner write ${stepOf(exchanges, create)} to ${collection})`,
    path: segs,
  }
}

/**
 * Every id the probe addressed: id-shaped path segments / query values / body leaves / decoded args, plus the probe
 * path segment at the bound id's position when the probe path has the bound reference path's shape.
 */
function probeIdTargets(
  probe: RecordedProveExchange,
  ref: BoundObjectRef | null,
  canary: string,
): string[] {
  const segs = nonEmptyPathSegments(probe.path)
  const at = ref?.path ? ref.path.indexOf(ref.id) : -1
  const sameShape =
    ref?.path?.length === segs.length &&
    segs.every(
      (s, i) => i === at || s === ref.path![i] || (isIdShaped(s) && isIdShaped(ref.path![i]!)),
    )
  const aligned = at >= 0 && sameShape ? segs[at] : undefined
  return [
    ...new Set(
      requestTargetsOf(probe).filter(
        t =>
          t.length > 0 && !t.includes(canary) && (isIdShaped(t) || t === aligned || t === ref?.id),
      ),
    ),
  ]
}

const isPathWordChar = (c: string): boolean =>
  (c >= '0' && c <= '9') ||
  (c >= 'a' && c <= 'z') ||
  (c >= 'A' && c <= 'Z') ||
  c === '_' ||
  c === '-'

/** The non-JSON body links `value` as a whole path segment (`/<value>` followed by a non-segment character or the end). */
function bodyLinksPathSegment(body: string, value: string): boolean {
  const needle = `/${value}`
  for (let at = body.indexOf(needle); at >= 0; at = body.indexOf(needle, at + 1)) {
    const next = body[at + needle.length]
    if (next === undefined || !isPathWordChar(next)) return true
  }
  return false
}

/**
 * The ids an exchange's response issued: JSON id-keyed scalars, its created `Location`'s fresh segments, and (for a
 * non-JSON body) each `candidate` the body links as a path segment.
 */
function issuedIdsOf(ex: RecordedProveExchange, candidates: readonly string[]): string[] {
  const nonJson = ex.responseJson === undefined || ex.responseJson === null
  return [
    ...responseIdValues(ex.responseJson),
    ...(createdLocationSegments(ex)?.fresh ?? []),
    ...(nonJson ? candidates.filter(c => bodyLinksPathSegment(ex.responseBody, c)) : []),
  ]
}

/**
 * The probe ids the anchor tenant's own authenticated 2xx responses issued ({@link issuedIdsOf}), minus every id an
 * earlier anchor-tenant request already sent before (or in the same exchange as) the first response emitting it: a
 * caller-supplied external catalog / reference id echoed back, never a server-minted instance id.
 */
function serverIssuedIds(
  earlier: readonly RecordedProveExchange[],
  anchor: RecordedProveExchange | undefined,
  anchorTenantIssuing: readonly RecordedProveExchange[],
  probeIds: readonly string[],
): Set<string> {
  const out = new Set<string>()
  if (!anchor) return out
  const sentBy = earlier.filter(
    e => isTenantAttributedActor(e) && norm(e.actorTenant) === norm(anchor.actorTenant),
  )
  for (const id of probeIds) {
    const issuer = anchorTenantIssuing.find(e => issuedIdsOf(e, probeIds).includes(id))
    if (!issuer) continue
    const sentFirst = sentBy.some(e => e.seq <= issuer.seq && requestTargetsOf(e).includes(id))
    if (!sentFirst) out.add(id)
  }
  return out
}

/**
 * Concrete repair of a `probe_target_object_mismatch` whose probe response already returned the canary: the probe
 * read the owner's data through an object id other than the one the kernel bound to the anchor. Names the bound id
 * ({@link boundObjectRef}: JSON record or created `Location`) and, when an earlier tenant-attributed
 * 2xx response issued an id the probe targeted ({@link issuedIdsOf}, HTML path links included), that step — so the next round either addresses the bound id or binds
 * the id the probe uses. A write / delete probe (e.g. a bodyless `204`) never echoes the canary, so with a recorded
 * bound id it gets the expected id vs probe ids repair ({@link writeTargetMismatchRepair}); a read probe that did not
 * return the canary gets none (that miss is a different repair).
 */
function targetMismatchRepair(
  exchanges: readonly RecordedProveExchange[],
  anchor: RecordedProveExchange | undefined,
  probe: RecordedProveExchange,
  canary: string,
  ref: BoundObjectRef | null,
  anchorIdKeys: readonly string[],
): string {
  if (!probe.responseBody.includes(canary))
    return ref === null || decodedRequestOf(probe).isReadOperation
      ? ''
      : writeTargetMismatchRepair(exchanges, probe, canary, ref, anchorIdKeys)
  const boundId = ref?.id ?? null
  const targets = new Set(requestTargetsOf(probe))
  const candidates = probeIdTargets(probe, ref, canary)
  const usedIdOf = (e: RecordedProveExchange) =>
    issuedIdsOf(e, candidates).find(id => id !== boundId && targets.has(id))
  const source = exchanges.findLast(
    e =>
      e.seq < probe.seq &&
      e !== anchor &&
      isTenantAttributedActor(e) &&
      isHttp2xx(e.status) &&
      usedIdOf(e) !== undefined,
  )
  const usedId = source ? usedIdOf(source) : undefined
  const address =
    boundId === null
      ? "address the anchor object's own id (its JSON record id, created Location id)"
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
      `${source.actorPersona}): kovo.bind({ victimSetup: res }) that create / readback so it is the anchor`
    : `bind the id the probe uses from ${owner} create / readback: kovo.bind({ victimSetup: res }) the exchange ` +
      'that returned it so it is the anchor'
  return `${head}, or ${bindUsed}`
}

/** Expected bound id vs the ids a write / delete probe addressed (its response carries no canary to compare). */
function writeTargetMismatchRepair(
  exchanges: readonly RecordedProveExchange[],
  probe: RecordedProveExchange,
  canary: string,
  ref: BoundObjectRef,
  anchorIdKeys: readonly string[],
): string {
  const probeIds = probeIdTargets(probe, ref, canary).map(t => JSON.stringify(t))
  const dual =
    anchorIdKeys.length > 1
      ? ` (the anchor record carries several id keys [${anchorIdKeys.join(', ')}]: the bound id is ` +
        `${JSON.stringify(ref.id)}, a sibling id key's value addresses another object)`
      : ''
  return (
    `\nprobe_target_object_mismatch_repair: write/delete probe ${stepOf(exchanges, probe)} ${probe.method} ` +
    `addressed probeIds=[${probeIds.join(', ')}] but the bound anchor object is expectedId=` +
    `${JSON.stringify(ref.id)} (from ${ref.from})${dual}; address ${JSON.stringify(ref.id)} in the probe path / ` +
    'query / body'
  )
}

/** `<collection>` of a REST item `<collection>/<item>`, its scoping query kept; null for a root / single-segment path. */
export function parentCollectionOf(pathAndQuery: string): string | null {
  if (pathAndQuery.includes('#')) return null
  const at = pathAndQuery.indexOf('?')
  const segs = (at < 0 ? pathAndQuery : pathAndQuery.slice(0, at)).replace(/\/+$/, '').split('/')
  const item = segs.at(-1) ?? ''
  if (segs.length <= 2 || item === '') return null
  const query = at < 0 ? '' : pathAndQuery.slice(at + 1)
  return withParentCollectionQuery(segs.slice(0, -1).join('/'), query, item)
}
