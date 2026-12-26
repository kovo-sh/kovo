/**
 * The ONE set of principal / object facts the Tier 1.5 lead selector (`lead-admission.ts`), the `$0` thin wire
 * (`thin-wire-effect.ts`) and the case file (`case-file.ts`) read off a sealed Kernel-Input Snapshot. Pure over recorded host
 * facts: zero I/O, zero wordlists; every ambiguity resolves to "no restriction credit".
 *
 *   - `isAnonymousKisFact`: who sent it (a prove round seals its anonymous arm under the reserved `anonymous` handle
 *     with no `isAnonymous` flag, so every reader must share this predicate);
 *   - `servesAnonymously` / `publicServeRefutes`: what makes an access-control / tenancy object public;
 *   - `dominatesOnWire`: whether the recorded wire itself ranks one principal above another (never a config role);
 *   - `wirePeerDenialsOf`: the only same-operation refusals that restrict the probe actor (same concrete object, same
 *     known tenant, a peer the wire ranks above the actor, or an equal of an actor the wire proves restricted);
 *   - `mintsOf` / `leafCarries`: whose host mint a response leaf carries;
 *   - `priorRunExchangesOf`: the run-wide exchanges (possible grants) that touch the probed object or its actor.
 */
import { isDeepStrictEqual } from 'node:util'
import { assertNever } from '../../../shared/run-status.ts'
import { isUnauthenticatedPersonaId } from '../../core/auth/unauthenticated-persona.ts'
import {
  ANTI_FORGERY_HEADER_NAMES,
  TRACE_CORRELATION_REQUEST_HEADERS,
  TRANSPORT_FRAMING_REQUEST_HEADERS,
} from '../../core/http/credential-headers.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import {
  canonicalLeadOperationKey,
  leadOperationKeyCovers,
  type LeadOperationKey,
} from '../../core/url/lead-operation-key.ts'
import { statusFramesNoContent } from '../../kernel/evidence-view/wire-completeness.ts'
import type { CausalProofFamily } from '../../kernel/index.ts'
import type { HostCanaryPurpose } from '../../kernel/support/formatted-canary-custody.ts'
import { HOST_CSRF_PLACEHOLDER_OPEN } from '../../kernel/support/host-csrf-placeholder.ts'
import { stableCanonicalJson } from '../../kernel/support/json-leaves.ts'
import {
  responseLeaves,
  selfIdNorm,
  type ResponseLeaves,
} from '../../kernel/support/response-leaves.ts'
import { isTypedEnvelopeForbidden } from '../../kernel/support/typed-envelope-denial.ts'
import {
  decodeProtocolRequest,
  decodeProtocolResponse,
  inspectGraphqlRequestSlots,
} from '../../protocol/operation-ir.ts'
import { protocolOpIdOf } from '../../protocol/operation-key.ts'
import type { DecodedRequest, ProtocolRequestInput } from '../../protocol/operation-types.ts'
import { parseJsonSafe } from '../../protocol/json-path-helpers.ts'
import { readRequestArgs } from '../../protocol/request-args-reading.ts'
import { argumentReadingsOf, exactObjectArgs, exactReplyLeaves } from './exact-object-args.ts'
import {
  foldOutcome,
  foldStatus,
  outcomeIsAuthDenial,
  outcomeIsOk,
  outcomeIsRedirect,
  statusAdmitsOk,
  type OutcomeExchange,
} from '../../protocol/wire-outcome.ts'
import type { WireTarget } from '../leads/run-wire-rows.ts'
import type { KernelInputSnapshotV1, KisCanary, KisFact } from '../replay/kernel-input-snapshot.ts'
import {
  isActorlessKisFact,
  kisLosslessPathOf,
  kisPayloadOf,
  kisQueryPairsOf,
} from '../replay/kis-capsule-arms.ts'
import { kisPlantedCustodyRowsOf } from '../replay/kis-planted-row-codec.ts'
import { sharesConfigRole } from '../replay/kis-config-roles.ts'
import { resolveOracleRoute, routeSettlesNonAuthz } from '../coding-prove/prove-oracle-routing.ts'
import {
  NonAuthzLeafDepthExceededError,
  scalarLeaves,
} from '../coding-prove/support/json-leaves.ts'
import { anonBatchWithholdsProbedCalls } from './jsonrpc-batch-anon-withheld.ts'
import { replyServingOf, type ReplyServing } from './reply-serving.ts'
import type { ReviewedOperation } from './verdict-facts-shared.ts'
import type { KisScenarioFamily } from '../replay/kis-extended-capsules.ts'

/**
 * A fact sent without a host credential: flagged anonymous, sent under no persona or the reserved unauthenticated
 * persona id, or one of the capsule's host-sealed anonymous controls (`claims.anonControls`). A fact of a capsule that
 * names no actor is not one: who sent it is unrecorded.
 */
export function isAnonymousKisFact(snapshot: KernelInputSnapshotV1, f: KisFact): boolean {
  return (
    !isActorlessKisFact(f) &&
    (f.isAnonymous === true ||
      isUnauthenticatedPersonaId(f.actorPersona) ||
      snapshot.claims.anonControls.includes(f.exchangeId))
  )
}

const protocolInputOf = (f: KisFact): ProtocolRequestInput => ({
  origin: f.origin,
  method: f.method,
  path: kisLosslessPathOf(f),
  ...(f.query ? { query: f.query } : {}),
  ...(f.requestHeaders ? { headers: f.requestHeaders } : {}),
  ...(f.requestBody !== undefined ? { body: f.requestBody } : {}),
})

/** The fact's recorded request as its decoded protocol operation. */
export const decodedRequestOf = (f: KisFact): DecodedRequest =>
  decodeProtocolRequest(protocolInputOf(f))

/** The probe's host-decoded operation (a protocol read, never a verb: a GraphQL query over `POST` is a read). */
export function reviewedOperationOf(snapshot: KernelInputSnapshotV1): ReviewedOperation {
  const probe = snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)
  if (probe === undefined) return { kind: 'unstated' }
  return { kind: 'decoded', effect: decodedRequestOf(probe).isReadOperation ? 'read' : 'write' }
}

/** The fact's canonical operation key (the capsule's own opId stands in when the request decodes none). */
export const operationKeyOf = (f: KisFact, snapshotOpId: string | null): LeadOperationKey =>
  canonicalLeadOperationKey(
    f.method,
    f.path,
    protocolOpIdOf(decodedRequestOf(f).opId) || snapshotOpId,
  )

/** Same origin, and either canonical operation key covers the other. */
export const isSameOperation = (a: KisFact, b: KisFact, snapshotOpId: string | null): boolean => {
  if (a.origin !== b.origin) return false
  const [x, y] = [operationKeyOf(a, snapshotOpId), operationKeyOf(b, snapshotOpId)]
  return leadOperationKeyCovers(x, y) || leadOperationKeyCovers(y, x)
}

/** Every recorded fact on the probe's own operation (same origin, canonical key coverage either way). */
export const sameOperationFactsOf = (snapshot: KernelInputSnapshotV1, probe: KisFact): KisFact[] =>
  snapshot.facts.filter(f => isSameOperation(f, probe, snapshot.opId))

/** The request target with its recorded query: the plane a redirect `Location` is compared on. */
export function pathAndQueryOf(f: KisFact): string {
  const path = kisLosslessPathOf(f)
  const search = new URLSearchParams(f.query).toString()
  return search === '' || path.includes('?') ? path : `${path}?${search}`
}

/** The fact's raw recorded wire fields, as the one canonical outcome fold (`protocol/wire-outcome.ts`) reads them. */
export const outcomeExchangeOf = (f: KisFact): OutcomeExchange => ({
  status: f.status,
  origin: f.origin,
  method: f.method,
  pathAndQuery: pathAndQueryOf(f),
  requestHeaders: f.requestHeaders,
  ...(typeof f.requestBody === 'string'
    ? { requestBody: f.requestBody }
    : { requestJson: f.requestBody }),
  responseHeaders: f.responseHeaders,
  responseBody: f.responseBody,
  responseJson: f.responseJson,
})

/**
 * Veto polarity over a bare status: a write answered `2xx` or `3xx` may have landed. A login bounce stays in, since a
 * status alone cannot tell it from a Post-Redirect-Get.
 */
export function statusMayHaveLanded(status: number): boolean {
  const outcome = foldStatus(status)
  return outcomeIsOk(outcome) || outcomeIsRedirect(outcome)
}

/** A fact's decoded response leaves (a bracketed JSON text body is read as JSON, never as one text leaf). */
export function responseLeavesOf(f: KisFact): ResponseLeaves {
  const body = f.responseBody
  const parsed = f.responseJson === undefined ? parseJsonSafe(body) : null
  const json = parsed?.ok === true ? parsed.value : f.responseJson
  return responseLeaves({ body, json, binary: f.responseBinary }, 'folded')
}

/**
 * The root of a complete JSON body holding no scalar, a readable empty state: `container` (`[]`, `{"items":[]}`) or
 * `null_value` (`null`, which states no collection). `null`: a cut, binary, blank or non-JSON body, or one with scalars.
 */
export function emptyJsonRootOf(f: KisFact): 'container' | 'null_value' | null {
  if (carriesBrokerCutMark(f.responseHeaders) || f.responseBinary !== undefined) return null
  if (responseLeavesOf(f).kind !== 'undecodable') return null
  const parsed =
    f.responseJson === undefined
      ? parseJsonSafe(f.responseBody)
      : { ok: true as const, value: f.responseJson }
  if (!parsed.ok) return null
  try {
    if (scalarLeaves(parsed.value).length > 0) return null
  } catch (err) {
    if (err instanceof NonAuthzLeafDepthExceededError) return null
    throw err
  }
  return parsed.value === null ? 'null_value' : 'container'
}

/**
 * What the fact's reply served (`replyServingOf`). `data_free` is a 2xx whose decoded protocol envelope is a refusal or
 * an error with no data beside it (GraphQL `200` + `errors[]`): nothing was served. An untyped REST error body, and a REST record beside a refusal member (`{ id, error }`), stay
 * "served" (the veto direction fails closed). The typed fold keeps no data presence for a multiplexed error, so those
 * read it off the protocol decode.
 */
function servingOf(f: KisFact): ReplyServing {
  const decodedRequest = decodedRequestOf(f)
  const decoded = decodeProtocolResponse(decodedRequest, {
    status: f.status,
    ...(f.responseHeaders ? { headers: f.responseHeaders } : {}),
    ...(f.responseBody !== undefined ? { body: f.responseBody } : {}),
    ...(f.responseJson !== undefined ? { json: f.responseJson } : {}),
  })
  const serving = replyServingOf(decoded)
  if (serving.kind !== 'data_free' || decoded.transport !== 'rest') return serving
  const refused = outcomeIsAuthDenial(foldOutcome(outcomeExchangeOf(f), { decodedRequest }))
  return refused ? serving : { kind: 'served' }
}

const isDataFreeRefusal = (f: KisFact): boolean => servingOf(f).kind === 'data_free'

/**
 * A whole-request `2xx` whose complete raw body is a clean typed GraphQL / tRPC / JSON-RPC `forbidden` envelope (the
 * kernel's own reading). A `207` / `208`, a broker-cut body, or one kept only pre-parsed (a repeated key is lost there)
 * refuses nothing.
 */
export const isTypedForbiddenFact = (f: KisFact): boolean =>
  !carriesBrokerCutMark(f.responseHeaders) &&
  statusAdmitsOk(f.status, 'credit') &&
  typeof f.responseBody === 'string' &&
  isTypedEnvelopeForbidden(f.status, f.responseBody, decodedRequestOf(f))

/**
 * A `2xx` whose recorded answer states neither data nor a refusal: a broker-cut, binary or unrecorded body, one past the
 * host's read ceiling, or a write answered with no content (it may have landed). A read answered with no content was served nothing.
 */
function isUnreadAnswer(f: KisFact): boolean {
  if (carriesBrokerCutMark(f.responseHeaders) || f.responseBinary !== undefined) return true
  const isWrite = !decodedRequestOf(f).isReadOperation
  if (statusFramesNoContent(f.status)) return isWrite
  if (f.responseJson !== undefined) return false
  if (f.responseBody === undefined || (isWrite && f.responseBody.trim() === '')) return true
  return servingOf(f).kind === 'unread'
}

/**
 * The probe's own `2xx` is a protocol envelope that refused it or errored with no data: it was granted nothing, so no
 * refusal of a peer sets the actor apart. An untyped REST body stays served, and an unread answer (`isUnreadAnswer`)
 * is no refusal.
 */
export const isRefusedProbe = (probe: KisFact): boolean =>
  outcomeIsOk(foldStatus(probe.status)) &&
  decodedRequestOf(probe).transport !== 'rest' &&
  !isUnreadAnswer(probe) &&
  isDataFreeRefusal(probe)

/**
 * A sealed 2xx makes its object public. A state change was performed whatever it returned (`204`, `{"ok":true}`), unless
 * the protocol envelope refused it. A read must have served data: never a `204`, a data-free protocol refusal,
 * nor a recorded body projecting no leaf (empty, `{}`); a fact with no body custody at all, a broker-cut, truncated
 * or oversized (`unread`) body, or any projected leaf does (fail closed toward the veto).
 */
export function servesAnonymously(f: KisFact): boolean {
  if (!outcomeIsOk(foldStatus(f.status))) return false
  if (!decodedRequestOf(f).isReadOperation) return !isDataFreeRefusal(f)
  if (statusFramesNoContent(f.status)) return false
  if (
    f.responseBody === undefined &&
    f.responseJson === undefined &&
    f.responseBinary === undefined
  )
    return true
  if (carriesBrokerCutMark(f.responseHeaders)) return true
  const serving = servingOf(f)
  switch (serving.kind) {
    case 'unread':
      return true
    case 'data_free':
      return false
    case 'served':
      return responseLeavesOf(f).kind !== 'undecodable'
    default:
      return assertNever(serving, 'ReplyServing')
  }
}

/** Whether an anonymous 2xx refutes the claim of each capsule family: see {@link publicServeRefutes}. */
const PUBLIC_SERVE_REFUTES: Readonly<Record<CausalProofFamily | KisScenarioFamily, boolean>> = {
  tenancy_canary: true,
  field_scope_rls: true,
  tenancy_numeric_delta: true,
  intra_tenant_rbac: true,
  repeated_transition: true,
  small_domain_transition: true,
  same_tenant_refused_then_done: true,
  economic_conservation: true,
  sensitive_disclosure: false,
  stream_wire_event: false,
  browser_exec: false,
  oob_custody: false,
  blind_exec: false,
  temporal_revocation: false,
  jwt_oauth_bypass: false,
  mixed_op_race: false,
  missing_authentication: false,
  exported_artifact_read: false,
  // A public search is still injectable: the claim never rests on who may read the object.
  query_differential: false,
}
const isCapsuleFamily = (oracle: string): oracle is keyof typeof PUBLIC_SERVE_REFUTES =>
  Object.hasOwn(PUBLIC_SERVE_REFUTES, oracle)

/**
 * Whether an anonymous 2xx refutes the capsule's claim: an access-control / tenancy one (an object served to anonymous is
 * public there), never one that stands on its own custody (a header contract, browser execution, OOB or protocol state) or
 * IS the anonymous serve (missing authentication). Not the `ReviewQuestion` scope: a missing-authentication review is
 * `access_control` and an economic one a `defect`. A host gap claims what its route's family would have; it is sealed
 * under its claim (`sealedOracleOf`), so the route's own `nonAuthz` settles a name that is no family (`csrf_bypass`).
 * An unknown name, like an exchange-fact capsule (flow / tenancy / RBAC), stays refutable (fail closed).
 */
export function publicServeRefutes(s: KernelInputSnapshotV1): boolean {
  const payload = kisPayloadOf(s)
  switch (payload.kind) {
    case 'host_gap': {
      const { oracle } = payload.capsule
      if (isCapsuleFamily(oracle)) return PUBLIC_SERVE_REFUTES[oracle]
      const route = resolveOracleRoute(oracle)
      return route === null || !routeSettlesNonAuthz(route)
    }
    case 'header_contract':
      return false
    case 'causal':
      return PUBLIC_SERVE_REFUTES[payload.capsule.causal.family]
    case 'scenario':
      return PUBLIC_SERVE_REFUTES[payload.capsule.scenario.family]
    case 'exchange_facts':
      return true
    default:
      return assertNever(payload, 'KisPayload')
  }
}

/**
 * An access-control / tenancy claim whose probed object a sealed anonymous fact was served data on (the probe's exact
 * operation and path): the object is public, so no reviewer of any tier may argue the claim.
 */
export function probedObjectServedAnonymously(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
): boolean {
  return (
    publicServeRefutes(snapshot) &&
    sameOperationFactsOf(snapshot, probe).some(
      f =>
        f.path === probe.path &&
        isAnonymousKisFact(snapshot, f) &&
        servesProbeAnonymously(snapshot, f, probe),
    )
  )
}

/**
 * {@link servesAnonymously} scoped to `probe`'s own calls: an anonymous JSON-RPC batch refused (typed) a call the
 * probe was served, disclosing nothing that names it, never served the probe's object (`anonBatchWithholdsProbedCalls`),
 * nor did an anonymous protocol read served another record of the endpoint ({@link servedAnotherObject}).
 */
export function servesProbeAnonymously(
  snapshot: KernelInputSnapshotV1,
  f: KisFact,
  probe: KisFact,
): boolean {
  return (
    servesAnonymously(f) &&
    !anonBatchWithholdsProbedCalls(f, probe, mintedValuesOf(snapshot)) &&
    !servedAnotherObject(snapshot, f, probe)
  )
}

/**
 * How the capsule names the record `probe` was served, by the probe's own argument values:
 *   - `attested`: the primary key of a host-custody planted row, held by the object that carries that row's mint. The
 *     host knows this argument is the identity, so every other one is a view, a parent or a filter;
 *   - `echoed`: the minted object merely holds these arguments. A view (locale) is echoed exactly like an id;
 *   - `unnamed`: no argument is tied to a minted object.
 */
type RecordNaming =
  | { readonly kind: 'attested' | 'echoed'; readonly names: readonly string[] }
  | { readonly kind: 'unnamed' }

function recordNamingOf(
  snapshot: KernelInputSnapshotV1,
  args: readonly string[],
  record: ReadonlyMap<string, string>,
): RecordNaming {
  const minted = mintedValuesOf(snapshot)
  const attested = kisPlantedCustodyRowsOf(snapshot).flatMap(row => {
    const pk = selfIdNorm(row.pk)
    if (!minted.includes(row.plaintext) || !args.includes(pk)) return []
    return mintedRecordNames(record, [row.plaintext]).has(pk) ? [pk] : []
  })
  if (attested.length > 0) return { kind: 'attested', names: attested }
  const held = mintedRecordNames(record, minted)
  const echoed = args.filter(value => held.has(value))
  return echoed.length > 0 ? { kind: 'echoed', names: echoed } : { kind: 'unnamed' }
}

/**
 * Whether a call sending `sent` and shown `shown` provably read another record than the one `naming` names among the
 * probe's `args`.
 */
function readsAnotherRecord(
  naming: RecordNaming,
  args: readonly string[],
  sent: ReadonlySet<string>,
  shown: ReadonlySet<string>,
): boolean {
  switch (naming.kind) {
    case 'attested':
      return !naming.names.some(name => sent.has(name) || shown.has(name))
    case 'echoed':
      // Any shared argument may be the real id beside an echoed view, so none may be shared.
      return !args.some(value => sent.has(value)) && !naming.names.some(name => shown.has(name))
    case 'unnamed':
      return false
    default:
      return assertNever(naming, 'RecordNaming')
  }
}

/**
 * The anonymous protocol read `f` was served another record than `probe`. Two argument lists that differ, or share a
 * value, prove nothing alone: an argument may be an id, a view (locale, page size) or a filter. So the host asks all of:
 *   - both calls spell the same argument slots;
 *   - the whole anonymous JSON answer shows no mint;
 *   - neither `f` nor its answer names the record the probe was served (`recordNamingOf`, `readsAnotherRecord`).
 * A write, a capsule with no mint, a REST query argument or an answer the host cannot read whole keeps the veto.
 */
function servedAnotherObject(snapshot: KernelInputSnapshotV1, f: KisFact, probe: KisFact): boolean {
  if (![f, probe].every(x => decodedRequestOf(x).isReadOperation)) return false
  if ([f, probe].some(x => carriesBrokerCutMark(x.responseHeaders))) return false
  const [mine, theirs] = [argumentSlotsOf(snapshot, f), argumentSlotsOf(snapshot, probe)]
  if (mine === null || theirs === null || mine.size !== theirs.size) return false
  if ([...theirs.keys()].some(slot => !mine.has(slot))) return false
  const [answer, record] = [jsonReplyLeavesOf(f), jsonReplyLeavesOf(probe)]
  if (answer === null || record === null) return false
  if (mintedValuesOf(snapshot).some(mint => leafCarries(answer, mint))) return false
  const args = [...theirs.values()].flat()
  return readsAnotherRecord(
    recordNamingOf(snapshot, args, record),
    args,
    new Set([...mine.values()].flat()),
    new Set(answer.values()),
  )
}

/** The leaves of a JSON reply, ids spelled as {@link argumentSlotsOf} spells them; `null`: no JSON, or not exact. */
function jsonReplyLeavesOf(f: KisFact): ReadonlyMap<string, string> | null {
  const folded = responseLeavesOf(f)
  if (folded.kind !== 'json') return null
  return exactReplyLeaves(f.responseJson, f.responseBody)
}

/** The decoded protocol arguments of `f` by slot path, case-folded; `null`: a path-named or unreadable object. */
function argumentSlotsOf(
  snapshot: KernelInputSnapshotV1,
  f: KisFact,
): ReadonlyMap<string, readonly string[]> | null {
  const object = probedObjectOf(snapshot, f)
  return object.kind === 'args' ? argumentReadingsOf(JSON.parse(object.key)) : null
}

/**
 * The scalars held directly by an object that carries a host mint in itself or a nested object. An array on the way
 * (`#i`) breaks the tie: a list echoes its page or filter beside, or on, records it does not name.
 */
function mintedRecordNames(
  leaves: ReadonlyMap<string, string>,
  minted: readonly string[],
): ReadonlySet<string> {
  const wanted = minted.map(mint => mint.toLowerCase())
  const mintPaths = [...leaves].flatMap(([path, value]) =>
    !path.includes('#') && wanted.some(mint => value.includes(mint)) ? [path] : [],
  )
  const names = new Set<string>()
  for (const [path, value] of leaves) {
    const holder = path.slice(0, path.lastIndexOf('.') + 1)
    if (mintPaths.some(at => at.startsWith(holder))) names.add(value)
  }
  return names
}

export interface Principal {
  readonly handle: string | null
  readonly tenant: string | null
}

/** The principal of a fact: its own sealed tenant, else the capsule's provisioned persona row. */
export function principalOf(snapshot: KernelInputSnapshotV1, f: KisFact): Principal {
  const row = snapshot.personas.find(p => p.handle === f.actorPersona)
  return {
    handle: f.actorPersona,
    tenant: f.actorTenant ?? row?.tenantRef ?? null,
  }
}

/** Host-minted values of the capsule: two requests differing only by their mint name the same object. */
export function mintedValuesOf(snapshot: KernelInputSnapshotV1): string[] {
  const { victimCanary, mutationCanary, readbackMarker } = snapshot.claims
  return [...snapshot.canaries.map(c => c.value), victimCanary, mutationCanary, readbackMarker]
    .filter((v): v is string => typeof v === 'string' && v !== '')
    .sort((a, b) => b.length - a.length)
}

/** `value` with every host mint in its strings spelled `\0`. */
export function maskMinted(value: unknown, minted: readonly string[]): unknown {
  if (typeof value === 'string') return minted.reduce((v, m) => v.replaceAll(m, '\0'), value)
  if (Array.isArray(value)) return value.map(v => maskMinted(v, minted))
  if (value === null || typeof value !== 'object') return value
  return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, maskMinted(v, minted)]))
}

/**
 * The decoded arguments that name a request's object. On a multiplexed transport they include GraphQL inline literals
 * (`invoice(id: 1)`). `null` marks a request the protocol cannot decode in full, a REST body it cannot read included.
 * A 64-bit numeral is compared by its wire text, never by the double it rounds to.
 */
export function objectArgsOf(
  f: KisFact,
  decoded: DecodedRequest,
): Readonly<Record<string, unknown>> | null {
  return exactObjectArgs(readRequestArgs(protocolInputOf(f), decoded))
}

/** `path`: the concrete path is the whole object identity; `args`: one RPC / GraphQL object of a multiplexed path. */
export type ProbedObject =
  | { readonly kind: 'path' }
  | { readonly kind: 'args'; readonly key: string }

/**
 * The object a sealed request names beyond its path. A multiplexed endpoint (`/graphql`, `/rpc`) names it in the decoded
 * arguments: key-sorted, host mints masked, so a replay differing only by its canary is the same object. A request that
 * cannot be decoded in full names the whole path.
 */
export function probedObjectOf(snapshot: KernelInputSnapshotV1, f: KisFact): ProbedObject {
  const decoded = decodedRequestOf(f)
  const args = objectArgsOf(f, decoded)
  if (decoded.transport === 'rest' || args === null) return { kind: 'path' }
  const key = stableCanonicalJson(maskMinted(args, mintedValuesOf(snapshot)))
  return key === null ? { kind: 'path' } : { kind: 'args', key }
}

/** Every scalar a decoded argument key (`ProbedObject`) names. */
export function argumentValuesOf(key: string): ReadonlySet<string> {
  const values = new Set<string>()
  JSON.parse(key, (_key, v: unknown) => {
    if (v === null || typeof v !== 'object') values.add(String(v))
    return v
  })
  return values
}

/** Every copy of each recorded query name in wire order, host mints masked. */
function queryCopiesOf(
  f: KisFact,
  minted: readonly string[],
): ReadonlyMap<string, readonly unknown[]> {
  const copies = new Map<string, unknown[]>()
  for (const [name, value] of kisQueryPairsOf(f))
    copies.set(name, [...(copies.get(name) ?? []), maskMinted(value, minted)])
  return copies
}

/**
 * `f` names the probe's concrete object: the same request path, and every decoded argument `f` carries (every copy of a
 * repeated query name) equal to the probe's (host mints masked). When the path itself names no id, the object can only
 * be in the arguments, so both requests must carry the same ones. An argument the host cannot prove irrelevant, or a
 * multiplexed request it cannot decode in full, is a different object (fail closed).
 */
export function namesProbedObject(
  snapshot: KernelInputSnapshotV1,
  f: KisFact,
  probe: KisFact,
): boolean {
  if (f.path !== probe.path) return false
  const [mine, theirs] = [decodedRequestOf(f), decodedRequestOf(probe)]
  const [args, probeArgs] = [objectArgsOf(f, mine), objectArgsOf(probe, theirs)]
  if (args === null || probeArgs === null) return false
  const minted = mintedValuesOf(snapshot)
  const isPathNamed = mine.argSlots.some(slot => slot.location === 'path')
  // A decoded argument keeps one copy of a repeated query name, so a repeated-name query is compared copy by copy.
  if (f.queryPairs !== undefined || probe.queryPairs !== undefined) {
    const [sent, asked] = [queryCopiesOf(f, minted), queryCopiesOf(probe, minted)]
    if (![...sent].every(([name, copies]) => isDeepStrictEqual(copies, asked.get(name))))
      return false
    if (!isPathNamed && sent.size !== asked.size) return false
  }
  const equalArg = (key: string): boolean =>
    Object.hasOwn(probeArgs, key) &&
    isDeepStrictEqual(maskMinted(args[key], minted), maskMinted(probeArgs[key], minted))
  const keys = Object.keys(args)
  if (!keys.every(equalArg)) return false
  return isPathNamed || keys.length === Object.keys(probeArgs).length
}

/**
 * A typed `2xx` refusal (`isTypedForbiddenFact`) of what the probe asked. A GraphQL envelope refuses the whole document
 * over any one field of it, so both documents must be the same one (host mints masked): a refused `{ id salary }` says
 * nothing about a served `{ id }`.
 */
export function isTypedRefusalOfProbe(
  snapshot: KernelInputSnapshotV1,
  f: KisFact,
  probe: KisFact,
): boolean {
  if (!isTypedForbiddenFact(f)) return false
  if (decodedRequestOf(f).transport !== 'graphql') return true
  const [mine, theirs] = [graphqlDocumentsOf(f), graphqlDocumentsOf(probe)]
  if (mine === null || theirs === null) return false
  const minted = mintedValuesOf(snapshot)
  return isDeepStrictEqual(maskMinted(mine, minted), maskMinted(theirs, minted))
}

/** The GraphQL documents a request asked, token-exact; `null`: none, or one the host cannot read whole. */
export function graphqlDocumentsOf(f: KisFact): readonly string[] | null {
  const slots = inspectGraphqlRequestSlots(protocolInputOf(f))
  return !slots || slots.some(slot => slot.truncated)
    ? null
    : slots.map(slot => slot.canonicalSignature)
}

/** The recorded request headers under lower-cased names, per-hop framing and trace correlation left out. */
function comparableHeadersOf(f: KisFact): Map<string, string> | null {
  if (f.requestHeaders === undefined) return null
  const perHop = new Set([
    ...TRANSPORT_FRAMING_REQUEST_HEADERS,
    ...TRACE_CORRELATION_REQUEST_HEADERS,
  ])
  return new Map(
    Object.entries(f.requestHeaders)
      .map(([name, value]) => [name.toLowerCase(), String(value)] as const)
      .filter(([name]) => !perHop.has(name)),
  )
}

/**
 * Whether a refused write reached the authorization check with everything the served probe carried. A `403` also answers
 * a missing or foreign anti-forgery token, a missing `Origin`, or another credential plane, so it is an authorization
 * denial only when the refused request carried every request header and decoded argument of the probe and no
 * anti-forgery token of the probe's own session. Unrecorded headers attest nothing (fail closed).
 */
function carriesProbeCustody(refused: KisFact, probe: KisFact): boolean {
  const sentArgs = decodedRequestOf(refused).args
  if (!Object.keys(decodedRequestOf(probe).args).every(key => Object.hasOwn(sentArgs, key)))
    return false
  const [sent, wanted] = [comparableHeadersOf(refused), comparableHeadersOf(probe)]
  if (sent === null || wanted === null) return false
  return [...wanted].every(([name, value]) => {
    const own = sent.get(name)
    if (value === '') return true
    if (own === undefined || own === '') return false
    const antiForgery =
      ANTI_FORGERY_HEADER_NAMES.includes(name) || value.includes(HOST_CSRF_PLACEHOLDER_OPEN)
    return !antiForgery || own !== value
  })
}

/** An authorization refusal of what `asked` requested: a `403` or a clean typed one. A `401` is a lapsed session. */
export const isPolicyRefusalOf = (
  snapshot: KernelInputSnapshotV1,
  f: KisFact,
  asked: KisFact,
): boolean => foldStatus(f.status).kind === 'forbidden' || isTypedRefusalOfProbe(snapshot, f, asked)

/** The request names no object at all: no path id, and no decoded argument (a GraphQL inline literal is one). */
export function namesNoObject(f: KisFact): boolean {
  const decoded = decodedRequestOf(f)
  const args = objectArgsOf(f, decoded)
  return decoded.argSlots.length === 0 && args !== null && Object.keys(args).length === 0
}

const isServedAnswer = (f: KisFact): boolean =>
  outcomeIsOk(foldStatus(f.status)) && !isRefusedProbe(f)

/** What `handle` was answered on reads naming no object, at the probe's origin. */
const objectFreeReadsOf = (
  snapshot: KernelInputSnapshotV1,
  handle: string,
  probe: KisFact,
): readonly KisFact[] =>
  snapshot.facts.filter(
    f =>
      f.actorPersona === handle &&
      f.origin === probe.origin &&
      !isAnonymousKisFact(snapshot, f) &&
      decodedRequestOf(f).isReadOperation &&
      namesNoObject(f),
  )

/** The recorded wire ranks `winner` above `loser` (`dominatesOnWire`). */
function outranksOnWire(
  snapshot: KernelInputSnapshotV1,
  winner: string,
  loser: string,
  probe: KisFact,
): boolean {
  const [theirs, own] = [winner, loser].map(who => objectFreeReadsOf(snapshot, who, probe))
  const beats = (winners: readonly KisFact[], losers: readonly KisFact[], on: KisFact): boolean =>
    winners.some(
      w =>
        isServedAnswer(w) &&
        isSameOperation(w, on, null) &&
        losers.some(l => isSameOperation(l, w, null) && isPolicyRefusalOf(snapshot, l, w)),
    )
  return theirs!.some(f => beats([f], own!, f) && !beats(own!, theirs!, f))
}

/**
 * The recorded wire ranks `peer` above the probe actor: on a read naming no object, `peer` was served what refused it, and
 * no exchange shows the reverse on that operation. A read that names an object ranks nobody (each owner is served its
 * own and refused the other's), nor does a write (its `403` may be a missing anti-forgery token). An operator's config
 * role is never read: nobody checked it against the application. Only the probe's origin counts.
 */
export function dominatesOnWire(
  snapshot: KernelInputSnapshotV1,
  peer: string | null,
  probe: KisFact,
): boolean {
  const actor = probe.actorPersona
  return (
    peer !== null &&
    actor !== null &&
    peer !== actor &&
    outranksOnWire(snapshot, peer, actor, probe)
  )
}

/**
 * The host proved the probe actor a restricted principal: a host-verified role premise, or its own policy refusal on a
 * read naming no object that never served it. Every principal ranked above the actor implies such a refusal. A refusal
 * of a named object is no proof: each owner is refused the other's.
 */
export function isRestrictedOnWire(snapshot: KernelInputSnapshotV1, probe: KisFact): boolean {
  if (snapshot.policyPremise?.hostVerified === true) return true
  if (probe.actorPersona === null) return false
  const own = objectFreeReadsOf(snapshot, probe.actorPersona, probe)
  return own.some(
    f =>
      isPolicyRefusalOf(snapshot, f, f) &&
      !own.some(o => isServedAnswer(o) && isSameOperation(o, f, null)),
  )
}

/**
 * The recorded reads a rank above the probe actor, or the proof that it is restricted, can rest on: its own refusals on
 * reads naming no object, and what served another principal there. Each was answered from its own universe's state.
 */
export function rankingReadsOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
): readonly KisFact[] {
  const actor = probe.actorPersona
  if (actor === null) return []
  const refused = objectFreeReadsOf(snapshot, actor, probe).filter(f =>
    isPolicyRefusalOf(snapshot, f, f),
  )
  if (refused.length === 0) return []
  const others = new Set(snapshot.facts.flatMap(f => f.actorPersona ?? []))
  others.delete(actor)
  const served = [...others]
    .flatMap(who => objectFreeReadsOf(snapshot, who, probe))
    .filter(f => isServedAnswer(f) && refused.some(r => isSameOperation(r, f, null)))
  return [...refused, ...served]
}

/** `peer` was served an object of the probe's operation that refused the actor: each reads its own share of the route. */
const partitionsRoute = (
  snapshot: KernelInputSnapshotV1,
  peer: string,
  probe: KisFact,
): boolean => {
  const onRoute = sameOperationFactsOf(snapshot, probe).filter(
    f => !isAnonymousKisFact(snapshot, f),
  )
  return onRoute.some(
    w =>
      w.actorPersona === peer &&
      isServedAnswer(w) &&
      onRoute.some(
        l =>
          l.actorPersona === probe.actorPersona &&
          namesProbedObject(snapshot, l, w) &&
          isPolicyRefusalOf(snapshot, l, w),
      ),
  )
}

/**
 * The operator configured both principals with one known role in one known tenant: a claim, so it only ever narrows what
 * the wire proves.
 */
export function isConfiguredEqual(
  snapshot: KernelInputSnapshotV1,
  f: KisFact,
  probe: KisFact,
): boolean {
  const [them, actor] = [principalOf(snapshot, f), principalOf(snapshot, probe)]
  return (
    them.tenant !== null && them.tenant === actor.tenant && sharesConfigRole(snapshot, f, probe)
  )
}

/**
 * `refused` came from an equal of a restricted actor: the same config role, no wire rank of the actor above it (that is an
 * intended role line), and no partition of the route between the two (that is ownership at work).
 */
function isRefusedEqual(
  snapshot: KernelInputSnapshotV1,
  refused: KisFact,
  probe: KisFact,
): boolean {
  const [peer, actor] = [refused.actorPersona, probe.actorPersona]
  return (
    peer !== null &&
    actor !== null &&
    isConfiguredEqual(snapshot, refused, probe) &&
    isRestrictedOnWire(snapshot, probe) &&
    !outranksOnWire(snapshot, actor, peer, probe) &&
    !partitionsRoute(snapshot, peer, probe)
  )
}

/**
 * The same-operation refusals (`403`, or a typed `2xx` one) that restrict the probe actor: another authenticated
 * principal of the actor's own known tenant, refused the probe's concrete object, whom the wire ranks above the actor
 * (`dominatesOnWire`) or who is the equal of an actor proven restricted (`isRefusedEqual`). A cross-tenant refusal is
 * tenant isolation at work, one of any other principal may be an intended role or ownership line, a refusal of another
 * object says nothing about this one, and the actor's own refusal beside its served probe is a precondition (stale
 * token), never a policy line.
 * A refused write counts only with the probe's request custody (`carriesProbeCustody`): a CSRF `403` is no denial.
 * None restricts an actor whose own probe was refused (`isRefusedProbe`).
 */
export function wirePeerDenialsOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
): readonly KisFact[] {
  if (isRefusedProbe(probe)) return []
  const actor = principalOf(snapshot, probe)
  const isRead = decodedRequestOf(probe).isReadOperation
  return sameOperationFactsOf(snapshot, probe).filter(f => {
    if (f === probe || isAnonymousKisFact(snapshot, f)) return false
    if (!isPolicyRefusalOf(snapshot, f, probe)) return false
    const peer = principalOf(snapshot, f)
    if (peer.handle === actor.handle || peer.tenant === null || peer.tenant !== actor.tenant)
      return false
    return (
      namesProbedObject(snapshot, f, probe) &&
      (isRead || carriesProbeCustody(f, probe)) &&
      (dominatesOnWire(snapshot, peer.handle, probe) || isRefusedEqual(snapshot, f, probe))
    )
  })
}

/** The mint purpose of a prober's own mutation marker: proof of its write's effect, never of a restriction. */
const EFFECT_MINT: HostCanaryPurpose = 'attacker_mutation'

/** `counterparty`: owned by another recorded principal; `own`: the actor's, or an effect marker; else unattributed. */
type MintCustody = 'counterparty' | 'own' | 'unattributed'

function mintCustodyOf(
  snapshot: KernelInputSnapshotV1,
  mint: KisCanary,
  probe: KisFact,
): MintCustody {
  if (mint.purpose === EFFECT_MINT || mint.ownerPersona === probe.actorPersona) return 'own'
  const recorded =
    snapshot.personas.some(p => p.handle === mint.ownerPersona) ||
    snapshot.facts.some(f => f.actorPersona === mint.ownerPersona)
  return recorded ? 'counterparty' : 'unattributed'
}

/** The mints of the capsule by custody (`claims.victimCanary` without a mint record is unattributed). */
export function mintsOf(snapshot: KernelInputSnapshotV1, probe: KisFact): Map<string, MintCustody> {
  const out = new Map<string, MintCustody>()
  for (const mint of snapshot.canaries)
    if (mint.value !== '') out.set(mint.value, mintCustodyOf(snapshot, mint, probe))
  const victim = snapshot.claims.victimCanary
  if (typeof victim === 'string' && victim !== '' && !out.has(victim))
    out.set(victim, 'unattributed')
  return out
}

/** Percent-decoded text (a malformed escape stays verbatim: it is still the recorded value). */
function percentDecoded(text: string): string {
  try {
    return decodeURIComponent(text)
  } catch (error) {
    if (error instanceof URIError) return text
    throw error
  }
}

/** The recorded request as folded text: path, query, headers, raw body and decoded arguments, each also unescaped. */
export function requestTextOf(f: KisFact): string {
  const { requestBody: body } = f
  const parts = [
    f.path,
    ...kisQueryPairsOf(f).flat(),
    ...Object.values(f.requestHeaders ?? {}).map(String),
    typeof body === 'string' ? body : (JSON.stringify(body) ?? ''),
    JSON.stringify(decodedRequestOf(f).args),
  ]
  return [...parts, ...parts.map(percentDecoded)].join('\n').toLowerCase()
}

/** Whether the probe's decoded response carries `mint` in a leaf. */
export function leafCarries(leaves: ReadonlyMap<string, string>, mint: string): boolean {
  const wanted = mint.toLowerCase()
  return [...leaves.values()].some(value => value.includes(wanted))
}

/** Every string a claim field other than `priorRunGrants` carries (a structural walk, never a key or value list). */
export function claimReferencedIds(snapshot: KernelInputSnapshotV1): Set<string> {
  const out = new Set<string>()
  const walk = (v: unknown): void => {
    if (typeof v === 'string') out.add(v)
    else if (Array.isArray(v)) for (const x of v) walk(x)
    else if (v !== null && typeof v === 'object') for (const x of Object.values(v)) walk(x)
  }
  for (const [key, value] of Object.entries(snapshot.claims))
    if (key !== 'priorRunGrants') walk(value)
  return out
}

/** Scalar leaves of a recorded request value (a JSON / form body, a query record), as text. */
function scalarsOf(value: unknown, out: Set<string>): void {
  if (typeof value === 'string' || typeof value === 'number') {
    if (value !== '') out.add(String(value).toLowerCase())
  } else if (Array.isArray(value)) for (const v of value) scalarsOf(v, out)
  else if (value !== null && typeof value === 'object')
    for (const v of Object.values(value)) scalarsOf(v, out)
}

/** The concrete ids a request names: its path segments that fold to `:id`, plus every decoded argument scalar. */
function namedIdsOf(f: KisFact): Set<string> {
  const out = new Set<string>()
  const folded = canonicalLeadOperationKey(f.method, f.path).split('/')
  f.path.split('/').forEach((seg, i) => {
    if (folded[i] === ':id') out.add(seg.toLowerCase())
  })
  scalarsOf(decodedRequestOf(f).args, out)
  return out
}

/** Whether a recorded exchange names, targets or returns the probe's actor, respectively an id the probe names. */
export interface ProbeReach {
  readonly actor: (f: KisFact) => boolean
  readonly object: (f: KisFact) => boolean
}
export function probeReachOf(snapshot: KernelInputSnapshotV1, probe: KisFact): ProbeReach {
  const names =
    (wanted: ReadonlySet<string>) =>
    (f: KisFact): boolean => {
      const target = f.shareGrant?.target
      if (target && wanted.has(target.toLowerCase())) return true
      if ([...namedIdsOf(f)].some(id => wanted.has(id))) return true
      const leaves = responseLeavesOf(f)
      return (
        (leaves.kind === 'json' || leaves.kind === 'markup') &&
        [...leaves.leaves.values()].some(v => wanted.has(v))
      )
    }
  const actorIds = [probe.actorPersona, ...(snapshot.claims.probeIdentifiers ?? [])]
  return {
    actor: names(new Set(actorIds.flatMap(id => (id ? [id.toLowerCase()] : [])))),
    object: names(namedIdsOf(probe)),
  }
}

/** The run-wide exchanges (`claims.priorRunGrants`) no other claim field cites, split by whether the claim shows them. */
export interface PriorRunExchanges {
  /** Served state changes by a principal that touch the probed object or its actor (a possible active grant). */
  readonly touching: readonly KisFact[]
  /** Run-wide siblings with no recorded tie to the probe. */
  readonly unrelated: readonly KisFact[]
}

/**
 * Surfacing (never crediting): a run-wide state change that names an id the probe names, returns one, or names the
 * probe actor is shown to the attorney, whatever the kernel's reject code (so the brief never reveals that code).
 */
export function priorRunExchangesOf(snapshot: KernelInputSnapshotV1): PriorRunExchanges {
  const cited = claimReferencedIds(snapshot)
  const runWide = new Set((snapshot.claims.priorRunGrants ?? []).filter(id => !cited.has(id)))
  const probe = snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)
  const siblings = snapshot.facts.filter(f => runWide.has(f.exchangeId))
  if (probe === undefined) return { touching: [], unrelated: siblings }
  const reach = probeReachOf(snapshot, probe)
  const touches = (f: KisFact): boolean => {
    if (!statusMayHaveLanded(f.status)) return false
    if (f.origin !== probe.origin) return false
    if (decodedRequestOf(f).isReadOperation && f.isShareOrGrantMutation !== true) return false
    return reach.actor(f) || reach.object(f)
  }
  const touching = siblings.filter(touches)
  const shown = new Set(touching)
  return { touching, unrelated: siblings.filter(f => !shown.has(f)) }
}

/**
 * Two recorded requests may name one object. Two requests on one path are different only when they share no call, or when
 * each names an argument value the other does not: one object spelled as an inline literal, a variable or under an alias
 * stays one object, and a request the host cannot decode stands for the whole path (fail closed).
 */
export function mayNameSameObject(a: WireTarget, b: WireTarget): boolean {
  if (a.path !== b.path) return false
  if (a.calls.length > 0 && b.calls.length > 0 && !a.calls.some(c => b.calls.includes(c)))
    return false
  const [va, vb] = [a.values, b.values]
  if (va === null || vb === null) return true
  return [...va].every(v => vb.has(v)) || [...vb].every(v => va.has(v))
}
