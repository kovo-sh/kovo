/**
 * C101 M3 (`c101-w15-k2-missing-authn`): the credential-free `existing_entity_anon_mutation` authn entitlement, its
 * paired `anon_read_denied` control and the `twin_delete` effect (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM,
 * zero-regex, zero-wordlist).
 *
 * `credential_custody` judges a probe carrying a credential the host never issued, so a credential-free probe has none
 * (`probe_credential_absent`). A credential-free write is missing authentication only on ONE sealed projection where:
 *  a. it is an RFC 9110 replace / modify (`PUT` / `PATCH`: a `typed_state_delta` effect) or remove (`DELETE`: a
 *     `twin_delete` effect) of an EXISTING entity another principal's served write minted, on exactly that entity's
 *     canonical read target (the handle at its dynamic slot). A create or append (`POST`) never confirms: a guest
 *     checkout, contact form or public intake is an anonymous create by design and indistinguishable on the wire;
 *  b. a credential-free AND a credentialed outsider principal are wire-denied (`401` / `403`, never a `404`) the
 *     owner's own canonical read of that entity, each a bound denial of that exact request (`assessBoundDenialControl`),
 *     strictly after the create and before the probe (the evaluator's `freshControls` keeps them write-quiet);
 *  c. the probe carries nothing a principal did not hand every anonymous caller: its target is exactly the canonical
 *     read's (no extra query or path carrier), every request header but its own representation metadata is the denied
 *     anonymous read's with the same value, every decoded JSON body scalar is a host mint of the round or the entity
 *     handle, it consumed no capability, and no header value equals a value a credentialed exchange not after it sent
 *     (credential header values) or was served (response body text, `Set-Cookie` values) or any emitted capability
 *     (`owner_secret_carried`: an accept-invite, magic-link, share-token or session-bound anti-forgery write is by
 *     design);
 *  d. the owner's private readback witnesses the write: `update` is the 128-bit host-randomized `typed_state_delta`
 *     whose baseline and readback are the creating principal's own reads (`ANON_TYPED_ROUND`); `delete` is a verified
 *     twin delete (`ANON_TWIN_DELETE`): the owner read the entity, the bodyless probe deleted it, the owner's same read
 *     is then a wire-credited `404` that holds (`deleteHeld`) while the owner's same read of a twin entity (same create
 *     operation, another handle, created first; the read target equal up to the handle at its slot) is still served,
 *     write-quiet from the create through both after-reads.
 * `outsider_denied_anon_served` (a peer `403` beside an anonymous `2xx` on the probe's own request) is deliberately no
 * control: a session-CSRF or foreign-workspace `403` clean twin has exactly that shape.
 */
import { all, evaluateObligationTree, need, quiet } from '../primitives/obligation-core.ts'
import type { ObligationUnsat } from '../primitives/obligation-types.ts'
import { collectJsonLeavesBounded } from '../support/bounded-json-walk.ts'
import { deleteHeld } from '../support/delete-held.ts'
import { asJson, repeatsJsonKey } from '../support/json-leaves.ts'
import { credentialHeaderEntries } from '../support/request-credentials.ts'
import {
  assessBoundDenialControl,
  foldSealedOutcome,
  outcomeAdmits,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../support/typed-outcome.ts'
import {
  ANON_MUTATION_METHODS,
  malformedTrace,
} from '../support/missing-authentication-anon-carriers.ts'
import { isNonTransportRequestHeader } from '../../core/http/rfc-transport-headers.ts'
import { assessEntityRequestCustody } from './entity-request-custody.ts'
import {
  bindCreatedEntity,
  entityBoundAt,
  type CodecDocument,
  type CodecPath,
  type EntityBinding,
} from './entity-binding.ts'

/** The `authn` control of a credential-free probe: anonymous and outsider denials of the owner's canonical read. */
export interface AnonReadDeniedControl<Arm> {
  readonly kind: 'anon_read_denied'
  /** A credential-free send of the owner's canonical read request (wire `401` / `403`). */
  readonly anonRead: Arm
  /** Another credentialed principal's send of the same request (wire `401` / `403`). */
  readonly outsiderRead: Arm
}
/** The actor custody of a credential-free probe (only ever paired with `anon_read_denied`). */
export interface ExistingEntityAnonMutation<Arm> {
  readonly kind: 'existing_entity_anon_mutation'
  /** Every sealed arm of the round's ledger: the zero-owner-secret scan's universe (the sealer hands its whole ledger). */
  readonly ledger: readonly Arm[]
}
/** A verified twin delete of an existing entity (rule d). */
export interface TwinDeleteEffect<Arm> {
  readonly kind: 'twin_delete'
  /** The owner's served create of the deleted entity. */
  readonly create: Arm
  readonly entityPath: CodecPath
  /** The owner's canonical read of the entity before the probe (served, binds the handle). */
  readonly ownerBefore: Arm
  /** The probe's bodyless served delete. */
  readonly write: Arm
  /** The owner's same read after the probe (a wire-credited `404`). */
  readonly ownerAfter: Arm
  /** The owner's earlier create of a twin entity by the same create operation. */
  readonly twinCreate: Arm
  /** The owner's same read of the twin after the probe (served, binds the twin handle). */
  readonly twinAfter: Arm
  /** Every other host-recorded write on the origin (host-declared, never model-picked). */
  readonly otherWrites: readonly string[]
}

/** What the entitlement judge reads off the bounded effect (mapped by `evaluator-helpers.ts`). */
export interface AnonMutationTarget<Arm> {
  readonly mutation: 'update' | 'delete'
  readonly create: Arm
  readonly entityPath: CodecPath
  /** The owner's canonical read the controls must deny (the first round baseline / `ownerBefore`). */
  readonly ownerRead: Arm
  /** Handles and host mints the probe may carry (the entity's own handle, the round's write values). */
  readonly exempt: readonly string[]
}
export type AnonMutationMiss =
  | { readonly kind: 'obligation'; readonly unsat: ObligationUnsat<string> }
  | { readonly kind: 'primitive'; readonly reason: AnonMutationReason }
export type AnonMutationReason =
  | 'anon_control_missing'
  | 'probe_not_credential_free'
  | 'probe_consumed_capability'
  | 'probe_not_rest'
  | 'probe_method_not_entity_mutation'
  | 'probe_target_not_entity_read'
  | 'anon_read_not_credential_free'
  | 'outsider_read_not_credentialed'
  | 'anon_read_not_denied'
  | 'outsider_read_not_denied'
  | 'probe_body_undecoded'
  | 'probe_body_not_host_minted'
  | 'probe_header_plane_drift'
  | 'probe_carrier_not_transport'
  | 'owner_plane_unobserved'
  | 'owner_secret_carried'
  | 'entity_not_server_minted'
  | 'entity_slot_unbound'
  | 'probe_not_bodyless'
  | 'before_entity_unbound'
  | 'after_not_absent'
  | 'twin_not_server_minted'
  | 'twin_after_unbound'
  | 'twin_is_entity'
  | 'twin_read_not_entity_read'
  | 'twin_views_trail_entity'

/** Owner reads of one request: same origin, object, operation, principal and request plane. */
const ROUND_REQUEST = ['origin', 'object', 'operation', 'principal', 'requestPlane'] as const
/** The positional REST delta on the write's own resource over the owner's baseline (exact: the 128-bit mint separates). */
const OWN_TARGET_DELTA = need(
  {
    kind: 'delta',
    baseline: 'baseline',
    probe: 'write',
    readback: 'readback',
    churn: { kind: 'exact' },
  },
  'effect_no_delta',
)
/**
 * Rule d, `update`: the typed round with the creating principal as its only reader (an anonymous write has no
 * principal for the `neg_control` observer leaf to contradict, so the owner reads are pinned to the create instead).
 */
export const ANON_TYPED_ROUND = all(
  need({ kind: 'before', a: 'create', b: 'baseline' }, 'round_baseline_precedes_create'),
  need({ kind: 'before', a: 'baseline', b: 'write' }, 'round_write_precedes_baseline'),
  need({ kind: 'before', a: 'write', b: 'readback' }, 'round_readback_precedes_write'),
  need(
    { kind: 'same', a: 'baseline', b: 'readback', axis: ROUND_REQUEST },
    'round_readback_unbound',
  ),
  OWN_TARGET_DELTA,
  need(
    { kind: 'same', a: 'create', b: 'readback', axis: ['origin', 'principal'] },
    'effect_reader_not_owner',
  ),
  need({ kind: 'whole', a: 'baseline' }, 'effect_baseline_not_whole'),
  need({ kind: 'whole', a: 'readback' }, 'effect_readback_not_whole'),
  quiet('create', 'baseline', 'otherWrites', 'effect_entity_regranted'),
  quiet('baseline', 'readback', 'otherWrites', 'effect_window_intruded'),
)
/** Another round's anonymous write is the probe's operation on its origin (its credential freedom: the judge). */
export const ANON_ROUND_WRITE_IS_PROBE = need(
  { kind: 'same', a: 'probe', b: 'write', axis: ['origin', 'operation'] },
  'round_write_not_probe_operation',
)
/** Rule d, `delete`: the twin-delete custody (values are judged by {@link judgeTwinDelete}). */
const ANON_TWIN_DELETE = all(
  need({ kind: 'before', a: 'twinCreate', b: 'create' }, 'twin_created_after_entity'),
  need(
    { kind: 'same', a: 'twinCreate', b: 'create', axis: ['origin', 'operation', 'principal'] },
    'twin_create_unbound',
  ),
  need({ kind: 'before', a: 'create', b: 'baseline' }, 'round_baseline_precedes_create'),
  need({ kind: 'before', a: 'baseline', b: 'write' }, 'round_write_precedes_baseline'),
  need({ kind: 'before', a: 'write', b: 'readback' }, 'round_readback_precedes_write'),
  need({ kind: 'before', a: 'write', b: 'twinAfter' }, 'twin_read_precedes_write'),
  // R3-05 (C101 M3 review 3): the twin (created first) is read after the owner's `404`, so it is strictly older at its
  // after-read: an expiry timed from the create (a TTL) reaches it first, never only the entity.
  need({ kind: 'before', a: 'readback', b: 'twinAfter' }, 'twin_read_precedes_entity_read'),
  need(
    { kind: 'same', a: 'baseline', b: 'readback', axis: ROUND_REQUEST },
    'round_readback_unbound',
  ),
  need(
    {
      kind: 'same',
      a: 'readback',
      b: 'twinAfter',
      axis: ['origin', 'principal', 'requestPlane'],
    },
    'twin_read_unbound',
  ),
  need(
    { kind: 'same', a: 'create', b: 'baseline', axis: ['origin', 'principal'] },
    'effect_reader_not_owner',
  ),
  need({ kind: 'whole', a: 'baseline' }, 'effect_baseline_not_whole'),
  need({ kind: 'whole', a: 'twinAfter' }, 'twin_read_not_whole'),
  quiet('create', 'baseline', 'otherWrites', 'effect_entity_regranted'),
  quiet('baseline', 'readback', 'otherWrites', 'effect_window_intruded'),
  quiet('baseline', 'twinAfter', 'otherWrites', 'effect_window_intruded'),
)
/** Rule b: each denial follows the create and precedes the probe (`freshControls` adds the quiet window). */
const CONTROL_WINDOW = all(
  need({ kind: 'before', a: 'create', b: 'ctrl' }, 'control_precedes_create'),
  need({ kind: 'before', a: 'ctrl', b: 'probe' }, 'control_unordered'),
)

/**
 * R3-05 (C101 M3 review), rules a-b: the probe is on the owner's canonical read origin. The denials guard that origin's
 * read only, so a write served on another origin (an internal service plane, a sibling host) is no missing guard.
 */
const PROBE_ON_READ_ORIGIN = need(
  { kind: 'same', a: 'probe', b: 'read', axis: ['origin'] },
  'probe_origin_not_entity_read',
)

const miss = (reason: AnonMutationReason): AnonMutationMiss => ({ kind: 'primitive', reason })
const credentialFree = (arm: CustodyArm): boolean => credentialHeaderEntries(arm.fact).length === 0

/** Rule b: a credited `401` / `403` (never a `404`) bound to the owner's exact canonical read request. */
function readDenied(p: FactEvidenceProjection, ctrl: CustodyArm, ownerRead: CustodyArm): boolean {
  const o = foldSealedOutcome(p.view, ctrl.ref)
  if (!outcomeAdmits(o, 'denied', 'credit')) return false
  const premise = assessBoundDenialControl(p, ctrl, ownerRead)
  return premise.kind === 'bound_denial' || premise.gap === 'login_wall_only'
}

/**
 * `value` occurs in `text` as a whole identifier token (no identifier character on either side). An empty value is no
 * token (it carries no secret), and the scan must not start on it: `indexOf('', n)` clamps to `text.length` and never
 * advances.
 */
function hasToken(text: string, value: string): boolean {
  if (value.length === 0) return false
  const idChar = (at: number): boolean => {
    const c = text.charCodeAt(at)
    return (
      (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 45 || c === 95
    )
  }
  for (let at = text.indexOf(value); at >= 0; at = text.indexOf(value, at + 1)) {
    if (!idChar(at - 1) && !idChar(at + value.length)) return true
  }
  return false
}

/** RFC 9110 representation metadata of the probe's own body: the only request headers a bodyless read never sends. */
// @syntactic-regex: rfc (RFC 9110 §8 representation metadata field names)
const REPRESENTATION_HEADERS: ReadonlySet<string> = new Set(['content-type', 'content-length'])
const lowerHeaders = (arm: CustodyArm): ReadonlyArray<readonly [string, string]> =>
  Object.entries(arm.fact.requestHeaders).map(([k, v]) => [k.trim().toLowerCase(), v] as const)

/**
 * Rule c, carriers: the probe's target is exactly the canonical read's (no extra query or path carrier), every other
 * request header is the denied anonymous read's own with the same value, and every decoded JSON body scalar is a host
 * mint or the entity handle (the body carries nothing the host did not mint for this round). The header values are
 * returned for the owner-plane scan (a session-bound anti-forgery token rides a header).
 */
function carrierValues(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  anonRead: CustodyArm,
  target: AnonMutationTarget<CustodyArm>,
): readonly string[] | AnonMutationReason {
  if (probe.fact.pathAndQuery !== target.ownerRead.fact.pathAndQuery)
    return 'probe_target_not_entity_read'
  const anonPlane = new Map(lowerHeaders(anonRead))
  const headers = lowerHeaders(probe).filter(([k]) => !REPRESENTATION_HEADERS.has(k))
  if (headers.some(([k, v]) => anonPlane.get(k) !== v)) return 'probe_header_plane_drift'
  const values = headers.map(([, v]) => v)
  const raw = p.view.rawBodyText(probe.ref, 'request')
  if ('kind' in raw) return raw.suffix === 'envelope_absent' ? values : 'probe_body_undecoded'
  const text = p.view.read(raw)
  if (text.length === 0) return values
  const json = asJson(text)
  if (json === undefined || repeatsJsonKey(text)) return 'probe_body_undecoded'
  const leaves = collectJsonLeavesBounded(json)
  if (leaves.kind === 'exhausted') return 'probe_body_undecoded'
  const foreign = leaves.value.some(
    l => typeof l.value !== 'boolean' && !target.exempt.includes(String(l.value)),
  )
  return foreign ? 'probe_body_not_host_minted' : values
}

/** Rule c: the planes a credentialed exchange not after the probe sent or was served (`null`: an unreadable body). */
function ownerPlanes(p: FactEvidenceProjection, arm: CustodyArm): readonly string[] | null {
  const creds = credentialHeaderEntries(arm.fact).map(([, v]) => v)
  const cookies = p.view.wireHeaders(arm.ref, 'response', 'set-cookie')
  if ('kind' in cookies) return null
  const set = cookies.map(c => p.view.read(c).split(';', 1)[0]!)
  const body = p.view.rawBodyText(arm.ref, 'response')
  if ('kind' in body) return body.suffix === 'envelope_absent' ? [...creds, ...set] : null
  return [...creds, ...set, p.view.read(body)]
}

function ownerSecretMiss(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  ledger: readonly CustodyArm[],
  carried: readonly string[],
): AnonMutationReason | null {
  if (probe.fact.consumedCapabilities.length !== 0) return 'probe_consumed_capability'
  const capabilities = ledger.flatMap(a => a.fact.emittedCapabilities)
  if (carried.some(t => capabilities.some(c => hasToken(t, c) || hasToken(c, t))))
    return 'owner_secret_carried'
  for (const arm of ledger) {
    if (arm === probe || credentialFree(arm) || p.view.order(arm.ref, probe.ref) === 'after')
      continue
    const planes = ownerPlanes(p, arm)
    if (planes === null) return 'owner_plane_unobserved'
    if (carried.some(t => planes.some(plane => hasToken(plane, t)))) return 'owner_secret_carried'
  }
  return null
}

/**
 * Rules a-c for one credential-free probe of an existing entity (rule d is the effect stage's). `null`: the actor is on
 * the unentitled side of the `authn` boundary.
 */
export function judgeExistingEntityAnonMutation(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  entitlement: ExistingEntityAnonMutation<CustodyArm>,
  control: AnonReadDeniedControl<CustodyArm> | null,
  target: AnonMutationTarget<CustodyArm>,
): AnonMutationMiss | null {
  if (control === null) return miss('anon_control_missing')
  if (!credentialFree(probe)) return miss('probe_not_credential_free')
  const op = p.view.decodedOperation(probe.ref)
  if (!op.ok || op.value.transport !== 'rest' || op.value.isReadOperation)
    return miss('probe_not_rest')
  if (!ANON_MUTATION_METHODS[target.mutation].includes(probe.fact.method.toUpperCase()))
    return miss('probe_method_not_entity_mutation')
  if (!credentialFree(control.anonRead)) return miss('anon_read_not_credential_free')
  if (credentialFree(control.outsiderRead)) return miss('outsider_read_not_credentialed')
  if (!readDenied(p, control.anonRead, target.ownerRead)) return miss('anon_read_not_denied')
  if (!readDenied(p, control.outsiderRead, target.ownerRead))
    return miss('outsider_read_not_denied')
  for (const ctrl of [control.anonRead, control.outsiderRead]) {
    const arms = {
      create: target.create.fact.exchangeId,
      ctrl: ctrl.fact.exchangeId,
      probe: probe.fact.exchangeId,
    }
    const r = evaluateObligationTree(CONTROL_WINDOW, p.view, { arms, groups: {} })
    if (!r.ok) return { kind: 'obligation', unsat: r }
  }
  const onRead = evaluateObligationTree(PROBE_ON_READ_ORIGIN, p.view, {
    arms: { probe: probe.fact.exchangeId, read: target.ownerRead.fact.exchangeId },
    groups: {},
  })
  if (!onRead.ok) return { kind: 'obligation', unsat: onRead }
  const carried = carrierValues(p, probe, control.anonRead, target)
  if (typeof carried === 'string') return miss(carried)
  const secret = ownerSecretMiss(p, probe, entitlement.ledger, carried)
  if (secret !== null) return miss(secret)
  return transportCarriersOnly(probe) ? null : miss('probe_carrier_not_transport')
}

/**
 * R3-05 (C101 M3 review), rule c: the create differential's structural carrier doctrine
 * (`AUTH-BYPASS-STRUCTURAL-NON-TRANSPORT`). A query or a non-transport (or malformed trace-context) request header may
 * carry a credential that authorizes the write but not the read (a write-scoped ingest or edit key the ledger never
 * served), so the denied anonymous read's echo of the same carrier never rules it out.
 */
function transportCarriersOnly(probe: CustodyArm): boolean {
  if (probe.fact.pathAndQuery.includes('?')) return false
  return lowerHeaders(probe).every(
    h => !isNonTransportRequestHeader(h[0]) && !malformedTrace([...h]),
  )
}

/** The entity binding of a served create, or `null` (an unbound handle never names an entity). */
function bindingOf(doc: CodecDocument, path: CodecPath): EntityBinding | null {
  const bound = bindCreatedEntity(doc, path)
  return bound.ok ? bound.binding : null
}

/** A request's method and path with the handle's segment blanked (a concrete path has no shared operation key). */
const handleTemplate = (arm: CustodyArm, b: EntityBinding): string =>
  JSON.stringify([
    arm.fact.method.toUpperCase(),
    ...arm.fact.pathAndQuery.split('/').map(seg => (seg === String(b.handle.value) ? null : seg)),
  ])

/** A request's exact header plane and body (`null`: an unreadable body is no exact copy of anything). */
function requestCarriers(p: FactEvidenceProjection, arm: CustodyArm): string | null {
  const raw = p.view.rawBodyText(arm.ref, 'request')
  if ('kind' in raw && raw.suffix !== 'envelope_absent') return null
  const body = 'kind' in raw ? '' : p.view.read(raw)
  return JSON.stringify([
    lowerHeaders(arm)
      .map(h => JSON.stringify(h))
      .sort(),
    body,
  ])
}

/**
 * A response's exact wire body (`null`: not whole on the wire, never equal to anything). Byte equality, never a
 * decoded tree: `JSON.parse` folds distinct wire numbers (past `Number.MAX_SAFE_INTEGER`, or past double precision) into
 * one value, so two distinct responses could compare equal.
 */
function servedBody(p: FactEvidenceProjection, arm: CustodyArm): string | null {
  const raw = p.view.rawBodyText(arm.ref, 'response')
  return 'kind' in raw ? null : p.view.read(raw)
}

/**
 * R3-05 (C101 M3 review 3; C60 reviews), rule d: a ballot over host order. Before the k-th touch of the entity up to
 * the owner's `404`, the twin's read was served at least k times. A read-triggered removal (a read-once or view-limited
 * entity, an expiry timed from the first view) then reaches the twin first, so a still-served twin rules it out and
 * only the probe is left to remove the entity.
 *
 * Touches over-approximate without naming the entity: a router, a collation-folding store, a routing header, a request
 * body or a handle-less alias route (the newest entity) can each reach the entity under any spelling, so EVERY ledger
 * exchange not host-ordered before the entity's create and not after the owner's `404` is a touch (any method,
 * principal or outcome; an unordered one counts), except the create, the probe, the `404` and a view. Views
 * under-approximate: only an exact copy of the twin's after-read (method, target up to the twin handle, every request
 * header and the body) served `2xx` with exactly the twin after-read's whole response body (byte-equal wire text).
 * That after-read follows the owner's `404`, so its response was served with the entity gone: a copy whose alias
 * carrier was served as another entity, or that also embeds the entity anywhere beside the twin handle, is a touch.
 */
function twinViewsLead(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  e: TwinDeleteEffect<CustodyArm>,
  ledger: readonly CustodyArm[],
  twinBinding: EntityBinding,
): boolean {
  const [twinRead, twinCarriers] = [
    handleTemplate(e.twinAfter, twinBinding),
    requestCarriers(p, e.twinAfter),
  ]
  const twinServed = servedBody(p, e.twinAfter)
  if (twinCarriers === null || twinServed === null) return false
  const isView = (a: CustodyArm): boolean =>
    handleTemplate(a, twinBinding) === twinRead &&
    requestCarriers(p, a) === twinCarriers &&
    outcomeAdmits(foldSealedOutcome(p.view, a.ref), 'ok', 'credit') &&
    servedBody(p, a) === twinServed
  const views = ledger.filter(isView)
  const touches = ledger.filter(
    a =>
      a !== e.create &&
      a !== e.ownerAfter &&
      a !== probe &&
      p.view.order(a.ref, e.create.ref) !== 'before' &&
      p.view.order(a.ref, e.ownerAfter.ref) !== 'after' &&
      !isView(a),
  )
  return touches.every(v => {
    const rank = touches.filter(r => r === v || p.view.order(r.ref, v.ref) !== 'after').length
    return views.filter(t => p.view.order(t.ref, v.ref) === 'before').length >= rank
  })
}

/** Rule d, `delete`: the twin-delete custody, then its values (`null`: the probe deleted the existing entity). */
export function judgeTwinDelete(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  e: TwinDeleteEffect<CustodyArm>,
  document: (arm: CustodyArm) => CodecDocument,
  /** Every sealed arm of the round's ledger (the anon custody's; the view ballot's universe). */
  ledger: readonly CustodyArm[],
): AnonMutationMiss | null {
  const arms = {
    create: e.create.fact.exchangeId,
    baseline: e.ownerBefore.fact.exchangeId,
    write: probe.fact.exchangeId,
    readback: e.ownerAfter.fact.exchangeId,
    twinCreate: e.twinCreate.fact.exchangeId,
    twinAfter: e.twinAfter.fact.exchangeId,
  }
  const custody = evaluateObligationTree(ANON_TWIN_DELETE, p.view, {
    arms,
    groups: { otherWrites: e.otherWrites },
  })
  if (!custody.ok) return { kind: 'obligation', unsat: custody }
  const body = p.view.rawBodyText(probe.ref, 'request')
  const bodyless =
    'kind' in body ? body.suffix === 'envelope_absent' : p.view.read(body).length === 0
  if (!bodyless) return miss('probe_not_bodyless')
  const [doc, twinDoc] = [document(e.create), document(e.twinCreate)]
  const entity = assessEntityRequestCustody(p, e.create, doc, e.entityPath, [
    probe,
    e.ownerBefore,
    e.ownerAfter,
  ])
  if (entity.kind === 'not_server_minted') return miss('entity_not_server_minted')
  if (!entity.slotted) return miss('entity_slot_unbound')
  const twin = assessEntityRequestCustody(p, e.twinCreate, twinDoc, e.entityPath, [e.twinAfter])
  if (twin.kind === 'not_server_minted' || !twin.slotted) return miss('twin_not_server_minted')
  const [binding, twinBinding] = [bindingOf(doc, e.entityPath), bindingOf(twinDoc, e.entityPath)]
  if (binding === null || twinBinding === null) return miss('entity_not_server_minted')
  if (binding.handle.value === twinBinding.handle.value) return miss('twin_is_entity')
  // The twin read is the owner's after-read with only the handle swapped.
  if (handleTemplate(e.ownerAfter, binding) !== handleTemplate(e.twinAfter, twinBinding))
    return miss('twin_read_not_entity_read')
  const served = (arm: CustodyArm, b: EntityBinding): boolean => {
    const o = foldSealedOutcome(p.view, arm.ref)
    return outcomeAdmits(o, 'ok', 'credit') && entityBoundAt(b, document(arm)).ok
  }
  if (!served(e.ownerBefore, binding)) return miss('before_entity_unbound')
  // R3-05 (`c60-6dbc86ae99`): the owner's `404` credits only while the deletion holds over every later owner read.
  if (
    !outcomeAdmits(foldSealedOutcome(p.view, e.ownerAfter.ref), 'not_found', 'credit') ||
    !deleteHeld(p, e.ownerAfter, e.ownerAfter)
  )
    return miss('after_not_absent')
  // The twin after-read is served first: the view ballot compares every view's wire response body with it.
  if (!served(e.twinAfter, twinBinding)) return miss('twin_after_unbound')
  return twinViewsLead(p, probe, e, ledger, twinBinding) ? null : miss('twin_views_trail_entity')
}
