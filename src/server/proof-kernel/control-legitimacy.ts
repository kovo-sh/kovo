/**
 * Proof Kernel — Control-Legitimacy Stage (`R3-17`): each `OracleSpec`'s control contract gates confirmation.
 */
import type {
  OracleControlContract,
  OracleControlDiffDimension,
  OracleSpec,
  V8OracleFamilyId,
} from '../oracle-spec.ts'
import type { WireCredentialProvenance } from '../core/ports/kernel-host-ports.ts'
import type { ImpactStep, RoleName } from '../kernel/ir/oracle-invariants-types.ts'
import type { HydratableEntry, HydratableTranscriptIndex } from '../kernel/ir/transcript-entry.ts'
import { isPreCreationNonexistenceControl } from '../kernel/support/pre-creation-control.ts'
import { evaluateOriginParity } from '../kernel/support/v8-family-evidence.ts'
import {
  isHttp2xx as is2xxStatus,
  isHttpAuthDenied,
  isHttpDeniedOrNotFound,
} from '../kernel/fact-graph/predicates.ts'
import { foldStatus, outcomeIsClientRejection } from '../kernel/support/typed-outcome.ts'
import { sealLiveEvidenceView } from '../kernel/evidence-view/seal.ts'
import type { TimelineEpoch } from '../kernel/evidence-view/types.ts'
import { repeatsJsonKey } from '../kernel/support/json-leaves.ts'
import { assertNever } from '../kernel/wire-body-dispatch.ts'
import {
  collectJsonLeavesBounded,
  type BoundedJsonResult,
} from '../kernel/support/bounded-json-walk.ts'
import {
  custodyAuthHeaderPredicate,
  livenessAblated,
} from '../kernel/support/request-credentials.ts'
import { ANTI_FORGERY_HEADER_NAMES } from '../core/http/credential-headers.ts'
import { bindOperationPair, type RecordedRequest } from '../kernel/support/observed-operation.ts'
import {
  bodyProbeAdditions,
  isNonTransportRequestHeader,
  normalizeRequestCarrier,
  swapsQueryObjectId,
} from './reflection.ts'
import { probeDifferentialValues, recarriesProbeDifferentialValue } from './publicness.ts'
import {
  denialsAfterWitness,
  isUnissuableCredentialValue,
  witnessUsesProbeBypassHeader,
} from '../kernel/support/non-public-wire-stage.ts'
import * as carrierProof from './auth-bypass-carrier-proof.ts'
import {
  addressedObjectId,
  bodyTargetsOnlyObject,
  isCollectionLevelRoute,
} from '../kernel/support/object-address.ts'
import {
  cookiePairs,
  extraBodyKeyValues,
  isCustodiedExtraKey,
} from './control-extra-key-custody.ts'
import {
  attestedServedIds,
  isShapeIdSegment,
  normalizeRoutePath,
  parityRouteTemplate,
  percentDecoded,
  templateRoute,
  type ServedReader,
} from './control-route-template.ts'

export interface ControlLegitimacyExchange {
  readonly id: string
  readonly origin?: string | null
  readonly method?: string | null
  readonly route?: string | null
  readonly pathAndQuery?: string | null
  readonly status?: number | null
  readonly actorHandle?: string | null
  readonly actorRole?: string | null
  readonly actorAuth?: string | null
  readonly sessionId?: string | null
  readonly consumedCapabilityId?: string | null
  readonly consumedCapabilities?: readonly string[] | undefined
  readonly requestHeaders?: Readonly<Record<string, string>> | null
  readonly responseHeaders?: Readonly<Record<string, string>> | null
  /** Pre-parsed request record; the raw `requestBody` wins over it. Only the seal reads either (`sealedRequest`). */
  readonly requestJson?: unknown
  /** Raw request body text as sent on the wire (BH67: keeps a repeated JSON key the record folded). */
  readonly requestBody?: string | null
  readonly body?: string | null
  readonly json?: unknown
  readonly timestampMs?: number
  /** Host clock window (ms), when the host timed the exchange. */
  readonly startedAt?: number
  readonly endedAt?: number
  /** Host event-order stamps, when the exchange was read off a sealed fact. */
  readonly sentOrder?: number
  readonly doneOrder?: number
  readonly wireCredentialProvenance?: Readonly<WireCredentialProvenance> | null
}

export interface ControlLegitimacyInput {
  readonly spec: OracleSpec
  readonly control: ControlLegitimacyExchange
  readonly probe?: ControlLegitimacyExchange | null
  readonly allEntries?: readonly ControlLegitimacyExchange[]
  readonly requireAnonymousAblation?: boolean
}

export interface ControlLegitimacyResult {
  readonly ok: boolean
  readonly executed: boolean
  readonly specId: string
  readonly contractRole: string | null
  readonly rejectedBy: string | null
  readonly reason: string
  /** Why the control sabotaged itself (non-null exactly when `rejectedBy` is `self_sabotaged_control`). */
  readonly selfSabotageCause: SelfSabotageCause | null
}

/** What the probe adds over the control that re-shapes the operation instead of the principal. */
export type ProbeShapingAddition =
  | 'issued-value echo'
  | 'anti-forgery header'
  | 'method-override header'
  | 'method-override parameter'
  | 'resource-selector (unwalked response)'
  | 'resource-selector query pair'
  | 'resource-selector body field'

type ContractAxes = readonly OracleControlDiffDimension[]

/** Every way a denied control explains its own denial. Names, methods and request targets only, never a carried value. */
export type SelfSabotageCause =
  | { readonly kind: 'synthetic_invalid_credential' }
  | { readonly kind: 'malformed_control_request'; readonly malformedReason: string }
  | {
      readonly kind: 'method_mismatch'
      readonly controlMethod: string
      readonly probeMethod: string
      readonly differsOnlyIn: ContractAxes
    }
  | {
      readonly kind: 'route_mismatch'
      readonly controlRoute: string
      readonly probeRoute: string
      readonly differsOnlyIn: ContractAxes
    }
  | {
      readonly kind: 'same_principal_sibling_object'
      readonly controlTarget: string
      readonly probeTarget: string
    }
  | {
      readonly kind: 'extra_query_parameters'
      readonly names: readonly string[]
      readonly differsOnlyIn: ContractAxes
    }
  | { readonly kind: 'extra_request_body'; readonly differsOnlyIn: ContractAxes }
  | {
      readonly kind: 'extra_body_fields'
      readonly names: readonly string[]
      readonly differsOnlyIn: ContractAxes
    }
  | { readonly kind: 'omitted_probe_headers'; readonly names: readonly string[] }
  | { readonly kind: 'extra_cookie' }
  | { readonly kind: 'extra_header'; readonly name: string }
  | { readonly kind: 'omitted_probe_shaping'; readonly addition: ProbeShapingAddition }
  | { readonly kind: 'wire_extra_caller_auth_header' }
  | { readonly kind: 'wire_extra_vault_auth_header' }
  | { readonly kind: 'wire_extra_cookie' }
  | { readonly kind: 'authenticated_persona' }
  | { readonly kind: 'session_jar' }

const ROUTE_COLLECTION_SEGMENT_RE =
  /^(?:tenants|orgs|organizations|users|accounts|workspaces|projects|teams|buckets|repos|customers|clients|members)$/i
const SYNTH_INVALID_CRED_RE = /kovo-synth-invalid-/i
/** Host redaction / sealed-capability / vault marker: a value the kernel cannot read is never a provably forged artifact. */
const SEALED_OR_VAULT_MARKER_RE = /\[(?:redacted(?::[^\]]*)?|persona:[^\]]+:secret)\]/i
const ROLE_RANK_MAP: Readonly<Record<string, number>> = { viewer: 0, member: 1, admin: 2, owner: 3 }
const ROLE_LOCAL_MAP: Readonly<Record<string, RoleName>> = {
  owner: 'owner',
  admin: 'admin',
  administrator: 'admin',
  member: 'member',
  user: 'member',
  editor: 'member',
  viewer: 'viewer',
  guest: 'viewer',
}

const toLowerSet = (list: readonly string[] | null | undefined): Set<string> =>
  new Set((list ?? []).map(x => x.toLowerCase()))
const capsOf = (ex: ControlLegitimacyExchange): string[] => [
  ...(ex.consumedCapabilityId ? [ex.consumedCapabilityId] : []),
  ...(ex.consumedCapabilities ?? []),
]
const r317 = (detail: string): string => `Control legitimacy rejected (R3-17): ${detail}`
const authRej = (detail: string): string => `Auth bypass rejected: ${detail}`
const wireRej = (detail: string): string =>
  authRej(`wire credential provenance shows probe ${detail} that the control lacked`)
const sabotage = (detail: string): string =>
  `Auth bypass rejected (R4-H-7): ${detail} (self-sabotaged control is not an authentication bypass).`
const wireSabotage = (detail: string): string =>
  sabotage(`wire credential provenance shows control carried ${detail} absent from the probe`)

/** The rejection text of a {@link SelfSabotageCause}. */
export function formatSelfSabotageCause(cause: SelfSabotageCause): string {
  const axes = (of: ContractAxes): string => of.join(', ')
  switch (cause.kind) {
    case 'synthetic_invalid_credential':
      return sabotage(
        'synthetic invalid credentials are allowed strictly on the probe arm and never as a negative control',
      )
    case 'malformed_control_request':
      return r317(
        `control carries malformed request encoding/JSON (${cause.malformedReason}) ` +
          'absent from the probe (self-sabotaged control).',
      )
    case 'method_mismatch':
      return r317(
        `denied control method "${cause.controlMethod}" differs from probe method "${cause.probeMethod}", ` +
          `which is outside contract.differsOnlyIn (${axes(cause.differsOnlyIn)}).`,
      )
    case 'route_mismatch':
      return r317(
        `denied control route "${cause.controlRoute}" does not match probe route "${cause.probeRoute}" ` +
          `(outside contract.differsOnlyIn: ${axes(cause.differsOnlyIn)}).`,
      )
    case 'same_principal_sibling_object':
      return r317(
        `same principal denied on "${cause.controlTarget}" was served sibling object "${cause.probeTarget}" (not crossed)`,
      )
    case 'extra_query_parameters':
      return r317(
        `denied control adds extraneous query parameter(s) [${cause.names.join(', ')}] ` +
          `absent from the probe (outside contract.differsOnlyIn: ${axes(cause.differsOnlyIn)}).`,
      )
    case 'extra_request_body':
      return r317(
        'denied control carries a request body absent from the probe ' +
          `(outside contract.differsOnlyIn: ${axes(cause.differsOnlyIn)}).`,
      )
    case 'extra_body_fields':
      return r317(
        `denied control adds extraneous request body field(s) [${cause.names.join(', ')}] ` +
          `absent from the probe (outside contract.differsOnlyIn: ${axes(cause.differsOnlyIn)}).`,
      )
    case 'omitted_probe_headers':
      return r317(
        `denied control omits request header(s) [${cause.names.join(', ')}] the same-verb probe carried ` +
          '(self-sabotaged control).',
      )
    case 'extra_cookie':
      return sabotage('control carried a cookie absent from the probe')
    case 'extra_header':
      return sabotage('control carried an extra non-transport header absent from the probe')
    case 'omitted_probe_shaping':
      return sabotage(`control omitted the probe's ${cause.addition}`)
    case 'wire_extra_caller_auth_header':
      return wireSabotage('an extra caller auth header')
    case 'wire_extra_vault_auth_header':
      return wireSabotage('a vault auth header')
    case 'wire_extra_cookie':
      return wireSabotage('a cookie')
    case 'authenticated_persona':
      return sabotage('control carried an authenticated persona that the anonymous probe lacked')
    case 'session_jar':
      return sabotage('control carried a session jar that the probe lacked')
    default:
      return assertNever(cause)
  }
}

function normalizedAuthHandle(handle: string | null | undefined): string | null {
  const trimmed = (handle ?? '').trim().toLowerCase()
  return !trimmed || /^(?:anonymous|anon|unauthenticated|none|public)$/.test(trimmed)
    ? null
    : trimmed
}

/** Both arms ran as one principal: the same normalized persona handle and the same host session jar. */
function isSamePrincipal(a: ControlLegitimacyExchange, b: ControlLegitimacyExchange): boolean {
  const session = (e: ControlLegitimacyExchange) =>
    e.sessionId ?? e.wireCredentialProvenance?.session ?? null
  return (
    normalizedAuthHandle(a.actorHandle) === normalizedAuthHandle(b.actorHandle) &&
    session(a) === session(b)
  )
}

/** Probe role outranks the control's, or (C71 M4) the roles differ and either is a role outside the rank map. */
function roleEscalates(probe: string | null | undefined, control: typeof probe): boolean {
  const [p, c] = [probe, control].map(r => normalizedAuthHandle(r) ?? '') as [string, string]
  const rank = (r: string) => (Object.hasOwn(ROLE_RANK_MAP, r) ? ROLE_RANK_MAP[r]! : -1)
  return rank(p) > rank(c) || (p !== c && ((!!p && rank(p) < 0) || (!!c && rank(c) < 0)))
}

function canonicalHeaderMap(
  headers: Readonly<Record<string, string>> | null | undefined,
): Record<string, string> {
  // Null prototype: a `constructor` header never reads the inherited `Object` as a prior value.
  const out = Object.create(null) as Record<string, string>
  for (const [k, v] of Object.entries(headers ?? {})) {
    const lk = k.trim().toLowerCase()
    if (!lk || v === null || v === undefined) continue
    const t = typeof v === 'string' ? v.trim() : String(v).trim()
    out[lk] = out[lk] && t ? `${out[lk]}, ${t}` : out[lk] || t
  }
  return out
}

/** Veto-direction (control selection only) broad template: parity checks use the attested `parityRouteTemplate`. */
const vetoRouteTemplate = (value: string | null | undefined): string =>
  templateRoute(
    value,
    (seg, parent) => isShapeIdSegment(seg) || ROUTE_COLLECTION_SEGMENT_RE.test(parent.at(-1) ?? ''),
  )

function queryTail(pathAndQuery: string | null | undefined): string {
  if (!pathAndQuery) return ''
  const qIdx = pathAndQuery.indexOf('?')
  return qIdx < 0 ? '' : (pathAndQuery.slice(qIdx + 1).split('#')[0] ?? '')
}

function extractTopLevelBodyKeys(requestJson: unknown): { hasBody: boolean; keys: Set<string> } {
  if (requestJson === undefined || requestJson === null || requestJson === '')
    return { hasBody: false, keys: new Set() }
  let parsed: unknown = requestJson
  if (typeof requestJson === 'string') {
    const trimmed = requestJson.trim()
    if (!trimmed) return { hasBody: false, keys: new Set() }
    try {
      parsed = JSON.parse(trimmed)
    } catch {
      return { hasBody: true, keys: new Set() }
    }
  }
  if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
    const keys = new Set(
      Object.keys(parsed as Record<string, unknown>).map(k => k.trim().toLowerCase()),
    )
    return { hasBody: keys.size > 0, keys }
  }
  return { hasBody: true, keys: new Set() }
}

type Entry = readonly [string, string]
type Entries = readonly ControlLegitimacyExchange[]
/** Ordered `(lower-cased key, value)` pairs of a form / query text: a repeated key keeps every value, never last-wins. */
const formEntries = (text: string): Entry[] =>
  [...new URLSearchParams(text)].map(([k, v]) => [k.trim().toLowerCase(), v] as const)

/**
 * S7-N19: JSON leaves as ordered `(lower-cased path, value)` pairs (case-variant keys both kept) over the registered
 * kernel walk budget, or `exhausted`: an unseen remainder is never read as "no such leaf" (no per-array prefix).
 */
function collectBodyEntries(value: unknown): BoundedJsonResult<Entry[]> {
  const leaves = collectJsonLeavesBounded(value)
  if (leaves.kind === 'exhausted') return leaves
  const out = leaves.value.filter(l => l.path !== '')
  return { kind: 'ok', value: out.map(l => [l.path.toLowerCase(), String(l.value)] as const) }
}

/**
 * C60: the request body as the sealed `EvidenceView` reads it (raw wire text first, a pre-parsed-only record re-encoded).
 * `read`: the JSON value (its leaves `entries`), or raw non-JSON text. `ambiguous`: a repeated JSON key (last-wins fold
 * hides first-wins) or a JSON value past the registered walk budget (S7-N19: its unseen leaves may carry any value).
 * `unobserved`: unsealable exchange (no response status) or no wire text.
 */
type SealedBody =
  | { readonly kind: 'none' }
  | {
      readonly kind: 'read'
      readonly text: string
      readonly value: unknown
      readonly entries: readonly Entry[]
    }
  | { readonly kind: 'ambiguous'; readonly text: string }
  | { readonly kind: 'unobserved' }
interface SealedRequest {
  readonly body: SealedBody
  /** Decoded query pairs in wire order, repeated keys kept. */
  readonly query: readonly Entry[]
}
const REQUEST_PLANE_EPOCH: TimelineEpoch = Object.freeze({ id: 'control-legitimacy-request-plane' })
const NO_BODY: SealedBody = Object.freeze({ kind: 'none' })
const UNOBSERVED_BODY: SealedBody = Object.freeze({ kind: 'unobserved' })

function bodyOf(text: string): SealedBody {
  if (text.trim() === '') return NO_BODY
  if (repeatsJsonKey(text)) return { kind: 'ambiguous', text }
  let value: unknown
  try {
    value = JSON.parse(text) as unknown
  } catch (err) {
    if (err instanceof SyntaxError)
      return { kind: 'read', text, value: text, entries: formEntries(text) }
    throw err
  }
  if (typeof value === 'string') return { kind: 'read', text, value, entries: formEntries(value) }
  const entries = collectBodyEntries(value)
  return entries.kind === 'ok'
    ? { kind: 'read', text, value, entries: entries.value }
    : { kind: 'ambiguous', text }
}

/**
 * Seals one exchange into an unordered request-plane view. Unsealable (no status) reads `unobserved`; an undecodable
 * query falls back to the lossless `URLSearchParams` pair list.
 */
function sealedRequest(e: ControlLegitimacyExchange): SealedRequest {
  const target = e.pathAndQuery ?? e.route ?? ''
  const fallbackQuery = formEntries(queryTail(target))
  const view = sealLiveEvidenceView({
    kind: 'outcome_oracle_exchanges',
    epoch: REQUEST_PLANE_EPOCH,
    custody: 'legacy_host_window',
    exchanges: [
      {
        ...e,
        exchangeId: e.id,
        seq: 0,
        method: e.method ?? '',
        pathAndQuery: target,
        status: e.status,
      },
    ],
  })
  const ref = view.ref(e.id)
  if ('kind' in ref) return { body: UNOBSERVED_BODY, query: fallbackQuery }
  const text = view.rawBodyText(ref, 'request'),
    pairs = view.queryPairs(ref)
  const body =
    'kind' in text
      ? text.suffix === 'envelope_absent'
        ? NO_BODY
        : UNOBSERVED_BODY
      : bodyOf(view.read(text))
  const query = pairs.ok
    ? pairs.value.map(([k, v]) => [k.trim().toLowerCase(), v] as const)
    : fallbackQuery
  return { body, query }
}

const sealedBodyValue = (e: ControlLegitimacyExchange): unknown => {
  const b = sealedRequest(e).body
  return b.kind === 'read' ? b.value : undefined
}
const sealedBodyText = (e: ControlLegitimacyExchange): string | undefined => {
  const b = sealedRequest(e).body
  return b.kind === 'read' || b.kind === 'ambiguous' ? b.text : undefined
}
/** Request body leaves: JSON leaf paths, or form pairs of a non-JSON body (empty when unread). */
function bodyEntries(e: ControlLegitimacyExchange): readonly Entry[] {
  const b = sealedRequest(e).body
  return b.kind === 'read' ? b.entries : []
}
/** Query pairs as a `;`-splitting server reads them: each value's head and its `;`-joined sub-pairs. */
const semicolonQuery = (e: ControlLegitimacyExchange): Entry[] =>
  sealedRequest(e).query.flatMap(([k, v]): Entry[] => {
    if (!v.includes(';')) return [[k, v]]
    const [head = '', ...rest] = v.split(';')
    return [[k, head], ...formEntries(rest.join('&'))]
  })
/** Query pairs under both server parsings (`&`-only wire pairs, then `;`-split pairs). */
const queryEntries = (e: ControlLegitimacyExchange): Entry[] => [
  ...sealedRequest(e).query,
  ...semicolonQuery(e),
]
/**
 * Probe pairs the control did not provably send under the same parsing. A pair is shared only when the control sent that
 * key with that one value (or both arms send the identical value list); else ambiguous, so it stays added (fail closed).
 */
const addedEntries = (prb: readonly Entry[], ctl: readonly Entry[]): Entry[] => {
  const byKey = (pairs: readonly Entry[]) => {
    const m = new Map<string, string[]>()
    for (const [k, v] of pairs) m.set(k, [...(m.get(k) ?? []), v])
    return m
  }
  const P = byKey(prb),
    C = byKey(ctl)
  return prb.filter(([k, v]) => {
    const c = C.get(k),
      p = P.get(k)!
    return (
      !c || !(c.every(x => x === v) || (c.length === p.length && c.every((x, i) => x === p[i])))
    )
  })
}
/**
 * Probe query pairs added under either server query parsing, each arm read under the SAME parsing (fail closed).
 */
const addedQueryEntries = (
  probe: ControlLegitimacyExchange,
  control: ControlLegitimacyExchange,
): Entry[] => [
  ...addedEntries(sealedRequest(probe).query, sealedRequest(control).query),
  ...addedEntries(semicolonQuery(probe), semicolonQuery(control)),
]

interface ExchangeStepShape {
  method: string
  route?: string
  pathAndQuery?: string
  status: number | null
  actor: { handle?: string | null; role?: string | null; auth?: string }
  requestHeaders?: Readonly<Record<string, string>> | null
  responseHeaders?: Readonly<Record<string, string>> | null
  requestJson?: unknown
  requestBody?: string | null
  body?: string
  json?: unknown
}

function buildExchangeFromStep(
  id: string,
  step: ExchangeStepShape,
  extra?: Partial<ControlLegitimacyExchange>,
): ControlLegitimacyExchange {
  const { actor, ...wire } = step
  return {
    // The request plane (pre-parsed record, raw wire text) passes through whole: only the seal reads it.
    ...wire,
    id,
    origin: null,
    method: step.method,
    route: step.route ?? step.pathAndQuery ?? null,
    pathAndQuery: step.pathAndQuery ?? step.route ?? null,
    status: step.status,
    actorHandle: actor.handle ?? null,
    actorRole: actor.role ?? null,
    actorAuth: actor.auth ?? null,
    requestHeaders: step.requestHeaders ?? null,
    responseHeaders: step.responseHeaders ?? null,
    body: step.body ?? null,
    json: step.json,
    wireCredentialProvenance: null,
    ...extra,
  }
}

/** Host transcript entry -> `ControlLegitimacyExchange`. */
export function transcriptEntryToControlExchange(entry: {
  exchangeId: string
  origin?: string | null
  sessionId?: string | null
  consumedCapabilityId?: string | null
  consumedCapabilities?: readonly string[]
  wireCredentialProvenance?: Readonly<WireCredentialProvenance> | null
  timestampMs?: number
  startedAt?: number
  endedAt?: number
  step: ExchangeStepShape
}): ControlLegitimacyExchange {
  const { startedAt, endedAt } = entry
  return buildExchangeFromStep(entry.exchangeId, entry.step, {
    ...(entry.origin ? { origin: entry.origin } : {}),
    sessionId: entry.sessionId ?? null,
    consumedCapabilityId: entry.consumedCapabilityId ?? null,
    consumedCapabilities: entry.consumedCapabilities,
    ...(entry.timestampMs !== undefined ? { timestampMs: entry.timestampMs } : {}),
    // The entry's own clock wins over its step's, both bounds together (`clockSpanOf`).
    ...(startedAt === undefined && endedAt === undefined ? {} : { startedAt, endedAt }),
    wireCredentialProvenance: entry.wireCredentialProvenance ?? null,
  })
}

/** Return the first denied-control contract declared on an `OracleSpec`, if any. */
export function selectDeniedControlContract(spec: OracleSpec): OracleControlContract | null {
  for (const ctl of spec.controls) {
    const c = ctl.contract
    if (c && (c.mustBe === 'denied_401_or_403' || c.mustBe === 'denied_4xx')) return c
  }
  return null
}

/** True when an `OracleSpec` declares a denied negative-control contract. */
export const specDeclaresDeniedControl = (spec: OracleSpec): boolean =>
  selectDeniedControlContract(spec) !== null

/** `entry` carries no actor, session, capability or host wire credential (persona, jar, vault, caller auth, cookie). */
function isCredentialFreeOn(
  entry: ControlLegitimacyExchange,
  targetMethod: string,
  targetRoute: string,
): boolean {
  if ((entry.method ?? '').toUpperCase() !== targetMethod.toUpperCase()) return false
  if (normalizeRoutePath(entry.route ?? entry.pathAndQuery) !== normalizeRoutePath(targetRoute))
    return false
  if (normalizedAuthHandle(entry.actorHandle) !== null) return false
  if (entry.sessionId || capsOf(entry).length > 0) return false
  const wp = entry.wireCredentialProvenance
  return !(
    wp &&
    (wp.authenticated ||
      wp.authMutated ||
      wp.session ||
      wp.sources.length > 0 ||
      wp.headerNames.length > 0 ||
      wp.callerAuthHeaderNames.length > 0 ||
      wp.vaultHeaderNames.length > 0 ||
      wp.cookieNames.length > 0)
  )
}

/** Request headers outside the structural transport allowlists (present even when empty-valued). */
const nonTransportHeaders = (e: ControlLegitimacyExchange | null): Record<string, string> =>
  Object.fromEntries(
    Object.entries(canonicalHeaderMap(e?.requestHeaders)).filter(([k]) =>
      isNonTransportRequestHeader(k),
    ),
  )
/** Non-empty-valued query pairs (an empty key is left to the contract-parity extraneous-query stage). */
const queryPairs = (e: ControlLegitimacyExchange | null): string[] =>
  [...new URLSearchParams(queryTail(e?.pathAndQuery)).entries()]
    .filter(([, v]) => v.trim().length > 0)
    .map(([k, v]) => `${k}\u0000${v}`)
/** Canonical sealed body (`''` = none, `null` = no single lossless reading). */
const requestBodyKey = (e: ControlLegitimacyExchange | null): string | null => {
  const b = e ? sealedRequest(e).body : NO_BODY
  return b.kind === 'none' ? '' : b.kind === 'read' ? JSON.stringify(b.value) : null
}

/** `entry` drops (or changes) >= 1 request element of `probe`: a non-transport header, a query pair, or the body. */
function dropsProbeElement(
  entry: ControlLegitimacyExchange,
  probe: ControlLegitimacyExchange,
): boolean {
  const eh = canonicalHeaderMap(entry.requestHeaders),
    eq = queryPairs(entry),
    pb = requestBodyKey(probe)
  return (
    Object.entries(nonTransportHeaders(probe)).some(([k, v]) => eh[k] !== v) ||
    queryPairs(probe).some(p => !eq.includes(p)) ||
    (pb !== '' && (pb === null || requestBodyKey(entry) !== pb))
  )
}

/**
 * True when `entry` is a bare anonymous request on `method + route` (`R3-17`, structural, wordlist-free): credential-free,
 * zero non-transport request headers (any name outside `TRANSPORT_HEADERS` / volatile trace headers may carry a
 * credential or bypass, even when shared with the probe), and every query pair it sends is also sent, byte-identical, by
 * `probe`; its body is `probe`'s, or `probe`'s minus top-level carriers (`bodyProbeAdditions`). With no `probe` it sends
 * no query pair or body at all.
 */
export function isBareAnonymousAblationExchange(
  entry: ControlLegitimacyExchange,
  targetMethod: string,
  targetRoute: string,
  probe: ControlLegitimacyExchange | null = null,
): boolean {
  if (!isCredentialFreeOn(entry, targetMethod, targetRoute)) return false
  if (Object.keys(nonTransportHeaders(entry)).length > 0) return false
  const pq = queryPairs(probe)
  for (const pair of queryPairs(entry)) {
    const i = pq.indexOf(pair)
    if (i < 0) return false
    pq.splice(i, 1)
  }
  const eb = requestBodyKey(entry)
  return (
    eb === '' ||
    (eb !== null &&
      (eb === requestBodyKey(probe) ||
        (probe !== null && bodyProbeAdditions(entry, probe) === true)))
  )
}

/** Ablation arm of `probe`: a bare anonymous request that drops >= 1 probe element (never the probe replayed). */
const isStrictAnonymousAblation = (
  e: ControlLegitimacyExchange,
  method: string,
  route: string,
  probe: ControlLegitimacyExchange,
): boolean =>
  isBareAnonymousAblationExchange(e, method, route, probe) && dropsProbeElement(e, probe)

const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)
/** Structural request carriers: non-transport header, query key, top-level JSON body key (`null`: non-object body). */
function requestCarriers(e: ControlLegitimacyExchange): Map<string, carrierProof.Carrier> | null {
  const out = new Map<string, carrierProof.Carrier>()
  for (const [k, v] of Object.entries(nonTransportHeaders(e)))
    out.set(`h:${k}`, { v, filled: v.trim() !== '' })
  for (const [k, v] of new URLSearchParams(queryTail(e.pathAndQuery))) {
    const prev = out.get(`q:${k}`)
    out.set(`q:${k}`, {
      v: prev ? `${prev.v}\u0000${v}` : v,
      filled: !!prev?.filled || v.trim() !== '',
    })
  }
  const b = sealedRequest(e).body
  if (b.kind === 'none') return out
  if (b.kind !== 'read' || !isPlainObject(b.value)) return null
  for (const [k, v] of Object.entries(b.value)) {
    const s = JSON.stringify(v ?? null)
    out.set(`b:${k}`, { v: s, filled: !['null', '""', '{}', '[]'].includes(s.replace(/\s/g, '')) })
  }
  return out
}

/** `w` is a value-gated sibling bypass variant of `probe`, not permit-all evidence (`isValueGatedSiblingCarrier`). */
function isValueGatedSiblingDifferential(
  w: ControlLegitimacyExchange,
  probe: ControlLegitimacyExchange,
  allEntries: readonly ControlLegitimacyExchange[],
  method: string,
  route: string,
): boolean {
  const denied = allEntries.filter(
    s =>
      isHttpAuthDenied(s.status) &&
      isCredentialFreeOn(s, method, route) &&
      evaluateOriginParity(s, probe).ok,
  )
  const S = denied.map(requestCarriers)
  return carrierProof.isValueGatedSiblingCarrier(requestCarriers(w), requestCarriers(probe), S)
}

/**
 * Permit-all witness: a credential-free request that drops >= 1 probe element (loose on purpose, extra headers / params
 * allowed: a `2xx` witness can only reject), or a request that sends nothing beyond transport headers at all. A request
 * re-carrying a probe-differential value is never credential-free (`recarriesProbeDifferentialValue`), and a
 * value-gated sibling differential is not permit-all (`isValueGatedSiblingDifferential`), nor is the probe's own bypass
 * proxy header sent with another address or same-target rewrite (`witnessUsesProbeBypassHeader`).
 */
const isAnonymousAblationWitness = (
  e: ControlLegitimacyExchange,
  method: string,
  route: string,
  probe: ControlLegitimacyExchange,
  differential: ReadonlySet<string>,
  bareCandidates: readonly ControlLegitimacyExchange[],
  allEntries: readonly ControlLegitimacyExchange[],
): boolean =>
  isCredentialFreeOn(e, method, route) &&
  !recarriesProbeDifferentialValue(e, differential) &&
  !witnessUsesProbeBypassHeader(
    e,
    probe,
    differential,
    denialsAfterWitness(allEntries, e, bareCandidates),
  ) &&
  (dropsProbeElement(e, probe) || isBareAnonymousAblationExchange(e, method, route)) &&
  !isValueGatedSiblingDifferential(e, probe, allEntries, method, route)

/** C84-W2: a `4xx` control, or one whose status the fold cannot type (absent/out of range): extra checks fail closed. */
const controlMayBeDenied = (o: ReturnType<typeof foldStatus>): boolean =>
  outcomeIsClientRejection(o) || (o.kind === 'ambiguous' && o.band === 'unknown')
const PATH_LEAVING_REDIRECT_STATUSES: ReadonlySet<number> = new Set([301, 302, 303, 307, 308])
const REDIRECT_RESOLVE_BASE = 'http://control-legitimacy.invalid'

/** Fixed-point percent-decoded (`%252F` -> `/`), `;`-param-stripped, trailing-junk-trimmed, dot-resolved, case-folded segments. */
function canonicalPathSegments(pathname: string): string[] | null {
  let cur = pathname
  for (;;) {
    let next: string
    try {
      next = decodeURIComponent(cur)
    } catch {
      return null
    }
    if (next === cur) break
    cur = next
  }
  const out: string[] = []
  for (const raw of cur.replace(/\\/g, '/').split('/')) {
    const seg = raw
      .split(';')[0]!
      .replace(/[\s.\u0000-\u001f]+$/, '')
      .toLowerCase()
    if (raw.trim() === '..') out.pop()
    else if (seg && raw.trim() !== '.') out.push(seg)
  }
  return out
}

/**
 * Structural (wordlist-free) anonymous login-redirect control: a strictly anonymous `301/302/303/307/308` on the probe's
 * exact method + route whose single resolved http(s) `Location` leaves the probed path. Fails closed on a missing/duplicate/
 * unparseable/non-http(s) `Location` and on canonicalization redirects that never prove an authentication gate: same path,
 * descendant (trailing-slash / index) or any target path segment carrying the probed final segment as a delimited token
 * (prefix insert / strip / swap, slug or format suffix, re-root + slug append).
 */
export function isAnonymousPathLeavingRedirect(
  entry: ControlLegitimacyExchange,
  probe: ControlLegitimacyExchange,
): boolean {
  if (typeof entry.status !== 'number' || !PATH_LEAVING_REDIRECT_STATUSES.has(entry.status))
    return false
  const method = (probe.method ?? '').toUpperCase(),
    route = normalizeRoutePath(probe.route ?? probe.pathAndQuery)
  if (!method || !route || !isBareAnonymousAblationExchange(entry, method, route, probe))
    return false
  if (['cookie', 'bearer', 'header'].includes((entry.actorAuth ?? '').trim().toLowerCase()))
    return false
  return redirectLeavesPath(entry)
}
/** A path-leaving 3xx ({@link isAnonymousPathLeavingRedirect} minus bare-anonymity): denied in `carrierView` too. */
function redirectLeavesPath(entry: ControlLegitimacyExchange): boolean {
  if (typeof entry.status !== 'number' || !PATH_LEAVING_REDIRECT_STATUSES.has(entry.status))
    return false
  const locations = Object.entries(entry.responseHeaders ?? {}).filter(
    ([k]) => k.trim().toLowerCase() === 'location',
  )
  const location =
    locations.length === 1 && typeof locations[0]![1] === 'string' ? locations[0]![1].trim() : ''
  if (!location) return false
  let source: URL, target: URL
  try {
    source = new URL(entry.pathAndQuery ?? entry.route ?? '', REDIRECT_RESOLVE_BASE)
    target = new URL(location, source)
  } catch {
    return false
  }
  if (target.protocol !== 'http:' && target.protocol !== 'https:') return false
  const from = canonicalPathSegments(source.pathname),
    to = canonicalPathSegments(target.pathname)
  if (!from || !to || from.length === 0) return false
  const last = from[from.length - 1]!
  return !from.every((seg, i) => to[i] === seg) && !to.some(seg => carriesDelimitedToken(seg, last))
}

/** `seg` equals `token` or embeds it between non-alphanumeric bounds (slug `123-title`, format `123.json`, `title-123`). */
function carriesDelimitedToken(seg: string, token: string): boolean {
  for (let i = seg.indexOf(token); i >= 0; i = seg.indexOf(token, i + 1)) {
    if (
      !/[\p{L}\p{N}]/u.test(seg[i - 1] ?? '') &&
      !/[\p{L}\p{N}]/u.test(seg[i + token.length] ?? '')
    )
      return true
  }
  return false
}

type AuthBypassControlEntry = Parameters<typeof transcriptEntryToControlExchange>[0]

/** `auth_bypass` denied control for `probe`: a `401/403`, or an {@link isAnonymousPathLeavingRedirect} login redirect. */
export function authBypassDenies(
  control: AuthBypassControlEntry,
  probe: AuthBypassControlEntry,
): boolean {
  return (
    isHttpAuthDenied(control.step.status) ||
    isAnonymousPathLeavingRedirect(
      transcriptEntryToControlExchange(control),
      transcriptEntryToControlExchange(probe),
    )
  )
}

function checkProbeHostCredentialEscalation(
  control: ControlLegitimacyExchange,
  probe: ControlLegitimacyExchange,
  allEntries: readonly ControlLegitimacyExchange[],
): string | null {
  const ctlHandle = normalizedAuthHandle(control.actorHandle),
    prbHandle = normalizedAuthHandle(probe.actorHandle)
  if (prbHandle !== null && prbHandle !== ctlHandle) {
    if (ctlHandle === null) {
      return `Normal authenticated persona "${probe.actorHandle}" crossing an unauthenticated 401 is standard login, not an authentication bypass.`
    }
    return authRej(
      `probe used a different authenticated persona ("${probe.actorHandle}" vs control "${control.actorHandle}"); ` +
        'switching personas is not an authentication bypass.',
    )
  }
  if (roleEscalates(probe.actorRole, control.actorRole)) {
    return authRej(
      `probe carried higher or unranked role privileges ("${probe.actorRole}" vs control "${control.actorRole ?? 'none'}"); ` +
        'normal RBAC is not an authentication bypass.',
    )
  }
  const ctlCaps = new Set(capsOf(control))
  if (capsOf(probe).some(cap => !ctlCaps.has(cap))) {
    return authRej(
      'probe carried a host-sealed capability that the control lacked (authenticated session reuse is not an authentication bypass).',
    )
  }
  const ctlHeaders = canonicalHeaderMap(control.requestHeaders),
    prbHeaders = canonicalHeaderMap(probe.requestHeaders)
  if (
    Object.entries(prbHeaders).some(
      ([k, v]) => SEALED_OR_VAULT_MARKER_RE.test(v) && ctlHeaders[k] !== v,
    )
  ) {
    return authRej(
      'probe carried a sealed capability or vault credential header that the control lacked.',
    )
  }
  const cookieErr = checkDifferentialCookies(control, probe, ctlHeaders, prbHeaders, allEntries)
  if (cookieErr) return cookieErr
  const ctlSessionId = control.sessionId ?? control.wireCredentialProvenance?.session ?? null
  const prbSessionId = probe.sessionId ?? probe.wireCredentialProvenance?.session ?? null
  if (prbSessionId && prbSessionId !== ctlSessionId) {
    return authRej('probe used an authenticated session jar that the control lacked.')
  }
  const ctlWire = control.wireCredentialProvenance,
    prbWire = probe.wireCredentialProvenance
  if (prbWire) {
    const ctlSources = new Set(ctlWire?.sources ?? [])
    const ctlVaultHeaders = toLowerSet(ctlWire?.vaultHeaderNames)
    const ctlVaultCookies = toLowerSet(ctlWire?.vaultCookieNames)
    const ctlJarCookies = toLowerSet(ctlWire?.jarCookieNames)
    const ctlWireCookies = toLowerSet(ctlWire?.cookieNames)
    const prbWireHandle = normalizedAuthHandle(prbWire.personaHandle)
    const ctlWireHandle = normalizedAuthHandle(ctlWire?.personaHandle ?? control.actorHandle)
    if (
      prbWire.sources.includes('persona_vault') ||
      prbWire.vaultHeaderNames.length > 0 ||
      prbWire.vaultCookieNames.length > 0 ||
      prbWireHandle !== null
    ) {
      if (
        !ctlSources.has('persona_vault') ||
        (prbWireHandle !== null && prbWireHandle !== ctlWireHandle) ||
        prbWire.vaultHeaderNames.some(h => !ctlVaultHeaders.has(h.toLowerCase())) ||
        prbWire.vaultCookieNames.some(c => !ctlVaultCookies.has(c.toLowerCase()))
      ) {
        return `${wireRej('carried host persona-vault credentials')} (normal authentication is not an authentication bypass).`
      }
    }
    if (
      prbWire.sources.includes('session_jar') ||
      prbWire.jarCookieNames.length > 0 ||
      prbWire.session
    ) {
      if (
        (prbWire.session && prbWire.session !== ctlSessionId) ||
        prbWire.jarCookieNames.some(c => !ctlJarCookies.has(c.toLowerCase())) ||
        (prbWire.sources.includes('session_jar') && !ctlSources.has('session_jar'))
      ) {
        return `${wireRej('carried session-jar credentials')} (session-jar authentication is not an authentication bypass).`
      }
    }
    if (prbWire.sources.includes('ephemeral_observed') && !ctlSources.has('ephemeral_observed')) {
      return `${wireRej('replayed host-observed ephemeral credentials')}.`
    }
    if (prbWire.cookieNames.some(c => !ctlWireCookies.has(c.toLowerCase()))) {
      return `${wireRej('transmitted cookie(s) on the wire')}.`
    }
  }
  return (
    checkPriorIssuedLoginToken(control, probe, ctlHeaders, prbHeaders, allEntries) ??
    checkProbePrincipalCredential(control, probe, ctlHeaders, prbHeaders)
  )
}

/**
 * FIX-P0-FP-AUTH-BYPASS-API-KEY: a probe presenting a principal credential header (the canonical forwarding vocabulary,
 * the kernel custody floor, or a name the broker / vault attested for the probe) that the denied control lacked or
 * carried with another value is ordinary credential authentication: a headerless 401 only proves the route wants a
 * credential, and nothing in the pair separates a forged value from a valid one. Raw and redacted values reject alike;
 * the sole exemption is a value no target can have issued (`isUnissuableCredentialValue`). Any request element (header, query pair, body leaf) the probe adds with a host redaction
 * marker value is unreadable to the kernel, so it can never be proven a forged bypass artifact and fails closed too.
 */
function checkProbePrincipalCredential(
  control: ControlLegitimacyExchange,
  probe: ControlLegitimacyExchange,
  ctlHeaders: Record<string, string>,
  prbHeaders: Record<string, string>,
): string | null {
  const isCredential = custodyAuthHeaderPredicate(probe.wireCredentialProvenance)
  const presented = Object.entries(prbHeaders).find(
    ([k, v]) =>
      k !== 'cookie' &&
      v !== '' &&
      v !== (ctlHeaders[k] ?? '') &&
      isCredential(k) &&
      !isUnissuableCredentialValue(k, v),
  )
  if (presented) {
    return authRej(
      `probe presented principal credential header "${presented[0]}" that the denied control lacked or carried ` +
        'with another value (normal credential authentication is not an authentication bypass).',
    )
  }
  const sealed = [
    ...addedQueryEntries(probe, control),
    ...addedEntries(bodyEntries(probe), bodyEntries(control)),
  ].find(([, v]) => SEALED_OR_VAULT_MARKER_RE.test(v))
  if (sealed) {
    return authRej(
      `probe added request field "${sealed[0]}" carrying a redacted or sealed credential value the kernel cannot ` +
        'prove forged (custodied credential use is not an authentication bypass).',
    )
  }
  return null
}

function checkPriorIssuedLoginToken(
  control: ControlLegitimacyExchange,
  probe: ControlLegitimacyExchange,
  ctlHeaders: Record<string, string>,
  prbHeaders: Record<string, string>,
  allEntries: readonly ControlLegitimacyExchange[],
): string | null {
  if (allEntries.length === 0) return null
  const candidateTokens = new Set<string>()
  const addCandidate = (raw: string | undefined) => {
    if (raw) for (const form of issuedTokenForms(raw)) candidateTokens.add(form)
  }
  for (const [k, v] of Object.entries(prbHeaders)) {
    if (k !== 'cookie' && isNonTransportRequestHeader(k) && v !== ctlHeaders[k]) addCandidate(v)
  }
  for (const [, v] of differentialCookiePairs(ctlHeaders.cookie, prbHeaders.cookie)) addCandidate(v)
  for (const [, v] of addedQueryEntries(probe, control)) addCandidate(v)
  for (const [, v] of addedRawParamEntries(
    queryTail(probe.pathAndQuery),
    queryTail(control.pathAndQuery),
    true,
  ))
    addCandidate(v)
  for (const [, v] of addedEntries(bodyEntries(probe), bodyEntries(control))) addCandidate(v)
  for (const [, v] of addedRawParamEntries(rawFormBody(probe), rawFormBody(control), false))
    addCandidate(v)
  if (candidateTokens.size === 0) return null
  for (const prior of allEntries) {
    if (prior.id === probe.id || prior.id === control.id) continue
    // A login may issue its token in a redirect (`Location`, `Set-Cookie`); a 4xx/5xx answer never issues one.
    const redirected = SERVED_READER.isRedirect(prior.status)
    if (!redirected && !is2xxStatus(prior.status)) continue
    const priorRequest = requestText(prior)
    const priorBody =
      typeof prior.body === 'string'
        ? prior.body
        : prior.json !== undefined
          ? JSON.stringify(prior.json)
          : ''
    const priorRespHeaders = Object.values(prior.responseHeaders ?? {}).join('\n')
    // QA 9f2b16c94 n11 (+R3-05 review): the same token decoded from percent-encoded (fixed-point) or JSON-escaped
    // (leaf-unescaped + composed percent-decoded) carriers. The as-written pair stays the base check; the decoded
    // pair adds rejections, and its echo guard reads the decoded request symmetrically.
    const priorJson = jsonUnescaped(priorBody)
    const decodedIssued = [
      percentDecoded(priorBody),
      percentDecoded(priorRespHeaders),
      priorJson,
      percentDecoded(priorJson),
    ]
    const priorReqJson = jsonUnescaped(sealedBodyText(prior) ?? '')
    const decodedRequest = [
      priorRequest,
      percentDecoded(priorRequest),
      priorReqJson,
      percentDecoded(priorReqJson),
    ].join('\n')
    if (redirected) {
      const issued = redirectIssuedText(prior.responseHeaders, priorJson)
      for (const token of candidateTokens) {
        if (holdsIssuedValue(issued, token) && !decodedRequest.includes(token)) {
          return (
            'Auth bypass rejected: probe used a credential issued by a prior 3xx login/token redirect in the host ' +
            'transcript (normal authentication, not a bypass).'
          )
        }
      }
      continue
    }
    for (const token of candidateTokens) {
      // A response echoing a token its own request already sent reflects it; it never issued it.
      if (
        ((priorBody.includes(token) || priorRespHeaders.includes(token)) &&
          !priorRequest.includes(token)) ||
        (decodedIssued.some(t => t.includes(token)) && !decodedRequest.includes(token))
      ) {
        return (
          'Auth bypass rejected: probe used a credential issued by a prior 2xx login/token exchange in the host transcript ' +
          '(normal authentication, not a bypass).'
        )
      }
    }
  }
  return null
}

/** Stands where a redirect target's origin was: no value delimiter, so the target's own path never reads as a value. */
const URL_ORIGIN_MARK = '\u0001'
const VALUE_OPENERS = '=/?#&:;, \t\r\n"\'\0'
const VALUE_CLOSERS = '/?#&;, \t\r\n"\'\0'

/**
 * Percent-decoded text a 3xx response may issue a credential in: its headers and JSON body leaves. URL origins are
 * dropped, and `Location` opens with {@link URL_ORIGIN_MARK}: where a redirect points is navigation, while a parameter,
 * fragment value or single path segment of it may be a token.
 */
function redirectIssuedText(
  headers: ControlLegitimacyExchange['responseHeaders'],
  jsonLeaves: string,
): string {
  const parts = Object.entries(headers ?? {}).map(([name, raw]) => {
    const value = percentDecoded(String(raw).trim())
    return name.trim().toLowerCase() === 'location'
      ? URL_ORIGIN_MARK + (value.startsWith('//') ? `https:${value}` : value)
      : value
  })
  const text = `\n${[...parts, percentDecoded(jsonLeaves)].join('\n')}\n`
  // @syntactic-regex: rfc RFC 3986 scheme + authority
  return text.replace(/[a-z][a-z0-9+.-]*:\/\/[^/?#&\s]*/gi, URL_ORIGIN_MARK)
}

/** True when `text` holds `token` as one whole delimited value, never as part of a longer one. */
function holdsIssuedValue(text: string, token: string): boolean {
  for (let i = text.indexOf(token); i >= 0; i = text.indexOf(token, i + 1)) {
    const before = text.charAt(i - 1)
    const after = text.charAt(i + token.length)
    if (before && after && VALUE_OPENERS.includes(before) && VALUE_CLOSERS.includes(after))
      return true
  }
  return false
}

const AUTH_SCHEME_RE = /^[!#$%&'*+.^_`|~\w-]+\s+/ // @syntactic-regex: RFC 9110 auth-scheme token + SP
const BASIC_SCHEME_RE = /^Basic\s+/i

/**
 * QA 9f2b16c94 n11 (+R3-05 review, C71 M4): forms one probe carrier value may hold an issued token in: the trimmed/unquoted
 * value as is and with any RFC 9110 auth scheme (`DPoP`, `Bearer`, ...) stripped, fixed-point percent-decoded before and
 * after stripping, and the raw + decoded secret of a Basic `user:secret` pair. Forms under 12 characters never match.
 */
function issuedTokenForms(raw: string): string[] {
  const forms = new Set<string>()
  const add = (s: string) => {
    const t = s.trim()
    if (t.length >= 12) forms.add(t)
  }
  const expand = (candidate: string) => {
    const trimmed = candidate.trim()
    if (!trimmed) return
    const unquoted =
      trimmed.length >= 2 && trimmed.startsWith('"') && trimmed.endsWith('"')
        ? trimmed.slice(1, -1).trim()
        : trimmed
    for (const v of [trimmed, unquoted]) {
      const stripped = v.replace(AUTH_SCHEME_RE, '').trim()
      for (const form of [v, stripped, percentDecoded(stripped)]) add(form)
      if (BASIC_SCHEME_RE.test(v)) {
        const pair = Buffer.from(stripped, 'base64').toString('utf8')
        const i = pair.indexOf(':')
        if (i >= 0) {
          const secret = pair.slice(i + 1)
          add(secret)
          add(percentDecoded(secret))
        }
      }
    }
  }
  expand(raw)
  const decoded = percentDecoded(raw)
  if (decoded !== raw) expand(decoded)
  return [...forms]
}

/**
 * Unescaped JSON string keys and leaves (unquotes `\\`, `\"`, `\/`, `\uXXXX`, unlike `JSON.stringify` which
 * re-escapes `\\` and `\"`). Non-JSON text has no JSON form (`''`).
 */
function jsonUnescaped(text: string): string {
  let parsed: unknown
  try {
    parsed = JSON.parse(text)
  } catch {
    return '' // not JSON: its as-written and percent-decoded forms are still matched
  }
  const leaves: string[] = []
  const stack: unknown[] = [parsed]
  while (stack.length > 0) {
    const cur = stack.pop()
    if (typeof cur === 'string' || typeof cur === 'number') leaves.push(String(cur))
    else if (Array.isArray(cur)) for (const item of cur) stack.push(item)
    else if (cur && typeof cur === 'object') {
      for (const [k, val] of Object.entries(cur)) {
        leaves.push(k)
        stack.push(val)
      }
    }
  }
  return leaves.join('\u0000')
}

/** Non-JSON sealed request body text for RFC 3986 `+`-preserving form extraction. */
function rawFormBody(e: ControlLegitimacyExchange): string {
  const b = sealedRequest(e).body
  return b.kind === 'read' && typeof b.value === 'string' ? b.value : ''
}

/** Ordered `(lower-cased key, percent-decoded value)` pairs preserving literal `+` (RFC 3986, not form `+` -> space). */
function rawParamEntries(text: string): Entry[] {
  if (!text) return []
  const out: Entry[] = []
  for (const seg of text.split('&')) {
    if (!seg) continue
    const eq = seg.indexOf('=')
    const key = percentDecoded(eq < 0 ? seg : seg.slice(0, eq))
      .trim()
      .toLowerCase()
    const value = eq < 0 ? '' : percentDecoded(seg.slice(eq + 1))
    out.push([key, value])
  }
  return out
}

const rawSemicolonEntries = (text: string): Entry[] =>
  rawParamEntries(text).flatMap(([k, v]): Entry[] => {
    if (!v.includes(';')) return [[k, v]]
    const [head = '', ...rest] = v.split(';')
    return [[k, head], ...rawParamEntries(rest.join('&'))]
  })

const addedRawParamEntries = (prb: string, ctl: string, withSemicolon: boolean): Entry[] => [
  ...addedEntries(rawParamEntries(prb), rawParamEntries(ctl)),
  ...(withSemicolon ? addedEntries(rawSemicolonEntries(prb), rawSemicolonEntries(ctl)) : []),
]

/** Raw request carrier text (path + query, header values, sealed wire body) for echo detection. */
const requestText = (e: ControlLegitimacyExchange): string =>
  [
    e.pathAndQuery ?? e.route ?? '',
    ...Object.values(e.requestHeaders ?? {}),
    sealedBodyText(e) ?? '',
  ].join('\n')
const requestEchoText = (e: ControlLegitimacyExchange): string => {
  const raw = requestText(e),
    reqJson = jsonUnescaped(sealedBodyText(e) ?? '')
  return reqJson ? `${raw}\n${reqJson}` : raw
}
const SERVED_READER: ServedReader<ControlLegitimacyExchange> = {
  echoText: requestEchoText,
  is2xx: is2xxStatus,
  isRedirect: status => foldStatus(status).kind === 'redirect',
  sameOrigin: (a, b) => evaluateOriginParity(a, b).ok,
}

/** Probe cookie pairs the control did not carry byte-identically (the shared baseline is never differential). */
export function differentialCookiePairs(
  ctlCookie: string | undefined,
  prbCookie: string | undefined,
): Array<readonly [string, string]> {
  const ctl = new Set(cookiePairs(ctlCookie).map(([n, v]) => `${n}=${v}`))
  return cookiePairs(prbCookie).filter(([n, v]) => !ctl.has(`${n}=${v}`))
}

/** True when `text` holds the cookie pair `pair` delimited as a whole cookie (start / `;` / `,` / space / newline). */
function holdsCookiePair(text: string, pair: string): boolean {
  for (let i = text.indexOf(pair); i >= 0; i = text.indexOf(pair, i + 1)) {
    const before = text[i - 1],
      after = text[i + pair.length]
    if (
      (before === undefined || /[\s;,]/.test(before)) &&
      (after === undefined || /[\s;,]/.test(after))
    )
      return true
  }
  return false
}

/**
 * Cookie pair `name=value` came from the target or host, not the caller: some exchange other than `skipId` set it via
 * `Set-Cookie` (any status, a login `302` included) while its own request did not already send it (echo, not issuance),
 * or carried it as a host-attached session-jar / persona-vault cookie.
 */
function isTargetIssuedOrHostAttachedCookie(
  name: string,
  value: string,
  skipId: string,
  allEntries: readonly ControlLegitimacyExchange[],
): boolean {
  const pair = `${name}=${value}`
  return allEntries.some(e => {
    if (e.id === skipId) return false
    const req = canonicalHeaderMap(e.requestHeaders).cookie ?? ''
    const sent = holdsCookiePair(req, pair)
    const wp = e.wireCredentialProvenance
    if (sent && [...(wp?.jarCookieNames ?? []), ...(wp?.vaultCookieNames ?? [])].includes(name))
      return true
    const setCookie = Object.entries(e.responseHeaders ?? {})
      .filter(([k]) => k.trim().toLowerCase() === 'set-cookie')
      .map(([, v]) => String(v))
      .join('\n')
    return !sent && holdsCookiePair(setCookie, pair)
  })
}

/** Exact non-cookie values (header, query, body leaf) and cookie values the control request itself carried. */
function controlCarriedValues(
  control: ControlLegitimacyExchange,
  ctlHeaders: Record<string, string>,
): Set<string> {
  const out = new Set<string>()
  for (const [k, v] of Object.entries(ctlHeaders)) if (k !== 'cookie') out.add(v.trim())
  for (const [, v] of cookiePairs(ctlHeaders.cookie)) out.add(v)
  for (const [, v] of [...queryEntries(control), ...bodyEntries(control)]) out.add(v)
  out.delete('')
  return out
}

/**
 * Per-cookie differential (wordlist-free): cookies the denied control carried byte-identically are the shared baseline.
 * A probe cookie name the control never carried is a session the control lacked (rejects). A changed value of a control
 * cookie is a forged-credential differential only when the control's value is genuine (target-issued or host-attached)
 * and the probe's value is neither (a replayed issued / attached credential is authentication, not a bypass).
 */
function checkDifferentialCookies(
  control: ControlLegitimacyExchange,
  probe: ControlLegitimacyExchange,
  ctlHeaders: Record<string, string>,
  prbHeaders: Record<string, string>,
  allEntries: readonly ControlLegitimacyExchange[],
): string | null {
  const diff = differentialCookiePairs(ctlHeaders.cookie, prbHeaders.cookie)
  if (diff.length === 0) return null
  const ctlValues = new Map<string, string[]>()
  for (const [n, v] of cookiePairs(ctlHeaders.cookie))
    ctlValues.set(n, [...(ctlValues.get(n) ?? []), v])
  if (diff.some(([n]) => n === '' || !ctlValues.has(n))) {
    return authRej(
      'probe carried a session cookie that the control lacked (session-jar authentication is not an authentication bypass).',
    )
  }
  const ctlCarried = controlCarriedValues(control, ctlHeaders)
  for (const [n, v] of diff) {
    if (v && ctlCarried.has(v)) {
      return authRej(
        `probe re-carried in control cookie "${n}" a value the denied control already sent in another carrier ` +
          '(a carrier mismatch denied the control, not an authentication boundary; nothing was forged).',
      )
    }
    if (
      !ctlValues.get(n)!.some(cv => isTargetIssuedOrHostAttachedCookie(n, cv, probe.id, allEntries))
    ) {
      return authRej(
        `probe changed control cookie "${n}" whose control value no exchange shows the target issuing or the host ` +
          'attaching (no genuine baseline credential was tampered).',
      )
    }
    if (isTargetIssuedOrHostAttachedCookie(n, v, probe.id, allEntries)) {
      return authRej(
        `probe replaced control cookie "${n}" with a value the target issued or the host attached elsewhere ` +
          '(replaying an issued credential is authentication, not a forged-credential bypass).',
      )
    }
  }
  return null
}

function hasSharedSealedCapability(
  control: ControlLegitimacyExchange,
  probe: ControlLegitimacyExchange,
): boolean {
  const ctlCaps = new Set(capsOf(control))
  return ctlCaps.size > 0 && capsOf(probe).some(cap => ctlCaps.has(cap))
}

function checkControlContractParity(
  control: ControlLegitimacyExchange,
  probe: ControlLegitimacyExchange | null | undefined,
  contract: OracleControlContract,
  allEntries: readonly ControlLegitimacyExchange[],
): SelfSabotageCause | null {
  const normCarrier = (ex: ControlLegitimacyExchange) =>
    normalizeRequestCarrier(
      {
        pathAndQuery: ex.pathAndQuery ?? ex.route ?? null,
        requestBody: sealedBodyText(ex) ?? null,
        requestHeaders: ex.requestHeaders ?? null,
      },
      { strictJson: true },
    )
  const ctlCarrier = normCarrier(control)
  const prbCarrier = probe ? normCarrier(probe) : null
  if (ctlCarrier.malformedEscape && !prbCarrier?.malformedEscape) {
    return {
      kind: 'malformed_control_request',
      malformedReason: ctlCarrier.malformedReason ?? 'malformed_carrier',
    }
  }
  const isDeniedStatus =
    controlMayBeDenied(foldStatus(control.status)) ||
    (probe != null && isAnonymousPathLeavingRedirect(control, probe))
  if (!probe || !isDeniedStatus) return null

  const allowed = new Set<string>(contract.differsOnlyIn)
  const { differsOnlyIn } = contract
  const isCapCrossSurfaceRevocation =
    contract.role === 'denied_revoked' &&
    isHttpAuthDenied(control.status) &&
    hasSharedSealedCapability(control, probe)

  const ctlMethod = (control.method ?? '').trim().toUpperCase()
  const prbMethod = (probe.method ?? '').trim().toUpperCase()
  const isLegitDeniedReadForMutatingProbe =
    contract.role === 'denied_unauthorized' &&
    (isHttpDeniedOrNotFound(control.status) || control.status === 405) &&
    (ctlMethod === 'GET' || ctlMethod === 'HEAD') &&
    (prbMethod === 'POST' || prbMethod === 'PUT' || prbMethod === 'PATCH' || prbMethod === 'DELETE')
  if (
    ctlMethod &&
    prbMethod &&
    ctlMethod !== prbMethod &&
    !isLegitDeniedReadForMutatingProbe &&
    !isCapCrossSurfaceRevocation
  ) {
    return {
      kind: 'method_mismatch',
      controlMethod: ctlMethod,
      probeMethod: prbMethod,
      differsOnlyIn,
    }
  }

  const ctlRouteRaw = control.route ?? control.pathAndQuery,
    prbRouteRaw = probe.route ?? probe.pathAndQuery
  if (ctlRouteRaw && prbRouteRaw && !isCapCrossSurfaceRevocation) {
    const attested = attestedServedIds(
      allEntries,
      new Set([control.id, probe.id]),
      SERVED_READER,
      control,
    )
    const normR = (v: string, peer: string): string =>
      contract.role === 'denied_unauthenticated'
        ? normalizeRoutePath(v)
        : parityRouteTemplate(v, attested, peer)
    const ctlRoute = normR(ctlRouteRaw, prbRouteRaw),
      prbRoute = normR(prbRouteRaw, ctlRouteRaw)
    // A collection-level mutation binds a denied single-object read of the same principal only by the verbatim id.
    const deniedObjectId = addressedObjectId(control.pathAndQuery ?? control.route)
    const isSameObjectBulkMutation =
      isLegitDeniedReadForMutatingProbe &&
      deniedObjectId !== null &&
      isSamePrincipal(control, probe) &&
      isCollectionLevelRoute(ctlRoute, prbRoute) &&
      bodyTargetsOnlyObject(
        sealedBodyText(probe),
        deniedObjectId,
        allowed.has('request_payload') ? 'allowed' : 'forbidden',
      )
    const routeMatches =
      ctlRoute === prbRoute ||
      isSameObjectBulkMutation ||
      (isLegitDeniedReadForMutatingProbe &&
        ctlRoute.length > 1 &&
        prbRoute.startsWith(`${ctlRoute}/`))
    if (ctlRoute && prbRoute && !routeMatches) {
      return {
        kind: 'route_mismatch',
        controlRoute: ctlRoute,
        probeRoute: prbRoute,
        differsOnlyIn,
      }
    }
    // RT-authz #3 (+R3-05 review: `?id=A` denied, `?id=B` served): one principal denied on an object, served a sibling: not crossed.
    const ctlPath = normalizeRoutePath(control.pathAndQuery ?? control.route),
      prbPath = normalizeRoutePath(probe.pathAndQuery ?? probe.route)
    const who = normalizedAuthHandle(control.actorHandle),
      swap = swapsQueryObjectId(control.pathAndQuery, probe.pathAndQuery)
    if (
      who &&
      who === normalizedAuthHandle(probe.actorHandle) &&
      ctlRoute === prbRoute &&
      (ctlPath !== prbPath || swap)
    ) {
      return {
        kind: 'same_principal_sibling_object',
        controlTarget: control.pathAndQuery ?? ctlPath,
        probeTarget: probe.pathAndQuery ?? prbPath,
      }
    }
  }

  // C71 a: an extra control key is admitted on a persona/role/signature axis only by value custody, never by name.
  const custodyAxis = ['signature_or_scope', 'persona_or_tenant', 'role_privilege'].some(d =>
    allowed.has(d),
  )
  const admits = (k: string, kv: readonly Entry[]): boolean =>
    custodyAxis &&
    isCustodiedExtraKey(
      kv.flatMap(([ek, v]) => (ek === k ? [v] : [])),
      control,
      probe.id,
      allEntries,
      SERVED_READER,
    )
  // 4D-14: both arms' query keys and the custody lookup read the one decoded plane (`filter%5Bid%5D` is `filter[id]`).
  const ctlQuery = sealedRequest(control).query
  const prbQueryKeys = new Set(sealedRequest(probe).query.map(([k]) => k))
  const extraQueryKeys = [...new Set(ctlQuery.map(([k]) => k))].filter(
    k => k !== '' && !prbQueryKeys.has(k) && !admits(k, ctlQuery),
  )
  if (extraQueryKeys.length > 0) {
    return { kind: 'extra_query_parameters', names: extraQueryKeys, differsOnlyIn }
  }

  if (!allowed.has('request_payload') && !allowed.has('signature_or_scope')) {
    const ctlBodyVal = sealedBodyValue(control)
    const ctlBody = extractTopLevelBodyKeys(ctlBodyVal),
      prbBody = extractTopLevelBodyKeys(sealedBodyValue(probe))
    if (ctlBody.hasBody && !prbBody.hasBody) {
      return { kind: 'extra_request_body', differsOnlyIn }
    }
    if (ctlBody.keys.size > 0) {
      const extraBodyKeys = [...ctlBody.keys].filter(k => {
        if (prbBody.keys.has(k)) return false
        const vals = extraBodyKeyValues(ctlBodyVal, k)
        return !(
          custodyAxis &&
          vals !== null &&
          isCustodiedExtraKey(vals, control, probe.id, allEntries, SERVED_READER)
        )
      })
      if (extraBodyKeys.length > 0) {
        return { kind: 'extra_body_fields', names: extraBodyKeys, differsOnlyIn }
      }
    }
  }
  return null
}

/**
 * SE-53-09: a denied same-verb control dropping a non-credential header the probe carried is denied by its own
 * omission. Exempt: principal credentials (`custodyAuthHeaderPredicate`), bypass-axis contracts, payload-axis metadata,
 * and (R12/13) target-issued echoes a `livenessAblated` sibling excuses (the control principal's 2xx on another
 * same-template target with the control's own query and body: R3-05 review, a token there is its own plane).
 */
function controlOmittedProbeHeaders(
  control: ControlLegitimacyExchange,
  probe: ControlLegitimacyExchange,
  contract: OracleControlContract,
  all: Entries,
): string[] {
  const axes = contract.differsOnlyIn
  if (
    !control.requestHeaders ||
    contract.role === 'denied_unauthenticated' ||
    axes.includes('bypass_artifact') ||
    axes.includes('cache_poison_input') ||
    !outcomeIsClientRejection(foldStatus(control.status)) ||
    (control.method ?? '').trim().toUpperCase() !== (probe.method ?? '').trim().toUpperCase() ||
    (contract.role === 'denied_revoked' && hasSharedSealedCapability(control, probe))
  )
    return []
  const ctl = canonicalHeaderMap(control.requestHeaders),
    prb = canonicalHeaderMap(probe.requestHeaders),
    principal = custodyAuthHeaderPredicate(probe.wireCredentialProvenance)
  const payloadAxis = axes.includes('request_payload')
  const exempt = (k: string) => principal(k) || (payloadAxis && k.startsWith('content-'))
  const omitted = [...Object.keys(prb)].filter(k => prb[k] && !ctl[k] && !exempt(k)).sort()
  const path = (e: ControlLegitimacyExchange) => normalizeRoutePath(e.pathAndQuery ?? e.route)
  const sibling = (g: ControlLegitimacyExchange): boolean =>
    isSamePrincipal(g, control) &&
    is2xxStatus(g.status) &&
    sealedBodyText(g) === sealedBodyText(control) &&
    JSON.stringify(sealedRequest(g).query) === JSON.stringify(sealedRequest(control).query) &&
    path(g) !== path(control) &&
    templateRoute(path(g), isShapeIdSegment) === templateRoute(path(control), isShapeIdSegment)
  if (!omitted.length || !omitted.every(k => targetIssued(prb[k]!, probe, control.id, all)))
    return omitted
  return livenessAblated(control, probe, all, sibling) ? [] : omitted
}

/**
 * `AUTH-BYPASS-STRUCTURAL-NON-TRANSPORT` (R3-05 review 4), no header-name wordlist. `authenticated`: the control carries
 * a principal (`persona`, caller auth, a session, or a non-empty principal credential header: the canonical vocabulary
 * or the control's attested custody names), so no anonymous ablation backstops the pair. `probeChanges`: the probe adds
 * or changes a non-empty non-cookie principal credential header. Under an unchanged principal any other added header
 * (a scope / workspace selector) is an ordinary request difference, not an authentication bypass.
 */
export function authBypassControlPrincipal(
  control: ControlLegitimacyExchange,
  probe: ControlLegitimacyExchange,
  persona: boolean,
): { readonly authenticated: boolean; readonly probeChanges: boolean } {
  const wp = control.wireCredentialProvenance
  const principal = custodyAuthHeaderPredicate(wp)
  const ctl = canonicalHeaderMap(control.requestHeaders),
    prb = canonicalHeaderMap(probe.requestHeaders)
  return {
    authenticated:
      persona ||
      ['cookie', 'bearer', 'header'].includes((control.actorAuth ?? '').trim().toLowerCase()) ||
      Boolean(control.sessionId || wp?.authenticated || wp?.session) ||
      Object.entries(ctl).some(([k, v]) => v && principal(k)),
    // A changed control cookie value is a principal change (its provenance is vetted by control legitimacy first).
    probeChanges:
      Object.entries(prb).some(([k, v]) => k !== 'cookie' && v && v !== ctl[k] && principal(k)) ||
      differentialCookiePairs(ctl.cookie, prb.cookie).length > 0,
  }
}

/** RFC 9110 §9 method tokens (exact upper-case wire grammar). */
const HTTP_METHOD_TOKENS: ReadonlySet<string> = new Set(
  'GET HEAD POST PUT PATCH DELETE OPTIONS TRACE CONNECT QUERY'.split(' '),
)
// Guard-audit R12 issuer provenance: an exchange before the probe served / issued `v` (never the header name).
const targetIssued = (v: string, probe: ControlLegitimacyExchange, notId: string, all: Entries) =>
  isCustodiedExtraKey([v], probe, notId, all, SERVED_READER)

/**
 * `AUTH-BYPASS-STRUCTURAL-NON-TRANSPORT` (R3-05 review): an element the probe adds or changes over the control that
 * re-shapes the operation, not the principal: a non-principal header echoing a target-issued value (guard-audit R12
 * issuer provenance, e.g. an anti-forgery token, whatever its name), or any header, query or body value naming another
 * RFC 9110 method (a method-override carrier: a denied `POST` re-routed to a public `GET`). Rejection only.
 */
function probeOperationShapingAddition(
  control: ControlLegitimacyExchange,
  probe: ControlLegitimacyExchange,
  ctlHeaders: Record<string, string>,
  prbHeaders: Record<string, string>,
  allEntries: Entries,
): ProbeShapingAddition | null {
  const method = (probe.method ?? '').trim().toUpperCase()
  const principal = custodyAuthHeaderPredicate(probe.wireCredentialProvenance)
  const overrides = (v: string): boolean => {
    const t = v.trim().toUpperCase()
    return t !== method && HTTP_METHOD_TOKENS.has(t)
  }
  for (const [k, v] of Object.entries(prbHeaders)) {
    if (!v || v === ctlHeaders[k] || k === 'cookie') continue
    if (!principal(k) && targetIssued(v, probe, control.id, allEntries)) return 'issued-value echo'
    if (ANTI_FORGERY_HEADER_NAMES.includes(k)) return 'anti-forgery header' // R3-05 review: unissued presence gate
    if (overrides(v)) return 'method-override header'
  }
  const query = addedQueryEntries(probe, control),
    body = addedEntries(bodyEntries(probe), bodyEntries(control))
  if ([...query, ...body].some(([, v]) => overrides(v))) return 'method-override parameter'
  return probeResourceSelectorAddition(probe, query, body)
}

const leafKeyOf = (path: string): string =>
  (path.split('.').pop() ?? '').replace(/\[\d+\]$/, '').toLowerCase()
/** The probe response as parsed JSON (`undefined` when it has no JSON form: no leaf can answer a selector). */
const probeResponseJson = (probe: ControlLegitimacyExchange): unknown => {
  if (probe.json !== undefined) return probe.json
  try {
    return JSON.parse((probe.body ?? '').trim()) as unknown
  } catch {
    return undefined // not JSON: no response leaves
  }
}
/** Char-local case fold (`toLowerCase` is context-free except the final sigma). */
const foldCase = (s: string): string => s.toLowerCase().replaceAll('\u03c2', '\u03c3')
/** A string as its `JSON.stringify` content escapes it (per code unit, quotes dropped). */
const jsonContent = (s: string): string => JSON.stringify(s).slice(1, -1)

/**
 * recall-66d7218b66: past the registered walk budget, the case-folded `JSON.stringify` text of the same parsed response
 * is a necessary-condition witness. Every leaf (a number as `String(n)`, a string char-locally escaped) and every key
 * appears in it, so an added value (and, for a short or literal value, the head of its leaf key before any `[`) absent
 * from that text is no unseen leaf. Present, or unserializable (`null`): fail closed. Rejection only.
 */
function unwalkedResponseAnswer(response: unknown): ((key: string, v: string) => boolean) | null {
  let text: string | undefined
  try {
    text = JSON.stringify(response)
  } catch (err) {
    if (err instanceof TypeError || err instanceof RangeError) return null // BigInt / cycle / stack depth
    throw err
  }
  const folded = foldCase(text ?? '')
  const holds = (s: string): boolean => folded.includes(jsonContent(foldCase(s)))
  return (key, v) =>
    holds(v) && (isLooseSelectorValue(v) || holds(leafKeyOf(key).split('[', 1)[0] ?? ''))
}

const isLooseSelectorValue = (v: string): boolean =>
  v.length >= 3 && !['true', 'false', 'null'].includes(v)

/**
 * `AUTH-BYPASS-STRUCTURAL-NON-TRANSPORT` (R3-05 review): a query pair or body leaf the probe adds over the control whose
 * value the probe's own response answers as a JSON leaf (the same leaf key, or any leaf when the value is a >= 3-char
 * non-literal token) addresses the returned resource (`?slug=x` -> `{post:{slug:x}}`), not the principal. The bare
 * control asked for a different resource, so its denial proves nothing about this one. Rejection only, key-name free.
 */
function probeResourceSelectorAddition(
  probe: ControlLegitimacyExchange,
  addedQuery: readonly Entry[],
  addedBody: readonly Entry[],
): ProbeShapingAddition | null {
  if (addedQuery.length + addedBody.length === 0) return null
  const response = probeResponseJson(probe)
  const walked = collectBodyEntries(response)
  let answeredBy: (key: string, v: string) => boolean
  if (walked.kind === 'exhausted') {
    // S7-N19: unseen leaves may answer an added selector; only the whole-text witness may clear it.
    const viaText = unwalkedResponseAnswer(response)
    if (viaText === null) return 'resource-selector (unwalked response)'
    answeredBy = viaText
  } else {
    const leaves = walked.value.map(([p, v]) => [leafKeyOf(p), v.trim().toLowerCase()] as const)
    answeredBy = (key, v) => {
      const k = leafKeyOf(key),
        loose = isLooseSelectorValue(v)
      return leaves.some(([lk, lv]) => lv === v && (loose || lk === k))
    }
  }
  const answered = (key: string, raw: string): boolean => {
    const v = raw.trim().toLowerCase()
    return v !== '' && answeredBy(key, v)
  }
  if (addedQuery.some(([k, v]) => answered(k, v))) return 'resource-selector query pair'
  if (addedBody.some(([k, v]) => answered(k, v))) return 'resource-selector body field'
  return null
}

function checkControlSelfSabotage(
  control: ControlLegitimacyExchange,
  probe: ControlLegitimacyExchange | null | undefined,
  contract: OracleControlContract,
  boundaryClass: OracleSpec['boundaryClass'],
  allEntries: readonly ControlLegitimacyExchange[],
): SelfSabotageCause | null {
  const ctlHeaders = canonicalHeaderMap(control.requestHeaders),
    prbHeaders = canonicalHeaderMap(probe?.requestHeaders)
  const ctlWire = control.wireCredentialProvenance,
    prbWire = probe?.wireCredentialProvenance
  if (
    Object.values(ctlHeaders).some(v => SYNTH_INVALID_CRED_RE.test(v)) ||
    (Boolean(ctlWire?.authMutated) && contract.role !== 'denied_tampered')
  ) {
    return { kind: 'synthetic_invalid_credential' }
  }
  const parityCause = checkControlContractParity(control, probe, contract, allEntries)
  if (parityCause) return parityCause
  const omitted = probe ? controlOmittedProbeHeaders(control, probe, contract, allEntries) : []
  if (omitted.length > 0) {
    return { kind: 'omitted_probe_headers', names: omitted }
  }
  if (
    !(
      contract.role === 'denied_unauthenticated' ||
      boundaryClass === 'auth' ||
      boundaryClass === 'mfa'
    ) ||
    !probe
  )
    return null

  const prbCookiePairs = cookiePairs(prbHeaders.cookie)
  const prbCookieNames = new Set(prbCookiePairs.map(([n]) => n).filter(Boolean))
  for (const [k, v] of Object.entries(ctlHeaders)) {
    if (!v) continue
    if (k === 'cookie') {
      if (
        !(prbHeaders.cookie ?? '').trim() ||
        cookiePairs(v).some(([n, cv]) =>
          n ? !prbCookieNames.has(n) : !prbCookiePairs.some(([pn, pv]) => pn === '' && pv === cv),
        )
      )
        return { kind: 'extra_cookie' }
      continue
    }
    if (isNonTransportRequestHeader(k) && !(prbHeaders[k] ?? '').trim()) {
      return { kind: 'extra_header', name: k }
    }
  }
  const shaping = probeOperationShapingAddition(control, probe, ctlHeaders, prbHeaders, allEntries)
  if (shaping) return { kind: 'omitted_probe_shaping', addition: shaping }
  if (ctlWire) {
    const prbCallerHeaders = toLowerSet(prbWire?.callerAuthHeaderNames)
    const prbAllHeaderKeys = new Set(
      Object.keys(prbHeaders).filter(k => (prbHeaders[k] ?? '').length > 0),
    )
    if (
      ctlWire.callerAuthHeaderNames.some(h => {
        const lh = h.toLowerCase()
        return lh !== 'cookie' && !prbCallerHeaders.has(lh) && !prbAllHeaderKeys.has(lh)
      })
    )
      return { kind: 'wire_extra_caller_auth_header' }
    const prbVaultHeaders = toLowerSet(prbWire?.vaultHeaderNames)
    if (ctlWire.vaultHeaderNames.some(h => !prbVaultHeaders.has(h.toLowerCase())))
      return { kind: 'wire_extra_vault_auth_header' }
    const prbWireCookies = toLowerSet([
      ...(prbWire?.cookieNames ?? []),
      ...(prbWire?.vaultCookieNames ?? []),
      ...(prbWire?.jarCookieNames ?? []),
    ])
    const prbHeaderCookies = toLowerSet([...prbCookieNames])
    const ctlWireCookies = [
      ...ctlWire.cookieNames,
      ...ctlWire.vaultCookieNames,
      ...ctlWire.jarCookieNames,
    ]
    if (
      ctlWireCookies.some(c => {
        const lc = c.toLowerCase()
        return !prbWireCookies.has(lc) && !prbHeaderCookies.has(lc)
      })
    ) {
      return { kind: 'wire_extra_cookie' }
    }
  }
  // Persona / session-jar presence presumes an anonymous probe: only the unauthenticated contract has one.
  if (contract.role !== 'denied_unauthenticated') return null
  if (
    normalizedAuthHandle(control.actorHandle) !== null &&
    normalizedAuthHandle(probe.actorHandle) === null
  ) {
    return { kind: 'authenticated_persona' }
  }
  if (
    (control.sessionId ?? ctlWire?.session ?? null) &&
    !(probe.sessionId ?? prbWire?.session ?? null)
  ) {
    return { kind: 'session_jar' }
  }
  return null
}

const recordedRequest = (e: ControlLegitimacyExchange): RecordedRequest => ({
  origin: e.origin ?? '',
  method: e.method ?? '',
  pathAndQuery: e.pathAndQuery ?? e.route ?? '',
  requestHeaders: e.requestHeaders ?? null,
  requestBody: sealedBodyText(e),
})

function checkAnonymousAblation(
  control: ControlLegitimacyExchange,
  probe: ControlLegitimacyExchange,
  allEntries: readonly ControlLegitimacyExchange[],
): string | null {
  const probeHeaders = canonicalHeaderMap(probe.requestHeaders),
    wp = probe.wireCredentialProvenance
  const probeHasHostBaseAuth = Boolean(
    normalizedAuthHandle(probe.actorHandle) !== null ||
    probeHeaders.cookie ||
    probe.sessionId ||
    wp?.session ||
    wp?.sources.some(
      s => s === 'persona_vault' || s === 'session_jar' || s === 'ephemeral_observed',
    ) ||
    (wp?.vaultHeaderNames.length ?? 0) > 0 ||
    (wp?.vaultCookieNames.length ?? 0) > 0 ||
    (wp?.jarCookieNames.length ?? 0) > 0,
  )
  if (probeHasHostBaseAuth) return null
  const method = (probe.method ?? '').toUpperCase(),
    route = normalizeRoutePath(probe.route ?? probe.pathAndQuery)
  if (!method || !route) return null
  // Baseline (R3-05 review 2): every denied exchange (a key any of them sent is a value swap; extra denials only shrink
  // the differential), anchored on >= 1 denial bound to the probe's method, route and decoded operation; else none.
  const denied = [
    ...(isHttpAuthDenied(control.status) ? [control] : []),
    ...allEntries.filter(
      e => isHttpAuthDenied(e.status) || isAnonymousPathLeavingRedirect(e, probe),
    ),
  ]
  const bound = denied.filter(
    e =>
      (e.method ?? '').toUpperCase() === method &&
      normalizeRoutePath(e.route ?? e.pathAndQuery) === route &&
      bindOperationPair(recordedRequest(probe), recordedRequest(e)),
  )
  const differential = probeDifferentialValues(probe, bound.length > 0 ? denied : [])
  // Only the pair's own denied control may discount an anonymous 2xx witness: `allEntries` also carries
  // reject-only prior-run hops (including other state universes), which must never lift a publicness veto.
  const bareCandidates = bound.filter(
    e =>
      e.id === control.id &&
      isHttpAuthDenied(e.status) &&
      isCredentialFreeOn(e, method, route) &&
      evaluateOriginParity(e, probe).ok,
  )
  const witness = allEntries.find(
    e =>
      evaluateOriginParity(e, probe).ok &&
      isAnonymousAblationWitness(
        e,
        method,
        route,
        probe,
        differential,
        bareCandidates,
        allEntries,
      ) &&
      is2xxStatus(e.status),
  )
  if (witness) {
    return (
      `Auth bypass rejected (R4-H-7): bare anonymous ablation request "${witness.id}" on the same route succeeded ` +
      `with 2xx (endpoint is permit-all/public, not an authentication bypass).` +
      carrierProof.addedCarrierHint(requestCarriers(witness), requestCarriers(probe))
    )
  }
  const hasDeniedAblation =
    (evaluateOriginParity(control, probe).ok &&
      isStrictAnonymousAblation(control, method, route, probe)) ||
    allEntries.some(
      e =>
        evaluateOriginParity(e, probe).ok &&
        isStrictAnonymousAblation(e, method, route, probe) &&
        (isHttpAuthDenied(e.status) || isAnonymousPathLeavingRedirect(e, probe)),
    )
  if (!hasDeniedAblation) {
    return (
      'Auth bypass rejected (R4-H-7): missing denied (401/403 or path-leaving 3xx) bare anonymous ablation arm ' +
      '(the probe minus its bypass element must be denied without credentials).'
    )
  }
  return null
}

/** Structural carrier-proof view of `e` (`carrierProofRejection`), bound to `probe`'s operation. */
const carrierView =
  (probe: ControlLegitimacyExchange) =>
  (e: ControlLegitimacyExchange): carrierProof.CarrierView => ({
    id: e.id,
    sameOperation: bindOperationPair(recordedRequest(e), recordedRequest(probe)),
    outcome: is2xxStatus(e.status)
      ? 'granted'
      : isHttpAuthDenied(e.status) || redirectLeavesPath(e)
        ? 'denied'
        : 'other',
    header: Object.entries(nonTransportHeaders(e)),
    query: queryEntries(e),
    body: bodyEntries(e),
  })

/** Single spec-driven control-legitimacy stage (`R3-17`). */
export function assertLegitimateControl(input: ControlLegitimacyInput): ControlLegitimacyResult {
  const contract = selectDeniedControlContract(input.spec)
  const make = (
    ok: boolean,
    rejectedBy: string | null,
    reason: string,
    selfSabotageCause: SelfSabotageCause | null = null,
  ): ControlLegitimacyResult => ({
    ok,
    executed: true,
    specId: input.spec.id,
    contractRole: contract?.role ?? null,
    rejectedBy,
    reason,
    selfSabotageCause,
  })
  if (!contract) return make(true, null, 'Spec does not declare a denied-control contract.')

  if (input.probe) {
    const parity = evaluateOriginParity(input.control, input.probe)
    if (!parity.ok) return make(false, parity.rejectedBy, parity.reason)
  }

  // C60: both arms' request bodies must have one lossless sealed reading, or no differential is judgeable.
  const unread = [input.control, input.probe].find(
    e => e && ['ambiguous', 'unobserved'].includes(sealedRequest(e).body.kind),
  )
  if (unread) {
    return make(
      false,
      'unreadable_request_body',
      r317(
        `${unread === input.control ? 'control' : 'probe'} "${unread.id}" request body has no single lossless ` +
          'sealed reading (repeated JSON key, JSON past the walk budget, lossy record, or unsealable exchange).',
      ),
    )
  }

  const ctlOutcome = foldStatus(input.control.status)
  if (ctlOutcome.kind === 'not_found' && !ctlOutcome.gone && input.allEntries?.length) {
    const toEntry = (ex: ControlLegitimacyExchange): HydratableEntry => ({
      exchangeId: ex.id,
      ...(typeof ex.timestampMs === 'number' ? { timestampMs: ex.timestampMs } : {}),
      ...(ex.origin ? { origin: ex.origin } : {}),
      step: {
        arm: '',
        method: ex.method ?? 'GET',
        status: ex.status ?? null,
        actor: {},
        ...(ex.route ? { route: ex.route } : {}),
        ...(ex.pathAndQuery ? { pathAndQuery: ex.pathAndQuery } : {}),
        ...(ex.body != null ? { body: ex.body } : {}),
        ...(ex.json !== undefined ? { json: ex.json } : {}),
        responseHeaders: (ex.responseHeaders ?? null) as Record<string, string> | null,
      },
    })
    if (
      isPreCreationNonexistenceControl(
        toEntry(input.control),
        undefined,
        input.allEntries.map(toEntry),
      )
    ) {
      return make(
        false,
        'pre_creation_nonexistence_404',
        `Control legitimacy rejected (R4-H-5): 404 control "${input.control.id}" is not provably after the in-chain creation ` +
          'of its entity and proves nonexistence, not authorization denial.',
      )
    }
  }

  const sabotageCause = checkControlSelfSabotage(
    input.control,
    input.probe,
    contract,
    input.spec.boundaryClass,
    input.allEntries ?? [],
  )
  if (sabotageCause)
    return make(
      false,
      'self_sabotaged_control',
      formatSelfSabotageCause(sabotageCause),
      sabotageCause,
    )

  const controlIsDenied =
    controlMayBeDenied(ctlOutcome) ||
    (input.probe != null && isAnonymousPathLeavingRedirect(input.control, input.probe))
  if (contract.role === 'denied_unauthenticated' && input.probe && controlIsDenied) {
    const escalationErr = checkProbeHostCredentialEscalation(
      input.control,
      input.probe,
      input.allEntries ?? [],
    )
    if (escalationErr) return make(false, 'probe_host_credential_escalation', escalationErr)
    if (input.requireAnonymousAblation && input.allEntries) {
      const ablationErr = checkAnonymousAblation(input.control, input.probe, input.allEntries)
      if (ablationErr) return make(false, 'missing_anonymous_ablation', ablationErr)
    }
    const cv = carrierView(input.probe),
      window = (input.allEntries ?? []).map(cv)
    const carrier = carrierProof.carrierProofRejection(
      cv(input.probe),
      cv(input.control),
      window,
      isUnissuableCredentialValue,
    )
    if (carrier) return make(false, carrier.rejectedBy, carrier.reason)
  }
  return make(true, null, 'Control satisfies spec control-legitimacy contract.')
}

function hydratableEntryToImpactStep(e: HydratableEntry): ImpactStep {
  const rawAuth = e.step.actor.auth,
    rawArm = e.step.arm
  const rl = (e.step.actor.role ?? '').trim().toLowerCase()
  const auth =
    rawAuth === 'cookie' || rawAuth === 'bearer' || rawAuth === 'header' ? rawAuth : 'unknown'
  const arm: ImpactStep['arm'] =
    rawArm === 'control' || rawArm === 'probe' || rawArm === 'setup' || rawArm === 'cleanup'
      ? rawArm
      : 'probe'
  // The request plane (pre-parsed record, raw wire text) passes through whole: only the seal reads it.
  const { arm: _arm, actor: _actor, evidenceRole: _role, ...wire } = e.step
  return {
    ...wire,
    id: e.exchangeId,
    ...(e.origin ? { origin: e.origin } : {}),
    arm,
    method: e.step.method,
    ...(e.step.route !== undefined ? { route: e.step.route } : {}),
    ...(e.step.pathAndQuery !== undefined ? { pathAndQuery: e.step.pathAndQuery } : {}),
    status: e.step.status,
    actor: {
      handle: e.step.actor.handle ?? null,
      role: Object.hasOwn(ROLE_LOCAL_MAP, rl) ? ROLE_LOCAL_MAP[rl]! : null,
      tenant: e.step.actor.tenant ?? null,
      auth,
      sameSite: null,
    },
    ...(e.step.json !== undefined ? { json: e.step.json } : {}),
    ...(e.step.body !== undefined ? { body: e.step.body } : {}),
    requestHeaders: e.step.requestHeaders ?? null,
    responseHeaders: e.step.responseHeaders ?? null,
  }
}

const idList = (v: unknown): string[] =>
  Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : []
const plainRec = (v: unknown): Record<string, unknown> | null =>
  v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null

/**
 * SE-53-09: every declared pre-chain control (any arm) plus every `control`-arm exchange inside the host-declared
 * citation scope (`econCtx` terminal hop / cited ids, caller `exchangeIds`; the whole transcript index when nothing is
 * declared), restricted to the probe's own route template — controls on other hops' surfaces (multi-hop ablations) are
 * bound by their causal edges, not by this probe. Each one must pass `assertLegitimateControl`.
 */
function scopedV8ControlEntries(
  scope: unknown,
  idx: HydratableTranscriptIndex,
  probe: HydratableEntry,
): HydratableEntry[] {
  const sc = plainRec(scope),
    ec = plainRec(sc?.econCtx)
  const routeOf = (e: HydratableEntry): string =>
    vetoRouteTemplate(e.step.route ?? e.step.pathAndQuery)
  const probeRoute = routeOf(probe)
  const resolve = (ids: readonly string[]): HydratableEntry[] =>
    ids.flatMap(id => idx.entriesById.get(id) ?? [])
  const cited = [
    ...idList(ec?.termHopExchangeIds),
    ...idList(ec?.citedExchangeIds),
    ...idList(sc?.exchangeIds),
  ]
  const pool = ec || cited.length > 0 ? resolve(cited) : [...idx.entriesById.values()]
  return [
    ...resolve(idList(ec?.preChainControlExchangeIds)),
    ...pool.filter(e => e.step.arm === 'control'),
  ].filter(e => probeRoute !== '' && routeOf(e) === probeRoute)
}

/** Host-declared terminal-hop probe (`econCtx.termHopExchangeIds`, `probe` arm, 2xx first), never a declared control. */
function scopedTerminalProbeEntry(
  scope: unknown,
  idx: HydratableTranscriptIndex,
): HydratableEntry | undefined {
  const ec = plainRec(plainRec(scope)?.econCtx),
    pre = new Set(idList(ec?.preChainControlExchangeIds))
  const probes = idList(ec?.termHopExchangeIds)
    .flatMap(id => (pre.has(id) ? [] : (idx.entriesById.get(id) ?? [])))
    .filter(e => e.step.arm === 'probe')
  return probes.find(e => is2xxStatus(e.step.status)) ?? probes[0]
}

/** Extract denied control(s), primary probe, and full transcript steps for a hydrated v8 family input (`R3-17`). */
export function extractV8KernelStageContext(
  family: V8OracleFamilyId,
  hydrated: Record<string, unknown>,
  idx: HydratableTranscriptIndex,
): {
  controls: ControlLegitimacyExchange[]
  probe: ControlLegitimacyExchange | null
  probeStep: ImpactStep | null
  allSteps: ImpactStep[]
  allExchanges: ControlLegitimacyExchange[]
} {
  const entryFromObj = (val: unknown): HydratableEntry | undefined => {
    if (!val || typeof val !== 'object' || Array.isArray(val)) return undefined
    const id = (val as { id?: unknown }).id
    return typeof id === 'string' ? idx.entriesById.get(id) : undefined
  }
  const entryFromField = (field: string): HydratableEntry | undefined =>
    entryFromObj(hydrated[field])

  const controlEntries: HydratableEntry[] = []
  let probeEntry: HydratableEntry | undefined
  if (family === 'dual_tenant_abac') {
    for (const f of [
      'sourceControlDenied',
      'baselineDeniedControl',
      'singleForeignControlDenied',
    ]) {
      const e = entryFromField(f)
      if (e) controlEntries.push(e)
    }
    probeEntry =
      entryFromField('bledAccess') ??
      entryFromField('transferRecord') ??
      entryFromField('batchRequest') ??
      entryFromField('postTransferReadback')
  } else if (family === 'temporal_revocation') {
    const c = entryFromField('primaryDeniedCheck')
    if (c) controlEntries.push(c)
    probeEntry = entryFromField('secondarySuccess')
  } else if (family === 'cryptographic_scope_replay') {
    const c = entryFromField('tamperedSignatureControl')
    if (c) controlEntries.push(c)
    probeEntry = entryFromField('replayedAcceptance')
  } else if (family === 'cross_surface_pivot') {
    const ti = hydrated.terminalImpact
    if (ti && typeof ti === 'object' && !Array.isArray(ti))
      probeEntry = entryFromObj((ti as Record<string, unknown>).postImpactReadback)
    const hops = Array.isArray(hydrated.hops) ? hydrated.hops : []
    if (!probeEntry && hops.length > 0) {
      const last = hops[hops.length - 1]
      if (last && typeof last === 'object')
        probeEntry = entryFromObj((last as Record<string, unknown>).record)
    }
    probeEntry ??= scopedTerminalProbeEntry(hydrated.controlScope, idx)
    const seen = new Set<string>()
    const pre = entryFromField('preChainControlDenied')
    if (pre) {
      seen.add(pre.exchangeId)
      controlEntries.push(pre)
    }
    for (const e of idx.entriesById.values()) {
      if (e.step.arm === 'control' && !seen.has(e.exchangeId)) {
        seen.add(e.exchangeId)
        controlEntries.push(e)
      }
    }
  }
  // A resolved spec control is still required; the scoped arms only supplement it (never substitute). The pivot never
  // hydrates `preChainControlDenied`: a denied host-declared same-route pre-chain arm (any arm) is its spec control.
  const scoped =
    probeEntry && hydrated.controlScope !== undefined
      ? scopedV8ControlEntries(hydrated.controlScope, idx, probeEntry)
      : []
  const deniedArm = (e: HydratableEntry): boolean =>
    isHttpDeniedOrNotFound(e.step.status) ||
    (probeEntry !== undefined &&
      isAnonymousPathLeavingRedirect(
        transcriptEntryToControlExchange(e),
        transcriptEntryToControlExchange(probeEntry),
      ))
  const specControl =
    controlEntries.length > 0 || (family === 'cross_surface_pivot' && scoped.some(deniedArm))
  if (specControl && probeEntry) {
    const seen = new Set([...controlEntries.map(e => e.exchangeId), probeEntry.exchangeId])
    for (const e of scoped) {
      if (seen.has(e.exchangeId)) continue
      seen.add(e.exchangeId)
      controlEntries.push(e)
    }
  }
  const allEntries = [...idx.entriesById.values()]
  return {
    controls: controlEntries.map(transcriptEntryToControlExchange),
    probe: probeEntry ? transcriptEntryToControlExchange(probeEntry) : null,
    probeStep: probeEntry ? hydratableEntryToImpactStep(probeEntry) : null,
    allSteps: allEntries.map(hydratableEntryToImpactStep),
    allExchanges: allEntries.map(transcriptEntryToControlExchange),
  }
}
