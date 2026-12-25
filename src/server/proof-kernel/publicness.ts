/**
 * Proof Kernel — budgeted publicness (`must_be_non_public`) stage (`R3-17`) for every `non_public_required` spec,
 * plus its run-safety-budgeted replay ledger (`prod_readonly`: bounded GET/HEAD only).
 */

import type { OracleSpec } from '../oracle-spec.ts'
import { isBodilessReadMethod } from '../core/http/method-semantics.ts'
import { isPrincipalCredentialHeader } from '../core/http/credential-headers.ts'
import {
  flattenJson,
  hasTraversalOrSeparatorDifferential,
  isNonTransportRequestHeader,
  normalizeRequestCarrier,
  type NormalizedRequestCarrier,
} from './reflection.ts'
import {
  decodeProtocolRequest,
  decodeProtocolResponse,
  isProtocolReadOperation,
  MAX_JSON_PARSE_CHARS,
  isSemanticDenial,
  isSemanticSuccess,
  protocolOperationsOverlapForPublicVeto,
  type DecodedOperation,
  type DecodedResponse,
  type ProtocolRequestInput,
  type ProtocolResponseInput,
} from '../protocol/operation-ir.ts'
import type {
  ActorIdentity,
  ImpactStep,
  RegisteredCanaryMarker,
} from '../kernel/ir/oracle-invariants-types.ts'
import {
  decodeRawWireJson,
  frameResponseWireBody,
} from '../kernel/evidence-view/wire-completeness.ts'
import {
  isHttp2xx,
  isHttpAuthDenied,
  isSubstantiveMetaKey,
} from '../kernel/fact-graph/predicates.ts'
import { repeatsJsonKey } from '../kernel/support/json-leaves.ts'
import { stepRequestBody } from '../kernel/support/v8-family-evidence.ts'
import { protocolOperationsAgree } from '../kernel/support/protocol-operation-agree.ts'
import {
  deRedactIdentityValue,
  isContentValue,
  leaves,
  normVal,
  objectFreeReadBindsVictim,
  TRIVIAL_VALUES,
  victimWrittenValues,
} from './owner-binding.ts'

export type PublicnessReplayEnvironmentMode = 'prod_readonly' | 'staging_isolated' | 'ephemeral_lab'

export interface PublicnessAssessment {
  public: boolean
  reason: string
  referenceId?: string
}

export interface PublicnessReplayTelemetry {
  readonly allowed: boolean
  readonly skippedReason:
    | 'budget_exhausted_run'
    | 'budget_exhausted_route'
    | 'prod_readonly_non_read_method'
    | 'non_read_method'
    | 'missing_run_id'
    | 'not_applicable'
    | null
  readonly truncated: boolean
  readonly runCount: number
  readonly runCap: number
  readonly routeCount: number
  readonly routeCap: number
  readonly environmentMode: PublicnessReplayEnvironmentMode
}

export interface PublicnessStageInput {
  readonly spec: OracleSpec
  readonly steps: readonly ImpactStep[]
  readonly probe?: ImpactStep | null
  readonly canaryMarkers?: ReadonlyArray<string | RegisteredCanaryMarker> | null
  /** Global registered-canary matcher (injected by `oracle-invariants.ts`). */
  readonly matchCanary?: (
    value: string,
    extra?: ReadonlyArray<string | RegisteredCanaryMarker> | null,
  ) => unknown
  /** Keeps the BFLA role-differential exemption. */
  readonly roleDifferential?: boolean
  /** Replay budget + environment mode for bounded GET/HEAD checks. */
  readonly replayBudget?: PublicnessReplayBudgetLedger
  readonly runId?: string
  readonly environmentMode?: PublicnessReplayEnvironmentMode
  /** Unauthenticated replay executor, invoked ONLY when `replayBudget.admit()` allows it (`R3-17` B2b). */
  readonly replayProbe?: (target: { method: string; route: string }) => ImpactStep | null
  /** Default `true` with `replayProbe`: a denied replay admit fails closed; `false` allows a transcript-only pass. */
  readonly failClosedOnReplayDenied?: boolean
}

export interface PublicnessStageResult {
  readonly required: boolean
  readonly executed: boolean
  readonly passed: boolean
  readonly public: boolean
  readonly specId: string
  readonly reason: string
  readonly referenceId?: string
  readonly replayExecuted?: boolean
  readonly replaySkipped?: boolean
  readonly replayTelemetry?: PublicnessReplayTelemetry
}

/** Ownership ids bind a principal; `author`/`subject` are display attribution unless email-, canary- or reference-bound. */
const PRINCIPAL_IDENTITY_FIELD_RE =
  /^(?:[a-z0-9]+[_-])*(?:owner(?:_?id)?|tenant(?:_?id)?|user(?:_?id)?|email|username|created_?by)$/i
const ATTRIBUTION_FIELD_RE = /^(?:[a-z0-9]+[_-])*(?:author|subject)$/i
const EMAIL_VALUE_RE = /^[^\s@]{1,64}@[^\s@]{1,128}\.[a-z]{2,24}$/i

/** C84-W2: wire success via the authoritative fold; a fractional status reads in its integer band (numeric-range parity). */
function isSuccessStatus(status: number | null | undefined): boolean {
  return typeof status === 'number' && isHttp2xx(Math.floor(status))
}

/**
 * C60-1FILE-PUBLICNESS: one request body as the wire carried it (`stepRequestBody`: raw text first, a pre-parsed record
 * only when it re-serializes losslessly), read by the view's own decoder (`decodeRawWireJson`). `repeated`: the raw
 * text repeats a JSON key (BH67: the record's last-wins fold hides a first-wins server's reading); `lost`: a record that
 * may have lost wire identity (an integer past 2^53), a body at the registered ceiling, or JSON text past the codec's
 * parse bound. Neither has a single reading.
 */
type WireRequestBody =
  | { readonly kind: 'none' }
  | { readonly kind: 'json'; readonly text: string; readonly value: unknown }
  | { readonly kind: 'text' | 'repeated'; readonly text: string }
  | { readonly kind: 'lost' }
const NO_BODY: WireRequestBody = Object.freeze({ kind: 'none' })
const LOST_BODY: WireRequestBody = Object.freeze({ kind: 'lost' })

function wireRequestBody(c: ProbeValueCarrier): WireRequestBody {
  const text = stepRequestBody({ step: c })
  if (text === null) return LOST_BODY
  const trimmed = text.trim()
  if (trimmed === '') return NO_BODY
  // R3-05: JSON text past the codec's parse bound decodes as the `#oversized_body` REST operation (no GraphQL/RPC op,
  // never a read), so a padded anonymous witness would stop overlapping the probe: no single codec reading (lost).
  if (trimmed.length > MAX_JSON_PARSE_CHARS && (trimmed[0] === '{' || trimmed[0] === '['))
    return LOST_BODY
  if (repeatsJsonKey(text)) return { kind: 'repeated', text }
  const wireBytes = new TextEncoder().encode(text).length
  const decoded = decodeRawWireJson({
    kind: 'raw_wire',
    text,
    wireBytes,
    declaredBytes: null,
    captureTruncated: false,
  })
  if (decoded.ok) return { kind: 'json', text, value: decoded.value }
  return decoded.reason === 'json_malformed' ? { kind: 'text', text } : LOST_BODY
}

const hasSingleReading = (b: WireRequestBody): boolean => b.kind !== 'repeated' && b.kind !== 'lost'
const wireText = (b: WireRequestBody): string | undefined => ('text' in b ? b.text : undefined)

/**
 * R3-05: a step's body as the codec reads it. A JSON object body whose codec operation over the wire text differs from
 * its operation over the one JSON reading (a content type that relabels the JSON envelope) has no single operation
 * reading, so it is `lost`: a witness keeps its same-route veto and a probe stays publicness-unproven.
 */
function stepWireBody(step: ImpactStep): WireRequestBody {
  const b = wireRequestBody(step)
  if (b.kind !== 'json' || typeof b.value !== 'object' || b.value === null) return b
  const req = {
    origin: step.origin,
    method: step.method,
    path: step.pathAndQuery ?? step.route ?? '/',
    headers: step.requestHeaders ?? undefined,
  }
  // Two readings of one step's own body (no partner selection): one operation, or none provable.
  const readings = new Set(
    [b.text, b.value].map(body => {
      const d = decodeProtocolRequest({ ...req, body })
      return `${d.isReadOperation ? 'read' : 'write'}\u0000${d.operationKey}`
    }),
  )
  return readings.size === 1 ? b : LOST_BODY
}
const bodyLost = (step: ImpactStep): boolean => stepWireBody(step).kind === 'lost'

/** C60: a probe body with no single wire reading names no provable operation, so its publicness is unproven. */
function unreadProbeReason(probe: ImpactStep): string | null {
  const b = stepWireBody(probe)
  if (hasSingleReading(b)) return null
  const why =
    b.kind === 'lost'
      ? 'a record that may have lost wire identity, an oversized body or a relabeled envelope'
      : 'a repeated JSON key'
  return `the probe request body has no single wire reading (${why}), so the probed operation's publicness is unproven (fail-closed)`
}

/** The codec reads the wire text (a repeated key: the codec's own fold, as before); a lost body decodes bodiless. */
function toStepReqInput(step: ImpactStep): ProtocolRequestInput {
  return {
    origin: step.origin,
    method: step.method,
    path: step.pathAndQuery ?? step.route ?? '/',
    headers: step.requestHeaders ?? undefined,
    body: wireText(stepWireBody(step)),
  }
}

function toStepResInput(step: ImpactStep): ProtocolResponseInput {
  return {
    status: step.status ?? 0,
    headers: step.responseHeaders ?? undefined,
    body: typeof step.body === 'string' ? step.body : undefined,
    json: step.json,
  }
}

function decodeStepRequest(step: ImpactStep): DecodedOperation {
  return decodeProtocolRequest(toStepReqInput(step))
}

function decodeStepResponse(step: ImpactStep, dReq?: DecodedOperation): DecodedResponse {
  return decodeProtocolResponse(dReq ?? decodeStepRequest(step), toStepResInput(step))
}

/** C60: a lost body's operation is unknown, so it reads as a read (veto side: a witness; credit side: never a write). */
function isStepReadOp(step: ImpactStep, dReq?: DecodedOperation): boolean {
  return bodyLost(step) || isProtocolReadOperation(dReq ?? decodeStepRequest(step))
}

function isStepSemanticSuccess(step: ImpactStep, dReq?: DecodedOperation): boolean {
  if (!isSuccessStatus(step.status)) return false
  const req = dReq ?? decodeStepRequest(step)
  const res = decodeStepResponse(step, req)
  return req.transport === 'rest' ? !isSemanticDenial(res) : isSemanticSuccess(res)
}

function isAnonPublicCandidateSuccess(step: ImpactStep, dReq?: DecodedOperation): boolean {
  if (!isSuccessStatus(step.status)) return false
  const req = dReq ?? decodeStepRequest(step)
  const res = decodeStepResponse(step, req)
  if (req.transport === 'rest') return !isSemanticDenial(res)
  if (req.transport === 'graphql' || req.transport === 'trpc' || req.transport === 'jsonrpc') {
    return isSemanticSuccess(res) || res.hasSubstantiveData
  }
  return isSemanticSuccess(res)
}

function normRoute(step: Pick<ImpactStep, 'route' | 'pathAndQuery'>): string {
  const raw = step.route ?? step.pathAndQuery ?? ''
  return raw.split('?')[0]!.split('#')[0]!.replace(/\/+$/, '').toLowerCase()
}

function sameRouteSteps(a: ImpactStep, b: ImpactStep): boolean {
  const ar = normRoute(a)
  const br = normRoute(b)
  return ar !== '' && ar === br
}

/**
 * Logical operation parity: multiplexed protocols scope owner-reference comparisons strictly to `operationKey`. C60: a
 * lost body on `a` (a witness; `deniedControlSteps` drops unread controls first) names an unknown operation on its route.
 */
function sameOperationSteps(
  a: ImpactStep,
  b: ImpactStep,
  aReq?: DecodedOperation,
  bReq?: DecodedOperation,
): boolean {
  const da = aReq ?? decodeStepRequest(a)
  const db = bReq ?? decodeStepRequest(b)
  if (!bodyLost(a) && (da.transport !== 'rest' || db.transport !== 'rest')) {
    return da.transport === db.transport && da.operationKey === db.operationKey
  }
  return sameRouteSteps(a, b)
}

/** B4: anonymous public-route overlap (batches split, fragments resolved, root fields vs probe data fields). */
function anonOverlapsProbeOperation(
  anonStep: ImpactStep,
  probe: ImpactStep,
  anonReq?: DecodedOperation,
  probeReq?: DecodedOperation,
): boolean {
  const da = anonReq ?? decodeStepRequest(anonStep)
  const db = probeReq ?? decodeStepRequest(probe)
  // C60: a lost witness body names an unknown operation on its route, so a same-route witness keeps its veto.
  if (!bodyLost(anonStep) && (da.transport !== 'rest' || db.transport !== 'rest')) {
    return protocolOperationsOverlapForPublicVeto(
      toStepReqInput(anonStep),
      toStepResInput(anonStep),
      toStepReqInput(probe),
      toStepResInput(probe),
    )
  }
  return sameRouteSteps(anonStep, probe)
}

function stepActorTenants(actor: Pick<ActorIdentity, 'tenant' | 'tenants'>): Set<string> {
  const out = new Set<string>()
  if (actor.tenant) out.add(actor.tenant.toLowerCase())
  for (const t of actor.tenants ?? []) if (t) out.add(t.toLowerCase())
  return out
}

function stepActorsShareTenant(
  a: Pick<ActorIdentity, 'tenant' | 'tenants'>,
  b: Pick<ActorIdentity, 'tenant' | 'tenants'>,
): boolean {
  const left = stepActorTenants(a)
  if (left.size === 0) return false
  const right = stepActorTenants(b)
  for (const t of left) if (right.has(t)) return true
  return false
}

function matchesLocalCanary(
  value: string,
  extra?: ReadonlyArray<string | RegisteredCanaryMarker> | null,
): boolean {
  if (!value || !extra || extra.length === 0) return false
  for (const raw of extra) {
    const needle = typeof raw === 'string' ? raw.trim() : raw.value.trim()
    if (needle && value.includes(needle)) return true
  }
  return false
}

export function isOwnerBoundIdentityLocal(
  leaf: string,
  value: string,
  reference: Pick<ImpactStep, 'actor'> | null | undefined,
  canaryMarkers: ReadonlyArray<string | RegisteredCanaryMarker> | null | undefined,
  matchCanary?: (
    value: string,
    extra?: ReadonlyArray<string | RegisteredCanaryMarker> | null,
  ) => unknown,
): boolean {
  if (
    matchCanary
      ? matchCanary(value, canaryMarkers) !== null
      : matchesLocalCanary(value, canaryMarkers)
  )
    return true
  if (reference && reference.actor.handle === null) return false
  if (PRINCIPAL_IDENTITY_FIELD_RE.test(leaf)) return true
  if (ATTRIBUTION_FIELD_RE.test(leaf)) {
    const normalized = deRedactIdentityValue(value.trim())
    if (EMAIL_VALUE_RE.test(normalized)) return true
    if (reference) {
      const refHandle = reference.actor.handle?.toLowerCase() ?? null
      const refTenant = reference.actor.tenant?.toLowerCase() ?? null
      if (
        (refHandle !== null && normalized === refHandle) ||
        (refTenant !== null && normalized === refTenant)
      )
        return true
    }
  }
  return false
}

function payloadKey(step: ImpactStep): string | null {
  if (step.json !== undefined && step.json !== null && typeof step.json === 'object') {
    const flat = flattenJson(step.json)
    if (flat.size === 0) return null
    return `json:${[...flat.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([k, v]) => `${k}=${v}`)
      .join('\u0000')}`
  }
  if (typeof step.body === 'string' && step.body.trim().length > 0)
    return `body:${step.body.trim()}`
  return null
}

function listingLeaves(steps: readonly ImpactStep[]): Set<string> {
  const leaves = new Set<string>()
  for (const step of steps) {
    const dReq = decodeStepRequest(step)
    if (!isStepReadOp(step, dReq) || !isStepSemanticSuccess(step, dReq) || step.json === undefined)
      continue
    const flat = flattenJson(step.json)
    if (![...flat.keys()].some(path => path.includes('['))) continue
    for (const path of flat.keys()) {
      const leaf = (
        path
          .replace(/\[\d+\]/g, '')
          .split('.')
          .pop() ?? ''
      ).toLowerCase()
      if (leaf) leaves.add(leaf)
    }
  }
  return leaves
}

function hasPayload(step: ImpactStep): boolean {
  if (step.json !== undefined && step.json !== null) return true
  return typeof step.body === 'string' && step.body.trim().length > 0
}

const leafOf = (path: string): string =>
  path
    .replace(/\[\d*\]/g, '')
    .split('.')
    .pop() ?? ''
const served = (st: ImpactStep): string[] =>
  isSuccessStatus(st.status) ? leaves(st.json).map(([, v]) => v) : []
const tenantsOf = (steps: readonly ImpactStep[]): string[] =>
  steps.flatMap(st => [...stepActorTenants(st.actor)])
/** Request echo over the wire text (a repeated key echoes every copy); a lost body may echo anything (fail closed). */
function requestEchoes(st: ImpactStep): (value: string) => boolean {
  const b = wireRequestBody(st)
  if (b.kind === 'lost') return () => true
  const pathAndQuery = st.pathAndQuery ?? st.route ?? null
  const echo = normalizeRequestCarrier(
    { pathAndQuery, requestBody: wireText(b) ?? null },
    { strictJson: false },
  ).combinedDecoded.toLowerCase()
  return value => echo.includes(value)
}

/**
 * Value-grounded victim set (no field names): victim handles + values served to a victim that no probe-principal or
 * anonymous control also got, minus own handle, topology tenants and echoes. `addressed`: the probe's path/body targets one.
 */
function victimValues(
  probe: ImpactStep,
  steps: readonly ImpactStep[],
  isVictim: (a: ActorIdentity) => boolean,
) {
  const own = new Set([normVal(probe.actor.handle), ...tenantsOf(steps)]),
    seen = new Set<string>(),
    out = new Set<string>()
  for (const st of steps.filter(x => x !== probe)) {
    const text = st.json === undefined && isSuccessStatus(st.status) ? [normVal(st.body)] : []
    if (isVictim(st.actor))
      for (const v of [normVal(st.actor.handle), ...served(st), ...text]) out.add(v)
    else if (st.arm === 'control') for (const v of served(st)) seen.add(v)
  }
  const only = [...out].filter(v => isContentValue(v) && !own.has(v) && !seen.has(v)),
    echoes = requestEchoes(probe)
  const tokensOf = (st: ImpactStep): string[] => {
    const b = wireRequestBody(st)
    const sent = b.kind === 'json' ? leaves(b.value).map(([, v]) => v) : []
    return [...(st.pathAndQuery ?? st.route ?? '').split(/[/?&=#;]/), ...sent].map(normVal)
  }
  // H-P0-1: a token a victim's own request also carries (a collection segment such as a JSON:API `type`) is shared
  // route structure every principal sends, never a victim-only id the probe learned and addressed. C60: a victim body
  // with no single reading may carry any token, so the probe addresses none.
  const victimSteps = steps.filter(st => st !== probe && isVictim(st.actor))
  const victimSent = new Set(victimSteps.flatMap(tokensOf))
  const victimUnread = victimSteps.some(st => !hasSingleReading(wireRequestBody(st)))
  const tokens = new Set(victimUnread ? [] : tokensOf(probe).filter(v => !victimSent.has(v)))
  // R3-05: a JSON record that never carries the addressed value back (a cursor/filter naming a victim id) is own rows.
  const got = probe.json && typeof probe.json === 'object' ? new Set(served(probe)) : null
  return {
    values: new Set(only.filter(v => !echoes(v))),
    addressed: only.some(v => tokens.has(v) && (got === null || got.has(v))),
  }
}

/** RT-authz #6 (self-read): the record carries the probe persona's own handle value and no value bound to another persona. */
export function probeOwnsServedRecord(probe: ImpactStep, steps: readonly ImpactStep[]): boolean {
  const me = isAnonymousActor(probe.actor) ? '' : normVal(probe.actor.handle),
    got = leaves(probe.json).map(([, v]) => v)
  const victim = victimValues(
    probe,
    steps,
    a => !isAnonymousActor(a) && normVal(a.handle) !== me,
  ).values
  return me !== '' && got.includes(me) && !got.some(v => victim.has(v))
}

/** RT-authz #4: the record carries the probe's own tenant value and no other tenant (topology or own-tenant column) value. */
export function responseScopedToOwnTenant(
  probe: ImpactStep,
  steps: readonly ImpactStep[],
  resourceTenant?: string | null,
): boolean {
  const own = stepActorTenants(probe.actor),
    got = leaves(probe.json).map(([, v]) => v),
    all = new Set([normVal(resourceTenant), ...tenantsOf(steps)])
  return (
    got.some(v => own.has(v)) &&
    !got.some(v => all.has(v) && !own.has(v)) &&
    [...tenantColumnValues(probe.json, own)].every(v => own.has(v))
  )
}

/** RT-authz #7: tenant-wide (non-principal) values: topology tenants, request echoes, values a peer/anonymous control got. */
export function isTenantWideValue(
  probe: ImpactStep,
  steps: readonly ImpactStep[],
  resourceTenant?: string | null,
): (value: string) => boolean {
  const echoes = requestEchoes(probe),
    wide = new Set([
      normVal(resourceTenant),
      ...tenantsOf(steps),
      ...steps.flatMap(st =>
        st !== probe &&
        st.arm === 'control' &&
        (isAnonymousActor(st.actor) || stepActorsShareTenant(st.actor, probe.actor))
          ? served(st)
          : [],
      ),
    ])
  return value => wide.has(normVal(value)) || echoes(normVal(value))
}

/** Values at every index-free position holding one of `anchors` (a collection's tenant column, located by value). */
export function tenantColumnValues(json: unknown, anchors: ReadonlySet<string>): Set<string> {
  const flat = leaves(json),
    cols = new Set(flat.filter(([p, v]) => p.includes('[]') && anchors.has(v)).map(([p]) => p))
  return new Set(flat.filter(([p, v]) => cols.has(p) && !TRIVIAL_VALUES.has(v)).map(([, v]) => v))
}

/** R3-05 review: a 2xx denial/error envelope (`ok:false`, `errors[]` without data) or null `data`/`result` serves no record. */
export function stepServesRecord(step: ImpactStep): boolean {
  const j = (step.json ?? {}) as { data?: unknown; result?: unknown },
    out = decodeStepResponse(step).outcome
  return (
    isSuccessStatus(step.status) &&
    hasSingleReading(wireRequestBody(step)) && // C60: an unread request body serves no provable record
    j.data !== null &&
    j.result !== null &&
    (out === 'ok' ||
      (out === 'error' &&
        [j.data, j.result].some(
          v => !!v && typeof v === 'object' && Object.values(v).some(x => x !== null),
        )))
  )
}

/**
 * RT-authz #2: a served cross-tenant record binds the victim only via a non-envelope content value that is victim-bound
 * (handle, victim-tenant canary, victim-control-only value) or, when the probe addressed a victim-only id, any non-echo,
 * non-tenant-wide content value. Envelope keys and GraphQL reserved `__` fields are protocol structure, not content.
 * R3-05: on an object-ID-free read (`objectScoped: false`, no victim-only value addressed) every principal reads its own
 * view, so only a victim-tenant canary or victim write provenance binds (`owner-binding.ts`), never shared values.
 */
export function crossTenantReadBindsVictimRecord(
  probe: ImpactStep,
  ctx: {
    steps: readonly ImpactStep[]
    objectScoped: boolean
    canaryMarkers?: ReadonlyArray<string | RegisteredCanaryMarker> | null
    matchCanary?: (
      value: string,
      extra?: ReadonlyArray<string | RegisteredCanaryMarker> | null,
    ) => RegisteredCanaryMarker | null
  },
): { bound: boolean; reason: string } {
  if (!stepServesRecord(probe))
    return {
      bound: false,
      reason: 'the probe 2xx is a semantic denial/error envelope, not a served record',
    }
  const own = stepActorTenants(probe.actor),
    echoes = requestEchoes(probe),
    wide = isTenantWideValue(probe, ctx.steps),
    body = normVal(probe.body)
  const isVictim = (a: ActorIdentity): boolean =>
    !isAnonymousActor(a) &&
    a.handle !== probe.actor.handle &&
    !stepActorsShareTenant(a, probe.actor)
  const { values, addressed } = victimValues(probe, ctx.steps, isVictim)
  const canary = (v: string): boolean => {
    const t = normVal(ctx.matchCanary?.(v, ctx.canaryMarkers)?.tenant)
    return t !== '' && !own.has(t)
  }
  const structural = (p: string): boolean => {
    const k = leafOf(p)
    return k.startsWith('__') || isSubstantiveMetaKey(k)
  }
  if (!ctx.objectScoped && !addressed) {
    const isWrite = (st: ImpactStep): boolean => !isStepReadOp(st) && isStepSemanticSuccess(st)
    const written = victimWrittenValues({ probe, steps: ctx.steps, isVictim, isWrite })
    const excluded = (p: string, v: string): boolean => structural(p) || echoes(v)
    return {
      bound: objectFreeReadBindsVictim({ probe, written, isVictimCanary: canary, excluded }),
      reason:
        'the object-ID-free (self-scoped) probe read carries no victim-tenant canary and no record of victim-written values; ' +
        "values shared by two principals' own views are not cross-tenant ownership evidence",
    }
  }
  const binds = (v: string): boolean =>
    isContentValue(v) && !echoes(v) && (values.has(v) || canary(v) || (addressed && !wide(v)))
  const bound =
    probe.json && typeof probe.json === 'object'
      ? leaves(probe.json).some(([p, v]) => !structural(p) && binds(v))
      : binds(body) || [...values].some(v => v.length >= 4 && body.includes(v))
  return {
    bound,
    reason:
      'the probe 2xx carries no record content bound to the victim (only metadata, own identity, denial tokens or echoes)',
  }
}

/**
 * Decode raw wire JSON from `step.body` framed exactly as the host seals `step.json` (`frameResponseWireBody` over the
 * step's own method / status / target / header planes): a broker cut mark, a declared-length mismatch, interim or
 * bodiless framing all read as a cut envelope; an unread status is never a complete body.
 */
export function decodeStepBodyJson(step: ImpactStep) {
  if (typeof step.body !== 'string') return null
  const trimmed = step.body.trim()
  if (trimmed.length === 0) return null
  // An unread status frames under no RFC 9110 rule: the capture flag dominates, so it never reads as complete.
  const framed =
    step.status === null
      ? frameResponseWireBody(step.body, undefined, stepResponseFrame(step, 0), true)
      : frameResponseWireBody(step.body, undefined, stepResponseFrame(step, step.status), false)
  return { trimmed, decoded: decodeRawWireJson(framed) }
}

/** The step's final-hop frame, read with the host's own plane mapping (`HostFactLog.toImpactStep` drops empty planes). */
const stepResponseFrame = (step: ImpactStep, status: number) => ({
  method: step.method.toUpperCase(),
  status,
  target: step.pathAndQuery ?? step.route ?? '/',
  requestHeaders: Object.entries(step.requestHeaders ?? {}),
  responseHeaders: Object.entries(step.responseHeaders ?? {}),
})

/** QA-05ED S6a: a body repeating a key (two readings) or not completely framed has no single reading, whatever `json` says. */
export function stepBodyAmbiguous(step: ImpactStep): boolean {
  const raw = decodeStepBodyJson(step)
  return (
    raw !== null &&
    !raw.decoded.ok &&
    (raw.decoded.reason === 'json_duplicate_key' || raw.decoded.reason === 'envelope_truncated')
  )
}

export function isAnonymousActor(actor: ActorIdentity): boolean {
  const handle = (actor.handle ?? '').trim().toLowerCase()
  const hasHandle =
    handle.length > 0 && !/^(?:anonymous|anon|unauthenticated|none|public)$/.test(handle)
  return !hasHandle && (actor.tenant ?? null) === null
}

/** True when an `OracleSpec` declares `publicnessPolicy: 'non_public_required'`. */
export function specRequiresNonPublic(spec: OracleSpec): boolean {
  return spec.publicnessPolicy === 'non_public_required'
}

/**
 * Evidence-based publicness: a surface readable without authentication, or one where a non-owner receives the owner
 * reference's payload (without binding an owner-scoped identity or canary), is publicly readable.
 */
export function assessPublicness(args: {
  steps: readonly ImpactStep[]
  probe: ImpactStep
  canaryMarkers?: ReadonlyArray<string | RegisteredCanaryMarker> | null | undefined
  matchCanary?:
    | ((value: string, extra?: ReadonlyArray<string | RegisteredCanaryMarker> | null) => unknown)
    | undefined
}): PublicnessAssessment {
  const { steps, probe, canaryMarkers, matchCanary } = args
  const unread = unreadProbeReason(probe)
  if (unread) return { public: true, reason: unread }
  const probeReq = decodeStepRequest(probe)
  if (!isStepReadOp(probe, probeReq) || !isStepSemanticSuccess(probe, probeReq))
    return { public: false, reason: '' }
  const sameRouteReads = steps.filter(step => {
    if (step === probe || step.json === undefined || step.json === null) return false
    const stepReq = decodeStepRequest(step)
    return (
      isStepReadOp(step, stepReq) &&
      isStepSemanticSuccess(step, stepReq) &&
      sameOperationSteps(step, probe, stepReq, probeReq)
    )
  })
  // No value-based exclusion here (`VALUE-BASED-CREDENTIAL-FREE` R3-05 review): an authenticated probe's differential
  // values include object selectors (`?id=x` vs a denied `?id=y`), so an anonymous same-object 2xx stays public.
  // Audit 15 (A1): an anonymous 2xx whose body was cut (or repeats a key) has no single reading; its whole body may be
  // the very payload, so losing its bytes never lifts the veto (a `json`-less read is otherwise skipped).
  const servedReading = (step: ImpactStep): 'read' | 'unread' | 'none' =>
    step.json !== undefined && step.json !== null
      ? 'read'
      : stepBodyAmbiguous(step)
        ? 'unread'
        : 'none'
  const anonymousRead = [
    probe,
    ...steps.filter(step => {
      if (step === probe) return false
      const reading = servedReading(step)
      if (reading === 'none') return false
      const stepReq = decodeStepRequest(step)
      return (
        isStepReadOp(step, stepReq) &&
        (reading === 'unread'
          ? isSuccessStatus(step.status)
          : isAnonPublicCandidateSuccess(step, stepReq)) &&
        anonOverlapsProbeOperation(step, probe, stepReq, probeReq)
      )
    }),
  ].find(step => isAnonymousActor(step.actor) && servedReading(step) !== 'none')
  if (anonymousRead) {
    return {
      public: true,
      referenceId: anonymousRead.id,
      reason: `an unauthenticated caller was served a payload on the same ${probeReq.transport !== 'rest' ? `operation (${probeReq.operationKey})` : 'route'} (${anonymousRead.id}), so the surface is publicly readable`,
    }
  }
  const probeKey = payloadKey(probe)
  if (!probeKey && probe.json === undefined) return { public: false, reason: '' }
  const references = sameRouteReads.filter(
    step =>
      step.arm === 'control' &&
      step.actor.handle !== probe.actor.handle &&
      (step.json !== undefined || typeof step.body === 'string') &&
      (step.pathAndQuery === undefined ||
        probe.pathAndQuery === undefined ||
        step.pathAndQuery === probe.pathAndQuery),
  )
  if (references.length === 0) return { public: false, reason: '' }
  const controlFlats = sameRouteReads
    .filter(
      step =>
        step.arm === 'control' &&
        step.json !== undefined &&
        step.json !== null &&
        typeof step.json === 'object',
    )
    .map(step => flattenJson(step.json))
  const listing = listingLeaves(steps)
  const probeFlat =
    probe.json !== undefined && probe.json !== null && typeof probe.json === 'object'
      ? flattenJson(probe.json)
      : null
  for (const reference of references) {
    if (stepActorsShareTenant(probe.actor, reference.actor)) continue
    const same = payloadKey(reference) === probeKey
    let differingOnlyPublic = false
    if (!same) {
      if (!probeFlat) continue
      const referenceFlat =
        reference.json !== undefined &&
        reference.json !== null &&
        typeof reference.json === 'object'
          ? flattenJson(reference.json)
          : null
      if (!referenceFlat) continue
      const differing = new Set<string>()
      for (const [path, value] of probeFlat)
        if (referenceFlat.get(path) !== value) differing.add(path)
      for (const path of referenceFlat.keys()) if (!probeFlat.has(path)) differing.add(path)
      const leaves = [...differing].map(path =>
        (
          path
            .replace(/\[\d+\]/g, '')
            .split('.')
            .pop() ?? ''
        ).toLowerCase(),
      )
      differingOnlyPublic =
        differing.size > 0 &&
        leaves.every(leaf => listing.has(leaf)) &&
        !leaves.some(leaf => PRINCIPAL_IDENTITY_FIELD_RE.test(leaf))
      if (!differingOnlyPublic) continue
    }
    const ownerBound = probeFlat
      ? [...probeFlat.entries()].some(([path, value]) => {
          if (!value || value === 'null') return false
          if (!controlFlats.some(flat => flat.get(path) === value)) return false
          const leaf = (
            path
              .replace(/\[\d+\]/g, '')
              .split('.')
              .pop() ?? ''
          ).toLowerCase()
          return isOwnerBoundIdentityLocal(leaf, value, reference, canaryMarkers, matchCanary)
        })
      : false
    if (ownerBound) continue
    return {
      public: true,
      referenceId: reference.id,
      reason: differingOnlyPublic
        ? `the ${probe.actor.handle ? 'non-owner' : 'anonymous'} response matches the owner reference ${reference.id} on the same route except for fields the public listing already exposes, so the resource is publicly readable (publicness), not an access-control crossing`
        : `the ${probe.actor.handle ? 'non-owner' : 'anonymous'} response is identical to the owner reference ${reference.id} on the same route, so the resource is publicly readable (publicness), not an access-control crossing`,
    }
  }
  return { public: false, reason: '' }
}

const PUBLICNESS_RUN_CAP_DEFAULT = 64
const PUBLICNESS_RUN_CAP_CEILING = 512
const PUBLICNESS_ROUTE_CAP_DEFAULT = 2
const PUBLICNESS_ROUTE_CAP_CEILING = 8
const PUBLICNESS_RUN_CAP_ENV_KEY = 'KOVO_MAX_PUBLICNESS_REPLAYS_PER_RUN'
const PUBLICNESS_ROUTE_CAP_ENV_KEY = 'KOVO_MAX_PUBLICNESS_REPLAYS_PER_ROUTE'

function resolvePureBoundedCap(
  override: number | undefined,
  envKey: string,
  defaultVal: number,
  ceiling: number,
  env?: Readonly<Record<string, string | undefined>>,
): number {
  const fromOverride =
    typeof override === 'number' && Number.isFinite(override) ? Math.floor(override) : undefined
  const rawEnv = env?.[envKey]
  const fromEnv =
    rawEnv !== undefined && /^\d+$/.test(rawEnv.trim()) ? Number(rawEnv.trim()) : undefined
  const chosen = fromOverride ?? fromEnv ?? defaultVal
  return Math.max(0, Math.min(ceiling, chosen))
}

/** Per-run, per-route finite publicness replay budget (`R3-17`; pure, Cut C2; `prod_readonly`: bounded GET/HEAD only). */
export class PublicnessReplayBudgetLedger {
  private readonly runCounts = new Map<string, number>()
  private readonly routeCounts = new Map<string, number>()
  private readonly env?: Readonly<Record<string, string | undefined>> | undefined
  private readonly maxPerRunOverride?: number | undefined
  private readonly maxPerRouteOverride?: number | undefined

  constructor(
    options: {
      maxPerRun?: number
      maxPerRoute?: number
      env?: Readonly<Record<string, string | undefined>>
    } = {},
  ) {
    this.maxPerRunOverride = options.maxPerRun
    this.maxPerRouteOverride = options.maxPerRoute
    this.env = options.env
  }

  private resolveCaps(): { runCap: number; routeCap: number } {
    return {
      runCap: resolvePureBoundedCap(
        this.maxPerRunOverride,
        PUBLICNESS_RUN_CAP_ENV_KEY,
        PUBLICNESS_RUN_CAP_DEFAULT,
        PUBLICNESS_RUN_CAP_CEILING,
        this.env,
      ),
      routeCap: resolvePureBoundedCap(
        this.maxPerRouteOverride,
        PUBLICNESS_ROUTE_CAP_ENV_KEY,
        PUBLICNESS_ROUTE_CAP_DEFAULT,
        PUBLICNESS_ROUTE_CAP_CEILING,
        this.env,
      ),
    }
  }

  /** Attempt to admit a single publicness replay request for `(runId, method, route, environmentMode)`. */
  admit(input: {
    runId: string
    method: string
    route: string
    environmentMode?: PublicnessReplayEnvironmentMode
  }): PublicnessReplayTelemetry {
    const environmentMode: PublicnessReplayEnvironmentMode =
      input.environmentMode ?? 'prod_readonly'
    const { runCap, routeCap } = this.resolveCaps()
    const runKey = input.runId.trim()
    if (!runKey) {
      return {
        allowed: false,
        skippedReason: 'missing_run_id',
        truncated: false,
        runCount: 0,
        runCap,
        routeCount: 0,
        routeCap,
        environmentMode,
      }
    }
    const routeKey = `${runKey}::${input.route.split('?')[0]!.replace(/\/+$/, '').toLowerCase() || '/'}`
    const runCount = this.runCounts.get(runKey) ?? 0
    const routeCount = this.routeCounts.get(routeKey) ?? 0

    if (!isBodilessReadMethod(input.method)) {
      return {
        allowed: false,
        skippedReason:
          environmentMode === 'prod_readonly' ? 'prod_readonly_non_read_method' : 'non_read_method',
        truncated: false,
        runCount,
        runCap,
        routeCount,
        routeCap,
        environmentMode,
      }
    }
    if (runCount >= runCap) {
      return {
        allowed: false,
        skippedReason: 'budget_exhausted_run',
        truncated: true,
        runCount,
        runCap,
        routeCount,
        routeCap,
        environmentMode,
      }
    }
    if (routeCount >= routeCap) {
      return {
        allowed: false,
        skippedReason: 'budget_exhausted_route',
        truncated: true,
        runCount,
        runCap,
        routeCount,
        routeCap,
        environmentMode,
      }
    }
    this.runCounts.set(runKey, runCount + 1)
    this.routeCounts.set(routeKey, routeCount + 1)
    return {
      allowed: true,
      skippedReason: null,
      truncated: false,
      runCount: runCount + 1,
      runCap,
      routeCount: routeCount + 1,
      routeCap,
      environmentMode,
    }
  }

  getRunUsage(runId: string): number {
    const key = runId.trim()
    return key ? (this.runCounts.get(key) ?? 0) : 0
  }

  delete(runId?: string): void {
    if (runId === undefined) {
      this.runCounts.clear()
      this.routeCounts.clear()
      return
    }
    const key = runId.trim()
    if (!key) return
    this.runCounts.delete(key)
    for (const rk of [...this.routeCounts.keys()]) {
      if (rk.startsWith(`${key}::`)) this.routeCounts.delete(rk)
    }
  }
}

/** Request elements compared by the value-based credential-free check (`ImpactStep`, `ControlLegitimacyExchange`). */
export interface ProbeValueCarrier {
  readonly requestHeaders?: Readonly<Record<string, string>> | null
  readonly pathAndQuery?: string | null
  readonly requestJson?: unknown
  readonly requestBody?: string | null
}

/** Sent request values: non-transport header `name=value`, query pair, top-level JSON body field (or whole body). */
function sentValues(c: ProbeValueCarrier): Set<string> {
  const out = new Set<string>()
  for (const [k, v] of Object.entries(c.requestHeaders ?? {})) {
    const name = k.trim().toLowerCase()
    if (isNonTransportRequestHeader(name)) out.add(`h\u0000${name}\u0000${v.trim()}`)
  }
  const pq = c.pathAndQuery ?? ''
  const qi = pq.indexOf('?')
  if (qi >= 0) {
    const query = pq.slice(qi + 1).split('#')[0]!
    for (const [k, v] of new URLSearchParams(query)) out.add(`q\u0000${k}\u0000${v}`)
  }
  const b = wireRequestBody(c)
  if (b.kind === 'json') {
    const j = b.value
    if (j !== null && typeof j === 'object' && !Array.isArray(j)) {
      for (const [k, v] of Object.entries(j)) out.add(`f\u0000${k}\u0000${JSON.stringify(v)}`)
    } else out.add(`b\u0000${JSON.stringify(j)}`)
  } else if (b.kind === 'text') out.add(`r\u0000${b.text}`)
  else if (!hasSingleReading(b)) out.add(UNREAD_SENT_BODY)
  return out
}

/** C60: the body of a carrier with no single wire reading: it may have sent any body element (never a value itself). */
const UNREAD_SENT_BODY = 'u\u0000'
const isSentBodyValue = (v: string): boolean => v[1] === '\u0000' && 'fbr'.includes(v[0] ?? '-')

/** Element key of a `sentValues` entry: `kind + name` (`h`/`q`/`f`), or the whole-body kind slot (`b`/`r`). */
const sentValueKey = (v: string): string => {
  const kind = v.slice(0, v.indexOf('\u0000'))
  return kind === 'b' || kind === 'r' ? 'body' : v.slice(0, v.indexOf('\u0000', kind.length + 1))
}

/**
 * Probe-differential values (`VALUE-BASED-CREDENTIAL-FREE`): request values the probe sent whose element (header name,
 * query key, top-level body field) NO denied control sent at all. A key a denied control also sent with another value
 * is a value swap (an object selector such as `?id=y` vs the probe's `?id=x`), never a differential bypass value.
 * Empty without a denied control.
 */
export function probeDifferentialValues(
  probe: ProbeValueCarrier,
  deniedControls: readonly ProbeValueCarrier[],
): ReadonlySet<string> {
  if (deniedControls.length === 0) return new Set()
  const controlKeys = new Set<string>()
  let controlBodyUnread = false
  for (const c of deniedControls)
    for (const v of sentValues(c)) {
      if (v === UNREAD_SENT_BODY) controlBodyUnread = true
      else controlKeys.add(sentValueKey(v))
    }
  // C60: an unread denied-control body may carry every body element, so no body value separates the probe from it.
  return new Set(
    [...sentValues(probe)].filter(
      v =>
        v !== UNREAD_SENT_BODY &&
        !controlKeys.has(sentValueKey(v)) &&
        !(controlBodyUnread && isSentBodyValue(v)),
    ),
  )
}

/**
 * The one value-based credential-free rule: an exchange that re-carries any probe-differential value (a value that
 * separated the 2xx probe from its denied controls) is never a credential-free / public witness; its 2xx may be the
 * probe's own bypass value working. A request carrying none of them is judged on its credentials as before.
 */
export function recarriesProbeDifferentialValue(
  entry: ProbeValueCarrier,
  differential: ReadonlySet<string>,
): boolean {
  if (differential.size === 0) return false
  for (const v of sentValues(entry)) if (differential.has(v)) return true
  return false
}

/**
 * Auth-denied (`401/403`) control steps: the baseline for the probe's differential values. Empty unless >= 1 denied
 * control is bound to the probe's own decoded operation (a denial elsewhere separates nothing on this surface). Bound via
 * the evidence-binding `operation` delegate plus the decoded operation key and origin (this file cannot import
 * `bindEvidence`: import cycle). Otherwise unscoped on purpose: an extra denied control only shrinks the differential.
 */
function deniedControlSteps(steps: readonly ImpactStep[], probe: ImpactStep): ImpactStep[] {
  const denied = steps.filter(s => s !== probe && s.arm === 'control' && isHttpAuthDenied(s.status))
  const pReq = decodeStepRequest(probe)
  const bound = (s: ImpactStep): boolean => {
    const sReq = decodeStepRequest(s)
    return (
      hasSingleReading(wireRequestBody(s)) && // C60: an unread control body names no provable operation
      sameOperationSteps(s, probe, sReq, pReq) &&
      protocolOperationsAgree(sReq, pReq) &&
      sReq.operationKey === pReq.operationKey &&
      sReq.key.origin === pReq.key.origin
    )
  }
  return denied.some(bound) ? denied : []
}

const NO_ATTESTED_HEADERS: ReadonlySet<string> = new Set()
const NO_DIFFERENTIAL_VALUES: ReadonlySet<string> = new Set()
const SIGNED_OR_BYPASS_QUERY_RE =
  /[?&](?:sig|signature|hmac|mac|token|jwt|auth|access_token|id_token|api_key|apikey|x-amz-signature|x-goog-signature|bypass|impersonate|as_user)=/i

const lowerHeaderMap = (step: ImpactStep): Map<string, string> =>
  new Map(
    Object.entries(step.requestHeaders ?? {}).map(([k, v]) => [k.trim().toLowerCase(), v.trim()]),
  )

/**
 * Not a bare anonymous witness (`AUTH-BYPASS-STRUCTURAL-NON-TRANSPORT`, no bypass-name wordlist): it carries a principal
 * credential (canonical custody vocabulary), or replays a non-empty non-transport header byte-identical to the probe's
 * (its 2xx may be the probe's own credential / bypass artifact working, not public access).
 */
function stepCarriesAuthOrSignatureArtifact(
  step: ImpactStep,
  probe: ImpactStep,
  differential: ReadonlySet<string>,
): boolean {
  if (!isAnonymousActor(step.actor)) return true
  if (recarriesProbeDifferentialValue(step, differential)) return true
  if (['cookie', 'bearer', 'header'].includes(step.actor.auth)) return true
  const probeHeaders = lowerHeaderMap(probe)
  for (const [k, v] of lowerHeaderMap(step)) {
    if (!v) continue
    if (isPrincipalCredentialHeader(k, NO_ATTESTED_HEADERS)) return true
    if (isNonTransportRequestHeader(k) && probeHeaders.get(k) === v) return true
  }
  if (step.pathAndQuery && SIGNED_OR_BYPASS_QUERY_RE.test(step.pathAndQuery)) return true
  return false
}

/** signed_url_mint request carrier over the wire text; `null` (no differential, the veto stands) for an unread body. */
function signedUrlCarrier(step: ImpactStep): NormalizedRequestCarrier | null {
  const b = wireRequestBody(step)
  if (!hasSingleReading(b)) return null
  return normalizeRequestCarrier({
    pathAndQuery: step.pathAndQuery ?? step.route ?? null,
    requestBody: wireText(b) ?? null,
    requestHeaders: step.requestHeaders ?? null,
  })
}

function hasAnonymousSameRoutePublicAccess(
  spec: OracleSpec,
  steps: readonly ImpactStep[],
  probe: ImpactStep,
): { public: boolean; referenceId?: string; reason: string } {
  const probeRoute = normRoute(probe)
  const probeReq = decodeStepRequest(probe)
  if (!probeRoute || !isStepSemanticSuccess(probe, probeReq)) return { public: false, reason: '' }
  const probeOpLabel = probeReq.transport !== 'rest' ? probeReq.operationKey : probeRoute
  const probeKey = payloadKey(probe),
    probeIsRead = isStepReadOp(probe, probeReq)
  const isUnauthBypassSurface =
    spec.id === 'impact:signed_url_mint' ||
    spec.id === 'auth_bypass' ||
    spec.id === 'v8:cryptographic_scope_replay'
  const isV8OrSignedOrDisclosure =
    spec.kind === 'v8_family' || isUnauthBypassSurface || spec.id === 'impact:disclosure'
  if (!isV8OrSignedOrDisclosure) return { public: false, reason: '' }

  const probeCarrier = spec.id === 'impact:signed_url_mint' ? signedUrlCarrier(probe) : null

  // Credential-free probes on unauth-bypass surfaces only: an authenticated probe's 2xx is not a bypass value working for
  // anonymous callers, and on other specs a re-carried object selector is not a bypass value (R3-05 review 2).
  const differential =
    isUnauthBypassSurface && isAnonymousActor(probe.actor)
      ? probeDifferentialValues(probe, deniedControlSteps(steps, probe))
      : NO_DIFFERENTIAL_VALUES
  for (const step of steps) {
    if (step === probe || step.id === probe.id) continue
    const stepReq = decodeStepRequest(step)
    if (!isAnonPublicCandidateSuccess(step, stepReq)) continue
    if (!anonOverlapsProbeOperation(step, probe, stepReq, probeReq)) continue
    if (stepCarriesAuthOrSignatureArtifact(step, probe, differential)) continue
    if (!hasPayload(step)) continue
    const sameVerb = step.method.toUpperCase() === probe.method.toUpperCase()
    const stepIsRead = bodyLost(step) ? probeIsRead : isStepReadOp(step, stepReq) // C60: a lost body keeps the veto
    if (!sameVerb && !stepIsRead) continue
    // SE-53-09: a bare anonymous read dismisses only a read probe (a GET 200 never vetoes a mutating probe on
    // its own); cross-verb reads still dismiss on an identical payload via `bodyMatches`. R3-05: a mutating
    // v8 probe is dismissed by a bare anonymous same-verb mutation 2xx (the write surface itself is public).
    const publicAccess = probeIsRead
      ? stepIsRead
      : !stepIsRead && sameVerb && spec.kind === 'v8_family'
    // signed_url_mint: an anonymous baseline mint is benign only under a probe traversal/separator differential (B2c).
    if (spec.id === 'impact:signed_url_mint' && probeCarrier) {
      const stepCarrier = signedUrlCarrier(step)
      if (
        stepCarrier &&
        hasTraversalOrSeparatorDifferential(stepCarrier, probeCarrier, 'single_param')
      )
        continue
    }
    const anonKey = payloadKey(step)
    const bodyMatches = Boolean(probeKey && anonKey && probeKey === anonKey)
    // B2c: on unauth-bypass surfaces a same-verb anonymous 2xx payload proves public access even if minted tokens differ.
    if (publicAccess || bodyMatches || (isUnauthBypassSurface && sameVerb)) {
      return {
        public: true,
        referenceId: step.id,
        reason: `${spec.id} dismissed (publicness): bare unauthenticated ${step.method.toUpperCase()} exchange ${step.id} succeeded with ${step.status} on ${probeOpLabel}, proving the surface is publicly accessible.`,
      }
    }
  }
  return { public: false, reason: '' }
}

function checkRecordedStepsPublicness(
  input: PublicnessStageInput,
  steps: readonly ImpactStep[],
  probe: ImpactStep,
): { public: boolean; reason: string; referenceId?: string } {
  const unread = unreadProbeReason(probe)
  if (unread) return { public: true, reason: `${input.spec.id} dismissed (publicness): ${unread}.` }
  const probeMayBeUnauthenticatedBypass =
    input.spec.id === 'auth_bypass' ||
    input.spec.id === 'v8:cryptographic_scope_replay' ||
    input.spec.id === 'impact:signed_url_mint'
  if (!probeMayBeUnauthenticatedBypass) {
    const core = assessPublicness({
      steps,
      probe,
      canaryMarkers: input.canaryMarkers,
      matchCanary: input.matchCanary,
    })
    if (core.public) {
      return {
        public: true,
        reason: `${input.spec.id} dismissed (publicness): ${core.reason}.`,
        ...(core.referenceId ? { referenceId: core.referenceId } : {}),
      }
    }
  }
  return hasAnonymousSameRoutePublicAccess(input.spec, steps, probe)
}

/**
 * `must_be_non_public` stage (`R3-17`) for every `non_public_required` spec (authorization, bfla, disclosure,
 * signed_url_mint, auth_bypass, v8 tenancy/revocation/scope-replay/pivot). Fails closed without a 2xx probe or on denied replay.
 */
export function evaluateMustBeNonPublicStage(input: PublicnessStageInput): PublicnessStageResult {
  if (!specRequiresNonPublic(input.spec)) {
    return {
      required: false,
      executed: true,
      passed: true,
      public: false,
      specId: input.spec.id,
      reason: 'Spec does not require non-publicness.',
    }
  }

  const probe =
    input.probe ?? input.steps.find(s => s.arm === 'probe' && isStepSemanticSuccess(s)) ?? null
  if (!probe) {
    return {
      required: true,
      executed: true,
      passed: false,
      public: false,
      specId: input.spec.id,
      reason: `${input.spec.id} rejected (must_be_non_public): no 2xx probe step available for required non-publicness check (fail-closed).`,
    }
  }

  let replayTelemetry: PublicnessReplayTelemetry | undefined
  let replayExecuted = false
  let replaySkipped = false
  let evaluatedSteps: readonly ImpactStep[] = input.steps

  if (input.replayBudget && (input.replayProbe || input.runId)) {
    replayTelemetry = input.replayBudget.admit({
      runId: input.runId ?? '',
      method: probe.method,
      route: probe.route ?? probe.pathAndQuery ?? '/',
      environmentMode: input.environmentMode ?? 'prod_readonly',
    })
    if (!replayTelemetry.allowed) {
      replaySkipped = true
      const failClosedOnDenied = input.failClosedOnReplayDenied ?? Boolean(input.replayProbe)
      if (failClosedOnDenied) {
        return {
          required: true,
          executed: true,
          passed: false,
          public: false,
          specId: input.spec.id,
          reason: `${input.spec.id} rejected (must_be_non_public): active publicness replay denied (${replayTelemetry.skippedReason ?? 'budget_denied'}).`,
          replayExecuted: false,
          replaySkipped: true,
          replayTelemetry,
        }
      }
    } else if (input.replayProbe) {
      const replayedStep = input.replayProbe({
        method: probe.method,
        route: probe.route ?? probe.pathAndQuery ?? '/',
      })
      replayExecuted = true
      if (replayedStep) {
        evaluatedSteps = [...input.steps, replayedStep]
      }
    }
  }

  if (!input.roleDifferential) {
    const verdict = checkRecordedStepsPublicness(input, evaluatedSteps, probe)
    if (verdict.public) {
      return {
        required: true,
        executed: true,
        passed: false,
        public: true,
        specId: input.spec.id,
        reason: verdict.reason,
        ...(verdict.referenceId ? { referenceId: verdict.referenceId } : {}),
        ...(replayTelemetry ? { replayExecuted, replaySkipped, replayTelemetry } : {}),
      }
    }
  }

  return {
    required: true,
    executed: true,
    passed: true,
    public: false,
    specId: input.spec.id,
    reason: replaySkipped
      ? `Non-publicness stage passed on recorded transcript (active replay skipped: ${replayTelemetry?.skippedReason ?? 'denied'}).`
      : 'Non-publicness stage passed.',
    ...(replayTelemetry ? { replayExecuted, replaySkipped, replayTelemetry } : {}),
  }
}
