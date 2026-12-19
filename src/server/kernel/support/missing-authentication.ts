/**
 * Pure R3-05 confirmation-kernel `missing_authentication` (`CWE-306`) auth-state differential.
 *
 * A protected, state-creating operation that an authenticated actor and a credential-free anonymous caller can BOTH
 * execute is missing authentication. An `auth_bypass` proof needs a denied control. This shape has no denial on the
 * probed operation by definition, so it must make up for that with positive host-recorded evidence. Every rule below
 * fails closed:
 *   1. the anonymous probe must succeed: an auth denial (401/403, auth redirect, an error-carrying body (never an
 *      empty `errors: []`), a 2xx the shared protocol fold reads as a non-success, or a non-PRG 2xx whose collapsed
 *      response structure does not contain the control's) rejects as `probe_denied` (the clean twin), never as a dead verifier;
 *   2. control = an authenticated 2xx actor, probe = a truly credential-free exchange (`isCredentiallessEntry`), on the
 *      same origin, same exact route and the same mutating method (POST/PUT/PATCH/DELETE; never a public GET);
 *   3. no credential-lifecycle shape: no credential-issuance or account enrollment / sign-in / recovery / health segment,
 *      no credential-bearing or unread probe body (a lossy record or a repeated JSON key folds a key away), and no session/token minted to the anonymous caller (login / signup / token
 *      grant are anonymous by design);
 *   4. persisted mutation evidence: the anonymous 2xx response carries a freshly minted resource identifier that is
 *      distinct from the control's id under the same key, absent from the probe request, and absent from every
 *      exchange recorded before the probe (a static `{ok:true}` or an echoed id is not persistence);
 *      or, for a same-target Post-Redirect-Get pair (both arms 302/303), an authenticated readback of the probe's
 *      host canary (`missing-authentication-prg.ts`); or, for a 2xx probe, the same sealed, strictly host-ordered
 *      before/after authenticated readback of the probe's own exact route path (`anonCanaryReadback`);
 *   5. non-public premise: a host-recorded credential-free 401/403 or 302/303/307/308 login/SSO bounce that is
 *      auth-dependent (a wire-authenticated replay of that same request apart from host-attested credentials is
 *      served a non-soft-denied 2xx; a 403 that blocks every caller proves nothing) on a same-verb direct sibling: a
 *      plain (no dot segment / escape) route with exactly the probe's parent namespace (at least two non-version
 *      segments), which proves that namespace authenticates this kind of operation (never a cross-verb or deeper
 *      sub-route: public write + private read is by design), plus the shared `must_be_non_public` stage (any other
 *      anonymous same-verb 2xx on the operation proves it public, and WRU-K3's `causal/anon-read-entitlement.ts`: a
 *      credential-free served read of the probe's own path showing the control's minted object proves it open intake).
 * Rules 2 (out-of-band carriers) and 3 live in `missing-authentication-lifecycle.ts`; a probe `Set-Cookie` is judged
 * only by the anon-carrier rule 8 post-probe witness (the minted session must stay refused as unauthenticated).
 * R3-05 review: "credential-free" is structural, never header-name based. The probe has no query, URL userinfo or
 * non-transport header, and no principal credential value (any request header value of a credentialed exchange, or any
 * session/token minted in a response) appears anywhere in its request. A version segment (`v1`) is not a namespace.
 * C101 M3: this differential confirms creates only. A probe that passes every rule above with a `PUT` / `PATCH` /
 * `DELETE` rejects `existing_entity_mutation`: an anonymous update or delete of an existing entity confirms only through
 * the causal `missing_authentication` family (`causal/anon-mutation-entitlement.ts`).
 */
import type { HostTranscriptEntry } from '../../composite-receipt.ts'
import { PUBLIC_ROUTE_RE } from '../../oracle-invariants.ts'
import type { ImpactStep } from '../ir/oracle-invariants-types.ts'
import { DEFAULT_ORACLE_SPEC_REGISTRY } from '../../oracle-spec.ts'
import { evaluateMustBeNonPublicStage } from '../../proof-kernel/publicness.ts'
import { TRANSPORT_HEADERS } from '../../proof-kernel/reflection.ts'
import type { ReceiptTranscriptEntry, ReceiptVerification } from '../../proof-receipt.ts'
import { isHttp2xx, isHttpAuthDenied } from '../fact-graph/predicates.ts'
import { isCredentiallessEntry } from '../invariants/credential-provenance.ts'
import {
  stepBodyFields,
  stepBodyJson,
  stepBodyText,
  UNREAD_BODY,
} from '../invariants/impact-step-custody.ts'
import { collectJsonLeavesBounded } from './bounded-json-walk.ts'
import { isCredentialIssuanceSegments } from './conversion-guards.ts'
import {
  anonymousCarriers,
  type AnonCarrierEntry,
  type AnonCarrierRules,
  type AnonWitnessOutcome,
  type AnonymousCarriers,
  type SealedBody,
  originKeyOf,
} from './missing-authentication-anon-carriers.ts'
import { missingAuthLifecycle } from './missing-authentication-lifecycle.ts'
import { clockSpanOf, strictlyBeforeByHostOrder } from './host-order.ts'
import {
  prgPersistenceWitness,
  prgRedirectPair,
  type PrgPersistence,
  type PrgTarget,
} from './missing-authentication-prg.ts'
import { bindEvidence, entryOperationRequirement } from './evidence-binding.ts'
import { decodeResponse, structureContained, type DecodedResponse } from './response-skeleton.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type { EvidenceView, TimelineEpoch } from '../evidence-view/types.ts'
import { foldTranscriptEntryOutcome, outcomeIsOk, type TypedOutcomeKind } from './typed-outcome.ts'
import {
  MISSING_AUTHENTICATION_LABEL,
  MUTATING_METHODS,
  ANON_MUTATION_METHODS,
  VERSION_SEG_RE,
  isMissingAuthenticationLabel,
  pathOf,
  routeOf,
  segmentsOf,
  parentOf,
  containsToken,
  malformedTrace,
  UNOBSERVED_BODY,
  operationOf,
  pathKeyOf,
  reject,
  isPlainPath,
  VOLATILE_HEADERS,
  HOST_PROVENANCE_KEYS,
  AUTH_STATE_ARM,
  type MissingAuthenticationAssessment,
  type ProbeDeniedBy,
  type HostProvenanceKey,
} from './missing-authentication-helpers.ts'
import { anonReadEntitlement } from '../causal/anon-read-entitlement.ts'
export { isMissingAuthenticationLabel, AUTH_STATE_ARM } from './missing-authentication-helpers.ts'
export type {
  MissingAuthenticationRejectCode,
  MissingAuthenticationAssessment,
} from './missing-authentication-helpers.ts'

const ANON_HANDLE_RE = /^(?:anon(?:ymous)?|guest|unauth(?:enticated)?|public)$/i
const MAX_JSON_DEPTH = 3
/** Response keys naming a freshly minted resource identifier (`id`, `uuid`, `documentId`, `document_id`, ...). */
const MINTED_ID_KEY_RE = /^(?:id|uuid|guid|[a-z][a-z0-9]*(?:_id|_uuid|Id|Uuid|ID))$/
/** Transport / telemetry / session identifiers: they rotate on every request and never prove persistence. */
const VOLATILE_ID_KEY_RE =
  /^(?:request|req|trace|span|correlation|session|csrf|xsrf|nonce|idempotency|build|deploy|version|client|device)[_-]?(?:id|uuid)$/i
const ERROR_ENVELOPE_KEY_RE = /^(?:error|errors)$/i
/** Credential-free redirects that may bounce an anonymous caller to a login sink (RFC 9110 302/303/307/308). */
const AUTH_BOUNCE_STATUSES: ReadonlySet<number> = new Set([302, 303, 307, 308])

export interface MissingAuthenticationInput {
  /** Every host-recorded exchange of the attempt (the sibling-guard premise may sit outside the cited pair). */
  readonly entries: readonly ReceiptTranscriptEntry[]
  readonly controlId?: string
  readonly probeId?: string
  readonly target?: { readonly method?: string; readonly pathAndQuery?: string }
}
const originKey = (origin: string | undefined): string =>
  (origin ?? '').trim().replace(/\/+$/, '').toLowerCase()

function parsedJson(step: ImpactStep): unknown {
  if (step.json !== undefined) return step.json
  if (typeof step.body !== 'string' || !step.body.trim()) return undefined
  try {
    return JSON.parse(step.body) as unknown
  } catch {
    return undefined
  }
}
const isAnonymousHandle = (handle: string | null | undefined): boolean =>
  !handle?.trim() || ANON_HANDLE_RE.test(handle.trim())
/** Rules 2-3 (`missing-authentication-lifecycle.ts`) over the shared kernel primitives. */
const {
  credentialLifecycleReason,
  isCredentialFree,
  nonTransport,
  outOfBandCredential,
  requestBodyFields,
  requestBodyText,
} = missingAuthLifecycle({
  anonymousHandle: isAnonymousHandle,
  credentialless: e => isCredentiallessEntry(e as HostTranscriptEntry),
  transportHeaderName: name => TRANSPORT_HEADERS.has(name),
  responseJson: parsedJson,
  bodyFields: stepBodyFields,
  bodyText: stepBodyText,
  bodyUnread: step => stepBodyJson(step) === UNREAD_BODY,
  issuanceSegments: isCredentialIssuanceSegments,
  publicRoute: route => PUBLIC_ROUTE_RE.test(route),
})

const originOfEntry = (e: ReceiptTranscriptEntry): string | null =>
  e.origin ?? e.step.origin ?? null

function sameOrigin(a: ReceiptTranscriptEntry, b: ReceiptTranscriptEntry): boolean {
  const ao = originKey(a.origin ?? a.step.origin),
    bo = originKey(b.origin ?? b.step.origin)
  return !ao || !bo || ao === bo
}

/**
 * Minted resource identifiers by key path (`id`, `data.id`, `document.documentId`, ...). Positive witness: only the
 * single-record spine (object entries within `MAX_JSON_DEPTH` object levels, no multi-element list), and an exhausted
 * walk mints nothing.
 */
function mintedIds(step: ImpactStep): Map<string, string> {
  const out = new Map<string, string>()
  const walk = collectJsonLeavesBounded(parsedJson(step))
  for (const l of walk.kind === 'ok' ? walk.value : []) {
    if (l.listed || l.depth > MAX_JSON_DEPTH + 1 || l.depth === 0 || l.path.endsWith(']')) continue
    if (
      typeof l.value === 'boolean' ||
      !MINTED_ID_KEY_RE.test(l.key) ||
      VOLATILE_ID_KEY_RE.test(l.key)
    )
      continue
    const v = String(l.value).trim()
    if (v && v !== '0' && v.toLowerCase() !== 'null') out.set(l.path, v)
  }
  return out
}

function stepText(step: ImpactStep): string {
  const json = parsedJson(step)
  return [
    step.body ?? '',
    json !== undefined ? JSON.stringify(json) : '',
    Object.values(step.responseHeaders ?? {}).join('\n'),
  ].join('\n')
}

function requestText(step: ImpactStep): string {
  const req = stepBodyFields(step)
  return [
    step.pathAndQuery ?? step.route ?? '',
    requestBodyText(step),
    req !== undefined ? JSON.stringify(req) : '',
  ].join('\n')
}

function headerNames(headers: Record<string, string> | null | undefined): Set<string> {
  return new Set(Object.keys(headers ?? {}).map(k => k.trim().toLowerCase()))
}

function isAuthenticated(entry: ReceiptTranscriptEntry, anon: AnonymousCarriers): boolean {
  if (isCredentialFree(entry, anon)) return false
  const wire = entry.wireCredentialProvenance
  return (
    !isAnonymousHandle(entry.step.actor.handle) ||
    Boolean(wire?.authenticated || wire?.personaHandle || wire?.session || entry.sessionId) ||
    ['cookie', 'bearer', 'header'].includes(entry.step.actor.auth)
  )
}

/** An error-envelope member that carries an error: any truthy value except an empty list (`errors: []` is none). */
const carriesError = (v: unknown): boolean => Boolean(v) && !(Array.isArray(v) && v.length === 0)

/**
 * Auth denial on a 2xx transport status: login HTML, or a JSON envelope carrying an error. C70-SIGNOFF a: an empty
 * `errors: []` list beside accepted data reports no error (GraphQL / REST envelopes always emit it); any non-empty
 * list, object or string still denies.
 */
function isSoftDenied(step: ImpactStep): boolean {
  if (/<input\b[^>]*type\s*=\s*["']?password/i.test(step.body ?? '')) return true
  const json = parsedJson(step)
  if (!json || typeof json !== 'object' || Array.isArray(json)) return false
  const keys = Object.keys(json as Record<string, unknown>)
  return keys.some(
    k => ERROR_ENVELOPE_KEY_RE.test(k) && carriesError((json as Record<string, unknown>)[k]),
  )
}
const foldsOk = (e: ReceiptTranscriptEntry): boolean => outcomeIsOk(foldTranscriptEntryOutcome(e))
/** Decoded response structure (`null` = empty body or past a registered walk ceiling: never contains anything). */
const skeletonOf = (step: ImpactStep): DecodedResponse | null =>
  decodeResponse(step.body ?? '', parsedJson(step))
/** A 2xx served to an authenticated reader: wire success, fold success and not soft-denied. */
const isServed2xx = (e: ReceiptTranscriptEntry): boolean =>
  isHttp2xx(e.step.status) && foldsOk(e) && !isSoftDenied(e.step)
const wireAuthed = (a: ReceiptTranscriptEntry): boolean =>
  !!a.wireCredentialProvenance?.authenticated && !a.wireCredentialProvenance.authMutated
const authed2xx =
  (anon: AnonymousCarriers) =>
  (e: ReceiptTranscriptEntry): boolean =>
    isAuthenticated(e, anon) && isServed2xx(e)

/** Rule-8 class of a typed-outcome kind (exhaustive: a 3xx may be a successful PRG, a 5xx a late commit). */
function anonWitnessOutcomeOf(kind: TypedOutcomeKind): AnonWitnessOutcome {
  switch (kind) {
    case 'unauthenticated':
      return 'unauthenticated'
    case 'forbidden':
    case 'not_found':
    case 'refused':
    case 'throttled':
      return 'uncommitted'
    case 'ok':
    case 'redirect':
    case 'error':
    case 'ambiguous':
      return 'other'
    default: {
      const unhandled: never = kind
      throw new TypeError(`unhandled typed outcome kind ${String(unhandled)}`)
    }
  }
}
const BODY_EPOCH: TimelineEpoch = Object.freeze({ id: 'missing-auth-anon-carriers' })
/**
 * Every entry's request body from one sealed view. Each step is forwarded whole (only the seal reads its body custody
 * fields), keyed by host position so a duplicate exchange id never aliases another entry's body. A step the seal
 * leaves out (status-less), a lossy record or a refused seal is unobserved, never an empty reading.
 */
function anonSealedBodies(entries: readonly AnonCarrierEntry[]): SealedBody[] {
  let view: EvidenceView
  try {
    view = sealLiveEvidenceView({
      kind: 'outcome_oracle_exchanges',
      epoch: BODY_EPOCH,
      custody: 'legacy_host_window',
      exchanges: entries.map((e, i) => ({
        ...e.step,
        exchangeId: `${i}`,
        seq: i,
        origin: e.origin ?? e.step.origin ?? null,
        pathAndQuery: e.step.pathAndQuery ?? '',
      })),
    })
  } catch (err) {
    if (err instanceof TypeError) return entries.map(() => UNOBSERVED_BODY)
    throw err
  }
  return entries.map((_, i): SealedBody => {
    const ref = view.ref(`${i}`)
    if ('kind' in ref) return UNOBSERVED_BODY
    const body = view.rawBodyText(ref, 'request')
    if (!('kind' in body)) return { kind: 'text', text: view.read(body) }
    return body.suffix === 'envelope_absent' ? { kind: 'none' } : UNOBSERVED_BODY
  })
}

/** The shared kernel primitives the anon-carrier leaf reads (injected: it imports no confirmation-kernel module). */
const ANON_KERNEL_PRIMITIVES: Pick<
  AnonCarrierRules,
  'credentialless' | 'wire2xx' | 'sameTarget' | 'issuesForProbe' | 'witnessOutcome' | 'sealedBodies'
> = {
  credentialless: e => isCredentiallessEntry(e as HostTranscriptEntry),
  wire2xx: isHttp2xx,
  sameTarget: (a, b) =>
    originKeyOf(a) === originKeyOf(b) &&
    a.step.method.toUpperCase() === b.step.method.toUpperCase() &&
    a.step.pathAndQuery === b.step.pathAndQuery &&
    bindEvidence([entryOperationRequirement(operationOf(a), operationOf(b))]).bound,
  // The probe's own request, addressed at the issuer's target, is still the probe's decoded operation.
  issuesForProbe: (issuer, probe) =>
    !!pathKeyOf(probe) &&
    pathKeyOf(issuer) === pathKeyOf(probe) &&
    !!originKeyOf(probe) &&
    originKeyOf(issuer) === originKeyOf(probe) &&
    bindEvidence([
      entryOperationRequirement(
        {
          origin: issuer.origin ?? issuer.step.origin ?? null,
          step: {
            ...probe.step,
            pathAndQuery: issuer.step.pathAndQuery ?? '',
            route: issuer.step.route ?? '/',
          },
        },
        operationOf(probe),
      ),
    ]).bound,
  witnessOutcome: e => anonWitnessOutcomeOf(foldTranscriptEntryOutcome(e).kind),
  sealedBodies: anonSealedBodies,
}

/** Credential-free 302/303/307/308 whose `Location` the shared protocol codec folds to a login/SSO sink. */
const isAuthSinkBounce = (e: ReceiptTranscriptEntry): boolean => {
  if (!AUTH_BOUNCE_STATUSES.has(e.step.status ?? 0)) return false
  const o = foldTranscriptEntryOutcome(e)
  return o.kind === 'redirect' && o.redirect === 'auth_sink'
}
const headerMap = (s: ImpactStep): Map<string, string> =>
  new Map(
    Object.entries(s.requestHeaders ?? {}).map(([k, v]) => [
      k.trim().toLowerCase(),
      String(v).trim(),
    ]),
  )

/**
 * `a` (authenticated witness) is the bounced request `e` apart from host-attested credentials: both origins and raw
 * `pathAndQuery` recorded and equal (case kept, trailing slash only), same method, identical request body custody text
 * (`stepBodyText`, raw wire first; a lost body never matches), the bounce carries only well-formed transport headers, every non-volatile transport header is identical,
 * and the witness is wire-authenticated (host provenance, unmutated) with every other header a host-attested carrier:
 * a persona-vault header, a non-caller-supplied wire auth header, or a cookie whose pair names are all vault/jar names.
 */
function sameRequestModuloCredentials(
  a: ReceiptTranscriptEntry,
  e: ReceiptTranscriptEntry,
): boolean {
  const target = (x: ImpactStep): string => (x.pathAndQuery ?? '').replace(/\/+(?=$|[?#])/, '')
  const ao = originKey(a.origin ?? a.step.origin)
  if (!ao || ao !== originKey(e.origin ?? e.step.origin) || !target(a.step)) return false
  if (
    target(a.step) !== target(e.step) ||
    a.step.method.toUpperCase() !== e.step.method.toUpperCase()
  )
    return false
  const body = stepBodyText(a.step)
  if (body === null || body !== stepBodyText(e.step)) return false
  const eh = headerMap(e.step),
    ah = headerMap(a.step)
  if ([...eh].some(h => !TRANSPORT_HEADERS.has(h[0]) || malformedTrace(h))) return false
  const comparable = (m: Map<string, string>): string =>
    JSON.stringify(
      [...m].filter(([k]) => TRANSPORT_HEADERS.has(k) && !VOLATILE_HEADERS.has(k)).sort(),
    )
  if (comparable(ah) !== comparable(eh)) return false
  const wire = a.wireCredentialProvenance
  if (!wire?.authenticated || wire.authMutated) return false
  const caller = new Set(wire.callerAuthHeaderNames ?? [])
  const attested = new Set([
    ...(wire.vaultHeaderNames ?? []),
    ...(wire.headerNames ?? []).filter(h => !caller.has(h)),
  ])
  const jar = new Set([...(wire.vaultCookieNames ?? []), ...(wire.jarCookieNames ?? [])])
  return [...ah]
    .filter(([k]) => !TRANSPORT_HEADERS.has(k))
    .every(([k, v]) =>
      k === 'cookie'
        ? v.split(';').every(pair => jar.has(pair.split('=', 1)[0]!.trim()))
        : attested.has(k) && !malformedTrace([k, v]),
    )
}

/**
 * Guard denial of `e`: a 401/403 or an auth-sink bounce that is auth-dependent: a wire-authenticated caller was
 * served a non-soft-denied 2xx on the same request apart from host-attested credentials (a 403 that also blocks the
 * authenticated caller, a logout-style request bouncing everyone, or a query / body / header / route spelling
 * dispatched to another handler, proves nothing).
 */
function isGuardDenial(
  e: ReceiptTranscriptEntry,
  entries: readonly ReceiptTranscriptEntry[],
  anon: AnonymousCarriers,
): boolean {
  if (!isHttpAuthDenied(e.step.status) && !isAuthSinkBounce(e)) return false
  return entries.some(
    a =>
      a !== e && sameRequestModuloCredentials(a, e) && isAuthenticated(a, anon) && isServed2xx(a),
  )
}

/**
 * Host-recorded credential-free 401/403 (or auth-dependent login bounce) on a same-verb direct sibling: another plain
 * route whose parent is exactly the probe's parent. A cross-verb or deeper sub-route guard is never a premise: public
 * write + private read/manage under one namespace is a by-design shape indistinguishable from a missing guard without
 * route wording, so only a same-verb sibling denial proves the namespace guards this kind of operation.
 */
function findSiblingAuthGuard(
  entries: readonly ReceiptTranscriptEntry[],
  probe: ReceiptTranscriptEntry,
  anon: AnonymousCarriers,
): ReceiptTranscriptEntry | null {
  const route = routeOf(probe.step),
    parent = parentOf(route),
    method = probe.step.method.toUpperCase()
  if (!isPlainPath(route) || segmentsOf(parent).filter(s => !VERSION_SEG_RE.test(s)).length < 2)
    return null
  return (
    entries.find(e => {
      const r = routeOf(e.step)
      if (e.exchangeId === probe.exchangeId || r === route || !r.startsWith(`${parent}/`))
        return false
      if (r.startsWith(`${route}/`) || !isPlainPath(r)) return false
      if (!sameOrigin(e, probe) || !isCredentialFree(e, anon) || !isGuardDenial(e, entries, anon))
        return false
      return e.step.method.toUpperCase() === method && parentOf(r) === parent
    }) ?? null
  )
}

function pickArm(
  input: MissingAuthenticationInput,
  arm: 'control' | 'probe',
): ReceiptTranscriptEntry | undefined {
  const id = arm === 'control' ? input.controlId : input.probeId
  return id !== undefined
    ? input.entries.find(e => e.exchangeId === id)
    : input.entries.find(e => e.step.arm === arm)
}

/** Fail-closed `missing_authentication` (`CWE-306`) auth-state differential; see the module header for the rules. */
export function assessMissingAuthenticationDifferential(
  input: MissingAuthenticationInput,
): MissingAuthenticationAssessment {
  const control = pickArm(input, 'control'),
    probe = pickArm(input, 'probe')
  if (!control || !probe || control.exchangeId === probe.exchangeId) {
    return reject(
      'missing_arms',
      'an authenticated control and a distinct anonymous probe exchange are required.',
      {},
    )
  }
  const method = probe.step.method.toUpperCase(),
    route = routeOf(probe.step)
  const base: Record<string, unknown> = {
    oracle: MISSING_AUTHENTICATION_LABEL,
    controlExchangeId: control.exchangeId,
    probeExchangeId: probe.exchangeId,
    controlStatus: control.step.status,
    probeStatus: probe.step.status,
    method,
    route,
  }
  // A same-target PRG pair (`missing-authentication-prg.ts`) stands in for 2xx arms; rule 4 then needs a canary readback.
  const prg = prgRedirectPair(control, probe)
  const probeDenied = (by: ProbeDeniedBy): MissingAuthenticationAssessment =>
    reject(
      'probe_denied',
      `the anonymous probe was denied (${probe.step.status ?? 'no status'}; ${by}); the route enforces authentication.`,
      { ...base, probeDenied: true, probeDeniedBy: by },
    )
  if (!(prg || isHttp2xx(probe.step.status))) return probeDenied('status')
  if (isHttp2xx(probe.step.status) && !foldsOk(probe)) return probeDenied('fold')
  if (isSoftDenied(probe.step)) return probeDenied('soft_denied_legacy')
  const anon = anonymousCarriers(input.entries, probe, {
    anonymousHandle: isAnonymousHandle,
    transportHeader: h => !nonTransport(h),
    lifecycle: (s, exempt) => credentialLifecycleReason(s, exempt) !== null,
    bodyFields: requestBodyFields,
    ...ANON_KERNEL_PRIMITIVES,
  })
  const oob = isCredentialFree(probe, anon)
    ? outOfBandCredential(probe, input.entries, anon)
    : 'an actor, session or credential header'
  if (oob) {
    return reject('probe_not_anonymous', `the probe carried ${oob}.`, base)
  }
  if (!isAuthenticated(control, anon) || !(prg || isServed2xx(control))) {
    return reject(
      'control_not_authenticated',
      'the control must be a credentialed actor served with 2xx on the same operation.',
      base,
    )
  }
  if (!MUTATING_METHODS.has(method)) {
    return reject(
      'non_mutating_method',
      `${method} is not a state-creating method; anonymous reads need a private-canary proof.`,
      base,
    )
  }
  const target = input.target
  // BH86: one route never stands in for another decoded operation (single-endpoint GraphQL / JSON-RPC / tRPC).
  const sameOperation =
    control.step.method.toUpperCase() === method &&
    routeOf(control.step) === route &&
    sameOrigin(control, probe) &&
    (!target?.method || target.method.toUpperCase() === method) &&
    (!target?.pathAndQuery || pathOf(target.pathAndQuery) === route) &&
    bindEvidence([
      entryOperationRequirement(
        { origin: control.origin ?? control.step.origin ?? null, step: control.step },
        { origin: probe.origin ?? probe.step.origin ?? null, step: probe.step },
      ),
    ]).bound
  if (!sameOperation) {
    return reject(
      'operation_mismatch',
      'control, probe and receipt target must share origin, method, exact route and decoded operation.',
      base,
    )
  }
  // D4: a `Set-Cookie` on the probe is judged by rule 8 below (the whole post-probe session must stay anonymous).
  const lifecycle = credentialLifecycleReason(probe.step, anon.synchronizerKeys(probe))
  if (lifecycle)
    return reject(
      'credential_lifecycle',
      `${lifecycle}; such surfaces are anonymous by design.`,
      base,
    )

  let persisted: { readonly label: string; readonly evidence: Record<string, unknown> }
  if (prg) {
    const w = prgPersistenceWitness(input.entries, probe, prg.target, authed2xx(anon))
    if (w.kind !== 'persisted')
      return reject('mutation_not_persisted', w.reason, { ...base, prgLocation: prg.location })
    persisted = {
      label: `PRG to ${prg.location} read back the anonymous canary`,
      evidence: {
        prgLocation: prg.location,
        prgBeforeReadExchangeId: w.beforeRead.exchangeId,
        prgAfterReadExchangeId: w.afterRead.exchangeId,
      },
    }
  } else {
    // C70-W1C: a 2xx probe is the control's operation only when its structure contains the control's.
    const probeShape = skeletonOf(probe.step),
      controlShape = skeletonOf(control.step)
    if (!probeShape || !controlShape || !structureContained(controlShape, probeShape))
      return probeDenied('skeleton')
    const minted = mintedResourceKey(input.entries, control, probe)
    const readback = minted ? null : anonCanaryReadback(input.entries, probe, authed2xx(anon))
    if (minted) persisted = { label: `distinct "${minted}"`, evidence: { mintedIdKey: minted } }
    else if (readback)
      persisted = {
        label: 'an authenticated readback of the anonymous host canary',
        evidence: {
          canaryBeforeReadExchangeId: readback.beforeRead.exchangeId,
          canaryAfterReadExchangeId: readback.afterRead.exchangeId,
        },
      }
    else
      return reject(
        'no_persisted_resource',
        'the anonymous 2xx response carries no freshly minted resource id distinct from the control id under the same key ' +
          '(a static, echoed or pre-existing response is not persisted state), and no strictly host-ordered ' +
          'authenticated readback of its own route returns a fresh host canary only the probe sent.',
        base,
      )
  }
  const guard = findSiblingAuthGuard(input.entries, probe, anon)
  if (!guard) {
    return reject(
      'missing_non_public_premise',
      'no host-recorded credential-free 401/403 or login redirect, proven auth-dependent by an authenticated 2xx ' +
        'replay of that same request, on another route under ' +
        `${parentOf(route)} (a namespace of at least ` +
        'two non-version segments; only a same-verb direct sibling) proves it is guarded.',
      { ...base, ...persisted.evidence },
    )
  }
  // D4: a sent or re-issued anonymous session must be witnessed still anonymous after the probe, on the guard request.
  const session = ['cookie', 'set-cookie'].some((h, i) =>
    headerNames(i ? probe.step.responseHeaders : probe.step.requestHeaders).has(h),
  )
  if (
    session &&
    !anon.sessionStaysAnonymous(probe, guard, a => authed2xx(anon)(a) && wireAuthed(a))
  )
    return reject(
      'probe_not_anonymous',
      'no later bare replay of the sibling guard request carrying exactly the post-probe anonymous session was ' +
        'refused as unauthenticated (with no committed write in between) while a wire-authenticated same-cookie ' +
        'replay was served.',
      { ...base, ...persisted.evidence, siblingGuardExchangeId: guard.exchangeId },
    )
  // WRU-K3: an anonymous served read of the probe's own path showing the control's minted object makes the operation
  // open intake by design; a guard on another sibling operation never stands in for a denial on this one.
  const mintedKey = persisted.evidence.mintedIdKey
  const owned = typeof mintedKey === 'string' ? (mintedIds(control.step).get(mintedKey) ?? '') : ''
  const entitled = anonReadEntitlement(input.entries, probe, owned, {
    credentialFree: e => isCredentialFree(e, anon),
    served: isServed2xx,
    sameTarget: (read, at) =>
      bindEvidence([
        { dimension: 'origin', claim: originOfEntry(at), citation: originOfEntry(read) },
      ]).bound && routeOf(read.step) === routeOf(at.step),
  })
  if (entitled.kind === 'entitled')
    return reject(
      'publicness',
      `a credential-free served ${route} read shows the control's minted object; anonymous callers already read what ` +
        'this operation creates, so the create is open intake by design.',
      { ...base, ...persisted.evidence, anonReadEntitledExchangeId: entitled.readExchangeId },
    )
  const pub = evaluateMustBeNonPublicStage({
    spec: DEFAULT_ORACLE_SPEC_REGISTRY.get('auth_bypass')!,
    steps: input.entries.map(e => e.step),
    probe: probe.step,
  })
  if (!pub.passed) {
    return reject('publicness', pub.reason, {
      ...base,
      ...(pub.referenceId ? { publicnessReferenceId: pub.referenceId } : {}),
    })
  }
  // C101 M3: an anonymous update / delete of an existing entity confirms only through the causal arm, which owns its
  // owner-read denials, zero-owner-secret scan and owner-read effect (`causal/anon-mutation-entitlement.ts`).
  if ([...ANON_MUTATION_METHODS.update, ...ANON_MUTATION_METHODS.delete].includes(method))
    return reject(
      'existing_entity_mutation',
      `${method} replaces, modifies or removes an existing resource; it confirms only through the causal ` +
        '`missing_authentication` family (existing_entity_anon_mutation), never this create differential.',
      { ...base, ...persisted.evidence, siblingGuardExchangeId: guard.exchangeId },
    )
  return {
    confirmed: true,
    rejectedBy: null,
    reason:
      `Missing authentication (CWE-306) confirmed on ${method} ${route}: an authenticated control (${control.step.status}) ` +
      `and a credential-free anonymous probe (${probe.step.status}) both persisted new resources (${persisted.label}), ` +
      `while sibling ${guard.step.method.toUpperCase()} ${routeOf(guard.step)} denied the anonymous caller (${guard.step.status}).`,
    evidence: {
      ...base,
      ...persisted.evidence,
      siblingGuardExchangeId: guard.exchangeId,
      siblingGuardStatus: guard.step.status,
    },
  }
}

/** Rule 4: key path of a fresh anonymous minted id distinct from the control's under the same key, else undefined. */
function mintedResourceKey(
  entries: readonly ReceiptTranscriptEntry[],
  control: ReceiptTranscriptEntry,
  probe: ReceiptTranscriptEntry,
): string | undefined {
  const probeIds = mintedIds(probe.step),
    controlIds = mintedIds(control.step)
  const probeReq = requestText(probe.step),
    controlText = stepText(control.step)
  const probeIndex = entries.indexOf(probe)
  const prior = entries
    .filter((e, i) => e !== probe && (probeIndex < 0 || i < probeIndex))
    .map(e => stepText(e.step))
  return [...probeIds].find(([path, value]) => {
    const ctl = controlIds.get(path)
    return (
      ctl !== undefined &&
      ctl !== value &&
      !containsToken(probeReq, value) &&
      !containsToken(controlText, value) &&
      !prior.some(text => containsToken(text, value))
    )
  })?.[0]
}

const READBACK_EPOCH: TimelineEpoch = Object.freeze({ id: 'missing-auth-canary-readback' })

/**
 * Rule 4, C70-SIGNOFF c (a non-PRG 2xx probe without a distinct minted id): an authenticated readback of the probe's
 * fresh host canary, judged by the one shared canary witness (`prgPersistenceWitness`: a high-entropy `kovo.mint`
 * canary no other exchange ever sent in any decoded spelling, returned by no exchange before the probe, absent from a
 * pre-probe authenticated 2xx GET and returned by a later one of the SAME exact target). Candidate targets are plain
 * GETs of the probe's own exact route path on the probe's origin (never a descendant or another namespace: either may
 * be an activity / audit page echoing a refused attempt, the 2xx twin of the PRG exact-Location rule). Every
 * cited read is admitted by one sealed EvidenceView with a complete observed response envelope (a truncated or unsealed
 * baseline proves no absence) and is strictly host-ordered against the probe (`host-order.ts`, view order as the
 * legacy fallback): a read in flight while the probe was (concurrent) is never a baseline or a readback.
 */
function anonCanaryReadback(
  entries: readonly ReceiptTranscriptEntry[],
  probe: ReceiptTranscriptEntry,
  authedRead: (e: ReceiptTranscriptEntry) => boolean,
): Extract<PrgPersistence, { kind: 'persisted' }> | null {
  const at = entries.indexOf(probe)
  const originRaw = (e: ReceiptTranscriptEntry): string => (e.origin ?? e.step.origin ?? '').trim()
  let view: EvidenceView, probeOrigin: string
  try {
    probeOrigin = new URL(originRaw(probe)).origin
    view = sealLiveEvidenceView({
      kind: 'outcome_oracle_exchanges',
      epoch: READBACK_EPOCH,
      custody: 'legacy_host_window',
      exchanges: entries.map((e, i) => ({
        exchangeId: `${i}`,
        seq: i,
        origin: e.origin ?? e.step.origin ?? null,
        method: e.step.method,
        pathAndQuery: e.step.pathAndQuery ?? '',
        status: e.step.status,
        responseHeaders: e.step.responseHeaders ?? null,
        responseBody: e.step.body ?? null,
        responseJson: e.step.json,
      })),
    })
  } catch (err) {
    if (err instanceof TypeError) return null // no probe origin, or a refused seal: no readback is observed
    throw err
  }
  if (at < 0) return null
  const refOf = (i: number) => view.ref(`${i}`)
  const arms = entries.map((e, i) => ({ i, span: clockSpanOf(e) }))
  const viewBefore = (a: { readonly i: number }, b: { readonly i: number }): boolean => {
    const [ra, rb] = [refOf(a.i), refOf(b.i)]
    return !('kind' in ra) && !('kind' in rb) && view.order(ra, rb) === 'before'
  }
  const sealedRead = (e: ReceiptTranscriptEntry): boolean => {
    const i = entries.indexOf(e),
      ref = refOf(i)
    return (
      i >= 0 &&
      !('kind' in ref) &&
      !('kind' in view.rawBodyText(ref, 'response')) &&
      (strictlyBeforeByHostOrder(arms[i]!, arms[at]!, viewBefore) ||
        strictlyBeforeByHostOrder(arms[at]!, arms[i]!, viewBefore)) &&
      authedRead(e)
    )
  }
  const route = routeOf(probe.step),
    targets = new Map<string, PrgTarget>()
  for (const e of entries) {
    const raw = e.step.pathAndQuery
    if (e === probe || e.step.method.toUpperCase() !== 'GET' || !raw?.startsWith('/')) continue
    if (route === '/' || !isPlainPath(pathOf(raw))) continue // a root route scopes nothing: fail closed
    let url: URL
    try {
      url = new URL(raw, new URL(originRaw(e)))
    } catch {
      continue // unparseable read target: never a readback
    }
    // The probe's own exact route path on the probe's bound origin only (R3-05: a descendant may be the route's
    // activity / audit log echoing a refused attempt).
    const ownRoute =
      pathOf(raw) === route &&
      bindEvidence([{ dimension: 'origin', claim: probeOrigin, citation: url.origin }]).bound
    if (!ownRoute) continue
    targets.set(`${url.pathname}${url.search}`, {
      origin: url.origin,
      pathname: url.pathname,
      search: url.search,
    })
  }
  for (const target of targets.values()) {
    const w = prgPersistenceWitness(entries, probe, target, sealedRead)
    if (w.kind === 'persisted') return w
  }
  return null
}

/**
 * Claim-layer dispatch for `evaluateBoundaryClaim`: null unless the claim is an `auth` boundary labelled
 * `missing_authentication`; otherwise the assessment over every host-recorded step (built lazily) of the attempt.
 */
export function assessMissingAuthenticationClaim(
  claim: {
    readonly boundaryClass: string
    readonly vulnClass?: string
    readonly controlExchangeId: string
    readonly probeExchangeId: string
  },
  allSteps: () => readonly ImpactStep[],
  factLog?: {
    getExchange(id: string): Partial<Pick<ReceiptTranscriptEntry, HostProvenanceKey>> | undefined
  },
): MissingAuthenticationAssessment | null {
  if (claim.boundaryClass !== 'auth' || !isMissingAuthenticationLabel(claim.vulnClass)) return null
  return assessMissingAuthenticationBoundary({
    steps: allSteps(),
    controlId: claim.controlExchangeId,
    probeId: claim.probeExchangeId,
    ...(factLog ? { provenanceOf: (id: string) => factLog.getExchange(id) } : {}),
  })
}

/** Claim-layer adapter: the boundary claim's control/probe plus every host-recorded step of the attempt. */
export function assessMissingAuthenticationBoundary(input: {
  readonly steps: readonly ImpactStep[]
  readonly controlId: string
  readonly probeId: string
  /** Host fact-log provenance (wire credentials, session, capabilities, origin) for each step id. */
  readonly provenanceOf?: (
    id: string,
  ) => Partial<Pick<ReceiptTranscriptEntry, HostProvenanceKey>> | undefined
}): MissingAuthenticationAssessment {
  const arm = (s: ImpactStep): ImpactStep['arm'] =>
    s.id === input.controlId ? 'control' : s.id === input.probeId ? 'probe' : s.arm
  const entries = input.steps.map((s): ReceiptTranscriptEntry => {
    const p = input.provenanceOf?.(s.id)
    const picked = Object.fromEntries(
      HOST_PROVENANCE_KEYS.flatMap(k => (p?.[k] != null ? [[k, p[k]]] : [])),
    )
    return { ...picked, exchangeId: s.id, step: { ...s, arm: arm(s) } }
  })
  const res = assessMissingAuthenticationDifferential({
    entries,
    controlId: input.controlId,
    probeId: input.probeId,
  })
  return res.confirmed ? { ...res, evidence: { ...res.evidence, arm: AUTH_STATE_ARM } } : res
}

/**
 * Receipt-layer verifier for `missing_authentication` receipts, dispatched from `verifyReceipt`'s `auth_bypass` rule.
 * Returns null for any other label so `verifyAuthBypassReceipt` keeps its denied-control contract unchanged.
 */
export function verifyMissingAuthenticationReceipt(
  receipt: {
    readonly vulnClass: string
    readonly claimedDelta: string
    readonly exchangeIds: readonly string[]
    readonly target: { readonly method?: string; readonly pathAndQuery?: string }
  },
  entries: readonly ReceiptTranscriptEntry[],
): ReceiptVerification | null {
  if (!isMissingAuthenticationLabel(receipt.vulnClass)) return null
  const cited = receipt.exchangeIds.flatMap(id => entries.filter(e => e.exchangeId === id))
  const citedArm = (arm: ImpactStep['arm']): string =>
    cited.find(e => e.step.arm === arm)?.exchangeId ?? ''
  const res = assessMissingAuthenticationDifferential({
    entries,
    controlId: citedArm('control'),
    probeId: citedArm('probe'),
    target: receipt.target,
  })
  return {
    confirmed: res.confirmed,
    vulnClass: receipt.vulnClass,
    rule: 'auth_bypass',
    ...(res.confirmed ? {} : { failureCode: 'oracle_disagreement' as const }),
    reason: res.reason,
    observed: receipt.claimedDelta,
    expected:
      'an anonymous caller is denied (401/403) on the protected state-creating operation an authenticated actor may execute',
    evidence: res.evidence,
  }
}
