/**
 * WRU-K5: the credential-free CREATE entitlement (`layer: kernel` k2), the pure R3-05 confirmation-kernel
 * `missing_authentication` (`CWE-306`) auth-state differential (formerly `support/missing-authentication.ts`). Its
 * siblings judge the other anonymous arms: `anon-mutation-entitlement.ts` (update / delete of an existing entity) and
 * `anon-read-entitlement.ts` (credential-free read entitlement veto, PRG and 2xx canary readback witnesses).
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
 *      host canary (`anon-read-entitlement.ts` `prgPersistenceWitness`); or, for a 2xx probe, the same sealed, strictly host-ordered
 *      before/after authenticated readback of the probe's own exact route path (`anonCanaryReadback`);
 *   5. non-public premise: a host-recorded credential-free 401/403 or 302/303/307/308 login/SSO bounce that is
 *      auth-dependent (a wire-authenticated replay of that same request apart from host-attested credentials is
 *      served a non-soft-denied 2xx, or, beside a 401 or login bounce, a PRG create two ordered reads confirm
 *      (`isConfirmedCreate`); a 403 that blocks every caller proves nothing) on a same-verb direct sibling: a
 *      plain (no dot segment / escape) route with exactly the probe's parent namespace (at least two non-version
 *      segments), which proves that namespace authenticates this kind of operation (never a cross-verb or deeper
 *      sub-route: public write + private read is by design), plus the shared `must_be_non_public` stage (any other
 *      anonymous same-verb 2xx on the operation proves it public, and WRU-K3's `causal/anon-read-entitlement.ts`: a
 *      credential-free served read of the probe's own path showing the control's minted object proves it open intake).
 * Rules 2 (out-of-band carriers) and 3 live in `support/missing-authentication-lifecycle.ts`; a probe `Set-Cookie` is judged
 * only by the anon-carrier rule 8 post-probe witness (the minted session must stay refused as unauthenticated).
 * R3-05 review: "credential-free" is structural, never header-name based. The probe has no query, URL userinfo or
 * non-transport header, and no principal credential value (any request header value of a credentialed exchange, or any
 * session/token minted in a response) appears anywhere in its request. A version segment (`v1`) is not a namespace.
 * C101 M3: this differential confirms creates only. A probe that passes every rule above with a `PUT` / `PATCH` /
 * `DELETE` rejects `existing_entity_mutation`: an anonymous update or delete of an existing entity confirms only through
 * the causal `missing_authentication` family (`causal/anon-mutation-entitlement.ts`).
 */
import type { ImpactStep } from '../ir/oracle-invariants-types.ts'
import { DEFAULT_ORACLE_SPEC_REGISTRY } from '../../oracle-spec.ts'
import { assessRecordedWirePublicness } from '../support/non-public-wire-stage.ts'
import { TRANSPORT_HEADERS } from '../../core/http/rfc-transport-headers.ts'
import { isHttp2xx, isHttpAuthDenied } from '../fact-graph/predicates.ts'
import { isCredentiallessEntry } from '../invariants/credential-provenance.ts'
import {
  stepBodyFields,
  stepBodyJson,
  stepBodyText,
  UNREAD_BODY,
} from '../invariants/impact-step-custody.ts'
import { collectJsonLeavesBounded } from '../support/bounded-json-walk.ts'
import {
  literalWireValues,
  readBodyJson,
  readStepJson,
  repeatsJsonKey,
} from '../support/json-leaves.ts'
import { isCredentialIssuanceSegments } from '../support/conversion-guards.ts'
import {
  carriesSession,
  sendsCustodyCookie,
} from '../support/missing-authentication-cookie-plane.ts'
import {
  anonymousCarriers,
  type AnonCarrierEntry,
  type AnonCarrierRules,
  type AnonWitnessOutcome,
  type AnonymousCarriers,
  type SealedBody,
  originKeyOf,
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
  type MissingAuthenticationAssessment,
  type ProbeDeniedBy,
} from '../support/missing-authentication-anon-carriers.ts'
import { missingAuthLifecycle } from '../support/missing-authentication-lifecycle.ts'
import {
  binaryUploadMayCarry,
  binaryUploadPlants,
  CANARY_WINDOW_CHARS,
  carrierBodyOf,
  type CarrierBody,
} from '../support/missing-authentication-binary-upload.ts'
import { bindEvidence, entryOperationRequirement } from '../support/evidence-binding.ts'
import {
  decodeResponse,
  structureContained,
  type DecodedResponse,
} from '../support/response-skeleton.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type { EvidenceView, TimelineEpoch } from '../evidence-view/types.ts'
import { clockSpanOf, strictlyBeforeByHostOrder } from '../support/host-order.ts'
import { isIdSegment } from '../support/id-segment.ts'
import {
  exchangeNamesCreatedLocation,
  foldTranscriptEntryOutcome,
  outcomeIsOk,
  outcomeIsRedirect,
  type TypedOutcome,
} from '../support/typed-outcome.ts'
import { isHighEntropyTenancyCanary } from '../support/value-provenance.ts'
import {
  anonCanaryReadback,
  anonReadEntitlement,
  decodedPlaneSpellings,
  prgPersistenceWitness,
  prgRedirectPair,
  type AnonReadbackEntry,
} from './anon-read-entitlement.ts'
import {
  missingControlUnsat,
  type MissingControlUnsat,
} from '../primitives/missing-control-unsat.ts'
export { isMissingAuthenticationLabel } from '../support/missing-authentication-anon-carriers.ts'
export type {
  MissingAuthenticationRejectCode,
  MissingAuthenticationAssessment,
} from '../support/missing-authentication-anon-carriers.ts'

const ANON_HANDLE_RE = /^(?:anon(?:ymous)?|guest|unauth(?:enticated)?|public)$/i
const MAX_JSON_DEPTH = 3
/**
 * Response keys naming a freshly minted resource identifier: the kernel's shared primary-id vocabulary (`id`, `_id`,
 * `uuid`), `guid`, and scoped forms (`documentId`, `document_id`, ...).
 */
const MINTED_ID_KEY_RE = /^(?:_?id|uuid|guid|[a-z][a-z0-9]*(?:_id|_uuid|Id|Uuid|ID))$/
/** Transport / telemetry / session identifiers: they rotate on every request and never prove persistence. */
const VOLATILE_ID_KEY_RE =
  /^(?:request|req|trace|span|correlation|session|csrf|xsrf|nonce|idempotency|build|deploy|version|client|device)[_-]?(?:id|uuid)$/i
const ERROR_ENVELOPE_KEY_RE = /^(?:error|errors)$/i
/** Credential-free redirects that may bounce an anonymous caller to a login sink (RFC 9110 302/303/307/308). */
const AUTH_BOUNCE_STATUSES: ReadonlySet<number> = new Set([302, 303, 307, 308])

/**
 * The receipt transcript entry fields this differential reads (structurally a `ReceiptTranscriptEntry`: kernel.k2 never
 * imports the receipt modules upward): the anonymous-carrier and readback-witness entry shapes.
 */
interface AnonCreateEntry extends AnonCarrierEntry, AnonReadbackEntry {
  readonly sessionId?: string | null
}
/** The shared credentialless predicate's host-signed entry shape (the same cast as before WRU-K5). */
type CredentiallessEntry = Parameters<typeof isCredentiallessEntry>[0]

export interface MissingAuthenticationInput {
  /** Every host-recorded exchange of the attempt (the sibling-guard premise may sit outside the cited pair). */
  readonly entries: readonly AnonCreateEntry[]
  readonly controlId?: string
  readonly probeId?: string
  readonly target?: { readonly method?: string; readonly pathAndQuery?: string }
  /**
   * The plaintexts of the round's host canary ledger (`kovo.mint`): the only attestation for a bare `slug` / `uuid`
   * formatted mint in the canary readback (`anon-read-entitlement.ts` `ledgerMints`). A receipt replay holds no ledger
   * and passes `[]` (fail closed: only seed and reserved-domain mints are credited).
   */
  readonly hostMints: readonly string[]
}
const originKey = (origin: string | undefined): string =>
  (origin ?? '').trim().replace(/\/+$/, '').toLowerCase()

/** c60-e869c5d418: the host decoder's one reading (`parsed`), never a last-wins re-parse of a refused body. */
function parsedJson(step: ImpactStep): unknown {
  const reading = readStepJson(step)
  return reading.kind === 'parsed' ? reading.value : undefined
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
} = missingAuthLifecycle({
  anonymousHandle: isAnonymousHandle,
  // ABN R8: a custody cookie atom (live seam, `Cookie` stripped) is credential-free only as a proven anonymous session.
  credentialless: e => isCredentiallessEntry(e as CredentiallessEntry) && !sendsCustodyCookie(e),
  transportHeaderName: name => TRANSPORT_HEADERS.has(name),
  responseJson: readBodyJson, // c60-62375a63a5: a json-less body decodes once; a refused one stays unread
  literalValues: literalWireValues,
  bodyFields: stepBodyFields,
  bodyText: stepBodyText,
  bodyUnread: step => stepBodyJson(step) === UNREAD_BODY,
  carrierBody: step => carrierBodyOf(stepBodyText(step)),
  issuanceSegments: isCredentialIssuanceSegments,
})

/**
 * WRU-K3 publicness veto witness: the base credential-free predicate, never narrowed by the ABN R8 custody-atom veto
 * (R3-05 R11, `isAnonEquivalentEntry`): an anonymous read whose cookie rides only on a custody atom stays a witness,
 * so a custody veto can never lift the publicness veto. The narrowed `isCredentialFree` keeps every premise.
 */
const isVetoCredentialFree = (entry: AnonCreateEntry, anon: AnonymousCarriers): boolean =>
  isAnonymousHandle(entry.step.actor.handle) &&
  (isCredentiallessEntry(entry as CredentiallessEntry) || anon.isAnonSession(entry))

const originOfEntry = (e: AnonCreateEntry): string | null => e.origin ?? e.step.origin ?? null

function sameOrigin(a: AnonCreateEntry, b: AnonCreateEntry): boolean {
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

/**
 * c60-62375a63a5: a prior response's text planes (raw, the decoded reading: a `\/`-escaped id reads unescaped), or
 * `null` when the body has no single reading and its raw text is not whole literal text (a cut, an escape: it may list
 * any id). recall-ae3e5c1feb: an `unread` literal body (`literalWireValues`) spells every id verbatim in its raw text.
 */
function stepText(step: ImpactStep): string | null {
  const reading = readBodyJson(step)
  if (reading.kind === 'unread' && literalWireValues(step) === null) return null
  const json = reading.kind === 'parsed' ? reading.value : undefined
  return [
    step.body ?? '',
    json !== undefined ? JSON.stringify(json) : '',
    Object.values(step.responseHeaders ?? {}).join('\n'),
  ].join('\n')
}

/** c60-a1: the request plane over the body's observed text leaves (a hashed file part is read by the attestation). */
function requestText(step: ImpactStep, body: CarrierBody): string {
  const text = body.kind === 'unobserved' ? '' : body.text
  const req = stepBodyFields({ ...step, requestBody: text })
  return [
    step.pathAndQuery ?? step.route ?? '',
    text,
    req !== undefined ? JSON.stringify(req) : '',
  ].join('\n')
}

function isAuthenticated(entry: AnonCreateEntry, anon: AnonymousCarriers): boolean {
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
function softDenialOf(step: ImpactStep): SoftDenial {
  if (/<input\b[^>]*type\s*=\s*["']?password/i.test(step.body ?? '')) return 'denied'
  const reading = readStepJson(step)
  if (reading.kind === 'unread') return 'unread' // c60-e869c5d418: a repeated `errors` key may hide the denial
  const json = reading.kind === 'parsed' ? reading.value : undefined
  if (!json || typeof json !== 'object' || Array.isArray(json)) return 'clear'
  const keys = Object.keys(json as Record<string, unknown>)
  return keys.some(
    k => ERROR_ENVELOPE_KEY_RE.test(k) && carriesError((json as Record<string, unknown>)[k]),
  )
    ? 'denied'
    : 'clear'
}
/**
 * pmr-5c4bd2690fb1: each caller maps `unread` to its own fail-closed polarity. A premise (probe, control, guard
 * witness) reads it as denied; the publicness VETO reads it as not denied, so an ambiguous read keeps the veto.
 */
type SoftDenial = 'denied' | 'unread' | 'clear'
const isSoftDenied = (step: ImpactStep): boolean => softDenialOf(step) !== 'clear'
const foldsOk = (e: AnonCreateEntry): boolean => outcomeIsOk(foldTranscriptEntryOutcome(e))
/** Decoded response structure (`null` = empty body or past a registered walk ceiling: never contains anything). */
const skeletonOf = (step: ImpactStep): DecodedResponse | null =>
  decodeResponse(step.body ?? '', parsedJson(step))
/** A 2xx served to an authenticated reader: wire success, fold success and not soft-denied. */
const isServed2xx = (e: AnonCreateEntry): boolean =>
  isHttp2xx(e.step.status) && foldsOk(e) && !isSoftDenied(e.step)
/** Veto polarity of `isServed2xx`: an `unread` body still counts as served (a veto never lifts on ambiguity). */
const isServed2xxForVeto = (e: AnonCreateEntry): boolean =>
  isHttp2xx(e.step.status) && foldsOk(e) && softDenialOf(e.step) !== 'denied'
const wireAuthed = (a: AnonCreateEntry): boolean =>
  !!a.wireCredentialProvenance?.authenticated && !a.wireCredentialProvenance.authMutated
const authed2xx =
  (anon: AnonymousCarriers) =>
  (e: AnonCreateEntry): boolean =>
    isAuthenticated(e, anon) && isServed2xx(e)

/**
 * Rule-8 class of a typed outcome (exhaustive: a 3xx may be a successful PRG, a 5xx a late commit). QA-5A51-A: the fold
 * never reads a served 2xx record beside an error member as a refusal kind (`error` -> `other`), so it neither credits
 * the anonymous-session witness nor reads a committed quiet-window write as uncommitted.
 */
function anonWitnessOutcomeOf(o: TypedOutcome): AnonWitnessOutcome {
  const kind = o.kind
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
  return entries.map((e, i): SealedBody => {
    const ref = view.ref(`${i}`)
    if ('kind' in ref) return UNOBSERVED_BODY
    const body = view.rawBodyText(ref, 'request')
    if (!('kind' in body)) return { kind: 'text', text: view.read(body) }
    if (body.suffix === 'envelope_absent') return { kind: 'none' }
    // c60-a1: the seal reads a body with a digest stand-in as lossy; its observed text leaves still bind the carriers.
    const carrier = body.suffix === 'pre_parsed_lossy' ? carrierBodyOf(stepBodyText(e.step)) : null
    return carrier?.kind === 'hashed' ? carrier : UNOBSERVED_BODY
  })
}

/** The shared kernel primitives the anon-carrier leaf reads (injected: it imports no confirmation-kernel module). */
const ANON_KERNEL_PRIMITIVES: Pick<
  AnonCarrierRules,
  'credentialless' | 'wire2xx' | 'sameTarget' | 'issuesForProbe' | 'witnessOutcome' | 'sealedBodies'
> = {
  credentialless: e => isCredentiallessEntry(e as CredentiallessEntry),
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
  witnessOutcome: e => anonWitnessOutcomeOf(foldTranscriptEntryOutcome(e)),
  sealedBodies: anonSealedBodies,
}

/** Credential-free 302/303/307/308 whose `Location` the shared protocol codec folds to a login/SSO sink. */
const isAuthSinkBounce = (e: AnonCreateEntry): boolean => {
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
function sameRequestModuloCredentials(a: AnonCreateEntry, e: AnonCreateEntry): boolean {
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
 * Every decoded, lower-cased spelling of all `e` sent (target, header values, observed body text), or `null` when its
 * body has no single reading. A digest-only file part is read through the host attestation by the caller.
 */
function sentSpellings(e: AnonCreateEntry): string | null {
  const body = carrierBodyOf(stepBodyText(e.step))
  if (body.kind === 'unobserved' || repeatsJsonKey(body.text)) return null
  const headers = Object.values(e.step.requestHeaders ?? {}).map(String)
  const plane = [e.step.pathAndQuery ?? e.step.route ?? '', body.text, ...headers].join('\n')
  return decodedPlaneSpellings(plane, body.text)
}

/** `e` may have sent `canary`: any window of its random body in any decoded spelling, or a body the host cannot read. */
function maySendCanary(e: AnonCreateEntry, canary: string): boolean {
  // Both seed prefixes hold exactly two underscores (`kovo_tc_`, `kovo_canary_`): the random body follows them.
  const random = canary.split('_').slice(2).join('_').toLowerCase()
  const sent = sentSpellings(e),
    body = carrierBodyOf(stepBodyText(e.step)),
    upload = e.binaryUploadCanariesCarried
  if (sent === null || body.kind === 'unobserved') return true
  if (body.kind === 'hashed' && upload === undefined) return true
  if (binaryUploadPlants(upload, random, body.text)) return true
  for (let i = 0; i + CANARY_WINDOW_CHARS <= random.length; i++)
    if (sent.includes(random.slice(i, i + CANARY_WINDOW_CHARS))) return true
  return false
}

/** Same recorded actor on the same attested persona and session (never two unnamed callers). */
function sameNamedActor(a: AnonCreateEntry, b: AnonCreateEntry): boolean {
  const nameOf = (e: AnonCreateEntry): readonly (string | null)[] => [
    e.step.actor.handle ?? null,
    e.wireCredentialProvenance?.personaHandle ?? null,
    e.wireCredentialProvenance?.session ?? null,
  ]
  const [x, y] = [nameOf(a), nameOf(b)]
  return x.some(Boolean) && x.every((v, i) => v === y[i])
}

/** The case-kept path of `u` apart from one trailing slash. */
const pagePathOf = (u: URL): string =>
  u.pathname.endsWith('/') ? u.pathname.slice(0, -1) : u.pathname

/**
 * The new object a PRG answer `a` names: its resolved target and id, or `null`. The id is a plain digit-bearing last
 * segment, directly inside the collection `a` posted to (`POST .../items` -> `.../items/123`): a redirect into any other
 * collection (a workspace, an error-reference page) names no object this operation creates. An id spelled around one
 * bare 4xx / 5xx code names an error page.
 */
function createdObjectOf(a: AnonCreateEntry): { readonly url: URL; readonly id: string } | null {
  if (!outcomeIsRedirect(foldTranscriptEntryOutcome(a))) return null
  const { status, method, pathAndQuery = null, responseHeaders } = a.step
  const origin = originOfEntry(a)
  const url = exchangeNamesCreatedLocation({
    status,
    method,
    pathAndQuery,
    responseHeaders,
    origin,
  })?.target
  if (!url || url.search || url.hash || !isPlainPath(url.pathname)) return null
  const id = pagePathOf(url).split('/').at(-1)!
  // @syntactic-regex: rfc RFC 9110 15.5 / 15.6 one 4xx / 5xx status code as the only digits of the segment
  if (!isIdSegment(id) || /^\D*[45]\d\d\D*$/.test(id)) return null
  const collection = segmentsOf(pathOf(url.pathname)).at(-2)
  return collection === segmentsOf(routeOf(a.step)).at(-1) ? { url, id: id.toLowerCase() } : null
}

/**
 * K1E: the authenticated twin `a` of the denied `e` was accepted by a Post-Redirect-Get create. A redirect alone may be
 * a refusal, so every condition holds, on host order (`x` is after `a` only when `a` was done before `x` was sent):
 *   0. `e` was refused for want of a sign-in (401 or a login bounce). A 403 never says so: a form open to everyone
 *      answers 403 to a cookieless post that fails its CSRF check, and accepts the same post beside any session;
 *   1. `a` redirects to a new object of the collection it posted to (`createdObjectOf`);
 *   2. the caller never chose that id: no request plane of `a` (target, headers such as `Referer`, decoded body) names
 *      it, and neither does `e`'s answer nor either plane of any exchange not provably after `a` (one in flight counts);
 *   3. `a` sent a host canary that only `a` and its denied twin `e` ever sent in the whole round, and that no answer not
 *      provably after `a` held;
 *   4. it persisted: at least two reads of the object by the same wire-authenticated actor, the second sent after the
 *      first was done, and every such read is a served 2xx showing that canary. One-shot session flash reaches one read.
 */
function isConfirmedCreate(
  a: AnonCreateEntry,
  e: AnonCreateEntry,
  entries: readonly AnonCreateEntry[],
): boolean {
  const refusal = anonWitnessOutcomeOf(foldTranscriptEntryOutcome(e))
  if (refusal !== 'unauthenticated' && !isAuthSinkBounce(e)) return false
  const created = createdObjectOf(a)
  const body = carrierBodyOf(stepBodyText(a.step))
  if (!created || body.kind !== 'observed') return false
  const { url, id } = created
  const rank = new Map(entries.map((x, i) => [x, { i, span: clockSpanOf(x) }]))
  const precedes = (x: AnonCreateEntry, y: AnonCreateEntry): boolean =>
    strictlyBeforeByHostOrder(rank.get(x)!, rank.get(y)!, (m, n) => m.i < n.i)
  const namesId = (text: string | null): boolean => text === null || containsToken(text, id)
  const answerOf = (x: AnonCreateEntry): string | null => stepText(x.step)?.toLowerCase() ?? null
  const mayUploadId = (x: AnonCreateEntry): boolean =>
    carrierBodyOf(stepBodyText(x.step)).kind === 'hashed' &&
    binaryUploadMayCarry(x.binaryUploadCanariesCarried, id)
  if (namesId(sentSpellings(a)) || namesId(answerOf(e))) return false
  const earlier = entries.filter(x => x !== a && !precedes(a, x))
  if (earlier.some(x => namesId(sentSpellings(x)) || namesId(answerOf(x)) || mayUploadId(x)))
    return false
  const reads = entries.filter(x => {
    if (x.step.method.toUpperCase() !== 'GET' || !sameNamedActor(a, x)) return false
    const read = URL.parse(x.step.pathAndQuery ?? '', originOfEntry(x) ?? undefined)
    return read?.origin === url.origin && pagePathOf(read) === pagePathOf(url)
  })
  if (!reads.every(x => precedes(a, x) && wireAuthed(x) && isServed2xx(x))) return false
  if (!reads.some(x => reads.some(y => precedes(x, y)))) return false
  // @syntactic-regex: canary `isHighEntropyTenancyCanary` token alphabet
  const sent = new Set(body.text.split(/[^A-Za-z0-9_-]+/).filter(isHighEntropyTenancyCanary))
  return [...sent].some(
    c =>
      !entries.some(x => x !== a && x !== e && maySendCanary(x, c)) &&
      !earlier.some(x => answerOf(x)?.includes(c.toLowerCase())) &&
      reads.every(x => containsToken(stepText(x.step) ?? '', c)),
  )
}

/**
 * Guard denial of `e`: a 401/403 or an auth-sink bounce that is auth-dependent: a wire-authenticated caller was
 * served a non-soft-denied 2xx, or a confirmed create (`isConfirmedCreate`), on the same request apart from
 * host-attested credentials (a 403 that also blocks the authenticated caller, a logout-style request bouncing everyone,
 * or a query / body / header / route spelling dispatched to another handler, proves nothing).
 */
function isGuardDenial(
  e: AnonCreateEntry,
  entries: readonly AnonCreateEntry[],
  anon: AnonymousCarriers,
): boolean {
  if (!isHttpAuthDenied(e.step.status) && !isAuthSinkBounce(e)) return false
  return entries.some(
    a =>
      a !== e &&
      sameRequestModuloCredentials(a, e) &&
      isAuthenticated(a, anon) &&
      (isServed2xx(a) || isConfirmedCreate(a, e, entries)),
  )
}

/**
 * Host-recorded credential-free 401/403 (or auth-dependent login bounce) on a same-verb direct sibling: another plain
 * route whose parent is exactly the probe's parent. A cross-verb or deeper sub-route guard is never a premise: public
 * write + private read/manage under one namespace is a by-design shape indistinguishable from a missing guard without
 * route wording, so only a same-verb sibling denial proves the namespace guards this kind of operation.
 */
function findSiblingAuthGuard(
  entries: readonly AnonCreateEntry[],
  probe: AnonCreateEntry,
  anon: AnonymousCarriers,
): AnonCreateEntry | null {
  const route = routeOf(probe.step),
    method = probe.step.method.toUpperCase()
  return (
    entries.find(e => {
      if (e.exchangeId === probe.exchangeId || !isDirectSiblingRoute(route, routeOf(e.step)))
        return false
      if (!sameOrigin(e, probe) || !isCredentialFree(e, anon) || !isGuardDenial(e, entries, anon))
        return false
      return e.step.method.toUpperCase() === method
    }) ?? null
  )
}

/**
 * Rule 5's route relation (`pathOf` spellings): `r` is another plain route whose parent is exactly `route`'s, a
 * namespace of at least two non-version segments (never `route` itself nor a deeper sub-route). KU-3's row-insert
 * stage (`db-row-insert-stage.ts`) judges its sibling guard through this same relation.
 */
export function isDirectSiblingRoute(route: string, r: string): boolean {
  const parent = parentOf(route)
  if (!isPlainPath(route) || segmentsOf(parent).filter(s => !VERSION_SEG_RE.test(s)).length < 2)
    return false
  if (r === route || !r.startsWith(`${parent}/`) || r.startsWith(`${route}/`)) return false
  return isPlainPath(r) && parentOf(r) === parent
}

function pickArm(
  input: MissingAuthenticationInput,
  arm: 'control' | 'probe',
): AnonCreateEntry | undefined {
  const id = arm === 'control' ? input.controlId : input.probeId
  return id !== undefined
    ? input.entries.find(e => e.exchangeId === id)
    : input.entries.find(e => e.step.arm === arm)
}

/** Fail-closed `missing_authentication` (`CWE-306`) auth-state differential; see the module header for the rules. */
export function assessMissingAuthenticationDifferential(
  input: MissingAuthenticationInput,
): MissingAuthenticationAssessment & {
  /** W0C: a `missing_non_public_premise` reject's missing sibling guard (additive; never confirms). */
  readonly obligationUnsat?: MissingControlUnsat<'missing_non_public_premise'> | undefined
} {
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
  // A same-target PRG pair (`anon-read-entitlement.ts`) stands in for 2xx arms; rule 4 then needs a canary readback.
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
    const w = prgPersistenceWitness(
      input.entries,
      probe,
      prg.target,
      authed2xx(anon),
      input.hostMints,
    )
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
    const readback = minted
      ? null
      : anonCanaryReadback(input.entries, probe, authed2xx(anon), input.hostMints)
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
    const code = 'missing_non_public_premise'
    // W0C: no recorded guarded sibling is a missing non-public baseline control, never a contradicting fact.
    const unsat = missingControlUnsat(code, ['non_public_baseline'], [probe.exchangeId])
    const rejected = reject(
      code,
      'no host-recorded credential-free 401/403 or login redirect, proven auth-dependent by an authenticated 2xx ' +
        'replay of that same request, on another route under ' +
        `${parentOf(route)} (a namespace of at least ` +
        'two non-version segments; only a same-verb direct sibling) proves it is guarded.',
      { ...base, ...persisted.evidence },
    )
    return { ...rejected, obligationUnsat: unsat }
  }
  // D4: a sent or re-issued anonymous session must be witnessed still anonymous after the probe, on the guard request.
  // ABN R8: on either cookie plane (the live seam's custody atoms and `minted` transitions included).
  if (
    carriesSession(probe) &&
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
    credentialFree: e => isVetoCredentialFree(e, anon),
    served: isServed2xxForVeto,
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
  const pub = assessRecordedWirePublicness(
    DEFAULT_ORACLE_SPEC_REGISTRY.get('auth_bypass')!,
    input.entries.map(e => e.step),
    probe.step,
  )
  if (pub.public) {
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
  entries: readonly AnonCreateEntry[],
  control: AnonCreateEntry,
  probe: AnonCreateEntry,
): string | undefined {
  const probeIds = mintedIds(probe.step),
    controlIds = mintedIds(control.step)
  const probeBody = carrierBodyOf(stepBodyText(probe.step))
  const probeReq = requestText(probe.step, probeBody),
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
      // c60-a1: a hashed (or unread) probe file part may echo the id: only an attested `scanned` upload rules it out.
      (probeBody.kind === 'observed' ||
        (probeBody.kind === 'hashed' &&
          !binaryUploadMayCarry(probe.binaryUploadCanariesCarried, value))) &&
      controlText !== null &&
      !containsToken(controlText, value) &&
      !prior.some(text => text === null || containsToken(text, value))
    )
  })?.[0]
}
