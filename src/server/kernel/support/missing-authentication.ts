/**
 * Pure R3-05 confirmation-kernel `missing_authentication` (`CWE-306`) auth-state differential.
 *
 * A protected, state-creating operation that an authenticated actor and a credential-free anonymous caller can BOTH
 * execute is missing authentication. An `auth_bypass` proof needs a denied control. This shape has no denial on the
 * probed operation by definition, so it must make up for that with positive host-recorded evidence. Every rule below
 * fails closed:
 *   1. the anonymous probe must succeed: an auth denial (401/403, auth redirect, error-only body) rejects as
 *      `probe_denied` (the clean twin), never as a dead verifier;
 *   2. control = an authenticated 2xx actor, probe = a truly credential-free exchange (`isCredentiallessEntry`), on the
 *      same origin, same exact route and the same mutating method (POST/PUT/PATCH/DELETE; never a public GET);
 *   3. no credential-lifecycle shape: no credential-issuance or account enrollment / sign-in / recovery / health segment,
 *      no credential-bearing probe body, and no session/token minted to the anonymous caller (login / signup / token
 *      grant are anonymous by design);
 *   4. persisted mutation evidence: the anonymous 2xx response carries a freshly minted resource identifier that is
 *      distinct from the control's id under the same key, absent from the probe request, and absent from every
 *      exchange recorded before the probe (a static `{ok:true}` or an echoed id is not persistence);
 *      or, for a same-target Post-Redirect-Get pair (both arms 302/303), an authenticated readback of the probe's
 *      host canary (`missing-authentication-prg.ts`);
 *   5. non-public premise: a host-recorded credential-free 401/403 or 302/303/307/308 login/SSO bounce that is
 *      auth-dependent (a wire-authenticated replay of that same request apart from host-attested credentials is
 *      served a non-soft-denied 2xx; a 403 that blocks every caller proves nothing) on a same-verb direct sibling: a
 *      plain (no dot segment / escape) route with exactly the probe's parent namespace (at least two non-version
 *      segments), which proves that namespace authenticates this kind of operation (never a cross-verb or deeper
 *      sub-route: public write + private read is by design), plus the shared `must_be_non_public` stage (any other
 *      anonymous same-verb 2xx on the operation proves it public).
 * R3-05 review: "credential-free" is structural, never header-name based. The probe has no query, URL userinfo or
 * non-transport header, and no principal credential value (any request header value of a credentialed exchange, or any
 * session/token minted in a response) appears anywhere in its request. A version segment (`v1`) is not a namespace.
 */
import type { HostTranscriptEntry } from '../../composite-receipt.ts'
import { PUBLIC_ROUTE_RE, type ImpactStep } from '../../oracle-invariants.ts'
import { DEFAULT_ORACLE_SPEC_REGISTRY } from '../../oracle-spec.ts'
import { evaluateMustBeNonPublicStage } from '../../proof-kernel/publicness.ts'
import type { ReceiptTranscriptEntry, ReceiptVerification } from '../../proof-receipt.ts'
import { isHttp2xx, isHttpAuthDenied } from '../fact-graph/predicates.ts'
import { isCredentiallessEntry } from '../invariants/credential-provenance.ts'
import { isCredentialIssuanceSegments } from './conversion-guards.ts'
import { prgPersistenceWitness, prgRedirectPair } from './missing-authentication-prg.ts'
import { bindEvidence, entryOperationRequirement } from './evidence-binding.ts'
import { foldTranscriptEntryOutcome } from './typed-outcome.ts'

/** Exact taxonomy label (`finding-narrative.ts` `UNAUTHENTICATED_PROOF_VULN_CLASS`); no CWE-token sniffing. */
const MISSING_AUTHENTICATION_LABEL = 'missing_authentication'
const MUTATING_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
const ANON_HANDLE_RE = /^(?:anon(?:ymous)?|guest|unauth(?:enticated)?|public)$/i
const MAX_JSON_DEPTH = 3
/** Response keys naming a freshly minted resource identifier (`id`, `uuid`, `documentId`, `document_id`, ...). */
const MINTED_ID_KEY_RE = /^(?:id|uuid|guid|[a-z][a-z0-9]*(?:_id|_uuid|Id|Uuid|ID))$/
/** Transport / telemetry / session identifiers: they rotate on every request and never prove persistence. */
const VOLATILE_ID_KEY_RE =
  /^(?:request|req|trace|span|correlation|session|csrf|xsrf|nonce|idempotency|build|deploy|version|client|device)[_-]?(?:id|uuid)$/i
/** Credential material in an anonymous request body marks a credential-lifecycle exchange (login, MFA, token grant). */
const CREDENTIAL_BODY_KEY_RE =
  /^(?:passw(?:or)?d|pass(?:code)?|pin|t?otp|(?:mfa|verification)[_-]?code|(?:client[_-]?)?secret)$/i
const TOKEN_BODY_KEY_RE =
  /^(?:(?:access|refresh|id|auth|session|bearer)?[_-]?token|assertion|credentials?|(?:api|access)[_-]?key|apikey|auth(?:orization)?|jwt|sid|session[_-]?id)$/i
/** Session or credential material returned to the anonymous caller (the exchange minted a login). */
const MINTED_CREDENTIAL_KEY_RE =
  /^(?:token|access[_-]?token|refresh[_-]?token|id[_-]?token|jwt|session|session[_-]?token|api[_-]?key|secret|bearer)$/i
const ERROR_ENVELOPE_KEY_RE = /^(?:error|errors)$/i
const VERSION_SEG_RE = /^v\d+$/i
/** W3C Trace Context value grammar: a transport header only while its value is a well-formed trace context. */
const TRACE_CONTEXT_VALUE_RE: ReadonlyMap<string, RegExp> = new Map([
  ['traceparent', /^[0-9a-f]{2}-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$/],
  [
    'tracestate',
    /^(?:[a-z0-9][a-z0-9_*/@-]{0,255}=[\x21-\x2b\x2d-\x3c\x3e-\x7e]{1,256}(?:\s*,\s*(?=.)|$)){1,32}$/,
  ],
])
/**
 * Account enrollment / sign-in / recovery (token prefix) and health (exact) segments: anonymous writes there are by
 * design (an email-only signup or reset request mints a fresh id).
 */
const ACCOUNT_ENTRY_TOKEN_RE =
  /^(?:sign[-_]?(?:up|in|on)|log[-_]?(?:in|on)|regist|enrol|join|forg[eo]t|passw|recover|magic|verif|otp|activat)/
const HEALTH_SEG_RE = /^(?:health(?:z|check)?|heartbeat|livez|readyz|ping)$/
/** Raw segment (extension stripped), whole or split on `-_.` and camelCase (`user-signup`, `registerUser`). */
const isAnonymousByDesignSegment = (raw: string): boolean => {
  const seg = raw.replace(/\.[A-Za-z0-9]+$/, '')
  const tokens = [seg, ...seg.split(/[-_.]|(?<=[a-z0-9])(?=[A-Z])/)].map(t => t.toLowerCase())
  return tokens.some(t => ACCOUNT_ENTRY_TOKEN_RE.test(t) || HEALTH_SEG_RE.test(t))
}
/** Credential-free redirects that may bounce an anonymous caller to a login sink (RFC 9110 302/303/307/308). */
const AUTH_BOUNCE_STATUSES: ReadonlySet<number> = new Set([302, 303, 307, 308])
/** RFC 9110 / Fetch transport headers, W3C Trace Context and host-set trace headers that never carry a principal (exact names). */
const TRANSPORT_HEADERS: ReadonlySet<string> = new Set([
  'accept',
  'accept-encoding',
  'accept-language',
  'content-type',
  'content-length',
  'user-agent',
  'host',
  'origin',
  'referer',
  'connection',
  'cache-control',
  'pragma',
  'x-requested-with',
  'sec-fetch-dest',
  'sec-fetch-mode',
  'sec-fetch-site',
  'traceparent',
  'tracestate',
  'x-kovo-trace-id',
  'x-kovo-verify-nonce',
  'x-kovo-sdk-version',
])

export type MissingAuthenticationRejectCode =
  | 'missing_arms'
  | 'probe_denied'
  | 'probe_not_anonymous'
  | 'control_not_authenticated'
  | 'non_mutating_method'
  | 'operation_mismatch'
  | 'credential_lifecycle'
  | 'no_persisted_resource'
  | 'mutation_not_persisted'
  | 'missing_non_public_premise'
  | 'publicness'

export interface MissingAuthenticationAssessment {
  readonly confirmed: boolean
  readonly reason: string
  readonly rejectedBy: MissingAuthenticationRejectCode | null
  readonly evidence: Record<string, unknown>
}

export interface MissingAuthenticationInput {
  /** Every host-recorded exchange of the attempt (the sibling-guard premise may sit outside the cited pair). */
  readonly entries: readonly ReceiptTranscriptEntry[]
  readonly controlId?: string
  readonly probeId?: string
  readonly target?: { readonly method?: string; readonly pathAndQuery?: string }
}

export const isMissingAuthenticationLabel = (label: string | null | undefined): boolean =>
  typeof label === 'string' && label.trim().toLowerCase() === MISSING_AUTHENTICATION_LABEL

const pathOf = (raw: string | undefined): string =>
  (raw ?? '').split(/[?#]/, 1)[0]!.replace(/\/+$/, '').toLowerCase() || '/'
const routeOf = (step: ImpactStep): string => pathOf(step.pathAndQuery ?? step.route)
const segmentsOf = (path: string): string[] => path.split('/').filter(Boolean)
const parentOf = (path: string): string => path.slice(0, Math.max(0, path.lastIndexOf('/'))) || '/'
const originKey = (origin: string | undefined): string =>
  (origin ?? '').trim().replace(/\/+$/, '').toLowerCase()

function sameOrigin(a: ReceiptTranscriptEntry, b: ReceiptTranscriptEntry): boolean {
  const ao = originKey(a.origin ?? a.step.origin),
    bo = originKey(b.origin ?? b.step.origin)
  return !ao || !bo || ao === bo
}

function parsedJson(step: ImpactStep): unknown {
  if (step.json !== undefined) return step.json
  if (typeof step.body !== 'string' || !step.body.trim()) return undefined
  try {
    return JSON.parse(step.body) as unknown
  } catch {
    return undefined
  }
}

function requestJsonOf(step: ImpactStep): unknown {
  if (step.requestJson !== undefined) return step.requestJson
  if (typeof step.requestBody !== 'string' || !step.requestBody.trim()) return undefined
  try {
    return JSON.parse(step.requestBody) as unknown
  } catch {
    return undefined
  }
}

/** `(keyPath, key, scalar)` leaves of a JSON value up to `MAX_JSON_DEPTH` object levels. */
function jsonLeaves(
  value: unknown,
  prefix = '',
  depth = 0,
  out: Array<[string, string, string]> = [],
): Array<[string, string, string]> {
  if (depth > MAX_JSON_DEPTH || value === null || typeof value !== 'object') return out
  if (Array.isArray(value)) {
    if (value.length === 1) jsonLeaves(value[0], `${prefix}[0]`, depth + 1, out)
    return out
  }
  for (const [key, child] of Object.entries(value as Record<string, unknown>)) {
    const path = prefix ? `${prefix}.${key}` : key
    if (typeof child === 'string' || typeof child === 'number') out.push([path, key, String(child)])
    else if (child && typeof child === 'object') jsonLeaves(child, path, depth + 1, out)
  }
  return out
}

/** Minted resource identifiers by key path (`id`, `data.id`, `document.documentId`, ...). */
function mintedIds(step: ImpactStep): Map<string, string> {
  const out = new Map<string, string>()
  for (const [path, key, value] of jsonLeaves(parsedJson(step))) {
    if (!MINTED_ID_KEY_RE.test(key) || VOLATILE_ID_KEY_RE.test(key)) continue
    const v = value.trim()
    if (v && v !== '0' && v.toLowerCase() !== 'null') out.set(path, v)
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
  const req = requestJsonOf(step)
  return [
    step.pathAndQuery ?? step.route ?? '',
    step.requestBody ?? '',
    req !== undefined ? JSON.stringify(req) : '',
  ].join('\n')
}

/** `value` occurs in `text` as a whole token (not inside a longer identifier such as `doc_12` for `doc_1`). */
function containsToken(text: string, value: string): boolean {
  const isIdChar = (c: string | undefined): boolean => c !== undefined && /[A-Za-z0-9_-]/.test(c)
  for (let at = text.indexOf(value); at >= 0; at = text.indexOf(value, at + 1)) {
    if (!isIdChar(text[at - 1]) && !isIdChar(text[at + value.length])) return true
  }
  return false
}

function headerNames(headers: Record<string, string> | null | undefined): Set<string> {
  return new Set(Object.keys(headers ?? {}).map(k => k.trim().toLowerCase()))
}

const isAnonymousHandle = (handle: string | null | undefined): boolean =>
  !handle?.trim() || ANON_HANDLE_RE.test(handle.trim())

/** Truly credential-free: the shared kernel predicate plus an empty / anonymous actor handle. */
function isCredentialFree(entry: ReceiptTranscriptEntry): boolean {
  return (
    isAnonymousHandle(entry.step.actor.handle) &&
    isCredentiallessEntry(entry as HostTranscriptEntry)
  )
}

function isAuthenticated(entry: ReceiptTranscriptEntry): boolean {
  if (isCredentialFree(entry)) return false
  const wire = entry.wireCredentialProvenance
  return (
    !isAnonymousHandle(entry.step.actor.handle) ||
    Boolean(wire?.authenticated || wire?.personaHandle || wire?.session || entry.sessionId) ||
    ['cookie', 'bearer', 'header'].includes(entry.step.actor.auth)
  )
}

/** Auth denial on a 2xx transport status: login HTML, or an error-only JSON envelope. */
function isSoftDenied(step: ImpactStep): boolean {
  if (/<input\b[^>]*type\s*=\s*["']?password/i.test(step.body ?? '')) return true
  const json = parsedJson(step)
  if (!json || typeof json !== 'object' || Array.isArray(json)) return false
  const keys = Object.keys(json as Record<string, unknown>)
  return keys.some(
    k => ERROR_ENVELOPE_KEY_RE.test(k) && Boolean((json as Record<string, unknown>)[k]),
  )
}

/** Request body keys: JSON leaves, `k=v&...` form fields and multipart part names. */
function requestBodyKeys(step: ImpactStep): string[] {
  const body = step.requestBody ?? ''
  const form = /^[^=&\s{[]+=/.test(body.trim()) ? [...new URLSearchParams(body.trim()).keys()] : []
  const parts = [...body.matchAll(/\bname="([^"]+)"/gi)].map(m => m[1]!)
  return [...jsonLeaves(requestJsonOf(step)).map(([, key]) => key), ...form, ...parts]
}

/** Credential-bearing parts of a header value: the whole value, the token after an auth scheme, cookie pair values. */
const credentialParts = (v: string): string[] =>
  [v, v.replace(/^\S+\s+/, ''), ...v.split(';').map(p => p.split('=').slice(1).join('=').trim())]
    .map(p => p.trim())
    .filter(p => p.length >= 8)

/** A trace-context header whose value breaks the W3C grammar is not transport (it may carry a credential). */
const malformedTrace = ([k, v]: [string, string]): boolean =>
  TRACE_CONTEXT_VALUE_RE.get(k.trim().toLowerCase())?.test(String(v).trim()) === false

/** Out-of-band credential carrier on the anonymous probe (see the module header), or null. */
function outOfBandCredential(
  probe: ReceiptTranscriptEntry,
  entries: readonly ReceiptTranscriptEntry[],
): string | null {
  const step = probe.step,
    raw = step.pathAndQuery ?? step.route ?? ''
  if (raw.includes('?') || (probe.origin ?? step.origin ?? '').includes('@'))
    return 'a query string or URL userinfo'
  const headers = Object.entries(step.requestHeaders ?? {})
  if (headers.some(h => !TRANSPORT_HEADERS.has(h[0].trim().toLowerCase()) || malformedTrace(h)))
    return 'a non-transport request header'
  const sent = [
    raw,
    JSON.stringify(headers),
    step.requestBody ?? '',
    JSON.stringify(requestJsonOf(step) ?? ''),
  ].join('\n')
  const secrets = entries
    .filter(e => e !== probe)
    .flatMap(e => [
      ...(isCredentialFree(e) ? [] : Object.entries(e.step.requestHeaders ?? {}))
        .filter(
          ([k]) =>
            !TRANSPORT_HEADERS.has(k.trim().toLowerCase()) ||
            k.trim().toLowerCase() === 'tracestate',
        )
        .flatMap(([, v]) => credentialParts(String(v))),
      ...jsonLeaves(parsedJson(e.step)).flatMap(([, k, v]) =>
        MINTED_CREDENTIAL_KEY_RE.test(k) ? [v] : [],
      ),
      ...Object.entries(e.step.responseHeaders ?? {})
        .filter(([k]) => k.trim().toLowerCase() === 'set-cookie')
        .flatMap(([, v]) => credentialParts(String(v).split(';', 1)[0]!)),
    ])
    .filter(v => v.trim().length >= 8)
  return secrets.some(v => sent.includes(v.trim())) ? 'a principal credential value' : null
}

function credentialLifecycleReason(probe: ImpactStep): string | null {
  if (isCredentialIssuanceSegments(segmentsOf(routeOf(probe)))) {
    return 'the probed route issues or lists credentials/sessions'
  }
  if (PUBLIC_ROUTE_RE.test(routeOf(probe))) return 'the probed route is a public/share-link surface'
  if (
    segmentsOf((probe.pathAndQuery ?? probe.route ?? '').split(/[?#]/, 1)[0]!).some(
      isAnonymousByDesignSegment,
    )
  ) {
    return 'the probed route is an account enrollment / sign-in / health surface'
  }
  if (
    requestBodyKeys(probe).some(
      key => CREDENTIAL_BODY_KEY_RE.test(key) || TOKEN_BODY_KEY_RE.test(key),
    )
  ) {
    return 'the anonymous request submits credential material (login / MFA / token grant)'
  }
  if (headerNames(probe.responseHeaders).has('set-cookie'))
    return 'the anonymous response mints a session cookie'
  if (jsonLeaves(parsedJson(probe)).some(([, key]) => MINTED_CREDENTIAL_KEY_RE.test(key))) {
    return 'the anonymous response returns session/token material'
  }
  return null
}

function reject(
  code: MissingAuthenticationRejectCode,
  reason: string,
  evidence: Record<string, unknown>,
): MissingAuthenticationAssessment {
  return {
    confirmed: false,
    rejectedBy: code,
    reason: `missing_authentication rejected (${code}): ${reason}`,
    evidence: { ...evidence, rejectedBy: code },
  }
}

/** No dot segment, `%`-escape or backslash: the server may resolve such a path outside the recorded namespace. */
const isPlainPath = (p: string): boolean =>
  !p.includes('%') && !p.includes('\\') && !segmentsOf(p).some(s => s === '.' || s === '..')

/** Credential-free 302/303/307/308 whose `Location` the shared protocol codec folds to a login/SSO sink. */
const isAuthSinkBounce = (e: ReceiptTranscriptEntry): boolean => {
  if (!AUTH_BOUNCE_STATUSES.has(e.step.status ?? 0)) return false
  const o = foldTranscriptEntryOutcome(e)
  return o.kind === 'redirect' && o.redirect === 'auth_sink'
}

/** Rotating transport headers that never select a handler (trace ids, nonces, body length). */
const VOLATILE_HEADERS: ReadonlySet<string> = new Set([
  'content-length',
  'traceparent',
  'tracestate',
  'x-kovo-trace-id',
  'x-kovo-verify-nonce',
])
const headerMap = (s: ImpactStep): Map<string, string> =>
  new Map(
    Object.entries(s.requestHeaders ?? {}).map(([k, v]) => [
      k.trim().toLowerCase(),
      String(v).trim(),
    ]),
  )

/**
 * `a` (authenticated witness) is the bounced request `e` apart from host-attested credentials: both origins and raw
 * `pathAndQuery` recorded and equal (case kept, trailing slash only), same method, identical recorded request JSON AND
 * raw body, the bounce carries only well-formed transport headers, every non-volatile transport header is identical,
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
  if (JSON.stringify(a.step.requestJson ?? null) !== JSON.stringify(e.step.requestJson ?? null))
    return false
  if ((a.step.requestBody ?? '') !== (e.step.requestBody ?? '')) return false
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
): boolean {
  if (!isHttpAuthDenied(e.step.status) && !isAuthSinkBounce(e)) return false
  return entries.some(
    a =>
      a !== e &&
      sameRequestModuloCredentials(a, e) &&
      isAuthenticated(a) &&
      isHttp2xx(a.step.status) &&
      !isSoftDenied(a.step),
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
      if (!sameOrigin(e, probe) || !isCredentialFree(e) || !isGuardDenial(e, entries)) return false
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
  if (!(prg || isHttp2xx(probe.step.status)) || isSoftDenied(probe.step)) {
    return reject(
      'probe_denied',
      `the anonymous probe was denied (${probe.step.status ?? 'no status'}); the route enforces authentication.`,
      { ...base, probeDenied: true },
    )
  }
  const oob = isCredentialFree(probe)
    ? outOfBandCredential(probe, input.entries)
    : 'an actor, session or credential header'
  if (oob) {
    return reject('probe_not_anonymous', `the probe carried ${oob}.`, base)
  }
  if (!isAuthenticated(control) || !(prg || isHttp2xx(control.step.status))) {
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
  const lifecycle = credentialLifecycleReason(probe.step)
  if (lifecycle)
    return reject(
      'credential_lifecycle',
      `${lifecycle}; such surfaces are anonymous by design.`,
      base,
    )

  let persisted: { readonly label: string; readonly evidence: Record<string, unknown> }
  if (prg) {
    const authedRead = (e: ReceiptTranscriptEntry): boolean =>
      isAuthenticated(e) && isHttp2xx(e.step.status) && !isSoftDenied(e.step)
    const w = prgPersistenceWitness(input.entries, probe, prg.target, authedRead)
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
    const minted = mintedResourceKey(input.entries, control, probe)
    if (!minted) {
      return reject(
        'no_persisted_resource',
        'the anonymous 2xx response carries no freshly minted resource id distinct from the control id under the same key ' +
          '(a static, echoed or pre-existing response is not persisted state).',
        base,
      )
    }
    persisted = { label: `distinct "${minted}"`, evidence: { mintedIdKey: minted } }
  }
  const guard = findSiblingAuthGuard(input.entries, probe)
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

const HOST_PROVENANCE_KEYS = [
  'wireCredentialProvenance',
  'sessionId',
  'consumedCapabilityId',
  'consumedCapabilities',
  'origin',
] as const
type HostProvenanceKey = (typeof HOST_PROVENANCE_KEYS)[number]

/** Boundary arm a confirmed auth-state differential reports (`BoundaryArm` in `oracle-invariants.ts`). */
export const AUTH_STATE_ARM = 'auth_state_differential'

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
