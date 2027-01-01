/**
 * Invariant 3 — Revoked / Stale / Lower-Role Credential Provenance (V9-C1 formal confirmation microkernel).
 * Strictly pure: no I/O, no clocks/randomness/env, no async, no module-level mutable state, regex literals only.
 */
import type {
  CompositeProofReceipt,
  CompositeVerifyOptions,
  HostTranscriptEntry,
} from '../../composite-receipt.ts'
import { normalizeExchangeOrigin, originsAgree } from '../../v8-oracle-families.ts'
import {
  cleanExactPath,
  matchesNormalizedDotSegmentPath,
  type TerminalContractKind,
} from '../../v8-oracle-hydrate.ts'
import {
  TRANSPORT_FRAMING_REQUEST_HEADERS,
  USER_AGENT_BASELINE_REQUEST_HEADERS,
} from '../../core/http/credential-headers.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type { TimelineEpoch } from '../evidence-view/types.ts'
import { decodeQueryPart } from '../evidence-view/wire-completeness.ts'
import { buildEvidenceFactGraph } from '../fact-graph/builder.ts'
import {
  isHttpAuthDenied,
  isHttpDeniedOrNotFound,
  isObjectIdKey,
  isSubstantiveMetaKey,
  isSubstantiveSuccess,
} from '../fact-graph/predicates.ts'
import {
  controlDefect,
  evaluateStalePrivilegeUseGuard,
  type ControlCredentialDefect,
  type StalePrivilegeEntry,
  type StalePrivilegeGuardParams,
} from '../support/stale-privilege-guard.ts'
import {
  clockArmOf,
  legacyClockBefore,
  strictlyBeforeByHostOrder,
  type ClockArm,
} from '../support/host-order.ts'
import { actorOfEntry as actorOf, tryDec } from '../support/hydrate-1.ts'
import { partReadings } from '../support/decoded-request-plane.ts'
import { readStepJson } from '../support/json-leaves.ts'
import { hasVaultScrubbedRequestPlane } from '../../host-fact-log.ts'
import {
  ALLOWED_ANON_BYPASS_HEADERS,
  URL_REWRITE_BYPASS_HEADERS,
  isNetworkOriginHeader,
  isThrottledOrWafAnswer,
} from '../support/non-public-wire-stage.ts'
import { codepointCmp, sha256Hex } from './crypto-forgery.ts'
import {
  KERNEL_SYNTHETIC_INVALID_BEARER_SENTINEL,
  isSyntheticProbeSentinelHeader,
} from '../support/request-credentials.ts'

export {
  KERNEL_SYNTHETIC_INVALID_BEARER_SENTINEL,
  isSyntheticProbeSentinelHeader,
} from '../support/request-credentials.ts'

const ANON_ACTOR_RE = /^(?:anon(?:ymous)?|unauth(?:enticated)?|guest)$/i
/** Unattested credential header-name floor (RFC 9110/6265 planes + custom key/token/session/id carriers); never narrowed. */
const CREDENTIAL_HEADER_RE =
  /^(?:(?:proxy-)?authorization|cookie|(?:x-)?(?:api|auth|access|session|bearer|jwt|token|secret)[-_]?(?:key|token|id|secret)?)$/i
const UNAUTH_CRED_HEADER_RES: readonly RegExp[] = [
  /^(?:(?:proxy-)?authorization|cookie|private[-_]?token|ocp[-_]apim[-_]subscription[-_]key)/i,
  /(?:^|[-_])(?:key|token|secret|auth|session|sig|signature|cookie|credential|ticket|bearer|jwt)$/i,
  /(?:^|[-_])(?:apikey|sessionid|pwd|pass|pw|pin|passcode|passphrase|otp)$/i,
]
const CRED_QUERY_KEY_RES: readonly RegExp[] = [
  /^(?:(?:access|refresh|id|auth|oauth|session|bearer|share|invite|reset|verify|magic)?[-_]?tokens?)$/i,
  /^(?:(?:api|security|csrf|xsrf|private|client|signing)[-_]?tokens?)$/i,
  /^(?:(?:api|access|auth|secret|private|signing|client|subscription)?[-_]?keys?|apikey|jwt|auth|session(?:_?id)?|sid|code|invite_?code)$/i,
  /^(?:auth_?ticket|ticket|sig|signature|hmac|mac|secret|password|passwd|pwd|pass|pw|pin|passcode|passphrase|otp|credential)$/i,
  /^x[-_](?:amz|goog)[-_](?:signature|credential|security[-_]token)$/i,
]
const ISO_DATE_RE =
  /^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?$/i
const JWT_SHAPE_RE = /^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}$/
const HEX_TOKEN_RE = /^(?:[a-z]{1,8}[_-])?[0-9a-f]{10,}$/i
const UUID_TOKEN_RE =
  /^(?:[a-z]{1,8}[_-])?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const INLINE_CRED_ASSIGN_RES: readonly RegExp[] = [
  /(?:^|[\s(,;{&"'`])(?:password|passwd|pwd|pass|pw|pin|passcode|passphrase|otp|secret|bearer|jwt)\s*[:=]\s*["']?[^\s"',;)}&]+/i,
  /(?:^|[\s(,;{&"'`])(?:(?:api|access)[-_]?key|apikey|(?:auth|access)[-_]?token|session[-_]?id|credential|signature|hmac)\s*[:=]\s*["']?[^\s"',;)}&]+/i,
]
const SHA256_PREFIX_RE = /^[0-9a-f]{12,64}$/i
const AUTH_SCHEME_PREFIX_RE = /^(?:Bearer|Basic|Token|ApiKey|Key)\s+/i
const FORBIDDEN_MAP_KEY_RE = /^(?:__proto__|constructor|prototype)$/i
// @syntactic-regex: wire-grammar
const UNAUTH_SKIP_HDR_NAMES: ReadonlySet<string> = new Set([
  ...USER_AGENT_BASELINE_REQUEST_HEADERS,
  'pragma',
  'content-type',
  'content-length',
])
const HOP_BY_HOP_HDR_NAMES: ReadonlySet<string> = new Set(TRANSPORT_FRAMING_REQUEST_HEADERS)
const MAX_REQ_WALK_DEPTH = 16
const MAX_REQ_WALK_TOKENS = 2048
const MAX_REQ_BODY_CHARS = 65_536
/** Anon denied control freshness window (ms); a control older than this cannot bind the sentinel probe (fail closed). */
const MAX_ANON_CONTROL_AGE_MS = 300_000
const READ_ONLY_HTTP_METHOD_RE = /^(?:GET|HEAD|OPTIONS)$/i

const matchesAny = (res: readonly RegExp[], s: string): boolean => res.some(re => re.test(s))
const normAct = (a: string | null | undefined): string | null =>
  !a || ANON_ACTOR_RE.test(a.trim()) ? null : a.trim().toLowerCase()
const splitCamelKey = (k: string): string =>
  k
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .trim()
    .toLowerCase()
const sha256Prefix12 = (raw: string): string =>
  sha256Hex(raw.length > 4096 ? raw.slice(0, 4096) : raw).slice(0, 12)
const normOriginLocal = (o: string | null | undefined): string =>
  normalizeExchangeOrigin({ origin: o }) ?? ''
const isCredQueryKey = (k: string): boolean =>
  Boolean(k && matchesAny(CRED_QUERY_KEY_RES, splitCamelKey(k)))
const isFinNum = (n: unknown): n is number => typeof n === 'number' && Number.isFinite(n)
const strOf = (v: unknown): string => (typeof v === 'string' ? v : String(v ?? ''))
const entryPath = (e: HostTranscriptEntry): string => e.step.pathAndQuery ?? e.step.route ?? ''

function splitPathQuery(raw: string | undefined): { path: string; query: string } {
  const noHash = (raw ?? '').split('#', 1)[0] ?? ''
  const qIdx = noHash.indexOf('?')
  return qIdx >= 0
    ? { path: noHash.slice(0, qIdx), query: noHash.slice(qIdx + 1) }
    : { path: noHash, query: '' }
}

function forEachKv(
  raw: string,
  sep: RegExp,
  fn: (k: string, v: string, hasEq: boolean) => boolean | void,
): boolean {
  for (const part of raw.split(sep)) {
    if (!part) continue
    const eq = part.indexOf('=')
    if (fn(eq >= 0 ? part.slice(0, eq) : part, eq >= 0 ? part.slice(eq + 1) : '', eq >= 0) === true)
      return true
  }
  return false
}

/** True when a string has high-entropy credential/token shape (JWT, hex/UUID capability, or mixed-class secret). */
function isHighEntropyCredentialValue(raw: string, minMixedLen = 16): boolean {
  const cleaned = raw.trim().replace(AUTH_SCHEME_PREFIX_RE, '').trim()
  const floorLen = Math.min(10, minMixedLen)
  if (cleaned.length < floorLen || cleaned.length > 4096 || ISO_DATE_RE.test(cleaned)) return false
  for (const part of cleaned.split(/[\s;]+/)) {
    const t = part.includes('=') ? part.slice(part.indexOf('=') + 1).trim() : part.trim()
    if (t.length < floorLen || ISO_DATE_RE.test(t)) continue
    if (JWT_SHAPE_RE.test(t) || UUID_TOKEN_RE.test(t)) return true
    const counts = new Map<string, number>()
    for (const ch of t) counts.set(ch, (counts.get(ch) ?? 0) + 1)
    let h = 0
    for (const c of counts.values()) {
      const p = c / t.length
      h -= p * Math.log2(p)
    }
    if (HEX_TOKEN_RE.test(t) && (t.length >= 16 ? h >= 2.5 : h >= 2.7)) return true
    const classes = Number(/[a-z]/.test(t)) + Number(/[A-Z]/.test(t)) + Number(/\d/.test(t))
    if (t.length >= 16 && classes >= 2 && counts.size >= 7 && h >= 2.8) return true
    if (
      t.length >= minMixedLen &&
      t.length < 16 &&
      /^[A-Za-z0-9_]+$/.test(t) &&
      counts.size >= 7 &&
      h >= 2.8 &&
      (classes >= 3 ||
        (classes >= 2 &&
          (t.match(/\d/g)?.length ?? 0) >= 2 &&
          (t.match(/[A-Za-z]/g)?.length ?? 0) >= 2))
    )
      return true
    if (t.length >= 24 && /^[A-Za-z0-9+/=_-]+$/.test(t) && counts.size >= 10 && h >= 3.5)
      return true
  }
  return false
}

/**
 * Every reading of one path segment: `&` is escaped first, as in a path it is text, never a separator to drop. The
 * escaped text itself is no reading: the digits of a `%26` nobody sent would make a file name look like a secret.
 */
const segmentReadings = (seg: string): readonly string[] => {
  const escaped = seg.replaceAll('&', '%26')
  return [seg, ...partReadings(escaped, 'literal').filter(r => r !== escaped)]
}

function hasQueryCredential(e: HostTranscriptEntry): boolean {
  const { query } = splitPathQuery(entryPath(e))
  return (
    Boolean(query) &&
    // Strict: a key also takes an anonymous read away from the public-route vetoes (`isAnonEquivalentEntry`), so a guess
    // past a broken escape (`%u0074oken`) never counts as one.
    forEachKv(query, /[&?]/, rawK => isCredQueryKey(tryDec(rawK.trim()).trim()))
  )
}

function hasUrlHighEntropyCredential(e: HostTranscriptEntry): boolean {
  const { path, query } = splitPathQuery(entryPath(e))
  for (const seg of path.split('/')) {
    if (segmentReadings(seg).some(r => isHighEntropyCredentialValue(r, 10))) return true
  }
  return (
    Boolean(query) &&
    forEachKv(query, /[&?]/, (_k, rawV, hasEq) =>
      Boolean(
        hasEq &&
        rawV &&
        [rawV, ...partReadings(rawV, 'form')].some(r => isHighEntropyCredentialValue(r, 12)),
      ),
    )
  )
}

function hasSyntheticSentinelAuthorizationOnly(e: HostTranscriptEntry): boolean {
  let saw = false
  for (const [k, v] of Object.entries(e.step.requestHeaders ?? {})) {
    const lk = k.trim().toLowerCase()
    if (!CREDENTIAL_HEADER_RE.test(lk) && !matchesAny(UNAUTH_CRED_HEADER_RES, lk)) continue
    if (!isSyntheticProbeSentinelHeader(k, v)) return false
    saw = true
  }
  return saw
}

function isSyntheticSentinelOnlyWireProvenance(e: HostTranscriptEntry): boolean {
  const w = e.wireCredentialProvenance
  if (!w) return true
  if (w.personaHandle || w.session || w.authMutated) return false
  if (
    [w.vaultHeaderNames, w.vaultCookieNames, w.jarCookieNames, w.cookieNames].some(
      a => (a?.length ?? 0) > 0,
    )
  )
    return false
  if (!(w.sources ?? []).every(s => s === 'caller_self_minted')) return false
  if (
    ![...(w.headerNames ?? []), ...(w.callerAuthHeaderNames ?? [])].every(
      h => h.trim().toLowerCase() === 'authorization',
    )
  )
    return false
  if (!w.authenticated) return !w.source || w.source === 'none' || w.source === 'caller_self_minted'
  return w.source === 'caller_self_minted' && (w.sources?.length ?? 0) > 0
}

const hasNoActorIdentity = (e: HostTranscriptEntry): boolean =>
  !normAct(actorOf(e)) &&
  !normAct(e.step.actor.handle) &&
  !e.step.actor.role &&
  !e.step.actor.tenant &&
  !e.actorRoleLabel &&
  !e.actorTenant &&
  !e.actorPrivilege &&
  !e.sessionId &&
  !e.consumedCapabilityId &&
  !e.consumedCapabilities?.length &&
  !e.cryptoAttestations?.length &&
  !hasQueryCredential(e)

const anyNonEmpty = (lists: readonly (readonly unknown[] | null | undefined)[]): boolean =>
  lists.some(a => (a?.length ?? 0) > 0)

/**
 * Broker/host custody facts: persona, session jar, attested auth header/cookie names, or a sealed capability placement.
 * Placement `personaAuthKind: 'cookie'`, `jarCookieNames` and `authenticatingCookieName` are NOT read: the host derives
 * them from the request's own `Cookie` header (`deriveCredentialPlacement`), which the header floor already vetoes;
 * custody cookies stay attested via placement `vaultCookieNames` and every wire-provenance vault/jar/cookie name.
 */
function carriesCustodyCredential(e: HostTranscriptEntry): boolean {
  const w = e.wireCredentialProvenance,
    p = e.credentialPlacement
  if (w && (w.personaHandle || w.session || w.authenticated || w.authMutated)) return true
  if (
    w &&
    ((w.source && w.source !== 'none') || anyNonEmpty([w.sources, w.headerNames, w.cookieNames]))
  )
    return true
  if (
    w &&
    anyNonEmpty([w.vaultHeaderNames, w.vaultCookieNames, w.jarCookieNames, w.callerAuthHeaderNames])
  )
    return true
  if (!p) return false
  if (p.personaAuthKind === 'bearer' || p.personaAuthKind === 'header') return true
  return (
    p.capabilityAuthInjected === true ||
    anyNonEmpty([p.capabilityTargets, p.wireAuthHeaders, p.headerNames, p.vaultCookieNames])
  )
}

/**
 * Percent-decodes each `&` piece on its own, so one malformed escape cannot keep a sibling piece encoded. Strict inside a
 * piece: a match also takes an anonymous read away from the public-route vetoes (`isVetoCredentialFree`).
 */
const decodeEachPiece = (raw: string): string =>
  raw
    .split('&')
    .map(p => tryDec(p.replaceAll('+', ' ')))
    .join('\n')

/** A vault/broker-issued value anywhere in the request: the host scrub fact or a `[redacted:...]` placeholder in any plane. */
function carriesIssuedCredentialValue(e: HostTranscriptEntry): boolean {
  if (e.requestPlaneVaultScrubbed === true) return true
  // The sealed body plane only: an unreadable (`unseen`) body is covered by the host scrub fact over the raw wire.
  const plane = sealedRequestPlane(e)
  const bodies = [plane.kind === 'json' || plane.kind === 'text' ? plane.text : '']
  const target = entryPath(e)
  return hasVaultScrubbedRequestPlane({
    pathAndQuery: `${target}\n${decodeEachPiece(target)}`,
    requestHeaders: e.step.requestHeaders ?? null,
    rawRequestBody: [...bodies, ...bodies.map(decodeEachPiece)].join('\n'),
    carrierText: e.carrierText ?? null,
  })
}

/** Label/header-level credential-free shape: no actor/persona/session label and no credential header name. */
const hasNoCredentialLabelOrHeader = (e: HostTranscriptEntry): boolean =>
  hasNoActorIdentity(e) &&
  (!e.step.actor.auth || e.step.actor.auth === 'unknown') &&
  !e.wireCredentialProvenance?.personaHandle &&
  !e.wireCredentialProvenance?.authenticated &&
  !e.wireCredentialProvenance?.session &&
  !Object.keys(e.step.requestHeaders ?? {}).some(h => CREDENTIAL_HEADER_RE.test(h.trim()))

/** Credential-free: no actor/persona, no broker custody, no issued value in any request plane, no credential header. */
export const isCredentiallessEntry = (e: HostTranscriptEntry): boolean =>
  hasNoCredentialLabelOrHeader(e) &&
  !carriesCustodyCredential(e) &&
  !carriesIssuedCredentialValue(e)

const isSentinelOnlyShape = (e: HostTranscriptEntry): boolean =>
  hasSyntheticSentinelAuthorizationOnly(e) &&
  hasNoActorIdentity(e) &&
  (!e.step.actor.auth || e.step.actor.auth === 'unknown' || e.step.actor.auth === 'bearer') &&
  isSyntheticSentinelOnlyWireProvenance(e)

/** Unauthenticated (`anon`) probe whose SOLE auth header is exact `Authorization: Bearer kovo-invalid-probe`. */
export const isSyntheticSentinelCredentiallessEntry = (e: HostTranscriptEntry): boolean =>
  isSentinelOnlyShape(e) && !carriesIssuedCredentialValue(e)

/**
 * Anon-equivalent (VETO witness only: public 2xx, single-principal self-flow): sentinel shape, or label/header
 * credential-free with only empty/anon/public actor labels. Never narrowed by the custody / issued-value vetoes: a
 * label-free exchange carrying an unattributed issued value stays a witness, so it cannot lift a veto (R3-05 R11).
 */
export const isAnonEquivalentEntry = (e: HostTranscriptEntry): boolean =>
  isSentinelOnlyShape(e) ||
  ([
    e.step.actor.role,
    e.step.actor.tenant,
    e.actorRoleLabel,
    e.actorTenant,
    e.actorPrivilege,
  ].every(v => /^(?:anon(?:ymous)?|public)?$/i.test(strOf(v))) &&
    hasNoCredentialLabelOrHeader({
      ...e,
      actorRoleLabel: null,
      actorTenant: null,
      actorPrivilege: null,
      step: { ...e.step, actor: { ...e.step.actor, role: null, tenant: null } },
    }))
/** HTML document: text/html or XHTML Content-Type, or an HTML document body (any media type). */
export const isHtmlDocumentEntry = (e?: HostTranscriptEntry): boolean =>
  /^\s*<(?:!doctype\s+html|html|head|body)\b/i.test(strOf(e?.step.body)) ||
  Object.entries(e?.step.responseHeaders ?? {}).some(h =>
    /^\s*content-type\s*:\s*(?:text\/html|application\/xhtml\+xml)\b/i.test(h.join(':')),
  )

/** Capabilities minted by the given (upstream, executed) exchanges: emitted plus host-attested derived capabilities. */
export function collectMintedCapabilities(entries: readonly HostTranscriptEntry[]): Set<string> {
  return new Set(
    entries.flatMap(e => [
      ...(e.emittedCapabilities ?? []),
      ...(e.cryptoAttestations ?? []).flatMap(a =>
        a.derivedCapabilityId ? [a.derivedCapabilityId] : [],
      ),
    ]),
  )
}

/** DAG-minted credential provenance: terminal authenticates with a capability minted inside the verified upstream DAG. */
export function isDagMintedCredential(
  termEx: HostTranscriptEntry | undefined,
  termRawActor: string | null,
  upstreamMintedCaps: ReadonlySet<string>,
  isPersonaLoginCap: (cap: string) => boolean,
): boolean {
  return Boolean(
    termEx &&
    termRawActor?.startsWith('cap:') &&
    !isPersonaLoginCap(termRawActor) &&
    (upstreamMintedCaps.has(termRawActor) ||
      (termEx.cryptoAttestations ?? []).some(
        x =>
          x.derivedCapabilityId === termRawActor &&
          upstreamMintedCaps.has(x.derivedFromCapabilityId),
      )),
  )
}

export type ControlCredentialLegitimacy = 'absent' | 'legitimate' | ControlCredentialDefect

/** Legitimacy of a denied control's credential relative to the terminal it is paired with. */
export function classifyControlCredentialLegitimacy<T extends StalePrivilegeEntry>(
  control: T | undefined,
  terminal: T | undefined,
  sameCred: (a: T, b: T) => boolean,
): ControlCredentialLegitimacy {
  return !control || !terminal
    ? 'absent'
    : (controlDefect(control, terminal, sameCred) ?? 'legitimate')
}

export interface CredentialProvenanceVerdict {
  readonly invariant: 'credential_provenance'
  readonly holds: boolean
  readonly reason: string | null
  readonly controlLegitimacy: ControlCredentialLegitimacy
}

/** Invariant 3: revoked / stale / lower-role credential provenance verdict for a composite terminal exchange. */
export function evaluateCredentialProvenanceInvariant<T extends StalePrivilegeEntry>(
  p: StalePrivilegeGuardParams<T>,
): CredentialProvenanceVerdict {
  const reason = evaluateStalePrivilegeUseGuard(p)
  return {
    invariant: 'credential_provenance',
    holds: reason === null,
    reason,
    controlLegitimacy: classifyControlCredentialLegitimacy(p.terminalCtrl, p.termEx, p.sameCred),
  }
}

function grantSecretPrefixSet(
  options: Pick<CompositeVerifyOptions, 'grantSecretPrefixes'>,
): Set<string> {
  const out = new Set<string>()
  for (const raw of options.grantSecretPrefixes ?? []) {
    const p = raw.trim().toLowerCase()
    if (SHA256_PREFIX_RE.test(p)) out.add(p.slice(0, 12))
  }
  return out
}

const CP_EPOCH: TimelineEpoch = Object.freeze({ id: 'credential-provenance-request' })
const CP_EXCHANGE = 'credential-provenance-request'
/**
 * C60: a request body as one sealed view shows it (`outcome_oracle_exchanges`: raw wire text before the losslessly
 * re-encoded record): unsent, one JSON reading, non-JSON text, or `unseen` (unreadable, repeated key, cut: fails closed).
 */
type RequestPlane =
  | { readonly kind: 'none' }
  | { readonly kind: 'json'; readonly text: string; readonly value: unknown }
  | { readonly kind: 'text'; readonly text: string }
  | { readonly kind: 'unseen' }
const NO_BODY: RequestPlane = Object.freeze({ kind: 'none' })
const UNSEEN: RequestPlane = Object.freeze({ kind: 'unseen' })

function sealedRequestPlane({ step }: HostTranscriptEntry): RequestPlane {
  const view = sealLiveEvidenceView({
    kind: 'outcome_oracle_exchanges',
    epoch: CP_EPOCH,
    custody: 'legacy_host_window',
    exchanges: [{ ...step, exchangeId: CP_EXCHANGE, seq: 0, pathAndQuery: '/', status: 0 }],
  })
  const ref = view.ref(CP_EXCHANGE)
  if ('kind' in ref) return UNSEEN
  const att = view.rawBodyText(ref, 'request')
  if ('kind' in att) return att.suffix === 'envelope_absent' ? NO_BODY : UNSEEN
  const text = view.read(att)
  if (text === '') return NO_BODY
  const walk = view.walkPayload(ref, 'request', null)
  if (walk.kind !== 'unwalked') return { kind: 'json', text, value: JSON.parse(text) as unknown }
  return walk.fact.suffix === 'json_malformed' ? { kind: 'text', text } : UNSEEN
}

/** Same request plane: both unsent, equal non-JSON text, or key-order-canonical equal JSON (`unseen` never matches). */
function sameRequestPlane(a: RequestPlane, b: RequestPlane): boolean {
  if (a.kind === 'none' || a.kind === 'unseen') return a.kind === 'none' && b.kind === 'none'
  if (a.kind === 'text') return b.kind === 'text' && a.text === b.text
  const ca = canonicalizeRequestJson(a.value)
  return ca !== null && b.kind === 'json' && ca === canonicalizeRequestJson(b.value)
}

function hasRequestJsonCredential(
  node: unknown,
  depth = 0,
  state: { count: number } = { count: 0 },
): boolean {
  if (node == null) return false
  if (depth > MAX_REQ_WALK_DEPTH || state.count >= MAX_REQ_WALK_TOKENS) return true
  if (typeof node === 'string') {
    state.count += 1
    return isHighEntropyCredentialValue(node) || matchesAny(INLINE_CRED_ASSIGN_RES, node)
  }
  if (typeof node !== 'object') return false
  if (Array.isArray(node)) {
    return (
      node.length > MAX_REQ_WALK_TOKENS ||
      node.some(x => hasRequestJsonCredential(x, depth + 1, state))
    )
  }
  const entries = Object.entries(node as Record<string, unknown>)
  if (entries.length > MAX_REQ_WALK_TOKENS) return true
  for (const [k, v] of entries) {
    state.count += 1
    if (
      state.count > MAX_REQ_WALK_TOKENS ||
      isCredQueryKey(k) ||
      hasRequestJsonCredential(v, depth + 1, state)
    )
      return true
  }
  return false
}

/** Non-JSON wire body: inline assignment, whole-text (pre-C60 string-record veto: multipart) or field high entropy, cred key. */
function hasRequestBodyCredential(rawBody: string): boolean {
  if (rawBody.trim().length === 0) return false
  if (rawBody.length > MAX_REQ_BODY_CHARS) return true
  const trimmed = rawBody.trim()
  if (matchesAny(INLINE_CRED_ASSIGN_RES, trimmed) || isHighEntropyCredentialValue(trimmed))
    return true
  return forEachKv(trimmed, /[&\r\n]+/, (rk, rv, hasEq) => {
    const seg = rk.trim()
    if (!hasEq) return Boolean(seg && isHighEntropyCredentialValue(seg, 12))
    return (
      partReadings(seg, 'form').some(k => isCredQueryKey(k.trim())) ||
      partReadings(rv.trim(), 'form').some(v => isHighEntropyCredentialValue(v, 12))
    )
  })
}

function canonicalizeRequestJson(
  node: unknown,
  depth = 0,
  st: { count: number } = { count: 0 },
): string | null {
  if (node === undefined) return ''
  if (node === null || typeof node !== 'object') return JSON.stringify(node)
  if (depth > MAX_REQ_WALK_DEPTH || st.count >= MAX_REQ_WALK_TOKENS) return null
  if (Array.isArray(node)) {
    if (node.length > MAX_REQ_WALK_TOKENS) return null
    const items: string[] = []
    for (const x of node) {
      st.count += 1
      const c = canonicalizeRequestJson(x, depth + 1, st)
      if (c === null) return null
      items.push(c)
    }
    return `[${items.join(',')}]`
  }
  const rec = node as Record<string, unknown>,
    keys = Object.keys(rec).sort()
  if (keys.length > MAX_REQ_WALK_TOKENS) return null
  const pairs: string[] = []
  for (const k of keys) {
    st.count += 1
    if (rec[k] === undefined) continue
    const c = canonicalizeRequestJson(rec[k], depth + 1, st)
    if (c === null) return null
    pairs.push(`${JSON.stringify(k)}:${c}`)
  }
  return `{${pairs.join(',')}}`
}

function collectUnauthRequestPrefixHashes(
  entry: HostTranscriptEntry,
  plane: RequestPlane,
): { overflow: true } | { overflow: false; prefixHashes: Set<string> } {
  const tokens = new Set<string>(),
    prefixHashes = new Set<string>()
  let overflow = false
  const addRaw = (v: unknown): void => {
    if (overflow || (typeof v !== 'string' && typeof v !== 'number')) return
    const raw = String(v).trim()
    if (raw.length < 2) return
    if (tokens.size >= MAX_REQ_WALK_TOKENS) {
      overflow = true
      return
    }
    tokens.add(raw.toLowerCase())
    prefixHashes.add(sha256Prefix12(raw))
    const stripped = raw.replace(AUTH_SCHEME_PREFIX_RE, '').trim()
    if (stripped.length >= 2 && stripped !== raw) {
      tokens.add(stripped.toLowerCase())
      prefixHashes.add(sha256Prefix12(stripped))
    }
  }
  const addPair = (s: string): void => new Set([s, ...partReadings(s, 'form')]).forEach(addRaw)
  const { path, query } = splitPathQuery(entryPath(entry))
  for (const seg of path.split('/')) segmentReadings(seg).forEach(addRaw)
  if (query)
    forEachKv(query, /[&?]/, (rk, rv) => {
      addPair(rk)
      addPair(rv)
    })
  const walk = (node: unknown, depth: number): void => {
    if (overflow || node == null) return
    if (depth > MAX_REQ_WALK_DEPTH) {
      overflow = true
      return
    }
    if (typeof node === 'string' || typeof node === 'number') {
      addRaw(node)
      return
    }
    if (typeof node !== 'object') return
    const list = Array.isArray(node) ? node : Object.values(node as Record<string, unknown>)
    if (list.length > MAX_REQ_WALK_TOKENS) {
      overflow = true
      return
    }
    for (const x of list) {
      walk(x, depth + 1)
      if (overflow) return
    }
  }
  if (plane.kind === 'unseen') return { overflow: true }
  if (plane.kind === 'json') walk(plane.value, 0)
  if (plane.kind !== 'none' && plane.text.trim().length > 0) {
    if (plane.kind === 'text' && plane.text.length > MAX_REQ_BODY_CHARS) return { overflow: true }
    const rb = plane.text.trim()
    addRaw(rb)
    forEachKv(rb, /[&\r\n]+/, (rk, rv, hasEq) => {
      if (hasEq) {
        addPair(rk.trim())
        addPair(rv.trim())
      } else addRaw(rk.trim())
    })
  }
  for (const [k, v] of Object.entries(entry.step.requestHeaders ?? {})) {
    if (!UNAUTH_SKIP_HDR_NAMES.has(k.trim().toLowerCase())) addRaw(v)
  }
  return overflow ? { overflow: true } : { overflow: false, prefixHashes }
}

function matchesGrantSecretPrefixForSentinel(
  rawValue: string,
  grantPrefixes: ReadonlySet<string>,
): boolean {
  if (grantPrefixes.size === 0) return false
  const trimmed = rawValue.trim()
  return (
    grantPrefixes.has(sha256Prefix12(trimmed)) ||
    grantPrefixes.has(sha256Prefix12(trimmed.toLowerCase())) ||
    grantPrefixes.has(sha256Prefix12(KERNEL_SYNTHETIC_INVALID_BEARER_SENTINEL)) ||
    grantPrefixes.has(sha256Prefix12(`Bearer ${KERNEL_SYNTHETIC_INVALID_BEARER_SENTINEL}`))
  )
}

function hasSmuggledRequestCredential(
  e: HostTranscriptEntry,
  options?: Pick<CompositeVerifyOptions, 'grantSecretPrefixes'>,
  opts?: { allowSyntheticSentinel?: boolean },
): boolean {
  if (hasUrlHighEntropyCredential(e)) return true
  const grantPrefixes = options ? grantSecretPrefixSet(options) : new Set<string>()
  for (const [k, v] of Object.entries(e.step.requestHeaders ?? {})) {
    const lk = k.trim().toLowerCase()
    if (UNAUTH_SKIP_HDR_NAMES.has(lk)) continue
    if (opts?.allowSyntheticSentinel && isSyntheticProbeSentinelHeader(k, v)) {
      if (matchesGrantSecretPrefixForSentinel(v, grantPrefixes)) return true
      continue
    }
    // Address literals (IPv6, a port) mix letters and digits, but name hosts.
    if (isNetworkOriginHeader(lk, strOf(v), e.origin)) continue
    if (matchesAny(UNAUTH_CRED_HEADER_RES, lk) || isHighEntropyCredentialValue(strOf(v)))
      return true
  }
  const plane = sealedRequestPlane(e)
  if (plane.kind === 'unseen') return true
  if (plane.kind === 'json' && hasRequestJsonCredential(plane.value)) return true
  if (plane.kind === 'text' && hasRequestBodyCredential(plane.text)) return true
  if (grantPrefixes.size > 0) {
    const refl = collectUnauthRequestPrefixHashes(e, plane)
    if (refl.overflow) return true
    for (const h of refl.prefixHashes) if (grantPrefixes.has(h)) return true
  }
  return false
}

function wwwSiblingOfOrigin(normed: string): string | null {
  let parsed: URL
  try {
    parsed = new URL(normed)
  } catch {
    return null
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return null
  const host = parsed.hostname.toLowerCase().replace(/\.$/, '')
  if (
    !host ||
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal')
  )
    return null
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) || host.includes(':')) return null
  const labels = host.split('.').filter(Boolean)
  if (labels.length < 2) return null
  const siblingHost =
    labels[0] === 'www' ? (labels.length >= 3 ? labels.slice(1).join('.') : null) : `www.${host}`
  if (!siblingHost) return null
  const defaultPort = parsed.protocol === 'https:' ? '443' : '80'
  const port = parsed.port && parsed.port !== defaultPort ? `:${parsed.port}` : ''
  return `${parsed.protocol}//${siblingHost}${port}`
}

/** True when ANY configured grant persona can reach `origin` (including exact `apex <-> www.` siblings; fail-closed). */
export function originHasAllowlistedAttacker(
  origin: string | null | undefined,
  options: Pick<
    CompositeVerifyOptions,
    | 'attackerPersonas'
    | 'forbiddenShortcutPersonas'
    | 'dualTenantAbacPersonas'
    | 'personaRoleLabels'
    | 'personaOriginAllowlists'
  >,
): boolean {
  const personas = [
    ...new Set([
      ...(options.attackerPersonas ?? []),
      ...(options.forbiddenShortcutPersonas ?? []),
      ...(options.dualTenantAbacPersonas ?? []),
      ...Object.keys(options.personaRoleLabels ?? {}),
    ]),
  ]
  if (personas.length === 0) return false
  const target = normOriginLocal(origin)
  if (!target || !options.personaOriginAllowlists) return true
  const byLower = new Map<string, readonly string[]>()
  for (const [k, v] of Object.entries(options.personaOriginAllowlists)) {
    const lk = k.trim().toLowerCase()
    if (lk && !FORBIDDEN_MAP_KEY_RE.test(lk) && Array.isArray(v)) byLower.set(lk, v)
  }
  return personas.some(p => {
    const lp = p.trim().toLowerCase()
    if (!lp) return false
    const allow = byLower.get(lp)
    return (
      allow === undefined ||
      allow.some(entry => {
        const n = normOriginLocal(entry)
        return Boolean(n) && (n === target || wwwSiblingOfOrigin(n) === target)
      })
    )
  })
}

/**
 * The query's identity: decoded pairs, sorted, each part re-encoded (`encodeURIComponent`) so a decoded `&` / `=` never
 * re-splits: `?id=7%26scope%3Dorg` (one pair) and `?id=7&scope=org` (two) stay distinct. `null`: an undecodable part,
 * never equal to any query (fail closed).
 */
function canonicalFullQuery(rawPath: string): string | null {
  const { query } = splitPathQuery(rawPath)
  if (!query) return ''
  const pairs: Array<[string, string]> = []
  const undecodable = forEachKv(query, /[&?]/, (rk, rv) => {
    const k = decodeQueryPart(rk.trim()),
      v = decodeQueryPart(rv.trim())
    if (k === null || v === null) return true
    if (k.trim()) pairs.push([k.trim().toLowerCase(), v.trim()])
  })
  if (undecodable) return null
  return pairs
    .sort((a, b) => codepointCmp(a[0], b[0]) || codepointCmp(a[1], b[1]))
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
    .join('&')
}

function normalizedComparableHeaders(e: HostTranscriptEntry): Map<string, string> {
  const out = new Map<string, string>()
  for (const [k, v] of Object.entries(e.step.requestHeaders ?? {})) {
    const lk = k.trim().toLowerCase()
    if (HOP_BY_HOP_HDR_NAMES.has(lk)) continue
    const sv = strOf(v).trim(),
      val = lk === 'host' ? sv.toLowerCase() : sv
    out.set(lk, out.has(lk) ? `${out.get(lk)}\0${val}` : val)
  }
  return out
}

function combinedResponseText(e: HostTranscriptEntry): string | null {
  const parts: string[] = []
  if (typeof e.step.body === 'string' && e.step.body.trim().length > 0) parts.push(e.step.body)
  if (e.step.json !== undefined) {
    try {
      parts.push(JSON.stringify(e.step.json))
    } catch {
      return null
    }
  }
  return parts.join('\n')
}

/** True when a JSON node asserts >= 1 affirmative leaf (non-empty string, finite number, `true`); `false` / `null` do not. */
function hasJsonDataLeaf(node: unknown, depth = 0): boolean {
  if (depth > MAX_REQ_WALK_DEPTH) return false
  if (typeof node === 'string') return node.trim().length > 0
  if (typeof node === 'number') return Number.isFinite(node)
  if (node === true) return true
  if (node === null || typeof node !== 'object') return false
  return Object.values(node).some(v => hasJsonDataLeaf(v, depth + 1))
}

/** c60-e869c5d418: the host decoder's one response reading (`parsed`); `undefined` when absent or unread. */
function entryResponseJson(e: HostTranscriptEntry): unknown {
  const reading = readStepJson(e.step)
  return reading.kind === 'parsed' ? reading.value : undefined
}

/** Affirmative-leaf JSON paths (keys JSON-quoted, array indices folded to `[]`); the probe-vs-control structural diff. */
function affirmativeLeafPaths(
  node: unknown,
  path = '$',
  out = new Set<string>(),
  depth = 0,
): Set<string> {
  if (depth > MAX_REQ_WALK_DEPTH) return out
  if (Array.isArray(node))
    for (const v of node) affirmativeLeafPaths(v, `${path}[]`, out, depth + 1)
  else if (node !== null && typeof node === 'object')
    for (const [k, v] of Object.entries(node))
      affirmativeLeafPaths(v, `${path}.${JSON.stringify(k)}`, out, depth + 1)
  else if (hasJsonDataLeaf(node)) out.add(path)
  return out
}

/**
 * A 2xx JSON envelope re-announcing a denial in-band: a metadata (non-object-id) key at the root or one object level
 * down holding a 401 / 403 / 404 status integer (e.g. `{ statusCode: 401, hint }`, `{ result: { code: 403 } }`).
 */
function hasEnvelopeDenialStatus(node: unknown, depth = 0): boolean {
  if (depth > 1 || node === null || typeof node !== 'object' || Array.isArray(node)) return false
  return Object.entries(node).some(
    ([k, v]) =>
      (isSubstantiveMetaKey(k) &&
        !isObjectIdKey(k) &&
        (typeof v === 'number' || (typeof v === 'string' && v.trim().length > 0)) &&
        isHttpDeniedOrNotFound(Number(v))) ||
      hasEnvelopeDenialStatus(v, depth + 1),
  )
}

/**
 * Sentinel probe disclosure from wire facts only: the shared fact-graph fold (protocol envelope, status) reports a
 * substantive 2xx success, and the response is a JSON document asserting >= 1 affirmative leaf. Login pages,
 * plain-text notices and all-`false` / `null` flag envelopes are not a header-presence-only disclosure (fail closed).
 */
function isSentinelProbeWireDisclosure(e: HostTranscriptEntry): boolean {
  const json = entryResponseJson(e)
  if (json === null || typeof json !== 'object' || !hasJsonDataLeaf(json)) return false
  const plane = sealedRequestPlane(e)
  if (hasEnvelopeDenialStatus(json) || plane.kind === 'unseen') return false
  const [fact] = buildEvidenceFactGraph({
    exchanges: [
      {
        exchangeId: e.exchangeId,
        seq: 0,
        origin: e.origin ?? null,
        method: e.step.method,
        pathAndQuery: e.step.pathAndQuery ?? e.step.route ?? null,
        arm: 'probe',
        status: e.step.status,
        requestHeaders: e.step.requestHeaders ?? null,
        ...(plane.kind === 'none' ? {} : { requestBody: plane.text }),
        responseHeaders: e.step.responseHeaders ?? null,
        ...(typeof e.step.body === 'string' ? { responseBody: e.step.body } : {}),
        responseJson: json,
      },
    ],
  }).exchanges
  return fact !== undefined && isSubstantiveSuccess(fact)
}

/**
 * Control diff (wire structure, not prose): the probe's 2xx body re-serves (or is unreadable beside) the denied
 * control's, or every affirmative JSON leaf path it asserts was already affirmative in the control (no new data).
 */
function probeEchoesControlDenial(c: HostTranscriptEntry, probe: HostTranscriptEntry): boolean {
  const cText = combinedResponseText(c)
  if (cText === null || cText === combinedResponseText(probe)) return true
  // c60-e869c5d418: an unread probe or control (repeated key) holds no one leaf set: echo veto, never `pPaths` empty
  if ([c, probe].some(e => readStepJson(e.step).kind === 'unread')) return true
  const pPaths = affirmativeLeafPaths(entryResponseJson(probe))
  if (pPaths.size === 0) return false
  const cPaths = affirmativeLeafPaths(entryResponseJson(c))
  return [...pPaths].every(p => cPaths.has(p))
}

function isThrottledOrWafControl(c: HostTranscriptEntry): boolean {
  if (isThrottledOrWafAnswer(c.step.responseHeaders)) return true
  return combinedResponseText(c) === null
}

/**
 * `a` completed strictly before `b` was sent (`strictlyBeforeByHostOrder`); an untimed pair orders only on distinct
 * host clock stamps (an equal millisecond is no order, in either direction).
 */
const hostStrictlyBefore = (a: ClockArm, b: ClockArm): boolean =>
  strictlyBeforeByHostOrder(a, b, legacyClockBefore) &&
  !strictlyBeforeByHostOrder(b, a, legacyClockBefore)

function isBoundAnonDeniedControl(
  c: HostTranscriptEntry | undefined,
  probe: HostTranscriptEntry,
  options: CompositeVerifyOptions,
  entriesById: ReadonlyMap<string, HostTranscriptEntry>,
): boolean {
  if (
    !c ||
    c.exchangeId === probe.exchangeId ||
    c.step.arm !== 'control' ||
    c.cleanSession === false
  )
    return false
  const probeUsesSentinel = isSyntheticSentinelCredentiallessEntry(probe)
  if (
    !isHttpAuthDenied(c.step.status) ||
    !isCredentiallessEntry(c) ||
    (!isCredentiallessEntry(probe) && !probeUsesSentinel) ||
    !originsAgree(c, probe)
  ) {
    return false
  }
  // QA-B5CBADA71 n8: host-span order (`host-order.ts`): the control completed before the probe was sent, and every
  // credentialed / mutating exchange provably completed before the control was sent or was sent after the probe
  // completed. A writer straddling, overlapping or tied with the control -> probe window (completion stamps alone place
  // an in-flight writer outside it) vetoes the binding.
  const cArm = clockArmOf(c),
    pArm = clockArmOf(probe)
  if (
    !isFinNum(c.timestampMs) ||
    !isFinNum(probe.timestampMs) ||
    !hostStrictlyBefore(cArm, pArm) ||
    probe.timestampMs - c.timestampMs > MAX_ANON_CONTROL_AGE_MS
  )
    return false
  for (const e of entriesById.values()) {
    if (e.exchangeId === c.exchangeId || e.exchangeId === probe.exchangeId) continue
    if (
      READ_ONLY_HTTP_METHOD_RE.test(e.step.method.trim()) &&
      isCredentiallessEntry(e) &&
      !hasSmuggledRequestCredential(e, options)
    )
      continue
    const eArm = clockArmOf(e)
    if (
      !isFinNum(e.timestampMs) ||
      (!hostStrictlyBefore(eArm, cArm) && !hostStrictlyBefore(pArm, eArm))
    )
      return false
  }
  if (isThrottledOrWafControl(c) || probeEchoesControlDenial(c, probe)) return false
  if (
    hasSmuggledRequestCredential(c, options) ||
    hasSmuggledRequestCredential(probe, options, { allowSyntheticSentinel: probeUsesSentinel })
  )
    return false
  if (c.step.method.trim().toUpperCase() !== probe.step.method.trim().toUpperCase()) return false
  const cPath = entryPath(c),
    pPath = entryPath(probe),
    cQuery = canonicalFullQuery(cPath)
  if (cQuery === null || cQuery !== canonicalFullQuery(pPath)) return false
  const cClean = cleanExactPath(cPath),
    pClean = cleanExactPath(pPath)
  const hasDotSegmentPathDiff =
    splitPathQuery(cPath).path !== splitPathQuery(pPath).path &&
    matchesNormalizedDotSegmentPath(cPath, pPath)
  if (!cClean || !pClean || (cClean !== pClean && !hasDotSegmentPathDiff)) return false
  if (!sameRequestPlane(sealedRequestPlane(c), sealedRequestPlane(probe))) return false
  const grantPrefixes = grantSecretPrefixSet(options)
  const ctrlHdrs = normalizedComparableHeaders(c),
    probeHdrs = normalizedComparableHeaders(probe)
  let hasAllowedBypassHeaderDiff = false
  for (const hk of new Set([...ctrlHdrs.keys(), ...probeHdrs.keys()])) {
    const cv = ctrlHdrs.get(hk),
      pv = probeHdrs.get(hk)
    if (cv === pv) continue
    if (
      probeUsesSentinel &&
      cv === undefined &&
      pv !== undefined &&
      isSyntheticProbeSentinelHeader(hk, pv) &&
      !matchesGrantSecretPrefixForSentinel(pv, grantPrefixes)
    ) {
      hasAllowedBypassHeaderDiff = true
      continue
    }
    if (
      pv === undefined ||
      !ALLOWED_ANON_BYPASS_HEADERS.has(hk) ||
      (!isNetworkOriginHeader(hk, pv, probe.origin) && isHighEntropyCredentialValue(pv)) ||
      grantPrefixes.has(sha256Prefix12(pv))
    )
      return false
    if (
      URL_REWRITE_BYPASS_HEADERS.has(hk) &&
      (cleanExactPath(pv) !== cClean || canonicalFullQuery(pv) !== cQuery)
    )
      return false
    hasAllowedBypassHeaderDiff = true
  }
  return hasAllowedBypassHeaderDiff || hasDotSegmentPathDiff
}

/** True when a 1-hop credential-less (`anon`) root hop may proceed without a downstream authenticated attacker-arm hop. */
export function canAllowCredentiallessRootWithoutAuthHop(p: {
  receipt: CompositeProofReceipt
  execEntries: readonly HostTranscriptEntry[]
  termHopExchangeIds: readonly string[]
  termEx: HostTranscriptEntry | undefined
  termContract: TerminalContractKind | null
  isCrossTenantCls: boolean
  entriesById: ReadonlyMap<string, HostTranscriptEntry>
  options: CompositeVerifyOptions
}): boolean {
  const { receipt, execEntries, termEx, termContract, entriesById, options } = p
  if (receipt.hops.length !== 1 || execEntries.length === 0) return false
  const rootProbe = termEx ?? execEntries[0]!
  const ctrlPool = [...receipt.terminalImpact.preChainControlExchangeIds, ...p.termHopExchangeIds]
  if (execEntries.some(e => isSyntheticSentinelCredentiallessEntry(e))) {
    if (
      !execEntries.every(e => isCredentiallessEntry(e) || isSyntheticSentinelCredentiallessEntry(e))
    )
      return false
    if (
      p.isCrossTenantCls ||
      (termContract !== 'access_control' && termContract !== 'auth_or_logic')
    )
      return false
    if (
      !execEntries.every(
        e =>
          !hasSmuggledRequestCredential(e, options, {
            allowSyntheticSentinel: isSyntheticSentinelCredentiallessEntry(e),
          }),
      )
    )
      return false
    if (
      !isSyntheticSentinelCredentiallessEntry(rootProbe) ||
      !isSentinelProbeWireDisclosure(rootProbe)
    )
      return false
    return ctrlPool.some(id =>
      isBoundAnonDeniedControl(entriesById.get(id), rootProbe, options, entriesById),
    )
  }
  if (!execEntries.every(e => isCredentiallessEntry(e))) return false
  if (
    termContract === 'oob' ||
    termContract === 'browser' ||
    termContract === 'injection_or_redirect'
  )
    return true
  if (receipt.terminalImpact.proofReceipt || typeof options.verifyTerminalImpact === 'function')
    return true
  if (p.isCrossTenantCls) return false
  if (termContract !== 'access_control' && termContract !== 'auth_or_logic') {
    return execEntries.every(
      e =>
        !originHasAllowlistedAttacker(e.origin, options) &&
        !hasSmuggledRequestCredential(e, options),
    )
  }
  return ctrlPool.some(id =>
    isBoundAnonDeniedControl(entriesById.get(id), rootProbe, options, entriesById),
  )
}
