/**
 * Shared request-broker types, constants, error classes, and pure helpers (route scope, exchange secret
 * matching, wire credential provenance).
 * Split out of `broker.ts` (behavior-preserving); `broker.ts` re-exports every public symbol here.
 */
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { IncomingHttpHeaders } from 'node:http'
import type { HttpMethod, PreparedObservation } from '../../../domain.ts'
import type { CsrfBind } from '../../../replay-spec.ts'
import type { ReauthOutcome } from '../auth/session-liveness.ts'
import type { RefreshTrigger } from '../auth/persona-auth-types.ts'
import type { BrokerWireCustody } from './broker-wire-custody.ts'
import type { WireAuthCustody } from './wire-auth-atoms.ts'
import type { HostArmIdentity } from '../../core/ports/arm-identity-port.ts'
import type { WireFraming } from '../../core/ports/session-custody-port.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import type { WireBodyCaptureFlag } from '../../core/http/wire-contracts.ts'
import type {
  ForkHopSession,
  RuntimeForkDial,
  RuntimeHostCookieSlotSwap,
  RuntimeJarSnapshotHandle,
} from '../../core/ports/kovo-scan-runtime-http.ts'
import type {
  JarLineage,
  WireCredentialProvenance,
  WireCredentialSource,
  WireCsrfBinding,
} from '../../core/ports/kernel-host-ports.ts'
import {
  isSafeMetadataPath,
  type NamedSecret,
  scanSecretHeaders,
  scanSecrets,
  type SecretMatch,
  sha256Prefix,
} from '../../redact.ts'
import {
  BROKER_RESPONSE_BODY_HARD_MAX_BYTES,
  BROKER_SECRET_BODY_KV_SCAN_MAX_CHARS,
  BROKER_SECRET_HEADER_VALUE_SCAN_MAX_CHARS,
  RUN_SAFETY_BUDGET_DEFAULTS,
  RUN_SAFETY_BUDGET_HARD_CEILINGS,
} from '../../run-safety-budgets.ts'
import {
  type AggregateBucketKind,
  type TargetClass,
  type TargetLoadStatusClass,
} from '../../target-load-policy.ts'
import type { ScopeHook } from '../../core/scope/policy.ts'
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'
import type {
  AdmissionDecision,
  AdmissionReasonCode,
  BrokerAuthMutation,
} from './request-admission.ts'
import type { EgressDenyCode } from '../egress/gateway-types.ts'
import type { SseCaptureSummary } from '../egress/gateway-sse.ts'
import type { OriginBudgetEventKind } from './origin-budget-breaker.ts'
import type { DeclaredQuotaPolicy } from './rate-limit-headers.ts'
import type { BrokerRejection } from '../../core/fx/index.ts'
import type { CsrfWireCarriers } from './broker-csrf-wire-binding.ts'
import type { PersonaLane } from './persona-round-lease.ts'
import type { BrokerHopCustody } from './approval-judge-state-change.ts'
import type { RuntimeHostExecMint } from '../../core/ports/kovo-scan-runtime-http.ts'
import type { RedirectOutcome } from './broker-redirect-outcome.ts'
import { brandAcrossModuleCopies } from '../../core/js/module-copy-brand.ts'

export interface PublicObservation extends PreparedObservation {
  origin: string
  finalOrigin: string
  source: 'public response' | 'fixture response' | 'supplied observation'
}

export interface TlsMetadata {
  protocol: string | null
  cipher: string | null
  authorized: boolean
  authorizationError: string | null
  subject: Record<string, string>
  issuer: Record<string, string>
  sans: string[]
  validFrom: string | null
  validTo: string | null
  fingerprint256: string | null
  serialNumber: string | null
  daysUntilExpiry: number | null
  expired: boolean
  hostnameMatchesSan: boolean
  weakProtocol: boolean
}

export interface SetCookieSummary {
  name: string
  secure: boolean
  httpOnly: boolean
  sameSite: string | null
}

/**
 * One multipart/form-data part. Exactly one payload field is required:
 *   - `content`       — UTF-8 text (unchanged legacy shape),
 *   - `contentBase64` — standard base64 of raw binary bytes (serialized as raw `Buffer` bytes on the wire,
 *                       never UTF-8 mangled; validated strictly before any byte leaves the process).
 */
export interface BrokerMultipartPart {
  name: string
  filename?: string
  contentType: string
  content?: string
  contentBase64?: string
}

/** A browser-page request issued by the app's own JS (`fetch` / XHR), as the wire tap saw it. */
export interface BrowserRequestInitiator {
  readonly kind: 'app_js'
  readonly resourceType: 'fetch' | 'xhr'
}

/** DJ-AFL S2.5: one jar cookie's host-minted stand-in value, sent in that cookie's own `Cookie` pair slot. */
export type HostCookieSlotSwap = RuntimeHostCookieSlotSwap

/**
 * How the live egress judge (`live-egress-judge.ts`) reads one request. `roundId` scopes its refusals and its revert
 * exemption (`null`: a hop outside any round). A page's own request guard is asked, beside the judge, before a followed
 * 307 / 308 repeats the request's method and body at `url`; a rejection denies the exchange and nothing is sent there.
 */
export type HttpEgressAdmission =
  | {
      readonly plane: 'script_http' | 'auth_handshake' | 'retest_replay' | 'non_run_bootstrap'
      readonly roundId: string | null
    }
  | {
      readonly plane: 'page_http'
      readonly roundId: string | null
      readonly admitRepeatedWrite: (hop: {
        readonly method: string
        readonly url: string
      }) => Promise<void>
    }

export interface BrokerHttpRequest {
  origin: string
  method: HttpMethod
  pathAndQuery: string
  /** Caller-owned HTTP fields. The broker admits these before staging any outbound headers. */
  readonly headers?: NonNullable<HeaderBag>
  body?: string
  multipartParts?: BrokerMultipartPart[]
  /** Raw binary body as canonical base64 (exclusive with `body` / `multipartParts`); sent verbatim as `Buffer` bytes. */
  bodyBase64?: string
  /** Host-minted evaluation challenges this hop carries (`RuntimeHttpRequest.execMints`); never on the caller plane. */
  readonly execMints?: readonly RuntimeHostExecMint[]
  /** The sending round's host canary plaintexts: a binary response's secret mask never overwrites one. */
  readonly roundMints?: readonly string[]
  persona?: string
  personaHandle?: string
  /** Host-supplied persona fields. The broker stages these separately from caller fields. */
  readonly personaHeaders?: NonNullable<HeaderBag>
  session?: string
  sessionGroupRole?: 'setup' | 'control' | 'probe' | 'cleanup'
  /** Host-only `kovo.diff` page jar fork of this round session label (`JarKeyScope.forkFromRound`; no isolated login). */
  forkFromRound?: string
  /**
   * DJ-AFL S2.5 host-only (same trust tier as `forkFromRound`; never on the caller plane): the hop's `Cookie` pair of one
   * jar cookie is sent with a host-minted stand-in value in its own slot (`bindHopCookies`); never written to the jar.
   */
  hostCookieSlotSwap?: HostCookieSlotSwap
  /**
   * DJ-AFL S2.5 host-only: a `frozen_jar` session whose jar is a clone of this source session label's existing jar on
   * first use (keyed by that source; no baseline fallback). It never absorbs a response `Set-Cookie`.
   */
  frozenForkFromJarId?: string
  /** Host-only: present this snapshot's jar entries on a `frozen_jar` session (`broker-jar-snapshot.ts`). */
  pinnedJarSnapshot?: RuntimeJarSnapshotHandle
  /**
   * KOVO-NEXT-P5C host-only (a prove round inside `kovo.fork` / `kovo.prove({ twins })`; never on the caller plane): the hop's
   * socket dials this lab fork universe's loopback forwarder while every layer keeps the canonical `origin`
   * (`broker-fork-dial.ts`; its headers stay canonical). Absent = the canonical dial.
   */
  forkDial?: RuntimeForkDial
  /**
   * DJ-AFL S3b host-only (the prove host's own anti-abuse readback bracket, never a script hop): hand this hop's
   * pre-scrub outbound `Cookie` to `onRawResponse` (`requestCookie`) when it rides a round-ephemeral jar (or its frozen
   * fork) with no persona and no vault cookie (`rawRequestCookieCustodyOf`). The projected result stays scrubbed.
   */
  rawCookieCustody?: true
  csrfBind?: CsrfBind
  /**
   * Host-only (set by the browser wire tap, never by a proof script or agent replay): the request was issued by the
   * target app's own page JS. Only such requests teach the jar which cookie the app echoes as its CSRF header.
   */
  browserInitiator?: BrowserRequestInitiator
  authMutation?: BrokerAuthMutation
  /** Deliberate revocation testing only: skips the self-brick / own-principal vetoes, never re-auths (default false). */
  allowSessionDestructive?: boolean
  /** Host-only persona lane (`persona-round-lease.ts`); absent = undeclared (isolated round hops lease as `prove`). */
  lane?: PersonaLane
  /** Host-stamped hop custody, required: a `shared_explore` hop's local-lab state change must be non-destructive. */
  readonly hopCustody: BrokerHopCustody
  /**
   * Opt out of session-expiry auto re-auth for this exchange (default false): an expired-session response is returned
   * as-is instead of triggering a persona re-login + retry (blind seed probes against unknown mounts).
   */
  disableAutoReauth?: boolean
  /** Rate-limit probe hop: never waits out a Retry-After and its own 429 never paces the origin (raw 429 evidence). */
  rawRateLimitProbe?: true
  probeClass?: string
  cacheVerify?: boolean
  traceId?: string
  /**
   * C47: the caller's `RequestBroker.acquireQuiesceLease` token. Hops on the lease's origin re-enter its exclusive hold
   * (never self-deadlock); omitted = a short per-hop `PASSIVE_READ` / `EXPLORE_MUTATION` lease.
   */
  leaseToken?: string
  /** Host-only, must not throw: fired once per exchange when the quiesce barrier admits its first hop (pre-wire). */
  onQuiesceAdmitted?: () => void
  runId?: string
  assignmentId?: string
  scopeRevision?: number
  followRedirects?: boolean
  /** Host-stamped egress admission, required: which plane sent the hop, in which round, and who judges its repeats. */
  readonly egress: HttpEgressAdmission
  /** v6: explicit staging setup/cleanup hook context (scope-policy). */
  scopeHook?: ScopeHook
  secrets?: readonly NamedSecret[]
  maxBodyBytes?: number
  /**
   * Host-only (the browser wire tap): read a body past `maxBodyBytes` to its end, up to this many bytes, and hand it to
   * `onRawResponse` as `wholeBytes` so the page loads it. The exchange stays a cut capture (`bodyTruncated`).
   */
  wholeBodyMaxBytes?: number
  timeoutMs?: number
  /**
   * Host-only in-process hook delivering pre-redaction response body & headers strictly for host capability sealing.
   * Never exposed on BrokerExchangeResult. `redactionSecrets` is the exact set this exchange's projection was redacted
   * with (incl. jar values retired or only transient in it): a host that hands the raw bytes on re-redacts with it.
   */
  onRawResponse?: (raw: {
    body: string
    /** The exact decoded bytes `body` is the UTF-8 view of (cut where it is). */
    rawBytes: Buffer
    /** The broker cut `body` at its ceiling: narrow via `readCompleteBrokerBody` before reading it as whole. */
    bodyTruncated: boolean
    /** The whole decoded body behind a cut `body` (`wholeBodyMaxBytes`): for a page to load, never for evidence. */
    wholeBytes?: Buffer
    headers: Record<string, string>
    redactionSecrets: readonly NamedSecret[]
    /** DJ-AFL S3b: the hop's raw outbound `Cookie` (`null`: none sent), present only under `rawCookieCustody`. */
    requestCookie?: string | null
  }) => void
}

/** One persona re-auth: why it runs (an expiry names the generation the request carried) and the caller's bound. */
export interface BrokerReauthOptions {
  readonly trigger: RefreshTrigger
  signal?: AbortSignal
}

/**
 * Rate-limited persona re-authentication invoked by the broker on a persona-bound session expiry, bounded by the
 * caller's abort signal. Only a succeeded {@link ReauthOutcome} retries the request; `no_handler` = no replayable refresh.
 */
export type BrokerReauthHandler = (
  personaHandle: string,
  runId: string | undefined,
  origin: string | undefined,
  options: BrokerReauthOptions,
) => Promise<ReauthOutcome>

export type { WireCredentialProvenance, WireCredentialSource }
export {
  buildWireCredentialProvenance,
  computeWireCredentialFingerprint,
  normalizeHeaders,
} from './broker-wire-credential-provenance.ts'

/** The broker's serialized capture state. Only an incomplete capture can carry a lossy redaction marker. */
export type BrokerBodyCaptureState =
  | { readonly bodyTruncated: false; readonly secretScrubbedBody?: never }
  | {
      readonly bodyTruncated: true
      /** Whether the response-body ceiling also cut a secret-scrubbed, lossy capture. */
      readonly secretScrubbedBody?: { readonly ceilingCut: boolean }
    }

export type BrokerExchangeResult = BrokerExchangeMetadata & BrokerBodyCaptureState

declare const brokerHeaderFieldsBrand: unique symbol

/** An own-property header section that can be projected directly to transport or JSON. */
export type BrokerHeaderFields = Readonly<Record<string, string>> & {
  readonly [brokerHeaderFieldsBrand]: true
}

export function brokerHeaderFields(fields: Readonly<Record<string, string>>): BrokerHeaderFields {
  const copy: Record<string, string> =
    Object.getPrototypeOf(fields) === null
      ? Object.assign(Object.create(null), fields)
      : { ...fields }
  return copy as BrokerHeaderFields
}

declare const stagedOutboundHeadersBrand: unique symbol

/** The mutable header section privately owned by one outbound broker stage. */
export type StagedOutboundHeaders = Record<string, string> & {
  readonly [stagedOutboundHeadersBrand]: true
}

export function stageOutboundHeaders(fields: HeaderBag): StagedOutboundHeaders {
  return { ...fields } as StagedOutboundHeaders
}

/**
 * `BrokerWireCustody` (M2, `broker-wire-custody.ts`): request JWS attestation, non-credential header digest and served
 * JWS digests; absent on exchanges no H1/H2 dispatch projected (WebSocket, replayed / synthesized exchanges).
 */
interface BrokerExchangeMetadata extends Partial<BrokerWireCustody> {
  /** C92 M1 pre-redaction credential atoms + Set-Cookie transitions under the run's broker HMAC (`wire-auth-atoms.ts`). */
  wireAuth?: WireAuthCustody
  /**
   * COUNCIL-ARM-IDENTITY W1 (E1): the arm identity the broker minted at egress from `wireAuth` (`broker-arm-identity.ts`);
   * absent exactly when `wireAuth` is (no H1/H2 projection).
   */
  armIdentity?: Readonly<HostArmIdentity>
  origin: string
  finalOrigin: string
  redirectOrigins: string[]
  /** Path + query of the final hop actually requested (differs from `pathAndQuery` after redirects). */
  finalPathAndQuery?: string
  /** Every redirect target path + query followed during this exchange, in order. */
  redirectPaths?: string[]
  /** Whether this response's redirect was refused; absent on exchanges no H1/H2 dispatch projected. */
  readonly redirectOutcome?: RedirectOutcome
  method: string
  pathAndQuery: string
  personaHandle: string | null
  status: number
  mediaType: string
  reqHeaders: BrokerHeaderFields
  respHeaders: BrokerHeaderFields
  respTrailers?: Record<string, string> // redacted trailer fields (`brokerTrailerProjection`); absent = none
  setCookies: SetCookieSummary[]
  bodyPreview: string
  /** Captured text. Whole-body consumers narrow using `readCompleteBrokerBody`. */
  readonly body: string
  /** SHA-256 over the redacted bytes: the exact bytes of clean non-UTF-8 bodies, else the redacted UTF-8 text. */
  bodySha256: string
  bodyBytes: number
  /** M1: canonical base64 of clean or secret-masked binary response bytes (`projectResponseBodyCustody`); else absent. */
  rawResponseBodyBase64?: string
  /** M3: raw `Location` lines on the final hop's wire (before parser dedupe); absent when no reader attested them. */
  locationCount?: number
  /** True when a response header value exceeded the broker header ceiling (`respHeaders` carries it clipped). */
  headerTruncated?: boolean
  /**
   * Redacted projection of the originating request's wire body (first hop; a 307/308 re-sends it, a 301-303 rewrite
   * drops it): `null` when the request carried no body. Evidence/display only — never a confirmation-kernel input.
   * Absent on exchanges no H1/H2 dispatch projected (WebSocket, replayed / synthesized exchanges).
   */
  reqBody?: BrokerRequestBodyProjection | null
  durationMs: number
  /**
   * H-14: True wire credential provenance (header/cookie names & auth sources, never secret values).
   */
  wireCredentialProvenance?: WireCredentialProvenance
  /**
   * c111 W0-A: carriers the broker's CSRF binder put a persona token on across the exchange's hops (empty = none). Both
   * H1 and H2 projections always set it; absent = an unattested result (`wireRequestCsrfOf` fails closed).
   */
  csrfWireCarriers?: CsrfWireCarriers
  /** ABN R6: the final hop's pre-redaction, names-only CSRF wire binding (`null` = the binder bound nothing). */
  csrfWireBinding?: WireCsrfBinding | null
  credentialFingerprint?: string
  /** C10: alias-invariant principal fingerprint (16-byte hex or `'anon'`, `computeCredentialFingerprint`); persona-agnostic. */
  principalCredentialFingerprint?: string
  egressIp?: string | null
  /**
   * Redacted structural evidence that secret-shaped values were present in the raw response body
   * or headers before scrubbing. Fingerprints only (no raw values); see `SecretMatch` in
   * `redact.ts`. Probes should treat a non-empty list as "disclosure candidate" and correlate
   * `sha256Prefix` against a locally held secret to prove unauthorized disclosure.
   */
  secretMatches?: SecretMatch[]
  tls?: TlsMetadata
  observation: PublicObservation
  /**
   * C47: origin quiesce barrier stamp of the exchange's hops (epoch of the final hop, summed barrier wait); absent on
   * exchanges no barrier admitted (WebSocket, replayed / synthesized exchanges).
   */
  originQuiesce?: OriginQuiesceStamp
  /** Present when the returned hop is an expiry sent under a superseded persona credential generation (never retried). */
  evidenceInvalid?: 'stale_generation'
  /**
   * C91 M2: the final hop's bounded `text/event-stream` capture (dispatched events secret-redacted, horizon, host ticks);
   * absent for other media and on exchanges no H1/H2 dispatch projected.
   */
  sseCapture?: SseCaptureSummary
  /** DJ-RCP S2: the broker's session-jar lineage of this exchange (`mintJarLineage`); absent on WS / replayed results. */
  readonly jarLineage?: JarLineage
  /** L9-05 K1: the final hop's pre-redaction framing lines (`projectWireFraming`); absent = no H1/H2 projection. */
  readonly wireFraming?: Readonly<WireFraming>
  /** The jar entries this persona read presented, behind an opaque handle; absent = not a snapshotted hop. */
  readonly jarSnapshot?: RuntimeJarSnapshotHandle
  /** The session a fork-dialed exchange rode (`forkHopSessionOf`); absent = a live exchange. */
  readonly forkSession?: ForkHopSession
  /** DJ-RCP S2 (CE-21): some hop's raw response `Set-Cookie` line exceeded the per-line header ceiling (`true` only). */
  readonly responseSetCookieHeaderTruncated?: boolean
}

/** Redacted request-body projection: scrubbed BEFORE clipping to the exchange's body ceiling (`maxBodyBytes`). */
export interface BrokerRequestBodyProjection {
  /** Secret-scrubbed UTF-8 text, clipped to `min(maxBodyBytes ?? defaultMaxBodyBytes, hardMaxBodyBytes)` bytes. */
  readonly text: string
  /** Byte length of the body actually written on the wire (pre-redaction). */
  readonly wireBytes: number
  /** True when `text` was clipped at the body ceiling (truncation telemetry). */
  readonly truncated: boolean
}

/** Attested quiesce attribution of one exchange (persisted as `broker_exchanges` attribution columns). */
export interface OriginQuiesceStamp {
  /** `exclusive` when the hop re-entered the caller lease's exclusive hold, else `shared`. */
  readonly leaseMode: 'shared' | 'exclusive'
  readonly originMutationEpoch: number
  readonly lockWaitMs: number
}

const SAFE_SECRET_KEY_RE = /^[a-zA-Z0-9_.\-$]{1,64}$/ // @syntactic-regex: redaction `SAFE_SECRET_KEY_RE` — secret key grammar
const SIGNING_KV_KEY_RE = // @syntactic-regex: redaction `SIGNING_KV_KEY_RE` — signing-secret key names
  /(?:(?:webhook|hmac|sign(?:ing)?|mac)[_-]?(?:salt|secret|key)|private[_-]?key|delegation[_-]?key)/i
const NON_SECRET_KEY_SUFFIX_RE = // @syntactic-regex: redaction `NON_SECRET_KEY_SUFFIX_RE` — non-secret key suffixes
  /(?:public|url|uri|id|alg(?:orithm)?|len(?:gth)?|count|mode|type|header|name|format|status|enabled)$/i
const SECRET_HEADER_NAME_RE = // @syntactic-regex: redaction `SECRET_HEADER_NAME_RE` — secret header names
  /^(?:x-[a-z0-9-]*(?:delegation|signing|hmac|webhook|secret|api|service|internal)[a-z0-9-]*(?:key|secret|salt|token)|x-(?:api|delegation|signing)-key)$/i
const TEXT_KV_SECRET_RE = // @syntactic-regex: redaction `TEXT_KV_SECRET_RE` — text key / value secret pairs
  /(?:"([a-zA-Z0-9_.\-$]{1,64})"|'([a-zA-Z0-9_.\-$]{1,64})'|(?<![a-zA-Z0-9_.\-$])([a-zA-Z0-9_.\-$]{1,64}))\s*[:=]\s*(?:"([^"\\]{6,4096})"|'([^']{6,4096})'|([^\s&,;}"']{6,4096}))/g

/** Signing / secret-header key names (beyond the host credential-key grammar) whose values are secrets. */
function isSigningSecretKey(key: string): boolean {
  return (
    (SIGNING_KV_KEY_RE.test(key) || SECRET_HEADER_NAME_RE.test(key.toLowerCase())) &&
    !NON_SECRET_KEY_SUFFIX_RE.test(key)
  )
}

const isLiteralVal = (v: string): boolean =>
  // @syntactic-regex: rfc RFC 8259 §3 literal names (plus `undefined`) — never a secret value
  v === '[redacted]' || /^(?:true|false|null|undefined)$/i.test(v)

function sanitizeSecretKey(rawKey: string, secrets: readonly NamedSecret[]): string | null {
  const key = rawKey.trim()
  return SAFE_SECRET_KEY_RE.test(key) && isSafeMetadataPath(key, secrets) ? key : null
}

/**
 * Scan pre-redaction body + headers for `SecretMatch` fingerprints while preserving sanitized
 * structural key/field/header names (`body.<key>`, `header.<name>`) and never storing raw secrets.
 */
export function collectExchangeSecretMatches(
  rawBody: string,
  rawResponseHeaders: Record<string, string | string[] | undefined>,
  secrets: readonly NamedSecret[] = [],
): SecretMatch[] {
  // The scanner's JSON walk attributes credential- and signing-key leaves to their exact sanitized paths.
  const bodyMatches = scanSecrets(rawBody, { secrets, secretLeafKey: isSigningSecretKey })
  const headerMatches = scanSecretHeaders(rawResponseHeaders, { secrets })
  const needsAttr = new Set(
    bodyMatches.filter(m => !m.fieldPath || m.fieldPath === 'body').map(m => m.sha256Prefix),
  )
  const seenBodyFp = new Set(bodyMatches.map(m => m.sha256Prefix))
  const fpToPath = new Map<string, string>()
  const extraBody: SecretMatch[] = []
  const bounded = rawBody.slice(0, BROKER_SECRET_BODY_KV_SCAN_MAX_CHARS)
  // Text key-value pass: attributes body-level matches the JSON walk could not place (and non-JSON bodies), and
  // fingerprints signing keys outside the JSON walk; fingerprints the walk already holds are never re-added.
  for (const m of bounded.matchAll(TEXT_KV_SECRET_RE)) {
    const safeKey = sanitizeSecretKey(m[1] ?? m[2] ?? m[3] ?? '', secrets)
    const rawVal = m[4] ?? m[5] ?? m[6] ?? ''
    if (!safeKey || rawVal.length < 6) continue
    const fp = sha256Prefix(rawVal)
    const fieldPath = `body.${safeKey}`
    if (needsAttr.has(fp) && !fpToPath.has(fp)) fpToPath.set(fp, fieldPath)
    else if (
      !seenBodyFp.has(fp) &&
      extraBody.length < 32 &&
      isSigningSecretKey(safeKey) &&
      !isLiteralVal(rawVal)
    ) {
      seenBodyFp.add(fp)
      extraBody.push({ kind: 'key_value', sha256Prefix: fp, fieldPath, count: 1 })
    }
  }
  const enrichedBody = bodyMatches.map(m =>
    (!m.fieldPath || m.fieldPath === 'body') && fpToPath.has(m.sha256Prefix)
      ? { ...m, fieldPath: fpToPath.get(m.sha256Prefix)! }
      : m,
  )
  const seenHdrFp = new Set(headerMatches.map(m => m.sha256Prefix))
  const seenHdrNames = new Set(
    headerMatches.map(m => (m.fieldPath ?? '').replace(/^headers?\./i, '').toLowerCase()),
  )
  const extraHeaders: SecretMatch[] = []
  for (const [name, rawVal] of Object.entries(rawResponseHeaders)) {
    if (rawVal === undefined || extraHeaders.length >= 16) continue
    const lower = name.trim().toLowerCase()
    const safeHdr = SECRET_HEADER_NAME_RE.test(lower) ? sanitizeSecretKey(lower, secrets) : null
    if (!safeHdr || seenHdrNames.has(safeHdr)) continue
    const joined = Array.isArray(rawVal) ? rawVal.join(', ') : String(rawVal)
    const val = joined.trim().slice(0, BROKER_SECRET_HEADER_VALUE_SCAN_MAX_CHARS)
    if (val.length < 6 || isLiteralVal(val)) continue
    const fp = sha256Prefix(val)
    if (seenHdrFp.has(fp)) continue
    seenHdrFp.add(fp)
    seenHdrNames.add(safeHdr)
    extraHeaders.push({
      kind: 'key_value',
      sha256Prefix: fp,
      fieldPath: `header.${safeHdr}`,
      count: 1,
    })
  }
  return [...enrichedBody, ...extraBody, ...headerMatches, ...extraHeaders]
}

export type RawHttpResponse = {
  status: number
  headers: IncomingHttpHeaders
  body?: string
  bodyBytes?: number
  /** Exact capped post-decompression body bytes (`body` is their UTF-8 decoding), when the reader settled them. */
  rawBytes?: Buffer
  trailers?: IncomingHttpHeaders // reader-attested H1 chunked / H2 trailing-HEADERS fields of a wholly read body
  /** Reader-attested raw `Location` header lines on the wire (before parser dedupe). */
  locationCount?: number
  /** Reader-attested: some raw header value exceeded the broker header ceiling. */
  headerTruncated?: boolean
  /** DJ-RCP S2 (CE-21): reader-attested: one raw `Set-Cookie` line alone exceeded the per-line header ceiling. */
  setCookieLineTruncated?: boolean
  /** Bounded `text/event-stream` capture outcome (its cut also sets `bodyTruncated`); absent for other media. */
  sseCapture?: SseCaptureSummary
  tls?: TlsMetadata | undefined
  egressIp?: string | null
} & (WireBodyCaptureFlag | { readonly bodyTruncated?: undefined; readonly wholeBytes?: never })

export type PublicAddress = { address: string; family: number }
export type Resolver = (host: string) => Promise<PublicAddress[]>

/**
 * Structured code persisted on every `broker.denied` audit: the admission decision's `reasonCode`, the egress gateway
 * deny code, or `broker_denied` for broker-local request-shape refusals that never reached a scope decision.
 */
export type BrokerDenialReasonCode = AdmissionReasonCode | EgressDenyCode | 'broker_denied'

export interface BrokerAuditMeta {
  reasonCode: BrokerDenialReasonCode
  reason?: string
  method?: string
  path?: string
  persona?: string
}

export type BrokerLoadEventKind =
  | 'broker.target_throttled'
  | 'broker.origin_breaker_open'
  | 'broker.route_breaker_open'
  | 'broker.aggregate_cap_wait'
  | 'broker.quiesce.race_exclusive_grants'
  | 'broker.quiesce.ws_gated'
  | OriginBudgetEventKind

export interface BrokerLoadEvent {
  kind: BrokerLoadEventKind
  runId: string | null
  origin: string
  targetClass: TargetClass
  status?: number
  statusClass?: TargetLoadStatusClass
  retryAfterSec?: number
  adaptiveRps?: number
  configuredRps?: number
  consecutiveOpens?: number
  backoffMs?: number
  routeTemplate?: string
  bucketKind?: AggregateBucketKind
  bucketKey?: string
  waitMs?: number
  reason: string
  timestamp: number
}

export const maxRedirects = 8
export const defaultMaxBodyBytes = BROKER_RESPONSE_BODY_HARD_MAX_BYTES
export const hardMaxBodyBytes = BROKER_RESPONSE_BODY_HARD_MAX_BYTES

export const DEFAULT_MAX_REDACTED_SECRETS_PER_RUN =
  RUN_SAFETY_BUDGET_DEFAULTS.maxRedactedSecretsPerRun
export const HARD_MAX_REDACTED_SECRETS_PER_RUN =
  RUN_SAFETY_BUDGET_HARD_CEILINGS.maxRedactedSecretsPerRun

export function normalizeRunKey(runId?: string | null): string {
  const trimmed = typeof runId === 'string' ? runId.trim() : ''
  return trimmed || 'default'
}

export class BrokerDenied extends Error {
  static {
    brandAcrossModuleCopies(this, 'BrokerDenied')
  }

  /** Closed-enum admission reason (`malformed_path`, `out_of_scope`, ...) when the denial came from admission. */
  readonly reasonCode: string | undefined
  /**
   * Admission `matchedRule` (e.g. `explicit_denylist:path` vs `explicit_denylist:origin:<origin>`): disambiguates the
   * denial's scope where one `reasonCode` covers both a single path and a whole origin.
   */
  readonly matchedRule: string | undefined
  constructor(message: string, reasonCode?: string, matchedRule?: string) {
    super(message)
    this.name = 'BrokerDenied'
    this.reasonCode = reasonCode
    this.matchedRule = matchedRule
  }
}

/** Admission decision narrowed to an allowed request (normalized origin + parsed URL present). */
export type AllowedAdmissionDecision = AdmissionDecision & {
  outcome: 'allow'
  normalizedOrigin: string
  parsedUrl: URL
}
/** fx-5: grant-scope seam success — the run key plus a newer scope revision to advance to, if any. */
export interface GrantScopeCheck {
  readonly scopeRunId: string
  readonly advanceToRevision?: number
}
export const toBrokerDenied = (rejection: BrokerRejection): BrokerDenied =>
  new BrokerDenied(
    rejection.message,
    typeof rejection.meta?.reasonCode === 'string' ? rejection.meta.reasonCode : undefined,
    typeof rejection.meta?.matchedRule === 'string' ? rejection.meta.matchedRule : undefined,
  )

/**
 * Whether the refused exchange put any bytes on the wire: `unsent` only for an admission refusal before the exchange's
 * first dispatch (re-admitting the same request is then exact); `sent` once any hop of the exchange was dispatched (a
 * response-capture / wire-error trip, or a later redirect / re-auth hop refused) — the target may already have acted.
 */
export type CircuitOpenWire = 'unsent' | 'sent'

/** `scope: 'route'` = only that (origin, method, route[, Server Action]) is cooling down; siblings stay reachable. */
export class BrokerCircuitOpen extends Error {
  static {
    brandAcrossModuleCopies(this, 'BrokerCircuitOpen')
  }

  readonly origin: string
  readonly reason: string
  readonly scope: 'origin' | 'route'
  readonly routeTemplate?: string
  #wire: CircuitOpenWire
  constructor(
    origin: string,
    reason: string,
    wire: CircuitOpenWire,
    scope: 'origin' | 'route' = 'origin',
    routeTemplate?: string,
  ) {
    super(`Defensive circuit breaker opened for ${origin}: ${reason}`)
    this.name = 'BrokerCircuitOpen'
    this.origin = origin
    this.reason = reason
    this.#wire = wire
    this.scope = scope
    if (routeTemplate !== undefined) this.routeTemplate = routeTemplate
  }

  get wire(): CircuitOpenWire {
    return this.#wire
  }

  /** Monotonic: the exchange that propagates this refusal had already dispatched a hop. */
  markWireSent(): void {
    this.#wire = 'sent'
  }
}

/**
 * Admission deferred by target rate limiting (Retry-After / queue wait over budget) — never a network timeout, and
 * never a hard circuit: zero wire bytes left, so callers wait out `retryAfterMs` (or surface the typed
 * `BROKER_THROTTLED` fact) instead of failing as circuit-open. It still `instanceof BrokerCircuitOpen` for admission
 * stop/quarantine consumers; seams that must distinguish check `brokerThrottleOf` FIRST.
 */
export class BrokerThrottled extends BrokerCircuitOpen {
  static {
    brandAcrossModuleCopies(this, 'BrokerThrottled')
  }

  readonly code = 'BROKER_THROTTLED'
  readonly retryAfterMs: number
  constructor(origin: string, retryAfterMs: number, detail: string) {
    const waitMs = Number.isFinite(retryAfterMs) ? Math.max(0, Math.ceil(retryAfterMs)) : 0
    super(origin, `rate-limited, deferred ${Math.ceil(waitMs / 1000)}s (${detail}).`, 'unsent')
    this.message = `Rate-limit admission deferral for ${origin}: ${this.reason}`
    this.retryAfterMs = waitMs
  }
}

/** The `BrokerThrottled` pre-wire deferral on `err` or its `cause` chain (cycle-safe), else `null`. */
export function brokerThrottleOf(err: unknown): BrokerThrottled | null {
  const seen = new Set<unknown>()
  for (let cur: unknown = err; cur !== null && typeof cur === 'object' && !seen.has(cur);) {
    if (cur instanceof BrokerThrottled) return cur
    seen.add(cur)
    cur = (cur as { cause?: unknown }).cause
  }
  return null
}

/** Route-breaker scope: a bare string is a GET template; objects add the method and Next.js Server Action selector. */
export type RouteScope =
  | string
  | { readonly template: string; readonly method: string; readonly selector?: string | null }
export const routeScopeTemplate = (r: RouteScope): string =>
  typeof r === 'string' ? r : r.template
/** `(origin, template, method[, selector])` key so `POST /` Server Actions never trip `GET /` or each other (HEAD shares GET). */
export function routeCircuitKey(origin: CanonicalOrigin, r: RouteScope): string {
  const m = typeof r === 'string' ? 'GET' : r.method.toUpperCase(),
    sel = typeof r === 'string' ? '' : (r.selector ?? '').slice(0, 96)
  return `${origin}\0${routeScopeTemplate(r)}\0${m === 'HEAD' ? 'GET' : m}${sel ? `\0${sel}` : ''}`
}
export const routeScopeLabel = (r: RouteScope): string =>
  typeof r === 'string'
    ? r
    : `${r.method.toUpperCase()} ${r.template}${r.selector ? ' (server action)' : ''}`
/** Hop route scope from the outbound method + headers (the `Next-Action` selector only on POST). */
export function routeScopeForHop(method: string, pathname: string, headers: HeaderBag): RouteScope {
  const sel =
    method.toUpperCase() === 'POST'
      ? Object.entries(headers ?? {})
          .find(([k]) => k.toLowerCase() === 'next-action')?.[1]
          ?.trim()
      : undefined
  return { template: routeTemplateForPath(pathname), method, ...(sel ? { selector: sel } : {}) }
}

export class BrokerApprovalRequired extends Error {
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  constructor(origin: string, method: string, pathAndQuery: string) {
    super(`Tier 3 operator approval required for ${method} ${origin}${pathAndQuery}`)
    this.name = 'BrokerApprovalRequired'
    this.origin = origin
    this.method = method
    this.pathAndQuery = pathAndQuery
  }
}

export class RedactionCapacityError extends Error {
  readonly runId: string
  readonly cap: number
  readonly activeCount: number
  constructor(runId: string, cap: number, activeCount: number) {
    super(
      `Redaction registry capacity (${cap}) exceeded for run "${runId}" (${activeCount} active secrets); failing closed instead of evicting live secrets.`,
    )
    this.name = 'RedactionCapacityError'
    this.runId = runId
    this.cap = cap
    this.activeCount = activeCount
  }
}

/**
 * Stable `(origin, routeTemplate)` circuit key: the canonical `normalizeRouteTemplate` (case-folded) with every
 * collapsed dynamic segment rendered as `*`.
 */
export function routeTemplateForPath(pathname: string): string {
  return normalizeRouteTemplate(pathname, { preserveCase: false })
    .split('/')
    .map(seg => (seg === ':id' ? '*' : seg))
    .join('/')
}

export type AggregateRateBucket = {
  tokens: number
  lastRefill: number
  lastUsed: number
  inFlight: number
}

export type OriginHealth = {
  errors5xx: number[]
  errors429: number[]
  openReason?: string | undefined
  openUntil?: number | undefined
  /** Consecutive trips drive the per-origin exponential backoff. */
  consecutiveOpens: number
  /** Last computed backoff (exposed for tests/diagnostics). */
  backoffMs: number
  /** 5xx observations attributable to our own active injection/parser probes (never trips). */
  probeInduced5xx: number[]
  tokens: number
  lastRefill: number
  inFlight: number
  /** Adaptive rate cap after 429 pressure; recovers toward the configured cap on healthy responses. */
  adaptiveRps?: number | undefined
  retryAfterUntil?: number | undefined
  /** Last AIMD 429 pace step (`stepThrottlePacing`); its echo credits expire with the circuit window. */
  throttlePacedAt?: number | undefined
  /** Requests already in flight at that pace step whose responses are echoes (never re-pace nor charge the breaker). */
  throttleEchoCredit?: number | undefined
  /** Consecutive origin 429-exhaustion pacing cooldowns (doubles the cooldown); reset by a healthy response. */
  throttleCooldowns?: number | undefined
  /** Last AIMD decrease or `+1` recovery step; `stepThrottleRecovery` waits one recovery window after it. */
  adaptiveStepAt?: number | undefined
  /** Latest server-declared windowed quota (`parseRateLimitHeaders`); caps AIMD recovery and sets its window. */
  declaredQuota?: DeclaredQuotaPolicy | undefined
}

/**
 * Route-scoped `429` cooldown keyed by `routeCircuitKey`: a single throttled route waits out its own Retry-After /
 * backoff while sibling routes keep flowing; only >= 2 distinct throttled templates escalate origin-wide.
 */
export type RouteThrottleHealth = {
  readonly origin: string
  readonly template: string
  /** Admission deadline for THIS route only (Retry-After, else the doubling circuit backoff). */
  retryAfterUntil: number
  /** Last ambient (non-self-induced) 429 on this route; the escalation window reads it. */
  lastAmbient429At: number
  /** Consecutive throttles on this route (drives the backoff when no Retry-After is sent). */
  consecutive: number
}

export type RouteHealth = {
  failures: number[]
  openUntil?: number | undefined
  cooldownMs: number
  halfOpen: boolean
  consecutiveOpens: number
}
