/**
 * Shared request-broker request, exchange and header types plus constants. Re-exports the secret matching
 * (`broker-secret-matches.ts`), error classes (`broker-errors.ts`), route scopes (`broker-route-scope.ts`) and health
 * records (`broker-health-types.ts`) split out of this file; none of those modules imports it.
 * Split out of `broker.ts` (behavior-preserving); `broker.ts` re-exports every public symbol here.
 */
import type { IncomingHttpHeaders } from 'node:http'
import type { HttpMethod, PreparedObservation } from '../../../domain.ts'
import type { PersonaSessionStamp } from '../../core/ports/persona-session-stamp.ts'
import type { CsrfBind } from '../../../replay-spec.ts'
import type { ReauthOutcome } from '../auth/session-liveness.ts'
import type { RefreshTrigger } from '../auth/persona-auth-types.ts'
import type { RequestBinaryCustody } from './broker-request-custody.ts'
import type { BrokerWireCustody } from './broker-wire-custody.ts'
import type { WireAuthCustody } from './wire-auth-atoms.ts'
import type { HostArmIdentity } from '../../core/ports/arm-identity-port.ts'
import type { WireFraming } from '../../core/ports/session-custody-port.ts'
import type { SentRequestHeaders } from '../../core/http/header-planes.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import type { WireBodyCaptureFlag } from '../../core/http/wire-contracts.ts'
import type {
  ForkHopSession,
  RuntimeForkDial,
  RuntimeHostCookieSlotSwap,
  RuntimeHostOnlyVaultAtom,
  RuntimeJarSnapshotHandle,
  RuntimeForgedSession,
  RuntimeMadeUpTwinSource,
} from '../../core/ports/kovo-scan-runtime-http.ts'
import type {
  JarLineage,
  WireCredentialProvenance,
  WireCredentialSource,
  WireCsrfBinding,
} from '../../core/ports/kernel-host-ports.ts'
import type { HostDerivedJws } from '../../core/ports/host-derived-jws.ts'
import type { NamedSecret, SecretMatch } from '../../redact.ts'
import {
  BROKER_RESPONSE_BODY_HARD_MAX_BYTES,
  RUN_SAFETY_BUDGET_DEFAULTS,
  RUN_SAFETY_BUDGET_HARD_CEILINGS,
} from '../../run-safety-budgets.ts'
import { type TargetLoadStatusClass } from '../../target-load-policy.ts'
import type {
  AdmissionDecision,
  AdmissionReasonCode,
  BrokerAuthMutation,
} from './request-admission.ts'
import type { EgressDenyCode } from '../egress/gateway-types.ts'
import type { SseCaptureSummary } from '../egress/gateway-sse.ts'
import type { LoadSource } from './broker-fork-admission.ts'
import type { OriginBudgetEventKind } from './origin-budget-breaker.ts'
import type { CsrfWireCarriers } from './broker-csrf-wire-binding.ts'
import type { PersonaLane } from './persona-round-lease.ts'
import type { BrokerHopCustody } from './approval-judge-state-change.ts'
import type { RuntimeHostExecMint } from '../../core/ports/kovo-scan-runtime-http.ts'
import type { RedirectOutcome } from './broker-redirect-outcome.ts'
import type { HostOmitCredentialAtom } from './broker-omit-atom.ts'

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

/** recall-a86a57f88a: the one persona vault credential a hop presents, by carrier and name (`broker-vault-atom.ts`). */
export type HostOnlyVaultAtom = RuntimeHostOnlyVaultAtom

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
      /** `document`: the browser's own load of a page or frame, which carries no persona header but `Cookie`. */
      readonly load: 'document' | 'subresource'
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
  /**
   * The sending round's host canary plaintexts: a binary response's secret mask never overwrites one, and a write whose
   * body carries one is the round's own data, never a sign-out (`personaRequestOf`).
   */
  readonly roundMints?: readonly string[]
  /** Host-only: the vault values the host itself put in this hop (`user.secret`, `user.loginAs`); its headers may carry them. */
  readonly hostVaultSecrets?: readonly string[]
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
   * Host-only (same trust tier as `hostCookieSlotSwap`; never on the caller plane): this persona read presents that one
   * vault credential alone, with no other vault header, companion header, vault cookie or jar cookie. A vault without
   * the credential denies the hop, and nothing is sent.
   */
  readonly hostOnlyVaultAtom?: HostOnlyVaultAtom
  /**
   * Host-only (same trust tier as `hostCookieSlotSwap`; never on the caller plane): this read or write is sent without
   * these credentials and otherwise unchanged (`broker-omit-atom.ts`). It rides a `frozen_jar` session with
   * `disableAutoReauth` and follows no redirect. A hop that lacks one of them is denied, and nothing is sent.
   */
  readonly hostOmitCredentialAtoms?: readonly HostOmitCredentialAtom[]
  /**
   * Host-only (same trust tier as `hostCookieSlotSwap`; never on the caller plane): this anonymous read is sent with the
   * credentials of that persona or signed-in jar, their values made up (`madeUpTwinExchangeOf`). It speaks for nobody.
   */
  readonly hostMadeUpTwinOf?: RuntimeMadeUpTwinSource
  /**
   * Host-only (same trust tier as `hostCookieSlotSwap`; never on the caller plane): this anonymous read presents the JWS
   * the host signed as its one credential (`forgedSessionBindingOf`). A hop that holds any other credential, or a JWS a
   * persona vault already holds, is denied, and nothing is sent.
   */
  readonly hostForgedSession?: Pick<RuntimeForgedSession, 'carrier' | 'jws'>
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
  /** The broker itself changes the persona's JWT on the wire (`BrokerExchangeResult.derivedJws`); the caller never holds it. */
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
  /** Host-only: the hop's session jar absorbs no `Set-Cookie` and no anti-forgery token of its response. */
  readonly discardResponseCookies?: true
  /**
   * Host-only (the browser wire tap; never on the caller plane): the exchange carries the persona's token and no cookie, on
   * every hop and retry (`broker-token-alone.ts`). It rides the login its scope names, and neither reads nor writes a jar.
   * With no token to send it speaks for nobody.
   */
  readonly hostTokenAlone?: true
  /**
   * Host-only (the browser wire tap; never on the caller plane): Chromium sends the request from another site, as the
   * `navigation` of a window that reads, as one that posts a form (`post_navigation`), or as a `subresource`. It carries
   * only the cookies whose `SameSite` allows that; the answer to a window's navigation sets every cookie, the one to a
   * subresource only those the like request would carry (`broker-token-alone.ts`).
   */
  readonly hostCrossSite?: 'navigation' | 'post_navigation' | 'subresource'
  /**
   * Host-only (the cross-site request of a `csrf_bypass` proof; never on the caller plane): of its persona's login the hop
   * carries the cookies, and none of the headers the host adds (`broker-document-navigation.ts`). A login that holds no
   * cookie rides whole: its header is the one proof of who the user is, and no other site can send that.
   */
  readonly hostCookiesAlone?: true
  probeClass?: string
  cacheVerify?: boolean
  traceId?: string
  /**
   * C47: the caller's `RequestBroker.acquireQuiesceLease` token. Hops on the lease's origin re-enter its exclusive hold
   * (never self-deadlock); omitted = a short per-hop `PASSIVE_READ` / `EXPLORE_MUTATION` lease.
   */
  leaseToken?: string
  /**
   * Host-only, must not throw: fired once per exchange when the quiesce barrier admits its first hop (pre-wire), with the
   * persona that hop speaks for (`null`: nobody).
   */
  onQuiesceAdmitted?: (speaker: string | null) => void
  /**
   * Host-only place in a queue of concurrent requests: the first hop asks for its rate slot once `before` settles and
   * calls `taken` when it holds one, so a paced queue reaches the wire in order. The queue's owner also calls `taken` when
   * the request settles, whatever its outcome.
   */
  slotTurn?: { readonly before: Promise<void>; readonly taken: () => void }
  /**
   * Host-only (a page's write, `open-page-writes.ts`): aborts once nobody waits for the answer any more. Up to the wire
   * that cancels the exchange. A request the app may have received runs to its own end (the caller's signal and
   * `timeoutMs` still end it): its answer is recorded, nothing more is sent for it, and no quiesce lease's end retires it.
   */
  readonly askedBy?: AbortSignal
  runId?: string
  assignmentId?: string
  scopeRevision?: number
  followRedirects?: boolean
  /** Host-stamped egress admission, required: which plane sent the hop, in which round, and who judges its repeats. */
  readonly egress: HttpEgressAdmission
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
export { collectExchangeSecretMatches } from './broker-secret-matches.ts'
export {
  BrokerApprovalRequired,
  BrokerCircuitOpen,
  BrokerDenied,
  brokerThrottleOf,
  BrokerThrottled,
  type CircuitOpenWire,
  RedactionCapacityError,
  toBrokerDenied,
} from './broker-errors.ts'
export {
  routeCircuitKey,
  type RouteScope,
  routeScopeForHop,
  routeScopeLabel,
  routeScopeTemplate,
  routeTemplateForPath,
} from './broker-route-scope.ts'
export type { OriginHealth, RouteHealth, RouteThrottleHealth } from './broker-health-types.ts'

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
  reqHeaders: SentRequestHeaders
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
  /** Bytes of a `user.fetch` multipart upload with binary parts (`broker-request-custody.ts`); absent on any other request. */
  requestBinaryCustody?: RequestBinaryCustody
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
   * `true` only: a fork refused the persona after a write that may have ended its session, or the app refused a request
   * from another site that left out a cookie of the login; nothing shows the persona was signed in. The answer stands, but
   * it is session loss, never a role denial (`sessionExpiredOf`).
   */
  readonly sessionDoubt?: true
  /**
   * Lowercased persona headers a browser document load left out while it carried none of the persona's credentials
   * (`withheldPersonaHeaders`; names only); absent = none were.
   */
  readonly withheldPersonaHeaders?: readonly string[]
  /** Where the hop stands beside the persona's last unasked session end; absent = the hop was not judged. */
  readonly personaSession?: PersonaSessionStamp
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
  /** The JWT `authMutation` sent in place of the persona's own one, behind an opaque handle; absent = none. */
  readonly derivedJws?: HostDerivedJws
  /** The session a fork-dialed exchange rode (`forkHopSessionOf`); absent = a live exchange. */
  readonly forkSession?: ForkHopSession
  /** DJ-RCP S2 (CE-21): some hop's raw response `Set-Cookie` line exceeded the per-line header ceiling (`true` only). */
  readonly responseSetCookieHeaderTruncated?: boolean
}

/** Redacted request-body projection: scrubbed BEFORE clipping to the exchange's body ceiling (`maxBodyBytes`). */
export type BrokerRequestBodyProjection = {
  /** Secret-scrubbed UTF-8 text, clipped to `min(maxBodyBytes ?? defaultMaxBodyBytes, hardMaxBodyBytes)` bytes. */
  readonly text: string
  /** Byte length of the body actually written on the wire (pre-redaction). */
  readonly wireBytes: number
} & (
  | { readonly truncated: false }
  /** `text` lost a part of the body; `wireSha256` (hex) names the whole body written on the wire (pre-redaction). */
  | { readonly truncated: true; readonly wireSha256: string }
)

/** Attested quiesce attribution of one exchange (persisted as `broker_exchanges` attribution columns). */
export interface OriginQuiesceStamp {
  /** `exclusive` when the hop re-entered the caller lease's exclusive hold, else `shared`. */
  readonly leaseMode: 'shared' | 'exclusive'
  readonly originMutationEpoch: number
  readonly lockWaitMs: number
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
  | 'broker.quiesce.ws_gated'
  | OriginBudgetEventKind

export interface BrokerLoadEvent {
  kind: BrokerLoadEventKind
  runId: string | null
  origin: string
  /** The live target, or the lab copy of `origin` this is about: a copy's outage says nothing about the live target. */
  from: LoadSource
  status?: number
  statusClass?: TargetLoadStatusClass
  retryAfterSec?: number
  adaptiveRps?: number
  configuredRps?: number
  consecutiveOpens?: number
  backoffMs?: number
  routeTemplate?: string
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
