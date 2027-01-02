/** KovoScanRuntime port shapes: HTTP wire request/response, prove I/O, and surface snapshot types (re-exported by `kovo-scan-runtime.ts`). */
import type { PersonaSessionStamp } from './persona-session-stamp.ts'
import type { AuthMutation } from '../../../replay-spec.ts'
import type { HostDerivedJws } from './host-derived-jws.ts'
import type { JarLineage } from './kernel-host-ports.ts'
import type { EgressPlane } from './egress-judge.ts'

/** One in-memory `multipart/form-data` part: text `value` XOR canonical base64 `contentBase64` bytes. */
export interface RuntimeMultipartPart {
  readonly name: string
  readonly value?: string
  readonly contentBase64?: string
  readonly filename?: string
  readonly contentType?: string
}

/**
 * The round that sends a hop, by its session key (`RoundState.session`): the live egress judge latches one refusal per
 * round, never one per jar. Required, so a send that belongs to no round has to say why.
 */
export type RuntimeHopRound =
  | { readonly kind: 'round'; readonly session: string }
  | { readonly kind: 'no_round'; readonly reason: string }

/** The structured byte carriers of a request body: at most one is set, never beside a text `body`. */
export interface RuntimeWireBody {
  /**
   * Structured multipart body sent as raw bytes (the transport owns the boundary and `content-type`). Mutually
   * exclusive with `body` / `bodyBase64`.
   */
  readonly multipartParts?: readonly RuntimeMultipartPart[]
  /** Raw binary body as canonical base64, sent verbatim as bytes. Mutually exclusive with `body` / `multipartParts`. */
  readonly bodyBase64?: string
}

/**
 * One expression the host minted for the sending proof round, as sent: a blind execution challenge, or an arithmetic
 * template evaluation challenge. Only evaluating it yields its product.
 */
export interface RuntimeHostExecMint {
  readonly mintKind: 'blind_exec' | 'template_eval'
  readonly text: string
}

export interface RuntimeHttpRequest extends RuntimeWireBody {
  readonly method: string
  readonly url: string
  readonly headers?: Readonly<Record<string, string>>
  readonly body?: string
  /**
   * Round-isolated cookie/CSRF jar key (`explore:<n>`, `r1:<n>`, `r2:<n>`): a `Set-Cookie` (any method, GET included)
   * rides only later sends of the same key and persona, never another round. Absent => the persona's run jar.
   */
  readonly session?: string
  /** Host-stamped round of this hop, whichever of the round's jars `session` names ({@link RuntimeHopRound}). */
  readonly round: RuntimeHopRound
  /**
   * Host anti-forgery binding of this hop: `auto` (absent) lets the transport bind the persona jar's CSRF token and a
   * same-origin `Origin` / `Referer` on a mutation; `omit` sends the request exactly as written (a differential
   * `csrf_bypass` probe that must not ride a host-injected token).
   */
  readonly csrf?: RuntimeCsrfMode
  /**
   * How the broker changes the sending persona's own JWT on the wire (`user.fetch(url, { authMutation })`): the script
   * names the change and never holds the token. Absent => the persona's credential goes out as the vault has it.
   */
  readonly authMutation?: AuthMutation
  /**
   * Explore-mode only: the transport may follow same-scope redirects (each hop still broker-recorded). Proof rounds
   * never set it (a proof exchange pairs one request with its own response; `--prove` refuses it as misuse).
   */
  readonly followRedirects?: boolean
  /**
   * Return an expired-session response as-is instead of re-logging the persona in and retrying (broker
   * `disableAutoReauth`). Set by the prove host on a round's post-revocation hops, whose 401 is the evidence.
   */
  readonly disableAutoReauth?: boolean
  /**
   * Rate-limit probe hop (broker `rawRateLimitProbe`): a 429 returns as-is and a Retry-After never delays admission, so
   * a round's differential arms reach the wire back-to-back. Set by the prove host on rate-limit route proof rounds.
   */
  readonly rawRateLimitProbe?: true
  /**
   * Host-only (a chain ablation decoy): the session jar absorbs no cookie and no anti-forgery token of the response, so
   * the next hop on the same session starts from the cookies this one started from. The seam forwards it on prove hops only.
   */
  readonly discardResponseCookies?: true
  /**
   * C47-MWPI W1-S3a: the proof round's held `EXCLUSIVE_PROVE` origin quiesce lease (the prove host's quiesce port
   * minted it on this hop's origin); the transport re-enters that hold instead of opening a per-hop lease. Absent =>
   * the transport admits the hop on its own per-hop barrier lease (explore hops, non-prove callers).
   */
  readonly leaseToken?: string
  /** C93 M1: the hop's host-stamped caller (its broker jar budget + quiesce attribution). Absent => `run_session`. */
  readonly caller?: RuntimeRoundCaller
  /**
   * The sending prove round's host canary ledger plaintexts (`kovo.mint`, formatted `slug` / `uuid` / `email` / `url`
   * mints included) at send time: the transport attests exactly these inside a binary upload's bytes (the fact keeps
   * the bytes as a digest only). Absent => no prove round sent the hop (only `kovo_*` seed canaries are attested).
   */
  readonly roundMints?: readonly string[]
  /**
   * Host-only: the vault values the host itself substituted into this hop (`user.secret` on a `kovo.jar()` hop, a
   * `user.loginAs` step). The broker refuses any other vault value in an anonymous hop's headers. Absent => none.
   */
  readonly hostVaultSecrets?: readonly string[]
  /**
   * Host-only: the round's evaluation challenges this hop carries. The broker admits server-side code in an upload part
   * only beside one of them (`admitUploadBody`). Absent => the hop carries none, so such an upload is refused.
   */
  readonly execMints?: readonly RuntimeHostExecMint[]
  /**
   * Host-only (the prove host's dispatch of a script or arm hop, never a script): the route the round hop is known by
   * outside the host. Absent => a host-internal leg (handshake, warm-up, decoy) or no round hop: never a route sighting.
   */
  readonly routeStamp?: RuntimeRouteStamp
  /**
   * DJ-AFL S2.5 / S3b host-only (set by the prove host's own anti-abuse readback bracket, never by a script; the seam
   * forwards it on prove hops only): raw outbound `Cookie` custody into the fact log, optionally with one jar cookie
   * sent as a host-minted stand-in on a `frozen_jar` fork of a round session's jar.
   */
  readonly hostCookieCustody?: RuntimeHostCookieCustody
  /**
   * KOVO-NEXT-P5C host-only (the prove host's `kovo.fork` / `kovo.prove({ twins })` round, never a script; the seam forwards it
   * on prove hops only): dial a host-checked-out lab fork universe instead of the live target. `url` stays canonical.
   */
  readonly forkDial?: RuntimeForkDial
}

/** A request its round has not stamped yet (a sign-in step a script described). */
export type RoundlessHttpRequest = Omit<RuntimeHttpRequest, 'round'>

/**
 * A round hop's surfaceable route: `round` (`0` = explore) and the sent pathname with every egress-substituted segment
 * folded to `:id` (`null`: the substitution changed the segment count, so no sound route exists).
 */
export interface RuntimeRouteStamp {
  readonly round: 0 | 1 | 2
  readonly wireRoute: string | null
}

/**
 * One host-checked-out lab fork universe a hop dials: its host-minted id, its loopback forwarder origin, and the
 * one canonical target origin that forwarder serves (the fork copies only the target's primary container): a hop to
 * any other origin never rides this dial.
 */
export interface RuntimeForkDial {
  readonly forkId: string
  readonly loopbackOrigin: string
  readonly canonicalOrigin: string
  /** The attested `S_0` the fork was cloned from, shared by its sibling forks; `null`: its attestation was not read. */
  readonly s0Epoch: string | null
  /** The VM template the fork was resumed from: its sibling clones may draw equal session ids (`null`: its own boot). */
  readonly templateId: string | null
}

/** Why the broker cannot say that a fork hop's session owes nothing to the live run. */
export type ForkSessionGap =
  /** It rode the live run's current credential, which is not the one frozen before the run. */
  | 'live_credential'
  /** It sent a jar cookie the fork's jar inherited from a live one and no response of the fork re-issued. */
  | 'live_jar_cookie'
  /** It sent a credential of the caller's, or a mutated one. */
  | 'caller_credential'
  /** A redirect left the target origin. */
  | 'cross_origin_hop'
  /** The hop's channel reports no session reading. */
  | 'channel_unread'

/** Which session one fork-dialed hop rode, read by the broker off the credential and cookies it sent. */
export type ForkHopSession =
  /** No persona credential. */
  | { readonly kind: 'anonymous'; readonly forkId: string }
  /** `s0_immutable_vault`: the credential frozen before the run's first hop. `fork_local_login`: minted on this fork. */
  | {
      readonly kind: 's0_immutable_vault' | 'fork_local_login'
      readonly forkId: string
      readonly personaHandle: string
    }
  | { readonly kind: 'unattested'; readonly reason: ForkSessionGap }

/** DJ-AFL S2.5: one jar cookie's host-minted stand-in value, sent in that cookie's own `Cookie` pair slot. */
export interface RuntimeHostCookieSlotSwap {
  readonly name: string
  readonly value: string
}

/** One credential of a persona's vault, by its wire slot: a lowercased header name or a verbatim cookie name. */
export interface RuntimeHostOnlyVaultAtom {
  readonly carrier: 'cookie' | 'header'
  readonly name: string
}

/** One credential a hop leaves out, by its wire slot: a header, cookie or query parameter name. */
export interface RuntimeHostOmitCredentialAtom {
  readonly carrier: 'cookie' | 'header' | 'query'
  readonly name: string
}

declare const JAR_SNAPSHOT: unique symbol
/**
 * The broker's opaque handle on the jar entries one persona read presented (`broker-jar-snapshot.ts`): an empty object
 * outside the broker, so holding or serializing it reveals no cookie name or value.
 */
export interface RuntimeJarSnapshotHandle {
  readonly [JAR_SNAPSHOT]: true
}

/**
 * Whose credentials a made-up twin has the form of. `persona`: those of a persona the grant holds. `session_jar`: those of
 * an account a script signed in on an anonymous jar, i.e. the cookies the jar `sourceJarId` sends to the page and the
 * credential headers the sign-in captured (`sourceHeaders`); `label` names it in the made-up account's own handle.
 */
export type RuntimeMadeUpTwinSource =
  | { readonly kind: 'persona'; readonly personaHandle: string }
  | {
      readonly kind: 'session_jar'
      readonly label: string
      readonly sourceJarId: string
      readonly sourceHeaders: ReadonlyMap<string, string>
    }

/**
 * DJ-AFL S3b host cookie custody of one prove hop: `raw_cookie` records the hop's raw outbound `Cookie` on its fact;
 * `slot_swap` does too, and sends `swap` in place of that jar cookie on a frozen fork of the `frozenForkFromJarId`
 * round session key's jar (the hop's own session is the round's frozen readback jar). `jar_snapshot` (recall-074ad9ed52)
 * records no raw `Cookie`: the hop presents the jar entries `snapshot` holds instead of its session jar's.
 * `vault_atom` (recall-a86a57f88a) records none either: the persona read presents that one vault credential alone.
 * `omit_atoms` records none either: the hop leaves the `omit` credentials out, on a frozen fork of the
 * `frozenForkFromJarId` round session key's jar and with that session's own login.
 * `made_up_twin` records none either: an anonymous read carries the credentials `source` names with made-up values, on a
 * jar of its own. Whatever it is served, anyone who sends any credential is served.
 * `capability_readback` records none either: the host re-sends a read that served `secret`, and the fact emits
 * `capabilityId` only when this answer serves it again.
 * `cookies_alone` records none either: the request a page on another site makes the user's browser send. Of the sign-in it
 * carries the cookies, and none of the headers the host adds (`BrokerHttpRequest.hostCookiesAlone`).
 * `forged_session` records the forged credential line: an anonymous hop on an empty jar presents the JWS the host signed,
 * and nothing else. Its fact attests the derivation only on the arm `attestation` marks.
 */
export type RuntimeHostCookieCustody =
  | { readonly kind: 'raw_cookie' }
  | { readonly kind: 'cookies_alone' }
  | {
      readonly kind: 'slot_swap'
      readonly swap: RuntimeHostCookieSlotSwap
      readonly frozenForkFromJarId: string
    }
  | { readonly kind: 'jar_snapshot'; readonly snapshot: RuntimeJarSnapshotHandle }
  | { readonly kind: 'vault_atom'; readonly atom: RuntimeHostOnlyVaultAtom }
  | {
      readonly kind: 'omit_atoms'
      readonly omit: readonly RuntimeHostOmitCredentialAtom[]
      readonly frozenForkFromJarId: string
    }
  | { readonly kind: 'made_up_twin'; readonly source: RuntimeMadeUpTwinSource }
  | {
      readonly kind: 'capability_readback'
      readonly capabilityId: string
      readonly secret: string
    }
  | ({ readonly kind: 'forged_session' } & RuntimeForgedSession)

/** Where a forged session token rides. */
export type ForgedSessionCarrier =
  | { readonly kind: 'cookie'; readonly name: string }
  | { readonly kind: 'authorization_bearer' }

/** One token the host signed, the slot it rides, and what its fact says of the derivation. */
export interface RuntimeForgedSession {
  readonly carrier: ForgedSessionCarrier
  readonly jws: string
  readonly attestation:
    | { readonly kind: 'control' }
    | {
        readonly kind: 'derived'
        readonly derivedFromCapabilityId: string
        readonly derivedCapabilityId: string
        readonly alg: string
        readonly timestampMs: number
      }
}

/**
 * Host-attested custody of a state-changing hop. `isolated_prove` = prove-host choreography (a `kovo-run --prove` proof
 * round, its auth handshakes and settlement), unrestricted in local-lab so mutating probes confirm normally;
 * `shared_explore` = a shared-session explore / recon hop (the agent's direct send or a round-0 explore), whose
 * local-lab auto-approval is narrowed to `evaluateLeaseEligibility({ scope: 'host_nondestructive' })` so recon never
 * destroys the seeded world state every later proof rides. `isolated_fork_explore` = an explore hop the host dialed on
 * a disposable `kovo.fork()` universe cloned from the frozen zero-client `S_0` template: it can never reach the shared
 * seeded state, so its local-lab state changes are unrestricted like a prove round's (DJBLH W0-B).
 */
export type HopCustody = 'isolated_prove' | 'isolated_fork_explore' | 'shared_explore'

/**
 * A prove-host hop: every one carries its round's host-stamped (never script-supplied) {@link HopCustody}, required so an
 * unstamped hop is a compile error (an explore round's handshake / warm-up hop must never pass as `isolated_prove`).
 * The seam stamps every agent shared send `shared_explore` itself.
 */
export type ProveHopRequest = RuntimeHttpRequest & { readonly hopCustody: HopCustody }

/**
 * The host-attested fork availability at a refused write: `fork_available` while the run's fork universe is bound and
 * its latest checkout (if any) forked; `fork_unavailable` with the raw host reason (an unbound universe's reason, or
 * the latest checkout's `unavailable` reason such as `engine_unforkable`).
 */
export type RefusedWriteForkFact =
  | { readonly kind: 'fork_available' }
  | { readonly kind: 'fork_unavailable'; readonly reason: string }

/**
 * Why the host refused a write before the wire:
 * - `shared_recon_destructive`: a destructive write on the shared explore/recon hop (`shared_recon_destructive_refused`);
 * - `live_principal_fork_required`: a hop on `plane` that a live target able to fork may not take, in any round: a write
 *   to a shared persona's own account, a WebSocket message not proven read-only, or a tunnel the host cannot read.
 */
export type PreWireWriteRefusal =
  | { readonly kind: 'shared_recon_destructive' }
  | { readonly kind: 'live_principal_fork_required'; readonly plane: EgressPlane }

/**
 * An agent's one sink for a write the host refused before the wire: the refusing seam hands it the raw method (`WS`: a
 * WebSocket message, `CONNECT`: an unread tunnel), the normalized route shape (a tunnel's authority), the run's fork fact
 * and the reason; the engine keeps it as open work so the Root routes it to an isolated prove round.
 */
export interface RefusedWriteSink {
  refusedWrite(
    method: string,
    routeShape: string,
    fork: RefusedWriteForkFact,
    refusal: PreWireWriteRefusal,
  ): void
}

/**
 * C93 M1: the host-stamped (never script-supplied) caller of a send / round: the run session itself, or one coding-swarm
 * worker, attributed under its own broker assignment (jar budget + quiesce) whose proof rounds abort on its own `signal`.
 */
export type RuntimeRoundCaller =
  | { readonly kind: 'run_session' }
  | {
      readonly kind: 'swarm_worker'
      readonly workerId: string
      readonly signal: AbortSignal
      /** Aborted once the worker's session ended: frees host state it held between rounds, never cancels a round. */
      readonly sessionEnd: AbortSignal
      /** The host sink for this worker's typed pre-wire write refusals (one open obligation each). */
      readonly refusedWrites: RefusedWriteSink
    }
  /**
   * W5-5: the Root agent's own session (one per outer wave). It sends under the run-session assignment and run signal
   * but its pre-wire write refusals are kept through `refusedWrites` like a worker's.
   */
  | {
      readonly kind: 'root_agent'
      readonly workerId: string
      readonly refusedWrites: RefusedWriteSink
    }

export const RUN_SESSION_CALLER: RuntimeRoundCaller = Object.freeze({ kind: 'run_session' })

export type RuntimeCsrfMode = 'auto' | 'omit'

/**
 * One broker-added same-origin request-context line exactly as transmitted. `Origin` and `Referer` are the only names
 * representable: a credential, cookie, vault or anti-forgery value can never ride this type.
 */
export interface RuntimeHostAddedOriginLine {
  readonly name: 'origin' | 'referer'
  readonly value: string
}

/**
 * Broker-attested wire request facts of one hop: names only, except the non-secret `Origin` / `Referer` values of
 * `hostAddedOriginLines`. `hostAddedHeaders`: lowercase names of the request headers the broker put on the wire that
 * the caller did not send (cookie jar, same-origin `Origin` / `Referer`, an auto-bound anti-forgery header; persona-vault credential header names collapse to `persona-vault`).
 * `csrf` (broker-observed binder outcome, `broker-csrf-wire-binding.ts`): `host_bound` = the broker put the persona
 * jar's anti-forgery token on the wire (header, form / multipart field, or JSON key; a double-submit cookie value
 * mirrored into the header included), so the wire carries a valid token the script never wrote; `bind_no_token` = a
 * bind was requested (`csrf: 'auto'`) but the binder put no token on the wire (an empty jar, a cross-origin hop, a
 * caller-owned carrier); `not_bound` = no bind was requested (`csrf: 'omit'` or a non-mutation); `bind_unattested` = a
 * bind was requested but no broker binding record exists (fail closed: neither token-free nor a valid-token control).
 */
export interface RuntimeWireRequestAttestation {
  readonly hostAddedHeaders: readonly string[]
  readonly csrf: 'host_bound' | 'bind_no_token' | 'not_bound' | 'bind_unattested'
  /**
   * DJ-BL3: carrier names where the binder's same-jar echo gate left an attested custody placeholder LITERAL on the
   * wire (`WireCsrfBinding.literalPlaceholderCarriers`): the target saw the placeholder, never a live token, there.
   * Absent = the broker recorded none.
   */
  readonly literalPlaceholderCarriers?: readonly string[]
  /**
   * The transmitted value of each `origin` / `referer` named in `hostAddedHeaders`. A name listed there with no line
   * here is unattested (its value was redacted, or an older producer): a lossless header reader fails closed on it.
   */
  readonly hostAddedOriginLines?: readonly RuntimeHostAddedOriginLine[]
}

/** Broker-attested raw response-header custody: `Location` wire lines before parser dedupe + the header-ceiling clip. */
export interface RuntimeResponseHeaderCustody {
  readonly locationCount: number
  readonly headerTruncated: boolean
}

/**
 * Broker binary custody of one response: canonical base64 of the raw bytes (clean non-UTF-8 bodies only; a secret-bearing
 * or UTF-8 body carries none) plus whether the broker cut them at its response-size ceiling (`true` = a prefix only).
 */
export interface RuntimeResponseBinaryCustody {
  readonly bodyBase64: string
  readonly truncated: boolean
}

export interface RuntimeHttpResponse {
  readonly status: number
  readonly headers: Readonly<Record<string, string>>
  readonly body: string
  /** Absent = no broker-captured raw bytes: a byte-exact consumer (ZIP entry parse) fails closed, never reads `body`. */
  readonly binaryCustody?: RuntimeResponseBinaryCustody
  /** Redacted response trailer fields (H1 chunked / H2 trailing HEADERS), lowercase names; absent = none arrived. */
  readonly trailers?: Readonly<Record<string, string>>
  /** Absent = no wire reader attested the raw header block: a `Location` consumer fails closed (never "clean"). */
  readonly headerCustody?: RuntimeResponseHeaderCustody
  /**
   * The broker-attested wire credential fingerprint of an authenticated persona hop (never a secret). Absent = no
   * attested persona credential rode the wire: the prove host records an authenticated persona's exchange only with an
   * attested fingerprint and otherwise fails closed (`credential_fingerprint_unattested`), never synthesizing one.
   */
  readonly credentialFingerprint?: string
  /**
   * DJ-RCP S3: the broker's sealed session-jar lineage of this hop, forwarded only beside an attested
   * `credentialFingerprint` (`responseCredentialAttestationOf`); absent = legacy / unattested, never synthesized.
   */
  readonly jarLineage?: JarLineage
  /** The jar entries this persona read presented (host custody only); absent = not a snapshotted hop. */
  readonly jarSnapshot?: RuntimeJarSnapshotHandle
  /** The JWT the broker sent for `authMutation` (host custody only); absent = it changed none. */
  readonly derivedJws?: HostDerivedJws
  /** The session this fork-dialed hop rode; absent = a live hop, or no broker read it. */
  readonly forkSession?: ForkHopSession
  /** DJ-RCP S3 (CE-13/CE-21): the broker cut at least one raw response `Set-Cookie` line; absent = no cut attested. */
  readonly responseSetCookieHeaderTruncated?: boolean
  /** Absent = no broker attested the wire request: a CSRF token-carrier read fails closed (the token may have ridden). */
  readonly wireRequest?: RuntimeWireRequestAttestation
  /** Broker-observed local socket address of the exchange (never script-supplied); absent = unattested. */
  readonly egressIp?: string
  /** The broker's tag of a hop sent under a superseded persona credential generation; absent = no tag. */
  readonly evidenceInvalid?: 'stale_generation'
  /** The broker's doubt that the persona was signed in on the fork that refused it (`responseSessionDoubtOf`). */
  readonly sessionDoubt?: true
  /** The broker's session stamp (`responsePersonaSessionOf`); absent = the hop was not judged. */
  readonly personaSession?: PersonaSessionStamp
}

/**
 * Why the host holds a template. `captured`: a recorded exchange shows the target serves it. `declared`: an advisory
 * spec / AST / catalog row no exchange attests. `placeholder`: a host-invented navigation start. Only `captured` rows are
 * wire facts (mount evidence, observed surface, owed coverage).
 */
export type RuntimeTemplateProvenance = 'captured' | 'declared' | 'placeholder'

/** A host-held template (method + path template) and its provenance; never carries credential values. */
export interface RuntimeWireTemplate {
  readonly method: string
  readonly pathTemplate: string
  readonly opId?: string
  readonly provenance: RuntimeTemplateProvenance
}

/** A live role-denial pair from the host's authoritative ledger, as projected into `/surface/role-denials.json`. */
export interface RuntimeSurfaceRoleDenial {
  readonly method: string
  /** Query-stripped, secret-redacted path. */
  readonly path: string
  readonly allowedPersona: string
  readonly deniedPersona: string
  readonly deniedStatus: number
}

/** Where a projected template came from (static route-IR rows carry no source: `sources: []`). */
export type RuntimeSurfaceTemplateSource = 'captured'

/** A projected wire template (`/surface/wire-templates.json`) with its provenance. */
export interface RuntimeSurfaceTemplate extends RuntimeWireTemplate {
  readonly sources: readonly RuntimeSurfaceTemplateSource[]
}

/** Parsed secret-free `/surface/` projection the host wrote for this run. */
export interface RuntimeSurfaceSnapshot {
  readonly templates: readonly RuntimeSurfaceTemplate[]
  readonly roleDenials: readonly RuntimeSurfaceRoleDenial[]
  /** The `$0` repo topology digest (`repo-tree.md`); `null`: this port serves none. */
  readonly repoTree: string | null
}
