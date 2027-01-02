/**
 * Kernel host ports (C31 K2): the narrow boundary shapes `host-fact-log.ts` consumes, so the confirmation kernel
 * never type-imports `boundary/egress/sanitizer.ts` or `boundary/transport/broker.ts`.
 *
 * Single authoritative definitions (kernel-manifest member, so kernel files may value-import it):
 * `KernelEgressChannel` (re-exported as `EgressChannel` by the sanitizer), `WireCredentialProvenance` (re-exported by
 * the broker), the C104a wire-auth custody shapes (`HostWireAuthCustody` and its atoms, re-exported by
 * `boundary/transport/wire-auth-atoms.ts`), and the `VERIFY_RPC_*` container wire names (re-exported by
 * `core/ports/runtime-and-boundary.ts`). The request/exchange ports stay structural subsets of the broker shapes;
 * `tests/kernel-confirmed-verdict-and-factlog-custody.test.ts` pins that fit.
 */
import { createHmac, timingSafeEqual } from 'node:crypto'

import type { HostArmIdentity } from './arm-identity-port.ts'

/** Container mount point of the per-session verify RPC directory. */
export const VERIFY_RPC_CONTAINER_DIR = '/kovo-rpc'
/** Unix socket file name inside the verify RPC directory. */
export const VERIFY_RPC_SOCKET_NAME = 'verify.sock'
/** Bearer token file name inside the verify RPC directory. */
export const VERIFY_RPC_TOKEN_NAME = 'token'
/** Verification context file name inside the verify RPC directory. */
export const VERIFY_RPC_CONTEXT_NAME = 'context.json'
/** Env var naming the container-side verify RPC socket path. */
export const VERIFY_RPC_SOCKET_ENV = 'KOVO_RPC_SOCKET'
/** Env var naming the container-side verify RPC token file. */
export const VERIFY_RPC_TOKEN_ENV = 'KOVO_RPC_TOKEN_FILE'
/** Env var naming the container-side verify RPC context file. */
export const VERIFY_RPC_CONTEXT_ENV = 'KOVO_RPC_CONTEXT_FILE'

/*
 * C104a W0-A1 (R3-05): the ONE unauthenticated-persona alias table (re-exported by `core/auth/unauthenticated-persona.ts`),
 * hosted here so the fact-graph builder reads it without a non-kernel value import.
 */
/** Canonical unauthenticated persona id. */
export const ANONYMOUS_PERSONA = 'anonymous'

const UNAUTHENTICATED_PERSONA_ALIASES: ReadonlySet<string> = new Set([
  ANONYMOUS_PERSONA,
  'anon',
  'unauthenticated',
])

/** Maps an explicit unauthenticated alias to {@link ANONYMOUS_PERSONA}; any other id is returned as-is. */
export function canonicalPersonaId(persona: string): string {
  return UNAUTHENTICATED_PERSONA_ALIASES.has(persona) ? ANONYMOUS_PERSONA : persona
}

/**
 * Normalized membership in the same alias table: trims + lower-cases, `true` for a blank id or an unauthenticated
 * alias, `false` for every other id (including role-shaped ids such as `guest`, which stay configured personas).
 */
export function isUnauthenticatedPersonaId(id: string | null | undefined): boolean {
  const n = (id ?? '').trim().toLowerCase()
  return n === '' || UNAUTHENTICATED_PERSONA_ALIASES.has(n)
}

export type KernelEgressChannel =
  | 'llm_context'
  | 'llm_tool_args'
  | 'worker_rpc'
  | 'browser_result'
  | 'storage_log'
  | 'export'

/** The two redaction primitives the Plane-2 worker view needs from the host egress sanitizer. */
export interface EgressSanitizerPort {
  redactText(text: string, channel: KernelEgressChannel): string
  sanitizeHttpHeaders(
    headers: Record<string, string>,
    channel: KernelEgressChannel,
  ): Record<string, string>
}

export type WireCredentialSource =
  | 'none'
  | 'persona_vault'
  | 'session_jar'
  | 'caller_self_minted'
  | 'ephemeral_observed'
  | 'persona_and_jar'
  /** The host signed the session token itself (`kovo.forgeSession`): nobody's credential. */
  | 'host_forged_session'

/**
 * H-14: Non-secret wire credential provenance emitted by `RequestBroker` so proof-kernel
 * callers can verify true wire authentication (header/cookie names & auth sources only,
 * NEVER secret values).
 */
export interface WireCredentialProvenance {
  /** Whether any authentication header or cookie was transmitted on the wire. */
  authenticated: boolean
  /** Primary auth source summary for the final hop. */
  source: WireCredentialSource
  /** Distinct contributing credential sources on the wire. */
  sources: Array<
    | 'persona_vault'
    | 'session_jar'
    | 'caller_self_minted'
    | 'ephemeral_observed'
    | 'csrf_bind'
    | 'host_forged_session'
  >
  /** Declared persona handle if persona credentials were transmitted on the final hop. */
  personaHandle: string | null
  /** Session jar label attached to this exchange, if any. */
  session: string | null
  /** Lowercased names of auth-bearing headers actually transmitted on the wire (never values). */
  headerNames: string[]
  /** Sorted names of cookies actually transmitted on the wire (names only, never values). */
  cookieNames: string[]
  /** Sorted names of cookies contributed by the Persona Vault (names only). */
  vaultCookieNames: string[]
  /** Sorted names of cookies contributed by the Session Jar (names only). */
  jarCookieNames: string[]
  /** Lowercased names of headers contributed by the Persona Vault (names only). */
  vaultHeaderNames: string[]
  /** Lowercased names of caller-supplied auth-bearing headers (e.g. self-minted alg:none Bearer). */
  callerAuthHeaderNames: string[]
  /** True when broker `authMutation` mutated the transmitted credential. */
  authMutated: boolean
  /**
   * EXP-B3A: lowercased vault cookie name -> `SameSite` as persona custody observed it issued (the login `Set-Cookie`
   * attribute, `'omitted'` when the attribute was absent), bound to the exact value the vault put on the wire. Only
   * cookies the vault transmitted with that attestation appear; an absent name is unattested (never `'omitted'`).
   */
  vaultCookieSameSite?: Readonly<Record<string, AttestedCookieSameSite>>
}

/**
 * ABN R8: the ONE wire-provenance stamp of a brokered hop's fact, shared by the live egress (`factActorWitnessOf`) and the
 * retest prove hop (`recordBrokerExchange`): a persona hop's broker-authenticated provenance only. An anonymous jar hop
 * stamps none (the broker marks its `session_jar` cookies `authenticated`): the kernel judges its cookies by the
 * anonymous-session rules over the recorded `Cookie` / custody atoms, never as a persona credential.
 */
export function personaHopWireProvenance(
  usePersona: boolean,
  wire: WireCredentialProvenance | null | undefined,
): WireCredentialProvenance | undefined {
  return usePersona && wire?.authenticated ? wire : undefined
}

/** EXP-B3A: a cookie's issued `SameSite` attribute as custody observed it (`'omitted'` = attribute absent). */
export type AttestedCookieSameSite = 'Strict' | 'Lax' | 'None' | 'omitted'

export interface KernelBrokerRequestPort {
  origin: string
  method: string
  pathAndQuery: string
  headers?: Record<string, string>
  body?: string
  persona?: string
  session?: string
}

export interface KernelBrokerExchangePort {
  origin: string
  method: string
  pathAndQuery: string
  personaHandle: string | null
  status: number
  reqHeaders: Record<string, string>
  respHeaders: Record<string, string>
  body: string
  durationMs: number
  wireCredentialProvenance?: WireCredentialProvenance
  secretMatches?: ReadonlyArray<{ readonly sha256Prefix: string }>
  /** DJ-RCP S0: the broker's session-jar lineage for this hop (sealed by `freezeJarLineage`); absent = legacy. */
  readonly jarLineage?: JarLineage
  /**
   * DJ-RCP S0 (CE-13/CE-21): the broker cut at least one raw response `Set-Cookie` line. `true` makes the sealed
   * `wireHeaders(ref, 'response', 'set-cookie')` read `Unobserved`; independent of the body cut (`x-kovo-truncated`).
   */
  readonly responseSetCookieHeaderTruncated?: boolean
  /** COUNCIL-ARM-IDENTITY W1: the broker's egress arm identity; absent = no H1/H2 projection (seals absent). */
  readonly armIdentity?: Readonly<HostArmIdentity>
}

/**
 * Hex HMAC-SHA256 of one wire credential value under the run's broker-held key (minted per run inside the broker,
 * never exported: atoms compare equal within one run, and a recorded atom never brute-forces back to a short secret).
 */
export type WireBindingHmac = string & { readonly __brand: 'WireBindingHmac' }

/** Request plane one credential atom rode on. */
export type WireCredentialCarrier = 'header' | 'cookie' | 'query'

/**
 * What one wire credential value was before redaction, read off its own bytes: a compact JWS that names a signing
 * algorithm and has a signature, one that is unsecured (`alg: none`, or no signature), or anything else. Secret-free.
 */
export type WireAtomJwsCustody = 'signed_jws' | 'unsecured_jws' | 'non_jws'

export interface WireCredentialAtom {
  readonly carrier: WireCredentialCarrier
  /** Lowercased header name, verbatim cookie name, or verbatim query parameter name. */
  readonly name: string
  readonly valueHmac: WireBindingHmac
  /** Absent: a recording older than the stamp, which the kernel seals as `non_jws`. */
  readonly jwsCustody?: WireAtomJwsCustody
}

/** An atom that states its {@link WireAtomJwsCustody}: what every live producer writes and the kernel seals. */
export type StampedWireCredentialAtom = WireCredentialAtom & {
  readonly jwsCustody: WireAtomJwsCustody
}

export type SetCookieTransition =
  | { readonly kind: 'minted'; readonly name: string; readonly valueHmac: WireBindingHmac }
  | { readonly kind: 'cleared'; readonly name: string }

/**
 * One renewed cookie a refused read stands behind. A `401` / `403` / `404` answer minted `mintedHmac` for cookie `name`, and the
 * host then read the persona's own identity with that cookie as its only credential: the app answered with the id it had
 * attested for the persona before, and gives no visitor. `valueHmac` is that value, or the one the identity read renewed
 * it into. In a {@link CompanionRenewal} the answer that minted it may also be a plain `2xx`.
 */
export interface RefusalProof {
  readonly name: string
  readonly valueHmac: WireBindingHmac
  readonly mintedHmac: WireBindingHmac
  /** The stored exchange of that identity read. Absent: the run stores none, or the record is older than the field. */
  readonly proofExchangeId?: string
}

/** One cookie of a {@link NecessityProof}: its value when that read was sent, and the vault value it descends from. */
export interface NecessityCookie {
  readonly name: string
  readonly valueHmac: WireBindingHmac
  readonly rootHmac: WireBindingHmac
}

/**
 * How an app says it does not know the caller. No other status shows that a cookie is the login: a page without a name
 * (`200`), a `400`, `403`, `404` or redirect may be about a missing preference or anti-forgery cookie, and an outage, a
 * limit, a timeout (`408`) or a proxy (`407`) answers for the app.
 */
export type NecessityStatus = 401

/**
 * What the host's identity read `proofExchangeId` carried when it left out one renewed cookie, `withheld`: every steady
 * vault cookie, every other renewed one, and no other credential. The app answered `status` and named nobody.
 */
export interface NecessityProof {
  readonly withheld: NecessityCookie
  readonly renewed: readonly NecessityCookie[]
  readonly steady: readonly { readonly name: string; readonly valueHmac: WireBindingHmac }[]
  readonly status: NecessityStatus
  readonly proofExchangeId: string
}

/**
 * The session cookies the server renewed beside vault cookies that never change (`theme=dark` beside a rolling `sid`, or
 * beside a session split over several rolling cookies). The host asked an identity page before it wrote this: the steady
 * vault cookies alone did not name the persona, and the renewed ones alone did. Several are written only with one
 * `necessityProofs` entry each: asked together alone, any of them may be a preference. The fields read as those of a
 * `renewed_persona` binding, one value, one root and one slot per cookie; a `refusalProofs` entry here may also name the
 * value that identity read itself renewed.
 */
export interface CompanionRenewal {
  readonly atomHmacs: readonly WireBindingHmac[]
  readonly rootHmacs: readonly WireBindingHmac[]
  readonly jarId: WireBindingHmac
  readonly cookieScopes: readonly string[]
  readonly refusalProofs?: readonly RefusalProof[]
  /** Absent: one cookie was renewed, so there is none to tell it from. */
  readonly necessityProofs?: readonly NecessityProof[]
}

/**
 * C104a W0-A2: the persona whose vault custody the broker put on one hop's wire. `persona`: the broker transmitted
 * persona credentials and `atomHmacs` are exactly the request atoms on the carriers the vault contributed;
 * `companionRenewal` names the session cookies proven to have been renewed beside them (absent: none was proven).
 * `renewed_persona`: no vault atom rode, but `atomHmacs` are session cookies the server renewed, link by link, from the
 * persona's vault values `rootHmacs`, inside the one session jar `jarId` (HMAC) and the exact vault slots `cookieScopes`
 * (`[name, path, domain]` JSON); a rule that needs the vault value itself keeps reading `persona` only. The link between
 * two hops is their own `setCookieTransitions`. `unbound`: the hop carried neither (anonymous, caller-minted, or an
 * unattested jar cookie).
 */
export type HostPersonaBinding =
  | {
      readonly kind: 'persona'
      readonly personaHandle: string
      readonly atomHmacs: readonly WireBindingHmac[]
      readonly companionRenewal?: CompanionRenewal
    }
  | {
      readonly kind: 'renewed_persona'
      readonly personaHandle: string
      readonly atomHmacs: readonly WireBindingHmac[]
      readonly rootHmacs: readonly WireBindingHmac[]
      readonly jarId: WireBindingHmac
      readonly cookieScopes: readonly string[]
      /** Absent: every renewal came on a `2xx` answer, or the record is older than the field. */
      readonly refusalProofs?: readonly RefusalProof[]
    }
  | { readonly kind: 'unbound' }

/**
 * C104a W0-A2 (Edge E1): one exchange's pre-redaction wire-auth custody as the broker projected it
 * (`boundary/transport/wire-auth-atoms.ts`), persisted on the host fact (`HostFactLog.recordExchange`). Run-scoped
 * HMACs and names only — never a credential value. `livenessAblatedAtomHmac`: the persona atom the broker withheld on
 * a host-directed liveness-ablation hop, `null` when it withheld none. DJ-7 S2 `guestAtomHmacs`: the cookie atoms the
 * broker stamped `ephemeral_guest` by jar provenance (minted on a guest-only request of the same host-minted round
 * control / closure jar, never seen on a principal-bearing request); settlement strips any value a persona hop of the
 * run carried or was minted, and the kernel seal keeps only cookie atoms disjoint from the persona binding. Absent
 * (a legacy recorded snapshot) reads as none: every such atom stays a credential.
 */
export interface HostWireAuthCustody {
  readonly wireCredentialAtoms: readonly WireCredentialAtom[]
  readonly setCookieTransitions: readonly SetCookieTransition[]
  readonly livenessAblatedAtomHmac: WireBindingHmac | null
  readonly hostPersonaBinding: HostPersonaBinding
  readonly guestAtomHmacs?: readonly WireBindingHmac[]
  /** Broker checked every request carrier against persona vault secrets before redaction. */
  readonly vaultSecretAbsent?: boolean
}

/**
 * C104a W0-A2: a fact-input exchange's wire-auth custody plane. `projected`: the host fact carries broker custody.
 * `unprojected`: the reason no broker custody reached the exchange (no fact log, an id the log never recorded, or a
 * dispatch the broker did not project — WebSocket, replayed or synthesized exchanges).
 */
export type WireAuthCustodyPlane =
  | { readonly kind: 'projected'; readonly custody: Readonly<HostWireAuthCustody> }
  | {
      readonly kind: 'unprojected'
      readonly reason: 'fact_log_unbound' | 'exchange_unrecorded' | 'broker_unprojected'
    }

const frozenNecessity = (p: NecessityProof): NecessityProof =>
  Object.freeze({
    ...{ status: p.status, proofExchangeId: p.proofExchangeId },
    withheld: Object.freeze({ ...p.withheld }),
    renewed: Object.freeze(p.renewed.map(c => Object.freeze({ ...c }))),
    steady: Object.freeze(p.steady.map(c => Object.freeze({ ...c }))),
  })

/** Frozen copies of the array fields of a renewal; the proofs stay absent when they were. */
const frozenRenewalLists = (r: CompanionRenewal) => ({
  rootHmacs: Object.freeze([...r.rootHmacs]),
  cookieScopes: Object.freeze([...r.cookieScopes]),
  ...(r.refusalProofs === undefined
    ? {}
    : { refusalProofs: Object.freeze(r.refusalProofs.map(p => Object.freeze({ ...p }))) }),
  ...(r.necessityProofs === undefined
    ? {}
    : { necessityProofs: Object.freeze(r.necessityProofs.map(frozenNecessity)) }),
})

/** Deep-frozen copy of one exchange's wire-auth custody (the host fact never aliases the caller's arrays). */
export function freezeHostWireAuthCustody(
  custody: HostWireAuthCustody | undefined,
): Readonly<HostWireAuthCustody> | undefined {
  if (custody === undefined) return undefined
  const binding = custody.hostPersonaBinding
  const guest = Array.isArray(custody.guestAtomHmacs)
    ? custody.guestAtomHmacs.filter(h => typeof h === 'string' && h.trim() !== '')
    : []
  return Object.freeze({
    wireCredentialAtoms: Object.freeze(
      custody.wireCredentialAtoms.map(a => Object.freeze({ ...a })),
    ),
    setCookieTransitions: Object.freeze(
      custody.setCookieTransitions.map(t => Object.freeze({ ...t })),
    ),
    livenessAblatedAtomHmac: custody.livenessAblatedAtomHmac,
    ...(custody.vaultSecretAbsent === undefined
      ? {}
      : { vaultSecretAbsent: custody.vaultSecretAbsent === true }),
    hostPersonaBinding: Object.freeze(
      binding.kind === 'unbound'
        ? { ...binding }
        : {
            ...binding,
            atomHmacs: Object.freeze([...binding.atomHmacs]),
            ...(binding.kind === 'renewed_persona' ? frozenRenewalLists(binding) : {}),
            ...(binding.kind === 'persona' && binding.companionRenewal !== undefined
              ? {
                  companionRenewal: Object.freeze({
                    ...binding.companionRenewal,
                    atomHmacs: Object.freeze([...binding.companionRenewal.atomHmacs]),
                    ...frozenRenewalLists(binding.companionRenewal),
                  }),
                }
              : {}),
          },
    ),
    // Only a non-empty guest set is written: a guest-free custody stays byte-identical to its pre-DJ-7 record.
    ...(guest.length > 0 ? { guestAtomHmacs: Object.freeze(guest) } : {}),
  })
}

/** One body field the broker's CSRF binder attached on the wire: its own carrier field or a same-`<form>` companion. */
export interface WireCsrfBodyField {
  readonly name: string
  readonly kind: 'carrier' | 'companion'
}

/**
 * ABN R6 (Rule 8): what the broker's CSRF binder put on one hop's wire, stamped from the raw outbound plane BEFORE
 * redaction (`[redacted:csrf:...]`), names only — never a token value. `headerName`: the lower-cased anti-forgery header
 * the binder itself injected (`null` = none, or a caller-supplied value won). `mirroredCookie`: the one outgoing cookie
 * `N` whose raw value the injected header copies, set only for a session-jar cookie (never vault custody, never
 * `HttpOnly`) the token was read from. `bodyFields`: the field names the binder attached to the body (the recorded
 * request body is the caller's own, so this is the only record of them).
 */
export interface WireCsrfBinding {
  readonly headerName: string | null
  readonly mirroredCookie: string | null
  readonly bodyFields: readonly WireCsrfBodyField[]
  /**
   * DJ-BL3: carrier names (header name, body field name, top-level JSON key, else the placeholder's own label name)
   * where an attested custody placeholder stayed LITERAL on the wire: the binder fills a placeholder only in its own
   * carrier slot from this hop's jar, never by digest lookup elsewhere. Ignored by the kernel; absent = none recorded.
   */
  readonly literalPlaceholderCarriers?: readonly string[]
}

/** L9-05 K1: the explicit "binder bound nothing" record. An absent binding on a fact means only "not recorded". */
export const NO_CSRF_BOUND: Readonly<WireCsrfBinding> = Object.freeze({
  headerName: null,
  mirroredCookie: null,
  bodyFields: Object.freeze([]),
})

/** Deep-frozen copy of one hop's CSRF wire binding (the host fact never aliases the broker's arrays). */
export function freezeWireCsrfBinding(
  binding: WireCsrfBinding | undefined,
): Readonly<WireCsrfBinding> | undefined {
  if (binding === undefined) return undefined
  return Object.freeze({
    headerName: binding.headerName,
    mirroredCookie: binding.mirroredCookie,
    bodyFields: Object.freeze(binding.bodyFields.map(f => Object.freeze({ ...f }))),
    ...(binding.literalPlaceholderCarriers?.length
      ? { literalPlaceholderCarriers: Object.freeze([...binding.literalPlaceholderCarriers]) }
      : {}),
  })
}

/**
 * DJ-RCP S0: why a hop carries no attested session-jar lineage. `legacy_absent`: a record from before lineage was
 * stamped; `malformed`: a recorded lineage `freezeJarLineage` rejected; `fact_log_unbound`: a rebuilt fact log whose source
 * entry carried no verified host signature. Every other gap is a broker-stated reason.
 */
export type JarLineageGap =
  | 'legacy_absent'
  | 'fact_log_unbound'
  | 'no_persona'
  | 'no_jar'
  | 'cross_origin_hop'
  | 'caller_credential'
  | 'auth_mutated'
  | 'duplicate_carrier'
  | 'cookie_shadowed'
  | 'foreign_cookie'
  | 'header_truncated'
  | 'conflicting_repeat'
  | 'malformed'

/** Every `JarLineageGap` (a `Record` so a new gap is a compile error until it is admitted here). */
const JAR_LINEAGE_GAPS: Readonly<Record<JarLineageGap, true>> = Object.freeze({
  legacy_absent: true,
  fact_log_unbound: true,
  no_persona: true,
  no_jar: true,
  cross_origin_hop: true,
  caller_credential: true,
  auth_mutated: true,
  duplicate_carrier: true,
  cookie_shadowed: true,
  foreign_cookie: true,
  header_truncated: true,
  conflicting_repeat: true,
  malformed: true,
})

/**
 * DJ-RCP S0 (CE-3/CE-4/CE-23): one cookie the broker put on the request and the custody entry it came from (persona
 * vault or session jar), keyed by a run-scoped HMAC of the entry, so a vault<->jar flip, an expiry fall-through or a
 * shadowed same-name entry never collides with another source.
 */
export interface AttestedSentCookieSource {
  readonly name: string
  readonly source: 'vault' | 'jar'
  readonly entryKeyHmac: WireBindingHmac
}

/**
 * DJ-RCP S0 (CE-10/CE-15): the session-jar lineage of one hop. `attested` pairs each jar counter as read at send and at
 * settle (never decreasing), and lists the sent cookie sources sorted and unique by `(name, source, entryKeyHmac)`.
 */
export type JarLineage =
  | {
      readonly kind: 'attested'
      readonly personaHandle: string
      readonly jarId: WireBindingHmac
      readonly incarnationAtSend: number
      readonly incarnationAtSettle: number
      readonly principalEpochAtSend: number
      readonly principalEpochAtSettle: number
      readonly startSeqAtSend: number
      readonly startSeqAtSettle: number
      readonly inFlightAtSend: number
      readonly redirectHopCount: number
      readonly sentCookieSources: readonly AttestedSentCookieSource[]
      readonly nonCookieContextHeaderDigest: WireBindingHmac
    }
  | { readonly kind: 'unattested'; readonly reason: JarLineageGap }

type AttestedJarLineage = Extract<JarLineage, { readonly kind: 'attested' }>

const LEGACY_ABSENT_LINEAGE: Readonly<JarLineage> = Object.freeze({
  kind: 'unattested',
  reason: 'legacy_absent',
})
const MALFORMED_LINEAGE: Readonly<JarLineage> = Object.freeze({
  kind: 'unattested',
  reason: 'malformed',
})

const ATTESTED_LINEAGE_KEYS = [
  'inFlightAtSend',
  'incarnationAtSend',
  'incarnationAtSettle',
  'jarId',
  'kind',
  'nonCookieContextHeaderDigest',
  'personaHandle',
  'principalEpochAtSend',
  'principalEpochAtSettle',
  'redirectHopCount',
  'sentCookieSources',
  'startSeqAtSend',
  'startSeqAtSettle',
] as const
const UNATTESTED_LINEAGE_KEYS = ['kind', 'reason'] as const
const SENT_COOKIE_SOURCE_KEYS = ['entryKeyHmac', 'name', 'source'] as const
/** The `sentCookieSources` sort tuple, most significant first. */
const SENT_COOKIE_SOURCE_ORDER = ['name', 'source', 'entryKeyHmac'] as const

/** Hex HMAC-SHA256 as the broker mints it (`digest('hex')`: 64 lower-case hex digits). */
const WIRE_BINDING_HMAC_RE = /^[0-9a-f]{64}$/

const isRecord = (v: unknown): v is Readonly<Record<string, unknown>> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

/** Exactly `keys` as own string keys (sorted), so an extra or missing field never seals. */
function hasExactKeys(v: Readonly<Record<string, unknown>>, keys: readonly string[]): boolean {
  const own = Object.keys(v).sort()
  return own.length === keys.length && own.every((k, i) => k === keys[i])
}

const asWireBindingHmac = (v: unknown): WireBindingHmac | null =>
  typeof v === 'string' && WIRE_BINDING_HMAC_RE.test(v) ? (v as WireBindingHmac) : null

const asCount = (v: unknown): number | null =>
  typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 ? v : null

/** A send/settle counter pair: both non-negative safe integers and never decreasing. */
function counterPair(send: unknown, settle: unknown): readonly [number, number] | null {
  const a = asCount(send)
  const b = asCount(settle)
  return a === null || b === null || b < a ? null : [a, b]
}

function sentCookieSourceOf(raw: unknown): Readonly<AttestedSentCookieSource> | null {
  if (!isRecord(raw) || !hasExactKeys(raw, SENT_COOKIE_SOURCE_KEYS)) return null
  const { name, source, entryKeyHmac } = raw
  const hmac = asWireBindingHmac(entryKeyHmac)
  if (typeof name !== 'string' || name === '' || hmac === null) return null
  if (source !== 'vault' && source !== 'jar') return null
  return Object.freeze({ name, source, entryKeyHmac: hmac })
}

/** Code-unit order on `(name, source, entryKeyHmac)`: negative = `a` sorts first, `0` = the same tuple. */
function compareSentCookieSources(
  a: AttestedSentCookieSource,
  b: AttestedSentCookieSource,
): number {
  for (const key of SENT_COOKIE_SOURCE_ORDER) {
    if (a[key] !== b[key]) return a[key] < b[key] ? -1 : 1
  }
  return 0
}

/** Strictly ascending (sorted, no repeated tuple) sources, else `null`. */
function sentCookieSourcesOf(raw: unknown): readonly AttestedSentCookieSource[] | null {
  if (!Array.isArray(raw)) return null
  const out: Readonly<AttestedSentCookieSource>[] = []
  for (let i = 0; i < raw.length; i += 1) {
    const one = i in raw ? sentCookieSourceOf(raw[i]) : null
    if (one === null) return null
    const prev = out[out.length - 1]
    if (prev !== undefined && compareSentCookieSources(prev, one) >= 0) return null
    out.push(one)
  }
  return Object.freeze(out)
}

function attestedLineageOf(raw: Readonly<Record<string, unknown>>): Readonly<JarLineage> {
  if (!hasExactKeys(raw, ATTESTED_LINEAGE_KEYS)) return MALFORMED_LINEAGE
  const { personaHandle } = raw
  const jarId = asWireBindingHmac(raw['jarId'])
  const nonCookieContextHeaderDigest = asWireBindingHmac(raw['nonCookieContextHeaderDigest'])
  const incarnation = counterPair(raw['incarnationAtSend'], raw['incarnationAtSettle'])
  const principalEpoch = counterPair(raw['principalEpochAtSend'], raw['principalEpochAtSettle'])
  const startSeq = counterPair(raw['startSeqAtSend'], raw['startSeqAtSettle'])
  const inFlightAtSend = asCount(raw['inFlightAtSend'])
  const redirectHopCount = asCount(raw['redirectHopCount'])
  const sentCookieSources = sentCookieSourcesOf(raw['sentCookieSources'])
  if (
    typeof personaHandle !== 'string' ||
    personaHandle === '' ||
    jarId === null ||
    nonCookieContextHeaderDigest === null ||
    incarnation === null ||
    principalEpoch === null ||
    startSeq === null ||
    inFlightAtSend === null ||
    redirectHopCount === null ||
    sentCookieSources === null
  ) {
    return MALFORMED_LINEAGE
  }
  const lineage: AttestedJarLineage = {
    kind: 'attested',
    personaHandle,
    jarId,
    incarnationAtSend: incarnation[0],
    incarnationAtSettle: incarnation[1],
    principalEpochAtSend: principalEpoch[0],
    principalEpochAtSettle: principalEpoch[1],
    startSeqAtSend: startSeq[0],
    startSeqAtSettle: startSeq[1],
    inFlightAtSend,
    redirectHopCount,
    sentCookieSources,
    nonCookieContextHeaderDigest,
  }
  return Object.freeze(lineage)
}

/**
 * DJ-RCP S0: the one seal for a recorded jar lineage. Absent (`undefined`/`null`) reads `legacy_absent`; any other
 * shape, bound or ordering violation (extra/missing field, non-safe-integer or negative counter, an `AtSettle` below
 * its `AtSend`, unsorted or repeated `sentCookieSources`, a non-hex HMAC, an unknown gap) fails closed as `malformed`.
 * The result is a deep-frozen copy that never aliases the caller's object.
 */
export function freezeJarLineage(raw: unknown): Readonly<JarLineage> {
  if (raw === undefined || raw === null) return LEGACY_ABSENT_LINEAGE
  if (!isRecord(raw)) return MALFORMED_LINEAGE
  switch (raw['kind']) {
    case 'attested':
      return attestedLineageOf(raw)
    case 'unattested': {
      const reason = raw['reason']
      if (!hasExactKeys(raw, UNATTESTED_LINEAGE_KEYS) || typeof reason !== 'string')
        return MALFORMED_LINEAGE
      if (!Object.hasOwn(JAR_LINEAGE_GAPS, reason)) return MALFORMED_LINEAGE
      return Object.freeze({ kind: 'unattested', reason: reason as JarLineageGap })
    }
    default:
      return MALFORMED_LINEAGE
  }
}

// ------------------------------------------------------------------------------------------------
// P2-2A1: shared host order clock + digest-only physical sensor fact envelopes
// ------------------------------------------------------------------------------------------------

/** One host order epoch: every stamp of one {@link HostOrderClock} carries the same id (process-scoped). */
export type OrderEpochId = string & { readonly __brand: 'OrderEpochId' }

/** One host order stamp: the shared epoch + a strictly increasing monotonic nanosecond reading (decimal string). */
export interface HostOrderStamp {
  readonly orderEpochId: OrderEpochId
  readonly monotonicNs: string
}

/** Port: the ONE host order clock shared by `HostFactLog` and the lab physical sensor journal (live impl in runtime). */
export interface HostOrderClock {
  readonly orderEpochId: OrderEpochId
  stamp(): HostOrderStamp
}

/** The order clock a fact log was bound with, or the explicit reason none was. */
export type HostOrderBinding =
  | { readonly kind: 'clocked'; readonly clock: HostOrderClock }
  | { readonly kind: 'unclocked'; readonly reason: 'no_order_clock_bound' }

/** Who delivered a sensor observation, as the host kernel attests it (never a target-supplied claim). */
export type LabSensorPeer =
  /** A `127.0.0.1` listener: the accepted socket's remote address. */
  | { readonly kind: 'loopback_tcp'; readonly peerIp: string }
  /** A relayed AF_UNIX listener: the kernel attests no peer address. */
  | { readonly kind: 'unix_socket_relay' }
  /** A host-side kernel observer (fs events, exec hooks, wire taps): no network peer exists. */
  | { readonly kind: 'host_observer' }

/** Canonical content of one observation (digest only; raw bytes, body text and headers never enter an envelope). */
export type LabSensorContent =
  | { readonly kind: 'digest'; readonly sha256: string; readonly bytes: number }
  | { readonly kind: 'absent' }
  | { readonly kind: 'unread'; readonly reason: 'oversized' | 'non_regular' | 'read_failed' }

/** One file-system access; an `atime`-only change is its own variant and never credits an `open_read`. */
export type VfsAccessEntry =
  | { readonly kind: 'open_read'; readonly path: string; readonly witness: 'fs_event' }
  | { readonly kind: 'write'; readonly path: string; readonly witness: 'fs_event' }
  | { readonly kind: 'atime_only'; readonly path: string }

/** Where an observed exec resolved relative to the host-allowed roots (`not_path_hook` = no path hook fired). */
export type HostExecPathConfinement =
  | 'escaped_allowed_roots'
  | 'within_allowed_root'
  | 'not_path_hook'

/** Host-sealed fields every sensor record carries (the shared order stamp included). */
export interface LabSensorRecordBase extends HostOrderStamp {
  /** Strictly monotonic across every sensor sharing the journal. */
  readonly hostOrder: number
  readonly timestampMs: number
  readonly peer: LabSensorPeer
  readonly content: LabSensorContent
  /** SHA-256 of every watched secret whose exact bytes occur in the observed content (sorted, unique). */
  readonly watchedSecretDigests: readonly string[]
}

/** Closed sensor variants: a reader fails closed on any kind outside this union. */
export type LabPhysicalSensorRecord =
  | (LabSensorRecordBase & {
      readonly kind: 'smtp_delivery'
      readonly mailSeq: number
      readonly mailFrom: string
      readonly rcptTo: readonly string[]
    })
  | (LabSensorRecordBase & {
      readonly kind: 'webhook_delivery'
      readonly exchangeSeq: number
      readonly method: string
      readonly path: string
    })
  | (LabSensorRecordBase & { readonly kind: 'vfs_access'; readonly entry: VfsAccessEntry })
  | (LabSensorRecordBase & {
      readonly kind: 'db_wire_ast'
      /** SHA-256 of every host-minted canary whose exact bytes occur in the raw wire command (sorted, unique). */
      readonly rawCommandCanaryDigests: readonly string[]
      readonly requestCorrelationId: string
      readonly normalizedAstSkeletonHash: string
      readonly boundParamCount: number
    })
  | (LabSensorRecordBase & {
      readonly kind: 'net_sinkhole'
      readonly transport: 'tcp' | 'udp'
      readonly dstHost: string
      readonly dstPort: number
    })
  | (LabSensorRecordBase & {
      readonly kind: 'host_exec_observer'
      readonly pathConfinement: HostExecPathConfinement
      readonly canaryDigest: string | null
    })

export type LabPhysicalSensorKind = LabPhysicalSensorRecord['kind']

/** Sticky: any ring eviction, tombstone collapse or oversize drop makes an envelope `truncated` for good. */
export type SensorCaptureStatus = 'complete' | 'truncated'

export interface SensorFactEnvelope {
  readonly orderEpochId: OrderEpochId
  readonly status: SensorCaptureStatus
  readonly records: readonly LabPhysicalSensorRecord[]
}

/** C2 M1: one sensor kind's own capture; its `status` never carries another kind's truncation. */
export interface SensorKindEnvelope<
  K extends LabPhysicalSensorKind = LabPhysicalSensorKind,
> extends SensorFactEnvelope {
  readonly sensor: K
  readonly records: readonly Extract<LabPhysicalSensorRecord, { readonly kind: K }>[]
}

export interface SignedSensorFactEnvelope {
  readonly envelope: SensorFactEnvelope
  /** HMAC-SHA256 (hex) over the canonical (sorted-key) JSON of `envelope`. */
  readonly hmacSha256: string
}

declare const REPLAY_ONLY_TRUST: unique symbol
/** Branded replay-only trust: the only way to read an envelope without a signing key; never mintable ad hoc. */
export interface ReplayOnlyTrust {
  readonly kind: 'replay_only'
  readonly [REPLAY_ONLY_TRUST]: true
}
/** A live reader always holds a signing key (`signingKey: null` does not type-check). */
export type SensorEnvelopeTrust =
  | { readonly kind: 'host_signed'; readonly signingKey: string }
  | ReplayOnlyTrust

const REPLAY_ONLY: ReplayOnlyTrust = Object.freeze({ kind: 'replay_only' }) as ReplayOnlyTrust

/** Mint the replay-only trust for a rebuilt (replayed) fact log; a structural look-alike fails the runtime check. */
export function replayOnlyTrust(): ReplayOnlyTrust {
  return REPLAY_ONLY
}

export type SensorEnvelopeRejectCode =
  | 'no_order_clock_bound'
  | 'unsigned_live_log'
  | 'missing_signing_key'
  | 'forged_replay_trust'
  | 'signature_mismatch'
  | 'order_epoch_mismatch'
  | 'host_order_not_monotonic'
  | 'malformed_sensor_record'

export type SensorEnvelopeRead =
  | {
      readonly kind: 'admitted'
      readonly trust: 'host_signed' | 'replay_only'
      readonly envelope: SensorFactEnvelope
    }
  | { readonly kind: 'rejected'; readonly code: SensorEnvelopeRejectCode }

function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`
  if (value !== null && typeof value === 'object') {
    const obj = value as Record<string, unknown>
    const keys = Object.keys(obj)
      .filter(k => obj[k] !== undefined)
      .sort()
    return `{${keys.map(k => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(',')}}`
  }
  return JSON.stringify(value)
}

const envelopeHmac = (envelope: SensorFactEnvelope, signingKey: string): string =>
  createHmac('sha256', signingKey).update(canonicalJson(envelope)).digest('hex')

/** Seal one digest-only envelope with the host signing key. */
export function signSensorFactEnvelope(
  envelope: SensorFactEnvelope,
  signingKey: string,
): SignedSensorFactEnvelope {
  if (typeof signingKey !== 'string' || signingKey.length === 0)
    throw new Error('sensor fact envelope: a host signing key must be a non-empty string')
  return Object.freeze({ envelope, hmacSha256: envelopeHmac(envelope, signingKey) })
}

/** Canonical non-negative decimal `monotonicNs`, else `null`. */
function monotonicNsOf(raw: unknown): bigint | null {
  if (typeof raw !== 'string' || raw.length === 0 || (raw.length > 1 && raw[0] === '0')) return null
  for (let i = 0; i < raw.length; i++) {
    const code = raw.charCodeAt(i)
    if (code < 48 || code > 57) return null
  }
  return BigInt(raw)
}

const unknownSensorVariant = (_record: never): false => false

/** Closed-variant shape check; an `open_read` without a host fs event (e.g. `atime`-only) is malformed. */
function wellFormedSensorRecord(record: LabPhysicalSensorRecord): boolean {
  switch (record.kind) {
    case 'smtp_delivery':
    case 'webhook_delivery':
    case 'net_sinkhole':
    case 'host_exec_observer':
      return true
    case 'vfs_access':
      return record.entry.kind !== 'open_read' || record.entry.witness === 'fs_event'
    case 'db_wire_ast':
      return Number.isSafeInteger(record.boundParamCount) && record.boundParamCount >= 0
    default:
      return unknownSensorVariant(record)
  }
}

/** Fail-closed reader: trust, HMAC, one `orderEpochId` on all, strictly increasing host order, a kind envelope's kind. */
export function readSensorFactEnvelope(
  signed: SignedSensorFactEnvelope,
  expectedEpoch: OrderEpochId,
  trust: SensorEnvelopeTrust,
): SensorEnvelopeRead {
  const reject = (code: SensorEnvelopeRejectCode): SensorEnvelopeRead => ({
    kind: 'rejected',
    code,
  })
  if (trust.kind === 'replay_only') {
    if (trust !== REPLAY_ONLY) return reject('forged_replay_trust')
  } else if (typeof trust.signingKey !== 'string' || trust.signingKey.length === 0) {
    return reject('missing_signing_key')
  } else {
    // Audit 16 D8: `Buffer.from(hex)` stops at the first non-hex pair, so the decoded bytes must re-encode to the exact
    // input: only the canonical lowercase spelling round-trips (`<valid mac>zz` and upper case never verify).
    const mac = signed.hmacSha256
    const actual = Buffer.from(typeof mac === 'string' ? mac : '', 'hex')
    const expected = Buffer.from(envelopeHmac(signed.envelope, trust.signingKey), 'hex')
    if (actual.toString('hex') !== mac) return reject('signature_mismatch')
    if (actual.length !== expected.length || !timingSafeEqual(actual, expected))
      return reject('signature_mismatch')
  }
  const { envelope } = signed
  if (envelope.orderEpochId !== expectedEpoch) return reject('order_epoch_mismatch')
  let prevOrder = 0
  let prevNs = -1n
  const sensor = 'sensor' in envelope ? envelope.sensor : null
  for (const record of envelope.records) {
    if (record.orderEpochId !== expectedEpoch) return reject('order_epoch_mismatch')
    if (!wellFormedSensorRecord(record) || (sensor !== null && record.kind !== sensor))
      return reject('malformed_sensor_record')
    const ns = monotonicNsOf(record.monotonicNs)
    if (ns === null) return reject('malformed_sensor_record')
    if (record.hostOrder <= prevOrder || ns <= prevNs) return reject('host_order_not_monotonic')
    prevOrder = record.hostOrder
    prevNs = ns
  }
  return { kind: 'admitted', trust: trust.kind, envelope }
}

/** Silence/absence control over one sensor kind: never `silent` over a truncated ring or unread content. */
export type SensorSilenceControl =
  | { readonly kind: 'silent' }
  | { readonly kind: 'observed'; readonly hostOrders: readonly number[] }
  | { readonly kind: 'inconclusive'; readonly reason: 'truncated' | 'unread_content' }

/** Did any record of the kind's own capture carry the watched secret? `silent` only over a complete, fully read one. */
export function sensorSilenceControl(
  envelope: SensorKindEnvelope,
  watchedSecretDigest: string,
): SensorSilenceControl {
  const ofKind = envelope.records.filter(r => r.kind === envelope.sensor)
  const hits = ofKind.filter(r => r.watchedSecretDigests.includes(watchedSecretDigest))
  if (hits.length > 0) return { kind: 'observed', hostOrders: hits.map(r => r.hostOrder) }
  if (envelope.status === 'truncated') return { kind: 'inconclusive', reason: 'truncated' }
  if (ofKind.some(r => r.content.kind === 'unread'))
    return { kind: 'inconclusive', reason: 'unread_content' }
  return { kind: 'silent' }
}
