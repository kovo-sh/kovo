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
    'persona_vault' | 'session_jar' | 'caller_self_minted' | 'ephemeral_observed' | 'csrf_bind'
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
}

/**
 * Hex HMAC-SHA256 of one wire credential value under the run's broker-held key (minted per run inside the broker,
 * never exported: atoms compare equal within one run, and a recorded atom never brute-forces back to a short secret).
 */
export type WireBindingHmac = string & { readonly __brand: 'WireBindingHmac' }

/** Request plane one credential atom rode on. */
export type WireCredentialCarrier = 'header' | 'cookie' | 'query'

export interface WireCredentialAtom {
  readonly carrier: WireCredentialCarrier
  /** Lowercased header name, verbatim cookie name, or verbatim query parameter name. */
  readonly name: string
  readonly valueHmac: WireBindingHmac
}

export type SetCookieTransition =
  | { readonly kind: 'minted'; readonly name: string; readonly valueHmac: WireBindingHmac }
  | { readonly kind: 'cleared'; readonly name: string }

/**
 * C104a W0-A2: the persona whose vault custody the broker put on one hop's wire. `persona`: the broker transmitted
 * persona credentials and `atomHmacs` are exactly the request atoms on the carriers the vault contributed. `unbound`:
 * the hop carried no persona-vault credential atom (anonymous, caller-minted, or jar-only).
 */
export type HostPersonaBinding =
  | {
      readonly kind: 'persona'
      readonly personaHandle: string
      readonly atomHmacs: readonly WireBindingHmac[]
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
    hostPersonaBinding: Object.freeze(
      binding.kind === 'persona'
        ? { ...binding, atomHmacs: Object.freeze([...binding.atomHmacs]) }
        : { ...binding },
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
 * stamped; `malformed`: a recorded lineage `freezeJarLineage` rejected. Every other gap is a broker-stated reason.
 */
export type JarLineageGap =
  | 'legacy_absent'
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
