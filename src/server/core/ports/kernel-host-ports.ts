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
