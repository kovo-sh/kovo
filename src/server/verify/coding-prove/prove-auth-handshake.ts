/**
 * C92 M6: the ONE universal host auth-handshake primitive behind `user.loginAs` (`prove-auth-handshake-round.ts`). The
 * host owns every credential byte; the script (LLM) owns navigation and differential input synthesis.
 *
 * Two closed modes (`AuthHandshakeSpec`, exhaustive `assertNever`):
 *  - `persona_login`: replays a vault persona's upstream login `repeat` times (`anon.loginAs(owner)`: once).
 *    Every login is a frozen `SessionGeneration` (`broker-session-generations.ts`) addressed by a branded
 *    `<persona>#g<n>` `SessionGenerationId`, stamped with a `mintedCredentialFingerprint` bound under the run-scoped
 *    broker HMAC (`WireBindingHmac`). Cookies, Bearer tokens and custom auth headers are all just minted header values
 *    (provenance-masked, never a name wordlist).
 *  - `external_flow`: script-synthesized OAuth / OIDC / SSO / magic-link steps; the host follows each step's redirect
 *    chain strictly inside the run's `allowedOrigins`, and installs the session credential a step names (`Set-Cookie`,
 *    or a response JSON leaf installed as a Bearer / custom header) into a host-held jar. Principal attribution rests
 *    only on a wire-observed IdP-origin compact JWS (`sub` / `email_verified`) host-bound to EVERY session credential
 *    the flow ends with (`attestedIdToken`); a distinct principal is attributed ONLY when that token says
 *    `email_verified !== true` AND the operator declares >= 2 tenants; the attributed principal is namespaced by IdP
 *    origin + `sub` and must alias no declared tenant (else fail closed `principal_alias_rejected`).
 *
 * `user.secret(slot)` (`kovoSecretPlaceholder`) hands the script an opaque placeholder. Substitution is
 * confined to the persona's registered login origin(s) and to header / body carriers; a placeholder anywhere in the URL
 * (path or query) fails closed. Every agent-visible response leaf is masked against the substituted vault values and
 * every session credential the handshake captured.
 *
 * All per-run state lives on one `AuthHandshakeSession` released by `dispose()` (R7). Host-only session custody (each
 * jar key and the credential headers its later sends carry) stays on the session, never on the script-visible result.
 * Every handshake runs under the caller's signal AND the session's `closed` signal (aborted by `dispose()`): no login or
 * flow hop starts once either aborts, and a login that settles after one aborts rejects (its generation never mints).
 */
import {
  OWNER_SENDER,
  type FactorAsk,
  type FactorCode,
} from '../../boundary/auth/factor-custody.ts'
import { randomBytes } from 'node:crypto'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { creditReading, parseWireJsonText } from '../../core/json/wire-json.ts'
import type {
  RoundlessHttpRequest,
  RuntimeHttpResponse,
  RuntimeRoundCaller,
} from '../../core/ports/kovo-scan-runtime.ts'
import type { RuntimeForkDial } from '../../core/ports/kovo-scan-runtime-http.ts'
import { decodeJwtClaims } from '../../boundary/auth/auth-credential-codec.ts'
import type { PersonaLoginUniverse } from '../../boundary/custody/vault-persona-slots.ts'
import type { JarCookieEntry } from '../../boundary/transport/broker-jar.ts'
import { parseSetCookieHeaderEntries } from '../../boundary/transport/broker-jar-cookies.ts'
import {
  mintSessionGeneration,
  type SessionGeneration,
} from '../../boundary/transport/broker-session-generations.ts'
import { parseCompactJws } from '../../boundary/transport/broker-wire-custody.ts'
import type { WireBindingHmac } from '../../boundary/transport/wire-auth-atoms.ts'
import {
  jarCookieRidesToOrigin,
  jarredCookieAdmits,
  selectEligibleJarCookies,
} from '../../boundary/transport/broker-hop-cookies.ts'
import { type NamedSecret, redactExactValues } from '../../redact.ts'
import {
  type AuthHandshakeSpec,
  type CredentialCapture,
  type HandshakeStep,
  isRecord,
  misuse,
  parseAuthHandshakeSpec,
} from './prove-auth-handshake-spec.ts'
import {
  PLAIN_CARRIER,
  holdsSecretPlaceholder,
  requestFactors,
  resolveSecretPlaceholders,
  type SecretCarrier,
  type SecretPlaceholderEntry,
  type SecretRefusal,
} from './prove-secret-placeholders.ts'
import { headerOf } from './prove-wire-diff.ts'
import { wireKeyRecord } from '../wire-key-fold.ts'
import type { AuthHandshakeFailureReason } from './sdk-surface-types.ts'

/** Live counter: one persona login generation minted. */
export const AUTH_HANDSHAKE_MINTED_GENERATION_COUNTER =
  'coding_prove.auth_handshake.minted_generation'

/** Live counter prefix: a login minted a credential no liveness read confirmed (suffix = the gap kind). */
const AUTH_HANDSHAKE_MINT_UNCONFIRMED_COUNTER = 'coding_prove.auth_handshake.mint_unconfirmed'

/** Live counter: a login never minted a session (its fault class reaches the run events from the vault). */
const AUTH_HANDSHAKE_MINT_FAULT_COUNTER = 'coding_prove.auth_handshake.mint_fault'

function assertNever(value: never): never {
  throw new TypeError(`unhandled auth-handshake variant: ${JSON.stringify(value)}`)
}

/** `<persona>#g<n>`: one frozen login generation of a persona. */
export type SessionGenerationId = `${string}#g${number}` & {
  readonly __brand: 'SessionGenerationId'
}

const generationIdOf = (persona: string, ordinal: number): SessionGenerationId =>
  `${persona}#g${ordinal}` as SessionGenerationId

/** The host jar one persona login generation was installed into (`AuthHandshakePort.loginPersona`). */
export function generationJarKey(session: AuthHandshakeSession, id: SessionGenerationId): string {
  return `${session.port.jarNamespace}:auth-handshake:${id}`
}

/** One ledger-recorded handshake hop (`prove-handshake-ledger.ts`): its exchange id and wire status. */
export interface PersonaLivenessHop {
  readonly exchangeId: string
  readonly status: number
}

/**
 * The liveness read of a freshly minted login: the SAME read sent as the anonymous control (a fresh empty jar) and as
 * the just-minted session (broker re-auth off), both recorded on the round's handshake ledger.
 */
export interface PersonaLivenessPair {
  readonly anonControl: PersonaLivenessHop
  readonly minted: PersonaLivenessHop
}

/**
 * Sends one liveness read (`url`, GET) as the anonymous control and as the minted session (C104a Move 1); `minted` =
 * the login's minted header values, masked out of the ledger records.
 */
export type PersonaLivenessRead = (
  url: string,
  minted: Readonly<Record<string, string>>,
) => Promise<PersonaLivenessPair>

/** Why a minted login is not confirmed live: no declared liveness read, or a read that does not separate principals. */
export type PersonaLivenessGap =
  | { readonly kind: 'no_liveness_read' }
  | { readonly kind: 'anon_not_denied'; readonly read: PersonaLivenessPair }
  | { readonly kind: 'minted_read_inconclusive'; readonly read: PersonaLivenessPair }

/**
 * One host login of a vault persona into `jarKey` (C104a Move 1):
 *  - `minted`: the login minted headers AND a liveness read the anonymous control was denied succeeded on them;
 *  - `mint_unconfirmed`: the login minted headers but no liveness read confirmed them (NEVER a denial: the generation
 *    still registers, its gap counted);
 *  - `wire_auth_denied`: the minted session's liveness read was itself auth-denied on the wire;
 *  - `mint_fault`: the login never minted a session (absent persona, unisolatable / unbound mint, upstream failure).
 */
export type PersonaLoginOutcome =
  | {
      readonly kind: 'minted'
      readonly headers: HeaderBag
      readonly livenessExchange: PersonaLivenessPair
    }
  | {
      readonly kind: 'mint_unconfirmed'
      readonly headers: HeaderBag
      readonly exchange: PersonaLivenessGap
    }
  | {
      readonly kind: 'wire_auth_denied'
      readonly status: number
      readonly exchange: PersonaLivenessPair
    }
  | { readonly kind: 'mint_fault'; readonly fault: string }

/**
 * The run's host credential vault (`user.secret` / `persona_login`): `unavailable` => every vault-backed
 * call fails closed as misuse naming the reason (`external_flow` needs no vault). `loginPersona` mints ONE upstream
 * login of the vault persona for the broker session `sessionKey` (an `upstreamLoginSessionKey`) that `caller`'s later
 * hops of the generation ride as that persona, so the broker (never the script) carries the minted credential.
 */
export type ProveCredentialVaultPort =
  | {
      readonly kind: 'bound'
      readonly loginPersona: (
        persona: string,
        sessionKey: string,
        caller: RuntimeRoundCaller,
        liveness: PersonaLivenessRead,
        /** The lab fork the login signs in to (`null`: the live target): the universe its generation's hops dial. */
        forkDial: RuntimeForkDial | null,
        /** The session of the round whose script asks for the login: its marks name that round (`SignInAsker`). */
        round: string,
        /** The round's own: it stops waiting for the login with it. */
        signal: AbortSignal,
      ) => Promise<PersonaLoginOutcome>
      /** `canonical_only`: no lab fork can serve this persona's login, so its round must run on the live target. */
      readonly personaLoginUniverse: (persona: string) => PersonaLoginUniverse
      readonly personaLoginOrigins: AuthHandshakePort['personaLoginOrigins']
      readonly vaultSecret: AuthHandshakePort['vaultSecret']
      readonly stepUpFactorCode: AuthHandshakePort['stepUpFactorCode']
    }
  | { readonly kind: 'unavailable'; readonly reason: string }

/** Host port the handshake drives (the hub adapts `ProveHostCore` + `RoundState` to it). */
export interface AuthHandshakePort {
  readonly targetOrigin: string
  readonly allowedOrigins: ReadonlySet<string>
  /** Operator-declared personas (host sign-ins excluded): the tenancy premise of external attribution. */
  readonly declaredPersonas: () => readonly { readonly tenant: string | null }[]
  /** Raw host send of `req` verbatim under `jarKey` (the flow owns its cookies; never agent-visible). */
  readonly send: (jarKey: string, req: RoundlessHttpRequest) => Promise<RuntimeHttpResponse>
  /**
   * Replay one upstream login of a vault persona into `jarKey`. A login that settles after `signal` aborted releases the
   * session it minted itself and rejects: the handshake never mints (and its caller never registers) that generation.
   */
  readonly loginPersona: (
    persona: string,
    jarKey: string,
    signal: AbortSignal,
  ) => Promise<PersonaLoginOutcome>
  /** Origins a persona's vault login is registered on (`user.secret` substitution scope). */
  readonly personaLoginOrigins: (persona: string) => ReadonlySet<string>
  /** Raw vault secret of a persona slot, `null` when the vault holds none. */
  readonly vaultSecret: (persona: string, slot: string) => string | null
  /** The code of a persona's host-held second factor right now (`FactorAsk`), `null`: none held. */
  readonly stepUpFactorCode: (persona: string, ask: FactorAsk) => FactorCode | null
  /** Run-scoped broker HMAC (`BrokerWireAuthCustody.bind`). */
  readonly bindWireValue: (value: string) => WireBindingHmac
  readonly onCounter: (name: string, n?: number) => void
  readonly now: () => number
  /** Round jar namespace (`state.session`). */
  readonly jarNamespace: string
  /**
   * Run-scoped allocator of `persona`'s next generation ordinal (`RunLedger.nextHandshakeGenerationOrdinal`):
   * every call returns a fresh ordinal, so concurrent logins (in one round or across rounds) never share an id or jar.
   */
  readonly nextGenerationOrdinal: (persona: string) => number
}

/** Round-scoped handshake state: the placeholder registry, jars and flow headers (released by `dispose`). */
export interface AuthHandshakeSession {
  readonly port: AuthHandshakePort
  readonly placeholders: Map<string, SecretPlaceholderEntry>
  readonly jars: Set<string>
  /** External-flow jar key -> captured credential headers its later target-origin sends carry (host custody only). */
  readonly flowHeaders: Map<string, ReadonlyMap<string, string>>
  /** Every credential value an external flow captured (cookie, bare leaf, bearer value, id_token), success or not. */
  readonly capturedSecrets: Set<string>
  /** Aborted by `dispose()`: no handshake starts or completes on a released session. */
  readonly closed: AbortSignal
  dispose(): void
}

export function openAuthHandshakeSession(port: AuthHandshakePort): AuthHandshakeSession {
  const placeholders = new Map<string, SecretPlaceholderEntry>()
  const jars = new Set<string>()
  const flowHeaders = new Map<string, ReadonlyMap<string, string>>()
  const capturedSecrets = new Set<string>()
  const closed = new AbortController()
  return {
    port,
    placeholders,
    jars,
    flowHeaders,
    capturedSecrets,
    closed: closed.signal,
    dispose() {
      closed.abort(new Error('auth handshake session disposed'))
      placeholders.clear()
      jars.clear()
      flowHeaders.clear()
      capturedSecrets.clear()
    },
  }
}

/** `user.secret(slot)` of `persona`: an opaque, run-unique placeholder for a vault value (never the value). */
export function kovoSecretPlaceholder(
  session: AuthHandshakeSession,
  persona: string,
  slot: string,
): string {
  if (session.port.vaultSecret(persona, slot) === null) {
    throw misuse(`user.secret: no vault value for ${persona}/${slot}`)
  }
  const placeholder = `kovo-secret-${randomBytes(12).toString('hex')}`
  session.placeholders.set(placeholder, { kind: 'vault', persona, slot })
  return placeholder
}

// ---------------------------------------------------------------------------------------------------------------
// Spec

export type { AuthHandshakeSpec, CredentialCapture }

export interface MintedGeneration {
  readonly generation: SessionGenerationId
  readonly mintedCredentialFingerprint: WireBindingHmac
  readonly mintedAt: number
}

/** Agent-visible hop of an external flow: masked URL, status and masked body. */
export interface VisibleHop {
  readonly url: string
  readonly status: number
  readonly body: string
}

export type AuthHandshakeResult =
  | {
      readonly ok: true
      readonly mode: 'persona_login'
      readonly generations: readonly MintedGeneration[]
    }
  | {
      readonly ok: true
      readonly mode: 'external_flow'
      readonly jarKey: string
      readonly principal: string | null
      readonly credentialFingerprint: WireBindingHmac
      readonly hops: readonly VisibleHop[]
    }
  | {
      readonly ok: false
      readonly reason: AuthHandshakeFailureReason
      readonly status: number | null
      readonly hops: readonly VisibleHop[]
    }

// ---------------------------------------------------------------------------------------------------------------
// Entry

/** Runs `raw` under `signal` (the round caller's) and the session's `closed`; either aborting rejects the handshake. */
export function runProveAuthHandshake(
  session: AuthHandshakeSession,
  raw: unknown,
  signal: AbortSignal,
): Promise<AuthHandshakeResult> {
  const spec = parseAuthHandshakeSpec(raw)
  const live = AbortSignal.any([signal, session.closed])
  switch (spec.mode) {
    case 'persona_login':
      return runPersonaLogin(session, spec.persona, spec.repeat, live)
    case 'external_flow':
      return runExternalFlow(session, spec.label, spec.steps, live)
    default:
      return assertNever(spec)
  }
}

const fail = (
  reason: AuthHandshakeFailureReason,
  status: number | null,
  hops: readonly VisibleHop[] = [],
): AuthHandshakeResult => Object.freeze({ ok: false, reason, status, hops })

/** Run-HMAC fingerprint of a credential set (order-free; never the values). */
function fingerprintOf(session: AuthHandshakeSession, values: readonly string[]): WireBindingHmac {
  return session.port.bindWireValue([...new Set(values)].sort().join('\0'))
}

async function runPersonaLogin(
  session: AuthHandshakeSession,
  persona: string,
  repeat: number,
  signal: AbortSignal,
): Promise<AuthHandshakeResult> {
  const { port } = session
  const generations: MintedGeneration[] = []
  for (let i = 0; i < repeat; i += 1) {
    signal.throwIfAborted() // no upstream login starts once the round (or the session) ended
    // Allocated synchronously before the await: a concurrent login can never observe (and reuse) this ordinal.
    const ordinal = port.nextGenerationOrdinal(persona)
    const id = generationIdOf(persona, ordinal)
    const jarKey = generationJarKey(session, id)
    session.jars.add(jarKey)
    const login = await port.loginPersona(persona, jarKey, signal)
    signal.throwIfAborted() // a login that outlived the round never mints a generation
    switch (login.kind) {
      case 'minted':
        break
      case 'mint_unconfirmed':
        // Never a denial: the credential minted, only its liveness is unproven (counted, the generation registers).
        port.onCounter(`${AUTH_HANDSHAKE_MINT_UNCONFIRMED_COUNTER}.${login.exchange.kind}`)
        break
      case 'wire_auth_denied':
        return fail('login_rejected', login.status)
      case 'mint_fault':
        port.onCounter(AUTH_HANDSHAKE_MINT_FAULT_COUNTER)
        return fail('login_rejected', null)
      default:
        return assertNever(login)
    }
    const generation: SessionGeneration = mintSessionGeneration({
      ordinal,
      personaHandle: persona,
      mintedAt: port.now(),
      headers: login.headers,
      loginObserved: [], // the handshake fingerprints the minted headers only
    })
    if (generation.ownSecrets.length === 0) return fail('no_session_established', null)
    generations.push(
      Object.freeze({
        generation: id,
        mintedCredentialFingerprint: fingerprintOf(
          session,
          generation.ownSecrets.map(s => s.value),
        ),
        mintedAt: generation.mintedAt,
      }),
    )
    port.onCounter(AUTH_HANDSHAKE_MINTED_GENERATION_COUNTER)
  }
  return Object.freeze({ ok: true, mode: 'persona_login', generations: Object.freeze(generations) })
}

// ---------------------------------------------------------------------------------------------------------------
// user.secret substitution + masking

type Substitution =
  | {
      readonly kind: 'substituted'
      readonly request: RoundlessHttpRequest
      readonly used: readonly NamedSecret[]
    }
  | { readonly kind: 'refused'; readonly reason: 'secret_in_url' | SecretRefusal }

/** Replace registered placeholders in header / body carriers only; a URL placeholder or foreign origin fails closed. */
function substituteSecrets(session: AuthHandshakeSession, req: RoundlessHttpRequest): Substitution {
  const origin = new URL(req.url).origin
  const used: NamedSecret[] = []
  // A sign-in signs the factor's own persona in, so its code is that persona's.
  const factors = requestFactors('draw', OWNER_SENDER)
  if (holdsSecretPlaceholder(session, req.url)) return { kind: 'refused', reason: 'secret_in_url' }
  const replace = (
    carrier: SecretCarrier,
    text: string,
  ): string | { readonly refused: SecretRefusal } => {
    const resolved = resolveSecretPlaceholders(session, carrier, text, origin, factors)
    if (resolved.kind === 'refused') return { refused: resolved.reason }
    used.push(...resolved.used)
    return resolved.text
  }
  const headers = wireKeyRecord<string>()
  for (const [name, value] of Object.entries(req.headers ?? {})) {
    const next = replace(PLAIN_CARRIER, value)
    if (typeof next !== 'string') return { kind: 'refused', reason: next.refused }
    headers[name] = next
  }
  let body = req.body
  if (body !== undefined) {
    const next = replace({ kind: 'body', headers: req.headers }, body)
    if (typeof next !== 'string') return { kind: 'refused', reason: next.refused }
    body = next
  }
  return {
    kind: 'substituted',
    request: { ...req, headers, ...(body === undefined ? {} : { body }) },
    used,
  }
}

const mask = (text: string, secrets: readonly NamedSecret[]): string =>
  redactExactValues(text, secrets)

// ---------------------------------------------------------------------------------------------------------------
// external_flow

const isRedirect = (status: number): boolean =>
  status === 301 || status === 302 || status === 303 || status === 307 || status === 308

/** A string leaf of an unambiguous JSON body (malformed / truncated / duplicate-key bodies name no leaf). */
function jsonLeaf(body: string, path: readonly string[]): string | null {
  const reading = creditReading(parseWireJsonText(body))
  if (reading === null) return null
  let node = reading.value
  for (const key of path) {
    if (!isRecord(node) || !Object.hasOwn(node, key)) return null
    node = node[key]
  }
  return typeof node === 'string' && node !== '' ? node : null
}

/**
 * Host ledger of one flow's custody. Cookies ride the wire ONLY through the broker's RFC-6265 session jar of the flow's
 * jar key (the flow never sets a `Cookie` header); `cookies` replays that jar's Set-Cookie writes through the broker's
 * own parser (`parseSetCookieHeaderEntries`: scope key, `Domain`, `Path`, `Secure`, `Max-Age=0` deletion), so the
 * attribution below reads exactly the entries the broker holds. Captured credential headers ride the target only.
 */
interface FlowJar {
  /** Broker jar entry key (scope, path, name) -> live entry. */
  readonly cookies: Map<string, JarCookieEntry>
  readonly targetHeaders: Map<string, string>
  /** Every hop in wire order: the facts principal attribution settles from (never script-visible). */
  readonly facts: HopFact[]
}

/** One host-observed hop of an external flow. */
interface HopFact {
  readonly step: number
  readonly origin: string
  /** Target session credential values this hop minted: target-origin Set-Cookie values and carried header values. */
  readonly minted: string[]
  /** Target-reaching (`Domain`, or same host on another port) cookie values a NON-target response set. */
  readonly domainMinted: string[]
  /** Every jar entry this hop's response set, in order (compared by identity: a later rewrite is another entry). */
  readonly wrote: JarCookieEntry[]
  /** Every jar entry that may have ridden this hop, whether or not the broker read it as cross-site. */
  readonly rode: readonly JarCookieEntry[]
  readonly idTokens: IdTokenClaims[]
  /** A bare IdP-session read: only broker jar cookies rode it (no script header, body or query bytes). */
  readonly bareSessionRead: boolean
  redirectsToTarget: boolean
}

interface IdTokenClaims {
  readonly issuerOrigin: string
  readonly sub: string
  readonly emailVerified: boolean
}

/** Outcome of one captured id_token: a signed IdP-origin JWS or a fail-closed reject. */
function readIdToken(token: string, issuerOrigin: string): IdTokenClaims | 'unsigned' {
  const jws = parseCompactJws(token)
  if (jws === null || jws.alg.toLowerCase() === 'none' || jws.signatureBytes === 0)
    return 'unsigned'
  const claims = decodeJwtClaims(token)
  const sub = claims?.['sub']
  if (typeof sub !== 'string' || sub === '') return 'unsigned'
  return { issuerOrigin, sub, emailVerified: claims?.['email_verified'] === true }
}

/**
 * One broker jar per flow ATTEMPT: a failed attempt's jar (and the cookies it holds) lives until round teardown, so a
 * same-label retry never rides it; the fresh `FlowJar` ledger then reads exactly the entries its broker jar holds.
 * Unambiguous: the attempt ordinal carries no `#`, so `(label, ordinal)` parses back from the right.
 */
function freshFlowJarKey(session: AuthHandshakeSession, label: string): string {
  const base = `${session.port.jarNamespace}:auth-handshake:external:${label}`
  let attempt = 0
  while (session.jars.has(`${base}#${attempt}`)) attempt += 1
  return `${base}#${attempt}`
}

async function runExternalFlow(
  session: AuthHandshakeSession,
  label: string,
  steps: readonly HandshakeStep[],
  signal: AbortSignal,
): Promise<AuthHandshakeResult> {
  const { port } = session
  const jarKey = freshFlowJarKey(session, label)
  session.jars.add(jarKey)
  const jar: FlowJar = { cookies: new Map(), targetHeaders: new Map(), facts: [] }
  const target = new URL(port.targetOrigin)
  const masks: NamedSecret[] = []
  // Each captured value is masked from agent-visible hops AND fed to the ledger's secret set at capture time.
  const captured = (placeholder: string, value: string): void => {
    masks.push({ placeholder, value })
    session.capturedSecrets.add(value)
  }
  const hops: VisibleHop[] = []
  const inScope = (url: URL): boolean =>
    url.origin === port.targetOrigin || port.allowedOrigins.has(url.origin)
  const visible = (url: string, res: RuntimeHttpResponse): VisibleHop => ({
    url: mask(url, masks),
    status: res.status,
    body: mask(res.body, masks),
  })

  for (const [stepIndex, step] of steps.entries()) {
    if (!URL.canParse(step.request.url, port.targetOrigin))
      return fail('step_off_scope', null, hops)
    const first = new URL(step.request.url, port.targetOrigin)
    if (!inScope(first)) return fail('step_off_scope', null, hops)
    const sub = substituteSecrets(session, { ...step.request, url: first.href })
    if (sub.kind === 'refused') return fail(sub.reason, null, hops)
    masks.push(...sub.used)
    let req = sub.request
    let at = first
    const visited = new Set<string>([at.href])
    const satisfied = new Set<CredentialCapture>()
    for (;;) {
      const crossSite = ridingCookies(jar, at, req.method, true)
      const fact: HopFact = {
        step: stepIndex,
        origin: at.origin,
        minted: [],
        domainMinted: [],
        wrote: [],
        rode: [...crossSite.values(), ...ridingCookies(jar, at, req.method, false).values()],
        idTokens: [],
        bareSessionRead:
          Object.keys(req.headers ?? {}).length === 0 &&
          (req.body ?? '') === '' &&
          at.search === '' &&
          crossSite.size > 0,
        redirectsToTarget: false,
      }
      jar.facts.push(fact)
      signal.throwIfAborted()
      const res = await port.send(jarKey, withTargetHeaders(req, at.origin, port.targetOrigin, jar))
      signal.throwIfAborted()
      // Every session value this hop minted is masked before any leaf becomes agent-visible.
      const setCookie = headerOf(res.headers ?? {}, 'set-cookie')
      const writes =
        setCookie === undefined
          ? []
          : parseSetCookieHeaderEntries({ 'set-cookie': [setCookie] }, at)
      for (const { action, entry } of writes) {
        if (action === 'delete' || entry.cookie.value === '') {
          jar.cookies.delete(entry.key)
          continue
        }
        for (const c of step.captures) if (c.kind === 'set_cookie') satisfied.add(c)
        jar.cookies.set(entry.key, entry)
        fact.wrote.push(entry)
        captured(`[redacted:handshake:cookie:${entry.cookie.name}]`, entry.cookie.value)
        if (!cookieReaches(entry, target)) continue
        if (at.origin === port.targetOrigin) fact.minted.push(entry.cookie.value)
        else fact.domainMinted.push(entry.cookie.value)
      }
      for (const capture of step.captures) {
        if (capture.kind === 'set_cookie') continue
        const leaf = jsonLeaf(res.body, capture.path)
        if (leaf === null) continue
        satisfied.add(capture)
        captured(`[redacted:handshake:${capture.kind}]`, leaf)
        if (capture.kind === 'json_leaf') {
          const carrier = capture.carrier
          const value = carrier.kind === 'bearer' ? `Bearer ${leaf}` : leaf
          session.capturedSecrets.add(value)
          jar.targetHeaders.set(carrier.kind === 'bearer' ? 'authorization' : carrier.name, value)
          fact.minted.push(value)
        } else {
          if (!port.allowedOrigins.has(at.origin) || at.origin === port.targetOrigin) {
            return fail('id_token_unattested', res.status, hops) // only the IdP's own response attests identity
          }
          const claims = readIdToken(leaf, at.origin)
          if (claims === 'unsigned') return fail('id_token_unattested', res.status, hops)
          fact.idTokens.push(claims)
        }
      }
      hops.push(visible(at.href, res))
      if (!isRedirect(res.status)) break
      const location = headerOf(res.headers ?? {}, 'location')
      if (location === undefined || !URL.canParse(location, at.href)) break
      const next = new URL(location, at.href)
      if (!inScope(next)) return fail('redirect_left_scope', res.status, hops)
      if (visited.has(next.href)) return fail('redirect_loop', res.status, hops)
      visited.add(next.href)
      fact.redirectsToTarget = next.origin === port.targetOrigin
      req = { method: 'GET', url: next.href }
      at = next
    }
    if (step.captures.some(c => !satisfied.has(c))) {
      return fail('capture_missing', hops.at(-1)?.status ?? null, hops)
    }
  }
  return settleExternalFlow(session, jarKey, jar, hops)
}

/**
 * The flow's captured credential headers ride every later target hop (host custody; the script never sees them). Its
 * cookies are never set here: the broker's session jar of the flow's jar key carries them (one cookie custody).
 */
function withTargetHeaders(
  req: RoundlessHttpRequest,
  origin: string,
  targetOrigin: string,
  jar: FlowJar,
): RoundlessHttpRequest {
  if (origin !== targetOrigin || jar.targetHeaders.size === 0) return req
  const headers: Record<string, string> = Object.assign(Object.create(null), req.headers)
  for (const [name, value] of jar.targetHeaders) headers[name] = value
  return { ...req, headers }
}

/** RFC-6265 reach of a jar entry to `url` (its host on any port or covering `Domain`, `Secure` honored). */
function cookieReaches(entry: JarCookieEntry, url: URL): boolean {
  return jarredCookieAdmits(entry, url) && jarCookieRidesToOrigin(entry.cookie, url)
}

/**
 * The jar entries the broker's own eligibility predicate (`selectEligibleJarCookies`: host / `Domain`, expiry,
 * `Secure`, `Path`) sends on a hop to `url`. Read as cross-site, a `SameSite` cookie never counts as present; read as
 * same-site, a `Strict` cookie that may answer the hop is seen too. Callers pick the view that fails closed.
 */
function ridingCookies(
  jar: FlowJar,
  url: URL,
  method: string,
  isCrossSiteHop: boolean,
): ReadonlyMap<string, JarCookieEntry> {
  return selectEligibleJarCookies({
    cookies: jar.cookies.values(),
    url,
    isCrossSiteHop,
    activeMethod: method,
  })
}

/**
 * Whether the cookies on the session read `read` are the ones the sign-in at hop `t` left, so the id_token names the
 * session that drove the callback. A name the IdP wrote must ride with the IdP's latest entry up to the sign-in: a
 * same-named cookie at a narrower `Path` shadows it and may name another subject. On the target's own host, where the
 * read's own cookie writes are bound too, every riding cookie must also come from the sign-in hop or its callback chain.
 */
function ridesSignInSession(
  facts: readonly HopFact[],
  t: number,
  signIn: HopFact,
  read: HopFact,
  sameHost: boolean,
): boolean {
  const latest = new Map<string, JarCookieEntry>()
  for (const f of facts.slice(0, t + 1))
    if (f.origin === signIn.origin) for (const e of f.wrote) latest.set(e.cookie.name, e)
  if (read.rode.some(e => (latest.get(e.cookie.name) ?? e) !== e)) return false
  if (!sameHost) return true
  const chain = new Set(facts.slice(t).flatMap(f => (f.step === signIn.step ? f.wrote : [])))
  return read.rode.every(e => chain.has(e)) && read.rode.some(e => signIn.wrote.includes(e))
}

/**
 * The flow's ONE IdP-signed id_token, when it is host-bound to EVERY target credential the flow ends with; else null
 * (tenant-unattributed). Two universal binding shapes, both host-observed wire order:
 *  - same response: the IdP hop that returned the id_token itself minted the credential(s) (token endpoint);
 *  - redirect sign-in: the flow's ONE IdP -> target redirect, whose redirect chain minted the credential(s), with the
 *    id_token read as the very next hop on that IdP origin by a bare session read riding the sign-in's own cookies
 *    (`ridesSignInSession`), so it names the IdP session that drove the callback.
 * An IdP on the target's own host (another port) also binds the cookies its id_token hop and sign-in hop set; a sibling
 * host's `Domain` cookie on those hops stays unbound.
 * A second id_token, a second IdP -> target sign-in, an intervening IdP hop (re-authorization), script bytes on the
 * session read, or any credential minted outside the binding leaves the flow unattributed.
 */
function attestedIdToken(
  facts: readonly HopFact[],
  targetOrigin: string,
  values: readonly string[],
): IdTokenClaims | null {
  const tokens = facts.flatMap((f, i) => f.idTokens.map(claims => ({ claims, at: i })))
  const only = tokens.length === 1 ? tokens[0] : undefined
  if (only === undefined) return null
  const read = facts[only.at]
  if (read === undefined) return null
  // Cookies ignore the port: a same-host IdP's own cookies ride the target, so they name the attested IdP session.
  const sameHost = new URL(read.origin).hostname === new URL(targetOrigin).hostname
  const bound = new Set([...read.minted, ...(sameHost ? read.domainMinted : [])])
  const signIns = facts.flatMap((f, i) =>
    f.redirectsToTarget && f.origin !== targetOrigin ? [i] : [],
  )
  const t = signIns.length === 1 ? (signIns[0] ?? -1) : -1
  const signIn = facts[t]
  if (
    signIn !== undefined &&
    signIn.origin === read.origin &&
    read.bareSessionRead &&
    facts.findIndex((f, i) => i > t && f.origin === signIn.origin) === only.at &&
    ridesSignInSession(facts, t, signIn, read, sameHost)
  ) {
    if (sameHost) for (const v of signIn.domainMinted) bound.add(v)
    for (const f of facts.slice(t + 1))
      if (f.step === signIn.step) for (const v of [...f.minted, ...f.domainMinted]) bound.add(v)
  }
  return values.length > 0 && values.every(v => bound.has(v)) ? only.claims : null
}

function settleExternalFlow(
  session: AuthHandshakeSession,
  jarKey: string,
  jar: FlowJar,
  hops: readonly VisibleHop[],
): AuthHandshakeResult {
  const { port } = session
  // Every credential the target receives: each jar entry RFC-6265 reaching it (whoever set it) + carried headers.
  const target = new URL(port.targetOrigin)
  const values = [
    ...[...jar.cookies.values()].flatMap(c => (cookieReaches(c, target) ? [c.cookie.value] : [])),
    ...jar.targetHeaders.values(),
  ]
  if (values.length === 0) return fail('no_session_established', hops.at(-1)?.status ?? null, hops)
  const declared = port.declaredPersonas()
  const tenants = new Set(declared.map(p => p.tenant).filter((t): t is string => t !== null))
  let principal: string | null = null
  const idToken = attestedIdToken(jar.facts, port.targetOrigin, values)
  if (idToken !== null && !idToken.emailVerified && tenants.size >= 2) {
    // Namespaced by IdP-signed `sub` only (never an email claim); it may never alias a declared tenant.
    principal = `external:${idToken.issuerOrigin}#${idToken.sub}`
    if (tenants.has(principal) || tenants.has(idToken.sub)) {
      return fail('principal_alias_rejected', null, hops)
    }
  }
  session.flowHeaders.set(jarKey, new Map(jar.targetHeaders))
  return Object.freeze({
    ok: true,
    mode: 'external_flow',
    jarKey,
    principal,
    credentialFingerprint: fingerprintOf(session, values),
    hops: Object.freeze([...hops]),
  })
}
