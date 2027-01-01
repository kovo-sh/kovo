/**
 * Persona session-death attribution (split from `persona-auth-custody.ts`): which `2xx` exchanges may prove a shared
 * persona's session alive, and which exchange's response killed it.
 *
 * - Credential dependence: a response whose `Cache-Control` declares it storable by shared caches (`public`,
 *   `immutable`, `s-maxage`; RFC 9111 §5.2.2 / RFC 8246) — and that neither forbids sharing (`private`, `no-store`)
 *   nor varies on the credential (`Vary: Cookie | Authorization | *`) — is by protocol declaration the same response
 *   for every principal. Its `2xx` therefore proves nothing about the persona's session (a static bundle or public page
 *   answers `2xx` logged out too): it never becomes a liveness template, a death-corroboration witness, or the success
 *   that clears a suspect.
 * - Response-side kill: an exchange of ANY method (logout-style `GET` included) whose non-expired `< 400` response
 *   `Set-Cookie` clears (`Max-Age<=0`, past `Expires`, empty value) or rewrites one of the persona's carried session
 *   cookies is the persona's cookie-kill suspect until a credential-dependent success sent after it; a confirmed death
 *   blames it first. A response that leaves the carried cookies untouched is never blamed.
 * - Wire custody: "carried" is the value the exchange SENT (its `Cookie` request header, jar rotations included), never
 *   the persona's static carrier secret — a cookie carrier's rotations live only in the broker session jar, so the
 *   static value goes stale after the first one. A rewrite the hop's session jar adopts is custody following a
 *   rotation (rolling / re-sealed sessions), never a kill; only a rewrite custody will NOT carry (no jar) replaces the
 *   session under the persona. Evidence refused for a cookie effect is counted (`sessionCookieRefused`).
 * - Shared-route quarantine: a confirmed death (or a re-auth that silently healed one) blamed on a cookie kill
 *   quarantines its origin-qualified `(method, template)` for EVERY shared persona of the run (the route kills any
 *   shared session, whatever its spelling: e.g. a non-English logout `/abmelden`) and emits
 *   `broker.session_route_quarantined`. Wire evidence is the only session-destructive judge: no path vocabulary.
 * - Header-credential death (bearer / API-key / Basic: no cookie to watch): a death CONFIRMED on the persona's
 *   credential-dependent known-`2xx` liveness template (never a one-off `401` on another route) blames the newest `2xx`
 *   mutation of its tenancy scope (any persona of its operator-declared `tenantRef`, else the persona itself) sent
 *   after its last credential-dependent success, quarantines that `(method, template)` for every shared persona of the
 *   run and emits `broker.persona_credential_died` (a cascade delete revoking sibling tokens, no path vocabulary).
 */
import type { ResolvedPersona } from '../custody/vault-types.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { setCookieLines } from '../../core/http/html-wire-codec.ts'
import { cookieCodec } from '../auth/auth-credential-codec.ts'
import { cookieSlotReaches } from '../../core/http/cookie-scope.ts'
import { personaCredentialCarrier } from './persona-credential-carrier.ts'
import type { CustodyHost, LivenessTemplate } from './persona-custody-host.ts'

/** Storage event of a cookie-kill route quarantined for every shared persona of the run. */
const SESSION_ROUTE_QUARANTINED_EVENT = 'broker.session_route_quarantined'
/** Storage event of a header-carried credential death blamed on a same-tenant `2xx` mutation (route quarantined). */
const PERSONA_CREDENTIAL_DIED_EVENT = 'broker.persona_credential_died'

/** Whether a `2xx` response is credential-dependent evidence (not declared shareable across principals). */
export function credentialDependentResponse(headers: HeaderBag): boolean {
  const header = (name: string) =>
    Object.entries(headers ?? {}).find(([k]) => k.toLowerCase() === name)?.[1] ?? ''
  const directives = header('cache-control')
    .split(',')
    .map(d => d.trim().toLowerCase().split('=')[0]?.trim() ?? '')
  const varies = header('vary')
    .split(',')
    .map(v => v.trim().toLowerCase())
  if (varies.some(v => v === '*' || v === 'cookie' || v === 'authorization')) return true
  if (directives.some(d => d === 'private' || d === 'no-store')) return true
  return !directives.some(d => d === 'public' || d === 'immutable' || d === 's-maxage')
}

/** The session cookies one exchange carried on the wire and whether a session jar adopts its `Set-Cookie`. */
export interface WireSessionCookies {
  /** `name -> value` of the exchange's `Cookie` request header (the jar's live values merged with the vault's). */
  readonly sent: ReadonlyMap<string, string>
  /** A session jar captures this hop's `Set-Cookie`, so custody carries a rotated value forward. */
  readonly jarAdopts: boolean
}

/**
 * The persona's carried session cookies (`name -> value`): names from a cookie carrier's header or a bundle's cookie
 * frames, values as SENT on the wire (the carrier's static value only when the hop did not send that cookie).
 */
function carriedSessionCookies(
  persona: ResolvedPersona | undefined,
  wire: WireSessionCookies,
): Map<string, string> {
  const carrier = personaCredentialCarrier(persona)
  const out = new Map<string, string>()
  const carry = (name: string, value: string) => out.set(name, wire.sent.get(name) ?? value)
  if (carrier?.kind === 'cookie')
    for (const pair of carrier.current.split(';')) {
      const eq = pair.indexOf('=')
      if (eq > 0) carry(pair.slice(0, eq).trim(), pair.slice(eq + 1).trim())
    }
  if (carrier?.kind === 'bundle')
    for (const c of persona?.session?.bundle?.cookies ?? []) carry(c.name, c.value)
  return out
}

/** `Set-Cookie` lines of a normalized header record (multiple lines are `, `-joined; `Expires` dates keep theirs). */
function setCookieLinesOf(headers: HeaderBag): string[] {
  const raw = Object.entries(headers ?? {}).find(([k]) => k.toLowerCase() === 'set-cookie')?.[1]
  return raw ? setCookieLines(raw) : []
}

export type SessionCookieEffect = 'cleared' | 'rewritten'

/**
 * How a response's `Set-Cookie` changed the session cookies the exchange carried (`null` = untouched, or a rotation
 * the hop's session jar adopts: custody follows it).
 */
export function sessionCookieEffect(
  persona: ResolvedPersona | undefined,
  requestUrl: URL,
  headers: HeaderBag,
  wire: WireSessionCookies,
): SessionCookieEffect | null {
  const lines = setCookieLinesOf(headers)
  if (lines.length === 0) return null
  const carried = carriedSessionCookies(persona, wire)
  let effect: SessionCookieEffect | null = null
  for (const line of lines) {
    const parsed = cookieCodec.parseSetCookie(line, requestUrl)
    const sent = parsed ? carried.get(parsed.name) : undefined
    if (!parsed || sent === undefined) continue
    // A clear / rewrite touches only its own `(domain, path)` slot: one that does not reach this request (`Path=/admin`
    // on a `/app` hop) cannot be the cookie the hop carried. An omitted `Path` defaults to the request's own directory.
    if (
      parsed.path !== undefined &&
      !cookieSlotReaches({ domain: parsed.domain, path: parsed.path }, requestUrl)
    )
      continue
    if (parsed.expired || parsed.value === '') return 'cleared'
    if (parsed.value !== sent && !wire.jarAdopts) effect = 'rewritten'
  }
  return effect
}

/** The wire facts of one persona exchange that decide its response's {@link SessionCookieEffect}. */
export type SessionCookieExchange = Pick<
  AttributedExchange,
  'persona' | 'origin' | 'pathAndQuery' | 'wireCookies'
>

/**
 * How this exchange's OWN response changed the session cookies it carried (the cookie-kill suspect of
 * {@link PersonaDeathAttribution.observe}). Never a keeper-refresh suppressor: a server that expired the session on its
 * side clears the carried cookie in the same signed-out answer (`persona-custody-host.ts` `exchangeSessionEnd`).
 */
export function exchangeSessionCookieEffect(
  x: SessionCookieExchange,
  headers: HeaderBag,
): SessionCookieEffect | null {
  return sessionCookieEffect(
    x.persona,
    new URL(`${x.origin}${x.pathAndQuery}`),
    headers,
    x.wireCookies,
  )
}

/** A persona exchange that may have bricked a session (blamed on a later confirmed death). */
export interface SuspectMutation {
  readonly personaKey: string
  readonly handle: string
  readonly method: string
  readonly template: string
  /** `host.now()` when the suspect's response was observed. */
  readonly at: number
}

/** The persona's newest exchange whose response cleared / rewrote its session cookie (blamed on confirmed death). */
export interface CookieKillSuspect extends SuspectMutation {
  readonly effect: SessionCookieEffect
  /** The killing exchange's request path + query (judged against the session-destructive vocabulary). */
  readonly pathAndQuery: string
}

/** The newest `2xx` mutation of one tenancy scope (blamed on a header-carried credential's confirmed death). */
export interface CredentialKillSuspect extends SuspectMutation {
  readonly origin: string
  readonly pathAndQuery: string
}

interface AttributedExchange {
  readonly runKey: string
  readonly personaKey: string
  readonly handle: string
  readonly persona: ResolvedPersona | undefined
  readonly origin: string
  readonly pathAndQuery: string
  readonly template: string
  readonly method: string
  readonly mutating: boolean
  readonly status: number
  readonly startedAt: number
  readonly wireCookies: WireSessionCookies
}

/**
 * Tenancy scope of an exchange's persona: its operator-declared `tenantRef` (every persona of the tenant shares it),
 * else the persona alone (an undeclared tenant never pools blame across personas).
 */
function tenancyScope(x: Pick<AttributedExchange, 'runKey' | 'personaKey' | 'persona'>): string {
  const tenant = (x.persona?.tenantRef ?? '').trim().toLowerCase()
  return tenant ? `${x.runKey}\0tenant\0${tenant}` : `${x.personaKey}\0self`
}

/** Run-scoped death-attribution ledger (keys carry the `runKey\0` prefix; released by `disposeRun`). */
export class PersonaDeathAttribution {
  private readonly cookieKills = new Map<string, CookieKillSuspect>()
  /** Persona key -> `2xx` GETs refused as liveness evidence (declared shareable across principals). */
  private readonly shareableRefused = new Map<string, number>()
  /** Persona key -> `2xx` exchanges refused as liveness evidence because their response cleared / rewrote the session. */
  private readonly sessionCookieRefused = new Map<string, number>()
  /** Run key -> death corroborations that found no credential-dependent witness. */
  private readonly witnessMissing = new Map<string, number>()
  /** `runKey\0METHOD\0template` cookie-kill routes quarantined for every shared persona of the run. */
  private readonly sharedRouteKills = new Set<string>()
  /** Tenancy scope ({@link tenancyScope}, `runKey\0` prefix) -> its newest `2xx` mutation (header-credential blame). */
  private readonly credentialKills = new Map<string, CredentialKillSuspect>()

  /**
   * One non-expired persona exchange: records a cookie-kill suspect (any method) and returns whether its `2xx` is
   * credential-dependent liveness evidence. Such a success sent after the suspect clears it (the session survived); a
   * response that itself changed the session cookies is never evidence (nor a probe-replayable witness).
   */
  observe(x: AttributedExchange, headers: HeaderBag, host: CustodyHost): boolean {
    const pk = x.personaKey
    const ok = x.status >= 200 && x.status < 300
    const effect = x.status < 400 ? exchangeSessionCookieEffect(x, headers) : null
    const shareable = ok && !credentialDependentResponse(headers)
    if (shareable && x.method.toUpperCase() === 'GET')
      this.shareableRefused.set(pk, (this.shareableRefused.get(pk) ?? 0) + 1)
    const evidence = ok && !shareable && effect === null
    if (ok && x.mutating)
      this.credentialKills.set(tenancyScope(x), {
        ...{
          personaKey: pk,
          handle: x.handle,
          method: x.method.toUpperCase(),
          template: x.template,
        },
        ...{ at: host.now(), origin: x.origin, pathAndQuery: x.pathAndQuery },
      })
    const prior = this.cookieKills.get(pk)
    if (evidence && prior && x.startedAt > prior.at) this.cookieKills.delete(pk)
    if (effect === null) return evidence
    if (ok && !shareable)
      this.sessionCookieRefused.set(pk, (this.sessionCookieRefused.get(pk) ?? 0) + 1)
    const method = x.method.toUpperCase()
    this.cookieKills.set(pk, {
      ...{ personaKey: pk, handle: x.handle, method, template: x.template },
      ...{ effect, at: host.now(), pathAndQuery: x.pathAndQuery },
    })
    return false
  }

  /** Take the persona's cookie-kill suspect observed after its last credential-dependent success (if any). */
  takeCookieKill(personaKey: string, lastOkSentAt: number): CookieKillSuspect | null {
    const suspect = this.cookieKills.get(personaKey)
    if (!suspect) return null
    this.cookieKills.delete(personaKey)
    return suspect.at >= lastOkSentAt ? suspect : null
  }

  /**
   * The newest `2xx` mutation of a header-carried persona's tenancy scope sent after its last credential-dependent
   * success and answered after its login began at `loginAt` (`null` for a cookie / bundle session, whose death the
   * cookie-kill suspect explains).
   */
  takeCredentialKill(
    x: Pick<AttributedExchange, 'runKey' | 'personaKey' | 'persona'>,
    lastOkSentAt: number,
    loginAt: number,
  ): CredentialKillSuspect | null {
    if (personaCredentialCarrier(x.persona)?.kind !== 'header') return null
    const scope = tenancyScope(x)
    const suspect = this.credentialKills.get(scope)
    if (!suspect || suspect.at < lastOkSentAt || suspect.at <= loginAt) return null
    this.credentialKills.delete(scope)
    return suspect
  }

  /**
   * A header-carried persona's death confirmed on its known-`2xx` liveness template, blamed on `killer`: quarantine the
   * killer's `(method, template)` for every shared persona of the run, reported as {@link PERSONA_CREDENTIAL_DIED_EVENT}.
   */
  credentialDied(
    runKey: string,
    dead: { readonly handle: string; readonly livenessTemplate: string },
    killer: CredentialKillSuspect,
    host: CustodyHost,
  ): void {
    const key = `${runKey}\0${killer.method}\0${killer.template}`
    if (this.sharedRouteKills.has(key)) return
    this.sharedRouteKills.add(key)
    host.event(
      PERSONA_CREDENTIAL_DIED_EVENT,
      `Persona "${dead.handle}" credential died on its known-2xx ${dead.livenessTemplate} after same-tenant ` +
        `${killer.method} ${killer.template}; quarantined for every shared persona of the run.`,
      {
        ...{
          persona: dead.handle,
          livenessTemplate: dead.livenessTemplate,
          blamedPersona: killer.handle,
        },
        ...{ method: killer.method, template: killer.template, origin: killer.origin },
        pathname: killer.pathAndQuery.split('?')[0] ?? killer.pathAndQuery,
      },
    )
  }

  /**
   * A confirmed (or re-auth-healed) death blamed on `killer`: quarantine its `(method, template)` for every shared
   * persona of the run (the route ends any shared session, not only the dead one's), reported as
   * {@link SESSION_ROUTE_QUARANTINED_EVENT}.
   */
  quarantineSharedRoute(
    runKey: string,
    deadHandle: string,
    killer: CookieKillSuspect,
    host: Pick<CustodyHost, 'event'>,
  ): void {
    const key = `${runKey}\0${killer.method}\0${killer.template}`
    if (this.sharedRouteKills.has(key)) return
    this.sharedRouteKills.add(key)
    host.event(
      SESSION_ROUTE_QUARANTINED_EVENT,
      `${killer.method} ${killer.template} ${killer.effect} persona "${deadHandle}"'s session cookie; ` +
        'quarantined for every shared persona of the run.',
      {
        ...{ persona: deadHandle, blamedPersona: killer.handle, method: killer.method },
        ...{ template: killer.template, effect: killer.effect },
        pathname: killer.pathAndQuery.split('?')[0] ?? killer.pathAndQuery,
      },
    )
  }

  /** Denial for a shared persona replaying a route whose cookie kill bricked a shared session of the run. */
  sharedRouteDenial(runKey: string, method: string, template: string): string | null {
    const m = method.toUpperCase()
    if (!this.sharedRouteKills.has(`${runKey}\0${m}\0${template}`)) return null
    return `Quarantined: ${m} ${template} killed a shared persona session earlier in the run (every shared persona).`
  }

  /** Telemetry counter: a death corroboration ran with zero qualifying credential-dependent witnesses. */
  noteWitnessMissing(
    x: Pick<AttributedExchange, 'runKey' | 'personaKey' | 'handle'>,
    liveness: LivenessTemplate,
    host: CustodyHost,
  ): void {
    const count = (this.witnessMissing.get(x.runKey) ?? 0) + 1
    this.witnessMissing.set(x.runKey, count)
    host.event(
      'broker.persona_auth.death_witness_missing',
      `Persona "${x.handle}" death on ${liveness.template} has no credential-dependent corroboration witness.`,
      {
        persona: x.handle,
        template: liveness.template,
        witnessMissing: count,
        shareableRefused: this.shareableRefused.get(x.personaKey) ?? 0,
        sessionCookieRefused: this.sessionCookieRefused.get(x.personaKey) ?? 0,
      },
    )
  }

  disposeRun(runKey: string): void {
    this.witnessMissing.delete(runKey)
    const prefix = `${runKey}\0`
    for (const key of [...this.sharedRouteKills])
      if (key.startsWith(prefix)) this.sharedRouteKills.delete(key)
    const stores = [
      this.cookieKills,
      this.shareableRefused,
      this.sessionCookieRefused,
      this.credentialKills,
    ]
    for (const store of stores)
      for (const key of [...store.keys()]) if (key.startsWith(prefix)) store.delete(key)
  }
}
