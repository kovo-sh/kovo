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
 */
import type { ResolvedPersona } from '../custody/vault-types.ts'
import { parseSetCookie } from '../auth/persona-cookie-jar.ts'
import { personaCredentialCarrier } from './persona-credential-carrier.ts'
import type { CustodyHost, LivenessTemplate } from './persona-custody-host.ts'

/** Whether a `2xx` response is credential-dependent evidence (not declared shareable across principals). */
export function credentialDependentResponse(headers: Record<string, string>): boolean {
  const header = (name: string) =>
    Object.entries(headers).find(([k]) => k.toLowerCase() === name)?.[1] ?? ''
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

/** The persona's carried session cookies (`name -> value`): a cookie carrier's header or a bundle's cookie frames. */
function carriedSessionCookies(persona: ResolvedPersona | undefined): Map<string, string> {
  const carrier = personaCredentialCarrier(persona)
  const out = new Map<string, string>()
  if (carrier?.kind === 'cookie')
    for (const pair of carrier.current.split(';')) {
      const eq = pair.indexOf('=')
      if (eq > 0) out.set(pair.slice(0, eq).trim(), pair.slice(eq + 1).trim())
    }
  if (carrier?.kind === 'bundle')
    for (const c of persona?.session?.bundle?.cookies ?? []) out.set(c.name, c.value)
  return out
}

/** `Set-Cookie` lines of a normalized header record (multiple lines are `, `-joined; `Expires` dates keep theirs). */
function setCookieLines(headers: Record<string, string>): string[] {
  const raw = Object.entries(headers).find(([k]) => k.toLowerCase() === 'set-cookie')?.[1]
  return raw ? raw.split(/,\s*(?=[^;,=\s]+=)/) : []
}

export type SessionCookieEffect = 'cleared' | 'rewritten'

/** How a response's `Set-Cookie` changed the persona's carried session cookies (`null` = untouched). */
export function sessionCookieEffect(
  persona: ResolvedPersona | undefined,
  requestUrl: URL,
  headers: Record<string, string>,
): SessionCookieEffect | null {
  const lines = setCookieLines(headers)
  if (lines.length === 0) return null
  const carried = carriedSessionCookies(persona)
  let effect: SessionCookieEffect | null = null
  for (const line of lines) {
    const parsed = parseSetCookie(line, requestUrl)
    const current = parsed ? carried.get(parsed.name) : undefined
    if (!parsed || current === undefined) continue
    if (parsed.expired || parsed.value === '') return 'cleared'
    if (parsed.value !== current) effect = 'rewritten'
  }
  return effect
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
  readonly status: number
  readonly startedAt: number
}

/** Run-scoped death-attribution ledger (keys carry the `runKey\0` prefix; released by `disposeRun`). */
export class PersonaDeathAttribution {
  private readonly cookieKills = new Map<string, CookieKillSuspect>()
  /** Persona key -> `2xx` GETs refused as liveness evidence (declared shareable across principals). */
  private readonly shareableRefused = new Map<string, number>()
  /** Run key -> death corroborations that found no credential-dependent witness. */
  private readonly witnessMissing = new Map<string, number>()

  /**
   * One non-expired persona exchange: records a cookie-kill suspect (any method) and returns whether its `2xx` is
   * credential-dependent liveness evidence. Such a success sent after the suspect clears it (the session survived); a
   * response that itself changed the session cookies is never evidence (nor a probe-replayable witness).
   */
  observe(x: AttributedExchange, headers: Record<string, string>, host: CustodyHost): boolean {
    const pk = x.personaKey
    const ok = x.status >= 200 && x.status < 300
    const effect =
      x.status < 400
        ? sessionCookieEffect(x.persona, new URL(`${x.origin}${x.pathAndQuery}`), headers)
        : null
    const shareable = ok && !credentialDependentResponse(headers)
    if (shareable && x.method.toUpperCase() === 'GET')
      this.shareableRefused.set(pk, (this.shareableRefused.get(pk) ?? 0) + 1)
    const evidence = ok && !shareable && effect === null
    const prior = this.cookieKills.get(pk)
    if (evidence && prior && x.startedAt > prior.at) this.cookieKills.delete(pk)
    if (effect === null) return evidence
    const method = x.method.toUpperCase()
    this.cookieKills.set(pk, {
      ...{ personaKey: pk, handle: x.handle, method, template: x.template },
      ...{ effect, at: host.now() },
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
      },
    )
  }

  disposeRun(runKey: string): void {
    this.witnessMissing.delete(runKey)
    const prefix = `${runKey}\0`
    for (const store of [this.cookieKills, this.shareableRefused])
      for (const key of [...store.keys()]) if (key.startsWith(prefix)) store.delete(key)
  }
}
