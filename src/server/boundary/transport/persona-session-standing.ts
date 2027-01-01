/**
 * What a refusal says about the shared session it rode (split from `persona-auth-custody.ts`). An address may refuse
 * whoever asks: an image service that fetches without the user's cookies, a gateway page that wants another key. The page
 * the account's sign-in is checked on is its known-good read from the first request of a run on, so it is asked once with
 * the session in use: when it serves the account, the refusal is the address's own and nothing is renewed.
 *
 * Nothing is remembered between two refusals: a session may end at any time, and one that lived a moment ago may be over by
 * the next refusal of the same address. Refusals of one burst share the question of their recovery flight.
 *
 * The page vouches only for the credential it was asked with. A session may hold several (a cookie beside a bearer token,
 * a cookie per origin), and one of them can be over while another still opens the page: {@link ridesWhatThePageProves}.
 */
import { requireCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { personaCheckPageOf } from '../custody/persona-verify-path.ts'
import { buildPersonaHeader, isSessionExpired } from '../custody/vault.ts'
import { routeCircuitKey, routeTemplateForPath } from './broker-route-scope.ts'
import type { CustodyExchange } from './persona-auth-custody-types.ts'
import type { CustodyHost, LivenessTemplate } from './persona-custody-host.ts'
import type { PersonaLivenessGate } from './persona-liveness-gate.ts'
import type { PersonaSessionWindows } from './persona-session-window.ts'

type AskedAddress = Pick<CustodyExchange, 'method' | 'origin' | 'pathAndQuery'>

/** Exact, query included: another object of the same route may answer otherwise. */
const addressOf = (x: AskedAddress): string =>
  `${x.method.toUpperCase()} ${x.origin}${x.pathAndQuery}`

/** The account's check page as a liveness read; `null`: it names none. */
export function checkReadOf({
  persona,
}: Pick<CustodyExchange, 'persona'>): LivenessTemplate | null {
  const page = personaCheckPageOf(persona)
  if (page === null) return null
  const origin = requireCanonicalOrigin(page.origin)
  const template = routeCircuitKey(origin, routeTemplateForPath(page.pathname))
  return { origin, pathAndQuery: `${page.pathname}${page.search}`, template }
}

/**
 * Whether `x` rode one credential, the one a check page of `checkOrigin` is asked with. Another origin has a cookie jar of its
 * own; and of two credentials in one request nobody can tell which one the page looked at, so a token beside any cookie
 * proves nothing. All cookies of a request count as one credential.
 */
export function ridesWhatThePageProves(x: CustodyExchange, checkOrigin: string): boolean {
  const { persona } = x
  if (persona === undefined || x.origin !== checkOrigin) return false
  const routing = new Set(Object.keys(persona.routingHeaders ?? {}).map(n => n.toLowerCase()))
  const [carrier, ...others] = Object.keys(
    buildPersonaHeader(persona, requireCanonicalOrigin(checkOrigin)) ?? {},
  )
    .map(name => name.toLowerCase())
    .filter(name => !routing.has(name))
  if (carrier === undefined || others.length > 0) return false
  return carrier === 'cookie' || x.wireCookies.sent.size === 0
}

export class PersonaSessionStanding {
  private readonly gate: Pick<PersonaLivenessGate, 'probe'>
  private readonly windows: Pick<
    PersonaSessionWindows,
    'tick' | 'noteCheckDead' | 'noteVerifiedAlive' | 'wasVerifiedAliveAfter'
  >

  constructor(
    gate: Pick<PersonaLivenessGate, 'probe'>,
    windows: PersonaSessionStanding['windows'],
  ) {
    this.gate = gate
    this.windows = windows
  }

  /**
   * Whether the session `x` rode still lives, so that the refusal is the address's own. `false` proves no death: the
   * account names no check page, `x` asked for that very page or rode a credential the page does not prove, the token's end
   * has passed, or the page did not serve it.
   */
  async lives(x: CustodyExchange, generation: number, host: CustodyHost): Promise<boolean> {
    const read = checkReadOf(x)
    if (read === null) return false
    if (addressOf(x) === addressOf({ method: 'GET', ...read })) return false
    if (!ridesWhatThePageProves(x, read.origin)) return false
    const session = x.persona?.session
    if (session && isSessionExpired(session, host.now())) return false
    if (!(await this.asksAlive(x, read, host))) return false
    host.event(
      'broker.persona_auth.refusal_of_address',
      `${x.template.split('\0')[1]} refuses the living session of "${x.handle}"; nothing is renewed.`,
      {
        persona: x.handle,
        generation,
        template: x.template,
        status: x.status,
        check: read.template,
      },
    )
    return true
  }

  /** Ask `read` once, now, as the session `x` rode, and record what the answer proves of it. */
  async asksAlive(x: CustodyExchange, read: LivenessTemplate, host: CustodyHost): Promise<boolean> {
    const before = this.windows.tick()
    const sentAt = this.windows.tick()
    const verdict = await this.gate.probe(x, read, null, host)
    if (x.declared) return verdict === 'alive'
    const isRefused = verdict === 'dead' || verdict === 'as_signed_out'
    // Of two credentials nobody can tell which one the page refused.
    if (isRefused && ridesWhatThePageProves(x, read.origin)) this.windows.noteCheckDead(x, sentAt)
    if (verdict !== 'alive') return false
    this.windows.noteVerifiedAlive(x, sentAt)
    // The page may have served a visitor: its own answer has ended the session by then.
    return this.windows.wasVerifiedAliveAfter(x, before)
  }
}
