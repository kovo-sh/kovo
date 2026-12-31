/**
 * What a refusal says about the shared session it rode (split from `persona-auth-custody.ts`). An address may refuse
 * whoever asks: an image service that fetches without the user's cookies, a gateway page that wants another key. The page
 * the account's sign-in is checked on is its known-good read from the first request of a run on, so it is asked once with
 * the session in use: when it serves the account, the refusal is the address's own and nothing is renewed.
 *
 * An address found to refuse a living session is not asked about again while the session is the same, unless it served that
 * session since, or the persona was served anything since the page last named it. A refusal sent before the page last served
 * the account needs no question of its own.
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

/** What is known of one session (one custody generation) of a persona. */
interface SessionProof {
  readonly generation: number
  /** `host.now()` before the question the check page last served the account on. */
  askedAt: number
  /** The addresses that refused this session while it lived. */
  readonly refusing: Set<string>
}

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
  /** Shared persona key -> what is known of its session. */
  private readonly proofs = new Map<string, SessionProof>()
  private readonly gate: Pick<PersonaLivenessGate, 'probe'>
  private readonly windows: Pick<
    PersonaSessionWindows,
    'tick' | 'hasUnverifiedServe' | 'unverifiedServes' | 'noteAsked' | 'noteCheckDead'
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
    const address = addressOf(x)
    if (address === addressOf({ method: 'GET', ...read })) return false
    if (!ridesWhatThePageProves(x, read.origin)) return false
    const session = x.persona?.session
    if (session && isSessionExpired(session, host.now())) return false
    const proof = this.proofOf(x.personaKey, generation)
    const isKnown =
      proof.refusing.has(address) && !this.windows.hasUnverifiedServe(x.personaKey, x.origin)
    if (isKnown || x.startedAt < proof.askedAt) return true
    const askedAt = host.now()
    const serves = this.windows.unverifiedServes(x.personaKey, x.origin)
    const sentAt = this.windows.tick()
    const verdict = await this.gate.probe(x, read, null, host)
    if ((verdict === 'dead' || verdict === 'as_signed_out') && !x.declared)
      this.windows.noteCheckDead(x, sentAt)
    if (verdict !== 'alive') return false
    // A page that names nobody leaves them unverified: the app was asked all the same.
    if (serves !== null) this.windows.noteAsked(x.personaKey, x.origin, serves.span)
    proof.askedAt = askedAt
    proof.refusing.add(address)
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

  /** The address served the session: its next refusal is news. */
  noteServed(x: CustodyExchange): void {
    this.proofs.get(x.personaKey)?.refusing.delete(addressOf(x))
  }

  private proofOf(personaKey: string, generation: number): SessionProof {
    const known = this.proofs.get(personaKey)
    if (known?.generation === generation) return known
    const proof = { generation, askedAt: Number.NEGATIVE_INFINITY, refusing: new Set<string>() }
    this.proofs.set(personaKey, proof)
    return proof
  }

  disposeRun(runKey: string): void {
    const prefix = `${runKey}\0`
    for (const key of [...this.proofs.keys()]) if (key.startsWith(prefix)) this.proofs.delete(key)
  }
}
