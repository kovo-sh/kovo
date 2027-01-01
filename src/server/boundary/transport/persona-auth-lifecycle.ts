/**
 * Keeps the login of every account of the broker's runs (`login-machine.ts`) and says on the run's health feed what becomes
 * of it: one `degraded` when a login is found dead, one `healed` when it works again or a new one replaces it. A death that
 * followed a write naming the account's own attested principal (another persona's role or credential change) is reported
 * with the exchange that caused it.
 */
import { unwrapOrThrow } from '../../core/fx/result.ts'
import { keep } from '../../interlock/memory.ts'
import {
  EndedBy,
  Login,
  type LoginFacts,
  loginIn,
  loginMachine,
  On,
  type Suspect,
  suspectOf,
} from './login-machine.ts'
import { personaLoginKey } from './broker-session-generations.ts'
import type { CustodyHost } from './persona-custody-host.ts'
import type { CustodySuspect, WireSessionCookies } from './persona-death-attribution.ts'
import { type PersonaHealVia, personaAuthHealthFeed } from './persona-auth-health.ts'
import type { PersonaCredentialCarrier } from './persona-credential-carrier.ts'
import type { PersonaSelfPrincipalLedger } from './persona-self-principal.ts'
import { personaSessionKeeperKey } from '../../broker-session-isolation.ts'

/** A confirmed death attributed to a mutation naming the dead persona's own attested principal. */
export interface PersonaDeathCause {
  readonly exchangeSeq: number
  readonly blamedPersona: string
  readonly method: string
  readonly template: string
}

/** Board-visible degrade reason: the recovery reason plus the attributed principal mutation (stale privileges). */
export function attributedDegradeReason(reason: string, cause: PersonaDeathCause | null): string {
  if (cause === null) return reason
  return (
    `${reason}; caused_by=exchange#${cause.exchangeSeq} ${cause.method} ${cause.template} ` +
    `(persona ${cause.blamedPersona}); declared_privileges=stale`
  )
}

/**
 * Wire credential-carrier signature of one exchange: the persona's carrier kind, plus whether a non-cookie carrier
 * also SENT cookies (a jar session can authenticate an HTML route while the header credential is revoked). Death
 * corroboration only trusts a witness whose `2xx` rode the same signature as the exchange that failed.
 */
export function wireCarrierSignature(
  carrier: PersonaCredentialCarrier | null,
  wire: WireSessionCookies,
): string {
  const kind = carrier?.kind ?? 'none'
  return kind !== 'cookie' && wire.sent.size > 0 ? `${kind}+cookies` : kind
}

type PersonaRef = { readonly runKey: string; readonly personaKey: string; readonly handle: string }
type EventHost = Pick<CustodyHost, 'event'>

/** A new login, and when it began: on the clock, and by the broker's own counter. */
export interface LoginStart {
  readonly began: number
  readonly at: number
}

/** The logins of every run, by `personaLoginKey` (keys carry the `runKey\0` prefix). */
export class PersonaAuthLifecycle {
  readonly #logins = keep(loginMachine, {
    born: Login.SigningIn(),
    together: () => {},
    tools: {},
    crashed: (_, error) => {
      throw error // no state of a login has work
    },
  })
  /** `runKey\0handle` accounts that answered a credential-dependent `2xx` in this run (any session). */
  private readonly authenticated = new Set<string>()

  state(personaKey: string): Login {
    return this.#logins.read(personaKey)
  }

  login(personaKey: string): LoginFacts {
    return loginIn(this.state(personaKey))
  }

  send(personaKey: string, event: On): void {
    unwrapOrThrow(this.#logins.send(personaKey, event), no => new Error(no))
  }

  /** When the login in use on an origin began: an account has one shared login for all of them, an isolated one is for one. */
  beganAt({ personaKey, origin }: { readonly personaKey: string; readonly origin: string }) {
    return Math.max(
      this.login(personaKey).began,
      this.login(personaLoginKey(personaKey, origin)).began,
    )
  }

  /** The app refused the shared login itself, and nothing renewed it. One that only an isolated login ended may live. */
  isSharedLoginDead({ personaKey }: { readonly personaKey: string }): boolean {
    const login = this.state(personaKey)
    return login.kind === 'Ended' && login.by === EndedBy.shared_session
  }

  /** A death was blamed on `suspect`: the login of its account forgets it. */
  blamed(suspect: Suspect): void {
    this.send(suspect.personaKey, On.Blamed({ suspect }))
  }

  noteAuthenticated(x: { readonly runKey: string; readonly handle: string }): void {
    this.authenticated.add(`${x.runKey}\0${x.handle}`)
  }

  previouslyAuthenticated(x: { readonly runKey: string; readonly handle: string }): boolean {
    return this.authenticated.has(`${x.runKey}\0${x.handle}`)
  }

  /** The login was found dead (published once: one that was dead already only has its fence raised again). */
  degrade(
    x: PersonaRef,
    d: { readonly source: EndedBy; readonly reason: string },
    cause: PersonaDeathCause | null,
    evidence: Record<string, unknown>,
    host: CustodyHost,
  ): void {
    const before = this.state(x.personaKey)
    this.send(x.personaKey, On.Died({ by: d.source, at: host.now() }))
    if (before.kind === 'Ended') return
    const { generation } = loginIn(before)
    const reason = attributedDegradeReason(d.reason, cause)
    const causingExchangeSeq = cause?.exchangeSeq ?? null
    host.event(
      'broker.persona_auth.degraded',
      `Persona "${x.handle}" session confirmed dead and unrecoverable.`,
      { persona: x.handle, generation, reason, causingExchangeSeq },
    )
    // Raw host fact (no gate): the persona's known-2xx liveness route now rejects its credential and nothing healed it.
    host.event('broker.persona_dead', `Persona "${x.handle}" is dead after prior 2xx.`, {
      ...{ persona: x.handle, generation, ...evidence, recovery: reason, causingExchangeSeq },
    })
    personaAuthHealthFeed.publish(x.runKey, {
      kind: 'degraded',
      persona: x.handle,
      generation,
      reason,
    })
  }

  /** The event may bring a dead login back, or replace it: published once. Returns the generation from now on. */
  heal(x: PersonaRef, via: PersonaHealVia, event: On, host: EventHost): number {
    const before = this.state(x.personaKey)
    this.send(x.personaKey, event)
    const now = this.state(x.personaKey)
    const { generation } = loginIn(now)
    if (before.kind === 'Ended' && now.kind !== 'Ended') {
      host.event('broker.persona_auth.healed', `Persona "${x.handle}" session healed (${via}).`, {
        ...{ persona: x.handle, generation, via },
      })
      personaAuthHealthFeed.publish(x.runKey, {
        kind: 'healed',
        persona: x.handle,
        generation,
        via,
      })
    }
    return generation
  }

  /**
   * An accepted write (any mutator: an admin's role / credential change of a configured persona, or an opted-in own-account
   * mutation) is a suspect of every account whose own differentially attested principal id it named.
   */
  suspectOfPrincipals(
    runKey: string,
    write: CustodySuspect,
    ledger: Pick<PersonaSelfPrincipalLedger, 'ownPrincipalMutationDenial'>,
  ): void {
    for (const key of this.#logins.known()) {
      const [run, handle = '', lane] = key.split('\0')
      if (run !== runKey || lane !== 'shared') continue
      if (ledger.ownPrincipalMutationDenial(runKey, handle, write.method, write.pathname) !== null)
        this.send(key, On.Suspected({ suspect: { ...write, by: 'principal' } }))
    }
  }

  /** The persona's confirmed death after a mutation of its own principal (sent after its last success): the cause. */
  takeCause(x: PersonaRef, host: EventHost): PersonaDeathCause | null {
    const login = this.login(x.personaKey)
    const suspect = suspectOf(login, 'principal')
    if (suspect === undefined) return null
    this.send(x.personaKey, On.Blamed({ suspect }))
    const { exchangeSeq, method, template } = suspect
    const cause = { exchangeSeq, blamedPersona: suspect.handle, method, template }
    host.event(
      'broker.persona_auth.declared_privileges_stale',
      `Persona "${x.handle}" died after ${method} ${template} (exchange #${exchangeSeq}) named its own principal.`,
      { persona: x.handle, ...cause, generation: login.generation },
    )
    return cause
  }

  disposeRun(runKey: string): void {
    const prefix = `${runKey}\0`
    for (const key of this.#logins.known()) if (key.startsWith(prefix)) this.send(key, On.RunOver())
    for (const key of [...this.authenticated])
      if (key.startsWith(prefix)) this.authenticated.delete(key)
  }
}
