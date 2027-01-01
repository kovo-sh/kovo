/**
 * Persona auth lifecycle (split from `persona-auth-custody.ts`): ONE discriminated-union state per shared persona
 * session and ONE pure transition function replace the custody's scattered degraded / generation / heal-time maps and
 * the fence's armed-at map.
 *
 * - `authenticated` / `degraded` both carry the persona's health `generation`; EVERY degraded -> authenticated heal
 *   (shared credential heals and isolated re-login heals alike) advances it, so a later degrade can never republish
 *   a stale `(persona, generation)` pair on the run-keyed health feed.
 * - `credentialAt` is the `host.now()` of the latest CREDENTIAL change (the stale-generation clock): an isolated heal
 *   proves the account without changing the shared credential, so it never moves it.
 * - The pre-wire fence lives on the `degraded` variant (`fencedAt`), so an armed fence on an authenticated persona is
 *   unrepresentable; `alerted` makes the ONE `[auth_degraded]` publish per degrade structural.
 * - A degrade the custody attributed to a mutation naming the persona's own attested principal (another persona's
 *   role / credential change) carries that exchange's custody sequence number for the board note.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { CustodyHost } from './persona-custody-host.ts'
import type { SuspectMutation, WireSessionCookies } from './persona-death-attribution.ts'
import { type PersonaHealVia, personaAuthHealthFeed } from './persona-auth-health.ts'
import type { PersonaCredentialCarrier } from './persona-credential-carrier.ts'
import type { PersonaSelfPrincipalLedger } from './persona-self-principal.ts'
import { personaSessionKeeperKey } from '../../broker-session-isolation.ts'

/** What minted a degrade: the shared session's confirmed death, or a failed isolated re-login of the account. */
export type PersonaDegradeSource = 'shared_session' | 'isolated_relogin'

export type PersonaAuthState =
  | {
      readonly kind: 'authenticated'
      readonly generation: number
      readonly credentialAt: number | null
    }
  | {
      readonly kind: 'degraded'
      readonly generation: number
      readonly credentialAt: number | null
      readonly source: PersonaDegradeSource
      readonly reason: string
      /** The ONE `broker.persona_auth.degraded` of this degrade was published. */
      readonly alerted: boolean
      /** Custody sequence number of the principal mutation the death is attributed to (`null` = unattributed). */
      readonly causingExchangeSeq: number | null
      /** `host.now()` the pre-wire fence was (re-)armed; `null` = lifted (an isolated re-login proved the account). */
      readonly fencedAt: number | null
    }

export type PersonaAuthTransition =
  | {
      readonly kind: 'degrade'
      readonly source: PersonaDegradeSource
      readonly reason: string
      readonly causingExchangeSeq: number | null
      readonly at: number
    }
  | { readonly kind: 'alerted' }
  | { readonly kind: 'rearm_fence'; readonly at: number }
  | { readonly kind: 'lift_fence' }
  /** The shared credential changed (refresh / re-mint / escrow) or its liveness template answered `2xx`. */
  | {
      readonly kind: 'credential_healed'
      readonly at: number
      readonly poolGeneration: number | null
    }
  /** The account authenticated on an isolated session: heals only a degrade an isolated re-login minted. */
  | { readonly kind: 'isolated_healed' }

export const INITIAL_PERSONA_AUTH_STATE: PersonaAuthState = {
  kind: 'authenticated',
  generation: 0,
  credentialAt: null,
}

/** Pure persona auth transition: every heal of a degraded persona strictly advances its generation. */
export function transitionPersonaAuth(
  state: PersonaAuthState,
  t: PersonaAuthTransition,
): PersonaAuthState {
  switch (t.kind) {
    case 'degrade':
      if (state.kind === 'degraded') return { ...state, fencedAt: t.at }
      return {
        ...{ kind: 'degraded', generation: state.generation, credentialAt: state.credentialAt },
        ...{ source: t.source, reason: t.reason, alerted: false },
        ...{ causingExchangeSeq: t.causingExchangeSeq, fencedAt: t.at },
      }
    case 'alerted':
      return state.kind === 'degraded' ? { ...state, alerted: true } : state
    case 'rearm_fence':
      return state.kind === 'degraded' ? { ...state, fencedAt: t.at } : state
    case 'lift_fence':
      return state.kind === 'degraded' ? { ...state, fencedAt: null } : state
    case 'credential_healed':
      return {
        kind: 'authenticated',
        generation: Math.max(state.generation + 1, t.poolGeneration ?? 0),
        credentialAt: t.at,
      }
    case 'isolated_healed':
      if (state.kind !== 'degraded' || state.source !== 'isolated_relogin') return state
      return {
        kind: 'authenticated',
        generation: state.generation + 1,
        credentialAt: state.credentialAt,
      }
    default:
      return assertNever(t, 'PersonaAuthTransition')
  }
}

/** A custody suspect mutation with its request path and custody exchange sequence number (death attribution). */
export interface CustodySuspect extends SuspectMutation {
  readonly pathname: string
  readonly exchangeSeq: number
}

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

/** Run-scoped store + effect interpreter of the persona auth state machine (keys carry the `runKey\0` prefix). */
export class PersonaAuthLifecycle {
  private readonly states = new Map<string, PersonaAuthState>()
  /** `runKey\0handle` accounts that answered a credential-dependent `2xx` in this run (any session). */
  private readonly authenticated = new Set<string>()

  state(personaKey: string): PersonaAuthState {
    return this.states.get(personaKey) ?? INITIAL_PERSONA_AUTH_STATE
  }

  generation(personaKey: string): number {
    return this.state(personaKey).generation
  }

  /**
   * The liveness page itself refused the shared session, so the same page serving it again shows it alive. No page
   * refused the session of an account that only an isolated login degraded: serving it shows nothing.
   */
  isFoundDead(personaKey: string): boolean {
    const state = this.state(personaKey)
    return state.kind === 'degraded' && state.source === 'shared_session'
  }

  noteAuthenticated(x: { readonly runKey: string; readonly handle: string }): void {
    this.authenticated.add(`${x.runKey}\0${x.handle}`)
  }

  previouslyAuthenticated(x: { readonly runKey: string; readonly handle: string }): boolean {
    return this.authenticated.has(`${x.runKey}\0${x.handle}`)
  }

  /** Degrade (ONE health publish per degrade; an already degraded persona only re-arms its fence). */
  degrade(
    x: PersonaRef,
    d: { readonly source: PersonaDegradeSource; readonly reason: string },
    cause: PersonaDeathCause | null,
    evidence: Record<string, unknown>,
    host: CustodyHost,
  ): void {
    const reason = attributedDegradeReason(d.reason, cause)
    const causingExchangeSeq = cause?.exchangeSeq ?? null
    const next = this.apply(x.personaKey, {
      ...{ kind: 'degrade', source: d.source, reason, causingExchangeSeq, at: host.now() },
    })
    if (next.kind !== 'degraded' || next.alerted) return
    this.apply(x.personaKey, { kind: 'alerted' })
    const { generation } = next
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

  /** Apply a heal transition; a degraded -> authenticated flip publishes ONE `healed`. Returns the generation. */
  heal(
    x: PersonaRef,
    via: PersonaHealVia,
    t: Extract<PersonaAuthTransition, { kind: 'credential_healed' | 'isolated_healed' }>,
    host: Pick<CustodyHost, 'event'>,
  ): number {
    const prev = this.state(x.personaKey)
    const next = this.apply(x.personaKey, t)
    if (prev.kind === 'degraded' && next.kind === 'authenticated') {
      const { generation } = next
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
    return next.generation
  }

  /** Fence transitions of a degraded persona (no-ops on an authenticated one). */
  fence(
    personaKey: string,
    t: Extract<PersonaAuthTransition, { kind: 'rearm_fence' | 'lift_fence' }>,
  ) {
    this.apply(personaKey, t)
  }

  private apply(personaKey: string, t: PersonaAuthTransition): PersonaAuthState {
    const next = transitionPersonaAuth(this.state(personaKey), t)
    this.states.set(personaKey, next)
    return next
  }

  disposeRun(runKey: string): void {
    const prefix = `${runKey}\0`
    for (const key of [...this.states.keys()]) if (key.startsWith(prefix)) this.states.delete(key)
    for (const key of [...this.authenticated])
      if (key.startsWith(prefix)) this.authenticated.delete(key)
  }
}

/**
 * Accepted mutations naming an observed shared persona's own differentially attested principal id (any mutator: an
 * admin's role / credential change of a configured persona, or an opted-in own-account mutation). A confirmed death
 * after one is attributed to that exchange and flags the persona's declared privileges stale.
 */
export class PersonaPrincipalTargets {
  /** Shared persona key -> newest accepted mutation naming its own principal. */
  private readonly targets = new Map<string, CustodySuspect>()
  /** `runKey\0handle` of every shared persona the run observed (target candidates, bounded by its personas). */
  private readonly accounts = new Set<string>()
  private seq = 0

  /** Custody exchange sequence number of the next accepted mutation. */
  nextSeq(): number {
    return ++this.seq
  }

  noteObserved(x: { readonly runKey: string; readonly handle: string }): void {
    this.accounts.add(`${x.runKey}\0${x.handle}`)
  }

  noteMutation(runKey: string, suspect: CustodySuspect, ledger: PersonaSelfPrincipalLedger): void {
    const prefix = `${runKey}\0`
    for (const account of this.accounts) {
      if (!account.startsWith(prefix)) continue
      const handle = account.slice(prefix.length)
      const { method, pathname } = suspect
      if (ledger.ownPrincipalMutationDenial(runKey, handle, method, pathname) !== null)
        this.targets.set(personaSessionKeeperKey(runKey, handle, null), suspect)
    }
  }

  /** The persona's confirmed death after a mutation of its own principal (sent after its last success): the cause. */
  take(
    x: PersonaRef,
    lastOkSentAt: number,
    generation: number,
    host: CustodyHost,
  ): PersonaDeathCause | null {
    const target = this.targets.get(x.personaKey)
    this.targets.delete(x.personaKey)
    if (!target || target.at < lastOkSentAt) return null
    const { exchangeSeq, method, template } = target
    const cause = { exchangeSeq, blamedPersona: target.handle, method, template }
    host.event(
      'broker.persona_auth.declared_privileges_stale',
      `Persona "${x.handle}" died after ${method} ${template} (exchange #${exchangeSeq}) named its own principal.`,
      { persona: x.handle, ...cause, generation },
    )
    return cause
  }

  disposeRun(runKey: string): void {
    const prefix = `${runKey}\0`
    for (const key of [...this.targets.keys()]) if (key.startsWith(prefix)) this.targets.delete(key)
    for (const key of [...this.accounts]) if (key.startsWith(prefix)) this.accounts.delete(key)
  }
}
