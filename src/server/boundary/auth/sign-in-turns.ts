/**
 * Form sign-ins at one registered sign-in provider take turns: one at a time in the whole server, first come, first served.
 * A provider counts sign-ins per internet address, and all accounts of all runs come from the same one. When it asks for a
 * wait, that is for everyone: its next turn starts only after it. No limit of a provider is written down here: its own
 * answer says when it was too much.
 *
 * A provider is known by its origins (`PersonaSignIn.idpOrigins`). An account without one takes no turn. One with several
 * waits for everybody before it at any of them, so two accounts never wait for each other.
 */
import { brandAcrossModuleCopies } from '../../core/js/module-copy-brand.ts'
import { untilSettledOrDetached } from '../../core/async/ref-counted-flight.ts'
import { liveHostRuntime, type HostRuntime } from '../../core/fx/host-runtime.ts'
import type { GlobalKillSwitch } from '../../kill-switch.ts'
import { PersonaAuthError, PersonaRateLimitedError } from './persona-auth-types.ts'

/** Node fires a timer with a longer delay at once. */
const NODE_TIMER_MAX_DELAY_MS = 2 ** 31 - 1

/** The time an account had for its sign-in passed before its turn came: nobody asked the provider or the app about it. */
export class SignInTurnTimeoutError extends PersonaAuthError {
  static {
    brandAcrossModuleCopies(this, 'SignInTurnTimeoutError')
  }

  constructor(providers: readonly string[], askedToWait: boolean) {
    super(
      'AUTH_FAILED',
      'The sign-in could not start in time: other accounts were signing in at the provider ' +
        `(${providers.join(', ')}), where Kovo signs in one account after the other` +
        `${askedToWait ? ', and the provider had asked Kovo to wait' : ''}.`,
    )
  }
}

/** Whose sign-in it is, and what takes it out of the line. */
export interface SignInTurnRequest {
  /** The origins of the account's sign-in providers; none: it signs in at once. */
  readonly providers: readonly string[]
  readonly signal: AbortSignal | undefined
  readonly killSwitch: Pick<GlobalKillSwitch, 'bindSignal'>
  readonly tenantId: string | null
}

/** Tells the line what a sign-in ended with, also when its caller never sees that error. */
export type SignInEndedWith = (error: unknown) => void

interface Place {
  readonly providers: readonly string[]
  readonly over: Promise<void>
}

export class SignInTurns {
  readonly #runtime: HostRuntime
  /** Everyone who signs in or waits, in the order they came. */
  readonly #line = new Set<Place>()
  /** When a provider that asked for a wait takes a sign-in again (monotonic); dropped when the next one starts. */
  readonly #opensAt = new Map<string, number>()

  constructor(runtime: HostRuntime) {
    this.#runtime = runtime
  }

  /** Runs `signIn` when its turn comes. The turn ends when `signIn` settles, or when whoever waits for it leaves. */
  async take<T>(
    request: SignInTurnRequest,
    signIn: (endedWith: SignInEndedWith) => Promise<T>,
  ): Promise<T> {
    const { providers } = request
    const endedWith: SignInEndedWith = error => this.#keepWait(providers, error)
    if (providers.length === 0) return await signIn(endedWith)
    const before = [...this.#line].filter(place =>
      place.providers.some(origin => providers.includes(origin)),
    )
    const { promise: over, resolve: giveBack } = Promise.withResolvers<void>()
    const place: Place = { providers, over }
    this.#line.add(place)
    try {
      await this.#comesUp(request, before)
      return await signIn(endedWith)
    } catch (error) {
      endedWith(error)
      throw error
    } finally {
      this.#line.delete(place)
      giveBack()
    }
  }

  async #comesUp(
    { providers, signal, killSwitch, tenantId }: SignInTurnRequest,
    before: readonly Place[],
  ): Promise<void> {
    const bound = killSwitch.bindSignal(signal ?? new AbortController().signal, tenantId)
    let askedToWait = false
    try {
      bound.signal.throwIfAborted()
      await untilSettledOrDetached(
        Promise.all(before.map(place => place.over)),
        bound.signal,
        () => undefined,
        ({ reason }) => reason,
      )
      for (;;) {
        const leftMs = this.#waitLeftMs(providers)
        if (leftMs <= 0) break
        askedToWait = true
        await this.#runtime.sleep(Math.min(leftMs, NODE_TIMER_MAX_DELAY_MS), bound.signal)
      }
      bound.signal.throwIfAborted()
      for (const origin of providers) this.#opensAt.delete(origin)
    } catch (error) {
      const { reason } = bound.signal
      if (reason instanceof DOMException && reason.name === 'TimeoutError')
        throw new SignInTurnTimeoutError(providers, askedToWait)
      throw error
    } finally {
      bound.release()
    }
  }

  #waitLeftMs(providers: readonly string[]): number {
    const opensAt = providers.map(origin => this.#opensAt.get(origin) ?? 0)
    return Math.max(...opensAt) - this.#runtime.monotonicNow()
  }

  /** Keeps the wait a throttled sign-in was asked for. Without a named one nothing is made up. */
  #keepWait(providers: readonly string[], error: unknown): void {
    if (!(error instanceof PersonaRateLimitedError) || error.retryAfterSec === null) return
    const opensAt = this.#runtime.monotonicNow() + error.retryAfterSec * 1_000
    for (const origin of providers)
      this.#opensAt.set(origin, Math.max(opensAt, this.#opensAt.get(origin) ?? 0))
  }
}

const SERVER_TURNS = Symbol.for('kovo.signInTurns')

/** The one line of this server process, which holds this module twice (`module-copy-brand.ts`). */
export function serverSignInTurns(): SignInTurns {
  const g = globalThis as Record<symbol, SignInTurns | undefined>
  return (g[SERVER_TURNS] ??= new SignInTurns(liveHostRuntime))
}
