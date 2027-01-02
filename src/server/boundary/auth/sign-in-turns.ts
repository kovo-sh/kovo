/**
 * Form sign-ins at one registered sign-in provider take turns: one at a time in the whole server, first come, first served.
 * A provider counts sign-ins per internet address, and all accounts of all runs come from the same one. When it asks for a
 * wait, that is for everyone: its next turn starts only after it. No limit of a provider is written down here: its own
 * answer says when it was too much.
 *
 * A provider is known by its origins (`PersonaSignIn.idpOrigins`). An account without one takes no turn. One with several
 * waits for everybody before it at any of them, so two accounts never wait for each other.
 *
 * The sign-ins that rounds make for themselves take turns by account, provider or not ({@link SignInTurns.takeUntilLetIn}):
 * apps count sign-ins too, and rounds that start together would use up the limit of one another.
 */
import { untilSettledOrDetached } from '../../core/async/ref-counted-flight.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { err, isErr, ok, type Result } from '../../core/fx/result.ts'
import { liveHostRuntime, type HostRuntime } from '../../core/fx/host-runtime.ts'
import type { GlobalKillSwitch } from '../../kill-switch.ts'
import { throttleBackoffMs } from '../../target-load-policy.ts'
import type { NoTurn, SignInFailure, Throttled } from './sign-in-failure.ts'

/** Node fires a timer with a longer delay at once. */
const NODE_TIMER_MAX_DELAY_MS = 2 ** 31 - 1

/** Nobody asked the provider or the app about an account whose turn never came. */
const noTurn = (providers: readonly string[], askedToWait: boolean): NoTurn => ({
  kind: 'no_turn',
  message:
    'The sign-in could not start in time: other accounts were signing in at the provider ' +
    `(${providers.join(', ')}), where Kovo signs in one account after the other` +
    `${askedToWait ? ', and the provider had asked Kovo to wait' : ''}.`,
})

/** The sign-in as the app or the provider throttled it; null for one that ended in any other way. */
function throttledOf(failure: SignInFailure): Throttled | null {
  switch (failure.kind) {
    case 'rate_limited':
      return failure
    case 'unreachable':
    case 'no_turn':
    case 'credentials_refused':
    case 'blocked':
    case 'origin_refused':
    case 'headers_unproven':
    case 'not_completed':
    case 'session_ended':
    case 'session_undecided':
    case 'session_unchecked':
    case 'renewal_held':
      return null
    default:
      return assertNever(failure)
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

/** A sign-in that a round makes for itself. */
export interface RoundSignInRequest extends Omit<SignInTurnRequest, 'providers'> {
  /** The account at its app: its sign-ins go one after the other. */
  readonly account: string
  /** The app: a wait it asks for holds for all its accounts. */
  readonly app: string
}

/** Tells the line what a sign-in ended with, also when its caller never sees that failure. */
export type SignInEndedWith = (failure: SignInFailure) => void

interface Place {
  /** What it takes its turn at. */
  readonly at: readonly string[]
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
  async take<T, F extends SignInFailure>(
    request: SignInTurnRequest,
    signIn: (endedWith: SignInEndedWith) => Promise<Result<T, F>>,
  ): Promise<Result<T, F | NoTurn>> {
    const { providers } = request
    const endedWith: SignInEndedWith = failure => this.#keepWait(providers, failure)
    if (providers.length === 0) return await signIn(endedWith)
    return await this.#inLine(providers, async before => {
      const late = await this.#comesUp(request, before)
      if (late !== null) return err(late)
      const ended = await signIn(endedWith)
      if (isErr(ended)) endedWith(ended.error)
      return ended
    })
  }

  /**
   * Runs `signIn` when its account's turn comes, and again in the same turn as often as the app throttles it, each time after
   * the wait the app named. Where it names none, after the one Kovo keeps for any throttled address. Only `signal` ends it.
   */
  async takeUntilLetIn<T, F extends SignInFailure>(
    request: RoundSignInRequest,
    signIn: () => Promise<Result<T, F>>,
  ): Promise<Result<T, F | NoTurn>> {
    const { account, app } = request
    const turn: SignInTurnRequest = { ...request, providers: [app] }
    return await this.#inLine([account], async before => {
      let late = await this.#comesUp(turn, before)
      for (let tries = 1; late === null; tries += 1) {
        const ended = await signIn()
        const throttled = isErr(ended) ? throttledOf(ended.error) : null
        if (throttled === null) return ended
        // A named wait of nothing is none: the app has just refused.
        const namedMs = (throttled.retryAfterSec ?? 0) * 1_000
        this.#opensAfter([app], namedMs || throttleBackoffMs(tries))
        late = await this.#comesUp(turn, [])
      }
      return err(late)
    })
  }

  /** Runs `turn` with a place behind everybody who is at one of `at` now, and gives the place back. */
  async #inLine<T>(
    at: readonly string[],
    turn: (before: readonly Place[]) => Promise<T>,
  ): Promise<T> {
    const before = [...this.#line].filter(place => place.at.some(key => at.includes(key)))
    const { promise: over, resolve: giveBack } = Promise.withResolvers<void>()
    const place: Place = { at, over }
    this.#line.add(place)
    try {
      return await turn(before)
    } finally {
      this.#line.delete(place)
      giveBack()
    }
  }

  /** Waits for the turn; the failure when its time ended first. */
  async #comesUp(
    { providers, signal, killSwitch, tenantId }: SignInTurnRequest,
    before: readonly Place[],
  ): Promise<NoTurn | null> {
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
      return null
    } catch (error) {
      const { reason } = bound.signal
      if (reason instanceof DOMException && reason.name === 'TimeoutError')
        return noTurn(providers, askedToWait)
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
  #keepWait(providers: readonly string[], failure: SignInFailure): void {
    const namedSec = throttledOf(failure)?.retryAfterSec ?? null
    if (namedSec !== null) this.#opensAfter(providers, namedSec * 1_000)
  }

  #opensAfter(providers: readonly string[], waitMs: number): void {
    const opensAt = this.#runtime.monotonicNow() + waitMs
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
