/**
 * The proof realm's standard `setTimeout` / `clearTimeout` (`layer: verify`): `await new Promise(r => setTimeout(r, 200))`
 * behaves as in any browser or Node program.
 *
 *   - The realm shim keeps the handler, its arguments and the numeric id inside the realm: no argument is copied, and a
 *     throwing (or rejecting) handler surfaces as a floating rejection of the round's own realm.
 *   - The host arms the timer on the round's runtime clock. A fired handler enters the realm only through the round's
 *     watchdog-bounded call, in the async context that armed it, so a request it sends is attributed like any other.
 *   - Each timer belongs to the phase that armed it (`signalNow`: the script's round signal, or a running `afterEach`
 *     cleanup's own). That signal's abort disposes it at once; a halted phase arms nothing (its call parks, as every
 *     halted `kovo.*` call does). No duration is capped here: the round's one deadline ends every wait.
 */
import { type Context, Script } from 'node:vm'
import type { HostRuntime, HostTimer } from '../../core/fx/host-runtime.ts'
import { runOnHostQueue } from './prove-realm-microtasks.ts'

/** The host half of the realm's timers (both calls cross the realm membrane). */
export interface ProveTimerPort {
  /** Arm `fire` after `ms`; the timer's positive id. */
  readonly arm: (fire: () => unknown, ms: number) => number
  /** Release timer `id`; an unknown or already fired id is ignored. */
  readonly clear: (id: number) => void
}

export interface RoundTimers extends ProveTimerPort {
  /** Release every pending timer (a script run ended while its round goes on: one pass of a race replay). */
  readonly clearAll: () => void
}

interface ArmedTimer {
  readonly signal: AbortSignal
  /** `null` until the host queue armed it. */
  host: HostTimer | null
}

export function createRoundTimers(deps: {
  readonly runtime: Pick<HostRuntime, 'schedule'>
  /** The signal of the phase calling now (`effectiveRoundSignal`). */
  readonly signalNow: () => AbortSignal
  /** Enter the realm with a fired handler (`VmRejectionScope.call`: never rejects). */
  readonly enter: (fire: () => unknown) => Promise<unknown>
}): RoundTimers {
  const armed = new Map<number, ArmedTimer>()
  const watched = new WeakSet<AbortSignal>()
  let lastId = 0
  const releaseWhere = (dead: (t: ArmedTimer) => boolean): void => {
    for (const [id, timer] of armed) {
      if (!dead(timer)) continue
      armed.delete(id)
      timer.host?.dispose()
    }
  }
  /** One abort listener per phase signal, however many timers the phase arms. */
  const watch = (signal: AbortSignal): void => {
    if (watched.has(signal)) return
    watched.add(signal)
    signal.addEventListener('abort', () => releaseWhere(t => t.signal === signal), { once: true })
  }
  return {
    arm: (fire, ms) => {
      const id = ++lastId
      const timer: ArmedTimer = { signal: deps.signalNow(), host: null }
      if (timer.signal.aborted) return id
      armed.set(id, timer)
      // Entered from realm code under the V8 watchdog: Node's timer lists are touched only from the host queue.
      runOnHostQueue(() => {
        if (armed.get(id) !== timer) return
        if (timer.signal.aborted) return void armed.delete(id)
        watch(timer.signal)
        const onFire = (): void => {
          armed.delete(id)
          void deps.enter(fire)
        }
        timer.host = deps.runtime.schedule(ms, onFire, 'ref')
      })
      return id
    },
    clear: id => {
      const timer = armed.get(id)
      if (timer === undefined) return
      armed.delete(id)
      runOnHostQueue(() => timer.host?.dispose())
    },
    clearAll: () => releaseWhere(() => true),
  }
}

/**
 * Realm-side shim, compiled before any script runs (intrinsics captured). The delay is the Web IDL `long` every browser
 * reads (`NaN` / negative: 0).
 */
const REALM_TIMERS = new Script(
  `'use strict';
(arm, clear) => {
  const [apply, max, realm] = [Reflect.apply, Math.max, globalThis]
  return {
    setTimeout(handler, timeout, ...args) {
      if (typeof handler !== 'function') throw new TypeError('setTimeout: the handler must be a function')
      return arm(() => { void (async () => { apply(handler, realm, args) })() }, max(0, timeout | 0))
    },
    clearTimeout(id) { clear(id | 0) },
  }
}`,
  { filename: 'kovo-realm-timers.js' },
)

type RealmTimersFactory = (arm: unknown, clear: unknown) => Record<string, unknown>

/** The realm's `setTimeout` / `clearTimeout` over `port`; `toRealm` is the sandbox value membrane. */
export function installProveTimerRealm(
  realm: Context,
  membrane: { readonly toRealm: (v: unknown) => unknown },
  port: ProveTimerPort,
): Record<string, unknown> {
  const factory = REALM_TIMERS.runInContext(realm) as RealmTimersFactory
  return factory(membrane.toRealm(port.arm), membrane.toRealm(port.clear))
}
