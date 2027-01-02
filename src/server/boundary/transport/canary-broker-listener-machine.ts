/**
 * What one listener of the canary broker can be, and what follows. Every listener has its own state, kept by
 * {@link CanaryListeners}; its server is opened and closed by that state only. A stop waits for a bind that is under way and
 * closes what it opened, so nothing is bound after it.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { isErr, ok, type Result, tryResultAsync, unwrapOrThrow } from '../../core/fx/result.ts'
import {
  registerCanaryRelayBinding,
  unregisterCanaryRelayBinding,
} from '../../core/ports/canary-relay-binding.ts'
import {
  type AnyOf,
  cause,
  events,
  failures,
  ignore,
  jobOf,
  live,
  liveMachine,
  nothing,
  states,
} from '../../interlock/machine.ts'
import { keep } from '../../interlock/memory.ts'
import { closeCanaryListener } from './canary-broker-listener-bind.ts'
import type {
  BoundCallbackListener,
  BoundDnsListener,
  BoundInternalListener,
  BoundRelayListener,
  CanaryListener,
} from './canary-broker-listener-bind.ts'
import type { InternalSentinelUnavailableReason } from './canary-broker-types.ts'

export const BindFailure = failures('boundary.transport.canary-broker-listener.BindFailure', {
  NotBound: { error: cause },
  /** A co-bind beside a public base on an address that is not private: reported, never thrown. */
  Refused: { refusal: live<Refusal>('reason') },
})
type BindFailure = AnyOf<typeof BindFailure>
interface Refusal {
  readonly reason: InternalSentinelUnavailableReason
}

/** How a listener is opened. It leaves nothing open when it fails. */
export interface ListenerBind {
  readonly at: { readonly kind: 'port' } | { readonly kind: 'relay'; readonly socketPath: string }
  readonly open: (stop: AbortSignal) => Promise<Result<CanaryListener, BindFailure>>
}
type Open =
  | { readonly kind: 'none' }
  | { readonly kind: 'listener'; readonly listener: CanaryListener }
type Then = { readonly kind: 'rest' } | { readonly kind: 'bind'; readonly bind: ListenerBind }
const rest: Then = { kind: 'rest' }

const Listener = states('boundary.transport.canary-broker-listener.Listener', {
  Unbound: {},
  Binding: { bind: live<ListenerBind>('open') },
  Bound: { listener: live<CanaryListener>('address') },
  Closing: { open: live<Open>('kind'), then: live<Then>('kind') },
  Failed: { failure: live<BindFailure>('kind') },
  /** The last co-bind was refused. It stays known until an internal listener is bound. */
  Refused: { refusal: live<Refusal>('reason') },
})
type Listener = AnyOf<typeof Listener>
type In<K extends Listener['kind']> = Extract<Listener, { kind: K }>

const On = events('boundary.transport.canary-broker-listener.On', {
  Bind: { bind: live<ListenerBind>('open') },
  /** The listener is open. Its own bind says so. */
  Up: { listener: live<CanaryListener>('address') },
  Close: {},
  Forget: {},
})
const No = { NotBinding: 'The listener is not being bound.' } as const
type No = (typeof No)[keyof typeof No]
interface Tools {
  readonly up: (part: string, listener: CanaryListener) => void
}

const failed = (_: Listener, failure: BindFailure): Listener =>
  failure.kind === 'Refused'
    ? Listener.Refused({ refusal: failure.refusal })
    : Listener.Failed({ failure })
const crashed = (_: Listener, error: unknown): Listener =>
  Listener.Failed({ failure: BindFailure.NotBound({ error }) })
const binding = jobOf<In<'Binding'>, Listener, Tools>()({
  run: async (part, { bind }, tools, stop) => {
    const opened = await bind.open(stop)
    if (isErr(opened)) return opened
    if (stop.aborted) await closeCanaryListener(opened.value)
    else tools.up(part, opened.value)
    return ok(undefined)
  },
  done: s => crashed(s, new Error('The bind ended, and no listener is up')),
  failed,
  crashed,
})
const closing = jobOf<In<'Closing'>, Listener, Tools>()({
  run: async (_, { open }) => {
    if (open.kind === 'listener') await closeCanaryListener(open.listener)
    return ok(undefined)
  },
  done: ({ then }) =>
    then.kind === 'rest' ? Listener.Unbound() : Listener.Binding({ bind: then.bind }),
  failed,
  crashed,
})
const bind = (_: Listener, { bind }: { readonly bind: ListenerBind }) => Listener.Binding({ bind })
const idle = {
  work: nothing,
  on: { Bind: bind, Up: No.NotBinding, Close: ignore, Forget: ignore },
} as const

const machine = liveMachine<typeof Listener, typeof On, No, Tools>(Listener, On, {
  Unbound: idle,
  Failed: idle,
  Refused: { work: nothing, on: { ...idle.on, Forget: () => Listener.Unbound() } },
  Binding: {
    work: binding,
    on: {
      Bind: ignore, // whoever asks second gets the same listener
      Up: (_, { listener }) => Listener.Bound({ listener }),
      Close: () => Listener.Closing({ open: { kind: 'none' }, then: rest }),
      Forget: ignore,
    },
  },
  Bound: {
    work: nothing,
    on: {
      Bind: ignore,
      Up: No.NotBinding,
      Close: ({ listener }) =>
        Listener.Closing({ open: { kind: 'listener', listener }, then: rest }),
      Forget: ignore,
    },
  },
  Closing: {
    work: closing,
    on: {
      Bind: (s, { bind }) =>
        s.then.kind === 'rest' ? Listener.Closing({ ...s, then: { kind: 'bind', bind } }) : ignore,
      Up: No.NotBinding,
      Close: s => (s.then.kind === 'bind' ? Listener.Closing({ ...s, then: rest }) : ignore),
      Forget: ignore,
    },
  },
})

/**
 * `http`, `https`: the external callback listener, plain and TLS. `internal`: the internal metadata listener an operator asked
 * for or a private host has; `co_bind`: the one opened beside a public base. `internal_tls`: the TLS one of either.
 */
export type ListenerPart =
  | 'http'
  | 'https'
  | 'dns'
  | 'internal'
  | 'co_bind'
  | 'internal_tls'
  | 'relay'

/** The relay socket this state holds: other parts of the process must know of it before it is bound. */
const relaySocketOf = (s: Listener): string | undefined => {
  if (s.kind === 'Binding' && s.bind.at.kind === 'relay') return s.bind.at.socketPath
  if (s.kind === 'Bound' && s.listener.kind === 'relay') return s.listener.address
  return undefined
}

export class CanaryListeners {
  readonly #parts = keep(machine, {
    born: Listener.Unbound(),
    together: (_, from, to) => {
      const [before, now] = [relaySocketOf(from), relaySocketOf(to)]
      if (before === now) return
      if (now !== undefined) registerCanaryRelayBinding(now)
      if (before !== undefined) unregisterCanaryRelayBinding(before)
    },
    tools: { up: (part, listener) => this.#send(part, On.Up({ listener })) } as Tools,
    crashed: (part, error) => {
      console.error(`[canary] a bug in the work of the ${part} listener`, error)
    },
  })

  /** Nothing here sends an event that its state refuses, so a refusal is a bug. */
  #send(part: string, event: AnyOf<typeof On>): void {
    unwrapOrThrow(this.#parts.send(part, event), no => new Error(`${part}: ${no}`))
  }

  /** The listener of `part` once it is open; a bind under way is shared. Undefined when it was refused, or stopped first. */
  async bind(part: ListenerPart, bind: ListenerBind): Promise<CanaryListener | undefined> {
    this.#send(part, On.Bind({ bind }))
    const end = await this.#parts.until(
      part,
      s => s.kind !== 'Binding' && !(s.kind === 'Closing' && s.then.kind === 'bind'),
    )
    if (end.kind === 'Failed' && end.failure.kind === 'NotBound') throw end.failure.error
    return end.kind === 'Bound' ? end.listener : undefined
  }

  /** Closes the listeners at once, and waits until they, and every bind that was under way, have ended. */
  async close(parts: readonly ListenerPart[]): Promise<void> {
    for (const part of parts) this.#send(part, On.Close())
    await Promise.all(parts.map(part => this.#parts.until(part, s => s.kind !== 'Closing')))
  }

  #bound(part: ListenerPart): CanaryListener | undefined {
    const now = this.#parts.read(part)
    return now.kind === 'Bound' ? now.listener : undefined
  }
  /** Whether `listener` is still the one of `part`: a start that opened it goes on only then. */
  isUp(part: ListenerPart, listener: CanaryListener): boolean {
    return this.#bound(part) === listener
  }
  callback(part: 'http' | 'https' | 'internal_tls'): BoundCallbackListener | undefined {
    const bound = this.#bound(part)
    return bound?.kind === 'callback' ? bound : undefined
  }
  get dns(): BoundDnsListener | undefined {
    const bound = this.#bound('dns')
    return bound?.kind === 'dns' ? bound : undefined
  }
  /** The internal listener in force: the one asked for before the one beside a public base. */
  get internal(): BoundInternalListener | undefined {
    const bound = this.#bound('internal') ?? this.#bound('co_bind')
    return bound?.kind === 'internal' ? bound : undefined
  }
  get relay(): BoundRelayListener | undefined {
    const bound = this.#bound('relay')
    return bound?.kind === 'relay' ? bound : undefined
  }
  /** The relay socket that is bound, or will be. */
  get relaySocket(): string | undefined {
    return relaySocketOf(this.#parts.read('relay'))
  }

  /** Why the last co-bind was refused, or null. */
  get refusal(): InternalSentinelUnavailableReason | null {
    const now = this.#parts.read('co_bind')
    return now.kind === 'Refused' ? now.refusal.reason : null
  }
  forgetRefusal(): void {
    this.#send('co_bind', On.Forget())
  }
}

/** A bind whose every failure is the one its caller hears: on a port, or on the relay socket `at` names. */
export const listenerBind = (
  open: (stop: AbortSignal) => Promise<CanaryListener>,
  at: ListenerBind['at'] = { kind: 'port' },
): ListenerBind => ({
  at,
  open: stop =>
    tryResultAsync(
      () => open(stop),
      error => BindFailure.NotBound({ error }),
    ),
})
