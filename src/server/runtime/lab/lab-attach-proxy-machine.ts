/** What the `fork.sock` proxy of an attach run can be, and what follows. `AttachRunIngress` keeps the state. */
import type { Result } from '../../core/fx/result.ts'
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
import type { ForkLedger } from './lab-fork-cloned-server.ts'

export interface AttachProxyBinding {
  readonly kind: 'attach_run_proxy'
  readonly proxyDir: string
  readonly proxyContainer: string
  /** The proxy's own `--internal` bridge: it holds the proxy and nothing else. */
  readonly holderNetwork: string
}
/** All that the run's proxies have made and nobody has removed yet. */
export interface ProxyHoldings {
  readonly ledger: ForkLedger
  readonly dirs: string[]
}
/** One `open`: the start goes on for as long as somebody waits for it. */
export interface ProxyCaller {
  readonly runId: string
}
type Callers = ReadonlySet<ProxyCaller>

export const ProxyFailure = failures('runtime.lab.lab-attach-proxy.ProxyFailure', {
  NotOpened: { error: cause },
  NotRemoved: { error: cause },
  Crashed: { error: cause },
})
type ProxyFailure = AnyOf<typeof ProxyFailure>
type Failure<K extends ProxyFailure['kind']> = Extract<ProxyFailure, { kind: K }>

const held = live<ProxyHoldings>('ledger')
export const Proxy = states('runtime.lab.lab-attach-proxy.Proxy', {
  None: {},
  Opening: { held, callers: live<Callers>('size') },
  Open: { held, binding: live<AttachProxyBinding>('proxyContainer') },
  /** Everybody who waited has left. What the start had made goes with the next one, or with the run. */
  Abandoned: { held },
  Failed: { held, failure: live<ProxyFailure>('kind') },
  Dropping: { held },
})
export type Proxy = AnyOf<typeof Proxy>
type In<K extends Proxy['kind']> = Extract<Proxy, { kind: K }>

const caller = live<ProxyCaller>('runId')
export const On = events('runtime.lab.lab-attach-proxy.On', {
  Ask: { caller },
  /** The proxy behind `binding` does not run any more. */
  Died: { caller, binding: live<AttachProxyBinding>('proxyContainer') },
  Leave: { caller },
  Drop: {},
})

export const No = { Dropping: 'is being removed' } as const
type No = (typeof No)[keyof typeof No]

export interface ProxyTools {
  /** Removes what an earlier proxy left, then starts one. */
  readonly start: (
    runId: string,
    held: ProxyHoldings,
    stop: AbortSignal,
  ) => Promise<Result<AttachProxyBinding, Failure<'NotOpened'>>>
  readonly remove: (
    runId: string,
    held: ProxyHoldings,
  ) => Promise<Result<void, Failure<'NotRemoved'>>>
}

const failed = (now: { readonly held: ProxyHoldings }, failure: ProxyFailure): Proxy =>
  Proxy.Failed({ held: now.held, failure })
const crashed = (now: { readonly held: ProxyHoldings }, error: unknown): Proxy =>
  failed(now, ProxyFailure.Crashed({ error }))
const opening = jobOf<In<'Opening'>, Proxy, ProxyTools>()({
  run: (runId, s, tools, stop) => tools.start(runId, s.held, stop),
  done: (s, binding) => Proxy.Open({ held: s.held, binding }),
  failed,
  crashed,
})
const dropping = jobOf<In<'Dropping'>, Proxy, ProxyTools>()({
  run: (runId, s, tools) => tools.remove(runId, s.held),
  done: () => Proxy.None(),
  failed,
  crashed,
})

interface Asked {
  readonly caller: ProxyCaller
}
const open = (s: { readonly held: ProxyHoldings }, { caller }: Asked): Proxy =>
  Proxy.Opening({ held: s.held, callers: new Set([caller]) })
const first = (_: Proxy, asked: Asked): Proxy =>
  open({ held: { ledger: { runId: asked.caller.runId, created: [] }, dirs: [] } }, asked)
const join = (s: In<'Opening'>, { caller }: Asked): Proxy =>
  Proxy.Opening({ held: s.held, callers: new Set([...s.callers, caller]) })
const drop = (s: { readonly held: ProxyHoldings }): Proxy => Proxy.Dropping({ held: s.held })

export const proxy = liveMachine<typeof Proxy, typeof On, No, ProxyTools>(Proxy, On, {
  None: { work: nothing, on: { Ask: first, Died: first, Leave: ignore, Drop: ignore } },
  Opening: {
    work: opening,
    on: {
      Ask: join,
      Died: join,
      Leave: (s, { caller }) => {
        const callers = new Set(s.callers)
        if (!callers.delete(caller)) return ignore
        return callers.size === 0
          ? Proxy.Abandoned({ held: s.held })
          : Proxy.Opening({ held: s.held, callers })
      },
      Drop: drop,
    },
  },
  Open: {
    work: nothing,
    on: {
      Ask: ignore,
      Died: (s, asked) => (asked.binding === s.binding ? open(s, asked) : ignore),
      Leave: ignore,
      Drop: drop,
    },
  },
  Abandoned: { work: nothing, on: { Ask: open, Died: open, Leave: ignore, Drop: drop } },
  Failed: { work: nothing, on: { Ask: open, Died: open, Leave: ignore, Drop: drop } },
  Dropping: {
    work: dropping,
    on: { Ask: No.Dropping, Died: No.Dropping, Leave: ignore, Drop: ignore },
  },
})
