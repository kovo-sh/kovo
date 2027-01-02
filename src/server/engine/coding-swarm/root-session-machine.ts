/**
 * What the run's main session owes and waits for, and what follows. `RootOrchestrator` keeps the state. `unread` counts the tool
 * results no served turn had in context yet: they hold a `finish_scan`.
 */
import type { TerminalDisposition } from '../../core/ports/kovo-scan-runtime.ts'
import {
  type AnyOf,
  events,
  type Field,
  ignore,
  liveMachine,
  nothing,
  number,
  states,
} from '../../interlock/machine.ts'
import { isDisposition } from './root-finish-telemetry.ts'

const disposition: Field<TerminalDisposition> = {
  read: raw => {
    if (isDisposition(raw)) return raw
    throw new Error(`Not a disposition: ${JSON.stringify(raw)}`)
  },
}

export const Root = states('engine.coding-swarm.root-session.Root', {
  /** It read every result. */
  UpToDate: {},
  Unread: { unread: number },
  /** Its last turn left it nothing to do but wait for its workers: it parks at the next turn boundary. */
  Yielded: { unread: number },
  /** Its `finish_scan` was accepted. */
  Finished: { disposition },
})
export type Root = AnyOf<typeof Root>

export const On = events('engine.coding-swarm.root-session.On', {
  ResultAdded: {},
  /** A turn was served with every earlier result in context. */
  ResultsRead: {},
  Yielded: {},
  /** The turn boundary took the yield. */
  Parked: {},
  FinishAccepted: { disposition },
})

export const unreadIn = (s: Root): number => ('unread' in s ? s.unread : 0)

const open = {
  ResultAdded: (s: Root) => Root.Unread({ unread: unreadIn(s) + 1 }),
  ResultsRead: () => Root.UpToDate(),
  Yielded: (s: Root) => Root.Yielded({ unread: unreadIn(s) }),
  Parked: ignore,
  FinishAccepted: (_: Root, e: { readonly disposition: TerminalDisposition }) => Root.Finished(e),
} as const

export const rootMachine = liveMachine<typeof Root, typeof On, never, object>(Root, On, {
  UpToDate: { work: nothing, on: open },
  Unread: { work: nothing, on: open },
  Yielded: {
    work: nothing,
    on: {
      ...open,
      ResultsRead: () => Root.Yielded({ unread: 0 }),
      Parked: ({ unread }) => (unread === 0 ? Root.UpToDate() : Root.Unread({ unread })),
    },
  },
  Finished: {
    work: nothing,
    on: {
      ResultAdded: ignore,
      ResultsRead: ignore,
      Yielded: ignore,
      Parked: ignore,
      FinishAccepted: ignore,
    },
  },
})
