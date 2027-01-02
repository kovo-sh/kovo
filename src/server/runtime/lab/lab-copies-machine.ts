/** What the private copies of a run can be, and what follows. `InstalledLabCopies` keeps the state. */
import { ok, type Result } from '../../core/fx/result.ts'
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
import type { LabForkPort } from './lab-fork-coordinator.ts'

/** The copies of one run. Only the state `Serving` hands them out. */
export interface RunCopies extends LabForkPort {
  /** The lab they are made of, and its gate. */
  readonly lab: string
  /** Gives back every copy and what was frozen for them, and says what could not be. */
  readonly giveBack: () => Promise<readonly unknown[]>
  /** Removes whatever requests without an answer left at the gate. */
  readonly sweep: () => Promise<void>
}

export const CopiesFailure = failures('runtime.lab.lab-copies.CopiesFailure', {
  NotGivenBack: { error: cause },
})
type NotGivenBack = AnyOf<typeof CopiesFailure>

const copies = live<RunCopies>('giveBack')
export const Copies = states('runtime.lab.lab-copies.Copies', {
  None: {},
  Serving: { copies },
  /** Every copy goes back to the gate. */
  Ending: { copies },
  /** The run has no copy any more. What else the gate has of the lab goes too, unless another run uses it. */
  Leaving: { copies, faults: live<readonly unknown[]>('length') },
  /** Something may still be at the gate. */
  Left: { copies, failure: live<NotGivenBack>('kind') },
})
export type Copies = AnyOf<typeof Copies>
type In<K extends Copies['kind']> = Extract<Copies, { kind: K }>

export const On = events('runtime.lab.lab-copies.On', { Use: { copies }, End: {} })

export const No = { Ending: 'The private copies of this run are being removed.' } as const
type No = (typeof No)[keyof typeof No]

export interface CopiesTools {
  /** The last step of a run's end. `faults`: what its copies left; the failure names them too. */
  readonly leave: (
    runId: string,
    copies: RunCopies,
    faults: readonly unknown[],
  ) => Promise<Result<void, NotGivenBack>>
}

const left = (s: { readonly copies: RunCopies }, failure: NotGivenBack): Copies =>
  Copies.Left({ copies: s.copies, failure })
const ending = jobOf<In<'Ending'>, Copies, CopiesTools>()({
  run: async (_, s) => ok(await s.copies.giveBack()),
  done: (s, faults) => Copies.Leaving({ copies: s.copies, faults }),
  failed: left,
  crashed: (s, error) => Copies.Leaving({ copies: s.copies, faults: [error] }),
})
const leaving = jobOf<In<'Leaving'>, Copies, CopiesTools>()({
  run: (runId, s, tools) => tools.leave(runId, s.copies, s.faults),
  done: () => Copies.None(),
  failed: left,
  crashed: (s, error) => left(s, CopiesFailure.NotGivenBack({ error })),
})
const end = (s: { readonly copies: RunCopies }) => Copies.Ending({ copies: s.copies })

export const copiesOfRun = liveMachine<typeof Copies, typeof On, No, CopiesTools>(Copies, On, {
  None: { work: nothing, on: { Use: (_, { copies }) => Copies.Serving({ copies }), End: ignore } },
  Serving: { work: nothing, on: { Use: ignore, End: end } },
  Ending: { work: ending, on: { Use: No.Ending, End: ignore } },
  Leaving: { work: leaving, on: { Use: No.Ending, End: ignore } },
  Left: { work: nothing, on: { Use: s => Copies.Serving({ copies: s.copies }), End: end } },
})
