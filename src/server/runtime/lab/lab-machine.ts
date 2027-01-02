/** What the lab of a run can be, what can happen to it, and what follows. The `ContainerSupervisor` keeps the state. */
import { err, isErr, ok, type Result, tryResultAsync } from '../../core/fx/result.ts'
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
  number,
  states,
} from '../../interlock/machine.ts'
import type { SupervisedTargetState } from '../sandbox/container-supervisor-contract.ts'
import type { LabLaunchProfile } from './lab-launch-profile.ts'

export const LabFailure = failures('runtime.lab.LabFailure', {
  /** A step of the boot failed: Docker, the repository, or an app that never answered. */
  NotBooted: { error: cause },
  /** Something of the lab, or of its boot, could not be given back. */
  NotRemoved: { error: cause },
  /** A bug of ours. */
  Crashed: { error: cause },
})
type LabFailure = AnyOf<typeof LabFailure>
type NotBooted = Extract<LabFailure, { kind: 'NotBooted' }>
export type NotRemoved = Extract<LabFailure, { kind: 'NotRemoved' }>

/** One step of a clean-up. */
export type GiveBack = () => unknown

/** One start of a lab. Its own launch profile tells it from every other start. */
export interface LabBoot {
  readonly profile: LabLaunchProfile
  /** Takes what the lab needs and brings it up (`registerActiveRun`). It gives nothing back itself. */
  readonly run: (stop: AbortSignal) => Promise<Result<void, NotBooted>>
  /** The steps that give back all that `run` took, in order. */
  readonly giveBack: () => readonly GiveBack[]
}
/**
 * Who asked for the stop also knows what else goes with the lab. `removeContainers` is the supervisor's part. The same object
 * asks for the same things: they are removed once, however often it comes during one stop.
 */
export interface LabStop {
  readonly takeDown: (runId: string, removeContainers: GiveBack) => readonly GiveBack[]
}
/** Removes what an earlier process left of the run. */
export interface LabRecovery {
  readonly run: () => Promise<Result<unknown, NotRemoved>>
}
type Stack = SupervisedTargetState

/** The lab that a restart replaces. It serves until the new boot has checked its settings. */
type Old = { readonly kind: 'none' } | { readonly kind: 'serving'; readonly stack: Stack }
type Left =
  /** No lab: only what else the run holds, such as attached copies. */
  | { readonly kind: 'no_lab' }
  | { readonly kind: 'lab'; readonly stack: Stack }
  | { readonly kind: 'boot'; readonly boot: LabBoot }
type Then =
  | { readonly kind: 'rest' }
  | { readonly kind: 'boot'; readonly boot: LabBoot }
  | { readonly kind: 'fail'; readonly failure: LabFailure }
type RestOrBoot = Exclude<Then, { readonly kind: 'fail' }>
const none: Old = { kind: 'none' }
const rest: RestOrBoot = { kind: 'rest' }
/** Nobody asked for more: the containers, and what a boot took. */
export const onlyContainers: LabStop = { takeDown: (_, removeContainers) => [removeContainers] }

const stop = {
  left: live<Left>('kind'),
  /** Everybody who asked, in order. Their lists are taken one after the other; now that of `by[at]`. */
  by: live<readonly LabStop[]>('length'),
  at: number,
  then: live<Then>('kind'),
  /** What could not be given back so far. */
  failures: live<readonly LabFailure[]>('length'),
}

export const Lab = states('runtime.lab.Lab', {
  NotRunning: {},
  Booting: { boot: live<LabBoot>('giveBack'), old: live<Old>('kind') },
  Running: { stack: live<Stack>('proxyDir') },
  Stopping: stop,
  /** The same with the next list: work begins only with a new kind of state, so the two take turns. */
  StoppingMore: stop,
  Failed: { failure: live<LabFailure>('kind') },
  /** What an earlier process left is being removed. */
  Recovering: { recovery: live<LabRecovery>('run'), then: live<RestOrBoot>('kind') },
})
export type Lab = AnyOf<typeof Lab>
type In<K extends Lab['kind']> = Extract<Lab, { kind: K }>
type Ending = In<'Stopping' | 'StoppingMore'>

export const On = events('runtime.lab.On', {
  Start: { boot: live<LabBoot>('giveBack') },
  /** The boot removes the lab it replaces. */
  Replace: {},
  /** The booted lab answers. */
  Up: { stack: live<Stack>('proxyDir') },
  Stop: { by: live<LabStop>('takeDown') },
  /** The process exits, and has removed every lab that served. */
  Reaped: {},
  Recover: { recovery: live<LabRecovery>('run') },
})

export const No = {
  Booting: 'is already booting; a concurrent startLabTarget is refused.',
  NotBooting: 'is not booting, so no lab can come up.',
  Running: 'already runs a lab.',
  Stopping: 'is being stopped.',
  Recovering: 'is being recovered.',
} as const
type No = (typeof No)[keyof typeof No]

/** What the work of a lab needs of the supervisor. */
export interface LabTools {
  /** Lets go of the claims and the crash record of a boot that is over. */
  readonly settleBoot: (runId: string) => void
  readonly removeContainers: (runId: string, left: Left) => Promise<void>
}

const stopOf = (left: Left, by: LabStop, then: Then): Lab =>
  Lab.Stopping({ left, by: [by], at: 0, then, failures: [] })
const failed = (s: In<'Booting'>, failure: LabFailure): Lab =>
  s.old.kind === 'serving'
    ? Lab.Running({ stack: s.old.stack }) // the new start was refused before it took anything
    : stopOf({ kind: 'boot', boot: s.boot }, onlyContainers, { kind: 'fail', failure })
const booting = jobOf<In<'Booting'>, Lab, LabTools>()({
  run: (_, s, __, stop) => s.boot.run(stop),
  done: s =>
    failed(s, LabFailure.Crashed({ error: new Error('The boot ended, and no lab is up') })),
  failed,
  crashed: (s, error) => failed(s, LabFailure.Crashed({ error })),
})

const textOf = (error: unknown): string => (error instanceof Error ? error.message : String(error))
/** Every step runs, whatever the others do; what went wrong is one failure. */
export const giveAllBack = async (
  steps: readonly GiveBack[],
): Promise<Result<void, NotRemoved>> => {
  const errors: unknown[] = []
  for (const step of steps) {
    const end = await tryResultAsync(step, error => error)
    if (isErr(end)) errors.push(end.error)
  }
  if (errors.length === 0) return ok(undefined)
  const text = errors.map(textOf).join('; ')
  return err(
    LabFailure.NotRemoved({
      error: errors.length === 1 ? errors[0] : new AggregateError(errors, text),
    }),
  )
}
const begin = (then: RestOrBoot): Lab =>
  then.kind === 'rest' ? Lab.NotRunning() : Lab.Booting({ boot: then.boot, old: none })
/** The list of `by[at]` has been taken: the next one follows, whatever went wrong. */
const taken = (s: Ending, failures: readonly LabFailure[]): Lab => {
  const { then, at, by } = s
  if (at + 1 < by.length) {
    const next = { ...s, at: at + 1, failures }
    return s.kind === 'Stopping' ? Lab.StoppingMore(next) : Lab.Stopping(next)
  }
  // Why the boot failed comes first; what it could not give back must not hide it.
  const all = then.kind === 'fail' ? [then.failure, ...failures] : failures
  const [failure, ...more] = all
  if (failure === undefined) return begin(then.kind === 'fail' ? rest : then)
  if (more.length === 0) return Lab.Failed({ failure })
  const errors = all.map(({ error }) => error)
  const error = new AggregateError(errors, errors.map(textOf).join('; '))
  return Lab.Failed({ failure: LabFailure.NotRemoved({ error }) })
}
const stopping = jobOf<Ending, Lab, LabTools>()({
  run: (runId, { left, by, at }, tools) => {
    // The first list takes the containers, and what a boot took, for all.
    const isFirst = at === 0
    const others = by[at]!.takeDown(runId, () => isFirst && tools.removeContainers(runId, left))
    if (left.kind !== 'boot' || !isFirst) return giveAllBack(others)
    return giveAllBack([...left.boot.giveBack(), () => tools.settleBoot(runId), ...others])
  },
  done: s => taken(s, s.failures),
  failed: (s, failure) => taken(s, [...s.failures, failure]),
  crashed: (s, error) => taken(s, [...s.failures, LabFailure.Crashed({ error })]),
})
const recovering = jobOf<In<'Recovering'>, Lab, LabTools>()({
  run: (_, { recovery }) => recovery.run(),
  done: ({ then }) => begin(then),
  failed: ({ then }) => begin(then), // whoever asked for the recovery has the failure
  crashed: (_, error) => Lab.Failed({ failure: LabFailure.Crashed({ error }) }),
})

const noLab = {
  work: nothing,
  on: {
    Start: (_: Lab, { boot }: { readonly boot: LabBoot }) => Lab.Booting({ boot, old: none }),
    Replace: No.NotBooting,
    Up: No.NotBooting,
    Stop: (_: Lab, { by }: { readonly by: LabStop }) => stopOf({ kind: 'no_lab' }, by, rest),
    Reaped: ignore,
    Recover: (_: Lab, { recovery }: { readonly recovery: LabRecovery }) =>
      Lab.Recovering({ recovery, then: rest }),
  },
} as const

const ending = (again: (s: Omit<Ending, 'kind'>) => Lab) =>
  ({
    // A start waits for the stop. A boot that failed is still its own start until it has given everything back.
    Start: (s: Ending, { boot }: { readonly boot: LabBoot }) =>
      s.then.kind === 'rest' ? again({ ...s, then: { kind: 'boot', boot } }) : No.Booting,
    Replace: No.NotBooting,
    Up: No.NotBooting,
    // What this one asks for besides is removed too, and no start waits any more.
    Stop: (s: Ending, { by }: { readonly by: LabStop }) => {
      const isKnown = s.by.includes(by)
      if (isKnown && s.then.kind !== 'boot') return ignore
      const then = s.then.kind === 'boot' ? rest : s.then
      return again({ ...s, by: isKnown ? s.by : [...s.by, by], then })
    },
    Reaped: ignore,
    Recover: No.Stopping,
  }) as const

export const lab = liveMachine<typeof Lab, typeof On, No, LabTools>(Lab, On, {
  NotRunning: noLab,
  Failed: noLab,
  Booting: {
    work: booting,
    on: {
      Start: No.Booting,
      Replace: ({ boot }) => Lab.Booting({ boot, old: none }),
      Up: (_, { stack }) => Lab.Running({ stack }),
      Stop: ({ boot, old }, { by }) =>
        // While the old lab serves, the new boot has taken nothing.
        stopOf(
          old.kind === 'serving' ? { kind: 'lab', stack: old.stack } : { kind: 'boot', boot },
          by,
          rest,
        ),
      Reaped: ({ boot }) => Lab.Booting({ boot, old: none }),
      Recover: No.Booting,
    },
  },
  Running: {
    work: nothing,
    on: {
      Start: ({ stack }, { boot }) => Lab.Booting({ boot, old: { kind: 'serving', stack } }),
      Replace: No.NotBooting,
      Up: No.Running,
      Stop: ({ stack }, { by }) => stopOf({ kind: 'lab', stack }, by, rest),
      Reaped: () => Lab.NotRunning(),
      Recover: No.Running,
    },
  },
  Stopping: { work: stopping, on: ending(Lab.Stopping) },
  StoppingMore: { work: stopping, on: ending(Lab.StoppingMore) },
  Recovering: {
    work: recovering,
    on: {
      // The recovery removes whatever carries the run's name, so a start waits for its end.
      Start: (s, { boot }) =>
        s.then.kind === 'rest'
          ? Lab.Recovering({ ...s, then: { kind: 'boot', boot } })
          : No.Booting,
      Replace: No.NotBooting,
      Up: No.NotBooting,
      Stop: (_, { by }) => stopOf({ kind: 'no_lab' }, by, rest),
      Reaped: ignore,
      Recover: No.Recovering,
    },
  },
})

/** The lab that serves now: the page lists it and its copies are made from it. */
export const servingIn = (s: Lab): Stack | undefined => {
  if (s.kind === 'Running') return s.stack
  return s.kind === 'Booting' && s.old.kind === 'serving' ? s.old.stack : undefined
}
export const isStoppingIn = (s: Lab): s is Ending =>
  s.kind === 'Stopping' || s.kind === 'StoppingMore'
/** The lab whose containers may still exist: the one that serves, or the one being removed. */
export const stackIn = (s: Lab): Stack | undefined =>
  isStoppingIn(s) && s.left.kind === 'lab' ? s.left.stack : servingIn(s)
/** The launch profile of the lab, or of the boot, that the state is about. */
export const profileIn = (s: Lab): LabLaunchProfile | undefined => {
  const stack = stackIn(s)
  if (stack !== undefined) return stack.profile
  if (s.kind === 'Booting') return s.boot.profile
  return isStoppingIn(s) && s.left.kind === 'boot' ? s.left.boot.profile : undefined
}
/** A boot holds containers and claims until all of them are given back. */
export const isBootingIn = (s: Lab): boolean =>
  s.kind === 'Booting' || (isStoppingIn(s) && s.left.kind === 'boot')
/** Whether this start has no answer yet: it waits, it boots, or it gives back what it took. */
export const isUndecided = (s: Lab, boot: LabBoot): boolean => {
  if (s.kind === 'Booting') return s.boot === boot
  if (!isStoppingIn(s) && s.kind !== 'Recovering') return false
  if (s.then.kind === 'boot' && s.then.boot === boot) return true
  return isStoppingIn(s) && s.left.kind === 'boot' && s.left.boot === boot
}
