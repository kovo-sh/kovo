/** What the lab of a run can be, what can happen to it, and what follows. The `ContainerSupervisor` keeps the state. */
import { assertNever } from '../../../shared/run-status.ts'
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
  states,
} from '../../interlock/machine.ts'
import type { SupervisedTargetState } from '../sandbox/container-supervisor-contract.ts'
import type { LabLaunchProfile } from './lab-launch-profile.ts'

export const LabFailure = failures({
  /** A step of the boot failed: Docker, the repository, or an app that never answered. */
  NotBooted: { error: cause },
  /** Something of the lab, or of its boot, could not be given back. */
  NotRemoved: { error: cause },
  /** A bug of ours. */
  Crashed: { error: cause },
})
type LabFailure = AnyOf<typeof LabFailure>
type NotBooted = Extract<LabFailure, { kind: 'NotBooted' }>
type NotRemoved = Extract<LabFailure, { kind: 'NotRemoved' }>

/** One start of a lab. Its own launch profile tells it from every other start. */
export interface LabBoot {
  readonly profile: LabLaunchProfile
  /** Takes what the lab needs and brings it up (`registerActiveRun`). It gives nothing back itself. */
  readonly run: (stop: AbortSignal) => Promise<Result<void, NotBooted>>
  /** Gives back all that `run` took, in order. */
  readonly giveBack: () => Promise<void>
}
/** Who asked for the stop also knows what else goes with the lab. `removeContainers` is the supervisor's part. */
export interface LabStop {
  readonly takeDown: (runId: string, removeContainers: () => Promise<void>) => Promise<void>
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
const none: Old = { kind: 'none' }
const rest: Then = { kind: 'rest' }
/** A boot that failed by itself: nobody asked for more than its own cleanup. */
const onlyTheBoot: LabStop = { takeDown: (_, removeContainers) => removeContainers() }

export const Lab = states({
  NotRunning: {},
  Booting: { boot: live<LabBoot>('giveBack'), old: live<Old>('kind') },
  Running: { stack: live<Stack>('proxyDir') },
  Stopping: { left: live<Left>('kind'), by: live<LabStop>('takeDown'), then: live<Then>('kind') },
  Failed: { failure: live<LabFailure>('kind') },
})
export type Lab = AnyOf<typeof Lab>
type In<K extends Lab['kind']> = Extract<Lab, { kind: K }>

export const On = events({
  Start: { boot: live<LabBoot>('giveBack') },
  /** The boot removes the lab it replaces. */
  Replace: {},
  /** The booted lab answers. */
  Up: { stack: live<Stack>('proxyDir') },
  Stop: { by: live<LabStop>('takeDown') },
  /** The process exits, and has removed every lab that served. */
  Reaped: {},
})

export const No = {
  Booting: 'is already booting; a concurrent startLabTarget is refused.',
  NotBooting: 'is not booting, so no lab can come up.',
  Running: 'already runs a lab.',
} as const
type No = (typeof No)[keyof typeof No]

/** What the work of a lab needs of the supervisor. */
export interface LabTools {
  /** Lets go of the claims and the crash record of a boot that is over. */
  readonly settleBoot: (runId: string) => void
  readonly removeContainers: (runId: string, left: Left) => Promise<void>
}

const failed = (s: In<'Booting'>, failure: LabFailure): Lab =>
  s.old.kind === 'serving'
    ? Lab.Running({ stack: s.old.stack }) // the new start was refused before it took anything
    : Lab.Stopping({
        left: { kind: 'boot', boot: s.boot },
        by: onlyTheBoot,
        then: { kind: 'fail', failure },
      })
const booting = jobOf<In<'Booting'>, Lab, LabTools>()({
  run: (_, s, __, stop) => s.boot.run(stop),
  done: s =>
    failed(s, LabFailure.Crashed({ error: new Error('The boot ended, and no lab is up') })),
  failed,
  crashed: (s, error) => failed(s, LabFailure.Crashed({ error })),
})

/** Every step runs, whatever the others do; what went wrong is one failure. */
const all = async (
  steps: readonly (() => Promise<void> | void)[],
): Promise<Result<void, NotRemoved>> => {
  const errors: unknown[] = []
  for (const step of steps) {
    const end = await tryResultAsync(step, error => error)
    if (isErr(end)) errors.push(end.error)
  }
  if (errors.length === 0) return ok(undefined)
  const text = errors.map(e => (e instanceof Error ? e.message : String(e))).join('; ')
  return err(
    LabFailure.NotRemoved({
      error: errors.length === 1 ? errors[0] : new AggregateError(errors, text),
    }),
  )
}
const stopping = jobOf<In<'Stopping'>, Lab, LabTools>()({
  run: (runId, { left, by }, tools) => {
    const rest = () => by.takeDown(runId, () => tools.removeContainers(runId, left))
    if (left.kind !== 'boot') return all([rest])
    return all([left.boot.giveBack, () => tools.settleBoot(runId), rest])
  },
  done: ({ then }) => {
    switch (then.kind) {
      case 'rest':
        return Lab.NotRunning()
      case 'boot':
        return Lab.Booting({ boot: then.boot, old: none })
      case 'fail':
        return Lab.Failed({ failure: then.failure })
      default:
        return assertNever(then)
    }
  },
  failed: (_, failure) => Lab.Failed({ failure }),
  crashed: (_, error) => Lab.Failed({ failure: LabFailure.Crashed({ error }) }),
})

const noLab = {
  work: nothing,
  on: {
    Start: (_: Lab, { boot }: { readonly boot: LabBoot }) => Lab.Booting({ boot, old: none }),
    Replace: No.NotBooting,
    Up: No.NotBooting,
    Stop: (_: Lab, { by }: { readonly by: LabStop }) =>
      Lab.Stopping({ left: { kind: 'no_lab' }, by, then: rest }),
    Reaped: ignore,
  },
} as const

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
        Lab.Stopping({
          // While the old lab serves, the new boot has taken nothing.
          left: old.kind === 'serving' ? { kind: 'lab', stack: old.stack } : { kind: 'boot', boot },
          by,
          then: rest,
        }),
      Reaped: ({ boot }) => Lab.Booting({ boot, old: none }),
    },
  },
  Running: {
    work: nothing,
    on: {
      Start: ({ stack }, { boot }) => Lab.Booting({ boot, old: { kind: 'serving', stack } }),
      Replace: No.NotBooting,
      Up: No.Running,
      Stop: ({ stack }, { by }) => Lab.Stopping({ left: { kind: 'lab', stack }, by, then: rest }),
      Reaped: () => Lab.NotRunning(),
    },
  },
  Stopping: {
    work: stopping,
    on: {
      // A start waits for the stop. A boot that failed is still its own start until it has given everything back.
      Start: (s, { boot }) =>
        s.then.kind === 'rest' ? Lab.Stopping({ ...s, then: { kind: 'boot', boot } }) : No.Booting,
      Replace: No.NotBooting,
      Up: No.NotBooting,
      Stop: s => (s.then.kind === 'boot' ? Lab.Stopping({ ...s, then: rest }) : ignore),
      Reaped: ignore,
    },
  },
})

/** The lab that serves now: the page lists it and its copies are made from it. */
export const servingIn = (s: Lab): Stack | undefined => {
  if (s.kind === 'Running') return s.stack
  return s.kind === 'Booting' && s.old.kind === 'serving' ? s.old.stack : undefined
}
/** The lab whose containers may still exist: the one that serves, or the one being removed. */
export const stackIn = (s: Lab): Stack | undefined =>
  s.kind === 'Stopping' && s.left.kind === 'lab' ? s.left.stack : servingIn(s)
/** The launch profile of the lab, or of the boot, that the state is about. */
export const profileIn = (s: Lab): LabLaunchProfile | undefined => {
  const stack = stackIn(s)
  if (stack !== undefined) return stack.profile
  if (s.kind === 'Booting') return s.boot.profile
  return s.kind === 'Stopping' && s.left.kind === 'boot' ? s.left.boot.profile : undefined
}
/** A boot holds containers and claims until all of them are given back. */
export const isBootingIn = (s: Lab): boolean =>
  s.kind === 'Booting' || (s.kind === 'Stopping' && s.left.kind === 'boot')
/** Whether this start has no answer yet: it waits, it boots, or it gives back what it took. */
export const isUndecided = (s: Lab, boot: LabBoot): boolean => {
  if (s.kind === 'Booting') return s.boot === boot
  if (s.kind !== 'Stopping') return false
  return (
    (s.left.kind === 'boot' && s.left.boot === boot) ||
    (s.then.kind === 'boot' && s.then.boot === boot)
  )
}
