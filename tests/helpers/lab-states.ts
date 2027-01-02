/** Puts a supervisor's lab into a state without a `LabRunner`: the same events, and a boot that waits for the test. */
import { err, isErr, ok, type Result } from '../../src/server/core/fx/result.ts'
import { labRunIds } from '../../src/server/core/ids/lab-ids.ts'
import { newLabLaunchProfile } from '../../src/server/runtime/lab/lab-launch-profile.ts'
import { LabFailure, On } from '../../src/server/runtime/lab/lab-machine.ts'
import type { LabTargetHandle } from '../../src/server/runtime/lab/lab-runner-types.ts'
import type { ContainerSupervisor } from '../../src/server/runtime/sandbox/container-supervisor.ts'
import type { SupervisedTargetState } from '../../src/server/runtime/sandbox/container-supervisor-contract.ts'

/** A lab that was launched with nothing worth remembering. */
export type PlainStack = Omit<SupervisedTargetState, 'profile' | 'handle'> & {
  /** As a test writes it, its id as text; `putUp` seals that. */
  readonly handle: Omit<LabTargetHandle, 'runId'> & { readonly runId: string }
}
export const plainProfile = () =>
  newLabLaunchProfile({ fsSentinelMount: undefined, bootOrigins: new Map() })

type BootEnd = Result<void, ReturnType<typeof LabFailure.NotBooted>>
const failing = new WeakMap<ContainerSupervisor, Map<string, () => void>>()

/** A boot starts, and goes on until `putUp`, `clearBooting` or a stop. */
export function markBooting(supervisor: ContainerSupervisor, runId: string): void {
  const end = Promise.withResolvers<BootEnd>()
  const boot = {
    profile: plainProfile(),
    run: (stop: AbortSignal) => {
      stop.addEventListener('abort', () => end.resolve(ok(undefined)), { once: true })
      return end.promise
    },
    giveBack: () => [],
  }
  const claimed = supervisor.labs.send(runId, On.Start({ boot }))
  if (isErr(claimed)) throw new Error(claimed.error)
  const fails = failing.get(supervisor) ?? new Map<string, () => void>()
  failing.set(supervisor, fails)
  fails.set(runId, () =>
    end.resolve(err(LabFailure.NotBooted({ error: new Error('the boot failed') }))),
  )
}
/** The boot fails; one that is up already is over, and stays up. */
export async function clearBooting(supervisor: ContainerSupervisor, runId: string): Promise<void> {
  if (!supervisor.isBooting(runId)) return
  failing.get(supervisor)?.get(runId)?.()
  await supervisor.labs.until(runId, () => !supervisor.isBooting(runId))
}
/** The lab is up, after the boot that is under way or after one of its own. */
export function putUp(supervisor: ContainerSupervisor, runId: string, stack: PlainStack): void {
  if (!supervisor.isBooting(runId)) markBooting(supervisor, runId)
  const handle = { ...stack.handle, runId: labRunIds.of(stack.handle.runId) }
  supervisor.registerActiveRun(runId, { ...stack, handle, profile: plainProfile() })
}
