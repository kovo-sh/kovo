/**
 * Wake one fork from the run's VM template (`layer: runtime`, Seam Edge `E4`). Every clone maps the template's RAM file
 * private and writes to its own qcow2 overlay, so siblings share the template's pages and nothing else.
 *
 * A clone moves one way: `restored_paused` (loaded, its CPUs stopped) -> `gated` (running, every gate of
 * `vm-clone-gates.ts` passed) -> `serving` (its app origin and its engine handed out). The step after each phase exists
 * only on that phase's own type, and {@link openCloneIngress} checks the phase again at run time.
 */
import { randomUUID } from 'node:crypto'
import { channel } from 'node:diagnostics_channel'
import { join } from 'node:path'
import { RunScope } from '../../../core/fx/run-scope.ts'
import type { TemplateClone } from '../../../core/ports/fork-entropy.ts'
import { vmFileMigrationUri } from '../sandbox-rule-vm.ts'
import type { QmpLiveSession } from './qmp-session.ts'
import { attestCleanS0Heap, attestCloneGates } from './vm-clone-gates.ts'
import type { AttestedCleanS0Heap, CloneGatesReceipt } from './vm-clone-gates.ts'
import { readVmGuestGenerationId, stepVmGuestClock } from './vm-guest-agent.ts'
import {
  claimVm,
  createOverlayDisk,
  errorText,
  launchVm,
  openGuestEngine,
  qmpValue,
} from './vm-guest-engine.ts'
import type { ColdDockerFallback, VmGuestEngine, VmHostPorts } from './vm-guest-engine.ts'
import { topologyDigestOf } from './vm-machine-spec.ts'
import { checkTemplate, templateFiles } from './vm-template-store.ts'
import type { TemplateBinding, VmTemplate } from './vm-template-store.ts'

const served = channel('lab.fork.vm_clone_served')

export type ClonePhase = 'restored_paused' | 'gated' | 'serving'

interface CloneBase<P extends ClonePhase> {
  readonly phase: P
  readonly forkId: string
  /** The clone's QEMU, as `measureVmClonePrivateBytes` reads it. */
  readonly process: { readonly pid: number; readonly vmToken: string }
  /** End the VM and remove everything it owned; idempotent, and rejects when something is left. */
  readonly dispose: () => Promise<void>
}

export interface PausedClone extends CloneBase<'restored_paused'> {
  /** Resume the CPUs, step the clock and pass every gate; a refusal ends the clone and rejects. */
  readonly gate: (signal: AbortSignal) => Promise<GatedClone>
}

export interface GatedClone extends CloneBase<'gated'> {
  readonly gates: CloneGatesReceipt
  readonly serve: (signal: AbortSignal) => Promise<ServingClone>
}

export interface ServingClone extends CloneBase<'serving'> {
  readonly gates: CloneGatesReceipt
  readonly appOrigin: string
  readonly engine: VmGuestEngine
  readonly entropy: TemplateClone
  readonly heap: AttestedCleanS0Heap
}

export interface RestoreCloneInput {
  readonly ports: VmHostPorts
  readonly template: VmTemplate
  /** The `S_0` this fork is asked for: another template never serves it. */
  readonly binding: TemplateBinding
  readonly forkId: string
  readonly signal: AbortSignal
}

/** Load the snapshot; the machine is left as it was captured, with its CPUs stopped. */
async function loadSnapshot(
  qmp: QmpLiveSession,
  vmstate: string,
  signal: AbortSignal,
): Promise<void> {
  const uri = vmFileMigrationUri(vmstate)
  qmpValue('migrate-incoming', await qmp.execute('migrate-incoming', { uri }))
  for (;;) {
    // Listen before asking, so no end falls between the answer and the wait.
    await using step = new RunScope(signal)
    const next = qmp.waitForEvent('MIGRATION', step.signal)
    const { status } = (qmpValue('query-migrate', await qmp.execute('query-migrate', {})) ??
      {}) as { status?: unknown }
    if (status === 'completed') break
    if (status === 'failed' || status === 'cancelled') throw new Error(`restore ${status}`)
    const event = await next
    if (event.kind === 'error') throw new Error(`restore: ${event.reason}`)
  }
  const state = qmpValue('query-status', await qmp.execute('query-status', {}))
  const { status } = (state ?? {}) as { status?: unknown }
  if (status !== 'paused') throw new Error(`the restored machine is ${String(status)}, not paused`)
}

async function restore(input: RestoreCloneInput, scope: RunScope): Promise<PausedClone> {
  const { ports, template, forkId, signal } = input
  const { host } = ports
  const { guest, identity } = template
  const startedAt = performance.now()
  const want = { ...input.binding, topologyDigest: topologyDigestOf(guest.shape) }
  const check = await checkTemplate(template, want, signal)
  if (check.kind === 'mismatch') throw new Error(`template identity mismatch on ${check.field}`)

  const files = templateFiles(template.dir)
  const cloneGenId = randomUUID()
  const vm = claimVm(scope, ports, forkId)
  const { overlayDir, socketDir: socketBaseDir, vmToken } = vm
  const overlayDisk = join(overlayDir, 'disk.qcow2')
  await createOverlayDisk(host.qemuImg, { path: overlayDisk, backing: files.disk }, signal)
  const relays = await ports.openRelays({ forkId, socketBaseDir, overlayDir })
  scope.defer(() => relays.close())
  const { pid, qmp, agent, appHostPort } = await launchVm(scope, {
    ...{ host, vm, guest, relays, signal },
    machine: {
      ...{ mode: 'restore', ramFile: files.ram, ramWrites: 'private' },
      ...{ overlayDisk, backingDisk: files.disk, generationId: cloneGenId },
    },
  })
  await loadSnapshot(qmp, files.vmstate, signal)

  const dispose = (): Promise<void> => scope.dispose()
  const base = { forkId, process: { pid, vmToken }, dispose }
  /** Run one step at most once; a failure ends the clone. */
  const once = <T>(step: (signal: AbortSignal) => Promise<T>) => {
    let taken = false
    return async (callerSignal: AbortSignal): Promise<T> => {
      if (taken) throw new Error(`VM clone ${forkId} already left this phase`)
      taken = true
      try {
        return await step(AbortSignal.any([callerSignal, scope.signal]))
      } catch (err) {
        await dispose()
        throw err
      }
    }
  }

  const serve = async (gates: CloneGatesReceipt): Promise<ServingClone> => {
    const { socketDir } = relays
    const engine = await openGuestEngine(scope, {
      ...{ cloneId: forkId, agent, socketDir, env: ports.env },
    })
    const { templateId } = identity
    served.publish({
      ...{ by: 1, runId: ports.runId, forkId, templateId },
      restoreMs: performance.now() - startedAt,
    })
    return {
      ...{ ...base, phase: 'serving', gates, engine },
      appOrigin: `http://127.0.0.1:${appHostPort}`,
      entropy: {
        ...{ kind: 'template_clone', templateId, cloneId: forkId },
        vmgenidUuid: gates.cloneGenId,
      },
      heap: attestCleanS0Heap({ kind: 'snapshot_clone', gates }),
    }
  }
  const gate = async (stepSignal: AbortSignal): Promise<GatedClone> => {
    qmpValue('cont', await qmp.execute('cont', {}))
    const clock = await stepVmGuestClock(agent, stepSignal)
    const guestGenId = await readVmGuestGenerationId(agent, stepSignal)
    const gates = attestCloneGates({
      ...{ template: identity, restoredVmstateSha256: check.vmstateSha256 },
      ...{ cloneGenId, guestGenId, clock },
    })
    return { ...base, phase: 'gated', gates, serve: once(() => serve(gates)) }
  }
  return { ...base, phase: 'restored_paused', gate: once(gate) }
}

/** Restore one clone, paused. Rejects only when the caller aborted or the leftovers could not be removed. */
export async function restoreClone(
  input: RestoreCloneInput,
): Promise<{ readonly kind: 'restored'; readonly clone: PausedClone } | ColdDockerFallback> {
  input.signal.throwIfAborted()
  const scope = new RunScope()
  try {
    return { kind: 'restored', clone: await restore(input, scope) }
  } catch (err) {
    await scope.dispose()
    input.signal.throwIfAborted()
    return { kind: 'cold_docker_only', detail: `VM clone restore: ${errorText(err)}` }
  }
}

/** Hand out the clone's app origin and engine. Accepts only a `gated` clone, and each of them once. */
export async function openCloneIngress(
  clone: GatedClone,
  signal: AbortSignal,
): Promise<ServingClone> {
  const { phase }: { readonly phase: ClonePhase } = clone
  if (phase !== 'gated') throw new Error(`VM clone ${clone.forkId} is ${phase}, not gated`)
  return clone.serve(signal)
}
