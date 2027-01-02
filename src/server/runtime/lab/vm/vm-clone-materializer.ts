/**
 * Wake one fork from the run's VM template (`layer: runtime`, Seam Edge `E4`). Every clone maps the template's RAM file
 * private and writes to its own qcow2 overlay, so siblings share the template's pages and nothing else.
 *
 * A clone moves one way: `restored_paused` (loaded, its CPUs stopped) -> `gated` (running, every gate of
 * `vm-clone-gates.ts` passed) -> `serving` (its app origin and its engine handed out). The step after each phase exists
 * only on that phase's own type, and {@link openCloneIngress} checks the phase again at run time.
 *
 * Each step that waits on the machine (its start, its snapshot, its guest's answers) gets the target's own
 * `healthTimeoutMs`, as in the capture: a clone that wakes wedged ends, and only its own fork boots by cold Docker.
 *
 * Between `restored_paused` and `gated` a busy host may lose the QMP connection around `cont` ({@link resumeCpus}).
 */
import type { LabForkId } from '../../../../shared/brands.ts'
import { textOf } from '../../../core/ids/lab-ids.ts'
import { randomUUID } from 'node:crypto'
import { channel } from 'node:diagnostics_channel'
import { connect } from 'node:net'
import { constants } from 'node:os'
import { join } from 'node:path'
import { QMP_REPLY_TIMEOUT_MS } from '../../../../../packages/cli/src/runtime/qmp.mjs'
import { RunScope } from '../../../core/fx/run-scope.ts'
import type { TemplateClone } from '../../../core/ports/fork-entropy.ts'
import { startEventLoopDelayMonitor } from '../../llm/provider-core-telemetry.ts'
import { vmFileMigrationUri } from '../sandbox-rule-vm.ts'
import { openCorrelatedQmpSession, qmpConnectionLost } from './qmp-session.ts'
import type { QmpLiveSession } from './qmp-session.ts'
import { attestCleanS0Heap, attestCloneGates } from './vm-clone-gates.ts'
import type { AttestedCleanS0Heap, CloneGatesReceipt } from './vm-clone-gates.ts'
import {
  readVmGuestGenerationId,
  sendVmGuestGeneration,
  stepVmGuestClock,
} from './vm-guest-agent.ts'
import type { VmGuestAgentTarget } from './vm-guest-agent.ts'
import {
  claimVm,
  createOverlayDisk,
  errorText,
  launchVm,
  openGuestEngine,
  qmpValue,
  vmStepSignal,
} from './vm-guest-engine.ts'
import type { VmGuestEngine, VmHealthBudget, VmHostPorts } from './vm-guest-engine.ts'
import { topologyDigestOf } from './vm-machine-spec.ts'
import type { VmMachineShape } from './vm-machine-spec.ts'
import { checkTemplate, templateFiles } from './vm-template-store.ts'
import type { TemplateBinding, VmTemplate } from './vm-template-store.ts'

const served = channel('lab.fork.vm_clone_served')
/** One message per clone resumed over a second QMP connection: `{ by, forkId, lost, found }`. */
const contRecovered = channel('lab.fork.vm_clone_cont_recovered')

/**
 * How long each step of one served restore took, in order. A step runs from the end of the one before it, so the steps
 * add up to `restoreMs`; `continue` also holds the time its caller left the clone paused.
 */
export interface CloneRestoreStepMs {
  readonly templateCheck: number
  /** The VM's claim and its overlay disk. */
  readonly overlay: number
  readonly relays: number
  readonly launch: number
  readonly load: number
  readonly continue: number
  /** The guest's answers and the gates over them. */
  readonly guestCheck: number
  readonly engine: number
}

/** A clock whose laps follow each other without a gap, so they add up to its total. */
export function startLapClock() {
  const startedAt = performance.now()
  let lapAt = startedAt
  return {
    /** Milliseconds since the last lap, or since the start. */
    lap: (): number => {
      const from = lapAt
      lapAt = performance.now()
      return lapAt - from
    },
    /** From the start to the last lap. */
    totalMs: (): number => lapAt - startedAt,
  }
}

/** The clock of one restore, and the host's event-loop delay until `stop` (idempotent). */
function startRestoreTiming() {
  const clock = startLapClock()
  const loopDelay = startEventLoopDelayMonitor()
  return { ...clock, maxEventLoopDelayMs: loopDelay.maxMs, stop: loopDelay.stop }
}

export type ClonePhase = 'restored_paused' | 'gated' | 'serving'

interface CloneBase<P extends ClonePhase> {
  readonly phase: P
  readonly forkId: LabForkId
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
  /** The guest's agent, whose generation the gates have read since the restore. */
  readonly agent: VmGuestAgentTarget
  readonly entropy: TemplateClone
  readonly heap: AttestedCleanS0Heap
}

export interface RestoreCloneInput {
  readonly ports: VmHostPorts
  readonly template: VmTemplate
  /** The `S_0` this fork is asked for: another template never serves it. */
  readonly binding: TemplateBinding
  readonly forkId: LabForkId
  readonly target: VmHealthBudget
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
  const status = await runStateOf(qmp)
  if (status !== 'paused') throw new Error(`the restored machine is ${String(status)}, not paused`)
}

async function runStateOf(qmp: QmpLiveSession): Promise<unknown> {
  const state = qmpValue('query-status', await qmp.execute('query-status', {}))
  return ((state ?? {}) as { status?: unknown }).status
}

/**
 * Start the CPUs of the loaded clone. When the connection was lost around `cont`, nobody knows whether QEMU took it, so
 * the same VM is asked over one new connection: a machine that runs was resumed, a paused one gets its `cont` (which a
 * late first one cannot double: it does nothing to a running machine). QEMU's own refusal, a reply that is no answer, any
 * other machine state and a second loss all reject, and the caller ends the clone.
 */
async function resumeCpus(
  qmp: QmpLiveSession,
  scope: RunScope,
  clone: { readonly forkId: LabForkId; readonly qmpSocket: string },
  signal: AbortSignal,
): Promise<void> {
  const first = await qmp.execute('cont', {})
  if (first.kind === 'ok') return
  if (!qmpConnectionLost(first)) return void qmpValue('cont', first)
  signal.throwIfAborted()
  const lost = first.reason
  try {
    const socket = connect({ path: clone.qmpSocket, signal })
    scope.defer(() => void socket.destroy())
    const again = await openCorrelatedQmpSession(socket, { replyTimeoutMs: QMP_REPLY_TIMEOUT_MS })
    if (again.kind === 'error') throw new Error(`QMP: ${again.reason}`)
    const found = await runStateOf(again.session)
    if (found === 'paused') qmpValue('cont', await again.session.execute('cont', {}))
    else if (found !== 'running') throw new Error(`the machine is ${String(found)}`)
    contRecovered.publish({ by: 1, forkId: clone.forkId, lost, found })
  } catch (err) {
    throw new Error(`QMP cont: ${lost}; over a new connection: ${errorText(err)}`, { cause: err })
  }
}

/**
 * What the resumed guest answers its gates with; one that woke wedged takes the connection and says nothing. A guest whose
 * board has no generation device is sent `cloneGenId` first: until then it shares its siblings' random state.
 */
async function askGuest(
  agent: VmGuestAgentTarget,
  clone: { readonly shape: VmMachineShape; readonly cloneGenId: string },
  signal: AbortSignal,
  target: VmHealthBudget,
) {
  const healthy = vmStepSignal(signal, target)
  try {
    await sendVmGuestGeneration(agent, clone.shape, clone.cloneGenId, healthy)
    const clock = await stepVmGuestClock(agent, healthy)
    return { clock, guestGenId: await readVmGuestGenerationId(agent, healthy) }
  } catch (err) {
    if (signal.aborted || !healthy.aborted) throw err
    throw new Error(`the guest agent never answered: ${errorText(err)}`, { cause: err })
  }
}

/** What one restore came to. */
export type CloneRestore =
  | { readonly kind: 'restored'; readonly clone: PausedClone }
  /** This clone alone failed, and nothing of it is left: the template may well serve the next one. */
  | CloneFailed
  /** The template is not what was sealed for this `S_0`, or cannot be read: no clone will ever wake from it. */
  | { readonly kind: 'template_unusable'; readonly reason: string }

export interface CloneFailed {
  readonly kind: 'clone_failed'
  readonly reason: string
}

/** Whether `open(2)` or `read(2)` failed because this host is short of handles or memory: that says nothing of the file. */
function isHostShortage(err: unknown): boolean {
  const { EMFILE, ENFILE, ENOMEM } = constants.errno
  const errno = -((err as NodeJS.ErrnoException).errno ?? 0) // libuv negates it
  return errno === EMFILE || errno === ENFILE || errno === ENOMEM
}

/** Whether the template is still what was sealed, and what this fork is asked for. Starts nothing. */
async function checkedTemplate({
  template,
  binding,
  signal,
}: RestoreCloneInput): Promise<
  | { readonly kind: 'usable'; readonly vmstateSha256: string }
  | Exclude<CloneRestore, { readonly kind: 'restored' }>
> {
  const want = { ...binding, topologyDigest: topologyDigestOf(template.guest.shape) }
  try {
    const check = await checkTemplate(template, want, signal)
    if (check.kind === 'match') return { kind: 'usable', vmstateSha256: check.vmstateSha256 }
    const reason = `VM clone restore: template identity mismatch on ${check.field}`
    return { kind: 'template_unusable', reason }
  } catch (err) {
    signal.throwIfAborted()
    const kind = isHostShortage(err) ? 'clone_failed' : 'template_unusable'
    return { kind, reason: `VM clone restore: template: ${errorText(err)}` }
  }
}

async function restore(
  input: RestoreCloneInput,
  restoredVmstateSha256: string,
  timing: ReturnType<typeof startRestoreTiming>,
  scope: RunScope,
): Promise<PausedClone> {
  const templateCheck = timing.lap()
  const { ports, template, forkId, target, signal } = input
  const vmId = textOf(forkId) // what names its VM in the lab's record and to its engine
  const { host } = ports
  const { guest, identity } = template
  const files = templateFiles(template.dir)
  const cloneGenId = randomUUID()
  const vm = claimVm(scope, ports, vmId)
  const { overlayDir, socketDir: socketBaseDir, vmToken } = vm
  const overlayDisk = join(overlayDir, 'disk.qcow2')
  await createOverlayDisk(host.qemuImg, { path: overlayDisk, backing: files.disk }, signal)
  const overlay = timing.lap()
  const asked = { vm: { kind: 'copy', forkId }, socketBaseDir, overlayDir } as const
  const relays = await ports.openRelays(asked)
  // `launchVm` registers the end of the VM's processes after this, so they are gone before their sockets are.
  scope.defer(() => relays.close())
  const relaysMs = timing.lap()
  const { pid, qmp, agent, appHostPort } = await launchVm(scope, {
    ...{ host, vm, guest, relays, signal: vmStepSignal(signal, target) },
    machine: {
      ...{ mode: 'restore', ramFile: files.ram, ramWrites: 'private' },
      ...{ overlayDisk, backingDisk: files.disk, generationId: cloneGenId },
    },
  })
  const launch = timing.lap()
  await loadSnapshot(qmp, files.vmstate, vmStepSignal(signal, target))
  const load = timing.lap()
  // Where `launchVm` has QEMU listen.
  const qmpSocket = join(relays.socketDir, 'qmp.sock')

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

  const serve = async (
    gates: CloneGatesReceipt,
    gateMs: Pick<CloneRestoreStepMs, 'continue' | 'guestCheck'>,
  ): Promise<ServingClone> => {
    const { socketDir } = relays
    const engine = await openGuestEngine(scope, {
      ...{ cloneId: vmId, agent, appHostPort, socketDir, env: ports.env },
    })
    const stepMs: CloneRestoreStepMs = {
      ...{ templateCheck, overlay, relays: relaysMs, launch, load },
      ...{ ...gateMs, engine: timing.lap() },
    }
    timing.stop()
    const { templateId } = identity
    served.publish({
      ...{ by: 1, runId: ports.runId, forkId, templateId },
      ...{ restoreMs: timing.totalMs(), stepMs },
      maxEventLoopDelayMs: timing.maxEventLoopDelayMs(),
    })
    return {
      ...{ ...base, phase: 'serving', gates, engine, agent },
      appOrigin: engine.appOrigin,
      entropy: {
        ...{ kind: 'template_clone', templateId, cloneId: vmId },
        vmgenidUuid: gates.cloneGenId,
      },
      heap: attestCleanS0Heap({ kind: 'snapshot_clone', gates }),
    }
  }
  const gate = async (stepSignal: AbortSignal): Promise<GatedClone> => {
    await resumeCpus(qmp, scope, { forkId, qmpSocket }, stepSignal)
    const continueMs = timing.lap()
    // The budget starts here: a `cont` sent again over a new connection has its own reply timeouts.
    const { clock, guestGenId } = await askGuest(
      agent,
      { shape: guest.shape, cloneGenId },
      stepSignal,
      target,
    )
    const gates = attestCloneGates({
      ...{ template: identity, restoredVmstateSha256 },
      ...{ cloneGenId, guestGenId, clock },
    })
    const gateMs = { continue: continueMs, guestCheck: timing.lap() }
    return { ...base, phase: 'gated', gates, serve: once(() => serve(gates, gateMs)) }
  }
  return { ...base, phase: 'restored_paused', gate: once(gate) }
}

/** Restore one clone, paused. Rejects only when the caller aborted or the leftovers could not be removed. */
export async function restoreClone(input: RestoreCloneInput): Promise<CloneRestore> {
  input.signal.throwIfAborted()
  const timing = startRestoreTiming()
  const checked = await checkedTemplate(input).catch((err: unknown) => {
    timing.stop()
    throw err
  })
  if (checked.kind !== 'usable') {
    timing.stop()
    return checked
  }
  const scope = new RunScope()
  scope.defer(timing.stop)
  try {
    const clone = await restore(input, checked.vmstateSha256, timing, scope)
    return { kind: 'restored', clone }
  } catch (err) {
    await scope.dispose()
    input.signal.throwIfAborted()
    return { kind: 'clone_failed', reason: `VM clone restore: ${errorText(err)}` }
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
