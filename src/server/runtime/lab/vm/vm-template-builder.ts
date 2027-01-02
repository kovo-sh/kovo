/**
 * Capture a run's healthy `S_0` as a VM template, once per run (`layer: runtime`, Seam Edge `E4`): boot the guest image
 * offline, load the run's images, let the caller bring its stack up, then stop the machine and write its
 * whole state with the one `migrate` a session has.
 *
 * The capture maps its RAM file shared, so the guest's RAM is that file; clones map the template's copy of it private.
 * The capture's own file is in memory (`VM_RAM_STAGE`) until QEMU has exited, and nothing is sealed before that. Whatever fails leaves no file, process or claim, and the run forks by cold Docker.
 *
 * Each step that waits on the target (machine start, guest boot, healthy `S_0`, snapshot) gets the target's own
 * `healthTimeoutMs`, and a QMP reply its own timeout. Staging images is the host's work and says nothing about the
 * target's health: like everything else it ends with the caller's signal.
 */
import { randomBytes, randomUUID } from 'node:crypto'
import { channel } from 'node:diagnostics_channel'
import { once } from 'node:events'
import { mkdirSync, rmSync } from 'node:fs'
import { setTimeout as delay } from 'node:timers/promises'
import { QMP_REPLY_TIMEOUT_MS } from '../../../../../packages/cli/src/runtime/qmp.mjs'
import { RunScope } from '../../../core/fx/run-scope.ts'
import { ownedDirPrefix } from '../../sandbox/owned-shm-dir.ts'
import { vmFileMigrationUri } from '../sandbox-rule-vm.ts'
import { readVmGuestClock, sendVmGuestGeneration } from './vm-guest-agent.ts'
import type { VmGuestAgentTarget } from './vm-guest-agent.ts'
import {
  claimVm,
  createOverlayDisk,
  errorText,
  labVmDir,
  launchVm,
  openGuestEngine,
  qmpValue,
  vmStepSignal,
} from './vm-guest-engine.ts'
import type {
  ColdDockerFallback,
  VmGuestContract,
  VmGuestEngine,
  VmHealthBudget,
  VmHostPorts,
} from './vm-guest-engine.ts'
import { assertGuestImageIntact, imagesForGuest, stageImagesIntoGuest } from './vm-image-stage.ts'
import type { GuestImages } from './vm-image-stage.ts'
import {
  VM_RAM_STAGE,
  createCaptureRam,
  keepCapturedRam,
  prepareTemplateDir,
  sealTemplate,
  templateFiles,
} from './vm-template-store.ts'
import type { TemplateBinding, VmTemplate } from './vm-template-store.ts'

const captured = channel('lab.fork.vm_template_captured')

export interface CaptureTemplateInput {
  readonly ports: VmHostPorts
  readonly guest: VmGuestContract
  /** The `S_0` the stack is started from. */
  readonly binding: TemplateBinding
  readonly target: VmHealthBudget
  /** Images of the stack, present in the host's engine. */
  readonly images: readonly string[]
  /** Images the stack may need, staged where the host's engine has them. */
  readonly cachedImages: readonly string[]
  /**
   * Start the stack on the guest's engine, each image by its ref in `guestImages`, and resolve once it is healthy and its
   * databases answer. Nothing may write to them afterwards: the machine stops as soon as this resolves.
   */
  readonly bringUpS0: (
    engine: VmGuestEngine,
    signal: AbortSignal,
    guestImages: GuestImages,
  ) => Promise<void>
  readonly signal: AbortSignal
}

export type CapturedTemplate = {
  readonly kind: 'captured'
  readonly template: VmTemplate
  /** Remove the template; every clone of it must be gone. */
  readonly dispose: () => Promise<void>
}

/**
 * Wait for the guest's agent; a booting guest drops connections, so each attempt ends with the QMP reply timeout. Throws
 * at once when the machine `ended`.
 */
async function awaitGuestAgent(
  agent: VmGuestAgentTarget,
  ended: AbortSignal,
  signal: AbortSignal,
): Promise<void> {
  let last = 'no attempt ended'
  for (;;) {
    ended.throwIfAborted()
    if (signal.aborted) throw new Error(`the guest agent never answered: ${last}`)
    try {
      const attempt = AbortSignal.any([signal, ended, AbortSignal.timeout(QMP_REPLY_TIMEOUT_MS)])
      return void (await readVmGuestClock(agent, attempt))
    } catch (err) {
      if (!signal.aborted) last = errorText(err)
    }
    await delay(AGENT_RETRY_PAUSE_MS)
  }
}
/** Pause between two dials of a booting guest. */
const AGENT_RETRY_PAUSE_MS = 100

/**
 * Claim a directory of the run's template under `base` and create it; `scope` removes it, then drops the claim. Its name
 * records this process as owner, so the sweep of dead `/dev/shm` dirs removes it once a killed process left it behind.
 */
function claimTemplateDir(scope: RunScope, ports: VmHostPorts, base: string): string {
  const owned = ownedDirPrefix(`${randomBytes(16).toString('hex')}-`)
  const templateDir = labVmDir(base, `${owned}${randomBytes(3).toString('hex')}`)
  const claim = { kind: 'vm_template', templateDir, scope: 'base' } as const
  ports.custody.claimArtifact(ports.runId, claim)
  scope.defer(() => {
    rmSync(templateDir, { recursive: true, force: true })
    ports.custody.releaseArtifact(ports.runId, claim, 'removed')
  })
  mkdirSync(templateDir, { mode: 0o700 })
  return templateDir
}

async function capture(input: CaptureTemplateInput, templateDir: string): Promise<VmTemplate> {
  const { ports, guest, binding } = input
  const { host } = ports
  const startedAt = performance.now()
  const templateId = `vm-template-${randomUUID()}`
  const templateGenId = randomUUID()
  const files = templateFiles(templateDir)
  const healthy = (): AbortSignal => vmStepSignal(input.signal, input.target)
  const { memoryMiB } = guest.shape
  const { images, cachedImages } = await imagesForGuest({
    ...{ arch: host.arch, images: input.images, cachedImages: input.cachedImages },
    ...{ hostEnv: ports.env, signal: input.signal },
  })
  const storage = await prepareTemplateDir(templateDir, ports.env, input.signal)
  await using ramScope = new RunScope()
  const ramFile = await createCaptureRam(claimTemplateDir(ramScope, ports, VM_RAM_STAGE), memoryMiB)
  await assertGuestImageIntact(host.guestImage, input.signal)
  const backing = host.guestImage.path
  await createOverlayDisk(host.qemuImg, { path: files.disk, backing }, input.signal)

  const machineScope = new RunScope(input.signal)
  let topologyDigest: string
  try {
    const vm = claimVm(machineScope, ports, 'base')
    const { overlayDir, socketDir: socketBaseDir } = vm
    const relays = await ports.openRelays({ forkId: templateId, socketBaseDir, overlayDir })
    machineScope.defer(() => relays.close())
    const { qmp, agent, appHostPort, ended, ...launched } = await launchVm(machineScope, {
      ...{ host, vm, guest, relays, signal: healthy() },
      machine: {
        ...{ mode: 'capture', ramFile, ramWrites: 'to_file' },
        ...{ overlayDisk: files.disk, backingDisk: backing, generationId: templateGenId },
      },
    })
    /** One step of the target's, over at once when its machine ends. */
    const alive = (): AbortSignal => AbortSignal.any([healthy(), ended])
    await awaitGuestAgent(agent, ended, healthy())
    await sendVmGuestGeneration(agent, guest.shape, templateGenId, alive())
    // The engine's streams end before the machine stops: none may be frozen into the snapshot.
    await RunScope.run(async engineScope => {
      const engine = await openGuestEngine(engineScope, {
        ...{ cloneId: templateId, agent, appHostPort },
        ...{ socketDir: relays.socketDir, env: ports.env },
      })
      const [hostEnv, scratchDir, { signal }] = [ports.env, overlayDir, input]
      const staged = { images, cachedImages, guest: engine, hostEnv, scratchDir, signal }
      const guestImages = await stageImagesIntoGuest(staged)
      return input.bringUpS0(engine, alive(), guestImages)
    }, input.signal)
    qmpValue('stop', await qmp.execute('stop', {}))
    const snapshotting = healthy()
    const migrated = await qmp.migrateOnce(vmFileMigrationUri(files.vmstate), snapshotting)
    if (migrated.kind === 'error') throw new Error(`QMP migrate: ${migrated.reason}`)
    qmpValue('quit', await migrated.session.quit())
    // It flushes its disk before it exits.
    if (!ended.aborted) await once(ended, 'abort', { signal: snapshotting })
    topologyDigest = launched.topologyDigest
  } finally {
    await machineScope.dispose()
  }
  await keepCapturedRam(ramFile, templateDir, ports.env, input.signal)
  const facts = { templateId, templateGenId, topologyDigest, ...binding }
  const template = await sealTemplate(templateDir, facts, guest, input.signal)
  captured.publish({
    ...{ by: 1, runId: ports.runId, templateId, storage, ramBytes: template.ramBytes },
    digest: binding.s0State.kind,
    captureMs: performance.now() - startedAt,
  })
  return template
}

/** Capture the run's template. Rejects only when the caller aborted or the leftovers could not be removed. */
export async function captureTemplate(
  input: CaptureTemplateInput,
): Promise<CapturedTemplate | ColdDockerFallback> {
  const { ports, signal } = input
  signal.throwIfAborted()
  const files = new RunScope()
  try {
    const templateDir = claimTemplateDir(files, ports, ports.scratchBaseDir)
    const template = await capture(input, templateDir)
    return { kind: 'captured', template, dispose: () => files.dispose() }
  } catch (err) {
    await files.dispose()
    signal.throwIfAborted()
    return { kind: 'cold_docker_only', detail: `VM template capture: ${errorText(err)}` }
  }
}
