/**
 * Capture a run's healthy `S_0` as a VM template, once per run (`layer: runtime`, Seam Edge `E4`): boot the guest image
 * offline, load the run's images (or start on a disk that has them, `vm-image-layer.ts`), let the caller bring its stack up,
 * then stop the machine and write its whole state with the one `migrate` a session has.
 *
 * The capture maps its RAM file shared, so the guest's RAM is that file; clones map the template's copy of it private.
 * The capture's own file is in memory (`VM_RAM_STAGE`) until QEMU has exited, and nothing is sealed before that. Whatever fails leaves no file, process or claim, and the run forks by cold Docker.
 *
 * Each step that waits on the target (machine start, guest boot, healthy `S_0`, snapshot) gets the target's own
 * `healthTimeoutMs`, and a QMP reply its own timeout. Staging images is the host's work and says nothing about the
 * target's health: like everything else it ends with the caller's signal.
 */
import { randomUUID } from 'node:crypto'
import { channel } from 'node:diagnostics_channel'
import { err, mapResult, ok, tryResultAsync, unwrapOrThrow } from '../../../core/fx/result.ts'
import type { Result } from '../../../core/fx/result.ts'
import { RunScope } from '../../../core/fx/run-scope.ts'
import { vmFileMigrationUri } from '../sandbox-rule-vm.ts'
import { startLapClock } from './vm-clone-materializer.ts'
import {
  awaitVmEnd,
  bootGuest,
  claimTemplateDir,
  claimVm,
  createOverlayDisk,
  errorText,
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
import type { GuestImages, ImageSource, ImageStage } from './vm-image-stage.ts'
import { layerUnusable, openImageLayer, tendImageLayers } from './vm-image-layer.ts'
import type { LayerUnusable, OpenImageLayer } from './vm-image-layer.ts'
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

/**
 * How long each step of one capture took, in order. A step runs from the end of the one before it, so the steps add up to
 * `captureMs`, and what lies between two steps belongs to the first of them.
 */
export interface TemplateCaptureStepMs {
  /** Everything before the guest machine is launched. */
  readonly prepare: number
  /** From the launch until the guest's agent answered and has its generation, and the guest's engine is open. */
  readonly boot: number
  /** Every image saved and loaded, or the refs of the image layer checked. */
  readonly images: number
  /** The caller's stack, and the close of the guest's engine. */
  readonly bringUp: number
  /** Stop, migrate, quit, exit and teardown of the machine. */
  readonly state: number
  readonly keepRam: number
  readonly seal: number
}

/** What the running machine leaves for the seal and for the capture's message. */
interface MachineCaptured {
  readonly topologyDigest: string
  readonly imageStages: readonly ImageStage[]
  readonly stepMs: Pick<TemplateCaptureStepMs, 'prepare' | 'boot' | 'images' | 'bringUp'>
}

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

/** One attempt at a capture: on `layer`, or on the guest image alone. `spentMs` went by before it. */
interface CaptureAttempt {
  readonly templateDir: string
  readonly layer: OpenImageLayer | null
  readonly spentMs: number
}

/** Answers why, when no guest starts on the layer or it lacks one of the images; any other failure rejects. */
async function capture(
  input: CaptureTemplateInput,
  { templateDir, layer, spentMs }: CaptureAttempt,
): Promise<Result<VmTemplate, LayerUnusable>> {
  const { ports, guest, binding, images, cachedImages } = input
  const { host } = ports
  const clock = startLapClock()
  const templateId = `vm-template-${randomUUID()}`
  const templateGenId = randomUUID()
  const files = templateFiles(templateDir)
  const healthy = (): AbortSignal => vmStepSignal(input.signal, input.target)
  const { memoryMiB } = guest.shape
  const storage = await prepareTemplateDir(templateDir, ports.env, input.signal)
  await using ramScope = new RunScope()
  const ramFile = await createCaptureRam(claimTemplateDir(ramScope, ports, VM_RAM_STAGE), memoryMiB)
  await assertGuestImageIntact(host.guestImage, input.signal)
  const backing = layer === null ? host.guestImage.path : layer.disk
  await createOverlayDisk(host.qemuImg, { path: files.disk, backing }, input.signal)

  const machineScope = new RunScope(input.signal)
  let machine: MachineCaptured
  try {
    const vm = claimVm(machineScope, ports, 'base')
    const { overlayDir, socketDir: socketBaseDir } = vm
    const asked = { vm: { kind: 'template', templateId }, socketBaseDir, overlayDir } as const
    const relays = await ports.openRelays(asked)
    machineScope.defer(() => relays.close())
    const prepare = spentMs + clock.lap()
    const boot = () =>
      bootGuest(machineScope, {
        ...{ host, vm, guest, relays, step: healthy },
        machine: {
          ...{ mode: 'capture', ramFile, ramWrites: 'to_file' },
          ...{ overlayDisk: files.disk, backingDisk: backing, generationId: templateGenId },
        },
      })
    const booted =
      layer === null
        ? ok(await boot())
        : await tryResultAsync(boot, cause => layerUnusable('no_boot', cause))
    input.signal.throwIfAborted()
    if (!booted.ok) return err(booted.error)
    const { qmp, agent, appHostPort, ended, topologyDigest } = booted.value
    /** One step of the target's, over at once when its machine ends. */
    const alive = (): AbortSignal => AbortSignal.any([healthy(), ended])
    // The engine's streams end before the machine stops: none may be frozen into the snapshot.
    const staging = await RunScope.run(async engineScope => {
      const engine = await openGuestEngine(engineScope, {
        ...{ cloneId: templateId, agent, appHostPort },
        ...{ socketDir: relays.socketDir, env: ports.env },
      })
      const bootMs = clock.lap()
      const [hostEnv, scratchDir, { signal }] = [ports.env, overlayDir, input]
      const staged = { images, cachedImages, guest: engine, hostEnv, scratchDir, signal }
      const onDisk =
        layer === null
          ? ok(await stageImagesIntoGuest(staged))
          : mapResult(await layer.imagesIn(engine, signal), guestImages => ({
              ...{ guestImages, imageStages: [] },
            }))
      if (!onDisk.ok) return err(onDisk.error)
      const { guestImages, imageStages } = onDisk.value
      const imagesMs = clock.lap()
      await input.bringUpS0(engine, alive(), guestImages)
      return ok({ bootMs, imagesMs, imageStages })
    }, input.signal)
    if (!staging.ok) return err(staging.error)
    const bringUp = clock.lap()
    qmpValue('stop', await qmp.execute('stop', {}))
    const snapshotting = healthy()
    const migrated = await qmp.migrateOnce(vmFileMigrationUri(files.vmstate), snapshotting)
    if (migrated.kind === 'error') throw new Error(`QMP migrate: ${migrated.reason}`)
    qmpValue('quit', await migrated.session.quit())
    await awaitVmEnd(booted.value, snapshotting)
    const { bootMs, imagesMs, imageStages } = staging.value
    machine = {
      ...{ topologyDigest, imageStages },
      stepMs: { prepare, boot: bootMs, images: imagesMs, bringUp },
    }
  } finally {
    await machineScope.dispose()
  }
  const state = clock.lap()
  await keepCapturedRam(ramFile, templateDir, ports.env, input.signal)
  const keepRam = clock.lap()
  const { topologyDigest, imageStages } = machine
  const facts = { templateId, templateGenId, topologyDigest, ...binding }
  const template = await sealTemplate(templateDir, facts, guest, input.signal)
  const stepMs: TemplateCaptureStepMs = { ...machine.stepMs, state, keepRam, seal: clock.lap() }
  const imageSource: ImageSource = { kind: layer === null ? 'loaded' : 'layer' }
  captured.publish({
    ...{ by: 1, runId: ports.runId, templateId, storage, ramBytes: template.ramBytes },
    digest: binding.s0State.kind,
    ...{ captureMs: spentMs + clock.totalMs(), stepMs, imageSource, imageStages },
  })
  return ok(template)
}

/**
 * Capture on the worker's image layer of these images if it has an intact one, else on the guest image. The layer stays
 * held by `files` for as long as the template is there; a refused one is given up, and the capture starts over without it.
 */
async function captureOnImages(
  files: RunScope,
  given: CaptureTemplateInput,
  templateDir: string,
): Promise<VmTemplate> {
  const clock = startLapClock()
  const { ports, signal } = given
  const runnable = await imagesForGuest({
    ...{ arch: ports.host.arch, images: given.images, cachedImages: given.cachedImages },
    ...{ hostEnv: ports.env, signal },
  })
  const input = { ...given, ...runnable }
  let layer = await openImageLayer(files, input)
  const attempt = () => {
    clock.lap()
    return capture(input, { templateDir, layer, spentMs: clock.totalMs() })
  }
  let captured = await attempt()
  if (!captured.ok && layer !== null) {
    await layer.refuse(captured.error)
    layer = null
    captured = await attempt()
  }
  const template = unwrapOrThrow(captured, ({ detail }) => new Error(detail))
  const tending = tendImageLayers({
    ...{ ...input, signal: AbortSignal.any([files.signal, signal]) },
    missing: layer === null,
  })
  // The run's end stops it, and waits only until nothing of it is left.
  files.defer(() => tending)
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
    const template = await captureOnImages(files, input, templateDir)
    return { kind: 'captured', template, dispose: () => files.dispose() }
  } catch (err) {
    await files.dispose()
    signal.throwIfAborted()
    return { kind: 'cold_docker_only', detail: `VM template capture: ${errorText(err)}` }
  }
}
