/**
 * Image layers (`layer: runtime`): per worker, a guest disk that already holds the container images of a stack, so a capture
 * starts on it instead of copying every image again.
 *
 *   - A layer is a qcow2 overlay on the guest image, written by a guest that only booted, loaded the images and wrote them to
 *     disk. No container of a target ever ran in it.
 *   - Its name is the guest image's SHA-256 and the ids of the images ({@link layerKey}): a rebuilt tag is another layer.
 *   - A stack with an image its run committed (`sandbox-rule-s0-freeze.ts`) has none: that image holds the run's own state, and
 *     no other run has it.
 *   - Beside the disk, {@link layerSchema}: which guest ref has which host image, and the seal (content once, inode afterwards).
 *   - Locks are kernel `flock`s that end with the process that took them. Shared: a capture or template is on the layer.
 *     Exclusive: it is being built or removed. Nobody waits for one: who finds it taken loads the images, or leaves the layer.
 *     The files are keyed by the first byte of a layer's name, so there are at most 256 of them, ever. Two layers on one file
 *     only put off a build or a removal until a later scan.
 *   - What a build leaves before its rename is claimed in the supervisor's ledger under a name of its own: recovery removes it
 *     after a kill like any other VM.
 */
import { createHash, randomBytes, randomUUID } from 'node:crypto'
import { channel } from 'node:diagnostics_channel'
import { chmod, mkdir, readFile, readdir, rename, rm, stat, writeFile } from 'node:fs/promises'
import { dirname, join } from 'node:path'
import { z } from 'zod'
import { err, ok, tryResultAsync } from '../../../core/fx/result.ts'
import type { Result } from '../../../core/fx/result.ts'
import { RunScope } from '../../../core/fx/run-scope.ts'
import { tryHoldLock } from '../lab-fork-freeze-lock.ts'
import { assertSafeLabImageReference } from '../lab-proxy-spec.ts'
import { isS0ImageName } from '../sandbox-rule-s0-freeze.ts'
import { assertVmHostPath } from '../sandbox-rule-vm.ts'
import { startLapClock } from './vm-clone-materializer.ts'
import { openSealedVm } from './vm-clone-relays.ts'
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
  KvmSnapshotHost,
  VmGuestContract,
  VmGuestEngine,
  VmHealthBudget,
  VmHostPorts,
} from './vm-guest-engine.ts'
import {
  assertGuestImageIntact,
  hostHasImages,
  hostImageIds,
  imagesForGuest,
  reportCachedImageNotStaged,
  stageImagesIntoGuest,
} from './vm-image-stage.ts'
import type { GuestImages, HostImageIds } from './vm-image-stage.ts'
import {
  VM_RAM_STAGE,
  createCaptureRam,
  inodeSeal,
  prepareTemplateDir,
  sha256OfFile,
} from './vm-template-store.ts'

/** One message per layer a run could not use: `{ by, runId, reason }`. */
const layerRefused = channel('lab.fork.vm_image_layer_refused')
/** One message per background build that ended: `{ by, runId, outcome, buildMs }`. */
const layerBuild = channel('lab.fork.vm_image_layer_build')

/** What is wrong with a layer: its disk changed or is gone, its map is broken, or no guest starts on it with every image. */
export type LayerRefusal = 'seal' | 'no_disk' | 'map' | 'no_boot' | 'unknown_ref'

/** Why a layer cannot serve: the capture goes on, or starts over, without it. */
export interface LayerUnusable {
  readonly kind: 'layer_unusable'
  readonly reason: LayerRefusal
  /** For the host's log alone: it may name an image. */
  readonly detail: string
}

export const layerUnusable = (reason: LayerRefusal, cause: unknown): LayerUnusable => ({
  ...{ kind: 'layer_unusable', reason, detail: errorText(cause) },
})

/** How a build ended; `taken`: another process builds, removes or uses it. `run_ended`: the scan was over first. */
export interface ImageLayerBuild {
  readonly outcome: 'built' | 'present' | 'taken' | 'run_ended' | 'failed'
  readonly buildMs: number
}

const digest = z.hash('sha256')
const layerSchema = z.strictObject({
  guestImageSha256: digest,
  diskSha256: digest,
  diskSeal: z.string().min(1),
  images: z
    .array(
      z.strictObject({
        image: z.string().min(1),
        id: digest,
        guestImage: z.string().transform(ref => assertSafeLabImageReference(ref, 'guest')),
      }),
    )
    .min(1),
})
type LayerFacts = Readonly<z.infer<typeof layerSchema>>

const layerFiles = (dir: string) => ({
  disk: join(dir, 'layer.qcow2'),
  facts: join(dir, 'layer.json'),
})

/** Beside the guest image they sit on: one file system, and one place per worker. */
const layersDirOf = ({ guestImage }: KvmSnapshotHost): string =>
  assertVmHostPath(join(dirname(guestImage.path), 'layers'), 'image layers')

/** The name of the layer that holds the images `ids` on the guest image `guestImageSha256`. */
function layerKey(guestImageSha256: string, ids: HostImageIds): string {
  const sorted = [...ids.values()].sort()
  return createHash('sha256')
    .update(JSON.stringify([guestImageSha256, ...sorted]))
    .digest('hex')
}

const presentIds = (ids: HostImageIds): readonly (readonly [string, string])[] =>
  [...ids].flatMap(([image, id]) => (id === 'absent' ? [] : [[image, id] as const]))

const lockLayer = (
  scope: RunScope,
  layersDir: string,
  key: string,
  mode: 'shared' | 'exclusive',
): Promise<'held' | 'busy'> =>
  tryHoldLock(scope, join(layersDir, `layer-${key.slice(0, 2)}.lock`), mode, scope.signal)

type LayerReading =
  | { readonly kind: 'intact'; readonly facts: LayerFacts }
  | { readonly kind: 'absent' }
  | { readonly kind: 'bad'; readonly reason: LayerRefusal }

const isMissing = (err: unknown): boolean => (err as NodeJS.ErrnoException).code === 'ENOENT'

/** What is in `dir`; rejects only when the file system fails. */
async function readLayer(dir: string): Promise<LayerReading> {
  const files = layerFiles(dir)
  try {
    await stat(dir)
  } catch (err) {
    if (isMissing(err)) return { kind: 'absent' }
    throw err
  }
  let facts: LayerFacts
  try {
    facts = layerSchema.parse(JSON.parse(await readFile(files.facts, 'utf8')))
  } catch {
    return { kind: 'bad', reason: 'map' }
  }
  try {
    const seal = await inodeSeal(files.disk)
    return seal === facts.diskSeal ? { kind: 'intact', facts } : { kind: 'bad', reason: 'seal' }
  } catch (err) {
    if (isMissing(err)) return { kind: 'bad', reason: 'no_disk' }
    throw err
  }
}

/** The guest's ref of every image the host has, by id: a host ref that was retagged still finds its image. */
function guestImagesIn({ images }: LayerFacts, ids: HostImageIds): GuestImages | null {
  const found = new Map<string, string>()
  for (const [image, id] of presentIds(ids)) {
    const same = images.filter(row => row.id === id)
    const row = same.find(own => own.image === image) ?? same[0]
    if (row === undefined) return null
    found.set(image, row.guestImage)
  }
  return found
}

/** Whether these images can be on a layer: there are any, and no run committed one of them. */
const canBeLayered = ({ images }: Pick<ImageLayerInput, 'images'>): boolean =>
  images.length > 0 && !images.some(isS0ImageName)

/** Remove `key`'s layer if `unwanted` still holds once nobody can be on it. */
async function removeLayer(
  layersDir: string,
  key: string,
  signal: AbortSignal,
  unwanted: () => Promise<boolean>,
): Promise<void> {
  await using scope = new RunScope(signal)
  if ((await lockLayer(scope, layersDir, key, 'exclusive')) === 'busy') return
  if (await unwanted()) await rm(join(layersDir, key), { recursive: true, force: true })
}

const reportRefused = (runId: string, reason: LayerRefusal): void =>
  layerRefused.publish({ by: 1, runId, reason })

/** What a layer is asked for, or built from. */
export interface ImageLayerInput {
  readonly ports: VmHostPorts
  readonly guest: VmGuestContract
  readonly target: VmHealthBudget
  /** Images of the stack, present in the host's engine. */
  readonly images: readonly string[]
  /** Images the stack may need. */
  readonly cachedImages: readonly string[]
  readonly signal: AbortSignal
}

/** An intact layer, held for as long as the scope it was opened in. */
export interface OpenImageLayer {
  readonly disk: string
  /** The guest's ref of each image, unless `engine` does not know one of them. Rejects when `signal` aborted. */
  readonly imagesIn: (
    engine: Pick<VmGuestEngine, 'docker'>,
    signal: AbortSignal,
  ) => Promise<Result<GuestImages, LayerUnusable>>
  /** Let go of the layer, say why, and remove it unless another capture or template is on it. */
  readonly refuse: (why: LayerUnusable) => Promise<void>
}

/** The layer that has the images of the stack, held until `host` ends; `null` when they have to be loaded. */
export async function openImageLayer(
  host: RunScope,
  input: Omit<ImageLayerInput, 'guest' | 'target'>,
): Promise<OpenImageLayer | null> {
  const { ports, signal } = input
  if (!canBeLayered(input)) return null
  const scope = host.child()
  try {
    const { guestImage } = ports.host
    const layersDir = layersDirOf(ports.host)
    const ids = await hostImageIds(input, ports.env, signal)
    const key = layerKey(guestImage.sha256, ids)
    const dir = join(layersDir, key)
    if ((await readLayer(dir)).kind === 'absent') return null
    if ((await lockLayer(scope, layersDir, key, 'shared')) === 'busy') {
      await scope.dispose()
      return null
    }
    const refuse = async ({ reason, detail }: LayerUnusable): Promise<void> => {
      await scope.dispose()
      console.warn(`[lab] VM image layer not used: ${reason}: ${detail}`)
      reportRefused(ports.runId, reason)
      try {
        await removeLayer(layersDir, key, signal, async () => true)
      } catch (err) {
        signal.throwIfAborted()
        console.warn(`[lab] VM image layer not removed: ${errorText(err)}`)
      }
    }
    const reading = await readLayer(dir)
    if (reading.kind === 'absent') {
      await scope.dispose()
      return null
    }
    const guestImages = reading.kind === 'intact' ? guestImagesIn(reading.facts, ids) : null
    if (guestImages === null) {
      const reason = reading.kind === 'bad' ? reading.reason : 'map'
      await refuse(layerUnusable(reason, 'it is not what was sealed'))
      return null
    }
    return {
      disk: layerFiles(dir).disk,
      refuse,
      imagesIn: async (engine, on) => {
        const argv = ['image', 'inspect', '--format', '{{.Id}}', ...new Set(guestImages.values())]
        const known = await tryResultAsync(
          () => engine.docker(argv, on),
          cause => layerUnusable('unknown_ref', cause),
        )
        on.throwIfAborted()
        if (!known.ok) return err(known.error)
        for (const [image, id] of ids)
          if (id === 'absent') reportCachedImageNotStaged(image, "not in the host's engine")
        return ok(guestImages)
      },
    }
  } catch (cause) {
    await scope.dispose()
    signal.throwIfAborted()
    console.warn(`[lab] no VM image layer, loading the images: ${errorText(cause)}`)
    return null
  }
}

/**
 * Have the guest's kernel write everything to its disk: `quit` ends the machine without asking it to. `sync` comes from one
 * of the images just loaded, since the guest is offline; the first that has the program does.
 */
async function syncGuest(
  engine: VmGuestEngine,
  guestImages: GuestImages,
  signal: AbortSignal,
): Promise<void> {
  const failures: string[] = []
  for (const image of new Set(guestImages.values())) {
    const sealed = [
      '--network',
      'none',
      '--read-only',
      '--cap-drop',
      'ALL',
      '--user',
      '65534:65534',
    ]
    const argv = [
      ...['run', '--rm', '--pull', 'never', ...sealed, '--security-opt', 'no-new-privileges'],
      ...['--log-driver', 'none', '--entrypoint', 'sync', image],
    ]
    try {
      await engine.docker(argv, signal)
      return
    } catch (err) {
      signal.throwIfAborted()
      failures.push(errorText(err))
    }
  }
  throw new Error(`no image could sync the guest's disk: ${failures.join('; ')}`)
}

/** Boot a guest on a fresh overlay at `disk`, load `images` into it, and end it once they are on the disk. */
async function loadOntoDisk(
  input: ImageLayerInput,
  disk: string,
  images: readonly string[],
): Promise<GuestImages> {
  const { ports, guest, signal } = input
  const { host, env } = ports
  const step = (): AbortSignal => vmStepSignal(signal, input.target)
  await using scope = new RunScope(signal)
  const ramDir = claimTemplateDir(scope, ports, VM_RAM_STAGE)
  const ramFile = await createCaptureRam(ramDir, guest.shape.memoryMiB)
  await assertGuestImageIntact(host.guestImage, signal)
  const backing = host.guestImage.path
  await createOverlayDisk(host.qemuImg, { path: disk, backing }, signal)
  const vm = claimVm(scope, ports, 'base')
  // Nothing of the run is relayed to it.
  const relays = await openSealedVm({ socketBaseDir: vm.socketDir })
  scope.defer(() => relays.close())
  const launched = await bootGuest(scope, {
    ...{ host, vm, guest, relays, step },
    machine: {
      ...{ mode: 'capture', ramFile, ramWrites: 'to_file' },
      ...{ overlayDisk: disk, backingDisk: backing, generationId: randomUUID() },
    },
  })
  const { qmp, agent, appHostPort } = launched
  const loaded = await RunScope.run(async engineScope => {
    const { socketDir } = relays
    const cloneId = `vm-image-layer-${vm.vmToken}`
    const engine = await openGuestEngine(engineScope, {
      ...{ cloneId, agent, appHostPort, socketDir, env },
    })
    const { guestImages } = await stageImagesIntoGuest({
      ...{ images, cachedImages: [], guest: engine, hostEnv: env },
      ...{ scratchDir: vm.overlayDir, signal },
    })
    await syncGuest(engine, guestImages, signal)
    return guestImages
  }, signal)
  qmpValue('quit', await qmp.execute('quit', {}))
  await awaitVmEnd(launched, step())
  return loaded
}

/**
 * Build the layer of a stack's images unless it is there, or another process is at it. Rejects when the build fails, and then
 * leaves none. Needs nothing of a scan but its `ports`, whose relays it never opens.
 */
export async function buildVmImageLayer(
  given: ImageLayerInput,
): Promise<Extract<ImageLayerBuild['outcome'], 'built' | 'present' | 'taken'>> {
  const { signal } = given
  if (!canBeLayered(given)) throw new Error('no layer holds no image, or one a run committed')
  const { host, env, runId } = given.ports
  const layersDir = layersDirOf(host)
  const { images, cachedImages } = given
  const stack = await imagesForGuest({
    ...{ arch: host.arch, images, cachedImages, hostEnv: env, signal },
  })
  const ids = await hostImageIds(stack, env, signal)
  const present = presentIds(ids)
  const key = layerKey(host.guestImage.sha256, ids)
  const dir = join(layersDir, key)
  await mkdir(layersDir, { recursive: true, mode: 0o700 })

  await using scope = new RunScope(signal)
  if ((await lockLayer(scope, layersDir, key, 'exclusive')) === 'busy') return 'taken'
  const there = await readLayer(dir)
  switch (there.kind) {
    case 'intact':
      return 'present'
    case 'bad':
      reportRefused(runId, there.reason)
      await rm(dir, { recursive: true, force: true })
      break
    case 'absent':
      break
    default:
      there satisfies never
  }
  const ports = { ...given.ports, runId: `image-layer-${randomBytes(8).toString('hex')}` }
  const built = join(claimTemplateDir(scope, ports, layersDir), 'layer')
  await mkdir(built, { mode: 0o700 })
  await prepareTemplateDir(built, env, signal)
  const files = layerFiles(built)
  const input = { ...given, ports }
  const guestImages = await loadOntoDisk(
    input,
    files.disk,
    present.map(([image]) => image),
  )
  // Saved by ref: one that was tagged anew meanwhile is not the image this layer is named after.
  if (layerKey(host.guestImage.sha256, await hostImageIds(stack, env, signal)) !== key)
    throw new Error('an image changed while the layer was built')

  await chmod(files.disk, 0o600)
  const diskSeal = await inodeSeal(files.disk)
  const facts: LayerFacts = {
    ...{ guestImageSha256: host.guestImage.sha256, diskSeal },
    diskSha256: await sha256OfFile(files.disk, signal),
    images: present.map(([image, id]) => ({ image, id, guestImage: guestImages.get(image) ?? '' })),
  }
  const sealed = JSON.stringify(layerSchema.parse(facts))
  await writeFile(files.facts, sealed, { mode: 0o600, flag: 'wx' })
  const sealing = await readLayer(built)
  if (sealing.kind !== 'intact') throw new Error('the layer changed while it was sealed')
  signal.throwIfAborted()
  await rename(built, dir)
  return 'built'
}

/** Remove the layers of another guest image, those with an image the host's engine lost, and broken ones; none in use. */
async function removeStaleLayers({ ports, signal }: ImageLayerInput): Promise<void> {
  const { host, env } = ports
  const layersDir = layersDirOf(host)
  const names = await readdir(layersDir).catch((err: unknown) => {
    if (isMissing(err)) return []
    throw err
  })
  for (const key of names.filter(name => digest.safeParse(name).success)) {
    const unwanted = async (): Promise<boolean> => {
      const reading = await readLayer(join(layersDir, key))
      if (reading.kind !== 'intact') return reading.kind === 'bad'
      const { guestImageSha256, images } = reading.facts
      if (guestImageSha256 !== host.guestImage.sha256) return true
      return !(await hostHasImages([...new Set(images.map(({ id }) => id))], env, signal))
    }
    // Asked first without the lock, which would turn a capture away from a layer that stays.
    if (await unwanted()) await removeLayer(layersDir, key, signal, unwanted)
  }
}

/**
 * What a worker does for its layers once a template is ready: remove the stale ones and, when this stack's is `missing`, build
 * it. Ends with `signal`. Never rejects: whatever fails here changes nothing for the scan.
 */
export async function tendImageLayers(
  input: ImageLayerInput & { readonly missing: boolean },
): Promise<void> {
  const { ports, signal, missing } = input
  if (input.images.length === 0) return
  const warn = (what: string, err: unknown): void => {
    if (!signal.aborted) console.warn(`[lab] VM image layer: ${what}: ${errorText(err)}`)
  }
  await removeStaleLayers(input).catch((err: unknown) => warn('stale ones not removed', err))
  if (!missing || !canBeLayered(input)) return
  const clock = startLapClock()
  let outcome: ImageLayerBuild['outcome']
  try {
    outcome = await buildVmImageLayer(input)
  } catch (err) {
    warn('not built', err)
    outcome = signal.aborted ? 'run_ended' : 'failed'
  }
  layerBuild.publish({ by: 1, runId: ports.runId, outcome, buildMs: clock.lap() })
}
