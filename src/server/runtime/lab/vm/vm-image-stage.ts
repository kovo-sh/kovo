/**
 * What a snapshot-fork guest is made of, before it runs: the image it boots, hashed again right before every capture
 * ({@link assertGuestImageIntact}: the capability probe is only read once per process), and the run's container images. One
 * built for another CPU never enters an aarch64 guest, which has no emulator ({@link imagesForGuest}).
 *
 * Offline image staging into a snapshot-fork guest: the host engine writes one archive per image and the guest's engine
 * loads it over its forwarded socket, so a guest without internet never pulls. Both argv pass
 * `sandbox-rule-image-stage.ts`. Two engines may name one image differently (a rootless Podman image id is not the id
 * Docker gives the same image), so nothing in the guest is run by a host ref: only by what its own engine loaded.
 */
import { channel } from 'node:diagnostics_channel'
import { rm, stat } from 'node:fs/promises'
import { join } from 'node:path'
import { z } from 'zod'
import { assertNever } from '../../../../shared/run-status.ts'
import { isErr, tryResultAsync, unwrapOr } from '../../../core/fx/result.ts'
import {
  resolveWorkerDockerHost,
  workerDockerCliEnv,
} from '../../sandbox/worker-backend-portability.ts'
import { assertImageStageArgv } from '../sandbox-rule-image-stage.ts'
import type { ImageStageSide } from '../sandbox-rule-image-stage.ts'
import type { VmArch } from '../sandbox-rule-vm.ts'
import { assertSandboxRuleArgv } from '../sandbox-rule.ts'
import { assertSafeLabImageReference } from '../lab-proxy-spec.ts'
import { startLapClock } from './vm-clone-materializer.ts'
import { errorText, runHostToolCapture } from './vm-guest-engine.ts'
import type { KvmSnapshotHost, VmGuestEngine } from './vm-guest-engine.ts'
import { vmGuestImageProblem } from './vm-guest-image.ts'

/** One message per cached image the guest goes without, unsaved by the host's engine or of another CPU: `{ by, image, detail }`. */
const cachedImageNotStaged = channel('lab.fork.snapshot_cached_image_not_staged')

/** Throws unless the guest image, and the kernel that boots it, still are the ones that were pinned. */
export async function assertGuestImageIntact(
  image: KvmSnapshotHost['guestImage'],
  signal: AbortSignal,
): Promise<void> {
  const problem = await vmGuestImageProblem(image, signal)
  if (problem !== null) throw new Error(`guest image ${problem}`)
}

/** Run an already admitted `argv` on the engine `env` names. */
function engineCli(
  argv: readonly string[],
  env: NodeJS.ProcessEnv,
  signal: AbortSignal,
): Promise<string> {
  const cliEnv = workerDockerCliEnv(env, resolveWorkerDockerHost(env))
  if (!cliEnv.DOCKER_HOST?.startsWith('unix:///'))
    throw new Error('image staging needs an engine on a local Unix socket')
  return runHostToolCapture(['docker', ...argv], cliEnv, signal)
}

async function stage(
  argv: readonly string[],
  side: ImageStageSide,
  env: NodeJS.ProcessEnv,
  signal: AbortSignal,
): Promise<string> {
  assertImageStageArgv(argv, side)
  return engineCli(argv, env, signal)
}

/** The run's images: those its stack needs, and those it may need. */
interface RunImages {
  readonly images: readonly string[]
  readonly cachedImages: readonly string[]
}

/** Throws unless the host's engine says `image` is built for arm64, the one architecture an aarch64 guest is sure to run. */
async function assertArm64Image(
  image: string,
  hostEnv: NodeJS.ProcessEnv,
  signal: AbortSignal,
): Promise<void> {
  const argv = ['image', 'inspect', '--format', '{{.Architecture}}', image]
  assertSandboxRuleArgv(argv, 'lab')
  const architecture = (await engineCli(argv, hostEnv, signal)).trim()
  if (architecture !== 'arm64')
    throw new Error(
      `arch_mismatch: image ${image} is built for "${architecture}", the guest runs arm64`,
    )
}

/**
 * Which of the run's images its guest can run, asked before any VM starts. One the stack needs that is built for another CPU
 * throws `arch_mismatch`, and the run forks by cold Docker; such a cached one is reported and left out. The images of an
 * x86_64 guest are not asked about.
 */
export async function imagesForGuest(
  input: RunImages & {
    readonly arch: VmArch
    readonly hostEnv: NodeJS.ProcessEnv
    readonly signal: AbortSignal
  },
): Promise<RunImages> {
  const { arch, images, hostEnv, signal } = input
  switch (arch) {
    case 'x86_64':
      return { images, cachedImages: input.cachedImages }
    case 'aarch64':
      break
    default:
      return assertNever(arch, 'VM arch')
  }
  const needed = new Set(images)
  for (const image of needed) await assertArm64Image(image, hostEnv, signal)
  const cachedImages: string[] = []
  for (const image of new Set(input.cachedImages)) {
    if (needed.has(image)) continue
    try {
      await assertArm64Image(image, hostEnv, signal)
      cachedImages.push(image)
    } catch (err) {
      signal.throwIfAborted()
      reportCachedImageNotStaged(image, errorText(err))
    }
  }
  return { images, cachedImages }
}

/** The image id the host's engine has for each ref of a stack; `absent` for a cached one it lacks. */
export type HostImageIds = ReadonlyMap<string, string>

/** Engines spell an id with and without its algorithm. */
const imageIdOf = (printed: string): string =>
  z.hash('sha256').parse(printed.trim().replace('sha256:', ''))

/** The id of `image`; rejects when the host's engine has no such image, or does not answer. */
async function hostImageId(
  image: string,
  hostEnv: NodeJS.ProcessEnv,
  signal: AbortSignal,
): Promise<string> {
  const argv = ['image', 'inspect', '--format', '{{.Id}}', image]
  assertSandboxRuleArgv(argv, 'lab')
  return imageIdOf(await engineCli(argv, hostEnv, signal))
}

/** Ask the host's engine for the id of every image of a stack; rejects when one the stack needs has none. */
export async function hostImageIds(
  { images, cachedImages }: RunImages,
  hostEnv: NodeJS.ProcessEnv,
  signal: AbortSignal,
): Promise<HostImageIds> {
  const needed = new Set(images)
  const rows = [...new Set([...needed, ...cachedImages])].map(async image => {
    const ask = () => hostImageId(image, hostEnv, signal)
    if (needed.has(image)) return [image, await ask()] as const
    return [image, unwrapOr(await tryResultAsync(ask, errorText), 'absent')] as const
  })
  const ids = new Map(await Promise.all(rows))
  signal.throwIfAborted()
  return ids
}

/** Whether the host's engine still has every one of `ids`; rejects when it does not answer at all. */
export async function hostHasImages(
  ids: readonly string[],
  hostEnv: NodeJS.ProcessEnv,
  signal: AbortSignal,
): Promise<boolean> {
  const asked = ids.map(id =>
    tryResultAsync(() => hostImageId(`sha256:${id}`, hostEnv, signal), errorText),
  )
  const missing = (await Promise.all(asked)).some(isErr)
  signal.throwIfAborted()
  if (missing) {
    // An engine that is down has no answer either: one that lists its images does.
    const argv = ['image', 'ls', '--quiet']
    assertSandboxRuleArgv(argv, 'lab')
    await engineCli(argv, hostEnv, signal)
  }
  return !missing
}

/** Say that the guest goes without the cached `image`. */
export const reportCachedImageNotStaged = (image: string, detail: string): void =>
  cachedImageNotStaged.publish({ by: 1, image, detail })

/** The guest's own ref of every staged image, by the ref the host's engine knows it under. */
export type GuestImages = ReadonlyMap<string, string>

/** The guest's ref of `image`; throws for one that was never staged. */
export function guestImageOf(images: GuestImages, image: string): string {
  const loaded = images.get(image)
  if (loaded === undefined) throw new Error(`image ${image} was never staged into the guest`)
  return loaded
}

/** The one image `docker image load` says it loaded; none, or several, throws. */
function loadedImage(output: string, image: string): string {
  const refs = new Set(
    output.split('\n').flatMap(line => {
      const [what, ref = ''] = line.split(': ')
      return what === 'Loaded image' || what === 'Loaded image ID' ? [ref.trim()] : []
    }),
  )
  const [ref = '', ...others] = refs
  if (ref === '' || others.length > 0)
    throw new Error(`image ${image}: the guest loaded ${JSON.stringify([...refs])}, not one image`)
  assertSafeLabImageReference(ref, 'guest')
  return ref
}

/** Where a capture's guest had its images from: loaded into it one by one, or already on the disk it started from. */
export type ImageSource = { readonly kind: 'loaded' } | { readonly kind: 'layer' }

/** What moving one image into the guest cost. It never names the image: that can name a customer's app. */
export interface ImageStage {
  readonly saveMs: number
  readonly loadMs: number
  readonly archiveBytes: number
}

/**
 * Copy `images` from the host's engine into the guest's, one archive in `scratchDir` at a time (gone afterwards). One of
 * `cachedImages` the host's engine cannot save is reported and left out: {@link guestImageOf} then knows no ref of it,
 * and `imageStages`, in the order the images were staged, has no entry for it.
 */
export async function stageImagesIntoGuest(input: {
  readonly images: readonly string[]
  readonly cachedImages: readonly string[]
  readonly guest: Pick<VmGuestEngine, 'env'>
  readonly hostEnv: NodeJS.ProcessEnv
  readonly scratchDir: string
  readonly signal: AbortSignal
}): Promise<{ readonly guestImages: GuestImages; readonly imageStages: readonly ImageStage[] }> {
  const { guest, hostEnv, signal } = input
  const needed = new Set(input.images)
  const loaded = new Map<string, string>()
  const imageStages: ImageStage[] = []
  const archive = join(input.scratchDir, 'image.tar')
  for (const image of new Set([...needed, ...input.cachedImages])) {
    const clock = startLapClock()
    try {
      try {
        await stage(['image', 'save', '--output', archive, image], 'host_engine', hostEnv, signal)
      } catch (err) {
        signal.throwIfAborted()
        if (needed.has(image)) throw err
        reportCachedImageNotStaged(image, errorText(err))
        continue
      }
      const saveMs = clock.lap()
      const { size: archiveBytes } = await stat(archive)
      const load = ['image', 'load', '--input', archive]
      loaded.set(image, loadedImage(await stage(load, 'guest_engine', guest.env, signal), image))
      imageStages.push({ saveMs, loadMs: clock.lap(), archiveBytes })
    } finally {
      await rm(archive, { force: true })
    }
  }
  return { guestImages: loaded, imageStages }
}
