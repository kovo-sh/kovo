/**
 * What a snapshot-fork guest is made of, before it runs: the image it boots, hashed again right before every capture
 * ({@link assertGuestImageIntact}: the capability probe is only read once per process), and the run's container images.
 *
 * Offline image staging into a snapshot-fork guest: the host engine writes one archive per image and the guest's engine
 * loads it over its forwarded socket, so a guest without internet never pulls. Both argv pass
 * `sandbox-rule-image-stage.ts`. Two engines may name one image differently (a rootless Podman image id is not the id
 * Docker gives the same image), so nothing in the guest is run by a host ref: only by what its own engine loaded.
 */
import { channel } from 'node:diagnostics_channel'
import { rm } from 'node:fs/promises'
import { join } from 'node:path'
import {
  resolveWorkerDockerHost,
  workerDockerCliEnv,
} from '../../sandbox/worker-backend-portability.ts'
import { assertImageStageArgv } from '../sandbox-rule-image-stage.ts'
import type { ImageStageSide } from '../sandbox-rule-image-stage.ts'
import { assertSafeLabImageReference } from '../lab-proxy-spec.ts'
import { errorText, runHostToolCapture } from './vm-guest-engine.ts'
import type { KvmSnapshotHost, VmGuestEngine } from './vm-guest-engine.ts'
import { sha256OfFile } from './vm-template-store.ts'

/** One message per cached image the host's engine could not save, so the guest goes without it: `{ by, image, detail }`. */
const cachedImageNotStaged = channel('lab.fork.snapshot_cached_image_not_staged')

/** Throws unless the guest image still is the one that was pinned. */
export async function assertGuestImageIntact(
  image: KvmSnapshotHost['guestImage'],
  signal: AbortSignal,
): Promise<void> {
  const actual = await sha256OfFile(image.path, signal)
  if (actual !== image.sha256)
    throw new Error(`guest image ${image.path}: SHA-256 ${actual}, want ${image.sha256}`)
}

async function stage(
  argv: readonly string[],
  side: ImageStageSide,
  env: NodeJS.ProcessEnv,
  signal: AbortSignal,
): Promise<string> {
  assertImageStageArgv(argv, side)
  const cliEnv = workerDockerCliEnv(env, resolveWorkerDockerHost(env))
  if (!cliEnv.DOCKER_HOST?.startsWith('unix:///'))
    throw new Error('image staging needs an engine on a local Unix socket')
  return runHostToolCapture(['docker', ...argv], cliEnv, signal)
}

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

/**
 * Copy `images` from the host's engine into the guest's, one archive in `scratchDir` at a time (gone afterwards). One of
 * `cachedImages` the host's engine cannot save is reported and left out: {@link guestImageOf} then knows no ref of it.
 */
export async function stageImagesIntoGuest(input: {
  readonly images: readonly string[]
  readonly cachedImages: readonly string[]
  readonly guest: Pick<VmGuestEngine, 'env'>
  readonly hostEnv: NodeJS.ProcessEnv
  readonly scratchDir: string
  readonly signal: AbortSignal
}): Promise<GuestImages> {
  const { guest, hostEnv, signal } = input
  const needed = new Set(input.images)
  const loaded = new Map<string, string>()
  const archive = join(input.scratchDir, 'image.tar')
  for (const image of new Set([...needed, ...input.cachedImages])) {
    try {
      try {
        await stage(['image', 'save', '--output', archive, image], 'host_engine', hostEnv, signal)
      } catch (err) {
        signal.throwIfAborted()
        if (needed.has(image)) throw err
        cachedImageNotStaged.publish({ by: 1, image, detail: errorText(err) })
        continue
      }
      const load = ['image', 'load', '--input', archive]
      loaded.set(image, loadedImage(await stage(load, 'guest_engine', guest.env, signal), image))
    } finally {
      await rm(archive, { force: true })
    }
  }
  return loaded
}
