/**
 * What a snapshot-fork guest is made of, before it runs: the image it boots, hashed again right before every capture
 * ({@link assertGuestImageIntact}: the capability probe is only read once per process), and the run's container images.
 *
 * Offline image staging into a snapshot-fork guest: the host engine writes one archive and the guest's engine loads it
 * over its forwarded socket, so a guest without internet never pulls. Both argv pass `sandbox-rule-image-stage.ts`.
 */
import { rm } from 'node:fs/promises'
import { join } from 'node:path'
import {
  resolveWorkerDockerHost,
  workerDockerCliEnv,
} from '../../sandbox/worker-backend-portability.ts'
import { assertImageStageArgv } from '../sandbox-rule-image-stage.ts'
import type { ImageStageSide } from '../sandbox-rule-image-stage.ts'
import { runHostTool } from './vm-guest-engine.ts'
import type { KvmSnapshotHost, VmGuestEngine } from './vm-guest-engine.ts'
import { sha256OfFile } from './vm-template-store.ts'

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
): Promise<void> {
  assertImageStageArgv(argv, side)
  const cliEnv = workerDockerCliEnv(env, resolveWorkerDockerHost(env))
  if (!cliEnv.DOCKER_HOST?.startsWith('unix:///'))
    throw new Error('image staging needs an engine on a local Unix socket')
  await runHostTool(['docker', ...argv], cliEnv, signal)
}

/** Copy `images` from the host's engine into the guest's; the archive in `scratchDir` is gone afterwards. */
export async function stageImagesIntoGuest(input: {
  readonly images: readonly string[]
  readonly guest: Pick<VmGuestEngine, 'env'>
  readonly hostEnv: NodeJS.ProcessEnv
  readonly scratchDir: string
  readonly signal: AbortSignal
}): Promise<void> {
  const { images, guest, hostEnv, signal } = input
  if (images.length === 0) return
  const archive = join(input.scratchDir, 'images.tar')
  try {
    await stage(['image', 'save', '--output', archive, ...images], 'host_engine', hostEnv, signal)
    await stage(['image', 'load', '--input', archive], 'guest_engine', guest.env, signal)
  } finally {
    await rm(archive, { force: true })
  }
}
