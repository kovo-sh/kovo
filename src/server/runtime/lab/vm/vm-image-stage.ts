/**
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
import type { VmGuestEngine } from './vm-guest-engine.ts'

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
