/**
 * Docker mount contract probe, shared by `scripts/docker-prod-smoke.sh` (imported by the in-container worker probe) and
 * `scripts/docker-compose-smoke.sh` (CLI inside the compose `kovo` service). Both legs assert against the ONE worker
 * mount table (`MOUNTS`, `src/server/runtime/sandbox/mount-manifest.ts`) instead of hand-copied mount lists:
 *
 *   node scripts/lib/docker-mount-contract-probe.mts --inspect <container> [--scratch-volume <name>]
 *     `docker inspect` a live worker: every mount is a `MOUNTS` target with the manifest's access mode, `/kovo-ipc` is
 *     present, nothing reaches docker.sock, and (DooD) every mount is a subpath of the scratch volume.
 *     -> `MOUNT_CONTRACT_OK mounts=<n>` (exit 0) | `MOUNT_CONTRACT_FAIL <violations>` (exit 1)
 *   node scripts/lib/docker-mount-contract-probe.mts --daemon-profile --image <worker-image>
 *     nonce read/write probe through a throwaway worker container (`probeDaemonMountProfile`).
 *     -> `DAEMON_MOUNT_PROFILE status=ok` (exit 0) | `DAEMON_MOUNT_PROFILE status=mismatch code=<CODE>` (exit 1)
 * Usage errors and probe failures exit 2.
 */
import { execFile } from 'node:child_process'
import { pathToFileURL } from 'node:url'
import { parseArgs } from 'node:util'
import { probeDaemonMountProfile } from '../../src/server/runtime/sandbox/daemon-profile.ts'
import { MOUNTS } from '../../src/server/runtime/sandbox/mount-manifest.ts'

export interface InspectedMount {
  readonly Type?: string
  readonly Name?: string
  readonly Source?: string
  readonly Destination?: string
  readonly RW?: boolean
}

const DOCKER_SOCKET = '/var/run/docker.sock'
const MAX_DOCKER_STDOUT_BYTES = 16 * 1024 * 1024

/** Violations of the worker mount contract for one `docker inspect` object (empty = contract holds). */
export function workerMountContractViolations(
  container: { readonly Mounts?: readonly InspectedMount[] },
  options: { readonly scratchVolume?: string } = {},
): string[] {
  const mounts = container.Mounts ?? []
  const specs = new Map<string, { readonly readonly: boolean }>(
    Object.values(MOUNTS).map(spec => [spec.target, spec]),
  )
  const violations: string[] = []
  for (const mount of mounts) {
    const dest = mount.Destination ?? '<none>'
    if (dest === DOCKER_SOCKET || mount.Source === DOCKER_SOCKET) {
      violations.push('worker can see docker.sock')
      continue
    }
    const spec = specs.get(dest)
    if (!spec) {
      violations.push(`unexpected mount ${dest}`)
      continue
    }
    if (mount.RW === spec.readonly) {
      violations.push(`${dest} must be ${spec.readonly ? 'read-only' : 'writable'}`)
    }
    if (
      options.scratchVolume !== undefined &&
      (mount.Type !== 'volume' || mount.Name !== options.scratchVolume)
    ) {
      violations.push(`${dest} is not a ${options.scratchVolume} volume subpath`)
    }
  }
  if (!mounts.some(m => m.Destination === MOUNTS.ipc.target)) {
    violations.push(`missing ${MOUNTS.ipc.target} mount`)
  }
  return violations
}

/** Throwing form for in-process callers (the prod smoke's `assertHardenedWorker`). */
export function assertWorkerMountContract(
  container: { readonly Mounts?: readonly InspectedMount[] },
  options: { readonly scratchVolume?: string } = {},
): void {
  const violations = workerMountContractViolations(container, options)
  if (violations.length > 0) throw new Error(`worker mount contract: ${violations.join('; ')}`)
}

function dockerCli(args: string[], signal: AbortSignal): Promise<string> {
  return new Promise((resolve, reject) => {
    execFile(
      'docker',
      args,
      { signal, encoding: 'utf8', maxBuffer: MAX_DOCKER_STDOUT_BYTES },
      (error, stdout, stderr) => {
        if (error)
          reject(new Error(`docker ${args[0]} failed: ${String(stderr).trim() || error.message}`))
        else resolve(stdout)
      },
    )
  })
}

async function main(argv: string[]): Promise<number> {
  const { values } = parseArgs({
    args: argv,
    options: {
      inspect: { type: 'string' },
      'scratch-volume': { type: 'string' },
      'daemon-profile': { type: 'boolean', default: false },
      image: { type: 'string' },
    },
    strict: true,
  })
  const signal = AbortSignal.timeout(60_000)
  if (values.inspect !== undefined) {
    const parsed: unknown = JSON.parse(await dockerCli(['inspect', values.inspect], signal))
    const container = Array.isArray(parsed) ? parsed[0] : undefined
    if (!container || typeof container !== 'object')
      throw new Error('docker inspect returned no container')
    const violations = workerMountContractViolations(container, {
      scratchVolume: values['scratch-volume'],
    })
    if (violations.length > 0) {
      console.log(`MOUNT_CONTRACT_FAIL ${violations.join('; ')}`)
      return 1
    }
    console.log(
      `MOUNT_CONTRACT_OK mounts=${(container as { Mounts?: unknown[] }).Mounts?.length ?? 0}`,
    )
    return 0
  }
  if (values['daemon-profile']) {
    if (!values.image) throw new Error('--daemon-profile requires --image <worker-image>')
    const profile = await probeDaemonMountProfile({
      docker: dockerCli,
      image: values.image,
      env: process.env,
      signal,
    })
    if (profile.status === 'ok') {
      console.log('DAEMON_MOUNT_PROFILE status=ok')
      return 0
    }
    console.log(`DAEMON_MOUNT_PROFILE status=mismatch code=${profile.code}`)
    return 1
  }
  throw new Error('expected --inspect <container> or --daemon-profile --image <worker-image>')
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main(process.argv.slice(2)).then(
    code => {
      process.exitCode = code
    },
    (error: unknown) => {
      console.error(
        `docker-mount-contract-probe: ${error instanceof Error ? error.message : String(error)}`,
      )
      process.exitCode = 2
    },
  )
}
