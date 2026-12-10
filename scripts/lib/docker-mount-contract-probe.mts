/**
 * Docker worker mount contract, imported by `scripts/docker-prod-smoke.sh` (in-container worker probe). Asserts a
 * `docker inspect` object against the ONE worker mount table (`MOUNTS`, `src/server/runtime/sandbox/mount-manifest.ts`)
 * instead of hand-copied mount lists: every mount is a `MOUNTS` target with the manifest's access mode, `/kovo-ipc` is
 * present, nothing reaches docker.sock, and (DooD) every mount is a subpath of the scratch volume.
 */
import { MOUNTS } from '../../src/server/runtime/sandbox/mount-manifest.ts'

export interface InspectedMount {
  readonly Type?: string
  readonly Name?: string
  readonly Source?: string
  readonly Destination?: string
  readonly RW?: boolean
}

const DOCKER_SOCKET = '/var/run/docker.sock'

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
