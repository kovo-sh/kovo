/**
 * Server-side container runtime profile (c58 M4): what the engine behind the resolved worker endpoint actually is,
 * classified from the ONE cached `docker info --format '{{json .}}'` document (`worker-backend-portability.ts`) —
 * never from the CLI binary name. The document's own structure discriminates the engine: Docker-API servers report
 * `SecurityOptions` (`name=rootless`, `name=selinux`), while Podman (native CLI or the `podman-docker` shim) reports
 * `host.security.{rootless,selinuxEnabled}`. A VM-backed engine (Docker Desktop, Colima, `podman machine`) is one
 * whose server kernel differs from the host kernel, or any non-Linux host.
 *
 * The profile yields the worker portability plan: how container UID 10001 reaches host-owned mounts, and whether bind
 * mounts need SELinux `:Z` relabeling. Pure: the facade passes the parsed document and the host facts in.
 */

export type ContainerEngineKind = 'docker' | 'podman'

export interface ContainerRuntimeProfile {
  readonly engine: ContainerEngineKind
  /** Rootless engine: container uids map onto the invoking user's subordinate id range. */
  readonly rootless: boolean
  /** The engine enforces SELinux labels on bind mounts. */
  readonly selinux: boolean
  /** The engine runs in a VM whose file sharing owns host-path ownership mapping. */
  readonly vmBacked: boolean
}

export interface RuntimeProfileHost {
  readonly platform: string
  readonly kernelRelease: string
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null
}

function str(value: unknown): string {
  return typeof value === 'string' ? value : ''
}

function vmBacked(host: RuntimeProfileHost, serverKernel: string): boolean {
  return host.platform !== 'linux' || (serverKernel !== '' && serverKernel !== host.kernelRelease)
}

/** `SecurityOptions` entries (`name=rootless`, `name=seccomp,profile=builtin`, ...) as their `name=` values. */
function securityOptionNames(options: readonly unknown[]): Set<string> {
  const names = new Set<string>()
  for (const entry of options) {
    for (const field of str(entry).split(',')) {
      const [key, value] = field.split('=', 2)
      if (key === 'name' && value) names.add(value)
    }
  }
  return names
}

/**
 * Classify a parsed `docker info` document; null when the daemon was unreachable (`info === null`) or the document
 * has neither the Docker-API nor the Podman shape (the create then proceeds on the rootful default and fails closed
 * with the real engine error).
 */
export function classifyContainerRuntime(
  info: Record<string, unknown> | null,
  host: RuntimeProfileHost,
): ContainerRuntimeProfile | null {
  if (info === null) return null
  const podmanHost = asRecord(info.host)
  const podmanSecurity = asRecord(podmanHost?.security)
  if (podmanHost !== null && podmanSecurity !== null) {
    return {
      engine: 'podman',
      rootless: podmanSecurity.rootless === true,
      selinux: podmanSecurity.selinuxEnabled === true,
      vmBacked: vmBacked(host, str(podmanHost.kernel)),
    }
  }
  if (!Array.isArray(info.SecurityOptions)) return null
  const names = securityOptionNames(info.SecurityOptions)
  return {
    engine: 'docker',
    rootless: names.has('rootless'),
    selinux: names.has('selinux'),
    vmBacked: vmBacked(host, str(info.KernelVersion)),
  }
}

/** How non-root container UID 10001 reaches host-owned worker mounts. */
export type WorkerIdentityMapping =
  /** Rootful (or VM file-sharing) engine: the shared host GID via `--group-add` (owner-only hosts need none). */
  | { readonly kind: 'shared_group' }
  /** Rootless Podman: `--userns keep-id:uid=10001,gid=10001` maps the invoking user onto the worker uid/gid. */
  | { readonly kind: 'keep_id' }
  /** No safe mapping exists; the create fails closed with `detail` (operator guidance). */
  | { readonly kind: 'unsupported'; readonly detail: string }

export interface WorkerPortabilityPlan {
  readonly identity: WorkerIdentityMapping
  /** `private` = SELinux `:Z` relabel (`--mount ...,relabel=private`, Podman) on every bind mount. */
  readonly bindRelabel: 'private' | 'none'
}

/**
 * The worker portability plan for a classified engine. `hostIsWorkerUid`: the server itself runs as UID 10001 (DooD
 * server container), so a rootless daemon maps both onto the same host id and owner-only mounts already line up.
 */
export function workerPortabilityPlan(
  profile: ContainerRuntimeProfile | null,
  hostIsWorkerUid: boolean,
): WorkerPortabilityPlan {
  if (profile === null) return { identity: { kind: 'shared_group' }, bindRelabel: 'none' }
  const bindRelabel = profile.engine === 'podman' && profile.selinux ? 'private' : 'none'
  if (!profile.rootless || hostIsWorkerUid)
    return { identity: { kind: 'shared_group' }, bindRelabel }
  switch (profile.engine) {
    case 'podman':
      return { identity: { kind: 'keep_id' }, bindRelabel }
    case 'docker':
      if (profile.vmBacked) return { identity: { kind: 'shared_group' }, bindRelabel }
      return {
        identity: {
          kind: 'unsupported',
          detail:
            'ROOTLESS_DOCKER_MOUNT_IDENTITY: rootless Docker maps worker UID 10001 into the subordinate id range, ' +
            'so host-owned worker mounts are unreadable; use rootless Podman (keep-id), rootful Docker, or a ' +
            'Docker Desktop / VM-backed engine.',
        },
        bindRelabel,
      }
    default:
      return assertNever(profile.engine)
  }
}

function assertNever(value: never): never {
  throw new Error(`Unhandled container engine ${JSON.stringify(value)}`)
}
