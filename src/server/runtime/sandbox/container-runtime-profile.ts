/**
 * Server-side container runtime profile (c58 M4): what the engine behind the resolved worker endpoint actually is,
 * classified from the ONE cached `docker info --format '{{json .}}'` + `docker version --format '{{json .}}'` pair
 * (`worker-backend-portability.ts`) — never from the CLI binary name. The engine identity is the server's `/version`
 * `Components[].Name` (`Podman Engine` vs `Engine`, the same rule `kovo doctor` applies), or the native Podman
 * `info` shape (`host.security`) the `podman-docker` shim prints. A Podman socket reached through the real Docker
 * CLI answers a Docker-style `info` (`SecurityOptions: name=rootless`), so `info` alone cannot tell rootless Podman
 * from rootless Docker. A VM-backed engine (Docker Desktop, Colima, `podman machine`) is one whose server kernel
 * differs from the host kernel, or any non-Linux host.
 *
 * The profile yields the worker portability plan: which engine CLI drives the worker, how container UID 10001 reaches
 * host-owned mounts, and whether bind mounts need SELinux `:Z` relabeling. Pure: the facade passes the parsed
 * documents and the host facts in.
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

/** Why a daemon probe gave no document. Always transient knowledge: it never names an engine and is never cached. */
export type ProbeUnansweredReason =
  | 'timeout'
  | 'exit_failed'
  | 'spawn_error'
  | 'unparseable'
  | 'no_engine'

/** One `info` / `version` probe: the engine's own JSON document, or why there is none. */
export type ProbeDoc =
  | { readonly kind: 'answered'; readonly doc: Readonly<Record<string, unknown>> }
  | { readonly kind: 'unanswered'; readonly reason: ProbeUnansweredReason }

/** The first JSON object an engine CLI printed (some print one document per line, or a one-entry array). */
export function parseProbeDoc(raw: string): ProbeDoc {
  const text = raw.trim()
  for (const candidate of [text, text.split('\n')[0] ?? '']) {
    let parsed: unknown
    try {
      parsed = JSON.parse(candidate)
    } catch {
      continue // not one whole document: try its first line, else the answer is `unparseable`
    }
    const doc = asRecord(Array.isArray(parsed) ? (parsed as unknown[])[0] : parsed)
    // A Docker client that reaches no engine prints `info` all the same, each field empty or false; before version 29 it
    // exits 0 too.
    if (doc?.ServerVersion === '') return { kind: 'unanswered', reason: 'no_engine' }
    if (doc !== null) return { kind: 'answered', doc }
  }
  return { kind: 'unanswered', reason: 'unparseable' }
}

export type RuntimeClassification =
  | { readonly kind: 'classified'; readonly profile: ContainerRuntimeProfile }
  | {
      readonly kind: 'unclassified'
      readonly reason: 'info_unanswered' | 'unrecognized_shape'
    }
  | {
      readonly kind: 'unclassified'
      readonly reason: 'version_unanswered'
      /** A rootless or SELinux engine: Docker and Podman then need different mount args, so neither may be assumed. */
      readonly engineDecidesMounts: boolean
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

/** `/version` names a `Podman Engine` component (a `docker version` document's `Server`, or a raw `/version` body). */
function podmanEngineReported(version: Readonly<Record<string, unknown>>): boolean {
  const server = asRecord(version.Server) ?? version
  const components = server.Components
  return (
    Array.isArray(components) &&
    components.some(component => asRecord(component)?.Name === 'Podman Engine')
  )
}

/**
 * Classify the `docker info` + `docker version` probe pair. A native Podman `info` names its engine alone; a
 * Docker-style one does not (Podman's compat API prints the same shape), so it stays unclassified until `version`
 * answers. An unanswered probe never selects an engine.
 */
export function classifyContainerRuntime(
  info: ProbeDoc,
  version: ProbeDoc,
  host: RuntimeProfileHost,
): RuntimeClassification {
  if (info.kind === 'unanswered') return { kind: 'unclassified', reason: 'info_unanswered' }
  const podmanHost = asRecord(info.doc.host)
  const podmanSecurity = asRecord(podmanHost?.security)
  if (podmanHost !== null && podmanSecurity !== null) {
    return {
      kind: 'classified',
      profile: {
        engine: 'podman',
        rootless: podmanSecurity.rootless === true,
        selinux: podmanSecurity.selinuxEnabled === true,
        vmBacked: vmBacked(host, str(podmanHost.kernel)),
      },
    }
  }
  if (!Array.isArray(info.doc.SecurityOptions))
    return { kind: 'unclassified', reason: 'unrecognized_shape' }
  const names = securityOptionNames(info.doc.SecurityOptions)
  const rootless = names.has('rootless')
  const selinux = names.has('selinux')
  if (version.kind === 'unanswered') {
    const engineDecidesMounts = rootless || selinux
    return { kind: 'unclassified', reason: 'version_unanswered', engineDecidesMounts }
  }
  return {
    kind: 'classified',
    profile: {
      engine: podmanEngineReported(version.doc) ? 'podman' : 'docker',
      rootless,
      selinux,
      vmBacked: vmBacked(host, str(info.doc.KernelVersion)),
    },
  }
}

/** How non-root container UID 10001 reaches host-owned worker mounts. */
export type WorkerIdentityMapping =
  /** Rootful (or VM file-sharing) engine: the shared host GID via `--group-add` (owner-only hosts need none). */
  | { readonly kind: 'shared_group' }
  /** Rootless Podman: `--userns keep-id:uid=10001,gid=10001` maps the invoking user onto the worker uid/gid. */
  | { readonly kind: 'keep_id' }
  /** No safe mapping exists; the create fails closed with `code` + `detail` (operator guidance). */
  | {
      readonly kind: 'unsupported'
      readonly code: 'ROOTLESS_DOCKER_MOUNT_IDENTITY'
      readonly detail: string
    }

type SharedGroup = Extract<WorkerIdentityMapping, { kind: 'shared_group' }>

/**
 * `cli` is the engine CLI binary that drives every worker argv. Podman-only argv (`--userns keep-id`, `--mount
 * relabel=private`) exist only on the `podman` arm: the Docker CLI rejects them (`invalid USER mode`), so a plan
 * passing them to `docker` is unrepresentable. `bindRelabel: 'private'` = SELinux `:Z` relabel on every bind mount.
 */
export type WorkerPortabilityPlan =
  | {
      readonly cli: 'docker'
      readonly identity: SharedGroup | Extract<WorkerIdentityMapping, { kind: 'unsupported' }>
      readonly bindRelabel: 'none'
    }
  | {
      readonly cli: 'podman'
      readonly identity: SharedGroup | Extract<WorkerIdentityMapping, { kind: 'keep_id' }>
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
  const sharedGroup: SharedGroup = { kind: 'shared_group' }
  if (profile === null) return { cli: 'docker', identity: sharedGroup, bindRelabel: 'none' }
  const remap = profile.rootless && !hostIsWorkerUid
  switch (profile.engine) {
    case 'podman':
      return {
        cli: 'podman',
        identity: remap ? { kind: 'keep_id' } : sharedGroup,
        bindRelabel: profile.selinux ? 'private' : 'none',
      }
    case 'docker':
      // Docker's --mount has no relabel key: only Podman gets relabel=private.
      if (!remap || profile.vmBacked)
        return { cli: 'docker', identity: sharedGroup, bindRelabel: 'none' }
      return {
        cli: 'docker',
        identity: {
          kind: 'unsupported',
          code: 'ROOTLESS_DOCKER_MOUNT_IDENTITY',
          detail:
            'rootless Docker maps worker UID 10001 into the subordinate id range, ' +
            'so host-owned worker mounts are unreadable; use rootless Podman (keep-id), rootful Docker, or a ' +
            'Docker Desktop / VM-backed engine.',
        },
        bindRelabel: 'none',
      }
    default:
      return assertNever(profile.engine)
  }
}

function assertNever(value: never): never {
  throw new Error(`Unhandled container engine ${JSON.stringify(value)}`)
}
