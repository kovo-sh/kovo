/**
 * Host-side cgroup-v2 identity of a running lab container: the kernfs inode a host eBPF program reads through
 * `bpf_get_current_cgroup_id()` for every task of that container.
 *
 * Path: `docker inspect --format {{.State.Pid}} <container>` (argv admitted by `assertSandboxRuleArgv`) -> the init
 * pid's `/proc/<pid>/cgroup` -> its single unified-hierarchy entry `0::<path>` -> `stat /sys/fs/cgroup<path>` inode.
 * The pid is re-inspected after the read so a container that exited (and a recycled pid) never maps to a foreign
 * cgroup. Anything else fails closed to `unmapped`: a non-Linux host, a stopped container, a cgroup-v1 or hybrid
 * hierarchy, an unreadable `/proc` entry, or a pid that changed under the read.
 *
 * A snapshot-fork guest runs its own engine, whose pids name unrelated processes in the host's `/proc`. Its runner carries
 * {@link ENGINE_ENDPOINT}, so passing it here is a compile error, and one widened to `DockerRunner` on the way is refused
 * before any lookup.
 */
import { readFile, stat } from 'node:fs/promises'
import { posix } from 'node:path'
import type { DockerRunner } from './lab-proxy-spec.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

/** A cgroup-v2 id: the cgroup directory's kernfs inode number as a canonical decimal u64 string. */
export type LabCgroupV2Id = string & { readonly __brand: 'LabCgroupV2Id' }

/** Whose pids an engine reports. */
export type CgroupEngineEndpoint =
  | { readonly kind: 'host' }
  | { readonly kind: 'vm_guest'; readonly forkId: string }

/** Marks a runner of an engine that is not the host's. */
export const ENGINE_ENDPOINT: unique symbol = Symbol('kovo.lab.engine_endpoint')

export type VmGuestDockerRunner = DockerRunner & {
  readonly [ENGINE_ENDPOINT]: Extract<CgroupEngineEndpoint, { kind: 'vm_guest' }>
}
/** Any runner but a marked guest one. */
export type HostDockerRunner = DockerRunner & { readonly [ENGINE_ENDPOINT]?: never }

function engineEndpointOf(docker: DockerRunner): CgroupEngineEndpoint {
  return ENGINE_ENDPOINT in docker
    ? (docker as VmGuestDockerRunner)[ENGINE_ENDPOINT]
    : { kind: 'host' }
}

export type LabCgroupUnmappedReason =
  | 'non_linux'
  | 'guest_engine'
  | 'container_not_running'
  | 'cgroup_v1_or_hybrid'
  | 'proc_unreadable'
  | 'pid_changed'

export type LabCgroupResolution =
  | {
      readonly kind: 'resolved'
      readonly container: string
      readonly cgroupId: LabCgroupV2Id
      /** The cgroup directory below the cgroup-v2 mount. */
      readonly cgroupPath: string
      /** The container's init process, as this host numbers it. */
      readonly initPid: number
    }
  | {
      readonly kind: 'unmapped'
      readonly container: string
      readonly reason: LabCgroupUnmappedReason
      readonly detail: string
    }

const PROC_ROOT = '/proc'
const CGROUP2_ROOT = '/sys/fs/cgroup'

async function inspectInitPid(
  docker: DockerRunner,
  container: string,
  signal: AbortSignal,
): Promise<number> {
  const argv = ['inspect', '--type', 'container', '--format', '{{.State.Pid}}', container]
  assertSandboxRuleArgv(argv, 'lab')
  const pid = Number((await docker(argv, signal, 'lab')).trim())
  return Number.isSafeInteger(pid) && pid > 0 ? pid : 0
}

/** The single `0::<path>` unified entry of a pure cgroup-v2 `/proc/<pid>/cgroup`, else `null` (v1 or hybrid). */
function unifiedCgroupPath(procCgroup: string): string | null {
  const lines = procCgroup.split('\n').filter(line => line.length > 0)
  const only = lines.length === 1 ? lines[0] : undefined
  if (only === undefined || !only.startsWith('0::/')) return null
  const path = only.slice('0::'.length)
  return posix.normalize(path) === path ? path : null
}

/** Resolve one running lab container to its cgroup-v2 id, or the reason it cannot be mapped (never a guess). */
export async function resolveLabContainerCgroup(
  docker: HostDockerRunner,
  container: string,
  signal: AbortSignal,
): Promise<LabCgroupResolution> {
  const unmapped = (reason: LabCgroupUnmappedReason, detail: string): LabCgroupResolution => ({
    kind: 'unmapped',
    container,
    reason,
    detail,
  })
  if (process.platform !== 'linux')
    return unmapped('non_linux', `host platform is ${process.platform}`)
  const endpoint = engineEndpointOf(docker)
  if (endpoint.kind === 'vm_guest')
    return unmapped('guest_engine', `VM fork ${endpoint.forkId}: guest pids are not host pids`)
  const pid = await inspectInitPid(docker, container, signal)
  if (pid === 0) return unmapped('container_not_running', 'docker reports no running init pid')
  let procCgroup: string
  try {
    procCgroup = await readFile(posix.join(PROC_ROOT, String(pid), 'cgroup'), 'utf8')
  } catch (err) {
    return unmapped('proc_unreadable', err instanceof Error ? err.message : String(err))
  }
  const cgroupPath = unifiedCgroupPath(procCgroup)
  if (cgroupPath === null)
    return unmapped(
      'cgroup_v1_or_hybrid',
      `pid ${pid} is not in a single unified cgroup-v2 hierarchy`,
    )
  let ino: bigint
  try {
    ino = (await stat(posix.join(CGROUP2_ROOT, cgroupPath), { bigint: true })).ino
  } catch (err) {
    return unmapped('proc_unreadable', err instanceof Error ? err.message : String(err))
  }
  if ((await inspectInitPid(docker, container, signal)) !== pid)
    return unmapped('pid_changed', `init pid ${pid} changed while its cgroup was read`)
  const cgroupId = ino.toString() as LabCgroupV2Id
  return { kind: 'resolved', container, cgroupId, cgroupPath, initPid: pid }
}
