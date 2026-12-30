/**
 * Who a running container's processes really are (`layer: runtime`), read off the host's `/proc`: an image whose entrypoint
 * starts as root and drops to its service user says `root` in every engine document, while the kernel names the uid that
 * writes the data. Only the init process and its descendants count: an engine `exec` (a healthcheck) shares the cgroup but
 * is started from outside, often as another user, and is gone a moment later.
 */
import { readFile, readdir } from 'node:fs/promises'
import { posix } from 'node:path'
import { resolveLabContainerCgroup } from './lab-cgroup-resolver.ts'
import type { HostDockerRunner } from './lab-cgroup-resolver.ts'

/** Numeric effective ids as the container's own user namespace spells them. */
export interface ContainerProcessUser {
  readonly uid: number
  readonly gid: number
}

export interface ContainerProcesses {
  /** One entry per process, the init process first. */
  readonly users: readonly [ContainerProcessUser, ...ContainerProcessUser[]]
  /** TCP ports with a listener reachable from outside the container (loopback-only ones left out), ascending. */
  readonly listening: readonly number[]
}

/** How a freeze reads its host: the cgroup a container's freezer acts on, and the processes in it. */
export interface ContainerHost {
  readonly resolveCgroup: typeof resolveLabContainerCgroup
  readonly processes: (cgroupPath: string, initPid: number) => Promise<ContainerProcesses>
}

const PROC = '/proc'
const CGROUP2 = '/sys/fs/cgroup'

/** A process that exited between its listing and its read. */
function isGone(err: unknown): boolean {
  const code = (err as NodeJS.ErrnoException | null)?.code
  return code === 'ENOENT' || code === 'ESRCH'
}

/** Every pid in the cgroup or below it (an engine may nest the container's own). */
async function cgroupPids(dir: string): Promise<number[]> {
  const pids = (await readFile(posix.join(dir, 'cgroup.procs'), 'utf8')).split('\n')
  const nested = (await readdir(dir, { withFileTypes: true })).filter(entry => entry.isDirectory())
  const below = await Promise.all(nested.map(entry => cgroupPids(posix.join(dir, entry.name))))
  return [...pids.filter(Boolean).map(Number), ...below.flat()]
}

/** `hostId` through a `/proc/<pid>/{uid,gid}_map` (`inside outside count` lines), as the container spells it. */
function insideId(map: string, hostId: number): number {
  for (const line of map.split('\n')) {
    const [inside = NaN, outside = NaN, count = NaN] = line.trim().split(/\s+/).map(Number)
    if (hostId >= outside && hostId < outside + count) return inside + (hostId - outside)
  }
  throw new Error(`host id ${hostId} is not mapped into the container's user namespace`)
}

/** Field `at` of the `<name>:` line of a `/proc/<pid>/status`. */
function statusNumber(status: string, name: string, at: number): number {
  const line = status.split('\n').find(row => row.startsWith(`${name}:`))
  const value = Number(line?.split(/\s+/)[at])
  if (line === undefined || !Number.isSafeInteger(value))
    throw new Error(`/proc status has no readable ${name}`)
  return value
}

interface ProcessRow {
  readonly pid: number
  readonly parent: number
  readonly user: ContainerProcessUser
}

async function processRow(pid: number): Promise<ProcessRow> {
  const read = (file: string) => readFile(posix.join(PROC, String(pid), file), 'utf8')
  const [status, uids, gids] = await Promise.all([read('status'), read('uid_map'), read('gid_map')])
  // Real, effective, saved, fs: the effective id is the second value.
  const uid = insideId(uids, statusNumber(status, 'Uid', 2))
  const gid = insideId(gids, statusNumber(status, 'Gid', 2))
  return { pid, parent: statusNumber(status, 'PPid', 1), user: { uid, gid } }
}

const TCP_LISTEN = '0A'
/** A UDP socket with no peer (`TCP_CLOSE`): it takes a datagram from anyone. A connected one is `01`. */
const UDP_UNCONNECTED = '07'
/** Kernel spellings (little-endian words) of `127.0.0.0/8`, `::1` and `::ffff:127.0.0.0/104`. */
const isLoopback = (address: string): boolean =>
  address.length === 8
    ? address.endsWith('7F')
    : address === '00000000000000000000000001000000' ||
      (address.startsWith('0000000000000000FFFF0000') && address.endsWith('7F'))

/** The non-loopback local ports of a `/proc/<pid>/net/{tcp,udp}{,6}` table whose socket is in state `open`. */
function openPorts(table: string, open: string): number[] {
  return table
    .split('\n')
    .slice(1)
    .flatMap(row => {
      const [, local = '', , state] = row.trim().split(/\s+/)
      const [address = '', port = ''] = local.split(':')
      return state === open && !isLoopback(address) ? [Number.parseInt(port, 16)] : []
    })
}

/** The ports of one protocol open to the network of the namespace `pid` is in, ascending. */
async function openPortsOf(pid: number, protocol: 'tcp' | 'udp'): Promise<number[]> {
  const net = (file: string) => readFile(posix.join(PROC, String(pid), 'net', file), 'utf8')
  const tables = await Promise.all([
    net(protocol),
    // A kernel booted without IPv6 has no such table.
    net(`${protocol}6`).catch((err: unknown) => (isGone(err) ? '' : Promise.reject(err))),
  ])
  const open = protocol === 'tcp' ? TCP_LISTEN : UDP_UNCONNECTED
  return [...new Set(tables.flatMap(table => openPorts(table, open)))].sort((a, b) => a - b)
}

/** What the kernel says a container answers on, or why this host cannot tell. */
export type ContainerOpenPorts =
  | { readonly kind: 'read'; readonly tcp: readonly number[]; readonly udp: readonly number[] }
  | { readonly kind: 'unreadable'; readonly detail: string }

/**
 * The ports other containers reach `container` (a full id) on, whatever its image declares: a loopback-only socket is left
 * out. An unconnected UDP socket counts even when it only sends, since the kernel does not tell the two apart.
 */
export async function containerOpenPorts(
  docker: HostDockerRunner,
  container: string,
  signal: AbortSignal,
): Promise<ContainerOpenPorts> {
  const cgroup = await resolveLabContainerCgroup(docker, container, signal)
  if (cgroup.kind === 'unmapped') return { kind: 'unreadable', detail: cgroup.detail }
  // An engine in another pid namespace reports pids that name unrelated processes here.
  const { cgroupPath, initPid } = cgroup
  if (!cgroupPath.includes(container))
    return { kind: 'unreadable', detail: `pid ${initPid} of this host is not in the container` }
  const [tcp, udp] = await Promise.all([openPortsOf(initPid, 'tcp'), openPortsOf(initPid, 'udp')])
  return { kind: 'read', tcp, udp }
}

async function processesOf(cgroupPath: string, initPid: number): Promise<ContainerProcesses> {
  const init = await processRow(initPid)
  const rows = new Map<number, ProcessRow>()
  for (const pid of await cgroupPids(posix.join(CGROUP2, cgroupPath)))
    try {
      rows.set(pid, await processRow(pid))
    } catch (err) {
      if (!isGone(err)) throw err
    }
  const isOwn = (row: ProcessRow | undefined): boolean =>
    row !== undefined && (row.pid === initPid || isOwn(rows.get(row.parent)))
  const others = [...rows.values()].filter(row => row.pid !== initPid && isOwn(row))
  return {
    users: [init.user, ...others.map(row => row.user)],
    listening: await openPortsOf(initPid, 'tcp'),
  }
}

/** The host Kovo runs on. */
export const LOCAL_CONTAINER_HOST: ContainerHost = {
  resolveCgroup: resolveLabContainerCgroup,
  processes: processesOf,
}
