/**
 * pool-podman-probe: rootless Podman cgroup accounting + runtime readiness for the local pool node probe
 * (scripts/lib/pool-disk-quota.mjs `probeLocalDiskAndContainers`, surfaced by `pool-scheduler.mjs status --json`).
 *
 *  - `listLibpodScopes(readdir)`: running rootless Podman containers' cgroup v2 scope dirs under every user
 *    manager (`/sys/fs/cgroup/user.slice/user-<uid>.slice/user@<uid>.service/user.slice/libpod-<64 hex>.scope`;
 *    the sibling `libpod-conmon-<id>.scope` monitor is not a container). They are summed beside the
 *    `docker-*.scope` dirs, so Podman nodes are no longer blind to container RAM. `LIBPOD_SCOPE_GLOB` is the same
 *    layout for the remote POSIX sh probe.
 *  - `probePodmanCgroups(deps)`: fail-closed readiness of the rootless Podman runtime. `ready` only when EVERY
 *    requirement holds: `podman info` reports `host.security.rootless === true` on `cgroupVersion: v2`; the
 *    caller's user manager delegates `memory cpu pids` in its `cgroup.subtree_control`; user namespaces are
 *    enabled; `/etc/subuid` grants the user a range and no two ranges overlap; `podman ps` answers. A requirement
 *    that cannot be read counts as missing. No podman binary on `PATH` -> `absent` (the node has no Podman).
 */
import { spawnSync } from 'node:child_process'
import { accessSync, constants } from 'node:fs'
import { join } from 'node:path'
import { childVerdict, closeExit } from './merge-infra-verdict.mts'
import type { ChildExit } from './merge-infra-verdict.mts'
import { withSessionBus } from './session-bus-env.mts'

const CGROUP_ROOT = '/sys/fs/cgroup'
const CGROUP_USER_SLICE = `${CGROUP_ROOT}/user.slice`
const USER_SLICE_RE = /^user-(\d+)\.slice$/
const LIBPOD_SCOPE_RE = /^libpod-[0-9a-f]{64}\.scope$/
/** Rootless libpod scope dirs as a POSIX sh glob (remote probe parity with `listLibpodScopes`). */
export const LIBPOD_SCOPE_GLOB = `${CGROUP_USER_SLICE}/user-*.slice/user@*.service/user.slice/libpod-*.scope`
/** cgroup v2 controllers rootless containers need delegated to account and bound RAM, CPU and pids. */
const DELEGATED_CONTROLLERS = Object.freeze(['memory', 'cpu', 'pids'])
const MAX_USER_NAMESPACES_PATH = '/proc/sys/user/max_user_namespaces'
const UNPRIVILEGED_USERNS_CLONE_PATH = '/proc/sys/kernel/unprivileged_userns_clone'
const SUBUID_PATH = '/etc/subuid'
/** Wall-clock ceiling of one probe `podman` call (a wedged runtime must not stall the pool probe). */
const PODMAN_PROBE_TIMEOUT_MS = 5000

/** One `podman` invocation: no binary on PATH, successful output, or an unavailable result. */
export type PodmanExec =
  | { readonly kind: 'absent' }
  | { readonly kind: 'output'; readonly stdout: string }
  | { readonly kind: 'unavailable'; readonly detail: string }
export type PodmanRunner = (args: readonly string[]) => PodmanExec

export type PodmanRequirement =
  | 'podman_info'
  | 'rootless'
  | 'cgroup_v2_delegated'
  | 'userns'
  | 'subuid_ranges'
  | 'podman_ps'
export interface PodmanRequirementFailure {
  readonly requirement: PodmanRequirement
  readonly detail: string
}

export type PodmanRuntimeProbe =
  | { readonly kind: 'absent' }
  | {
      readonly kind: 'rejected'
      readonly rootless: boolean
      readonly cgroupV2Delegated: boolean
      readonly runningContainers: number | null
      readonly failures: readonly PodmanRequirementFailure[]
    }
  | {
      readonly kind: 'ready'
      readonly rootless: true
      readonly cgroupV2Delegated: true
      readonly runningContainers: number
    }

export interface PodmanProbeDeps {
  readonly podman: PodmanRunner
  readonly readFile: (path: string) => string
  readonly user: { readonly uid: number; readonly username: string }
}

const errorText = (err: unknown): string =>
  err instanceof Error ? ((err as NodeJS.ErrnoException).code ?? err.message) : String(err)

/** `readdir(dir)`, or [] when the layout is absent/unreadable (no such user manager / no Podman here). */
function listDir(readdir: (path: string) => readonly string[], dir: string): readonly string[] {
  try {
    return readdir(dir)
  } catch {
    return [] // an absent cgroup subtree has no containers to count
  }
}

/** Rootless libpod container scope dirs across every user manager. Never throws. */
export function listLibpodScopes(readdir: (path: string) => readonly string[]): string[] {
  return listDir(readdir, CGROUP_USER_SLICE).flatMap(slice => {
    const uid = USER_SLICE_RE.exec(slice)?.[1]
    if (uid === undefined) return []
    const dir = join(CGROUP_USER_SLICE, slice, `user@${uid}.service`, 'user.slice')
    return listDir(readdir, dir)
      .filter(name => LIBPOD_SCOPE_RE.test(name))
      .map(name => join(dir, name))
  })
}

/** `podman` resolved on `env.PATH` (no PATH or no binary -> every call is `absent`). */
export function localPodmanRunner(env: Readonly<Record<string, string | undefined>>): PodmanRunner {
  const bin = (env.PATH ?? '')
    .split(':')
    .filter(Boolean)
    .map(dir => join(dir, 'podman'))
    .find(path => {
      try {
        accessSync(path, constants.X_OK)
        return true
      } catch {
        return false // not in this PATH entry; keep looking
      }
    })
  if (bin === undefined) return () => ({ kind: 'absent' })
  return args => {
    const r = spawnSync(bin, args, {
      encoding: 'utf8',
      env: withSessionBus(env),
      timeout: PODMAN_PROBE_TIMEOUT_MS,
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    const error: NodeJS.ErrnoException | undefined = r.error
    const exit: ChildExit = error
      ? error.code === 'ETIMEDOUT'
        ? { kind: 'timed_out', detail: errorText(error) }
        : { kind: 'spawn_error', message: errorText(error) }
      : closeExit(r.status, r.signal, '')
    const verdict = childVerdict(exit, `podman ${args[0]}`, code => (code === 0 ? r.stdout : null))
    if (verdict.kind === 'conclusive') return { kind: 'output', stdout: verdict.value }
    const stderr = r.stderr?.trim()
    return { kind: 'unavailable', detail: stderr ? `${verdict.detail}: ${stderr}` : verdict.detail }
  }
}

type ReadResult =
  | { readonly ok: true; readonly text: string }
  | { readonly ok: false; readonly detail: string }
function read(readFile: (path: string) => string, path: string): ReadResult {
  try {
    return { ok: true, text: String(readFile(path)) }
  } catch (err) {
    return { ok: false, detail: `${path}: ${errorText(err)}` }
  }
}

const member = (value: unknown, key: string): unknown =>
  value !== null && typeof value === 'object' ? Reflect.get(value, key) : undefined

/** `podman info` -> rootless + cgroup version facts, or the failure that hid them. */
function podmanInfo(
  exec: Exclude<PodmanExec, { kind: 'absent' }>,
): { rootless: boolean; cgroupVersion: unknown } | PodmanRequirementFailure {
  if (exec.kind === 'unavailable') return { requirement: 'podman_info', detail: exec.detail }
  let doc: unknown
  try {
    doc = JSON.parse(exec.stdout)
  } catch (err) {
    return { requirement: 'podman_info', detail: `unparseable JSON: ${errorText(err)}` }
  }
  const host = member(doc, 'host')
  return {
    rootless: member(member(host, 'security'), 'rootless') === true,
    cgroupVersion: member(host, 'cgroupVersion'),
  }
}

function delegationFailure(
  readFile: (path: string) => string,
  uid: number,
  cgroupVersion: unknown,
): PodmanRequirementFailure | null {
  if (cgroupVersion !== undefined && cgroupVersion !== 'v2')
    return {
      requirement: 'cgroup_v2_delegated',
      detail: `podman cgroupVersion ${String(cgroupVersion)}`,
    }
  const unified = read(readFile, join(CGROUP_ROOT, 'cgroup.controllers'))
  if (!unified.ok)
    return { requirement: 'cgroup_v2_delegated', detail: `not cgroup v2 (${unified.detail})` }
  const path = join(
    CGROUP_USER_SLICE,
    `user-${uid}.slice`,
    `user@${uid}.service`,
    'cgroup.subtree_control',
  )
  const subtree = read(readFile, path)
  if (!subtree.ok) return { requirement: 'cgroup_v2_delegated', detail: subtree.detail }
  const enabled = new Set(subtree.text.split(/\s+/).filter(Boolean))
  const missing = DELEGATED_CONTROLLERS.filter(c => !enabled.has(c))
  return missing.length
    ? { requirement: 'cgroup_v2_delegated', detail: `${path} lacks ${missing.join(' ')}` }
    : null
}

function usernsFailure(readFile: (path: string) => string): PodmanRequirementFailure | null {
  const max = read(readFile, MAX_USER_NAMESPACES_PATH)
  if (!max.ok) return { requirement: 'userns', detail: max.detail }
  if (!(Number(max.text.trim()) > 0))
    return { requirement: 'userns', detail: `${MAX_USER_NAMESPACES_PATH} = ${max.text.trim()}` }
  // The Debian/Arch knob exists only on kernels that carry it; where present it must allow unprivileged userns.
  const clone = read(readFile, UNPRIVILEGED_USERNS_CLONE_PATH)
  return clone.ok && clone.text.trim() !== '1'
    ? { requirement: 'userns', detail: `${UNPRIVILEGED_USERNS_CLONE_PATH} = ${clone.text.trim()}` }
    : null
}

/** `/etc/subuid` must grant `user` >= 1 range and hold no overlapping ranges (fail closed on malformed lines). */
function subuidFailure(
  readFile: (path: string) => string,
  user: PodmanProbeDeps['user'],
): PodmanRequirementFailure | null {
  const file = read(readFile, SUBUID_PATH)
  if (!file.ok) return { requirement: 'subuid_ranges', detail: file.detail }
  const ranges: { owner: string; start: number; count: number }[] = []
  for (const raw of file.text.split('\n')) {
    const line = raw.trim()
    if (!line || line.startsWith('#')) continue
    const [owner = '', start = '', count = '', ...rest] = line.split(':')
    if (!owner || rest.length || !/^\d+$/.test(start) || !/^[1-9]\d*$/.test(count))
      return { requirement: 'subuid_ranges', detail: `malformed ${SUBUID_PATH} line '${line}'` }
    ranges.push({ owner, start: Number(start), count: Number(count) })
  }
  if (!ranges.some(r => r.owner === user.username || r.owner === String(user.uid)))
    return { requirement: 'subuid_ranges', detail: `no ${SUBUID_PATH} range for ${user.username}` }
  const sorted = [...ranges].sort((a, b) => a.start - b.start)
  for (let i = 1; i < sorted.length; i++) {
    const [prev, next] = [sorted[i - 1], sorted[i]]
    if (prev.start + prev.count > next.start)
      return {
        requirement: 'subuid_ranges',
        detail: `${prev.owner}:${prev.start}:${prev.count} overlaps ${next.owner}:${next.start}:${next.count}`,
      }
  }
  return null
}

/** Fail-closed rootless Podman runtime readiness (see module doc). Never throws. */
export function probePodmanCgroups(deps: PodmanProbeDeps): PodmanRuntimeProbe {
  const infoExec = deps.podman(['info', '--format', 'json'])
  if (infoExec.kind === 'absent') return { kind: 'absent' }
  const info = podmanInfo(infoExec)
  const infoFailure = 'requirement' in info ? info : null
  const rootless = 'requirement' in info ? false : info.rootless
  const delegation = delegationFailure(
    deps.readFile,
    deps.user.uid,
    'requirement' in info ? undefined : info.cgroupVersion,
  )
  const psExec = deps.podman(['ps', '-q'])
  const runningContainers =
    psExec.kind === 'output' ? psExec.stdout.split('\n').filter(l => l.trim()).length : null
  const failures = [
    infoFailure,
    infoFailure || rootless
      ? null
      : { requirement: 'rootless' as const, detail: 'host.security.rootless is not true' },
    delegation,
    usernsFailure(deps.readFile),
    subuidFailure(deps.readFile, deps.user),
    runningContainers !== null
      ? null
      : {
          requirement: 'podman_ps' as const,
          detail: psExec.kind === 'unavailable' ? psExec.detail : 'podman vanished',
        },
  ].filter((f): f is PodmanRequirementFailure => f !== null)
  if (failures.length === 0 && rootless && runningContainers !== null)
    return { kind: 'ready', rootless: true, cgroupV2Delegated: true, runningContainers }
  return {
    kind: 'rejected',
    rootless,
    cgroupV2Delegated: delegation === null,
    runningContainers,
    failures,
  }
}
