/**
 * The fork template of an attached stack's running primary (`layer: runtime`), read once from the engine's own `inspect`:
 * image, env, entrypoint / cmd, workdir, mounts, networks, cgroup limits, the container port behind the attached origin and
 * the numeric user its forks run as. A document that does not answer one of them throws.
 */
import type { DbPlantExecutor } from './db-plant.ts'
import { attachTmpfsMounts } from './lab-attach-fork-launch.ts'
import type { AttachForkTemplate, AttachMount, PrimaryUser } from './lab-attach-fork-launch.ts'
import { forkOriginBase } from './lab-fork-origin.ts'
import type { ContainerQuota, ContainerQuotas } from './lab-runner-boot.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'
import { attachOriginPort, originPublicationOf } from './target-log-reader.ts'

const asRecord = (value: unknown): Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {}
const asStrings = (value: unknown): string[] =>
  Array.isArray(value) ? value.filter((v): v is string => typeof v === 'string') : []
const asString = (value: unknown): string => (typeof value === 'string' ? value : '')

/** A numeric `uid:gid` string, or null (names, a bare uid, or anything else). */
function numericUidGid(value: string): { uid: number; gid: number } | null {
  const parts = value.split(':')
  if (parts.length !== 2 || parts.some(p => p === '' || [...p].some(c => c < '0' || c > '9')))
    return null
  const [uid, gid] = parts.map(Number) as [number, number]
  return Number.isSafeInteger(uid) && Number.isSafeInteger(gid) ? { uid, gid } : null
}

/** The CFS period in microseconds the kernel runs a `CpuQuota` under when no `CpuPeriod` is set. */
// kovo-cap: physical:LAB_CONTAINER_CPU (the kernel default period: a unit conversion, bounds nothing)
const DEFAULT_CPU_PERIOD_US = 100_000

/** Numeric `HostConfig[key]`, 0 when the engine leaves it out or null (its "not set"); any other value throws. */
function hostConfigNumber(host: Record<string, unknown>, key: string): number {
  const value = host[key] ?? 0
  if (typeof value === 'number' && Number.isFinite(value)) return value
  throw new Error(`lab attach fork: HostConfig.${key} ${JSON.stringify(value)} is not a number`)
}

/** Engines report "no limit" as 0 or a negative number. */
const quotaOf = (amount: number): ContainerQuota =>
  amount > 0 ? { kind: 'limited', amount } : { kind: 'unlimited' }

/** The primary's cgroup limits. CPU is `NanoCpus`, else `CpuQuota / CpuPeriod` (rootless Podman, `--cpu-quota`). */
function primaryQuotas(host: Record<string, unknown>): ContainerQuotas {
  const nanoCpus = hostConfigNumber(host, 'NanoCpus')
  const periodUs = hostConfigNumber(host, 'CpuPeriod')
  const cpus =
    nanoCpus > 0
      ? nanoCpus / 1_000_000_000
      : hostConfigNumber(host, 'CpuQuota') / (periodUs > 0 ? periodUs : DEFAULT_CPU_PERIOD_US)
  return {
    memoryBytes: quotaOf(hostConfigNumber(host, 'Memory')),
    cpus: quotaOf(cpus),
    pids: quotaOf(hostConfigNumber(host, 'PidsLimit')),
  }
}

/** The unprivileged group a fork runs in when its non-root primary runs in group 0 (the sandbox rule refuses gid 0). */
const NON_ROOT_GID = 65532

function run(exec: DbPlantExecutor, argv: string[], signal: AbortSignal): Promise<string> {
  assertSandboxRuleArgv(argv, 'lab')
  return exec.run(argv, signal)
}

/** Container `id`'s template, the one publishing `origin`'s port (an engine fault rejects). */
export async function readAttachForkTemplate(
  exec: DbPlantExecutor,
  id: string,
  origin: string,
  signal: AbortSignal,
): Promise<AttachForkTemplate> {
  const raw = await run(
    exec,
    ['inspect', '--type', 'container', '--format', '{{json .}}', id],
    signal,
  )
  const doc = asRecord(JSON.parse(raw.trim()) as unknown)
  const config = asRecord(doc.Config)
  const settings = asRecord(doc.NetworkSettings)
  const publication = originPublicationOf(settings.Ports, origin)
  if (publication.kind !== 'owns')
    throw new Error(
      `lab attach fork: ${id} publishes no tcp container port behind every address of host port ${attachOriginPort(origin)}`,
    )
  const envEntries = new Map<string, string>()
  for (const entry of asStrings(config.Env)) {
    const eq = entry.indexOf('=')
    if (eq > 0) envEntries.set(entry.slice(0, eq), entry.slice(eq + 1))
  }
  const env = Object.fromEntries(envEntries)
  const mounts: AttachMount[] = []
  for (const m of Array.isArray(doc.Mounts) ? doc.Mounts : []) {
    const mount = asRecord(m)
    const target = asString(mount.Destination)
    const readOnly = mount.RW === false
    if (mount.Type === 'volume')
      mounts.push({ kind: 'volume', name: asString(mount.Name), target, readOnly })
    else if (mount.Type === 'bind')
      mounts.push({ kind: 'bind', source: asString(mount.Source), target, readOnly })
  }
  const host = asRecord(doc.HostConfig)
  const tmpfs = attachTmpfsMounts(doc.Mounts, host.Tmpfs)
  const fullId = asString(doc.Id)
  const name = asString(doc.Name)
  return {
    image: asString(doc.Image),
    primaryContainer: { name: name.startsWith('/') ? name.slice(1) : name, id: fullId },
    env,
    entrypoint: asStrings(config.Entrypoint),
    cmd: asStrings(config.Cmd),
    workdir: asString(config.WorkingDir),
    user: await primaryUser(exec, fullId, asString(config.User), signal),
    quotas: primaryQuotas(host),
    mounts,
    tmpfs,
    networks: Object.keys(asRecord(settings.Networks)),
    internalPort: publication.containerPort,
    originBase: forkOriginBase(origin),
  }
}

async function primaryUser(
  exec: DbPlantExecutor,
  id: string,
  configured: string,
  signal: AbortSignal,
): Promise<PrimaryUser> {
  let ids = numericUidGid(configured)
  if (ids === null) {
    const uid = (await run(exec, ['exec', id, 'id', '-u'], signal)).trim()
    const gid = (await run(exec, ['exec', id, 'id', '-g'], signal)).trim()
    ids = numericUidGid(`${uid}:${gid}`)
    if (ids === null) throw new Error(`lab attach fork: ${id} reported a non-numeric uid:gid`)
  }
  if (ids.uid === 0) return { kind: 'root' }
  // A non-root uid in group 0 keeps its owner uid (and so its file access); only the root group is replaced.
  return { kind: 'non_root', user: `${ids.uid}:${ids.gid === 0 ? NON_ROOT_GID : ids.gid}` }
}
