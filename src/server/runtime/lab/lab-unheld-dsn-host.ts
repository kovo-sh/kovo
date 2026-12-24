/**
 * Whether a stack that names no database dials one that is only down for the moment (`layer: runtime`): a restarting or
 * recreated DB container is in no running listing, so "no database" is a standing fact only while every container of the
 * primary's compose project is up and every host the stack's env dials is answered on a network its dialer is on.
 */
import { posix } from 'node:path'
import type { DbPlantExecutor } from './db-plant.ts'
import { isUp, labelsOfDoc } from './lab-container-lifecycle.ts'
import { readDsn, shortId } from './lab-db-anchor.ts'
import { LAB_LABELS } from './lab-proxy-spec.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'
import { composeProjectsOf } from './target-log-reader.ts'

const asRecord = (value: unknown): Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {}
const asStrings = (value: unknown): string[] =>
  Array.isArray(value) ? value.filter((s): s is string => typeof s === 'string' && s !== '') : []

/** The engines' default networks (Docker's, Podman's): their DNS answers no container name. */
const NAMELESS_NETWORKS: ReadonlySet<string> = new Set(['bridge', 'podman'])

/** DNS names compare case-insensitively. */
const folded = (names: readonly string[]): Set<string> => new Set(names.map(n => n.toLowerCase()))

interface ListedContainer {
  readonly id: string
  /** Its own name. */
  readonly name: string
  /** Running, and not between two restarts. */
  readonly up: boolean
  readonly composeProjects: readonly string[]
  /** The Kovo run that booted it, if one did. */
  readonly runs: readonly string[]
  /** The names the engine's DNS answers for it on each network it is on, its own included (none on a default one). */
  readonly networks: ReadonlyMap<string, ReadonlySet<string>>
  readonly env: readonly string[]
  /** The names its own `--add-host` entries answer without any container. */
  readonly extraHosts: ReadonlySet<string>
  /** Where its mounts are. */
  readonly mounts: readonly string[]
  /** Changes whenever it starts again. */
  readonly incarnation: string
}

function listedContainer(doc: Record<string, unknown>): ListedContainer {
  const { Id: id, Name: rawName } = doc
  if (typeof id !== 'string' || id === '')
    throw new Error('container engine: an inspected container has no Id')
  const name = typeof rawName === 'string' ? rawName.replace('/', '') : ''
  const own = asStrings([name])
  const up = isUp(doc)
  const labels = labelsOfDoc(doc)
  const endpoints = Object.entries(asRecord(asRecord(doc.NetworkSettings).Networks))
  return {
    id,
    name: name === '' ? shortId(id) : name,
    up,
    composeProjects: composeProjectsOf(labels),
    runs: labels[LAB_LABELS.lab] === '1' ? asStrings([labels[LAB_LABELS.run]]) : [],
    networks: new Map(
      endpoints.map(([key, raw]) => {
        const { NetworkID, Aliases, DNSNames } = asRecord(raw)
        const network = typeof NetworkID === 'string' && NetworkID !== '' ? NetworkID : key
        const names = [...own, ...asStrings(Aliases), ...asStrings(DNSNames)]
        return [network, folded(NAMELESS_NETWORKS.has(key) ? [] : names)]
      }),
    ),
    env: asStrings(asRecord(doc.Config).Env),
    extraHosts: folded(
      asStrings(asRecord(doc.HostConfig).ExtraHosts).map(e => e.split(':')[0] ?? ''),
    ),
    mounts: (Array.isArray(doc.Mounts) ? (doc.Mounts as unknown[]) : [])
      .flatMap(m => asStrings([asRecord(m).Destination]))
      .map(canonicalPath),
    incarnation: JSON.stringify([id, up, asRecord(doc.State).StartedAt, doc.RestartCount]),
  }
}

/** Every container the engine lists, running or not. */
async function listAll(
  exec: Pick<DbPlantExecutor, 'run'>,
  signal: AbortSignal,
): Promise<ListedContainer[]> {
  const ps = ['ps', '--all', '--quiet', '--no-trunc']
  assertSandboxRuleArgv(ps, 'lab')
  const ids = (await exec.run(ps, signal)).split('\n').flatMap(line => line.trim() || [])
  if (ids.length === 0) return []
  const inspect = ['inspect', '--type', 'container', '--format', '{{json .}}', ...ids]
  assertSandboxRuleArgv(inspect, 'lab')
  return (await exec.run(inspect, signal))
    .split('\n')
    .filter(line => line.trim() !== '')
    .map(line => listedContainer(asRecord(JSON.parse(line) as unknown)))
}

const sharesNetwork = (a: ListedContainer, b: ListedContainer): boolean =>
  [...a.networks.keys()].some(network => b.networks.has(network))

/** Whether a running container answers `host` on a network `dialer` is on. */
const answers = (dialer: ListedContainer, host: string, listed: readonly ListedContainer[]) =>
  listed.some(
    c =>
      c.up &&
      [...c.networks].some(([network, names]) => dialer.networks.has(network) && names.has(host)),
  )

export type DsnHostSurvey =
  /** The stack is moving: a container of it is down, or an env value may dial a host nothing answers (value-free `detail`). */
  | { readonly kind: 'unheld'; readonly detail: string }
  /**
   * Everything is up and answered. `incarnations` names each start of the stack's containers and of every one beside
   * them on a network: two equal surveys say that none of them was down in between.
   */
  | { readonly kind: 'held'; readonly incarnations: readonly string[] }

/** `path` without a trailing slash, `/var/run` as the `/run` it links to. */
function canonicalPath(path: string): string {
  const normal = posix.normalize(path)
  const bare = normal.length > 1 && normal.endsWith('/') ? normal.slice(0, -1) : normal
  return bare === '/var/run' || bare.startsWith('/var/run/') ? bare.slice('/var'.length) : bare
}

/** What env `value` of `dialer` names that no running container is known to answer, or null. */
function unheldBy(
  dialer: ListedContainer,
  value: string,
  listed: readonly ListedContainer[],
): string | null {
  const reading = readDsn(value)
  if (reading.kind === 'unread') return 'is no value the host can read every dialed host of'
  if ([...reading.hosts].some(h => !dialer.extraHosts.has(h) && !answers(dialer, h, listed)))
    return 'names a host no running container answers'
  const mounted = reading.paths
    .map(canonicalPath)
    .some(path => dialer.mounts.some(dir => path === dir || path.startsWith(`${dir}/`)))
  return mounted ? 'names a mounted path another container may serve a socket in' : null
}

/**
 * Whether the stack of container `primaryId` is up with every host it dials answered. No env value is presumed
 * harmless: each host one names must be answered by a running container on a network of the dialer whose DNS answers
 * names, or by the dialer's own `--add-host`; a path must be the container's own (a mount can hold another container's
 * socket); and a value that cannot be read whole (`readDsn`) is a gap. So a plain word (`production`) or an external
 * host leaves the stack `unheld` too: nothing tells it from the name of a database container that was removed.
 */
export async function surveyDsnHosts(
  exec: Pick<DbPlantExecutor, 'run'>,
  primaryId: string,
  signal: AbortSignal,
): Promise<DsnHostSurvey> {
  const listed = await listAll(exec, signal)
  const primary = listed.find(c => c.id === primaryId)
  if (primary === undefined) throw new Error(`container ${shortId(primaryId)} is not listed`)
  const inProject = (c: ListedContainer): boolean =>
    c.composeProjects.some(p => primary.composeProjects.includes(p))
  const stopped = listed.find(c => !c.up && (c === primary || inProject(c)))
  if (stopped !== undefined)
    return { kind: 'unheld', detail: `container ${stopped.name} of the stack is not up` }
  const stack = listed.filter(
    c => c === primary || inProject(c) || c.runs.some(r => primary.runs.includes(r)),
  )
  for (const dialer of stack)
    for (const entry of dialer.env) {
      const eq = entry.indexOf('=')
      const why = unheldBy(dialer, entry.slice(eq + 1), listed)
      if (why === null) continue
      const key = eq < 0 ? 'an env entry' : entry.slice(0, eq)
      return { kind: 'unheld', detail: `${key} of ${shortId(dialer.id)} ${why}` }
    }
  const beside = listed.filter(c => stack.includes(c) || stack.some(s => sharesNetwork(s, c)))
  return { kind: 'held', incarnations: beside.map(c => c.incarnation).sort() }
}
