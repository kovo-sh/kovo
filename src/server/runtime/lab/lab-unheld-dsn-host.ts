/**
 * Whether a stack that names no database dials one that is only down for the moment (`layer: runtime`): a restarting or
 * recreated DB container is in no running listing, so "no database" is a standing fact only while every host the
 * stack's env dials is answered.
 */
import type { DbPlantExecutor } from './db-plant.ts'
import { labelsOfDoc } from './lab-container-lifecycle.ts'
import { dsnHosts, shortId } from './lab-db-anchor.ts'
import { LAB_LABELS } from './lab-proxy-spec.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'
import { composeProjectsOf } from './target-log-reader.ts'

const asRecord = (value: unknown): Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {}
const asStrings = (value: unknown): string[] =>
  Array.isArray(value) ? value.filter((s): s is string => typeof s === 'string' && s !== '') : []

interface ListedContainer {
  readonly id: string
  /** Stopped, or between two restarts. */
  readonly down: boolean
  /** The stacks its labels put it in: its compose projects, and the Kovo run that booted it. */
  readonly stacks: readonly string[]
  /** Every name the engine answers for it while it is up: its own, its endpoints' and its compose service's. */
  readonly names: readonly string[]
  readonly env: readonly string[]
  /** The names its own `--add-host` entries answer without any container. */
  readonly extraHosts: readonly string[]
}

function listedContainer(doc: Record<string, unknown>): ListedContainer {
  const { Id: id, Name: name } = doc
  if (typeof id !== 'string' || id === '')
    throw new Error('container engine: an inspected container has no Id')
  const state = asRecord(doc.State)
  const labels = labelsOfDoc(doc)
  const run = labels[LAB_LABELS.lab] === '1' ? asStrings([labels[LAB_LABELS.run]]) : []
  const endpoints = Object.values(asRecord(asRecord(doc.NetworkSettings).Networks)).map(asRecord)
  const own = typeof name === 'string' ? name.replace('/', '') : ''
  return {
    id,
    down: state.Running === false || state.Restarting === true,
    stacks: [...composeProjectsOf(labels).map(p => `compose ${p}`), ...run.map(r => `run ${r}`)],
    names: [
      ...asStrings([own, labels['com.docker.compose.service']]),
      ...endpoints.flatMap(ep => [...asStrings(ep.Aliases), ...asStrings(ep.DNSNames)]),
    ],
    env: asStrings(asRecord(doc.Config).Env),
    extraHosts: asStrings(asRecord(doc.HostConfig).ExtraHosts).map(e => e.split(':')[0] ?? ''),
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

/**
 * A host the stack of container `primaryId` dials that no running container answers for now, as a value-free detail, or
 * null. An env value names one when a stopped or restarting container goes by its host, or when it is a URL whose
 * authority is a single DNS label nothing goes by (only the engine's own DNS answers such a name, so its container is
 * being recreated). A host with a domain, or one the container's own `--add-host` answers, is no container.
 */
export async function unheldDsnHost(
  exec: Pick<DbPlantExecutor, 'run'>,
  primaryId: string,
  signal: AbortSignal,
): Promise<string | null> {
  const listed = await listAll(exec, signal)
  const primary = listed.find(c => c.id === primaryId)
  if (primary === undefined) throw new Error(`container ${shortId(primaryId)} is not listed`)
  const up = new Set(listed.flatMap(c => (c.down ? [] : c.names)))
  const down = new Set(listed.flatMap(c => (c.down ? c.names : [])))
  const stack = listed.filter(c => c === primary || c.stacks.some(s => primary.stacks.includes(s)))
  for (const { id, env, extraHosts } of stack)
    for (const entry of env) {
      const eq = entry.indexOf('=')
      const value = entry.slice(eq + 1)
      for (const host of dsnHosts(value)) {
        if (up.has(host) || extraHosts.includes(host)) continue
        const engineName = value.includes('://') && !host.includes('.') && host !== 'localhost'
        if (down.has(host) || engineName)
          return `${entry.slice(0, eq)} of ${shortId(id)} names a host no running container answers`
      }
    }
  return null
}
