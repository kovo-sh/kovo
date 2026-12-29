/**
 * The ONE live network an attach fork joins (`layer: runtime`), read from engine facts alone: the primary's sole
 * network; else, when the primary hosts every live DB itself (a single-container stack) or the stack has none, its sole
 * network left after dropping each host-attested sidecar network; else the ONE network every live DB container shares with the primary.
 *
 * A sidecar network is one with at least one non-primary member where EVERY non-primary member is a container the
 * operator's sensors descriptor attests in `bridgePeers` (full engine id). An unattested member, or a member-less
 * network, keeps the network an app candidate.
 *
 * Zero or several candidates are `ambiguous` (`attach_network_ambiguous`) only when that is a fact of the standing
 * stack: every candidate then holds a running service of the primary's compose project. A sidecar that restarts leaves
 * its network empty and a `compose run` container joins one for a moment, so those settle nothing (`unsettled`).
 */
import type { AttachForkTemplate } from './lab-attach-fork-launch.ts'
import type { DbPlantExecutor } from './db-plant.ts'
import { standingServiceOf } from './lab-container-lifecycle.ts'
import type { SurveyedContainer } from './lab-container-lifecycle.ts'
import { parseNetworkInspectContainers } from './lab-network-inspect.ts'
import { attestStandingPeers, unsettled } from './lab-s0-forkability.ts'
import type { UnsettledFinding } from './lab-s0-forkability.ts'
import type { ForkSqlState } from './lab-s0-universe.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

export interface AttachForkNetworkInput {
  readonly runId: string
  readonly template: AttachForkTemplate
  readonly sql: ForkSqlState
  /** The run's host-attested external bridge sidecar ids (empty when unattested). */
  readonly bridgePeerIds: ReadonlySet<string>
  readonly signal: AbortSignal
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

async function run(exec: DbPlantExecutor, argv: string[], signal: AbortSignal): Promise<string> {
  assertSandboxRuleArgv(argv, 'lab')
  return exec.run(argv, signal)
}

/** The non-primary members of `network`, by engine id. */
async function otherMembers(
  exec: DbPlantExecutor,
  network: string,
  { template, signal }: AttachForkNetworkInput,
): Promise<string[]> {
  const raw = await run(
    exec,
    ['network', 'inspect', '--format', '{{json .Containers}}', network],
    signal,
  )
  const listed = parseNetworkInspectContainers(raw)
  if (listed.kind === 'malformed') throw new Error(`network inspect ${network}: ${listed.detail}`)
  const { id, name } = template.primaryContainer
  return listed.members
    .filter(m => m.id !== id && (m.name === '' || m.name !== name))
    .map(m => m.id)
}

export type AttachForkNetwork =
  | { readonly kind: 'network'; readonly name: string }
  | { readonly kind: 'ambiguous' }
  | UnsettledFinding

const AMBIGUOUS = { kind: 'ambiguous' } as const
const moving = (detail: string): UnsettledFinding => unsettled('fork_peers_unattested', detail)

/** Container `id`'s document as the engine inspects it now. */
async function inspectDoc(
  exec: DbPlantExecutor,
  id: string,
  signal: AbortSignal,
): Promise<Record<string, unknown>> {
  const argv = ['inspect', '--type', 'container', '--format', '{{json .}}', id]
  const doc = JSON.parse((await run(exec, argv, signal)).trim()) as unknown
  if (!isRecord(doc)) throw new Error(`container engine: inspect of ${id} is not an object`)
  return doc
}

/** `ambiguous` once each group of containers holds a running service of the primary's compose project. */
async function standingAmbiguity(
  exec: DbPlantExecutor,
  { runId, template, signal }: AttachForkNetworkInput,
  groups: readonly { readonly what: string; readonly ids: readonly string[] }[],
): Promise<AttachForkNetwork> {
  for (const { what, ids } of groups) {
    const found: SurveyedContainer[] = []
    try {
      for (const id of ids)
        found.push({
          containerId: id,
          service: standingServiceOf(await inspectDoc(exec, id, signal)),
        })
    } catch (err) {
      signal.throwIfAborted()
      return moving(`${what} is unattested: ${err instanceof Error ? err.message : String(err)}`)
    }
    const fault = 'fork_peers_unattested'
    const primary = template.primaryContainer
    const attested = await attestStandingPeers(exec, { runId, primary, found, fault, signal })
    if (attested.kind === 'unsettled') return moving(`${what}: ${attested.detail}`)
  }
  return AMBIGUOUS
}

/**
 * The one network that is no sidecar's, for a primary that dials no database container. Without a database at all, the
 * networks it shares with a container of the stack come first: an empty one has no name a fork could miss.
 */
async function soleAppNetwork(
  exec: DbPlantExecutor,
  input: AttachForkNetworkInput,
): Promise<AttachForkNetwork> {
  const { template, sql, bridgePeerIds } = input
  const app: { readonly name: string; readonly peers: number; readonly ids: readonly string[] }[] =
    []
  for (const name of template.networks) {
    const others = await otherMembers(exec, name, input)
    const ids = others.filter(id => !bridgePeerIds.has(id))
    if (others.length === 0 || ids.length > 0) app.push({ name, peers: others.length, ids })
  }
  const shared = app.filter(({ peers }) => peers > 0)
  const candidates = sql.kind === 'none' && shared.length > 0 ? shared : app
  const [candidate, ...rest] = candidates
  if (candidate !== undefined && rest.length === 0) return { kind: 'network', name: candidate.name }
  const groups = candidates.map(({ name, ids }) => ({ what: `network ${name}`, ids }))
  return standingAmbiguity(exec, input, groups)
}

/** The fork's live network, or why it has not exactly one. */
export async function resolveAttachForkNetwork(
  exec: DbPlantExecutor,
  input: AttachForkNetworkInput,
): Promise<AttachForkNetwork> {
  const { template: t, sql, signal } = input
  const [only, ...more] = t.networks
  if (only === undefined) return moving('the primary is on no network now')
  if (more.length === 0) return { kind: 'network', name: only }
  const isPrimary = (c: string): boolean =>
    c === t.primaryContainer.id || c === t.primaryContainer.name
  if (sql.kind === 'none') return soleAppNetwork(exec, input)
  const containers = new Set(sql.connections.map(conn => conn.container))
  if ([...containers].every(isPrimary)) return soleAppNetwork(exec, input)
  const others = [...containers].filter(c => !isPrimary(c))
  const ambiguous = (): Promise<AttachForkNetwork> =>
    standingAmbiguity(
      exec,
      input,
      others.map(id => ({ what: `DB container ${id}`, ids: [id] })),
    )
  if (others.length < containers.size) return ambiguous()
  let network: string | null = null
  for (const container of others) {
    const argv = ['inspect', '--type', 'container']
    argv.push('--format', '{{json .NetworkSettings.Networks}}', container)
    const parsed = JSON.parse((await run(exec, argv, signal)).trim()) as unknown
    const dbNetworks = new Set(Object.keys(isRecord(parsed) ? parsed : {}))
    const [shared, ...several] = t.networks.filter(n => dbNetworks.has(n))
    if (shared === undefined) return moving(`DB container ${container} shares no network now`)
    if (several.length > 0 || (network !== null && network !== shared)) return ambiguous()
    network = shared
  }
  return network === null ? moving('no live DB container') : { kind: 'network', name: network }
}
