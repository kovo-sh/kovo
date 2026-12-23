/**
 * The ONE live network an attach fork joins (`layer: runtime`), read from engine facts alone: the primary's sole
 * network; else, when the primary hosts every live DB itself (a single-container stack), its sole network left after
 * dropping each host-attested sidecar network; else the ONE network every live DB container shares with the primary.
 *
 * A sidecar network is one with at least one non-primary member where EVERY non-primary member is a container the
 * operator's sensors descriptor attests in `bridgePeers` (full engine id). An unattested member, or a member-less
 * network, keeps the network an app candidate. Zero or several candidates stay `null` (`attach_network_ambiguous`).
 */
import type { AttachForkTemplate } from './lab-attach-fork-launch.ts'
import type { DbPlantExecutor } from './db-plant.ts'
import { parseNetworkInspectContainers } from './lab-network-inspect.ts'
import type { LabUniverseMembers } from './lab-runner-types.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

export interface AttachForkNetworkInput {
  readonly template: AttachForkTemplate
  readonly live: LabUniverseMembers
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

/** Whether every non-primary member of `network` (at least one) is an attested bridge sidecar. */
async function isAttestedSidecarNetwork(
  exec: DbPlantExecutor,
  network: string,
  input: AttachForkNetworkInput,
): Promise<boolean> {
  const { template, bridgePeerIds, signal } = input
  const raw = await run(
    exec,
    ['network', 'inspect', '--format', '{{json .Containers}}', network],
    signal,
  )
  const listed = parseNetworkInspectContainers(raw)
  if (listed.kind === 'malformed') throw new Error(`network inspect ${network}: ${listed.detail}`)
  const { id, name } = template.primaryContainer
  const others = listed.members.filter(m => m.id !== id && (m.name === '' || m.name !== name))
  return others.length > 0 && others.every(m => bridgePeerIds.has(m.id))
}

/** The fork's live network, or null when still ambiguous. */
export async function resolveAttachForkNetwork(
  exec: DbPlantExecutor,
  input: AttachForkNetworkInput,
): Promise<string | null> {
  const { template: t, live, signal } = input
  if (t.networks.length === 1) return t.networks[0]!
  const isPrimary = (c: string): boolean =>
    c === t.primaryContainer.id || c === t.primaryContainer.name
  const containers = new Set(live.map(conn => conn.container))
  if ([...containers].every(isPrimary)) {
    const candidates: string[] = []
    for (const network of t.networks)
      if (!(await isAttestedSidecarNetwork(exec, network, input))) candidates.push(network)
    return candidates.length === 1 ? candidates[0]! : null
  }
  let network: string | null = null
  for (const container of containers) {
    if (isPrimary(container)) return null
    const raw = await run(
      exec,
      [
        'inspect',
        '--type',
        'container',
        '--format',
        '{{json .NetworkSettings.Networks}}',
        container,
      ],
      signal,
    )
    const parsed = JSON.parse(raw.trim()) as unknown
    const dbNetworks = new Set(Object.keys(isRecord(parsed) ? parsed : {}))
    const shared = t.networks.filter(n => dbNetworks.has(n))
    if (shared.length !== 1 || (network !== null && network !== shared[0])) return null
    network = shared[0]!
  }
  return network
}
