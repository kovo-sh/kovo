/**
 * Which containers of a cold Docker fork may answer for it at the run's canary relay (`layer: runtime`). The relay's sink
 * names a sender by its full engine id, and the launch knows its containers by name, so the engine is asked for the ids.
 */
import type { ForkOobPeers } from '../../core/ports/fork-oob-peers.ts'
import { isFullContainerId } from '../sandbox/container-supervisor-contract.ts'
import type { ForkIo, ForkIsolation } from './lab-fork-cloned-server.ts'
import type { ForkBridgePeer } from './lab-fork-pg-bridge.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

/** One full id a line, in the order the containers were named. */
export const FORK_OOB_PEER_FORMAT = '{{.Id}}'

/**
 * The fork's app container and opaque siblings, by the ids the engine gave them; `unattributed` when no bridge of the
 * fork carries the run's own egress sink. Rejects when the engine does not answer one full id for each.
 */
export async function attestForkOobPeers(
  { docker }: Pick<ForkIo['pod'], 'docker'>,
  fork: {
    readonly mode: 'booted' | 'attach'
    readonly peers: readonly Pick<ForkBridgePeer, 'attestedBy'>[]
    readonly containerName: string
    readonly siblings: ForkIsolation['siblings']
  },
  signal: AbortSignal,
): Promise<ForkOobPeers> {
  const isSunk = fork.peers.some(({ attestedBy }) => attestedBy === 'run_egress_sink')
  if (fork.mode !== 'booted' || !isSunk) return { kind: 'unattributed', reason: 'no_egress_sink' }
  const names = [fork.containerName, ...fork.siblings.map(({ container }) => container)]
  const argv = ['inspect', '--type', 'container', '--format', FORK_OOB_PEER_FORMAT, ...names]
  assertSandboxRuleArgv(argv, 'lab')
  const ids = (await docker(argv, signal)).trim().split('\n')
  const containerIds = new Set(ids.filter(isFullContainerId))
  if (ids.length !== names.length || containerIds.size !== names.length)
    throw new Error(
      `lab fork: the engine named no full container id for each of ${names.join(', ')}`,
    )
  return { kind: 'attested', containerIds }
}
