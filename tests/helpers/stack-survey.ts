/** What a fork's survey reads of the stack around a live primary: who its bridges carry, who it freezes and what it lost. */
import assert from 'node:assert/strict'
import type { DbPlantExecutor } from '../../src/server/runtime/lab/db-plant.ts'
import type { ClonedServerS0 } from '../../src/server/runtime/lab/lab-fork-cloned-server.ts'
import { LabForkMountCache } from '../../src/server/runtime/lab/lab-fork-mount-cache.ts'
import {
  lostServicesOf,
  siblingNetnsOf,
} from '../../src/server/runtime/lab/lab-fork-netns-peers.ts'
import type { SiblingNetnsOwner } from '../../src/server/runtime/lab/lab-fork-netns-peers.ts'
import { bridgePeersOf } from '../../src/server/runtime/lab/lab-fork-pg-bridge.ts'
import type { ForkBridgePeer } from '../../src/server/runtime/lab/lab-fork-pg-bridge.ts'
import { closeStack } from '../../src/server/runtime/lab/lab-fork-stack-closure.ts'
import type { ClosedStack } from '../../src/server/runtime/lab/lab-fork-stack-closure.ts'
import type { UnsettledFinding } from '../../src/server/runtime/lab/lab-s0-forkability.ts'

interface SurveyInput {
  readonly runId: string
  readonly primary: { readonly name: string; readonly id: string }
  readonly servers?: readonly Pick<ClonedServerS0, 'spec'>[]
  readonly externalBridgePeerIds?: ReadonlySet<string>
  readonly signal: AbortSignal
}

export interface SurveyedStack {
  readonly stack: ClosedStack
  /** Live peers every bridge of a fork carries. */
  readonly peers: readonly ForkBridgePeer[]
  /** Everything its bridges cannot carry (non-empty: no fork). */
  readonly refused: readonly string[]
  /** The siblings a fork needs a frozen copy of, by name, with whose network namespace each runs in. */
  readonly siblings: readonly (readonly [string, SiblingNetnsOwner['kind'], string?])[]
}

export async function surveyStack(
  exec: DbPlantExecutor,
  { runId, primary, servers = [], externalBridgePeerIds = new Set(), signal }: SurveyInput,
): Promise<SurveyedStack | UnsettledFinding> {
  const closure = await closeStack(exec, {
    ...{ runId, primary, externalBridgePeerIds, hostOwnedMounts: [], signal },
    ...{ serverIds: new Set(servers.map(({ spec }) => spec.liveId)) },
    mountCache: new LabForkMountCache(),
  })
  if (closure.kind === 'unsettled') return closure
  const { stack } = closure
  const { peers, refused } = bridgePeersOf(stack, servers)
  const siblings = stack.members
    .filter(({ role }) => role === 'sibling')
    .map(member => {
      const owner = siblingNetnsOf(member, stack)
      return owner.kind === 'sibling'
        ? ([member.name, owner.kind, owner.name] as const)
        : ([member.name, owner.kind] as const)
    })
    .sort(([a], [b]) => a.localeCompare(b))
  const lost = lostServicesOf(stack, externalBridgePeerIds)
  return { stack, peers, refused: [...refused, ...lost], siblings }
}

/** {@link surveyStack} of a stack the engine settles. */
export async function closedSurvey(
  exec: DbPlantExecutor,
  input: SurveyInput,
): Promise<SurveyedStack> {
  const survey = await surveyStack(exec, input)
  assert.ok(!('kind' in survey), JSON.stringify(survey))
  return survey
}
