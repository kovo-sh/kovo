/**
 * Compile-time pins of the sealed-egress core ports. `tsc` checks each `@ts-expect-error`: if a forged judge, ticket or
 * forkability witness ever type-checks, the unused directive fails the typecheck.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { assertNever } from '../src/shared/run-status.ts'
import type {
  AdmittedHop,
  EgressForwardJudge,
  EgressHop,
  EgressVerdict,
  WsConnectPermit,
} from '../src/server/core/ports/egress-judge.ts'
import type {
  AttestedStandingContainer,
  ForkabilityReading,
  ForkableWitness,
  PermanentlyUnforkableWitness,
  StandingTopologyByReason,
  TargetForkability,
} from '../src/server/core/ports/target-forkability.ts'

/** Everything a judge has except its brand, so each rejection below can only be about the brand. */
type JudgeShape = Pick<EgressForwardJudge, 'scope' | 'fence' | 'judge' | 'firstRefusal'>

const refuseAll = async (hop: EgressHop): Promise<EgressVerdict> => ({
  kind: 'refuse',
  code: 'live_principal_write',
  message: 'refused',
  plane: hop.plane,
  voidsRound: true,
})
const shape: JudgeShape = {
  scope: { kind: 'round', runId: 'run-1', roundId: 'round-1' },
  fence: 'live_principal_seal',
  judge: refuseAll,
  firstRefusal: () => null,
}

const standing: AttestedStandingContainer = {
  containerId: 'a'.repeat(64),
  composeProject: 'app-a',
  composeService: 'web',
  composeOneOff: false,
}

test('the ports are type-only modules', async () => {
  assert.deepEqual(Object.keys(await import('../src/server/core/ports/egress-judge.ts')), [])
  assert.deepEqual(Object.keys(await import('../src/server/core/ports/target-forkability.ts')), [])
})

test('only a minted value is an EgressForwardJudge', () => {
  const takesJudge = (judge: EgressForwardJudge): EgressForwardJudge => judge

  // @ts-expect-error an `{ admit }` fake is not a judge
  takesJudge({ admit: () => null })
  // @ts-expect-error a complete but unbranded object is not a judge
  takesJudge(shape)
  // @ts-expect-error spreading a raw object adds no brand
  takesJudge({ ...shape })
  // @ts-expect-error spreading a raw function adds no brand
  takesJudge({ ...refuseAll, ...shape })
  // @ts-expect-error a positional callback is not a judge
  takesJudge(refuseAll)

  const minted = shape as EgressForwardJudge
  // @ts-expect-error a spread of a real judge loses the brand, so its `judge` cannot be swapped out
  takesJudge({ ...minted, judge: refuseAll })
  assert.equal(takesJudge(minted), shape)
})

test('a judge answers with a verdict, and only a minted ticket admits', () => {
  // @ts-expect-error null is not a verdict
  const nullJudge: EgressForwardJudge['judge'] = async () => null
  // @ts-expect-error a bare hop is not an admission ticket
  const ticketOf = (hop: EgressHop): AdmittedHop => ({ hop })
  // @ts-expect-error a permit cannot be written by hand
  const permit: WsConnectPermit = { authority: 'app-a.test:443' }
  assert.deepEqual(
    [typeof nullJudge, typeof ticketOf, typeof permit],
    ['function', 'function', 'object'],
  )
})

/** Exhaustive over both arms and every topology: a new one fails `tsc` here. */
function describeForkability(value: TargetForkability): string {
  switch (value.kind) {
    case 'forkable':
      return `forkable@${value.s0Epoch}`
    case 'permanently_unforkable': {
      const { topology } = value
      switch (topology.kind) {
        case 'no_lab_bound':
        case 'host_native_loopback':
          return `${value.standingReason}:${topology.kind}`
        case 'several_compose_projects':
          return `${value.standingReason}:${topology.projects.map(p => p.project).join('+')}`
        case 'primary':
          return `${value.standingReason}:${topology.primary.containerId.slice(0, 4)}`
        case 'primary_with_peers':
          return `${value.standingReason}:${topology.peers.length} peer(s)`
        default:
          return assertNever(topology)
      }
    }
    default:
      return assertNever(value)
  }
}

test('TargetForkability is exhaustive and each standing reason carries its topology', () => {
  const forkable = { kind: 'forkable', s0Epoch: 'e1' } as ForkableWitness
  const peers = {
    kind: 'permanently_unforkable',
    standingReason: 'fork_peers_unreachable',
    topology: { kind: 'primary_with_peers', primary: standing, peers: [standing] },
  } as unknown as PermanentlyUnforkableWitness
  assert.equal(describeForkability(forkable), 'forkable@e1')
  assert.equal(describeForkability(peers), 'fork_peers_unreachable:1 peer(s)')

  const takesUnforkable = (witness: PermanentlyUnforkableWitness): string => witness.standingReason
  // @ts-expect-error a forkable target never licenses a live round
  takesUnforkable(forkable)
  type Unminted = Pick<
    Extract<PermanentlyUnforkableWitness, { standingReason: 'run_has_no_lab' }>,
    'kind' | 'standingReason' | 'topology'
  >
  const unminted: Unminted = {
    kind: 'permanently_unforkable',
    standingReason: 'run_has_no_lab',
    topology: { kind: 'no_lab_bound' },
  }
  // @ts-expect-error a complete witness without the S_0 attestation is forged
  takesUnforkable(unminted)

  // @ts-expect-error a transient fault is never an attested value
  const reading: ForkabilityReading = { kind: 'attested', fault: 'fork_peers_unattested' }
  assert.ok(reading)
})

test('a one-off compose container is never standing topology', () => {
  // @ts-expect-error a `compose run` container leaves on its own
  const oneOff: AttestedStandingContainer = { ...standing, composeOneOff: true }
  const unread: Omit<AttestedStandingContainer, 'composeOneOff'> & { composeOneOff: boolean } =
    oneOff
  // @ts-expect-error an unchecked one-off label does not attest a standing container
  const unchecked: AttestedStandingContainer = unread

  type Peers = StandingTopologyByReason['fork_peers_unreachable']
  // @ts-expect-error unreachable peers need at least one standing peer
  const noPeers: Peers = { kind: 'primary_with_peers', primary: standing, peers: [] }
  // @ts-expect-error the primary alone does not prove an unreachable peer
  const primaryOnly: Peers = { kind: 'primary', primary: standing }

  // @ts-expect-error a peer no compose project and service name is not standing
  const unlabelled: AttestedStandingContainer = {
    containerId: 'c'.repeat(64),
    composeOneOff: false,
  }
  const { composeService: _service, ...projectOnly } = standing
  // @ts-expect-error a project without a service is not enough
  const noService: AttestedStandingContainer = projectOnly
  // @ts-expect-error nor may the primary beside standing peers be unlabelled
  const strayPrimary: Peers = { kind: 'primary_with_peers', primary: unread, peers: [standing] }
  // The primary alone proves its own facts, whoever launched it.
  const booted: StandingTopologyByReason['sqlite_root_owned'] = {
    kind: 'primary',
    primary: { containerId: 'd'.repeat(64), composeOneOff: false },
  }
  assert.ok(unlabelled && noService && strayPrimary && booted)

  type Unresolvable = StandingTopologyByReason['attach_target_unresolvable']
  const project = { project: 'app-a', container: standing }
  // @ts-expect-error one compose project resolves
  const oneProject: Unresolvable = { kind: 'several_compose_projects', projects: [project] }
  assert.ok(unchecked && noPeers && primaryOnly && oneProject)
})
