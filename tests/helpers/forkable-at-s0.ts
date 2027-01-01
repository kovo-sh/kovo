/**
 * The `forkability` answer of an in-memory fork port, minted by the real `attestS0Forkability` over a survey the fake
 * itself answers (a fake universe has no engine to read).
 */
import type {
  AttestedStandingContainer,
  StandingTopologyByReason,
  StandingUnforkableReason,
} from '../../src/server/core/ports/target-forkability.ts'
import { noLabForkPort } from '../../src/server/runtime/lab/lab-no-lab-fork-port.ts'
import {
  attestS0Forkability,
  checkoutFaultOf,
  ContainerSpawnMeter,
  unsettled,
} from '../../src/server/runtime/lab/lab-s0-forkability.ts'
import type {
  LabForkFault,
  RefusedFinding,
  S0Finding,
  S0Reading,
} from '../../src/server/runtime/lab/lab-s0-forkability.ts'
import { noSqliteSearch } from './hermetic-db-reads.ts'

const attest = (finding: S0Finding, signal: AbortSignal): Promise<S0Reading> =>
  attestS0Forkability({
    exec: {
      listSqliteFiles: noSqliteSearch,
      run: argv => Promise.reject(new Error(`no engine to run ${argv.join(' ')}`)),
    },
    meter: new ContainerSpawnMeter(),
    survey: () => Promise.resolve(finding),
    signal,
  })

/** A target attested forkable. */
export const forkableAtS0 = (signal: AbortSignal): Promise<S0Reading> =>
  attest({ kind: 'forkable', volatileSiblings: [] }, signal)

/** The fork universe of a run on a remote target: attested to have no lab, so its twins run live. */
export const remoteForkUniverse = () =>
  ({
    kind: 'no_lab',
    reason: 'test_remote_target',
    forkability: noLabForkPort().forkability,
  }) as const

const service = (composeService: string, digit: string): AttestedStandingContainer => ({
  containerId: digit.repeat(64),
  composeProject: 'app-a',
  composeService,
  composeOneOff: false,
})

const primary = { kind: 'primary', primary: service('web', 'a') } as const
const besidePeer = { ...primary, kind: 'primary_with_peers', peers: [service('api', 'b')] } as const
const TOPOLOGY: StandingTopologyByReason = {
  run_has_no_lab: { kind: 'no_lab_bound' },
  engine_unforkable: primary,
  db_connections_ambiguous: primary,
  db_env_unrewritable: primary,
  live_mount_shared: besidePeer,
  sqlite_tmpfs_unshareable: primary,
  sqlite_root_owned: primary,
  attach_network_ambiguous: primary,
  fork_peers_unreachable: besidePeer,
}

const isStanding = (
  reason: StandingUnforkableReason | LabForkFault,
): reason is StandingUnforkableReason => Object.hasOwn(TOPOLOGY, reason)

/** A target whose every checkout is refused with `reason`: attested unforkable for a standing one, else unsettled. */
export const refusedAtS0 =
  (reason: StandingUnforkableReason | LabForkFault) =>
  (signal: AbortSignal): Promise<S0Reading> =>
    attest(
      isStanding(reason)
        ? ({ kind: 'standing', reason, topology: TOPOLOGY[reason] } as RefusedFinding)
        : unsettled(checkoutFaultOf(reason), 'the fake settles nothing'),
      signal,
    )
