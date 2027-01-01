/**
 * The one test factory of a run's exec observer port (`LabExecObserverPort`): its status and its fence tell the same
 * story, as the production `LabRunSensors` does. Tests that need a live collector use `openRunSensorJournal` instead.
 */
import { assertNever } from '../../src/shared/run-status.ts'
import type {
  LabEbpfSensorStatus,
  LabEbpfUnavailableReason,
} from '../../src/server/runtime/lab/lab-ebpf-sensor-collector.ts'
import type {
  LabExecObserverFence,
  LabExecObserverPort,
} from '../../src/server/runtime/lab/lab-runner-sensors.ts'

export type TestExecObserverState =
  | LabEbpfUnavailableReason
  | 'detached'
  | 'streaming'
  | 'closed'
  | 'disconnected'

const WATCHED = {
  cgroupIds: [],
  telemetry: {
    recorded: 0,
    foreignCgroupDropped: 0,
    unwatchedDropped: 0,
    unwatchedInodeDropped: 0,
    sentinelUnreadable: 0,
    lastSentinelFailure: null,
    pathOnlyOpenDropped: 0,
    nonMetadataDropped: 0,
    malformedFrames: 0,
    gapObservations: 0,
  },
  sqliteUprobe: { kind: 'resolving' },
} as const

function statusOf(state: TestExecObserverState): LabEbpfSensorStatus {
  switch (state) {
    case 'bpf_daemon_absent':
    case 'non_linux':
    case 'cgroup_unmapped':
      return { kind: 'unavailable', reason: state, detail: 'test' }
    case 'detached':
      return { kind: 'detached' }
    case 'streaming':
    case 'closed':
      return { kind: state, ...WATCHED }
    case 'disconnected':
      return { kind: 'disconnected', ...WATCHED, detail: 'test' }
    default:
      return assertNever(state)
  }
}

function fenceOf(status: LabEbpfSensorStatus): LabExecObserverFence {
  if (status.kind === 'streaming') return { kind: 'drained' }
  return status.kind === 'unavailable' ? status : { kind: 'disconnected', detail: status.kind }
}

export function testExecObserver(state: TestExecObserverState): LabExecObserverPort {
  const status = statusOf(state)
  return { status: () => status, fence: async () => fenceOf(status) }
}
