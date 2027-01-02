/**
 * The one test factory of a run's sensor journal source (`LabRunExtServicesBinding.sensorJournal`): a fresh (or the
 * given) journal and a `kovo-sensor-bpf` socket path nothing listens on, so the run's eBPF attach reports `unavailable`
 * (no daemon / no container) and never reaches a host daemon.
 */
import assert from 'node:assert/strict'
import type { LabExtCloneHost } from '../../src/server/runtime/lab/lab-run-ext-services.ts'
import type { LabRunSensorJournalSource } from '../../src/server/runtime/lab/lab-runner-sensors.ts'
import {
  LabPhysicalSensorJournal,
  processHostOrderClock,
} from '../../src/server/runtime/lab/physical-sensor-envelope.ts'

const BUDGET_BYTES = 1 << 20

/** The ext host of a binding whose run clones nothing. */
export const NO_CLONE_HOST: LabExtCloneHost = {
  openCloneScope: () => assert.fail('this run clones no fork'),
}

export function testRunSensorJournal(
  journal: LabPhysicalSensorJournal = new LabPhysicalSensorJournal(
    BUDGET_BYTES,
    () => Date.now(),
    processHostOrderClock(),
  ),
  socketPath = '/nonexistent/kovo-sensor-bpf.sock',
): LabRunSensorJournalSource {
  return {
    journal,
    frameBudgetBytes: BUDGET_BYTES,
    socketPath,
    signal: new AbortController().signal,
  }
}
