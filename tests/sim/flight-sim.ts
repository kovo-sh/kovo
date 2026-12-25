/**
 * Zero-LLM sim harness: the in-process stub `WorkerBackend` shared by the v9 live-wiring / e2e / cassette suites.
 *
 * Kill-v8 Stage 2 deleted the v8 flight simulator (`createFlightSim` seeded chain steps straight into
 * `investigation` to drive v8 specialist workers; pure v9 owns every live run, so that loop no longer exists).
 * v9 suites drive a REAL `Execution` with this stub backend + `tests/sim/mock-provider.ts` instead.
 */
import type { WorkerBackend } from '../../src/server/runtime/sandbox/worker-backend.ts'
import { stubWorkerBackend, stubWorkerSession } from '../helpers/worker-backend-stub.ts'

/** In-process no-op worker backend: Execution's HTTP tools go through the real broker; sandbox calls are inert. */
export function createStubWorkerBackend(): WorkerBackend {
  return stubWorkerBackend({
    run: async () => ({ exitCode: 0, stdout: '{}', stderr: '', outputs: {} }),
    openSession: async () => stubWorkerSession(),
  })
}
