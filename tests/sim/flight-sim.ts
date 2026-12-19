/**
 * Zero-LLM sim harness: the in-process stub `WorkerBackend` shared by the v9 live-wiring / e2e / cassette suites.
 *
 * Kill-v8 Stage 2 deleted the v8 flight simulator (`createFlightSim` seeded chain steps straight into
 * `investigation` to drive v8 specialist workers; pure v9 owns every live run, so that loop no longer exists).
 * v9 suites drive a REAL `Execution` with this stub backend + `tests/sim/mock-provider.ts` instead.
 */
import type { WorkerBackend, WorkerSession } from '../../src/server/runtime/sandbox/worker-backend.ts'

/** In-process no-op worker backend: Execution's HTTP tools go through the real broker; sandbox calls are inert. */
export function createStubWorkerBackend(): WorkerBackend {
  return {
    async run() { return { exitCode: 0, stdout: '{}', stderr: '', outputs: {} } },
    async openSession(): Promise<WorkerSession> {
      return {
        close: async () => undefined,
      }
    },
  }
}
