/**
 * Canonical test factory for the `WorkerBackend` port: a containerless, replay-only backend. Work reaches a real test
 * failure unless the caller supplies it (`run` / `openSession`); lifecycle calls have nothing to release.
 */
import type {
  WorkerBackend,
  WorkerSession,
} from '../../src/server/runtime/sandbox/worker-backend.ts'

export function stubWorkerBackend(over: Partial<WorkerBackend> = {}): WorkerBackend {
  return {
    supportsVerifyScript: false,
    run: () => Promise.reject(new Error('stub worker backend: run was not expected')),
    openSession: () =>
      Promise.reject(new Error('stub worker backend: openSession was not expected')),
    reclaimInactive: () => Promise.resolve(),
    evictRunWarmPool: () => Promise.resolve(),
    closeWarmPool: () => Promise.resolve(),
    ...over,
  }
}

/** A session whose shell must not be reached; `close` is a no-op. */
export function stubWorkerSession(over: Partial<WorkerSession> = {}): WorkerSession {
  return {
    shellExec: () => Promise.reject(new Error('stub worker session: shellExec was not expected')),
    close: () => Promise.resolve(),
    ...over,
  }
}
