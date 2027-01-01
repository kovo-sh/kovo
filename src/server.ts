import handler, { createServerEntry } from '@tanstack/react-start/server-entry'
import { getAppRuntime } from './server/app-runtime.ts'
import type { AppRuntime, AppRuntimeOptions } from './server/app-runtime.ts'
import { createActionContext } from './server/app/action-context.ts'
import { projectSchedulerOf } from './server/app/rpc/schedules.ts'
import { isErr } from './server/core/fx/result.ts'
import { execution } from './server/execution.ts'

export function initialize(options?: AppRuntimeOptions): AppRuntime {
  const runtime = getAppRuntime({ autoRecoverStore: false, ...options })
  // Execution drives every run it finds `running`, so it starts only once those a dead process left are paused.
  // Until then whatever asks for the engine is refused, and each request tries the recovery again.
  const recovered = runtime.recoverStore()
  if (isErr(recovered)) {
    console.error(
      '[kovo] Crash recovery of the store failed; no scan runs until it succeeds:',
      recovered.error.cause,
    )
    return runtime
  }
  void runtime.startupRecover().then(({ labResults, alreadyRecovered }) => {
    if (isErr(labResults) && !alreadyRecovered) {
      console.error(
        '[kovo] Lab containers of a crashed run may be left behind:',
        labResults.error.cause,
      )
    }
  })
  const engine = execution()
  const firstStart = engine.startup === null
  const started = engine.start()
  if (firstStart)
    started.catch((error: unknown) => {
      console.error(
        '[kovo] The scan engine failed to start; no scan runs until the server is restarted:',
        error,
      )
    })
  // The scheduler works for the workspace, not for whoever sent the first request, so it never gets a request's context.
  projectSchedulerOf(createActionContext())
  return runtime
}

/**
 * Rejects when the engine that `initialize` started could not start (it has logged why). A store whose crash recovery
 * failed has no engine yet: that one is refused where it is asked for, and a later request starts it.
 */
export async function engineStarted(): Promise<void> {
  if (isErr(getAppRuntime().recoverStore())) return
  await execution().start()
}

export { getAppRuntime }

export default createServerEntry({
  async fetch(request, options) {
    initialize()
    await engineStarted()
    return handler.fetch(request, options)
  },
})
