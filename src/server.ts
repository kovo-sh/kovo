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
  execution().start()
  // The scheduler works for the workspace, not for whoever sent the first request, so it never gets a request's context.
  projectSchedulerOf(createActionContext())
  return runtime
}

export { getAppRuntime }

export default createServerEntry({
  fetch(request, options) {
    initialize()
    return handler.fetch(request, options)
  },
})
