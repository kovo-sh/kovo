import handler, { createServerEntry } from '@tanstack/react-start/server-entry'
import { AppRuntime, getAppRuntime } from './server/app-runtime.ts'
import type { AppRuntimeOptions } from './server/app-runtime.ts'
import { execution } from './server/execution.ts'
import { Store } from './server/store.ts'

export function initialize(options?: AppRuntimeOptions): AppRuntime {
  const runtime = getAppRuntime({ autoRecoverStore: false, ...options })
  // Bind the single shared Store through AppRuntime and run startup crash/lab recovery before
  // starting Execution so Vite SSR and scripts/serve.ts share one recovered runtime.
  void runtime.store
  void runtime.startupRecover().catch(() => undefined)
  execution().start()
  return runtime
}

/**
 * Read-only runtime for `kovo inspect serve`: a `readOnly` Store (no lock, migrations, or writes), no storage
 * maintenance, and neither `startupRecover()` nor `execution().start()` — opening a data dir performs zero background
 * mutations or job recovery. The runtime is private (never registered in the shared `getAppRuntime` registry), so a
 * writable runtime can neither adopt nor swap its Store.
 */
export function initializeInspect(dataDir: string): AppRuntime {
  const store = new Store(dataDir, { readOnly: true, autoRecover: false })
  return new AppRuntime({
    dataDir,
    store,
    maintenance: false,
    autoRecoverStore: false,
    useSharedStoreRegistry: false,
  })
}

export { getAppRuntime }

export default createServerEntry({
  fetch(request, options) {
    initialize()
    return handler.fetch(request, options)
  },
})
