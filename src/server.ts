import handler, { createServerEntry } from '@tanstack/react-start/server-entry'
import { AppRuntime, getAppRuntime } from './server/app-runtime.ts'
import { CanaryBroker } from './server/boundary/transport/canary-broker.ts'
import { OobRelay } from './server/storage/oob-relay.ts'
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
 * Read-only runtime for `kovo inspect serve`: a `readOnly` Store (no lock, migrations, or writes), an in-memory OOB
 * relay, no storage maintenance, and neither `startupRecover()` nor `execution().start()` — opening a data dir performs zero background
 * mutations or job recovery. `initializeInspect` never registers it in the shared `getAppRuntime` registry, so a
 * writable runtime can neither adopt nor swap its Store; only `kovo inspect serve`'s UI host
 * (`scripts/lib/inspect-ui-host.ts`) binds it as its own process's runtime for `inspectEntry`.
 */
export function initializeInspect(dataDir: string): AppRuntime {
  const store = new Store(dataDir, { readOnly: true, autoRecover: false })
  return new AppRuntime({
    dataDir,
    store,
    // In-memory OOB relay: SSR reads that construct (never start) `execution()` must not create `oob-relay.sqlite`.
    canaryBroker: new CanaryBroker({ storage: store, oobRelay: new OobRelay() }),
    maintenance: false,
    autoRecoverStore: false,
    useSharedStoreRegistry: false,
  })
}

export { getAppRuntime }

/**
 * SSR entry of `kovo inspect serve` (`scripts/lib/inspect-ui-host.ts`): the same TanStack handler as the default entry
 * without `initialize()` — no `startupRecover()`, no `execution().start()`. Its host binds the read-only
 * `initializeInspect` runtime as the process runtime for the data dir before the first request.
 */
export const inspectEntry = createServerEntry({
  fetch(request, options) {
    return handler.fetch(request, options)
  },
})

export default createServerEntry({
  fetch(request, options) {
    initialize()
    return handler.fetch(request, options)
  },
})
