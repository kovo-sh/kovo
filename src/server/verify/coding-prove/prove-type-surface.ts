/**
 * What a proof script is type-checked against (`layer: verify`): the generated `kovo.d.ts` and the global names of a real
 * proof realm. Both come from the SDK and sandbox modules the prove host has already loaded, so the host reads them once
 * and hands them to the preflight's worker thread, which then loads little more than the compiler.
 */
import { Script } from 'node:vm'
import { liveHostRuntime } from '../../core/fx/host-runtime.ts'
import { renderKovoSdkBaseDts } from './kovo-sdk-dts.ts'
import { ProveRoundClock } from './prove-realm-microtasks.ts'
import { buildProveSandboxGlobals } from './prove-sandbox-api.ts'
import type { ProveTypeSurface } from './prove-ts-check.ts'

const REALM_NAMES = new Script('Object.getOwnPropertyNames(globalThis)', {
  filename: 'kovo-realm-global-names.js',
})

/** Every global name of a freshly opened proof realm (its V8 intrinsics included). */
function realmGlobalNames(): readonly string[] {
  const realm = buildProveSandboxGlobals({}, {}, new ProveRoundClock(liveHostRuntime), {
    afterEach: () => undefined,
    timers: { arm: () => 0, clear: () => undefined },
  })
  return Array.from(REALM_NAMES.runInContext(realm) as ArrayLike<string>)
}

let surface: ProveTypeSurface | undefined
export const proveTypeSurface = (): ProveTypeSurface =>
  (surface ??= { sdkDts: renderKovoSdkBaseDts(), realmGlobals: realmGlobalNames() })
