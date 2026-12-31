/** Which tenant's kill switch covers a live event stream (`/api/runs/:runId/events`), settled before it opens. */
import type { AppRuntime } from '../../src/server/app-runtime.ts'
import { RunNotFoundError } from '../../src/server/core/ports/oob-drain.ts'
import { resolveRunTenantId } from '../../src/server/run-actor.ts'
import type { Store } from '../../src/server/store.ts'

export type RunEventsTenant =
  | { kind: 'resolved'; tenantId: string | null }
  | { kind: 'unknown_run' }
  /** The store could not say who owns the run, so no kill switch check can be trusted: refuse the stream. */
  | { kind: 'unreadable'; reason: string }

export function resolveRunEventsTenant(
  runtime: AppRuntime | undefined,
  storeHandle: Store | undefined,
  runId: string,
): RunEventsTenant {
  const live = runtime?.getRunContext(runId)?.tenantId ?? null
  if (live && live !== 'default') return { kind: 'resolved', tenantId: live }
  if (!storeHandle) return { kind: 'resolved', tenantId: null }
  const tenant = resolveRunTenantId(storeHandle, { id: runId })
  if (tenant.ok) return { kind: 'resolved', tenantId: tenant.tenantId }
  try {
    storeHandle.run(runId)
  } catch (error) {
    if (error instanceof RunNotFoundError) return { kind: 'unknown_run' }
  }
  return { kind: 'unreadable', reason: tenant.reason }
}
