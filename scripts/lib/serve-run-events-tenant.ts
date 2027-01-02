/** Which tenant's kill switch covers a live event stream (`/api/runs/:runId/events`), settled before it opens. */
import type { AppRuntime } from '../../src/server/app-runtime.ts'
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
    if (!storeHandle.findRun(runId).ok) return { kind: 'unknown_run' }
  } catch {
    // The run cannot be read either: the answer below says why its tenant could not.
  }
  return { kind: 'unreadable', reason: tenant.reason }
}
