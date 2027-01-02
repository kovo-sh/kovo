/**
 * Boundary -> storage inversion port (Council 15 Phase 2B: `boundary -> storage` edges).
 *
 * The boundary layer (persona custody, persona/browser-session auth, the canary broker, broker
 * session isolation, tier-3 approval grants) receives the storage facade as a call argument and
 * reads only a small slice of it. These structural views name that slice so boundary modules never
 * import `store.ts`; the concrete `Store` (and its run rows) satisfy them as-is, so callers keep
 * passing the facade unchanged.
 */
import type { drizzle } from 'drizzle-orm/node-sqlite'
import type { PublicPersona } from '../../../domain.ts'
import type { ScopePolicy } from '../scope/policy.ts'
import type { FilesToRemovePort } from './files-to-remove.ts'
import type { BoundaryRowsPort } from './storage-boundary-ports.ts'

/** Drizzle handle the storage facade exposes (schema-less `drizzle-orm/node-sqlite` database). */
type BoundaryDb = ReturnType<typeof drizzle>

/** Project-row fields boundary code reads (scope anchors, environment, tenant, id). */
interface BoundaryProjectRow {
  readonly id: string
  readonly seeds: readonly string[]
  readonly defaultScope: readonly string[] | null
  readonly tenantId?: string | null
}

/** Run-row fields boundary code reads (approval grant binding, persona isolation fallback). */
export interface BoundaryRunRow {
  readonly id: string
  readonly projectId: string
  readonly scopeRevision: number
  readonly approvedPersonaIds: readonly string[]
}

/** The seal's key. It exists for the type checker only and is not exported, so no other file can write it. */
declare const realStore: unique symbol

/** The seal of the run store: only the class `Store` carries it, so a plain object with the same methods does not fit. */
export interface RealStore {
  readonly [realStore]: true
}

/**
 * The storage-facade members boundary code uses. Only the class `Store` satisfies this; boundary
 * modules accept it in place of the concrete facade type.
 */
export interface BoundaryStore extends RealStore {
  readonly db: BoundaryDb
  readonly workspace: { readonly id: string }
  readonly directory: string
  readonly session: {
    listProjectPersonas(projectId: string): PublicPersona[]
    readonly filesToRemove: FilesToRemovePort
  }
  /** Persona / canary / project-asset / run-write rows (`storage/repos/boundary-rows.ts`). */
  readonly boundaryRows: BoundaryRowsPort
  /** `durable`: it returns once the result is on the disk, so a power cut cannot take it back. */
  operate<Result extends { id: string }>(
    input: { requestId: string },
    apply: () => Result,
    options?: { durable?: boolean },
  ): Result
  /** Run `fn` once the transaction that is open now has committed. */
  afterCommit(fn: () => void): void
  event(
    runId: string | null,
    kind: string,
    message: string,
    detail?: Record<string, unknown>,
  ): unknown
  project(projectId: string): BoundaryProjectRow
  run(runId: string): BoundaryRunRow
  scopePolicy(runId: string): ScopePolicy
  flushNow(): void
}
