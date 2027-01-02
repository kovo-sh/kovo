/**
 * Boundary-layer row access (`core/ports/storage-boundary-ports.ts` `BoundaryRowsPort`), exposed on
 * the `Store` facade as `store.boundaryRows`. Persona custody (`boundary/custody/vault.ts`), persona
 * auth scope resolution (`boundary/auth/persona-auth.ts`) and the canary broker
 * (`boundary/transport/canary-broker.ts`) read and write these tables only through this repository.
 */
import { and, desc, eq, inArray, sql } from 'drizzle-orm'
import type {
  BoundaryRowsPort,
  CanaryRow,
  PersonaRow,
  PersonaRowInsert,
  RunWriteExchangeColumns,
} from '../../core/ports/storage-boundary-ports.ts'
import type { LabGateway, LabSignInProvider, LabVendorRoutes } from '../../../domain.ts'
import { labGatewayOf } from '../../../domain.ts'
import { isTerminalRunStatus } from '../../../shared/run-status.ts'
import { type CanaryRowId, canaryRowIdText, readCanaryRowId } from '../../core/ids/canary-row-id.ts'
import { isStateChangingMethod } from '../../core/http/method-semantics.ts'
import {
  brokerExchanges,
  canaries,
  personas,
  projectAssets,
  projects,
  runPersonaKeyring,
  runs,
} from '../schema.ts'
import type { StoreDb } from '../store-session-types.ts'

export class BoundaryRowsRepository implements BoundaryRowsPort {
  /** The owning facade; `db` is read per query so a replaced `store.db` handle is always honoured. */
  private readonly source: { readonly db: StoreDb }
  private readonly workspaceId: string

  constructor(source: { readonly db: StoreDb }, workspaceId: string) {
    this.source = source
    this.workspaceId = workspaceId
  }

  private get db(): StoreDb {
    return this.source.db
  }

  private projectPersona(projectId: string, personaId: string) {
    return and(
      eq(personas.id, personaId),
      eq(personas.projectId, projectId),
      eq(personas.workspaceId, this.workspaceId),
    )
  }

  insertPersona(values: PersonaRowInsert): void {
    this.db
      .insert(personas)
      .values({ ...values, workspaceId: this.workspaceId })
      .run()
  }

  findProjectPersona(projectId: string, personaId: string): PersonaRow | undefined {
    return this.db.select().from(personas).where(this.projectPersona(projectId, personaId)).get()
  }

  updateProjectPersona(
    projectId: string,
    personaId: string,
    patch: Partial<PersonaRowInsert>,
  ): void {
    this.db.update(personas).set(patch).where(this.projectPersona(projectId, personaId)).run()
  }

  deletePersona(personaId: string): void {
    this.db
      .delete(personas)
      .where(and(eq(personas.id, personaId), eq(personas.workspaceId, this.workspaceId)))
      .run()
  }

  listProjectPersonaRows(projectId: string): PersonaRow[] {
    return this.db
      .select()
      .from(personas)
      .where(and(eq(personas.projectId, projectId), eq(personas.workspaceId, this.workspaceId)))
      .all()
  }

  projectLabSignInProviders(projectId: string): LabSignInProvider[] {
    const row = this.db
      .select({ providers: projects.labSignInProviders })
      .from(projects)
      .where(and(eq(projects.id, projectId), eq(projects.workspaceId, this.workspaceId)))
      .get()
    // A provider registered before asset origins were declared has none until the next `kovo lab boot` re-registers it.
    return (row?.providers ?? []).map(p => ({ ...p, assetOrigins: p.assetOrigins ?? [] }))
  }

  setProjectLabSignInProviders(projectId: string, providers: readonly LabSignInProvider[]): void {
    this.db
      .update(projects)
      .set({ labSignInProviders: [...providers] })
      .where(and(eq(projects.id, projectId), eq(projects.workspaceId, this.workspaceId)))
      .run()
  }

  projectLabVendorRoutes(projectId: string): LabVendorRoutes {
    const row = this.db
      .select({ routes: projects.labVendorRoutes })
      .from(projects)
      .where(and(eq(projects.id, projectId), eq(projects.workspaceId, this.workspaceId)))
      .get()
    return row?.routes ?? { kind: 'none' }
  }

  setProjectLabVendorRoutes(projectId: string, routes: LabVendorRoutes): void {
    this.db
      .update(projects)
      .set({ labVendorRoutes: routes })
      .where(and(eq(projects.id, projectId), eq(projects.workspaceId, this.workspaceId)))
      .run()
  }

  projectLabListedHosts(projectId: string): string[] {
    const row = this.db
      .select({ hosts: projects.labListedHosts })
      .from(projects)
      .where(and(eq(projects.id, projectId), eq(projects.workspaceId, this.workspaceId)))
      .get()
    return row?.hosts ?? []
  }

  setProjectLabListedHosts(projectId: string, hosts: readonly string[]): void {
    this.db
      .update(projects)
      .set({ labListedHosts: [...hosts] })
      .where(and(eq(projects.id, projectId), eq(projects.workspaceId, this.workspaceId)))
      .run()
  }

  projectLabDataStores(projectId: string): string[] {
    const row = this.db
      .select({ places: projects.labDataStores })
      .from(projects)
      .where(and(eq(projects.id, projectId), eq(projects.workspaceId, this.workspaceId)))
      .get()
    return row?.places ?? []
  }

  setProjectLabDataStores(projectId: string, places: readonly string[]): void {
    this.db
      .update(projects)
      .set({ labDataStores: [...places] })
      .where(and(eq(projects.id, projectId), eq(projects.workspaceId, this.workspaceId)))
      .run()
  }

  projectLabGateway(projectId: string): LabGateway {
    const row = this.db
      .select({ gateway: projects.labGateway })
      .from(projects)
      .where(and(eq(projects.id, projectId), eq(projects.workspaceId, this.workspaceId)))
      .get()
    return labGatewayOf(row?.gateway ?? { kind: 'none' })
  }

  setProjectLabGateway(projectId: string, gateway: LabGateway): void {
    this.db
      .update(projects)
      .set({ labGateway: gateway })
      .where(and(eq(projects.id, projectId), eq(projects.workspaceId, this.workspaceId)))
      .run()
  }

  projectAssetOrigins(projectId: string): Array<{ origin: string; thirdParty: boolean }> {
    return this.db
      .select({ origin: projectAssets.origin, thirdParty: projectAssets.thirdParty })
      .from(projectAssets)
      .where(eq(projectAssets.projectId, projectId))
      .all()
  }

  projectRunId(projectId: string, runId: string): string | null {
    const match = this.db
      .select({ id: runs.id })
      .from(runs)
      .where(
        and(
          eq(runs.id, runId),
          eq(runs.projectId, projectId),
          eq(runs.workspaceId, this.workspaceId),
        ),
      )
      .limit(1)
      .get()
    return match?.id ?? null
  }

  /**
   * Newest-first project runs (any status) that have EVER approved `personaId` (append-only `run_persona_keyring`):
   * a later scope edit that drops the persona does not drop it from the run's redaction keyring.
   */
  projectRunIdsApprovingPersona(projectId: string, personaId: string): string[] {
    return this.db
      .select({ id: runs.id })
      .from(runs)
      .innerJoin(runPersonaKeyring, eq(runPersonaKeyring.runId, runs.id))
      .where(
        and(
          eq(runs.projectId, projectId),
          eq(runs.workspaceId, this.workspaceId),
          eq(runPersonaKeyring.personaId, personaId),
        ),
      )
      .orderBy(desc(runs.createdAt))
      .all()
      .map(row => row.id)
  }

  /** Every persona id the run has EVER approved, in approval order; the run's read-time redaction keyring. */
  runKeyringPersonaIds(runId: string): string[] {
    return this.db
      .select({ personaId: runPersonaKeyring.personaId })
      .from(runPersonaKeyring)
      .innerJoin(runs, eq(runs.id, runPersonaKeyring.runId))
      .where(and(eq(runPersonaKeyring.runId, runId), eq(runs.workspaceId, this.workspaceId)))
      .orderBy(sql`${runPersonaKeyring}.rowid`)
      .all()
      .map(row => row.personaId)
  }

  /** Newest-first project runs the canonical `isTerminalRunStatus` (incl. legacy aliases) leaves non-terminal. */
  nonTerminalProjectRunIds(projectId: string): string[] {
    return this.db
      .select({ id: runs.id, status: runs.status })
      .from(runs)
      .where(and(eq(runs.projectId, projectId), eq(runs.workspaceId, this.workspaceId)))
      .orderBy(desc(runs.createdAt))
      .all()
      .filter(row => !isTerminalRunStatus(row.status))
      .map(row => row.id)
  }

  /** State-changing exchanges of `runIds` (the canonical `isStateChangingMethod`: case-insensitive, fail closed). */
  runWriteExchanges(runIds: readonly string[]): RunWriteExchangeColumns[] {
    if (runIds.length === 0) return []
    const ofRuns = inArray(brokerExchanges.runId, [...runIds])
    // The methods first: a run is mostly reads, and building their rows would block the server for nothing.
    const writes = this.db
      .selectDistinct({ method: brokerExchanges.method })
      .from(brokerExchanges)
      .where(ofRuns)
      .all()
      .map(row => row.method)
      .filter(isStateChangingMethod)
    if (writes.length === 0) return []
    return this.db
      .select({
        origin: brokerExchanges.origin,
        method: brokerExchanges.method,
        pathAndQuery: brokerExchanges.pathAndQuery,
        status: brokerExchanges.status,
        mediaType: brokerExchanges.mediaType,
        reqHeaders: brokerExchanges.reqHeaders,
        forkId: brokerExchanges.forkId,
      })
      .from(brokerExchanges)
      .where(and(ofRuns, inArray(brokerExchanges.method, writes)))
      .all()
  }

  insertCanary(
    values: Pick<CanaryRow, 'id' | 'runId' | 'assignmentId' | 'token' | 'purpose' | 'createdAt'>,
  ): void {
    this.db
      .insert(canaries)
      .values({ ...values, id: canaryRowIdText(values.id), triggered: false })
      .run()
  }

  findCanary(token: string, runId?: string): CanaryRow | undefined {
    const where = runId
      ? and(eq(canaries.runId, runId), eq(canaries.token, token))
      : eq(canaries.token, token)
    const row = this.db.select().from(canaries).where(where).get()
    return row && { ...row, id: readCanaryRowId(row.id) }
  }

  markCanaryTriggered(
    id: CanaryRowId,
    triggerDetail: Record<string, unknown>,
    triggeredAt: number,
  ): void {
    this.db
      .update(canaries)
      .set({ triggered: true, triggerDetail, triggeredAt })
      .where(eq(canaries.id, canaryRowIdText(id)))
      .run()
  }
}
