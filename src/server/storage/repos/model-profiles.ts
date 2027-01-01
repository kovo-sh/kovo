/**
 * Workspace model-profile rows, exposed on the `Store` facade as `store.modelProfileRows`.
 * `runtime/llm/model-settings.ts` owns the profile policy (health, pricing) and reaches the `model_profiles` table only
 * through this repository. Endpoint, protocol and API key live on the referenced provider (`repos/model-providers.ts`).
 */
import { and, desc, eq } from 'drizzle-orm'
import { modelProfiles } from '../schema.ts'
import type { StoreDb } from '../store-session-types.ts'
import { WriteInvalidatedRows, type RowsSource } from './write-invalidated-rows.ts'

export type ModelProfileRow = typeof modelProfiles.$inferSelect
type ModelProfileValues = Omit<typeof modelProfiles.$inferInsert, 'id' | 'workspaceId'>
type ModelProfileHealth = Pick<ModelProfileRow, 'healthState' | 'cooldownUntil'> &
  Partial<Pick<ModelProfileRow, 'lastError'>>

export class ModelProfilesRepository {
  /** The owning facade; `db` is read per query so a replaced `store.db` handle is always honoured. */
  private readonly source: RowsSource
  private readonly workspaceId: string
  /** Every workspace row, in list order. Each write below goes through `write`, which drops them. */
  private readonly rows: WriteInvalidatedRows<ModelProfileRow>

  constructor(source: RowsSource, workspaceId: string) {
    this.source = source
    this.workspaceId = workspaceId
    this.rows = new WriteInvalidatedRows(source, () => this.load())
  }

  private get db(): StoreDb {
    return this.source.db
  }

  /** The handle for a write: whatever this connection held of the table is read again. */
  private get write(): StoreDb {
    this.rows.invalidate()
    return this.source.db
  }

  /** Workspace profiles by descending priority, then most recently updated. */
  list(options: { enabledOnly?: boolean } = {}): ModelProfileRow[] {
    const rows = this.rows.read()
    return options.enabledOnly ? rows.filter(row => row.enabled) : rows
  }

  private load(): ModelProfileRow[] {
    return this.db
      .select()
      .from(modelProfiles)
      .where(eq(modelProfiles.workspaceId, this.workspaceId))
      .orderBy(desc(modelProfiles.priority), desc(modelProfiles.updatedAt))
      .all()
  }

  /** `(id, name)` for every workspace profile. */
  listNames(): Array<{ id: string; name: string }> {
    return this.db
      .select({ id: modelProfiles.id, name: modelProfiles.name })
      .from(modelProfiles)
      .where(eq(modelProfiles.workspaceId, this.workspaceId))
      .all()
  }

  /** `(id, name)` of the workspace profiles that use the provider. */
  listByProvider(providerId: string): Array<{ id: string; name: string }> {
    return this.db
      .select({ id: modelProfiles.id, name: modelProfiles.name })
      .from(modelProfiles)
      .where(
        and(
          eq(modelProfiles.workspaceId, this.workspaceId),
          eq(modelProfiles.providerId, providerId),
        ),
      )
      .orderBy(desc(modelProfiles.priority), desc(modelProfiles.updatedAt))
      .all()
  }

  /** Close the circuit of every model on a provider (its key was just replaced, so old key failures no longer apply). */
  resetHealthForProvider(providerId: string): void {
    this.write
      .update(modelProfiles)
      .set({ healthState: 'closed', cooldownUntil: null, lastError: null })
      .where(
        and(
          eq(modelProfiles.workspaceId, this.workspaceId),
          eq(modelProfiles.providerId, providerId),
        ),
      )
      .run()
  }

  find(profileId: string): ModelProfileRow | undefined {
    return this.db.select().from(modelProfiles).where(this.inWorkspace(profileId)).get()
  }

  /** Workspace-scoped health transition (cooldown open/half-open/closed). */
  setHealth(profileId: string, health: ModelProfileHealth): void {
    this.write.update(modelProfiles).set(health).where(this.inWorkspace(profileId)).run()
  }

  insert(profileId: string, values: ModelProfileValues): void {
    this.write
      .insert(modelProfiles)
      .values({ ...values, id: profileId, workspaceId: this.workspaceId })
      .run()
  }

  /** Workspace-scoped update (a foreign workspace's row is never touched). */
  update(profileId: string, values: Partial<ModelProfileValues>): void {
    this.write.update(modelProfiles).set(values).where(this.inWorkspace(profileId)).run()
  }

  /** Workspace-scoped delete (a foreign workspace's row is never touched). */
  delete(profileId: string): void {
    this.write.delete(modelProfiles).where(this.inWorkspace(profileId)).run()
  }

  private inWorkspace(profileId: string) {
    return and(eq(modelProfiles.id, profileId), eq(modelProfiles.workspaceId, this.workspaceId))
  }
}
