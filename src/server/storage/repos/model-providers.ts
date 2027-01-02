/**
 * Workspace model-provider rows (`model_providers`), exposed on the `Store` facade as `store.modelProviderRows`.
 * `runtime/llm/model-providers.ts` owns the provider policy (key files, pins, rotation) and reaches the table only
 * through this repository.
 */
import { and, asc, eq } from 'drizzle-orm'
import type { ProviderProtocol } from '../../../domain.ts'
import {
  providerAccountIdText,
  type ProviderAccountId,
} from '../../core/ids/provider-account-id.ts'
import { modelProviders } from '../schema.ts'
import type { StoreDb } from '../store-session-types.ts'
import { WriteInvalidatedRows, type RowsSource } from './write-invalidated-rows.ts'

export type ModelProviderRow = typeof modelProviders.$inferSelect
type ModelProviderValues = Omit<typeof modelProviders.$inferInsert, 'id' | 'workspaceId'>
export type ModelProviderKeyHealth = Pick<
  ModelProviderRow,
  'keyHealth' | 'keyError' | 'keyHealthAt'
>

export class ModelProvidersRepository {
  /** The owning facade; `db` is read per query so a replaced `store.db` handle is always honoured. */
  private readonly source: RowsSource
  private readonly workspaceId: string
  /** Every workspace row, in list order. */
  private readonly rows: WriteInvalidatedRows<ModelProviderRow>

  constructor(source: RowsSource, workspaceId: string) {
    this.source = source
    this.workspaceId = workspaceId
    this.rows = new WriteInvalidatedRows(source, 'model_providers', () => this.load())
  }

  private get db(): StoreDb {
    return this.source.db
  }

  /** Workspace providers by name. */
  list(): ModelProviderRow[] {
    return this.rows.read()
  }

  private load(): ModelProviderRow[] {
    return this.db
      .select()
      .from(modelProviders)
      .where(eq(modelProviders.workspaceId, this.workspaceId))
      .orderBy(asc(modelProviders.name), asc(modelProviders.id))
      .all()
  }

  find(accountId: ProviderAccountId): ModelProviderRow | undefined {
    return this.db.select().from(modelProviders).where(this.inWorkspace(accountId)).get()
  }

  /** Workspace providers on exactly this `(endpoint, protocol)`, most recently updated first. */
  findByEndpoint(endpoint: string, protocol: ProviderProtocol): ModelProviderRow[] {
    return this.db
      .select()
      .from(modelProviders)
      .where(
        and(
          eq(modelProviders.workspaceId, this.workspaceId),
          eq(modelProviders.endpoint, endpoint),
          eq(modelProviders.protocol, protocol),
        ),
      )
      .all()
      .sort(
        (a, b) =>
          b.updatedAt - a.updatedAt ||
          providerAccountIdText(a.id).localeCompare(providerAccountIdText(b.id)),
      )
  }

  /** `(id, name)` for every workspace provider. */
  listNames(): Array<{ id: ProviderAccountId; name: string }> {
    return this.db
      .select({ id: modelProviders.id, name: modelProviders.name })
      .from(modelProviders)
      .where(eq(modelProviders.workspaceId, this.workspaceId))
      .all()
  }

  /**
   * True when any provider in ANY workspace still points at the credential file. The credentials directory is shared
   * by the whole data dir, so a key file is only unlinked once nothing references it.
   */
  credentialReferenced(credentialId: string): boolean {
    return (
      this.db
        .select({ id: modelProviders.id })
        .from(modelProviders)
        .where(eq(modelProviders.credentialId, credentialId))
        .limit(1)
        .get() !== undefined
    )
  }

  insert(accountId: ProviderAccountId, values: ModelProviderValues): void {
    this.db
      .insert(modelProviders)
      .values({ ...values, id: accountId, workspaceId: this.workspaceId })
      .run()
  }

  /** Workspace-scoped update (a foreign workspace's row is never touched). */
  update(accountId: ProviderAccountId, values: Partial<ModelProviderValues>): void {
    this.db.update(modelProviders).set(values).where(this.inWorkspace(accountId)).run()
  }

  setKeyHealth(accountId: ProviderAccountId, health: ModelProviderKeyHealth): void {
    this.db.update(modelProviders).set(health).where(this.inWorkspace(accountId)).run()
  }

  /** Workspace-scoped delete; the `model_profiles.provider_id` foreign key refuses a provider still in use. */
  delete(accountId: ProviderAccountId): void {
    this.db.delete(modelProviders).where(this.inWorkspace(accountId)).run()
  }

  private inWorkspace(accountId: ProviderAccountId) {
    return and(eq(modelProviders.id, accountId), eq(modelProviders.workspaceId, this.workspaceId))
  }
}
