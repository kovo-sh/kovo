/**
 * Migration v15: API keys belong to a provider, not to each model (decision PROVIDER-KEYS a).
 *
 * Before v15 every `model_profiles` row carried its own `endpoint`, `protocol` and `credential_id` (one key file per
 * model). v15 adds `model_providers` and rebuilds `model_profiles` around a required `provider_id`. Existing rows are
 * grouped into providers by `(workspace, endpoint, protocol, effective key bytes)`: models that hold the same key on the
 * same endpoint share one provider, the same endpoint with different keys stays split. A key file that cannot be read
 * here (missing, symlinked, mispermissioned) is never guessed at: its model keeps its own credential in its own provider.
 *
 * The step only rewrites SQLite. The duplicate key files it retires are listed in `store_settings` inside the same
 * transaction and unlinked by {@link sweepRetiredModelCredentials} after the migration has committed.
 */
import { createHash, randomUUID } from 'node:crypto'
import { lstatSync, readFileSync, unlinkSync } from 'node:fs'
import { dirname, join } from 'node:path'
import type { DatabaseSync } from 'node:sqlite'
import { kovoCredentialsDir } from '../core/config/kovo-paths.ts'
import type { MigrationContext, MigrationStep } from './store-session.ts'

/** `store_settings` key holding the credential ids v15 retired (JSON string array) until the post-commit sweep. */
const RETIRED_MODEL_CREDENTIALS_SETTING = 'model_credentials_retired'

function isSafeCredentialId(id: string): boolean {
  // @syntactic-regex: wire-grammar POSIX portable filename character set — credential ids are plain file names in credentials/.
  return /^[A-Za-z0-9._-]{1,128}$/.test(id) && id !== '.' && id !== '..'
}

const MODEL_PROVIDERS_DDL = `
  CREATE TABLE IF NOT EXISTS model_providers (
    id TEXT PRIMARY KEY NOT NULL,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id),
    name TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    protocol TEXT NOT NULL,
    credential_id TEXT NOT NULL,
    key_health TEXT NOT NULL DEFAULT 'ok' CHECK (key_health IN ('ok', 'rejected', 'no_credit')),
    key_error TEXT,
    key_health_at INTEGER,
    updated_at INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS model_providers_workspace_endpoint ON model_providers (workspace_id, endpoint, protocol);
`

/** Per-model columns carried over verbatim from the pre-v15 `model_profiles` table. */
const PROFILE_COLUMNS = [
  'id',
  'workspace_id',
  'name',
  'model',
  'priority',
  'enabled',
  'context_window',
  'max_tokens',
  'thinking_level',
  'role_affinity',
  'input_cost_per_mtok',
  'cached_input_cost_per_mtok',
  'output_cost_per_mtok',
  'health_state',
  'cooldown_until',
  'last_error',
  'updated_at',
] as const

const MODEL_PROFILES_V15_DDL = `
  CREATE TABLE model_profiles_v15 (
    id TEXT PRIMARY KEY NOT NULL,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id),
    provider_id TEXT NOT NULL REFERENCES model_providers(id),
    name TEXT NOT NULL,
    model TEXT NOT NULL,
    priority INTEGER NOT NULL DEFAULT 100,
    enabled INTEGER NOT NULL DEFAULT 1,
    context_window INTEGER NOT NULL DEFAULT 1048576,
    max_tokens INTEGER NOT NULL DEFAULT 16384,
    thinking_level TEXT NOT NULL DEFAULT 'medium',
    role_affinity TEXT NOT NULL DEFAULT 'any',
    input_cost_per_mtok REAL NOT NULL DEFAULT 0.15,
    cached_input_cost_per_mtok REAL NOT NULL DEFAULT 0.003,
    output_cost_per_mtok REAL NOT NULL DEFAULT 0.6,
    health_state TEXT NOT NULL DEFAULT 'closed',
    cooldown_until INTEGER,
    last_error TEXT,
    updated_at INTEGER NOT NULL
  );
`

const MODEL_PROFILES_INDEXES_DDL = `
  CREATE INDEX IF NOT EXISTS model_profiles_workspace ON model_profiles (workspace_id, priority);
  CREATE INDEX IF NOT EXISTS model_profiles_provider ON model_profiles (provider_id);
`

interface LegacyProfileRow {
  id: string
  workspace_id: string
  endpoint: string
  protocol: string
  credential_id: string
  updated_at: number
}

/** The key a legacy credential file holds, or why it could not be read (the model then keeps its own provider). */
type LegacyKeyRead =
  | { readonly kind: 'read'; readonly digest: string }
  | { readonly kind: 'unreadable'; readonly reason: string }

function readLegacyKeyDigest(credentialsDir: string | null, credentialId: string): LegacyKeyRead {
  if (credentialsDir === null) return { kind: 'unreadable', reason: 'in_memory_database' }
  if (!isSafeCredentialId(credentialId))
    return { kind: 'unreadable', reason: 'unsafe_credential_id' }
  const path = join(credentialsDir, credentialId)
  try {
    const st = lstatSync(path)
    if (st.isSymbolicLink() || !st.isFile() || (st.mode & 0o077) !== 0)
      return { kind: 'unreadable', reason: 'not_owner_only_file' }
    const key = readFileSync(path, 'utf8').trim()
    if (!key) return { kind: 'unreadable', reason: 'empty' }
    return { kind: 'read', digest: createHash('sha256').update(key, 'utf8').digest('hex') }
  } catch (error) {
    // ENOENT / EACCES: the model keeps its own credential; the runtime loader reports the unreadable key as before.
    return {
      kind: 'unreadable',
      reason: String((error as NodeJS.ErrnoException).code ?? 'read_failed'),
    }
  }
}

/** The data directory of the `main` database file, or `null` for an in-memory database. */
function dataDirectoryOf(client: DatabaseSync): string | null {
  const rows = client.prepare('PRAGMA database_list').all() as Array<{ name: string; file: string }>
  const file = rows.find(row => row.name === 'main')?.file ?? ''
  return file ? dirname(file) : null
}

function providerNameFor(endpoint: string): string {
  try {
    return new URL(endpoint).host || endpoint
  } catch {
    return endpoint
  }
}

interface ProviderGroup {
  readonly providerId: string
  readonly row: LegacyProfileRow
  readonly memberIds: string[]
  readonly retired: string[]
}

/** Group legacy rows (newest first) into providers; the newest member's credential survives as the provider key. */
function groupLegacyProfiles(
  rows: readonly LegacyProfileRow[],
  credentialsDir: string | null,
): ProviderGroup[] {
  const groups = new Map<string, ProviderGroup>()
  for (const row of rows) {
    const key = readLegacyKeyDigest(credentialsDir, row.credential_id)
    const identity = key.kind === 'read' ? `key:${key.digest}` : `credential:${row.credential_id}`
    const groupKey = [row.workspace_id, row.endpoint, row.protocol, identity].join('\0')
    const group = groups.get(groupKey)
    if (!group) {
      groups.set(groupKey, { providerId: randomUUID(), row, memberIds: [row.id], retired: [] })
      continue
    }
    group.memberIds.push(row.id)
    if (row.credential_id !== group.row.credential_id && !group.retired.includes(row.credential_id))
      group.retired.push(row.credential_id)
  }
  return [...groups.values()]
}

function uniqueProviderName(base: string, taken: Set<string>): string {
  let name = base
  for (let n = 2; taken.has(name.toLowerCase()); n += 1) name = `${base} (${n})`
  taken.add(name.toLowerCase())
  return name
}

function readRetiredSetting(client: DatabaseSync): string[] {
  const row = client
    .prepare('SELECT value FROM store_settings WHERE key = ?')
    .get(RETIRED_MODEL_CREDENTIALS_SETTING) as { value: string } | undefined
  if (!row) return []
  const parsed: unknown = JSON.parse(row.value)
  if (!Array.isArray(parsed) || !parsed.every(id => typeof id === 'string'))
    throw new Error(`store_settings.${RETIRED_MODEL_CREDENTIALS_SETTING} is malformed.`)
  return parsed as string[]
}

function migrateModelProfilesToProviders(ctx: MigrationContext): void {
  const { client } = ctx
  client.exec(MODEL_PROVIDERS_DDL)
  // Idempotent: a table that already references providers is the v15 shape.
  if (ctx.existingColumns('model_profiles').has('provider_id')) {
    client.exec(MODEL_PROFILES_INDEXES_DDL)
    return
  }
  const dataDir = dataDirectoryOf(client)
  const credentialsDir = dataDir === null ? null : kovoCredentialsDir(dataDir)
  const rows = client
    .prepare(
      'SELECT id, workspace_id, endpoint, protocol, credential_id, updated_at FROM model_profiles ' +
        'ORDER BY workspace_id, updated_at DESC, id',
    )
    .all()
    .map(row => ({
      id: String(row.id),
      workspace_id: String(row.workspace_id),
      endpoint: String(row.endpoint),
      protocol: String(row.protocol),
      credential_id: String(row.credential_id),
      updated_at: Number(row.updated_at),
    }))
  const groups = groupLegacyProfiles(rows, credentialsDir)

  const insertProvider = client.prepare(
    'INSERT INTO model_providers (id, workspace_id, name, endpoint, protocol, credential_id, updated_at) ' +
      'VALUES (?, ?, ?, ?, ?, ?, ?)',
  )
  const namesByWorkspace = new Map<string, Set<string>>()
  for (const group of groups) {
    const taken = namesByWorkspace.get(group.row.workspace_id) ?? new Set<string>()
    namesByWorkspace.set(group.row.workspace_id, taken)
    const { row } = group
    insertProvider.run(
      group.providerId,
      row.workspace_id,
      uniqueProviderName(providerNameFor(row.endpoint), taken),
      row.endpoint,
      row.protocol,
      row.credential_id,
      row.updated_at,
    )
  }

  client.exec(MODEL_PROFILES_V15_DDL)
  const columns = PROFILE_COLUMNS.join(', ')
  const copyProfile = client.prepare(
    `INSERT INTO model_profiles_v15 (${columns}, provider_id) SELECT ${columns}, ? FROM model_profiles WHERE id = ?`,
  )
  for (const group of groups)
    for (const profileId of group.memberIds) copyProfile.run(group.providerId, profileId)
  client.exec(`
    DROP TABLE model_profiles;
    ALTER TABLE model_profiles_v15 RENAME TO model_profiles;
  `)
  client.exec(MODEL_PROFILES_INDEXES_DDL)

  const retired = groups.flatMap(group => group.retired)
  if (retired.length > 0) {
    const pending = [...new Set([...readRetiredSetting(client), ...retired])]
    client
      .prepare(
        'INSERT INTO store_settings (key, value, updated_at) VALUES (?, ?, ?) ' +
          'ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at',
      )
      .run(RETIRED_MODEL_CREDENTIALS_SETTING, JSON.stringify(pending), Date.now())
  }
}

export const MODEL_PROVIDERS_MIGRATION: MigrationStep = {
  version: 15,
  name: 'v15_model_providers',
  up: migrateModelProfilesToProviders,
}

function unlinkIfPresent(path: string): void {
  try {
    unlinkSync(path)
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error
  }
}

/**
 * Post-commit half of v15: unlink the duplicate key files (and `.pin` sidecars) the migration retired. Runs after the
 * migration transaction committed, never inside it, so a rolled-back migration can never lose a key. A credential a
 * provider still references is kept. Re-running is safe: absent files are fine and the setting is cleared last.
 * Stale `.pin-ledger.json` entries for removed ids are inert (credential ids are random and never reused).
 */
export function sweepRetiredModelCredentials(client: DatabaseSync, directory: string): void {
  const pending = readRetiredSetting(client)
  if (pending.length === 0) return
  const referenced = new Set(
    (
      client.prepare('SELECT credential_id FROM model_providers').all() as Array<{
        credential_id: string
      }>
    ).map(row => row.credential_id),
  )
  const credentialsDir = kovoCredentialsDir(directory)
  for (const credentialId of pending) {
    // A still-referenced or tampered id is never unlinked.
    if (referenced.has(credentialId) || !isSafeCredentialId(credentialId)) continue
    unlinkIfPresent(join(credentialsDir, credentialId))
    unlinkIfPresent(join(credentialsDir, `${credentialId}.pin`))
  }
  client.prepare('DELETE FROM store_settings WHERE key = ?').run(RETIRED_MODEL_CREDENTIALS_SETTING)
}
