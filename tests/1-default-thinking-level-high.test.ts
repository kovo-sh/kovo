// Every default for a model profile's `thinkingLevel` is `high`, matching `DEFAULT_PROVIDER`: provider settings, the
// Drizzle column, the SQLite DDL (v1 and v15) and the pool presets. Stored rows keep their explicit level.
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import {
  POOL_TIER_PRESETS,
  RELACE_PRESETS,
  VERCEL_GATEWAY_PRESETS,
} from '../scripts/configure-model-pool.ts'
import { DEFAULT_PROVIDER, providerSettings } from '../src/domain.ts'
import { readProviderAccountId } from '../src/server/core/ids/provider-account-id.ts'
import { modelProfiles } from '../src/server/storage/schema.ts'
import { CORE_SCHEMA_MIGRATION } from '../src/server/storage/store-facade-migrations-core.ts'
import { sqliteMigrationContext } from '../src/server/storage/store-session.ts'
import { Store } from '../src/server/store.ts'

const EXPLICIT_LEVELS = ['low', 'medium', 'off'] as const

function tempDir(t: test.TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-default-thinking-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function withStore<T>(dir: string, use: (storage: Store) => T): T {
  const storage = new Store(dir, { autoRecover: false })
  try {
    return use(storage)
  } finally {
    storage.close()
  }
}

function insertProvider(storage: Store): void {
  storage.client
    .prepare(
      'INSERT INTO model_providers (id, workspace_id, name, endpoint, protocol, credential_id, updated_at) ' +
        "VALUES ('p', ?, 'Provider', 'https://api.provider-a.example/v1', 'responses', 'model-p', 1)",
    )
    .run(storage.workspace.id)
}

function storedLevels(storage: Store): Record<string, string> {
  return Object.fromEntries(storage.modelProfileRows.list().map(row => [row.id, row.thinkingLevel]))
}

test('provider settings, the Drizzle column and every pool preset default to high', () => {
  assert.equal(DEFAULT_PROVIDER.thinkingLevel, 'high')
  const parsed = providerSettings.parse({
    name: 'Model',
    endpoint: 'https://api.provider-a.example/v1',
    model: 'vendor/model-x',
    protocol: 'responses',
    key: 'sk-test-default-thinking-111111',
  })
  assert.equal(parsed.thinkingLevel, 'high')
  assert.equal(modelProfiles.thinkingLevel.default, 'high')
  for (const preset of [...POOL_TIER_PRESETS, ...VERCEL_GATEWAY_PRESETS, ...RELACE_PRESETS])
    assert.equal(preset.thinkingLevel, 'high', preset.idKey)
})

test('a fresh store fills an omitted thinking_level with high, for raw SQL and Drizzle inserts', t => {
  withStore(tempDir(t), storage => {
    insertProvider(storage)
    storage.client
      .prepare(
        'INSERT INTO model_profiles (id, workspace_id, provider_id, name, model, updated_at) ' +
          "VALUES ('raw', ?, 'p', 'Raw', 'vendor/model-x', 1)",
      )
      .run(storage.workspace.id)
    storage.db
      .insert(modelProfiles)
      .values({
        id: 'drizzle',
        workspaceId: storage.workspace.id,
        providerId: readProviderAccountId('p'),
        name: 'Drizzle',
        model: 'vendor/model-x',
        updatedAt: 1,
      })
      .run()
    assert.deepEqual(storedLevels(storage), { raw: 'high', drizzle: 'high' })
  })
})

test('explicit levels survive reopening a current store', t => {
  const dir = tempDir(t)
  withStore(dir, storage => {
    insertProvider(storage)
    const insert = storage.client.prepare(
      'INSERT INTO model_profiles (id, workspace_id, provider_id, name, model, thinking_level, updated_at) ' +
        "VALUES (?, ?, 'p', ?, 'vendor/model-x', ?, 1)",
    )
    for (const level of EXPLICIT_LEVELS) insert.run(level, storage.workspace.id, level, level)
  })
  withStore(dir, storage => {
    assert.deepEqual(storage.migrationReport.applied, [])
    assert.deepEqual(storedLevels(storage), { low: 'low', medium: 'medium', off: 'off' })
  })
})

test('explicit levels survive the v15 table rebuild; the v1 default is high', t => {
  const dir = tempDir(t)
  withStore(dir, () => {})
  const db = new DatabaseSync(join(dir, 'kovo.sqlite'))
  try {
    // Rewind to the pre-v15 shape with the real v1 DDL.
    db.exec('DROP TABLE model_profiles; DROP TABLE model_providers;')
    CORE_SCHEMA_MIGRATION.up(sqliteMigrationContext(db))
    db.exec('PRAGMA user_version = 14')
    const { id: workspaceId } = db.prepare('SELECT id FROM workspaces LIMIT 1').get() as {
      id: string
    }
    const columns = 'id, workspace_id, name, endpoint, model, protocol, credential_id, updated_at'
    const values =
      "?, ?, ?, 'https://api.provider-a.example/v1', 'vendor/model-x', 'responses', ?, 1"
    const insert = db.prepare(
      `INSERT INTO model_profiles (${columns}, thinking_level) VALUES (${values}, ?)`,
    )
    for (const level of EXPLICIT_LEVELS)
      insert.run(level, workspaceId, level, `model-legacy-${level}`, level)
    db.prepare(`INSERT INTO model_profiles (${columns}) VALUES (${values})`).run(
      'omitted',
      workspaceId,
      'omitted',
      'model-legacy-omitted',
    )
  } finally {
    db.close()
  }
  withStore(dir, storage => {
    assert.ok(storage.migrationReport.applied.some(step => step.name === 'v15_model_providers'))
    assert.deepEqual(storedLevels(storage), {
      low: 'low',
      medium: 'medium',
      off: 'off',
      omitted: 'high',
    })
  })
})
