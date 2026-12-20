import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test } from 'node:test'
import { prepareIsolatedDataDir } from '../scripts/benchmark-realistic-data-dir.ts'

const PROFILE_TAIL =
  'priority INTEGER NOT NULL, enabled INTEGER NOT NULL, context_window INTEGER NOT NULL, max_tokens INTEGER NOT NULL, ' +
  'thinking_level TEXT NOT NULL, role_affinity TEXT NOT NULL, input_cost_per_mtok REAL NOT NULL, ' +
  'cached_input_cost_per_mtok REAL NOT NULL, output_cost_per_mtok REAL NOT NULL, updated_at INTEGER NOT NULL'
const PROFILE_VALUES = "100, 1, 1048576, 16384, 'medium', 'any', 0.15, 0.003, 0.6, 1"

function sourceDir(build: (db: DatabaseSync) => void): {
  root: string
  source: string
  target: string
} {
  const root = mkdtempSync(join(tmpdir(), 'kovo-pre-v15-'))
  const source = join(root, 'source')
  mkdirSync(join(source, 'credentials'), { recursive: true, mode: 0o700 })
  writeFileSync(join(source, 'credentials', 'cred-a'), 'k', { mode: 0o600 })
  const db = new DatabaseSync(join(source, 'kovo.sqlite'))
  db.exec(
    'CREATE TABLE workspaces (id TEXT PRIMARY KEY, name TEXT, actor_id TEXT, created_at INTEGER)',
  )
  db.exec("INSERT INTO workspaces VALUES ('ws-1', 'Lab', 'actor-1', 1)")
  build(db)
  db.close()
  return { root, source, target: join(root, 'target') }
}

function seededProfiles(target: string): Array<Record<string, unknown>> {
  const db = new DatabaseSync(join(target, 'kovo.sqlite'), { readOnly: true })
  try {
    return db
      .prepare(
        'select p.name, p.model, v.endpoint, v.protocol, v.credential_id, v.name as provider_name, p.workspace_id ' +
          'from model_profiles p join model_providers v on v.id = p.provider_id',
      )
      .all()
      .map(row => ({ ...row }))
  } finally {
    db.close()
  }
}

test('pre-v15 source DB without model_providers seeds each profile as its own provider', () => {
  const dirs = sourceDir(db => {
    db.exec(
      'CREATE TABLE model_profiles (id TEXT PRIMARY KEY, workspace_id TEXT, name TEXT, endpoint TEXT, model TEXT, ' +
        `protocol TEXT, credential_id TEXT, ${PROFILE_TAIL})`,
    )
    db.exec(
      "INSERT INTO model_profiles VALUES ('p-1', 'ws-1', 'flash', 'https://llm.example/v1', 'model-x', 'responses', " +
        `'cred-a', ${PROFILE_VALUES})`,
    )
  })
  try {
    const result = prepareIsolatedDataDir({ sourceDataDir: dirs.source, targetDir: dirs.target })
    assert.deepEqual(result.profileNames, ['flash'])
    assert.deepEqual(seededProfiles(dirs.target), [
      {
        name: 'flash',
        model: 'model-x',
        endpoint: 'https://llm.example/v1',
        protocol: 'responses',
        credential_id: 'cred-a',
        provider_name: 'flash',
        workspace_id: 'ws-1',
      },
    ])
  } finally {
    rmSync(dirs.root, { recursive: true, force: true })
  }
})

test('v15 source DB keeps the model_providers join', () => {
  const dirs = sourceDir(db => {
    db.exec(
      'CREATE TABLE model_providers (id TEXT PRIMARY KEY, workspace_id TEXT, name TEXT, endpoint TEXT, ' +
        'protocol TEXT, credential_id TEXT, updated_at INTEGER)',
    )
    db.exec(
      "INSERT INTO model_providers VALUES ('prov-1', 'ws-1', 'Router', 'https://llm.example/v1', 'responses', 'cred-a', 1)",
    )
    db.exec(
      'CREATE TABLE model_profiles (id TEXT PRIMARY KEY, workspace_id TEXT, provider_id TEXT, name TEXT, model TEXT, ' +
        `${PROFILE_TAIL})`,
    )
    db.exec(
      `INSERT INTO model_profiles VALUES ('p-1', 'ws-1', 'prov-1', 'flash', 'model-x', ${PROFILE_VALUES})`,
    )
  })
  try {
    prepareIsolatedDataDir({ sourceDataDir: dirs.source, targetDir: dirs.target })
    assert.deepEqual(seededProfiles(dirs.target), [
      {
        name: 'flash',
        model: 'model-x',
        endpoint: 'https://llm.example/v1',
        protocol: 'responses',
        credential_id: 'cred-a',
        provider_name: 'Router',
        workspace_id: 'ws-1',
      },
    ])
  } finally {
    rmSync(dirs.root, { recursive: true, force: true })
  }
})
