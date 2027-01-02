// API keys belong to a provider (decision PROVIDER-KEYS a): v15 groups legacy per-model keys into providers, a key
// rotation reaches every model on the provider, a provider in use cannot be removed, and the endpoint + key save path
// (the CLI's OpenRouter sign-in) finds or creates the provider.
import assert from 'node:assert/strict'
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import {
  commitModelWithProvider,
  listModelProviders,
  planModelProvider,
  removeModelProvider,
  rotateModelProviderKey,
  saveModelProvider,
} from '../src/server/runtime/llm/model-providers.ts'
import {
  deleteModelProfile,
  listModelProfiles,
  privateModelProfiles,
  recordProfileFailure,
  recordProfileSuccess,
  saveModelProfile,
} from '../src/server/runtime/llm/model-settings.ts'
import { deleteModelProviderSentence } from '../src/components/settings/delete-model-copy.ts'
import {
  providerAccountIdText,
  readProviderAccountId,
} from '../src/server/core/ids/provider-account-id.ts'
import { Store } from '../src/server/store.ts'

const E1 = 'https://api.provider-a.example/v1'
const E2 = 'https://api.provider-b.example/v1'
const K1 = 'sk-test-provider-key-one-111111'
const K2 = 'sk-test-provider-key-two-222222'
const K3 = 'sk-test-provider-key-three-3333'

function tempDir(t: test.TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-model-providers-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function openStore(t: test.TestContext, dir: string): Store {
  const storage = new Store(dir, { autoRecover: false })
  t.after(() => {
    try {
      storage.close()
    } catch {
      /* already closed by the test */
    }
  })
  return storage
}

const model = (name: string, extra: Record<string, unknown> = {}) => ({
  name,
  model: 'vendor/model-x',
  contextWindow: 128_000,
  inputCostPerMtok: 0,
  cachedInputCostPerMtok: 0,
  outputCostPerMtok: 0,
  ...extra,
})

const credentialFile = (dir: string, id: string) => join(dir, 'credentials', id)

function providerCredentialId(storage: Store, providerId: string): string {
  const row = storage.modelProviderRows.find(readProviderAccountId(providerId))
  assert.ok(row)
  return row.credentialId
}

// --- v15 migration ------------------------------------------------------------------------------------------------

interface LegacyProfile {
  id: string
  endpoint: string
  protocol: string
  credentialId: string
  key: string | null
  updatedAt: number
}

/** Rewind a fresh data dir to the pre-v15 shape (`model_profiles` with endpoint/protocol/credential_id, user_version 14). */
function writeLegacyDataDir(dir: string, profiles: readonly LegacyProfile[]): void {
  new Store(dir, { autoRecover: false }).close()
  const db = new DatabaseSync(join(dir, 'kovo.sqlite'))
  try {
    const workspaceId = (db.prepare('SELECT id FROM workspaces LIMIT 1').get() as { id: string }).id
    db.exec(`
      DROP TABLE model_profiles;
      DROP TABLE model_providers;
      CREATE TABLE model_profiles (
        id TEXT PRIMARY KEY NOT NULL, workspace_id TEXT NOT NULL REFERENCES workspaces(id), name TEXT NOT NULL,
        endpoint TEXT NOT NULL, model TEXT NOT NULL, protocol TEXT NOT NULL, credential_id TEXT NOT NULL,
        priority INTEGER NOT NULL DEFAULT 100, enabled INTEGER NOT NULL DEFAULT 1,
        context_window INTEGER NOT NULL DEFAULT 1048576, max_tokens INTEGER NOT NULL DEFAULT 16384,
        thinking_level TEXT NOT NULL DEFAULT 'medium', role_affinity TEXT NOT NULL DEFAULT 'any',
        input_cost_per_mtok REAL NOT NULL DEFAULT 0.15, cached_input_cost_per_mtok REAL NOT NULL DEFAULT 0.003,
        output_cost_per_mtok REAL NOT NULL DEFAULT 0.6, health_state TEXT NOT NULL DEFAULT 'closed',
        cooldown_until INTEGER, last_error TEXT, updated_at INTEGER NOT NULL
      );
      CREATE INDEX model_profiles_workspace ON model_profiles (workspace_id, priority);
      PRAGMA user_version = 14;
    `)
    const insert = db.prepare(
      'INSERT INTO model_profiles (id, workspace_id, name, endpoint, model, protocol, credential_id, updated_at) ' +
        'VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
    )
    for (const p of profiles) {
      insert.run(
        p.id,
        workspaceId,
        `Model ${p.id}`,
        p.endpoint,
        'vendor/model-x',
        p.protocol,
        p.credentialId,
        p.updatedAt,
      )
      if (p.key !== null) {
        writeFileSync(credentialFile(dir, p.credentialId), `${p.key}\n`, { mode: 0o600 })
        chmodSync(credentialFile(dir, p.credentialId), 0o600)
      }
    }
  } finally {
    db.close()
  }
}

const LEGACY: readonly LegacyProfile[] = [
  // a + b: same endpoint, protocol and key bytes -> one provider; b is newest, so its key file survives.
  {
    id: 'a',
    endpoint: E1,
    protocol: 'responses',
    credentialId: 'model-legacy-a',
    key: K1,
    updatedAt: 1_000,
  },
  {
    id: 'b',
    endpoint: E1,
    protocol: 'responses',
    credentialId: 'model-legacy-b',
    key: K1,
    updatedAt: 2_000,
  },
  // c: same endpoint, different key -> its own provider.
  {
    id: 'c',
    endpoint: E1,
    protocol: 'responses',
    credentialId: 'model-legacy-c',
    key: K2,
    updatedAt: 1_500,
  },
  // d: same key, other protocol -> its own provider.
  {
    id: 'd',
    endpoint: E1,
    protocol: 'chat-completions',
    credentialId: 'model-legacy-d',
    key: K1,
    updatedAt: 1_200,
  },
  // e: key file missing -> never guessed at, keeps its own credential in its own provider.
  {
    id: 'e',
    endpoint: E1,
    protocol: 'responses',
    credentialId: 'model-legacy-e',
    key: null,
    updatedAt: 900,
  },
]

function profileProviders(storage: Store): Map<string, string> {
  const rows = storage.modelProfileRows.list()
  return new Map(rows.map(row => [row.id, providerAccountIdText(row.providerId)]))
}

test('v15 groups legacy profiles into providers by endpoint, protocol and key bytes, then sweeps duplicate keys', t => {
  const dir = tempDir(t)
  writeLegacyDataDir(dir, LEGACY)
  const storage = openStore(t, dir)

  const byProfile = profileProviders(storage)
  assert.equal(byProfile.size, 5, 'every legacy model profile is migrated, none dropped')
  assert.equal(
    byProfile.get('a'),
    byProfile.get('b'),
    'same key on the same endpoint shares one provider',
  )
  assert.equal(new Set(byProfile.values()).size, 4)
  assert.equal(storage.modelProviderRows.list().length, 4)

  const shared = storage.modelProviderRows.find(readProviderAccountId(byProfile.get('a')!))!
  assert.equal(
    shared.credentialId,
    'model-legacy-b',
    "the newest member's key file survives as the provider key",
  )
  assert.equal(shared.endpoint, E1)
  assert.equal(shared.name, 'api.provider-a.example')
  assert.equal(providerCredentialId(storage, byProfile.get('e')!), 'model-legacy-e')

  assert.equal(
    existsSync(credentialFile(dir, 'model-legacy-a')),
    false,
    'the duplicate key file is removed after commit',
  )
  for (const kept of ['model-legacy-b', 'model-legacy-c', 'model-legacy-d'])
    assert.equal(existsSync(credentialFile(dir, kept)), true, `${kept} is still referenced`)
  const pending = storage.client
    .prepare('SELECT value FROM store_settings WHERE key = ?')
    .get('model_credentials_retired')
  assert.equal(pending, undefined, 'the retirement list is cleared once swept')

  const load = privateModelProfiles(storage)
  const keyOf = (id: string) => load.find(p => p.id === id)?.key
  assert.deepEqual(
    [keyOf('a'), keyOf('b'), keyOf('c'), keyOf('d'), keyOf('e')],
    [K1, K1, K2, K1, undefined],
  )
  assert.equal(load.find(p => p.id === 'd')?.protocol, 'chat-completions')
})

test('v15 is idempotent: reopening, or re-running the step on a migrated DB, changes nothing', t => {
  const dir = tempDir(t)
  writeLegacyDataDir(dir, LEGACY)
  let storage = openStore(t, dir)
  const before = profileProviders(storage)
  const providersBefore = storage.modelProviderRows.list()
  storage.close()

  const db = new DatabaseSync(join(dir, 'kovo.sqlite'))
  db.exec('PRAGMA user_version = 14')
  db.close()
  storage = openStore(t, dir)
  assert.deepEqual(
    storage.migrationReport.applied.map(step => step.name),
    [
      'v15_model_providers',
      'v16_finding_fingerprint_static_words',
      'v17_exchange_response_extent',
      'v18_events_run_kind_index',
      'v19_patch_trial_job',
      'v20_steps_and_patches',
      'v21_unfinished_checks',
      'v22_mvp_cleanup',
      'v23_run_llm_costs',
      'v24_parked_approvals_and_write_rules',
    ],
  )
  assert.deepEqual(profileProviders(storage), before)
  assert.deepEqual(storage.modelProviderRows.list(), providersBefore)
  for (const kept of ['model-legacy-b', 'model-legacy-c', 'model-legacy-d'])
    assert.equal(existsSync(credentialFile(dir, kept)), true)
  storage.close()

  storage = openStore(t, dir)
  assert.deepEqual(storage.migrationReport.applied, [])
  assert.deepEqual(profileProviders(storage), before)
})

// --- Rotation / removal -------------------------------------------------------------------------------------------

test('rotating a provider key updates every model on it and retires the old key file', async t => {
  const dir = tempDir(t)
  const storage = openStore(t, dir)
  const created = saveModelProvider(
    { name: 'Provider A', endpoint: E1, protocol: 'responses', key: K1 },
    storage,
  )
  assert.equal(created.kind, 'created')
  const providerId = created.providerId
  const first = await saveModelProfile({ ...model('First'), providerId }, storage, {
    skipConnectionCheck: true,
  })
  const second = await saveModelProfile(
    { ...model('Second', { model: 'vendor/model-y' }), providerId },
    storage,
    {
      skipConnectionCheck: true,
    },
  )
  assert.deepEqual(first.provider, { kind: 'attached', providerId })
  assert.deepEqual(second.provider, { kind: 'attached', providerId })
  assert.deepEqual(
    privateModelProfiles(storage).map(p => p.key),
    [K1, K1],
  )

  recordProfileFailure(first.id, 'HTTP 401 invalid key', true, storage, {
    kind: 'auth',
    status: 401,
  })
  assert.equal(
    listModelProviders(storage)[0]!.keyHealth.state,
    'rejected',
    'a 401 is shown on the provider',
  )
  const oldCredential = providerCredentialId(storage, providerId)

  const rotated = rotateModelProviderKey({ providerId, key: K2 }, storage)
  assert.deepEqual(rotated, { kind: 'rotated', providerId, models: 2 })
  assert.deepEqual(
    privateModelProfiles(storage).map(p => p.key),
    [K2, K2],
    'both models use the new key',
  )
  assert.equal(existsSync(credentialFile(dir, oldCredential)), false)
  assert.equal(existsSync(`${credentialFile(dir, oldCredential)}.pin`), false)
  const newCredential = providerCredentialId(storage, providerId)
  assert.equal(readFileSync(credentialFile(dir, newCredential), 'utf8'), K2)
  const [provider] = listModelProviders(storage)
  assert.deepEqual(provider!.keyHealth, { state: 'ok' })
  assert.deepEqual(provider!.models.map(m => m.name).sort(), ['First', 'Second'])
  assert.equal(listModelProfiles(storage).find(p => p.id === first.id)?.healthState, 'closed')
})

test('removing a provider is refused while models use it, then removes its key file', async t => {
  const dir = tempDir(t)
  const storage = openStore(t, dir)
  const { providerId } = saveModelProvider(
    { name: 'Provider A', endpoint: E1, protocol: 'responses', key: K1 },
    storage,
  )
  const saved = await saveModelProfile({ ...model('Uses A'), providerId }, storage, {
    skipConnectionCheck: true,
  })
  const credentialId = providerCredentialId(storage, providerId)

  const refused = removeModelProvider({ providerId }, storage)
  assert.equal(refused.kind, 'in_use')
  assert.ok(refused.kind === 'in_use')
  assert.deepEqual(refused.models, ['Uses A'])
  assert.match(refused.message, /still used by 1 model \(Uses A\)/)
  assert.equal(existsSync(credentialFile(dir, credentialId)), true)

  const second = await saveModelProfile({ ...model('Also uses A'), providerId }, storage, {
    skipConnectionCheck: true,
  })
  // The delete dialog's provider sentence matches what deleting each model actually does.
  assert.match(
    deleteModelProviderSentence({ id: saved.id, providerId }, listModelProfiles(storage)),
    /stay saved under Providers for the 1 other model on it/,
  )
  deleteModelProfile(saved.id, storage)
  assert.equal(
    existsSync(credentialFile(dir, credentialId)),
    true,
    'deleting one of two models keeps the shared provider key',
  )
  assert.match(
    deleteModelProviderSentence({ id: second.id, providerId }, listModelProfiles(storage)),
    /last model on its provider, so that provider and its saved API key are deleted too/,
  )
  deleteModelProfile(second.id, storage)
  assert.equal(
    existsSync(credentialFile(dir, credentialId)),
    false,
    'the last model takes the provider key with it',
  )
  assert.deepEqual(listModelProviders(storage), [])
})

test('deleting the last model on a provider deletes its key file and .pin (the delete dialog promise)', async t => {
  const dir = tempDir(t)
  const storage = openStore(t, dir)
  const saved = await saveModelProfile(
    { ...model('Only model'), endpoint: E1, protocol: 'responses', key: K1 },
    storage,
    {
      skipConnectionCheck: true,
    },
  )
  const [provider] = listModelProviders(storage)
  const credentialId = providerCredentialId(storage, provider!.id)
  assert.equal(existsSync(credentialFile(dir, credentialId)), true)
  assert.equal(existsSync(`${credentialFile(dir, credentialId)}.pin`), true)

  deleteModelProfile(saved.id, storage)
  assert.equal(existsSync(credentialFile(dir, credentialId)), false)
  assert.equal(existsSync(`${credentialFile(dir, credentialId)}.pin`), false)
  assert.deepEqual(listModelProviders(storage), [])
})

test('a provider update keeps its key, but moving endpoint or protocol needs a new key', t => {
  const storage = openStore(t, tempDir(t))
  const { providerId } = saveModelProvider(
    { name: 'Provider A', endpoint: E1, protocol: 'responses', key: K1 },
    storage,
  )
  assert.deepEqual(
    saveModelProvider(
      { id: providerId, name: 'Renamed', endpoint: E1, protocol: 'responses' },
      storage,
    ),
    {
      kind: 'renamed',
      providerId,
    },
  )
  assert.throws(
    () =>
      saveModelProvider(
        { id: providerId, name: 'Renamed', endpoint: E2, protocol: 'responses' },
        storage,
      ),
    /endpoint or protocol requires re-entering the API key/,
  )
  assert.equal(
    saveModelProvider(
      { id: providerId, name: 'Renamed', endpoint: E2, protocol: 'responses', key: K2 },
      storage,
    ).kind,
    'rotated',
  )
  assert.equal(storage.modelProviderRows.find(readProviderAccountId(providerId))?.endpoint, E2)
})

// --- Endpoint + key convenience path ------------------------------------------------------------------------------

test('endpoint + key saves reuse the provider holding the key or create one, never rotate', async t => {
  const dir = tempDir(t)
  const storage = openStore(t, dir)
  const opts = { skipConnectionCheck: true }
  const viaEndpoint = (name: string, key: string, extra: Record<string, unknown> = {}) =>
    saveModelProfile(
      { ...model(name), endpoint: E1, protocol: 'responses', key, ...extra },
      storage,
      opts,
    )
  const keysByName = () =>
    Object.fromEntries(privateModelProfiles(storage).map(p => [p.name, p.key]))

  const first = await viaEndpoint('One', K1)
  assert.equal(first.provider.kind, 'created')
  const providerId = first.provider.providerId
  const credentialId = providerCredentialId(storage, providerId)

  const second = await viaEndpoint('Two', K1)
  assert.deepEqual(
    second.provider,
    { kind: 'matched', providerId },
    'the same key reuses the provider',
  )
  assert.equal(
    providerCredentialId(storage, providerId),
    credentialId,
    'no new key file for the same key',
  )

  const edited = await viaEndpoint('One', '', { id: first.id, priority: 50 })
  assert.deepEqual(edited.provider, { kind: 'kept', providerId })

  const third = await viaEndpoint('Three', K2)
  assert.equal(third.provider.kind, 'created', 'another key on the endpoint is another provider')
  assert.notEqual(third.provider.providerId, providerId)
  assert.deepEqual(keysByName(), { One: K1, Two: K1, Three: K2 })
  assert.equal(
    existsSync(credentialFile(dir, credentialId)),
    true,
    'the first provider keeps its key file',
  )

  const fourth = await viaEndpoint('Four', K2)
  assert.deepEqual(fourth.provider, { kind: 'matched', providerId: third.provider.providerId })

  const elsewhere = await saveModelProfile(
    { ...model('Five'), endpoint: E2, protocol: 'responses', key: K1 },
    storage,
    opts,
  )
  assert.equal(elsewhere.provider.kind, 'created')
  await assert.rejects(viaEndpoint('Six', ''), /API key is required/)
})

test('providerId + key explicitly rotates that provider for every model on it', async t => {
  const dir = tempDir(t)
  const storage = openStore(t, dir)
  const opts = { skipConnectionCheck: true }
  const { providerId } = saveModelProvider(
    { name: 'Account', endpoint: E1, protocol: 'responses', key: K1 },
    storage,
  )
  const other = saveModelProvider(
    { name: 'Other', endpoint: E1, protocol: 'responses', key: K2 },
    storage,
  )
  await saveModelProfile({ ...model('One'), providerId }, storage, opts)
  await saveModelProfile({ ...model('Other model'), providerId: other.providerId }, storage, opts)
  const credentialId = providerCredentialId(storage, providerId)

  const same = await saveModelProfile({ ...model('Two'), providerId, key: K1 }, storage, opts)
  assert.deepEqual(
    same.provider,
    { kind: 'matched', providerId },
    'the stored key is not re-minted',
  )
  assert.equal(providerCredentialId(storage, providerId), credentialId)

  const rotated = await saveModelProfile({ ...model('Three'), providerId, key: K3 }, storage, opts)
  assert.deepEqual(rotated.provider, { kind: 'rotated', providerId })
  assert.deepEqual(Object.fromEntries(privateModelProfiles(storage).map(p => [p.name, p.key])), {
    One: K3,
    Two: K3,
    Three: K3,
    'Other model': K2,
  })
  assert.equal(
    existsSync(credentialFile(dir, credentialId)),
    false,
    'the replaced key file is retired',
  )
})

test('a model-save rotation re-reads the provider row inside the transaction', async t => {
  const dir = tempDir(t)
  const storage = openStore(t, dir)
  const { providerId } = saveModelProvider(
    { name: 'Account', endpoint: E1, protocol: 'responses', key: K1 },
    storage,
  )
  const saved = await saveModelProfile({ ...model('One'), providerId }, storage, {
    skipConnectionCheck: true,
  })
  const existing = storage.modelProfileRows.find(saved.id)
  // The plan snapshots the provider row; another save rotates the key before this one commits (the `await` gap).
  const ref = { kind: 'rotate', providerId: readProviderAccountId(providerId), key: K3 } as const
  const plan = planModelProvider(storage, ref, existing)
  assert.equal(plan.kind, 'rotate')
  const snapshotCredential = providerCredentialId(storage, providerId)
  rotateModelProviderKey({ providerId, key: K2 }, storage)
  const interimCredential = providerCredentialId(storage, providerId)
  assert.notEqual(interimCredential, snapshotCredential)

  const resolution = commitModelWithProvider(storage, plan, () => {})
  assert.deepEqual(resolution, { kind: 'rotated', providerId })
  const finalCredential = providerCredentialId(storage, providerId)
  assert.equal(readFileSync(credentialFile(dir, finalCredential), 'utf8'), K3)
  // The key file the commit actually replaced is retired, not the stale snapshot's (already gone).
  assert.equal(existsSync(credentialFile(dir, interimCredential)), false)
  assert.equal(existsSync(credentialFile(dir, snapshotCredential)), false)
  assert.deepEqual(
    privateModelProfiles(storage).map(p => p.key),
    [K3],
  )
})

test('a 401 marks the provider key rejected and the next success clears it', async t => {
  const storage = openStore(t, tempDir(t))
  const saved = await saveModelProfile(
    { ...model('One'), endpoint: E1, protocol: 'responses', key: K1 },
    storage,
    {
      skipConnectionCheck: true,
    },
  )
  recordProfileFailure(saved.id, 'HTTP 503 upstream', false, storage, {
    kind: 'server',
    status: 503,
  })
  assert.deepEqual(
    listModelProviders(storage)[0]!.keyHealth,
    { state: 'ok' },
    'model errors stay on the model',
  )
  recordProfileFailure(saved.id, 'HTTP 402 no credit', true, storage, {
    kind: 'quota',
    status: 402,
  })
  const health = listModelProviders(storage)[0]!.keyHealth
  assert.equal(health.state, 'no_credit')
  recordProfileSuccess(saved.id, storage)
  assert.deepEqual(listModelProviders(storage)[0]!.keyHealth, { state: 'ok' })
})
