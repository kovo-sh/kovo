// `kovo-pool-sync --with-creds` mirrors model profiles AND the provider row that owns their key: the real remote
// program (spawned exactly as the ssh leg runs it) inserts the provider once, attaches every model to it, and the
// remote pool then loads with the synced key.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import {
  buildCredsPayload,
  parseCredsResult,
  readLocalProfiles,
  REMOTE_CREDS_PROGRAM,
} from '../scripts/lib/pool-sync-creds.mts'
import { saveModelProvider } from '../src/server/runtime/llm/model-providers.ts'
import { privateModelProfiles, saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const KEY = 'sk-test-pool-sync-provider-key-9999'

function runRemote(dataDir: string, mode: 'apply' | 'check', payload: string) {
  const child = spawnSync(
    process.execPath,
    ['--input-type=module', '-e', REMOTE_CREDS_PROGRAM, dataDir, mode],
    {
      cwd: REPO_ROOT,
      input: payload,
      encoding: 'utf8',
      timeout: 60_000,
    },
  )
  assert.equal(child.status, 0, child.stderr)
  assert.equal(child.stdout.includes(KEY), false, 'the remote program never echoes key bytes')
  return parseCredsResult(child.stdout)
}

test('pool-sync --with-creds mirrors the provider once and attaches every model to it', async t => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-pool-sync-providers-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const localDir = join(root, 'local')
  const remoteDir = join(root, 'remote')

  const local = new Store(localDir, { autoRecover: false })
  try {
    const endpoint = 'https://api.provider-a.example/v1'
    const { providerId } = saveModelProvider(
      { name: 'Provider A', endpoint, protocol: 'responses', key: KEY },
      local,
    )
    for (const [name, model] of [
      ['Primary', 'vendor/model-a'],
      ['Fallback', 'vendor/model-b'],
    ] as const) {
      await saveModelProfile(
        {
          providerId,
          name,
          model,
          contextWindow: 128_000,
          inputCostPerMtok: 0,
          cachedInputCostPerMtok: 0,
          outputCostPerMtok: 0,
        },
        local,
        { skipConnectionCheck: true },
      )
    }
  } finally {
    local.close()
  }

  const profiles = readLocalProfiles(localDir, { home: root })
  assert.equal(profiles.profiles.length, 2)
  assert.equal(
    profiles.profiles[0]!.row.credentialId,
    profiles.profiles[1]!.row.credentialId,
    'one shared key file',
  )
  const payload = buildCredsPayload(profiles, new Set(profiles.profiles.map(p => p.row.id)))

  const applied = runRemote(remoteDir, 'apply', payload)
  assert.equal(applied.error, undefined)
  assert.deepEqual(
    applied.profiles?.map(p => [p.row, p.cred]),
    [
      ['ok', 'ok'],
      ['ok', 'ok'],
    ],
  )
  assert.deepEqual(applied.load, { enabledRows: 2, loaded: 2, errors: [] })

  const checked = runRemote(remoteDir, 'check', buildCredsPayload(profiles))
  assert.deepEqual(
    checked.profiles?.map(p => [p.row, p.cred, p.applied.length]),
    [
      ['ok', 'ok', 0],
      ['ok', 'ok', 0],
    ],
  )

  const remote = new Store(remoteDir, { autoRecover: false })
  try {
    assert.equal(remote.modelProviderRows.list().length, 1, 'the shared provider is mirrored once')
    assert.deepEqual(
      privateModelProfiles(remote).map(p => p.key),
      [KEY, KEY],
    )
  } finally {
    remote.close()
  }
})
