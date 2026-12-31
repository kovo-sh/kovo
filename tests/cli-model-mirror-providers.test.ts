// `kovo scan --output-dir <fresh>` mirrors the operator's model pool into the scan store. Keys belong to providers, so
// two operator accounts on the same endpoint stay two providers, each model keeping its own account's key.
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { ensureCliRuntimeModelProfiles } from '../scripts/lib/cli-lab-seed.ts'
import { saveModelProvider } from '../src/server/runtime/llm/model-providers.ts'
import { privateModelProfiles, saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'

const ENDPOINT = 'https://api.provider-a.example/v1'

test('the operator mirror keeps one provider per operator account on a shared endpoint', async t => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-cli-mirror-providers-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const operator = new Store(join(root, 'operator'), { autoRecover: false })
  const scan = new Store(join(root, 'scan'), { autoRecover: false })
  t.after(() => {
    scan.close()
    operator.close()
  })
  const accounts = [
    ['Team account', 'sk-test-team-account-key-1111', 'Team model'],
    ['Personal account', 'sk-test-personal-account-2222', 'Personal model'],
  ] as const
  for (const [account, key, name] of accounts) {
    const { providerId } = saveModelProvider(
      { name: account, endpoint: ENDPOINT, protocol: 'responses', key },
      operator,
    )
    await saveModelProfile(
      {
        providerId,
        name,
        model: 'vendor/model-a',
        contextWindow: 128_000,
        inputCostPerMtok: 0,
        cachedInputCostPerMtok: 0,
        outputCostPerMtok: 0,
        ...(name === 'Team model' ? { retention: 'allowed', region: 'eu' } : {}),
      },
      operator,
      { skipConnectionCheck: true },
    )
  }

  const source = await ensureCliRuntimeModelProfiles(scan, () => operator)
  assert.equal(source.kind, 'operator_mirror')
  assert.deepEqual(
    scan.modelProviderRows
      .list()
      .map(p => p.name)
      .sort(),
    ['Personal account', 'Team account'],
  )
  const keys = new Map(privateModelProfiles(scan).map(p => [p.name, p.key]))
  assert.deepEqual(Object.fromEntries(keys), {
    'Team model': accounts[0][1],
    'Personal model': accounts[1][1],
  })
  const hosts = privateModelProfiles(scan).map(p => [p.name, p.retention, p.region])
  assert.deepEqual(hosts.sort(), [
    ['Personal model', 'none', 'any'],
    ['Team model', 'allowed', 'eu'],
  ])
})
