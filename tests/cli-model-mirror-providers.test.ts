// `kovo scan --output-dir <fresh>` mirrors the operator's model pool into the scan store. Keys belong to providers, so
// two operator accounts on the same endpoint stay two providers, each model keeping its own account's key.
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, unlinkSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { ensureCliRuntimeModelProfiles } from '../scripts/lib/cli-lab-seed.ts'
import { saveModelProvider } from '../src/server/runtime/llm/model-providers.ts'
import { privateModelProfiles, saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { seedEnabledModelProfile } from './helpers/seed-model-profile.ts'
import { withEnv } from './helpers/with-env.ts'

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

/** An operator store with one model, and the fresh store of a scan. */
async function operatorAndScan(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-cli-mirror-unusable-'))
  const operator = new Store(join(root, 'operator'), { autoRecover: false })
  const scan = new Store(join(root, 'scan'), { autoRecover: false })
  t.after(() => {
    scan.close()
    operator.close()
    rmSync(root, { recursive: true, force: true })
  })
  const id = await seedEnabledModelProfile(operator, { name: 'Operator model' })
  return { operator, scan, id }
}

test('a copied model whose key cannot be used leaves the answer unresolved, with the reason', async t => {
  const { operator, scan } = await operatorAndScan(t)
  // Keys are read from this folder only, so a copy in the folder of the scan is never found.
  using _env = withEnv({ KOVO_CREDENTIALS_DIR: join(operator.directory, 'credentials') })
  const source = await ensureCliRuntimeModelProfiles(scan, () => operator)
  assert.ok(source.kind === 'unresolved', source.kind)
  assert.match(source.reason, /None of the 1 enabled model profiles/)
  assert.match(source.reason, /'Operator model': The saved API key is gone/)
})

test('an operator store whose keys cannot be read says why', async t => {
  const { operator, scan, id } = await operatorAndScan(t)
  const row = operator.modelProfileRows.find(id)
  const provider = row && operator.modelProviderRows.find(row.providerId)
  assert.ok(provider)
  unlinkSync(join(operator.directory, 'credentials', provider.credentialId))
  const source = await ensureCliRuntimeModelProfiles(scan, () => operator)
  assert.ok(source.kind === 'unresolved', source.kind)
  assert.match(source.reason, /^the operator store has no usable model profile/)
  assert.match(source.reason, /'Operator model': The saved API key is gone/)
})

test('a store that cannot be read is not taken for one without a model', async t => {
  const { operator, scan } = await operatorAndScan(t)
  t.mock.method(scan.modelProfileRows, 'list', () => {
    throw new Error('disk I/O error')
  })
  await assert.rejects(
    ensureCliRuntimeModelProfiles(scan, () => operator),
    /disk I\/O error/,
  )
})
