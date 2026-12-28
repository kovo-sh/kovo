/**
 * The gauntlet reads model keys from `KOVO_CREDENTIALS_DIR` when it is set, so an isolated `--data-dir` needs no
 * `credentials/` of its own; unset or blank falls back to `<data-dir>/credentials`. The last test drives the real
 * gauntlet process with a stub `--kovo-cli` that records the directory its scan child received.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, relative } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { operatorModelCustody } from '../scripts/lib/flash-gauntlet/runner.mts'
import { saveModelProvider } from '../src/server/runtime/llm/model-providers.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { withEnv } from './helpers/with-env.ts'

const dir = mkdtempSync(join(tmpdir(), 'kovo-gauntlet-credentials-'))
after(() => rmSync(dir, { recursive: true, force: true }))
// Stubbed live runs never mark this node busy for the real merge scheduler.
process.env.KOVO_NODE_LOCKS_DIR = join(dir, 'node-locks')
delete process.env.KOVO_CREDENTIALS_DIR

async function operatorDataDir(): Promise<string> {
  const dataDir = mkdtempSync(join(dir, 'data-'))
  const store = new Store(dataDir, { autoRecover: false })
  try {
    const { providerId } = saveModelProvider(
      {
        name: 'p',
        endpoint: 'https://api.example/v1',
        protocol: 'responses',
        key: 'sk-test-key-0001',
      },
      store,
    )
    const rates = { inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0 }
    await saveModelProfile(
      { providerId, name: 'm', model: 'vendor/model-a', contextWindow: 128_000, ...rates },
      store,
      { skipConnectionCheck: true },
    )
  } finally {
    store.close()
  }
  return dataDir
}

/** An operator data dir whose `credentials/` lives elsewhere. */
async function isolatedDataDir() {
  const dataDir = await operatorDataDir()
  const external = join(mkdtempSync(join(dir, 'external-')), 'keys')
  renameSync(join(dataDir, 'credentials'), external)
  return { dataDir, external }
}

const custodyDir = async (dataDir: string, override: string | undefined) => {
  using _env = withEnv({ KOVO_CREDENTIALS_DIR: override })
  const custody = await operatorModelCustody(dataDir, join(dir, 'scratch'))
  assert.equal(custody.profiles.length, 1)
  return custody.credentialsDir
}

test('unset or blank KOVO_CREDENTIALS_DIR falls back to <dataDir>/credentials', async () => {
  const dataDir = await operatorDataDir()
  for (const blank of [undefined, '', '  '])
    assert.equal(await custodyDir(dataDir, blank), join(dataDir, 'credentials'))
})

test('KOVO_CREDENTIALS_DIR is used, trimmed and absolute, without credentials/ in the data dir', async () => {
  const { dataDir, external } = await isolatedDataDir()
  for (const raw of [external, `  ${external}/ `, relative(process.cwd(), external)])
    assert.equal(await custodyDir(dataDir, raw), external)
  assert.equal(existsSync(join(dataDir, 'credentials')), false)
})

test('KOVO_CREDENTIALS_DIR wins over a credentials/ in the data dir, as in the scan itself', async () => {
  const { external } = await isolatedDataDir()
  assert.equal(await custodyDir(await operatorDataDir(), external), external)
})

test('a missing credentials dir fails closed and never falls back', async () => {
  const { dataDir } = await isolatedDataDir()
  await assert.rejects(custodyDir(dataDir, undefined), /no credentials\//)
  const missing = join(dir, 'missing')
  await assert.rejects(
    custodyDir(await operatorDataDir(), missing),
    /KOVO_CREDENTIALS_DIR credentials directory does not exist/,
  )
})

test('real process: every scan child receives the external KOVO_CREDENTIALS_DIR', async () => {
  const { dataDir, external } = await isolatedDataDir()
  const cli = join(dir, 'kovo-cli.mjs')
  const seen = join(dir, 'seen.txt')
  const summary = {
    ...{ status: 'stopped', outcome: 'completed', stopReason: 'deadline' },
    ...{ confirmedCount: 0, findingsTotal: 0, spentUsd: 0.04 },
  }
  writeFileSync(
    cli,
    `import { appendFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
appendFileSync(${JSON.stringify(seen)}, process.env.KOVO_CREDENTIALS_DIR + '\\n')
const out = process.argv[process.argv.indexOf('--output-dir') + 1]
writeFileSync(join(out, 'summary.json'), ${JSON.stringify(JSON.stringify(summary))})
process.exitCode = 1
`,
  )
  const r = spawnSync(
    process.execPath,
    [
      fileURLToPath(new URL('../scripts/flash-gauntlet.mts', import.meta.url)),
      ...['--mode', 'live', '--json', '--cases', 'csv-export-cross-tenant', '--kovo-cli', cli],
      ...['--data-dir', dataDir, '--out-dir', join(dir, 'out')],
    ],
    { encoding: 'utf8', env: { ...process.env, KOVO_CREDENTIALS_DIR: external } },
  )
  assert.ok(existsSync(seen), r.stderr)
  assert.deepEqual(readFileSync(seen, 'utf8').trim().split('\n'), [external, external])
  assert.equal(existsSync(join(dataDir, 'credentials')), false)
})
