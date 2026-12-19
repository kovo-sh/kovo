import assert from 'node:assert/strict'
import { join } from 'node:path'
import { it } from 'node:test'
import { loadPoolConfig, PoolConfigError } from '../scripts/lib/pool-registry.mts'

it('loads optional AgY account metadata from compute-pool.json without warnings', () => {
  const warnings: string[] = []
  const env = { KOVO_STATE_DIR: process.cwd() }
  const nodes = loadPoolConfig({
    env,
    exists: () => true,
    readFile: path => {
      assert.equal(path, join(env.KOVO_STATE_DIR, 'compute-pool.json'))
      return JSON.stringify({
        nodes: [
          { name: 'kovo-worker-1', agy: { account: 'worker-1' } },
          { name: 'local', agy: {} },
        ],
      })
    },
    warn: message => warnings.push(message),
  })
  assert.deepEqual(
    nodes.map(n => n.agy),
    [{ account: 'worker-1' }, {}],
  )
  assert.deepEqual(warnings, [])
})

it('rejects malformed AgY metadata and keeps rejected account values private', () => {
  for (const agy of [null, [], 'worker-1', { account: 42 }, { account: 'private@example.org' }]) {
    const env = { KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'kovo-worker-1', agy }]) }
    assert.throws(
      () => loadPoolConfig({ env }),
      err =>
        err instanceof PoolConfigError &&
        /agy/.test(err.message) &&
        !err.message.includes('@example.org'),
    )
  }
})

it('loads per-node externalRepos mirrors without unknown-key warnings and rejects malformed ones', () => {
  const warnings: string[] = []
  const externalRepos = { 'dev-aux': '/home/omarchy-a2/dev-aux', foundry: '~/src/foundry' }
  const env = { KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'omarchy', externalRepos }, 'local']) }
  const nodes = loadPoolConfig({ env, warn: message => warnings.push(message) })
  assert.deepEqual(nodes[0].externalRepos, externalRepos)
  assert.equal(nodes[1].externalRepos, undefined)
  assert.deepEqual(warnings, [])
  for (const bad of [
    [],
    'dev-aux',
    { '../x': '~/x' },
    { 'dev-aux': 'relative/dir' },
    { 'dev-aux': '~/a/../b' },
  ]) {
    const badEnv = { KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'omarchy', externalRepos: bad }]) }
    assert.throws(() => loadPoolConfig({ env: badEnv }), PoolConfigError)
  }
})

it('preserves optional location and warRoom display metadata without unknown-key warnings', () => {
  const warnings: string[] = []
  const env = {
    KOVO_COMPUTE_POOL: JSON.stringify([
      { name: 'kovo-worker-1', location: ' shed ', warRoom: true },
      { name: 'kovo-worker-2', location: 'azure' },
    ]),
  }
  const nodes = loadPoolConfig({ env, warn: message => warnings.push(message) })
  assert.deepEqual(
    nodes.map(n => [n.location, n.warRoom]),
    [
      ['shed', true],
      ['azure', undefined],
    ],
  )
  assert.deepEqual(warnings, [])
})

it('rejects malformed location and warRoom values', () => {
  for (const [extra, field] of [
    [{ location: 42 }, 'location'],
    [{ location: '  ' }, 'location'],
    [{ warRoom: 'yes' }, 'warRoom'],
  ] as const) {
    const env = { KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'kovo-worker-1', ...extra }]) }
    assert.throws(
      () => loadPoolConfig({ env, warn: () => {} }),
      err => err instanceof PoolConfigError && err.message.includes(field),
    )
  }
})
