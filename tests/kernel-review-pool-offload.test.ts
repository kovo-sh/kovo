import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { IDLE_PROBE, probeFixture } from './helpers/pool-probe-fixture.ts'
import { reviewerPreExitChecklist } from '../scripts/lib/kovo-dispatch-review-commit.mts'

const POOL_TEST = join(import.meta.dirname, '..', 'scripts', 'pool-test.mts')

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-pool-offload-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  writeFileSync(join(dir, 'ok.test.mjs'), "import test from 'node:test'; test('ok', () => {})\n")
  writeFileSync(
    join(dir, 'bad.test.mjs'),
    "import test from 'node:test'; test('bad', () => { throw new Error('red') })\n",
  )
  return dir
}

function poolTest(args: string[], env: Record<string, string>) {
  // Gate hosts export KOVO_POOL_OFF / KOVO_POOL_REMOTE: each case pins its own routing env.
  const {
    NODE_TEST_CONTEXT: _parent,
    KOVO_POOL_OFF: _off,
    KOVO_POOL_REMOTE: _remote,
    ...base
  } = process.env
  return spawnSync(process.execPath, [POOL_TEST, ...args], {
    encoding: 'utf8',
    env: { ...base, ...env },
    timeout: 60_000,
  })
}

test('pool-test.mts: through pool-exec off a pool node, exact node --test exit code', t => {
  const dir = scratch(t)
  // The registry names `local` only; a scratch ledger keeps the lease out of the host state dir.
  const env = {
    KOVO_COMPUTE_POOL: JSON.stringify({ nodes: ['local'] }),
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    KOVO_STATE_DIR: join(dir, 'state'),
    // Port 0 = no pool daemon: a pool host's live daemon would otherwise place on its real pool, not this fixture.
    KOVO_POOL_DAEMON_PORT: '0',
    // Fixed idle probe: admission never depends on the gate host's live load.
    KOVO_POOL_PROBE_FIXTURE: probeFixture({ local: IDLE_PROBE }),
  }
  const ok = poolTest([join(dir, 'ok.test.mjs')], env)
  assert.equal(ok.status, 0, ok.stderr)
  const bad = poolTest([join(dir, 'bad.test.mjs')], env)
  assert.equal(bad.status, 1, bad.stderr)
})

test('pool-test.mts: in place on a placed pool node; usage exit 2 without args', t => {
  const dir = scratch(t)
  assert.equal(poolTest([join(dir, 'ok.test.mjs')], { KOVO_POOL_REMOTE: '1' }).status, 0)
  assert.equal(poolTest([join(dir, 'bad.test.mjs')], { KOVO_POOL_REMOTE: '1' }).status, 1)
  const usage = poolTest([], {})
  assert.equal(usage.status, 2)
  assert.match(usage.stderr, /Usage: node scripts\/pool-test\.mts/)
})

test('the reviewer checklist routes repo test suites through pool-test, never bare node --test', () => {
  const checklist = reviewerPreExitChecklist('main').join('\n')
  assert.match(checklist, /`node scripts\/pool-test\.mts [^`]*tests\/kernel-parity-pin\.test\.ts/)
  assert.doesNotMatch(checklist, /`node --test /)
})
