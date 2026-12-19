/**
 * Codex soft affinity end to end (lib/codex-headroom-spill.mts `withCodexSoftAffinity`): a burst of leased
 * `coding-worker` picks fills the non-attested nodes up to the affinity margin, then spreads onto the idle
 * codexAttested node instead of dogpiling them. Real process: `node scripts/pool-scheduler.mjs pick` against a fixed
 * pool (KOVO_POOL_PROBE_FIXTURE, no ssh) and a temp lease ledger.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { IDLE_PROBE, probeFixture } from './helpers/pool-probe-fixture.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCHEDULER = join(ROOT, 'scripts/pool-scheduler.mjs')
type Decision = { action: string; node?: string }

test('real process: leased coding picks spread onto the idle codexAttested node', t => {
  const dir = mkdtempSync(join(tmpdir(), 'codex-soft-affinity-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const state = join(dir, 'state')
  mkdirSync(state)
  const attested = 'kovo-test-attested'
  const open = ['kovo-test-open-a', 'kovo-test-open-b', 'kovo-test-open-c']
  writeFileSync(
    join(state, 'compute-pool.json'),
    JSON.stringify({
      nodes: [{ name: 'local', disabled: true }, { name: attested, codexAttested: true }, ...open],
    }),
  )
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: dir,
    KOVO_STATE_DIR: state,
    KOVO_TMPDIR: dir,
    KOVO_POOL_LEASES_PATH: join(dir, 'leases.json'),
    KOVO_POOL_PROBE_FIXTURE: probeFixture({
      local: null,
      ...Object.fromEntries([attested, ...open].map(n => [n, IDLE_PROBE])),
    }),
  }
  delete env.NODE_TEST_CONTEXT
  delete env.KOVO_JOB_PRIORITY
  const leased: string[] = []
  for (let i = 0; i < 8; i++) {
    const r = spawnSync(
      process.execPath,
      [SCHEDULER, 'pick', '--job', 'coding-worker', '--json', '--lease-pid', String(process.pid)],
      { cwd: ROOT, env, encoding: 'utf8' },
    )
    const line = r.stdout.trim().split('\n').pop() ?? ''
    assert.ok(line.startsWith('{'), `pick printed no decision: ${r.stdout}\n${r.stderr}`)
    const d = JSON.parse(line) as Decision
    assert.equal(d.action, 'place', line)
    leased.push(String(d.node))
  }
  // The open nodes take the first two leases each (the affinity margin); then the burst spreads onto the attested one.
  assert.ok(!leased.slice(0, 2 * open.length).includes(attested), leased.join(','))
  assert.ok(leased.slice(2 * open.length).includes(attested), leased.join(','))
})
