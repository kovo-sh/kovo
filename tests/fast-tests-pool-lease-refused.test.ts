/**
 * `run-fast-tests.sh --pool` when the lease for the picked worker is refused: the headroom pick is unleased, so the
 * worker can be full (or too small for the job) by the time `runPoolExec` asks. No remote command started, so the
 * remote file list runs here and the run ends with the suites' own verdict, never exit 1 for a busy pool.
 */
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { INFRA_FAULT_EXIT } from '../scripts/lib/merge-infra-verdict.mts'
import { remoteShardOutcome } from '../scripts/lib/pool-exec-shards.mts'
import { parseRemoteProbe } from '../scripts/lib/pool-node-probe.mts'
// @ts-expect-error acquireLease is not in the .d.mts surface
import { acquireLease } from '../scripts/pool-daemon.mjs'
// @ts-expect-error untyped .mjs CLI module
import { runPoolExec } from '../scripts/pool-exec.mjs'
import { IDLE_PROBE, probeFixture, SATURATED_PROBE } from './helpers/pool-probe-fixture.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')

test('a refused lease is a shard that never ran; a command exit 3 is a shard verdict', async () => {
  const refused = await runPoolExec(
    {
      job: 'worker-gate',
      node: 'w1',
      deps: { acquireLease: async () => ({ ok: false, reason: 'pool_saturated' }) },
    },
    ['true'],
  )
  assert.deepEqual(remoteShardOutcome(refused), {
    kind: 'not_run',
    detail: 'lease refused (pool_saturated)',
  })
  assert.deepEqual(
    remoteShardOutcome({ exitCode: INFRA_FAULT_EXIT, fallbackLocal: true, reason: 'timeout' }),
    { kind: 'not_run', detail: 'unreachable (timeout)' },
  )
  for (const exitCode of [0, 1, 3, INFRA_FAULT_EXIT])
    assert.deepEqual(remoteShardOutcome({ exitCode }), { kind: 'ran', exitCode })
})

test('run-fast-tests.sh --pool: the refused worker files run here and the run is green', async t => {
  const root = mkdtempSync('/tmp/kz-')
  t.after(() => rmSync(root, { recursive: true, force: true }))
  // Named through a link, as every path below /tmp is on macOS: the files are in the repo all the same.
  mkdirSync(join(root, 'real/repo/tests'), { recursive: true })
  symlinkSync(join(root, 'real'), join(root, 'link'), 'dir')
  const repo = join(root, 'link/repo')
  for (const d of ['scripts', 'node_modules', 'src'])
    symlinkSync(join(REPO_ROOT, d), join(repo, d), 'dir')
  const names = ['a', 'b', 'c', 'd'].map(n => `tests/${n}.test.ts`)
  for (const n of names)
    writeFileSync(join(repo, n), `import { test } from 'node:test'\ntest('ok', () => {})\n`)
  const quarantine = join(repo, 'QUARANTINE.json')
  writeFileSync(quarantine, JSON.stringify({ version: 2, maxQuarantinedCases: 0, entries: [] }))

  // Every ssh call is logged and answered like a ready checkout; only the node_modules probe may reach it.
  const sshLog = join(root, 'ssh-calls')
  const ssh = join(root, 'ssh')
  writeFileSync(ssh, `#!/bin/sh\necho call >>'${sshLog}'\necho __KOVO_REMOTE_NM__=READY\n`, {
    mode: 0o755,
  })
  const poolEnv = {
    KOVO_STATE_DIR: join(root, 'state'),
    KOVO_POOL_OFF: undefined,
    KOVO_POOL_DAEMON_PORT: '0',
    KOVO_POOL_LEASES_PATH: join(root, 'pool-leases.json'),
    KOVO_COMPUTE_POOL: JSON.stringify({ nodes: ['local', { name: 'w1', host: 'w1.invalid' }] }),
    KOVO_POOL_PROBE_FIXTURE: probeFixture({ local: SATURATED_PROBE, w1: IDLE_PROBE }),
    KOVO_SSH_BIN: ssh,
  }
  // Other jobs hold every slot of the idle-looking worker in the shared ledger.
  const env = { ...process.env, ...poolEnv }
  const other = {
    caller: 'other',
    jobKind: 'worker-gate',
    node: 'w1',
    useDaemon: false,
    env,
    ledger: { path: poolEnv.KOVO_POOL_LEASES_PATH },
    fallbackProbe: async (nodes: object[]) => ({
      nodes: nodes.map(n => ({ ...n, online: true, ...parseRemoteProbe(IDLE_PROBE) })),
    }),
  }
  let held = 0
  while ((await acquireLease(other)).ok) held++
  assert.ok(held > 0, 'the worker had room before the other jobs took it')

  const res = await spawnAsync(
    t,
    'bash',
    [
      join(repo, 'scripts/run-fast-tests.sh'),
      ...['--suites-only', '--json', '--pool', '--jobs', '2'],
      ...['--tests-dir', join(repo, 'tests'), '--quarantine', quarantine],
    ],
    {
      cwd: repo,
      env: {
        ...process.env,
        CI: undefined,
        GITHUB_ACTIONS: undefined,
        TMPDIR: root,
        KOVO_TMPDIR: join(root, 'scratch'),
        KOVO_CACHE_DIR: join(root, 'cache'),
        KOVO_FAST_TEST_TIMINGS: '0',
        KOVO_FAST_TEST_COMPILE_CACHE: '0',
        ...poolEnv,
      },
      signal: t.signal,
    },
  )
  assert.equal(res.status, 0, `${res.stdout}\n${res.stderr}`)
  const out = JSON.parse(res.stdout) as {
    ok: boolean
    files: { file: string; shard: string }[]
    pool?: { remoteNode: string; remoteFallback?: string; remoteFilesCount: number }
  }
  assert.equal(out.ok, true)
  assert.deepEqual(
    out.files.map(f => f.file),
    names,
  )
  assert.ok(out.pool, 'the run was sharded')
  assert.equal(out.files.filter(f => f.shard === 'remote').length, out.pool.remoteFilesCount)
  assert.equal(out.pool.remoteNode, 'local(fallback)')
  assert.match(out.pool.remoteFallback ?? '', /^w1 lease refused \(\w+\)$/)
  assert.ok(existsSync(sshLog))
  assert.equal(readFileSync(sshLog, 'utf8'), 'call\n', 'no shard command reached the worker')
})
