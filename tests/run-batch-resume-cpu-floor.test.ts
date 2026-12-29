/**
 * infra-81e879ed54: a repair session resumed on its pinned node is mostly one model turn, yet it waited (up to 32 min)
 * for that node's CPU headroom. A run-batch `cpuFloor` job (kovo-dispatch-resume `arm`) is placed there anyway.
 *
 * Real process: the real run-batch CLI over an `ssh` PATH shim that answers the pool probe. node-b already holds a live
 * lease, so the POOL_FLOOR progress token (idle nodes only) can never be what admits the job.
 *  - CPU saturated: the `cpuFloor` job runs and exits 0; the same job without the flag waits.
 *  - RAM exhausted as well: the `cpuFloor` job waits too.
 */
import assert from 'node:assert/strict'
import {
  chmodSync,
  existsSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { spawnDisposable } from './helpers/disposable.ts'

const RUN_BATCH = fileURLToPath(new URL('../scripts/run-batch.mjs', import.meta.url))
const GB_KB = 1024 * 1024
/** `load1 load5 nproc memTotalKb memAvailKb hasClaude hasDocker hasKvm heavy diskKb containers rssKb standing`. */
const saturated = (availGb: number) =>
  `16 16 16 ${64 * GB_KB} ${availGb * GB_KB} 1 1 0 0 ${500 * GB_KB} 0 0 0`

/** Run one job pinned to node-b until it exits or `POOL_WAIT` is reported (then SIGTERM). */
async function runPinned(t: TestContext, availGb: number, job: { cpuFloor?: true }) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-rb-cpu-floor-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const ssh = join(dir, 'ssh')
  writeFileSync(ssh, `#!/bin/sh\necho "${saturated(availGb)}"\n`)
  chmodSync(ssh, 0o755)
  const leases = join(dir, 'pool-leases.json')
  const now = Date.now()
  const other = {
    ...{ id: 'other', node: 'node-b', local: false, host: 'node-b', jobKind: 'coding-worker' },
    ...{ pid: process.pid, caller: 'test', startedAt: now, expiresAt: now + 600_000 },
    ...{ ttlMs: 600_000, cores: 0.5, ramGb: 2, containers: 0 },
  }
  writeFileSync(leases, JSON.stringify({ version: 2, leases: [other], lastPlacedAt: {} }))
  const env: Record<string, string> = {}
  for (const [k, v] of Object.entries(process.env))
    if (v !== undefined && !k.startsWith('NODE_TEST')) env[k] = v
  Object.assign(env, {
    KOVO_SSH_BIN: ssh,
    KOVO_STATE_DIR: dir,
    KOVO_POOL_LEASES_PATH: leases,
    KOVO_POOL_LEASES_OFF: '',
    KOVO_POOL_EVENTS_PATH: join(dir, 'pool-events.jsonl'),
    KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'node-b', host: 'node-b' }]),
    KOVO_POOL_OFF: '',
  })
  const ran = join(dir, 'ran')
  const jobs = join(dir, 'jobs.json')
  const remoteCmd = `cp '${leases}' '${ran}'`
  writeFileSync(
    jobs,
    JSON.stringify([{ name: 'fix', kind: 'coding-worker', cmd: 'false', remoteCmd, ...job }]),
  )
  const args = [RUN_BATCH, '--pool', 'remote', '--jobs-file', jobs, '--log-dir', join(dir, 'logs')]
  const { child } = spawnDisposable(t, process.execPath, args, {
    cwd: dir,
    env,
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let out = ''
  let stopped = false
  const onData = (c: Buffer) => {
    out += c
    if (!stopped && /POOL_WAIT /.test(out)) stopped = child.kill('SIGTERM')
  }
  child.stdout?.on('data', onData)
  child.stderr?.on('data', onData)
  const code = await new Promise<number | null>(r => child.on('close', r))
  const seen = existsSync(ran)
    ? (JSON.parse(readFileSync(ran, 'utf8')) as { leases: { caller: string; node: string }[] })
    : null
  return { code, out, leases: seen?.leases ?? null }
}

test('a cpuFloor job runs on its CPU-saturated pinned node, under a recorded lease', async t => {
  const { code, out, leases } = await runPinned(t, 56, { cpuFloor: true })
  assert.equal(code, 0, out)
  assert.match(out, /POOL_CPU_FLOOR job=fix node=node-b headroom=0% admitted/)
  assert.doesNotMatch(out, /POOL_WAIT/)
  assert.ok(
    leases?.some(l => l.caller === 'run-batch:fix' && l.node === 'node-b'),
    out,
  )
})

test('twin: the same job without cpuFloor waits for headroom', async t => {
  const { code, out, leases } = await runPinned(t, 56, {})
  assert.match(out, /POOL_WAIT reason=pool_saturated/)
  assert.equal(code, 143, out)
  assert.equal(leases, null)
})

test('twin: a cpuFloor job still waits while the node is out of RAM', async t => {
  const { code, out, leases } = await runPinned(t, 7, { cpuFloor: true })
  assert.match(out, /POOL_WAIT reason=insufficient_ram/)
  assert.equal(code, 143, out)
  assert.equal(leases, null)
})
