/**
 * App-scoped warm-farm power (scripts/lib/warm-farm-pause.mts + warm-farm-placement wiring): one app's lease wakes
 * only `warm-<app>*` containers (never the whole node farm), and its release reclaims only that app's containers
 * while other app leases stay live; an unattributed live lease refuses, a container in a live app's name scope is
 * spared, a raced lease rewakes, and the real CLI's `unpause --app`. Hermetic: a `docker` PATH shim, temp ledgers.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { seedPassingRuntimeSmoke } from './helpers/runtime-smoke-seed.ts'

type Mod = Record<string, any>
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const STATE_ROOT = mkdtempSync(join(tmpdir(), 'wf-app-power-state-'))
process.env.KOVO_STATE_DIR = STATE_ROOT
after(() => rmSync(STATE_ROOT, { recursive: true, force: true }))
const FARM_NODES = ['kovo-worker-1', 'kovo-worker-2', 'kovo-worker-3']
writeFileSync(
  join(STATE_ROOT, 'compute-pool.json'),
  JSON.stringify({
    nodes: FARM_NODES.map(name => ({ name, sandboxRuntime: 'podman_rootless_delegated' })),
  }),
)
seedPassingRuntimeSmoke(process.env, FARM_NODES)
const probe = async () => ({
  nodes: FARM_NODES.map(name => ({
    name,
    host: name,
    online: true,
    load1: 0,
    nproc: 32,
    memTotalKb: 256 * 1024 * 1024,
    memAvailKb: 240 * 1024 * 1024,
    hasClaude: true,
    hasDocker: true,
    diskAvailGb: 500,
    activeContainers: 0,
  })),
})
const load = async (rel: string): Promise<Mod> => import(pathToFileURL(join(REPO_ROOT, rel)).href)
const pause = await load('scripts/lib/warm-farm-pause.mts')
const place = await load('scripts/lib/warm-farm-placement.mjs')
const topo = await load('scripts/lib/warm-farm-topology.mjs')
const CLI = join(REPO_ROOT, 'scripts/lib/warm-farm-pause.mts')

function tempDir(t: TestContext): string {
  const root = process.env.KOVO_TMPDIR || join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(root, { recursive: true })
  const d = mkdtempSync(join(root, 'wf-app-power-'))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

/** Fake `docker`: `ps` prints `ps.txt` (filters ignored); start/stop/pause/unpause log `<verb> <name>`. */
function dockerShim(dir: string, rows: readonly string[]) {
  const bin = join(dir, 'bin')
  mkdirSync(bin, { recursive: true })
  const log = join(dir, 'docker.log')
  writeFileSync(join(dir, 'ps.txt'), `${rows.join('\n')}\n`)
  writeFileSync(
    join(bin, 'docker'),
    [
      '#!/bin/sh',
      'case "$1" in',
      `  ps) cat '${join(dir, 'ps.txt')}' ;;`,
      `  pause|unpause|stop|start) echo "$1 $2" >> '${log}' ;;`,
      '  *) exit 9 ;;',
      'esac',
    ].join('\n'),
  )
  chmodSync(join(bin, 'docker'), 0o755)
  const exec = async (script: string) => {
    const r = spawnSync('/bin/sh', ['-c', script], {
      encoding: 'utf8',
      env: { ...process.env, PATH: `${bin}:${process.env.PATH}` },
    })
    return { code: r.status, stdout: r.stdout }
  }
  const calls = () => (existsSync(log) ? readFileSync(log, 'utf8').trim().split('\n').sort() : [])
  return { bin, exec, calls }
}

const FARM = [
  'warm-chatapp',
  'warm-chatapp-db',
  'warm-chatapp_redis',
  'warm-chatwootx',
  'warm-foo',
  'warm-foo-bar-db',
  'warm-xwapp',
  'postgres-main',
]
const rows = (state: string) => FARM.map(n => `${n} ${state}`)
const lease = (app: string | null, jobKind = 'warm-farm') => ({
  node: 'box-a',
  jobKind,
  caller: pause.warmLeaseCaller(jobKind, app),
})
const snap = (...seq: object[][]) => {
  let i = 0
  return () => ({ leases: seq[Math.min(i++, seq.length - 1)], lastPlacedAt: {} })
}

describe('warm-farm app scope', () => {
  test('lease caller tag round-trips the app; an invalid app name throws', () => {
    assert.equal(
      pause.warmLeaseCaller('bench-scan', 'chatapp'),
      'warm-farm-placement:bench-scan:chatapp',
    )
    assert.equal(pause.warmLeaseCaller('warm-farm', null), 'warm-farm-placement:warm-farm')
    assert.deepEqual(pause.warmScopeOf(null), { kind: 'node' })
    assert.throws(() => pause.warmScopeOf('Bad;rm'), /invalid app name/)
  })

  test("unpause wakes only the leased app's containers", async t => {
    const d = dockerShim(tempDir(t), rows('exited'))
    const lines: string[] = []
    const res = await pause.unpauseWarmFarm('box-a', pause.warmScopeOf('chatapp'), {
      exec: d.exec,
      log: (l: string) => lines.push(l),
    })
    assert.deepEqual([res.ok, res.count], [true, 3])
    assert.deepEqual(d.calls(), [
      'start warm-chatapp',
      'start warm-chatapp-db',
      'start warm-chatapp_redis',
    ])
    assert.match(lines[0]!, /^WARM_FARM_WOKEN node=box-a scope=chatapp count=3 started=3 /)
  })
})

describe('reclaimAppWarmFarm', () => {
  test('stops the released app while another app lease stays live; spares a live app name scope', async t => {
    const d = dockerShim(tempDir(t), rows('running'))
    const lines: string[] = []
    const opts = { env: {}, exec: d.exec, log: (l: string) => lines.push(l) }
    const res = await pause.reclaimAppWarmFarm('box-a', 'chatapp', {
      ...opts,
      snapshot: snap([lease('xwapp'), lease('foo-bar', 'bench-scan')]),
    })
    assert.deepEqual(res, {
      mode: 'stop',
      reclaimed: 3,
      containers: ['warm-chatapp', 'warm-chatapp-db', 'warm-chatapp_redis'],
    })
    assert.match(lines[0]!, /^WARM_FARM_APP_RECLAIMED node=box-a app=chatapp mode=stop count=3$/)
    const foo = await pause.reclaimAppWarmFarm('box-a', 'foo', {
      ...opts,
      snapshot: snap([lease('foo-bar')]),
    })
    assert.deepEqual(
      foo.containers,
      ['warm-foo'],
      'warm-foo-bar-db belongs to the live foo-bar lease',
    )
  })

  test('refuses an unattributed or same-app live lease without touching docker', async t => {
    const d = dockerShim(tempDir(t), rows('running'))
    const opts = { env: {}, exec: d.exec, log: () => {} }
    const anon = { node: 'box-a', jobKind: 'lab-witness', caller: null }
    for (const [leases, refused] of [
      [[lease('xwapp'), anon], 'bench_lease_unattributed'],
      [[lease(null)], 'bench_lease_unattributed'],
      [[lease('chatapp', 'flash-scan')], 'app_lease_live'],
    ] as const) {
      const res = await pause.reclaimAppWarmFarm('box-a', 'chatapp', {
        ...opts,
        snapshot: snap([...leases]),
      })
      assert.equal(res.refused, refused)
    }
    const off = await pause.reclaimAppWarmFarm('box-a', 'chatapp', {
      ...opts,
      env: { KOVO_WARM_FARM_AUTO_PAUSE: '0' },
    })
    assert.deepEqual(off, { refused: 'auto_pause_disabled' })
    assert.deepEqual(d.calls(), [])
  })

  test('a same-app lease placed mid-reclaim wakes the stopped containers back up', async t => {
    const d = dockerShim(tempDir(t), rows('running'))
    const lines: string[] = []
    const res = await pause.reclaimAppWarmFarm('box-a', 'xwapp', {
      env: {},
      exec: d.exec,
      log: (l: string) => lines.push(l),
      snapshot: snap([lease('chatapp')], [lease('chatapp'), lease('xwapp', 'bench-scan')]),
    })
    assert.deepEqual(res, { refused: 'bench_lease_raced', detail: 'bench-scan' })
    assert.deepEqual(d.calls(), ['start warm-xwapp', 'stop warm-xwapp'])
    assert.match(lines[0]!, /^WARM_FARM_PAUSE_RACED node=box-a app=xwapp mode=stop rewoken=1$/)
  })
})

describe('holdFarmNodeSlot app-scoped release', () => {
  test('records the app caller tag; releasing one of two app leases reclaims only its app', async t => {
    const leaseOpts = { path: join(tempDir(t), 'pool-leases.json') }
    const calls: string[] = []
    const power = {
      unpause: async () => ({ ok: true }),
      markIdle: () => {},
      pauseIdle: async () => (calls.push('pause'), { mode: 'stop', reclaimed: 0, containers: [] }),
      reclaimApp: async () => (
        calls.push('reclaimApp'),
        { mode: 'stop', reclaimed: 1, containers: [] }
      ),
    }
    const spec = { topology: topo.DEFAULT_TOPOLOGY, node: 'kovo-worker-1', leaseOpts, power, probe }
    const a = await place.holdFarmNodeSlot({ ...spec, app: 'chatapp-twin' })
    const b = await place.holdFarmNodeSlot({ ...spec, app: 'xwapp', jobKind: 'flash-scan' })
    const callers = JSON.parse(readFileSync(leaseOpts.path, 'utf8')).leases.map(
      (l: Mod) => l.caller,
    )
    assert.deepEqual(callers.sort(), [
      'warm-farm-placement:flash-scan:xwapp',
      'warm-farm-placement:warm-farm:chatapp',
    ])
    await a.release()
    assert.deepEqual(calls, ['reclaimApp'])
    await b.release()
    assert.deepEqual(calls, ['reclaimApp', 'pause'], 'the last lease reclaims the whole idle farm')
  })
})

describe('warm-farm-pause CLI', () => {
  test('unpause --app wakes only that app; an invalid --app is a usage error', t => {
    const dir = tempDir(t)
    const d = dockerShim(dir, rows('exited'))
    const run = (args: string[]) =>
      spawnSync(process.execPath, [CLI, ...args], {
        encoding: 'utf8',
        env: { ...process.env, PATH: `${d.bin}:${process.env.PATH}`, KOVO_STATE_DIR: dir },
        timeout: 10_000,
      })
    const up = run(['unpause', '--node', 'box-a', '--local', '--app', 'xwapp'])
    assert.equal(up.status, 0, up.stderr)
    assert.equal(JSON.parse(up.stdout).count, 1)
    assert.deepEqual(d.calls(), ['start warm-xwapp'])
    assert.equal(run(['unpause', '--node', 'box-a', '--app', 'Bad;x']).status, 2)
    assert.equal(run(['pause-idle', '--node', 'box-a', '--app', 'xwapp']).status, 2)
  })
})
