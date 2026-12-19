/**
 * CPU-EFFICIENCY-LAYER3 d: idle warm-farm reclamation defaults to `docker stop` (frees RAM/swap and idle
 * `dockerd`/`containerd` CPU) instead of `docker pause` (scripts/lib/warm-farm-pause.mts).
 * Pins: idle reclaim stops resting `warm-*` containers (running AND legacy-paused, unpausing first), never
 * touches non-`warm-*` or active-lease nodes; wake `docker start`s stopped and `docker unpause`s paused
 * containers; `KOVO_WARM_FARM_AUTO_PAUSE=0` disables cleanly; `KOVO_WARM_FARM_IDLE_MODE=pause` opt-in; real CLI.
 * Hermetic: a STATEFUL `docker` PATH shim (one state file per container; honours `--filter status=`), so the
 * shim refuses `stop` on a paused container like a strict daemon would.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

type Mod = Record<string, any>
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const STATE_ROOT = mkdtempSync(join(tmpdir(), 'wf-stop-state-'))
process.env.KOVO_STATE_DIR = STATE_ROOT
after(() => rmSync(STATE_ROOT, { recursive: true, force: true }))
const load = async (rel: string): Promise<Mod> => import(pathToFileURL(join(REPO_ROOT, rel)).href)
const power = await load('scripts/lib/warm-farm-pause.mts')
const place = await load('scripts/lib/warm-farm-placement.mjs')
const CLI = join(REPO_ROOT, 'scripts/lib/warm-farm-pause.mts')
const MIN = 60_000
const NOW = 1_800_000_000_000

function tempDir(t: TestContext): string {
  const root = process.env.KOVO_TMPDIR || join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(root, { recursive: true })
  const d = mkdtempSync(join(root, 'wf-stop-'))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

/** Stateful fake docker: `<dir>/c/<name>` holds the container state; every mutating verb logs `<verb> <name>`. */
function statefulDocker(dir: string, containers: Record<string, string>) {
  const bin = join(dir, 'bin')
  const cdir = join(dir, 'c')
  mkdirSync(bin, { recursive: true })
  mkdirSync(cdir, { recursive: true })
  for (const [name, state] of Object.entries(containers)) writeFileSync(join(cdir, name), state)
  const log = join(dir, 'docker.log')
  const transition = (verb: string, from: string, to: string) =>
    `  ${verb}) f='${cdir}'/"$2"; [ "$(cat "$f")" = ${from} ] || exit 1; echo ${to} > "$f"; echo "${verb} $2" >> '${log}' ;;`
  writeFileSync(
    join(bin, 'docker'),
    [
      '#!/bin/sh',
      'case "$1" in',
      '  ps) shift; want=""',
      '      while [ $# -gt 0 ]; do',
      '        case "$1" in --filter) case "$2" in status=*) want="$want ${2#status=}" ;; esac; shift ;; esac',
      '        shift',
      '      done',
      `      for f in '${cdir}'/*; do s=$(cat "$f"); case " $want " in *" $s "*) echo "$(basename "$f") $s" ;; esac; done ;;`,
      transition('stop', 'running', 'exited'),
      transition('start', 'exited', 'running'),
      transition('pause', 'running', 'paused'),
      transition('unpause', 'paused', 'running'),
      '  *) exit 9 ;;',
      'esac',
    ].join('\n'),
  )
  chmodSync(join(bin, 'docker'), 0o755)
  const states = () =>
    Object.fromEntries(
      readdirSync(cdir).map(n => [n, readFileSync(join(cdir, n), 'utf8').trim()]),
    ) as Record<string, string>
  const calls = () => (existsSync(log) ? readFileSync(log, 'utf8').trim().split('\n').sort() : [])
  const exec = async (script: string) => {
    const r = spawnSync('/bin/sh', ['-c', script], {
      encoding: 'utf8',
      env: { ...process.env, PATH: `${bin}:${process.env.PATH}` },
    })
    return { code: r.status, stdout: r.stdout }
  }
  return { bin, states, calls, exec }
}

const FARM = {
  'warm-chatapp': 'running',
  'warm-xwapp': 'paused',
  'warm-old': 'exited',
  'postgres-main': 'running',
  'kovo-lab-paused': 'paused',
}
const snap = (leases: { node: string; jobKind: string }[]) => () => ({ leases, lastPlacedAt: {} })

function idleOpts(
  t: TestContext,
  d: ReturnType<typeof statefulDocker>,
  env: NodeJS.ProcessEnv = {},
) {
  const idlePath = join(tempDir(t), 'idle.json')
  power.markWarmFarmBusy('box-a', { idlePath, now: NOW })
  const lines: string[] = []
  return {
    lines,
    opts: {
      env,
      exec: d.exec,
      idlePath,
      now: NOW + 15 * MIN,
      snapshot: snap([]),
      log: (l: string) => lines.push(l),
    },
  }
}

describe('idle reclaim defaults to docker stop', () => {
  test('stops running AND paused warm-* containers; never touches non-warm-* containers', async t => {
    const d = statefulDocker(tempDir(t), FARM)
    const { opts, lines } = idleOpts(t, d)
    const res = await power.pauseIdleWarmFarm('box-a', opts)
    assert.deepEqual(res, {
      mode: 'stop',
      reclaimed: 2,
      containers: ['warm-chatapp', 'warm-xwapp'],
    })
    assert.deepEqual(d.states(), {
      'warm-chatapp': 'exited',
      'warm-xwapp': 'exited',
      'warm-old': 'exited',
      'postgres-main': 'running',
      'kovo-lab-paused': 'paused',
    })
    // The paused one is unpaused first (a strict daemon refuses to stop a frozen container).
    assert.deepEqual(d.calls(), ['stop warm-chatapp', 'stop warm-xwapp', 'unpause warm-xwapp'])
    assert.match(lines[0]!, /^WARM_FARM_RECLAIMED node=box-a mode=stop count=2 idle_ms=900000$/)
  })

  test('a live benchmark lease on the node refuses without any docker call', async t => {
    const d = statefulDocker(tempDir(t), FARM)
    const { opts } = idleOpts(t, d)
    for (const jobKind of power.BENCH_LEASE_KINDS) {
      const res = await power.pauseIdleWarmFarm('box-a', {
        ...opts,
        snapshot: snap([{ node: 'box-a', jobKind }]),
      })
      assert.deepEqual(res, { refused: 'bench_lease_live', detail: jobKind })
    }
    assert.deepEqual(d.calls(), [])
    assert.equal(d.states()['warm-chatapp'], 'running')
  })

  test('KOVO_WARM_FARM_AUTO_PAUSE=0 disables reclaim and the standing sweep', async t => {
    const d = statefulDocker(tempDir(t), FARM)
    const { opts } = idleOpts(t, d, { KOVO_WARM_FARM_AUTO_PAUSE: '0' })
    assert.deepEqual(await power.pauseIdleWarmFarm('box-a', opts), {
      refused: 'auto_pause_disabled',
    })
    let now = NOW
    const sweep = place.createWarmFarmIdleSweep({
      env: { KOVO_WARM_FARM_AUTO_PAUSE: '0' },
      intervalMs: MIN,
      clock: () => now,
      nodes: () => [{ name: 'box-a', local: true }],
      pauseIdle: async () => assert.fail('disabled sweep must not reclaim'),
      log: () => {},
    })
    now += 60 * MIN
    assert.equal(sweep.maybeSweep(), null)
    assert.deepEqual(d.calls(), [])
  })

  test('KOVO_WARM_FARM_IDLE_MODE=pause freezes running warm-* only; an unknown mode throws', async t => {
    const d = statefulDocker(tempDir(t), FARM)
    const { opts } = idleOpts(t, d, { KOVO_WARM_FARM_IDLE_MODE: 'pause' })
    const res = await power.pauseIdleWarmFarm('box-a', opts)
    assert.deepEqual(res, { mode: 'pause', reclaimed: 1, containers: ['warm-chatapp'] })
    assert.deepEqual(d.calls(), ['pause warm-chatapp'])
    await assert.rejects(
      power.pauseIdleWarmFarm('box-a', { ...opts, env: { KOVO_WARM_FARM_IDLE_MODE: 'freeze' } }),
      /KOVO_WARM_FARM_IDLE_MODE must be stop\|pause/,
    )
  })
})

describe('wake path', () => {
  test('starts stopped warm-* and unpauses paused warm-* containers, never others', async t => {
    const d = statefulDocker(tempDir(t), {
      'warm-a': 'exited',
      'warm-b': 'paused',
      'warm-c': 'running',
      'postgres-main': 'exited',
      'kovo-lab-paused': 'paused',
    })
    const lines: string[] = []
    const res = await power.unpauseWarmFarm(
      'box-a',
      { kind: 'node' },
      {
        exec: d.exec,
        log: (l: string) => lines.push(l),
      },
    )
    assert.equal(res.ok, true)
    assert.equal(res.count, 2)
    assert.deepEqual(d.calls(), ['start warm-a', 'unpause warm-b'])
    assert.deepEqual(d.states(), {
      'warm-a': 'running',
      'warm-b': 'running',
      'warm-c': 'running',
      'postgres-main': 'exited',
      'kovo-lab-paused': 'paused',
    })
    assert.match(
      lines[0]!,
      /^WARM_FARM_WOKEN node=box-a scope=node count=2 started=1 unpaused=1 elapsed_ms=\d+$/,
    )
  })

  test('a failed start fails closed with the failed names', async t => {
    const d = statefulDocker(tempDir(t), { 'warm-a': 'exited' })
    const lines: string[] = []
    const res = await power.unpauseWarmFarm(
      'box-a',
      { kind: 'node' },
      {
        exec: async (script: string) =>
          script.includes('docker start') ? { code: 0, stdout: 'fail warm-a\n' } : d.exec(script),
        log: (l: string) => lines.push(l),
      },
    )
    assert.deepEqual(res, { ok: false, count: 0, error: 'docker_wake_failed', failed: ['warm-a'] })
    assert.match(lines[0]!, /^WARM_FARM_UNPAUSE_FAILED node=box-a scope=node count=0 failed=warm-a/)
  })
})

describe('warm-farm-pause CLI (real process, stop default)', () => {
  test('pause-idle --local stops the idle farm, unpause --local starts it again', async t => {
    const dir = tempDir(t)
    const d = statefulDocker(dir, FARM)
    const state = join(dir, 'state')
    mkdirSync(state)
    writeFileSync(
      join(state, 'warm-farm-idle.json'),
      JSON.stringify({ lastBusyAt: { 'box-a': 1 } }),
    )
    const env = {
      ...process.env,
      PATH: `${d.bin}:${process.env.PATH}`,
      KOVO_STATE_DIR: state,
      KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
      KOVO_WARM_FARM_AUTO_PAUSE: undefined,
      KOVO_WARM_FARM_IDLE_MODE: undefined,
    }
    const run = (args: string[]) =>
      spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8', env, timeout: 10_000 })
    const idle = run(['pause-idle', '--node', 'box-a', '--local', '--idle-minutes', '15'])
    assert.equal(idle.status, 0, idle.stderr)
    assert.deepEqual(JSON.parse(idle.stdout), {
      mode: 'stop',
      reclaimed: 2,
      containers: ['warm-chatapp', 'warm-xwapp'],
    })
    assert.equal(d.states()['warm-xwapp'], 'exited')
    const up = run(['unpause', '--node', 'box-a', '--local'])
    assert.equal(up.status, 0, up.stderr)
    assert.equal(JSON.parse(up.stdout).count, 3)
    assert.match(up.stderr, /WARM_FARM_WOKEN node=box-a scope=node count=3 started=3 unpaused=0/)
    assert.deepEqual(d.states(), {
      'warm-chatapp': 'running',
      'warm-xwapp': 'running',
      'warm-old': 'running',
      'postgres-main': 'running',
      'kovo-lab-paused': 'paused',
    })
  })
})
