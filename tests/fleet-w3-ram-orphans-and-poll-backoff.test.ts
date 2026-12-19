/**
 * Fleet CPU/RAM hygiene: 60 GiB worker gate room, warm-* standing containers, orphan-container GC (dry-run + stop
 * allowlist), the synth-llm serve idle/orphan exit, recall-feeder empty-queue backoff and pool-exec's cached
 * fallback probe. Real-process cases drive each CLI against PATH shims (docker, ssh) on loopback only.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  buildOrphanStopScript,
  classifyContainer,
  parseOrphanScan,
} from '../scripts/lib/docker-orphan-gc.mts'
import { spawnDisposable } from './helpers/disposable.ts'

const REPO = fileURLToPath(new URL('..', import.meta.url))
const lib = (rel: string) => new URL(`../scripts/${rel}`, import.meta.url).href
const pool = await import(lib('pool-scheduler.mjs'))
const leases = await import(lib('lib/pool-leases.mjs'))
const dq = await import(lib('lib/pool-disk-quota.mjs'))
const gc = await import(lib('lib/docker-node-gc.mjs'))
const feeder = await import(lib('recall-feeder.mjs'))

const GIB_KB = 1024 ** 2
const dirs: string[] = []
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), 'fleet-w3-'))
  dirs.push(d)
  return d
}
after(() => dirs.forEach(d => rmSync(d, { recursive: true, force: true })))

/** Child env: no inherited node:test context (it would silently skip nested runs) and no CI / pool side effects. */
function childEnv(extra: Record<string, string>): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    KOVO_POOL_LEASES_OFF: '1',
    KOVO_POOL_OFF: '1',
    ...extra,
  }
  delete env.NODE_TEST_CONTEXT
  delete env.CI
  return env
}

function shim(dir: string, name: string, body: string) {
  const p = join(dir, name)
  writeFileSync(p, `#!/bin/sh\n${body}\n`)
  chmodSync(p, 0o755)
  return p
}

describe('60 GiB headless worker RAM admission', () => {
  it('a 60 GiB worker filled with coding workers still has room for a merge gate', () => {
    const w3 = {
      name: 'kovo-worker-1',
      host: 'kovo-worker-1',
      local: false,
      interactive: false,
      online: true,
      hasClaude: true,
      nproc: 16,
      load1: 1,
      memTotalKb: 60 * GIB_KB,
      memAvailKb: 35 * GIB_KB,
    }
    const store = leases.createMemoryLeaseStore()
    const pick = (job: string) =>
      pool.pickWithLeases([w3], { job, leasePid: process.pid }, { store, now: 10_000_000 })
    let placed = 0
    while (pick('coding-worker').decision.action === 'place') placed++
    assert.ok(placed >= 8, `coding workers admitted on a 60 GiB node: ${placed}`)
    // The 10 GiB gate reserve (standard-admission fallback on this node) is never traded for one more worker.
    const gate = pick('merge-gate').decision
    assert.deepEqual([gate.action, gate.node], ['place', 'kovo-worker-1'])
  })
})

describe('warm-* containers are standing capacity by name', () => {
  const HEX = (c: string) => c.repeat(64)
  const UPTIME_S = 10_000
  const statLine = (pid: number, startSec: number) =>
    `${pid} (app) S ${Array(18).fill(0).join(' ')} ${startSec * 100} 0 0`
  /** [id, pid, startSec, cpuSec]: `c` is an old BUSY container that the idle heuristic alone calls active. */
  const CONTAINERS: [string, number, number, number][] = [
    [HEX('a'), 11, 1, 5],
    [HEX('b'), 12, UPTIME_S - 60, 30],
    [HEX('c'), 13, 1, 5000],
  ]

  it('local probe and remote awk count a busy warm-* container as standing', () => {
    const root = tmp()
    const scopes = CONTAINERS.map(([id]) => join(root, 'cg', `docker-${id}.scope`))
    const files: Record<string, string> = { '/proc/uptime': `${UPTIME_S}.00 1.00` }
    CONTAINERS.forEach(([, pid, start, cpu], i) => {
      mkdirSync(join(root, 'proc', String(pid)), { recursive: true })
      mkdirSync(scopes[i]!, { recursive: true })
      files[join(scopes[i]!, 'cgroup.procs')] = `${pid}\n`
      files[join(scopes[i]!, 'cpu.stat')] = `usage_usec ${cpu * 1e6}\n`
      files[join(scopes[i]!, 'memory.current')] = String(1024 ** 3)
      files[`/proc/${pid}/stat`] = statLine(pid, start)
      writeFileSync(join(root, 'proc', String(pid), 'stat'), `${statLine(pid, start)}\n`)
    })
    for (const [p, body] of Object.entries(files)) if (p.startsWith(root)) writeFileSync(p, body)
    const probe = (psText: string) =>
      dq.probeLocalContainerActivity({
        readdir: (p: string) => {
          if (p === '/sys/fs/cgroup') return ['system.slice']
          if (p === '/sys/fs/cgroup/system.slice')
            return scopes.map(s => s.slice(s.lastIndexOf('/') + 1))
          throw Object.assign(new Error('absent'), { code: 'ENOENT' })
        },
        readFile: (p: string) => {
          const key = p.replace('/sys/fs/cgroup/system.slice', join(root, 'cg'))
          if (files[key] === undefined) throw Object.assign(new Error('absent'), { code: 'ENOENT' })
          return files[key]
        },
        dockerPs: () => psText,
      })
    const named = `${HEX('a')} app-a\n${HEX('b')} scan-b\n${HEX('c')} other,warm-juiceapp\n`
    assert.deepEqual(probe(named), { standingWarmContainers: 2, activeEphemeralContainers: 1 })
    assert.deepEqual(
      probe(''),
      { standingWarmContainers: 1, activeEphemeralContainers: 2 },
      'names unknown',
    )
    const awk = (wi: string) =>
      spawnSync(
        'awk',
        [
          '-v',
          `up=${UPTIME_S}`,
          '-v',
          `pr=${join(root, 'proc')}`,
          '-v',
          `wi=${wi}`,
          dq.REMOTE_CONTAINER_AWK,
        ],
        { input: `${scopes.join('\n')}\n`, encoding: 'utf8' },
      )
    assert.equal(awk(`${HEX('c')} `).stdout.trim(), `3 ${3 * GIB_KB} 2`, 'count rssKb standing')
    assert.equal(awk('').stdout.trim(), `3 ${3 * GIB_KB} 1`)
    assert.ok(
      dq.REMOTE_DISK_PROBE_SH[1].includes('-v wi="$wi"'),
      'remote probe feeds warm ids to awk',
    )
  })
})

describe('orphan container GC', () => {
  const NOW = 2_000_000_000
  const row = (over: Record<string, unknown>) => ({
    id: 'a1b2c3d4e5f6',
    name: 'leaked-app',
    labelCount: 0,
    labLabel: null,
    startedAtSec: NOW - 7 * 3600,
    cpuPct: 12.5,
    ...over,
  })

  it('only an unlabelled, non-warm, non-dogfood container up > 6h and burning CPU is an orphan', () => {
    const verdict = (over: Record<string, unknown>) => classifyContainer(row(over) as never, NOW)
    assert.equal(verdict({}), 'orphan')
    assert.equal(verdict({ name: 'warm-juiceapp', cpuPct: 95 }), 'warm_farm')
    assert.equal(verdict({ name: 'kovo-dogfood-vm1' }), 'dogfood')
    assert.equal(verdict({ labelCount: 1, labLabel: '1' }), 'lab')
    assert.equal(verdict({ labelCount: 4 }), 'labelled')
    assert.equal(verdict({ startedAtSec: NOW - 5 * 3600 }), 'young')
    assert.equal(verdict({ startedAtSec: null }), 'young')
    assert.equal(verdict({ cpuPct: 0 }), 'idle')
    assert.equal(verdict({ cpuPct: null }), 'idle')
    assert.equal(verdict({ labelCount: Number.NaN }), 'unreadable')
    assert.equal(verdict({ id: 'a1b2; rm -rf' }), 'unreadable')
    assert.throws(() => buildOrphanStopScript(['a1b2c3d4e5f6', '$(reboot)']), /refusing non-id/)
    const stop = buildOrphanStopScript(['a1b2c3d4e5f6'])
    assert.ok(stop.includes('docker stop -t 30 a1b2c3d4e5f6') && !/\brm\b|\bkill\b/.test(stop))
    assert.deepEqual(parseOrphanScan('no marker'), { ok: false, reason: 'unparseable' })
    assert.deepEqual(parseOrphanScan('__KOVO_ORPHAN__=ps_failed\n'), {
      ok: false,
      reason: 'ps_failed',
    })
  })

  it('a node holding a Docker-kind lease is never scanned', async () => {
    let ran = 0
    const rows = await gc.gcOrphanPool(
      [{ name: 'local', local: true }],
      [{ node: 'local', jobKind: 'flash-scan' }],
      { runLocal: async () => (ran++, { code: 0, stdout: '' }), stop: true },
    )
    assert.deepEqual([rows[0].action, rows[0].reason, ran], ['skip', 'busy', 0])
  })

  it('CLI: dry-run lists only the orphan; --stop docker-stops it and nothing else', () => {
    const dir = tmp()
    const now = Math.floor(Date.now() / 1000)
    const iso = (agoSec: number) => new Date((now - agoSec) * 1000).toISOString()
    const H7 = 7 * 3600
    // [id, labelCount, labLabel, name, startedAt, cpu%]
    const fixture: [string, number, string, string, string, string][] = [
      ['aaaaaaaaaaaa', 0, '-', 'leaked-app', iso(H7), '12.50%'],
      ['bbbbbbbbbbbb', 0, '-', 'warm-juiceapp', iso(H7), '80.00%'],
      ['cccccccccccc', 0, '-', 'kovo-dogfood-vm1', iso(H7), '5.00%'],
      ['dddddddddddd', 2, '1', 'lab-witness', iso(H7), '5.00%'],
      ['eeeeeeeeeeee', 0, '-', 'fresh-scan', iso(3600), '50.00%'],
      ['ffffffffffff', 0, '-', 'sleepy', iso(H7), '0.00%'],
      ['111111111111', 5, '-', 'proj-db-1', iso(H7), '3.00%'],
    ]
    const bin = join(dir, 'bin')
    mkdirSync(bin)
    const log = join(dir, 'docker.log')
    const rows = fixture.map(
      ([id, n, lab, name, at]) => `__KOVO_ORPHAN_C__ ${id} ${n} ${lab} /${name} ${at}`,
    )
    writeFileSync(join(dir, 'rows'), `${rows.join('\n')}\n`)
    writeFileSync(join(dir, 'cpu'), fixture.map(([id, , , , , cpu]) => `${id} ${cpu}`).join('\n'))
    shim(
      bin,
      'docker',
      [
        `echo "$*" >> '${log}'`,
        'cmd=$1; shift',
        'case "$cmd" in',
        `  ps) awk '{print $1}' '${join(dir, 'cpu')}' ;;`,
        `  inspect) cat '${join(dir, 'rows')}' ;;`,
        `  stats) for id in "$@"; do awk -v id="$id" '$1==id{print "__KOVO_ORPHAN_S__", $1, $2}' '${join(dir, 'cpu')}'; done ;;`,
        '  stop) exit 0 ;;',
        '  *) exit 9 ;;',
        'esac',
      ].join('\n'),
    )
    const env = childEnv({
      HOME: dir,
      PATH: `${bin}:${process.env.PATH}`,
      KOVO_COMPUTE_POOL: 'local',
    })
    const run = (args: string[]) => {
      const r = spawnSync(
        process.execPath,
        ['scripts/lib/docker-node-gc.mjs', '--orphans', '--json', ...args],
        {
          cwd: REPO,
          env,
          encoding: 'utf8',
          timeout: 4000,
        },
      )
      assert.equal(r.status, 0, r.stderr)
      return JSON.parse(r.stdout).orphans[0]
    }
    const dry = run([])
    assert.deepEqual([dry.node, dry.action, dry.reason], ['local', 'scan', 'dry_run'])
    assert.deepEqual(
      dry.orphans.map((o: { id: string; name: string }) => [o.id, o.name]),
      [['aaaaaaaaaaaa', 'leaked-app']],
    )
    assert.deepEqual(dry.spared, { warm_farm: 1, dogfood: 1, young: 1, idle: 1, labelled: 2 })
    const dryLog = readFileSync(log, 'utf8')
    assert.ok(!/^stop /m.test(dryLog), 'dry-run never stops')
    const stats = dryLog.split('\n').find(l => l.startsWith('stats '))!
    assert.ok(
      !stats.includes('dddddddddddd') && !stats.includes('111111111111'),
      'labelled filtered on node',
    )
    const stopped = run(['--stop'])
    assert.deepEqual([stopped.action, stopped.reason, stopped.stopRc], ['stop', 'stopped', 0])
    const verbs = readFileSync(log, 'utf8')
      .split('\n')
      .filter(Boolean)
      .map(l => l.split(' ')[0])
    assert.deepEqual(
      readFileSync(log, 'utf8')
        .split('\n')
        .filter(l => l.startsWith('stop ')),
      ['stop -t 30 aaaaaaaaaaaa'],
    )
    assert.ok(
      verbs.every(v => ['ps', 'inspect', 'stats', 'stop'].includes(v)),
      verbs.join(','),
    )
    const usage = spawnSync(process.execPath, ['scripts/lib/docker-node-gc.mjs'], {
      cwd: REPO,
      env,
    })
    assert.equal(usage.status, 2)
  })
})

describe('synth-llm serve never idles on as a leak', () => {
  const CLI = join(REPO, 'scripts', 'synth-llm.ts')
  const serveArgs = ['serve', '--policy', 'ideal-oracle', '--seed', '3']
  const lastJson = (text: string) =>
    JSON.parse(text.trim().split('\n').at(-1)!) as Record<string, unknown>

  it('exits 0 after --idle-exit-ms without a request', () => {
    const r = spawnSync(process.execPath, [CLI, ...serveArgs, '--idle-exit-ms', '300'], {
      cwd: REPO,
      env: childEnv({}),
      encoding: 'utf8',
      timeout: 4000,
    })
    assert.equal(r.status, 0, r.stderr)
    assert.deepEqual([lastJson(r.stdout).event, lastJson(r.stdout).reason], ['shutdown', 'idle'])
  })

  it('exits cleanly once its (non-IPC) parent is SIGKILLed and it is re-parented', async t => {
    const out = join(tmp(), 'serve.jsonl')
    // The intermediate parent hands serve a file stdout (no IPC, no pipe), reports the PID once ready, then dies.
    const parentSrc = [
      "const fs = require('node:fs'), { spawn } = require('node:child_process')",
      "const fd = fs.openSync(process.argv[1], 'w')",
      "const c = spawn(process.execPath, process.argv.slice(2), { stdio: ['ignore', fd, 'ignore'] })",
      "const t = setInterval(() => { if (fs.readFileSync(process.argv[1], 'utf8').includes('\\n'))",
      "  { clearInterval(t); process.stdout.write(c.pid + '\\n') } }, 20)",
    ].join('\n')
    // Own process group (torn down after the test); serve stays in it after the parent dies.
    const { child: parent } = spawnDisposable(
      t,
      process.execPath,
      // 2s idle window -> 500ms liveness period; the orphan exit must win well before the idle one.
      ['-e', parentSrc, out, CLI, ...serveArgs, '--idle-exit-ms', '2000'],
      { cwd: REPO, env: childEnv({}), stdio: ['ignore', 'pipe', 'inherit'] },
    )
    const pid = await new Promise<number>((done, fail) => {
      parent.stdout!.once('data', (c: Buffer) => done(Number(String(c).trim())))
      parent.on('close', code => fail(new Error(`parent exited early (${code})`)))
    })
    const alive = () => {
      try {
        return process.kill(pid, 0)
      } catch {
        return false
      }
    }
    try {
      parent.kill('SIGKILL')
      const deadline = Date.now() + 1500
      while (alive() && Date.now() < deadline) await new Promise(r => setTimeout(r, 25))
      assert.equal(alive(), false, 'orphaned serve must exit')
      assert.deepEqual(
        [lastJson(readFileSync(out, 'utf8')).event, lastJson(readFileSync(out, 'utf8')).reason],
        ['shutdown', 'orphaned'],
      )
    } finally {
      if (alive()) process.kill(pid, 'SIGKILL')
    }
  })
})

describe('idle local polls back off', () => {
  it('recall-feeder doubles its empty-queue poll period up to 180s and snaps back on work', () => {
    const seq = [15_000]
    for (let i = 0; i < 5; i++) seq.push(feeder.nextPollDelayMs(15_000, seq.at(-1), true))
    assert.deepEqual(seq, [15_000, 30_000, 60_000, 120_000, 180_000, 180_000])
    assert.equal(feeder.nextPollDelayMs(15_000, 180_000, false), 15_000)
    assert.equal(feeder.nextPollDelayMs(300_000, 300_000, true), 300_000, 'a slower base is kept')
  })
})
