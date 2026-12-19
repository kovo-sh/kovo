/**
 * psi-burst-gate: Linux PSI + run-queue admission for heavy bursts (scripts/lib/psi-burst-gate.mts) and its CLI.
 * Pure decision cases, crash-safe gate files (dead-PID reaping, FIFO wait ceiling), and real-process CLI runs
 * (exit-code propagation, --status --json, SIGTERM cleanup).
 */
import assert from 'node:assert/strict'
import { EventEmitter, once } from 'node:events'
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import {
  PROC_PRESSURE_CPU_PATH,
  PROC_PRESSURE_IO_PATH,
  PROC_STAT_PATH,
  readLocalBurstSignals,
  runWithPsiBurstGate,
  shouldAdmitBurst,
  type BurstSignals,
  type BurstSpawnFn,
} from '../scripts/lib/psi-burst-gate.mts'
import { spawnDisposable } from './helpers/disposable.ts'

const CLI = resolve(import.meta.dirname, '../scripts/psi-burst-gate.mts')
const NPROC = 4
const COOL: BurstSignals = {
  procsRunning: 1,
  procsBlocked: 0,
  cpuPsiAvg10: 0,
  ioPsiAvg10: 0,
  unavailable: [],
}
const DEAD_PID = 2_147_483_646

function gateDirFor(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'psi-burst-gate-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return join(dir, 'burst-gate')
}

function plantEntry(gateDir: string, kind: 'bursts' | 'waiters', name: string): string {
  mkdirSync(join(gateDir, kind), { recursive: true })
  const file = join(gateDir, kind, name)
  writeFileSync(file, JSON.stringify({ label: 'planted', createdAtMs: 1 }))
  return file
}

class FakeChild extends EventEmitter {
  kill(): boolean {
    return true
  }
}

function fakeSpawn(exitCode: number, calls: string[]): BurstSpawnFn {
  return (command, args) => {
    calls.push([command, ...args].join(' '))
    const child = new FakeChild()
    setImmediate(() => child.emit('exit', exitCode, null))
    return child
  }
}

describe('shouldAdmitBurst', () => {
  it('always admits the first burst, even when every signal is saturated', () => {
    const hot: BurstSignals = {
      procsRunning: 99,
      procsBlocked: 9,
      cpuPsiAvg10: 90,
      ioPsiAvg10: 90,
      unavailable: [],
    }
    assert.deepEqual(shouldAdmitBurst({ signals: hot, activeBursts: 0, nproc: NPROC }), {
      admit: true,
      reason: 'first_burst',
    })
  })

  it('holds a second burst on run-queue, cpu PSI, or io PSI saturation', () => {
    const cases: Array<[Partial<BurstSignals>, string]> = [
      [{ procsRunning: NPROC }, 'runqueue_full'],
      [{ cpuPsiAvg10: 10 }, 'cpu_psi_hot'],
      [{ ioPsiAvg10: 25 }, 'io_psi_hot'],
    ]
    for (const [patch, reason] of cases) {
      const decision = shouldAdmitBurst({
        signals: { ...COOL, ...patch },
        activeBursts: 1,
        nproc: NPROC,
      })
      assert.deepEqual(decision, { admit: false, reason })
    }
    const below = { ...COOL, procsRunning: NPROC - 1, cpuPsiAvg10: 9.99, ioPsiAvg10: 24.99 }
    assert.deepEqual(shouldAdmitBurst({ signals: below, activeBursts: 3, nproc: NPROC }), {
      admit: true,
      reason: 'headroom_open',
    })
  })
})

describe('readLocalBurstSignals', () => {
  const stat = 'cpu  1 2 3\nctxt 5\nprocs_running 3\nprocs_blocked 1\n'
  const psi = (avg10: string) =>
    `some avg10=${avg10} avg60=0.00 avg300=0.00 total=1\nfull avg10=0.00 avg60=0 avg300=0 total=0\n`

  it('parses /proc/stat and both PSI files', () => {
    const files: Record<string, string> = {
      [PROC_STAT_PATH]: stat,
      [PROC_PRESSURE_CPU_PATH]: psi('12.50'),
      [PROC_PRESSURE_IO_PATH]: psi('0.75'),
    }
    const signals = readLocalBurstSignals({ readFile: p => files[p] ?? '', nproc: NPROC })
    assert.deepEqual(signals, {
      procsRunning: 3,
      procsBlocked: 1,
      cpuPsiAvg10: 12.5,
      ioPsiAvg10: 0.75,
      unavailable: [],
      nproc: NPROC,
    })
  })

  it('fails open with null PSI fields when /proc/pressure is missing', () => {
    const readFile = (p: string): string => {
      if (p === PROC_STAT_PATH) return stat
      throw Object.assign(new Error(`ENOENT: ${p}`), { code: 'ENOENT' })
    }
    const signals = readLocalBurstSignals({ readFile, nproc: NPROC })
    assert.equal(signals.cpuPsiAvg10, null)
    assert.equal(signals.ioPsiAvg10, null)
    assert.equal(signals.procsRunning, 3)
    assert.deepEqual(signals.unavailable, [
      `${PROC_PRESSURE_CPU_PATH}: ENOENT`,
      `${PROC_PRESSURE_IO_PATH}: ENOENT`,
    ])
    assert.deepEqual(shouldAdmitBurst({ signals, activeBursts: 2, nproc: NPROC }), {
      admit: true,
      reason: 'headroom_open',
    })
  })
})

describe('runWithPsiBurstGate', () => {
  it('queues a second burst until pressure drops, then runs it and releases its lock', async t => {
    const gateDir = gateDirFor(t)
    const held = plantEntry(gateDir, 'bursts', `${process.pid}-x-aa.json`)
    const sequence: BurstSignals[] = [
      { ...COOL, cpuPsiAvg10: 40 },
      { ...COOL, ioPsiAvg10: 60 },
      { ...COOL, procsRunning: NPROC },
      COOL,
    ]
    let reads = 0
    const logs: string[] = []
    const calls: string[] = []
    const result = await runWithPsiBurstGate({
      command: 'tsc',
      args: ['--noEmit'],
      gateDir,
      nproc: NPROC,
      pollMs: 5,
      maxWaitMs: 60_000,
      signalsReader: () => sequence[Math.min(reads++, sequence.length - 1)] ?? COOL,
      spawnFn: fakeSpawn(3, calls),
      log: line => logs.push(line),
    })
    assert.equal(result.exitCode, 3)
    assert.equal(result.admission, 'headroom_open')
    assert.equal(reads, 4)
    assert.deepEqual(calls, ['tsc --noEmit'])
    for (const reason of ['cpu_psi_hot', 'io_psi_hot', 'runqueue_full'])
      assert.ok(
        logs.some(l => l.includes(`reason=${reason}`)),
        `missing ${reason} in ${logs.join('\n')}`,
      )
    assert.deepEqual(readdirSync(join(gateDir, 'bursts')), [held.split('/').pop()])
    assert.deepEqual(readdirSync(join(gateDir, 'waiters')), [])
  })

  it('reaps dead-PID locks and tickets, then admits as the first burst', async t => {
    const gateDir = gateDirFor(t)
    const deadLock = plantEntry(gateDir, 'bursts', `${DEAD_PID}-x-bb.json`)
    const deadTicket = plantEntry(gateDir, 'waiters', `000000000000001-${DEAD_PID}-x-cc.json`)
    const logs: string[] = []
    const result = await runWithPsiBurstGate({
      command: 'node',
      gateDir,
      nproc: NPROC,
      pollMs: 5,
      signalsReader: () => ({ ...COOL, cpuPsiAvg10: 99 }),
      spawnFn: fakeSpawn(0, []),
      log: line => logs.push(line),
    })
    assert.equal(result.admission, 'first_burst')
    assert.equal(existsSync(deadLock), false)
    assert.equal(existsSync(deadTicket), false)
    assert.equal(
      logs.filter(l => l.includes(`reaped dead-owner`) && l.includes(`pid=${DEAD_PID}`)).length,
      2,
    )
  })

  it('waits FIFO behind an older live ticket and fails open at the wait ceiling', async t => {
    const gateDir = gateDirFor(t)
    plantEntry(gateDir, 'waiters', `000000000000001-${process.pid}-x-dd.json`)
    const logs: string[] = []
    const result = await runWithPsiBurstGate({
      command: 'node',
      gateDir,
      nproc: NPROC,
      pollMs: 5,
      maxWaitMs: 40,
      signalsReader: () => COOL,
      spawnFn: fakeSpawn(0, []),
      log: line => logs.push(line),
    })
    assert.equal(result.admission, 'wait_ceiling_fail_open')
    assert.ok(result.waitedMs >= 40)
    assert.ok(logs.some(l => l.includes(`fifo_queued_behind_pid_${process.pid}`)))
    assert.ok(logs.some(l => l.includes('wait ceiling reached')))
  })
})

describe('psi-burst-gate CLI (real process)', () => {
  const cliEnv = (t: TestContext) => {
    const gateDir = gateDirFor(t)
    const cache = resolve(gateDir, '..')
    return { gateDir, env: { ...process.env, KOVO_CACHE_DIR: cache, KOVO_PSI_BURST_GATE: '1' } }
  }

  it('propagates the child exit code and leaves no gate files behind', async t => {
    const { gateDir, env } = cliEnv(t)
    const args = [CLI, '--label', 'probe', '--', process.execPath, '-e', 'process.exit(7)']
    const { child } = spawnDisposable(t, process.execPath, args, { env, stdio: 'ignore' })
    const [code] = (await once(child, 'exit')) as [number | null]
    assert.equal(code, 7)
    assert.deepEqual(readdirSync(join(gateDir, 'bursts')), [])
    assert.deepEqual(readdirSync(join(gateDir, 'waiters')), [])
  })

  it('--status --json prints live signals and active bursts', async t => {
    const { gateDir, env } = cliEnv(t)
    plantEntry(gateDir, 'bursts', `${process.pid}-x-ee.json`)
    plantEntry(gateDir, 'bursts', `${DEAD_PID}-x-ff.json`)
    const { child } = spawnDisposable(t, process.execPath, [CLI, '--status', '--json'], { env })
    let out = ''
    child.stdout?.on('data', (d: Buffer) => (out += d.toString()))
    const [code] = (await once(child, 'exit')) as [number | null]
    assert.equal(code, 0)
    const status = JSON.parse(out) as {
      gateDir: string
      activeBursts: Array<{ pid: number; label: string | null }>
      signals: { unavailable: unknown[] }
      nextAdmission: { reason: string }
    }
    assert.equal(status.gateDir, gateDir)
    assert.deepEqual(
      status.activeBursts.map(b => [b.pid, b.label]),
      [[process.pid, 'planted']],
    )
    assert.ok(Array.isArray(status.signals.unavailable))
    assert.equal(typeof status.nextAdmission.reason, 'string')
  })

  it('SIGTERM forwards to the child, exits 143, and removes the burst lock', async t => {
    const { gateDir, env } = cliEnv(t)
    const args = [CLI, '--', process.execPath, '-e', 'setInterval(() => {}, 1000)']
    const { child } = spawnDisposable(t, process.execPath, args, { env, stdio: 'ignore' })
    const bursts = join(gateDir, 'bursts')
    const deadline = Date.now() + 4_000
    while (!(existsSync(bursts) && readdirSync(bursts).length === 1)) {
      assert.ok(Date.now() < deadline, 'burst lock never appeared')
      await new Promise(r => setTimeout(r, 20))
    }
    child.kill('SIGTERM')
    const [code] = (await once(child, 'exit')) as [number | null]
    assert.equal(code, 143)
    assert.deepEqual(readdirSync(bursts), [])
  })
})
