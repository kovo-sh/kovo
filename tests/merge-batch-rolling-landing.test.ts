/**
 * scripts/merge-batch.mjs rolling landing (scripts/lib/merge-batch-solo-fanout.mts `runRollingFanout`): after a
 * red batch, solo passers land while the remaining solo gates still run (a freed slot gates current main + the
 * waiting passers), instead of waiting for the slowest solo gate and one combined gate. Hermetic: real temp git
 * repo, injected gate / pool / landing checks, and a virtual clock that advances gate time deterministically.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  formatRollingLandLine,
  runRollingFanout,
  soloFanoutSlots,
} from '../scripts/lib/merge-batch-solo-fanout.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const mb = await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'merge-batch.mjs')).href)

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'rolling-test',
  GIT_AUTHOR_EMAIL: 'rolling@test.local',
  GIT_COMMITTER_NAME: 'rolling-test',
  GIT_COMMITTER_EMAIL: 'rolling@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const SEC = 1000

function setup(t: TestContext, names: readonly string[]) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-rolling-repo-'))
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-rolling-state-'))
  t.after(() => {
    rmSync(repo, { recursive: true, force: true })
    rmSync(stateDir, { recursive: true, force: true })
  })
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  git('config', 'maintenance.auto', 'false') // no auto-maintenance child per commit / merge (test speed)
  git('config', 'gc.auto', '0')
  writeFileSync(join(repo, 'README.md'), 'base\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  for (const name of names) {
    git('checkout', '-q', '-b', name, 'main')
    writeFileSync(join(repo, `${name}.txt`), `${name}\n`)
    git('add', '-A')
    git('commit', '-q', '-m', name)
  }
  git('checkout', '-q', 'main')
  // One ls-tree per tip: which branch files the gated tree carries.
  const members = (sha: string) => {
    const files = new Set(git('ls-tree', '--name-only', sha).split('\n'))
    return names.filter(n => files.has(`${n}.txt`))
  }
  const log = (label: string) => {
    const p = join(stateDir, `${label}.log`)
    writeFileSync(p, `FAIL tests/${label}.test.ts\n`)
    return p
  }
  return { repo, stateDir, git, members, log }
}

/** Deterministic virtual clock: gates sleep on it; the driver advances to the next timer once the run is idle. */
function virtualClock() {
  let t = 0
  let seq = 0
  const timers: { at: number; seq: number; fire: () => void }[] = []
  const idle = () => new Promise(r => setImmediate(r))
  return {
    now: () => t,
    sleep: (ms: number) =>
      new Promise<void>(fire => {
        timers.push({ at: t + ms, seq: seq++, fire })
      }),
    async drive<T>(run: Promise<T>): Promise<T> {
      let done = false
      run.then(
        () => (done = true),
        () => (done = true),
      )
      for (let spins = 0; ;) {
        for (let i = 0; i < 4; i++) await idle()
        if (done) return run
        if (!timers.length) {
          assert.ok(++spins < 200, 'virtual clock: run is stuck with no pending gate')
          await new Promise(r => setTimeout(r, 1))
          continue
        }
        timers.sort((a, b) => a.at - b.at || a.seq - b.seq)
        const next = timers.shift()!
        t = next.at
        next.fire()
      }
    },
  }
}

/** `branches` = the candidate's own branches; `members(tipSha)` = every branch in the gated tree (landed ones too). */
type GateReq = { tipSha: string; host?: string; branches: string[] }
type Row = {
  branch: string
  status: string
  sha: string
  note: string
  elapsedMs: number
  logPath?: string
}
type Summary = { results: Row[]; merged: string[]; failed: string[]; gateCalls: number }

async function run(
  env: ReturnType<typeof setup>,
  clock: ReturnType<typeof virtualClock>,
  branches: readonly string[],
  deps: Record<string, unknown>,
) {
  const errLines: string[] = []
  const write = process.stderr.write
  process.stderr.write = ((chunk: string | Uint8Array) => {
    errLines.push(String(chunk))
    return true
  }) as typeof process.stderr.write
  try {
    const s: Summary = await clock.drive<Summary>(
      mb.runMergeBatch(
        {
          repo: env.repo,
          branches,
          base: 'main',
          remoteGate: 'off',
          stateDir: env.stateDir,
          opusReview: false,
        },
        {
          now: clock.now,
          kernelReview: () => ({ ok: true }),
          landingChecks: async () => ({ ok: true }),
          skipSync: true,
          rerunOnBase: async () => ({ ok: true, failedCases: {}, error: '' }),
          pickSoloFanoutHosts: async () => ['w1', 'w2', 'w3'],
          pickBisectHosts: async () => ['w1', 'w2'],
          ...deps,
        },
      ),
    )
    const row = (b: string): Row => {
      const r = s.results.find(x => x.branch === b)
      assert.ok(r, `no summary row for ${b}`)
      return r
    }
    return { s, row, stderr: errLines.join('') }
  } finally {
    process.stderr.write = write
  }
}

/** Pre-rolling design (one combined gate after the slowest solo): batch gate + greedy solo makespan + 1 gate. */
function legacyWallMs(
  soloMs: readonly number[],
  slots: number,
  batchMs: number,
  combinedMs: number,
) {
  const free = new Array<number>(slots).fill(batchMs)
  for (const d of soloMs) {
    const i = free.indexOf(Math.min(...free))
    free[i] += d
  }
  return Math.max(...free) + combinedMs
}

describe('merge-batch rolling landing', () => {
  test('18-branch burst, 3 bad, 3 nodes: passers land while solos still run; branch wall time beats the one-shot design', async t => {
    const names = Array.from({ length: 18 }, (_, i) => `r${String(i + 1).padStart(2, '0')}`)
    const bad = new Set(['r05', 'r11', 'r17'])
    // Solo gates spread over the observed 134-366 s; every multi-branch gate (batch / rolling / bisect) 250 s.
    const soloMs = names.map((_, i) => 134 * SEC + ((i * 97 * SEC) % (233 * SEC)))
    const BATCH_MS = 250 * SEC
    const env = setup(t, names)
    const clock = virtualClock()
    const gates: { members: string[]; host?: string; start: number; end: number; pass: boolean }[] =
      []
    const gate = async ({ tipSha, host, branches }: GateReq) => {
      const start = clock.now()
      await clock.sleep(branches.length === 1 ? soloMs[names.indexOf(branches[0])] : BATCH_MS)
      const pass = !env.members(tipSha).some(m => bad.has(m))
      gates.push({ members: branches, host, start, end: clock.now(), pass })
      return pass
        ? { ok: true, host }
        : { ok: false, host, logPath: env.log(`gate-${gates.length}-${branches.join('-')}`) }
    }
    const { s, row, stderr } = await run(env, clock, names, { gate })

    const good = names.filter(n => !bad.has(n))
    assert.deepEqual(s.merged, good)
    assert.deepEqual(s.failed, [...bad])
    assert.deepEqual(env.members(env.git('rev-parse', 'main')), good)
    // A member's solo gate is its first single-branch gate (a stale passer's rolling group of one comes later).
    const solos = names.map(b => gates.find(g => g.members.join() === b)!)
    for (const b of bad) {
      const solo = gates.indexOf(solos[names.indexOf(b)])
      assert.equal(row(b).status, 'GATE_FAILED')
      assert.equal(
        row(b).logPath,
        join(env.stateDir, `gate-${solo + 1}-${b}.log`),
        `${b} keeps its solo log`,
      )
      assert.equal(
        gates.filter(g => g.members.includes(b)).length,
        2,
        `${b}: batch + solo gate only`,
      )
    }
    assert.deepEqual([...new Set(solos.map(g => g.host))].sort(), ['w1', 'w2', 'w3'])

    const lastSoloEnd = Math.max(...solos.map(g => g.end))
    const landAt = good.map(b => row(b).elapsedMs).sort((a, b) => a - b)
    const firstPass = Math.min(...solos.filter(g => g.pass).map(g => g.end))
    const passWait = good.map(b => row(b).elapsedMs - solos[names.indexOf(b)].end)
    const maxGateMs = Math.max(BATCH_MS, ...soloMs)
    // One-shot design: every passer lands together, one combined gate after the slowest solo gate.
    const legacy = legacyWallMs(soloMs, 3, BATCH_MS, BATCH_MS)
    const sum = (xs: number[]) => xs.reduce((a, b) => a + b, 0)
    const pct = (q: number) => landAt[Math.ceil(q * landAt.length) - 1]
    const report = {
      firstLand: [legacy, landAt[0]],
      p50: [legacy, pct(0.5)],
      p90: [legacy, pct(0.9)],
      makespan: [legacy, landAt.at(-1)!],
      branchWallSum: [legacy * good.length, sum(landAt)],
    }
    t.diagnostic(
      `simulated before->after (s): ${Object.entries(report)
        .map(([k, [b, a]]) => `${k} ${b / SEC}->${a / SEC}`)
        .join(', ')}`,
    )
    assert.ok(landAt[0] - firstPass <= maxGateMs, 'first passer lands within about one more gate')
    assert.ok(landAt[0] < lastSoloEnd, 'first passers land before the slowest solo gate settles')
    assert.ok(
      Math.max(...passWait) <= 2 * maxGateMs,
      'every passer lands within one in-flight + one own rolling gate',
    )
    assert.ok(pct(0.5) < legacy, 'median branch lands earlier than the one-shot landing')
    assert.ok(
      sum(landAt) < 0.85 * legacy * good.length,
      `total branch wall time (sum of batch-start->land) beats the one-shot design by >15%: ${JSON.stringify(report)}`,
    )
    const lines = stderr.match(/^ROLLING_LAND group=\d+ passers=\d+ wait_ms=\d+$/gm) ?? []
    assert.ok(lines.length >= 2, `ROLLING_LAND per rolling landing:\n${stderr}`)
    const landed = lines.reduce((n, l) => n + Number(/passers=(\d+)/.exec(l)![1]), 0)
    assert.equal(landed, good.length, 'ROLLING_LAND passers add up to every landed passer')
    assert.match(stderr, /^SOLO_FANOUT batch=18 nodes=3 passed=15 failed=3 wall_ms=\d+$/m)
  })

  test('a failing rolling group bisects only its own passers while other solos keep running', async t => {
    const names = ['a', 'b', 'c', 'd', 'e', 'f']
    const env = setup(t, names)
    const clock = virtualClock()
    // e is bad alone; c and f each pass solo but are red together (semantic conflict); d is a slow solo.
    // a lands directly, b re-gates on main+a; c and f pass while b's rolling gate runs -> ONE group (c, f) -> red.
    const solo: Record<string, number> = { a: 10, b: 20, c: 25, d: 400, e: 15, f: 20 }
    const red = (m: string[]) => m.includes('e') || (m.includes('c') && m.includes('f'))
    const gates: { branches: string[]; host?: string; start: number; end: number }[] = []
    const soloed = new Set<string>()
    const gate = async ({ tipSha, branches, host }: GateReq) => {
      const start = clock.now()
      const first = branches.length === 1 && !soloed.has(branches[0]) // a later one-branch gate is a re-gate
      if (first) soloed.add(branches[0])
      await clock.sleep(first ? solo[branches[0]] * SEC : 100 * SEC)
      gates.push({ branches, host, start, end: clock.now() })
      return red(env.members(tipSha))
        ? { ok: false, logPath: env.log(`g${gates.length}`) }
        : { ok: true }
    }
    const { s, row, stderr } = await run(env, clock, names, { gate })
    assert.deepEqual(s.merged, ['a', 'b', 'c', 'd'])
    assert.deepEqual(s.failed, ['e', 'f'])
    const group = gates.findIndex(g => g.branches.join() === 'c,f')
    assert.ok(group > 0, `rolling group (c, f) gated together: ${JSON.stringify(gates)}`)
    // The red group bisects its own passers, halves pinned to the top-2 bisect hosts.
    const after = gates.slice(group + 1)
    assert.equal(after.find(g => g.branches.join() === 'c')?.host, 'w1')
    assert.equal(after.find(g => g.branches.join() === 'f')?.host, 'w2')
    // The bisect after the red group gates only c / f; d's solo gate (started earlier) is the only other gate.
    for (const g of gates.slice(group + 1))
      assert.ok(
        g.branches.every(b => b === 'c' || b === 'f') || g.branches.join() === 'd',
        `bisect stays inside the group: ${JSON.stringify(g)}`,
      )
    const [dSolo, ...dLater] = gates.filter(g => g.branches.join() === 'd')
    for (const g of dLater)
      assert.ok(
        g.start >= dSolo.end,
        `d is re-gated only by its own rolling group: ${JSON.stringify(g)}`,
      )
    const eSolo = gates.findIndex(g => g.branches.join() === 'e')
    assert.equal(
      row('e').logPath,
      join(env.stateDir, `g${eSolo + 1}.log`),
      'e keeps its exact solo log',
    )
    assert.equal(row('f').status, 'GATE_FAILED')
    assert.ok(row('a').elapsedMs < row('d').elapsedMs, 'a landed while d was still gating')
    assert.ok(
      row('c').elapsedMs < row('d').elapsedMs,
      'the bisected group landed c before d settled',
    )
    assert.match(
      stderr,
      /^ROLLING_LAND group=\d+ passers=1 wait_ms=0$/m,
      'a: fresh lone passer, no extra gate',
    )
  })

  test('base moved externally under a rolling gate: that group retries on the new main', async t => {
    const names = ['a', 'b', 'c']
    const env = setup(t, names)
    const clock = virtualClock()
    let pushed = false
    const solo: Record<string, number> = { a: 10, b: 20, c: 30 }
    const gated: string[] = []
    const gate = async ({ tipSha, branches }: GateReq) => {
      await clock.sleep((branches.length === 1 ? solo[branches[0]] : 50) * SEC)
      const tree = env.members(tipSha)
      gated.push(
        `${branches}|${tree}|${env.git('ls-tree', '--name-only', tipSha).includes('external.txt')}`,
      )
      // An external push lands on main while b's first rolling gate (b on main+a) runs.
      if (!pushed && branches.join() === 'b' && tree.join() === 'a,b') {
        pushed = true
        env.git('read-tree', 'HEAD') // index := current main (the test checkout is not moved by the landing)
        writeFileSync(join(env.repo, 'external.txt'), 'x\n')
        env.git('add', 'external.txt')
        env.git('commit', '-q', '-m', 'external')
      }
      return branches.length === 3 ? { ok: false, logPath: env.log('batch') } : { ok: true }
    }
    const { s } = await run(env, clock, names, { gate })
    assert.ok(gated.includes('b|a,b|true'), `b re-gated on the moved main: ${gated.join(' ')}`)
    assert.deepEqual(s.merged, ['a', 'b', 'c'])
    const tip = env.git('rev-parse', 'main')
    assert.deepEqual(env.members(tip), names)
    assert.equal(
      env.git('show', `${tip}:external.txt`),
      'x',
      'the external commit stays under the landed group',
    )
  })

  test('real process: merge-batch.mjs lands solo passers on a rolling basis with a shell gate', t => {
    const names = ['ok-1', 'bad-1']
    const env = setup(t, names)
    // The gate fails any tree carrying bad-1's file; the shell gate runs in each tip worktree.
    const childEnv: NodeJS.ProcessEnv = {
      ...GIT_ENV,
      KOVO_MERGE_BATCH_GATE_CMD: 'test ! -e bad-1.txt',
      KOVO_GATE_STATE_DIR: env.stateDir,
      KOVO_MERGE_LOCK_DIR: join(env.stateDir, 'merge.lock'),
    }
    for (const k of [
      'NODE_TEST_CONTEXT',
      'KOVO_GATE_BASE_REF',
      'KOVO_CONTRACT_BASE',
      'KOVO_MERGE_AUTO_PUSH',
    ])
      delete childEnv[k]
    const r = spawnSync(
      process.execPath,
      [
        join(REPO_ROOT, 'scripts', 'merge-batch.mjs'),
        ...names,
        '--remote-gate',
        'off',
        '--no-opus-review',
        '--json',
      ],
      { cwd: env.repo, encoding: 'utf8', env: childEnv },
    )
    const s = JSON.parse(r.stdout.trim().split('\n').pop() ?? '{}')
    assert.deepEqual(s.merged, ['ok-1'], r.stderr)
    assert.deepEqual(s.failed, ['bad-1'])
    assert.equal(r.status, 1, 'a branch was left behind')
    assert.deepEqual(env.members(env.git('rev-parse', 'main')), ['ok-1'])
    assert.match(
      r.stderr,
      /^ROLLING_LAND group=1 passers=1 wait_ms=\d+$/m,
      'fresh lone passer lands without a gate',
    )
    assert.match(r.stderr, /^SOLO_FANOUT batch=2 nodes=2 passed=1 failed=1 wall_ms=\d+$/m)
    assert.match(s.results.find((x: Row) => x.branch === 'bad-1').note, /gate failed .*log: /)
  })

  test('primitive: rolling groups take free slots first, one group in flight', async () => {
    const clock = virtualClock()
    const events: string[] = []
    const lines: string[] = []
    let inFlight = 0
    let maxInFlight = 0
    let rollsInFlight = 0
    const landed = new Set<number>()
    const fanout = runRollingFanout([1, 2, 3, 4, 5, 6], soloFanoutSlots(['w1', 'w2']), {
      now: clock.now,
      say: l => lines.push(l),
      gateOne: async (m, slot) => {
        inFlight += 1
        maxInFlight = Math.max(maxInFlight, inFlight)
        await clock.sleep(m * 10)
        inFlight -= 1
        events.push(`solo${m}@${slot.host}`)
        return { m, pass: m !== 4 }
      },
      isPass: r => r.pass,
      roll: async (passers, slot) => {
        rollsInFlight += 1
        assert.equal(rollsInFlight, 1, 'one rolling group in flight')
        inFlight += 1
        maxInFlight = Math.max(maxInFlight, inFlight)
        await clock.sleep(5)
        inFlight -= 1
        rollsInFlight -= 1
        events.push(`roll[${passers.map(p => p.m)}]@${slot.host}`)
        for (const p of passers) landed.add(p.m)
      },
      isLanded: r => landed.has(r.m),
    })
    const out = await clock.drive(fanout)
    assert.deepEqual(
      out.map(r => r.m),
      [1, 2, 3, 4, 5, 6],
    )
    assert.equal(maxInFlight, 2, 'rolling gates share the slot budget')
    assert.deepEqual([...landed].sort(), [1, 2, 3, 5, 6])
    // solo1 passes at t=10 on w1: w1 rolls it before pulling solo3.
    assert.equal(events[0], 'solo1@w1')
    assert.equal(events[1], 'roll[1]@w1')
    assert.ok(lines.every(l => /^ROLLING_LAND group=\d+ passers=\d+ wait_ms=\d+$/.test(l)))
    assert.equal(lines[0], formatRollingLandLine({ group: 1, passers: 1, waitMs: 5 }))
    await assert.rejects(
      runRollingFanout([1], [], {
        now: clock.now,
        say: () => {},
        gateOne: async () => 1,
        isPass: () => true,
        roll: async () => {},
        isLanded: () => true,
      }),
      /no placement slots/,
    )
  })

  test('a gate rejection surfaces only after the in-flight sibling roll settles (no orphaned landing)', async () => {
    let releaseRoll = () => {}
    const rollGate = new Promise<void>(r => (releaseRoll = r))
    let rollStarted = () => {}
    const rollStartedP = new Promise<void>(r => (rollStarted = r))
    const order: string[] = []
    const gated: number[] = []
    const fanout = runRollingFanout([1, 2, 3, 4], soloFanoutSlots(['w1', 'w2']), {
      now: () => 0,
      say: () => {},
      gateOne: async m => {
        gated.push(m)
        if (m === 2) {
          await rollStartedP
          order.push('gate2-throws')
          throw new Error('gate crashed')
        }
        return m
      },
      isPass: m => m === 1,
      roll: async () => {
        rollStarted()
        await rollGate
        order.push('roll-settled')
      },
      isLanded: () => true,
    })
    const settled = fanout.then(
      () => order.push('fanout-resolved'),
      () => order.push('fanout-rejected'),
    )
    await new Promise(r => setImmediate(r))
    assert.deepEqual(order, ['gate2-throws'], 'rejection held while the sibling roll is in flight')
    releaseRoll()
    await settled
    assert.deepEqual(order, ['gate2-throws', 'roll-settled', 'fanout-rejected'])
    assert.deepEqual(gated, [1, 2], 'no new solo gate starts after the rejection')
    await assert.rejects(fanout, /gate crashed/)
  })
})
