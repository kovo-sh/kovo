/**
 * QA 6552abd0b: the gate unit cache consult latch follows the full-sweep state instead of sticking. Real process:
 * `merge-queue-daemon.mjs --status` on a temp repo + gate state dir + custody dir, driven ok -> overdue -> ok, and an
 * unreadable sweep ledger (typed `FULL_SWEEP_STATUS_UNREADABLE fault=ledger` line, latch closes on a green covering run). The
 * daemon tick path (`withFullSweepLatchSync`, wrapped around every consume cycle) runs the same sequence in process,
 * and memoizes the owed read: a steady ledger + base re-walks nothing, a ledger write or a base move is seen next cycle.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  appendFileSync,
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { latchConsult, readConsultLatch } from '../scripts/lib/gate-unit-cache-latch.mts'
import { withFullSweepLatchSync } from '../scripts/lib/merge-queue-full-sweep-overdue.mts'

const DAEMON = fileURLToPath(new URL('../scripts/merge-queue-daemon.mjs', import.meta.url))
const HOUR_MS = 60 * 60_000

function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'mq-sweep-latch-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  const state = join(dir, 'state')
  mkdirSync(repo)
  mkdirSync(state)
  const env: NodeJS.ProcessEnv = {
    ...Object.fromEntries(
      Object.entries(process.env).filter(([k]) => !/^(?:_?KOVO_|GIT_)/.test(k)),
    ),
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_DATA_DIR: join(dir, 'data'),
    KOVO_TMPDIR: join(dir, 'tmp'),
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
  }
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, env, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  git('-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-q', '--allow-empty', '-m', 'landed')
  const sha = git('rev-parse', 'HEAD')
  const ledger = join(state, 'post-merge-full-sweep.jsonl')
  const writeLedger = (ageMs: number, settled: boolean) => {
    rmSync(ledger, { recursive: true, force: true })
    const at = new Date(Date.now() - ageMs).toISOString()
    const rows: object[] = [{ at, sha, event: 'scheduled', base: 'main' }]
    if (settled) rows.push({ at, sha, event: 'passed', logPath: '/dev/null' })
    writeFileSync(ledger, rows.map(r => `${JSON.stringify(r)}\n`).join(''))
  }
  const breakLedger = () => {
    rmSync(ledger, { recursive: true, force: true })
    mkdirSync(ledger) // a directory where the jsonl should be: every read faults
  }
  const status = () => {
    const r = spawnSync(process.execPath, [DAEMON, '--status', '--repo', repo], {
      cwd: repo,
      env,
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
    return { stdout: r.stdout, stderr: r.stderr }
  }
  const latch = () => readConsultLatch(env)
  return { dir, repo, state, env, git, sha, ledger, writeLedger, breakLedger, status, latch }
}

test('--status: ok -> overdue -> ok latches the consult off, then closes the latch', t => {
  const f = fixture(t)
  f.writeLedger(2 * HOUR_MS, true)
  assert.doesNotMatch(f.status().stdout, /FULL_SWEEP_/)
  assert.deepEqual(f.latch(), { kind: 'open' })

  f.writeLedger(2 * HOUR_MS, false)
  const overdue = f.status()
  assert.match(overdue.stdout, /FULL_SWEEP_OVERDUE sha=[0-9a-f]{40} /)
  assert.match(overdue.stderr, /GATE_UNIT_CACHE_UNSOUND latch=\S+ reason=full_sweep_overdue /)
  const held = f.latch()
  assert.ok(held.kind === 'latched' && held.reason === 'full_sweep_overdue')

  f.writeLedger(2 * HOUR_MS, true)
  const ok = f.status()
  assert.doesNotMatch(ok.stdout, /FULL_SWEEP_/)
  assert.match(ok.stderr, /GATE_UNIT_CACHE_LATCH_RELEASED latch=\S+ reason=full_sweep_overdue /)
  assert.deepEqual(f.latch(), { kind: 'open' })
})

test('--status: an unreadable ledger is a typed fault line and latches; the latch closes on a green covering run', t => {
  const f = fixture(t)
  f.breakLedger()
  const bad = f.status()
  assert.match(bad.stdout, /FULL_SWEEP_STATUS_UNREADABLE fault=ledger detail="[^"]+"/)
  const held = f.latch()
  assert.ok(
    held.kind === 'latched' && held.reason === 'full_sweep_unreadable',
    JSON.stringify(held),
  )

  f.writeLedger(30 * 60_000, false) // owed, but not yet overdue
  assert.doesNotMatch(f.status().stdout, /FULL_SWEEP_/)
  assert.equal(f.latch().kind, 'latched', 'an uncovered landing never opens the latch')

  f.writeLedger(30 * 60_000, true)
  f.status()
  assert.deepEqual(f.latch(), { kind: 'open' }, 'the unreadable latch is not stuck')
})

test('a regression latch supersedes a sweep-state latch and survives an on-time sweep', t => {
  const f = fixture(t)
  f.writeLedger(2 * HOUR_MS, false)
  f.status()
  latchConsult(f.env, { reason: 'full_sweep_regression', sha: 'b'.repeat(40) }, () => {})
  f.writeLedger(2 * HOUR_MS, true)
  const ok = f.status()
  assert.doesNotMatch(ok.stderr, /GATE_UNIT_CACHE_LATCH_RELEASED/)
  const held = f.latch()
  assert.ok(held.kind === 'latched' && held.reason === 'full_sweep_regression')
})

test('daemon tick: each consume cycle re-syncs the latch (ok -> overdue -> ok, unreadable -> ok)', async t => {
  const f = fixture(t)
  const lines: string[] = []
  let cycles = 0
  const tick = withFullSweepLatchSync(async (n: number) => (cycles += n), {
    repo: f.repo,
    stateDir: f.state,
    env: f.env,
    log: l => lines.push(l),
  })

  f.writeLedger(2 * HOUR_MS, true)
  assert.equal(await tick(1), 1)
  assert.deepEqual(f.latch(), { kind: 'open' })
  f.writeLedger(2 * HOUR_MS, false)
  await tick(1)
  assert.ok(lines.some(l => l.startsWith('FULL_SWEEP_OVERDUE sha=')))
  assert.equal(f.latch().kind, 'latched')
  f.writeLedger(2 * HOUR_MS, true)
  await tick(1)
  assert.deepEqual(f.latch(), { kind: 'open' })

  f.breakLedger()
  await tick(1)
  assert.ok(lines.some(l => l.startsWith('FULL_SWEEP_STATUS_UNREADABLE fault=ledger ')))
  const held = f.latch()
  assert.ok(held.kind === 'latched' && held.reason === 'full_sweep_unreadable')
  f.writeLedger(2 * HOUR_MS, true)
  await tick(1)
  assert.deepEqual(f.latch(), { kind: 'open' })
  assert.equal(cycles, 5, 'every wrapped cycle still runs')
})

test("daemon tick: the owed read is memoized on the ledger stamp and the owed bases' heads", async t => {
  const f = fixture(t)
  const shim = join(f.dir, 'shim')
  const calls = join(f.dir, 'git-calls.log')
  mkdirSync(shim)
  const realGit = spawnSync('sh', ['-c', 'command -v git'], { encoding: 'utf8' }).stdout.trim()
  writeFileSync(join(shim, 'git'), `#!/bin/sh\necho "$1" >> '${calls}'\nexec '${realGit}' "$@"\n`)
  chmodSync(join(shim, 'git'), 0o755)
  const savedPath = process.env.PATH
  t.after(() => {
    process.env.PATH = savedPath
  })
  const lines: string[] = []
  const tick = withFullSweepLatchSync(async () => {}, {
    repo: f.repo,
    stateDir: f.state,
    env: f.env,
    log: l => lines.push(l),
  })
  const counted = async () => {
    writeFileSync(calls, '')
    process.env.PATH = `${shim}${delimiter}${savedPath ?? ''}`
    try {
      await tick()
    } finally {
      process.env.PATH = savedPath
    }
    return readFileSync(calls, 'utf8').split('\n').filter(Boolean)
  }

  f.writeLedger(2 * HOUR_MS, false)
  assert.ok((await counted()).includes('rev-list'), 'first cycle reads the ledger')
  assert.equal(f.latch().kind, 'latched')
  const steady = await counted()
  assert.deepEqual(steady, ['for-each-ref'], 'steady ledger + base: no walk, only the head stamp')
  assert.equal(lines.filter(l => l.startsWith('FULL_SWEEP_OVERDUE sha=')).length, 2)

  // A ledger append (the conclusive row) is seen on the next cycle.
  appendFileSync(
    f.ledger,
    `${JSON.stringify({ at: new Date().toISOString(), sha: f.sha, event: 'passed', logPath: '/dev/null' })}\n`,
  )
  await counted()
  assert.deepEqual(f.latch(), { kind: 'open' })
  assert.deepEqual(await counted(), [], 'nothing owed: no git at all')

  // A scheduled tip that has not landed owes nothing until its base head moves onto it.
  f.git('checkout', '-q', '-b', 'side')
  f.git('-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-q', '--allow-empty', '-m', 'tip')
  const tip = f.git('rev-parse', 'HEAD')
  const old = new Date(Date.now() - 2 * HOUR_MS).toISOString()
  appendFileSync(
    f.ledger,
    `${JSON.stringify({ at: old, sha: tip, event: 'scheduled', base: 'main' })}\n`,
  )
  await counted()
  assert.deepEqual(f.latch(), { kind: 'open' }, 'an unlanded tip is not overdue')
  f.git('update-ref', 'refs/heads/main', tip)
  assert.ok((await counted()).includes('rev-list'), 'a base move re-walks the landed filter')
  const held = f.latch()
  assert.ok(held.kind === 'latched' && held.reason === 'full_sweep_overdue')
})
