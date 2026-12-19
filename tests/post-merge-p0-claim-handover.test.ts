/**
 * P0 claim handover at spawn (post-merge-p0-claim.mts). The claim moves from the short-lived claimant (`dispatchOne`)
 * to the detached attempt supervisor right after the spawn, before the liveness-extended start wait. A claimant that
 * dies inside that wait (2026-12-17: a merge-queue daemon restart) therefore never leaves the claim on a dead pid
 * while its supervisor runs, so the next pass is `owned` and starts no second supervisor on the same branch. Reclaim is
 * fail-closed: a dead holder whose supervisor of the same id is still alive (a claim orphaned before this fix) is
 * owned too. A start failure kills the supervisor's process group and only then releases the claim. A dead claimant
 * with no live supervisor still reclaims as before.
 * Real processes: the real post-merge-p0-widen.mts supervisor with the dispatcher argv after `--` swapped for a fake
 * `node -e` dispatcher; the dying claimant is a real node process killed with SIGKILL.
 */
import './helpers/subsystem-lock-dir.ts' // before any env spread: a private lock dir
import assert from 'node:assert/strict'
import { type ChildProcess, type SpawnOptions, type spawn, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { spawnDisposable } from './helpers/disposable.ts'
import { pidAlive, readPidLockHolder } from '../scripts/lib/pid-claim.mts'
import * as p0 from '../scripts/lib/post-merge-p0-dispatch.mts'
import * as ledger from '../scripts/lib/post-merge-review-ledger.mts'

const ID = 'pmr-c1a1a0bead00'
const POLL_MS = 20
const SILENT = 'setTimeout(() => {}, 60_000)'
const STARTS = `process.stderr.write(${JSON.stringify(`${p0.START_MARKER}jobs=1 pool=auto\n`)})`

const FINDING: ledger.FindingRecord = {
  kind: 'finding',
  id: ID,
  reviewId: 'r1',
  severity: 'P0',
  ruleId: 'R6',
  file: 'src/feature.ts',
  line: 1,
  edge: null,
  proof: 'p',
  branch: null,
  blame: '',
  landed: [],
  base: 'a'.repeat(40),
  head: 'b'.repeat(40),
  status: 'open',
  ts: new Date().toISOString(),
}

/** A pid that is provably dead: a reaped child's (spawnSync returns only after exit). */
function deadPid(): number {
  const r = spawnSync(process.execPath, ['-e', ''], { stdio: 'ignore' })
  assert.ok(r.status === 0 && r.pid !== undefined && r.pid > 0)
  return r.pid
}

/** A one-commit git repo + state dir with the open P0 FINDING ledgered. */
function p0Repo(t: TestContext): { root: string; repo: string; stateDir: string } {
  const root = mkdtempSync(join(tmpdir(), 'kovo-p0-handover-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const stateDir = join(root, 'state')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  mkdirSync(join(stateDir, 'post-merge-p0'), { recursive: true })
  writeFileSync(join(repo, 'scripts', 'kernel-manifest.json'), JSON.stringify({ files: [] }))
  const env = {
    ...Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('GIT_'))),
    GIT_AUTHOR_NAME: 'p0-test',
    GIT_AUTHOR_EMAIL: 'p0@test.local',
    GIT_COMMITTER_NAME: 'p0-test',
    GIT_COMMITTER_EMAIL: 'p0@test.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
  }
  for (const args of [
    ['init', '-q', '-b', 'main'],
    ['add', '-A'],
    ['commit', '-q', '-m', 'base'],
  ])
    assert.equal(spawnSync('git', args, { cwd: repo, env }).status, 0, `git ${args[0]}`)
  ledger.appendLedger(ledger.ledgerPath(stateDir), [FINDING])
  return { root, repo, stateDir }
}

async function until(what: string, cond: () => boolean, ms = 4_000): Promise<void> {
  const deadline = Date.now() + ms
  while (!cond()) {
    if (Date.now() > deadline) assert.fail(`timed out waiting for ${what}`)
    await new Promise(r => setTimeout(r, POLL_MS))
  }
}

/** Kill a detached supervisor's whole process group after the test (it outlives the claimant by design). */
function reapGroup(t: TestContext, pgid: () => number | undefined): void {
  t.after(() => {
    const pid = pgid()
    if (pid === undefined) return
    try {
      process.kill(-pid, 'SIGKILL')
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'ESRCH') throw err
    }
  })
}

/** Real spawn of the real supervisor; only the kovo-dispatch argv after `--` becomes `node -e <script>`. */
function realSupervisor(t: TestContext, script: string, seen: ChildProcess[]): typeof spawn {
  return ((cmd: string, argv: string[], { detached: _, ...opts }: SpawnOptions) => {
    const swapped = [...argv.slice(0, argv.indexOf('--') + 1), '-e', script]
    const { child } = spawnDisposable(t, cmd, swapped, opts)
    seen.push(child)
    return child
  }) as unknown as typeof spawn
}

const noSpawn = (calls: string[][]): typeof spawn =>
  ((cmd: string, argv: string[]) => {
    calls.push([cmd, ...argv])
    throw new Error('the next pass must not spawn a second supervisor')
  }) as unknown as typeof spawn

const env = { ...process.env, [p0.AUTODISPATCH_ENV]: '1' }
const pidFile = (stateDir: string) => p0.p0ClaimPaths(stateDir, ID).pidFile
const p0Rows = (stateDir: string) =>
  ledger.readLedger(ledger.ledgerPath(stateDir)).records.filter(r => r.kind.startsWith('p0_'))

/** The claimant process: one dispatchOpenP0s pass whose supervisor runs a silent (never-starting) dispatcher. */
const CLAIMANT = `
import { spawn } from 'node:child_process'
const p0 = await import(process.env.P0_MOD)
const { repo, stateDir, finding, script } = JSON.parse(process.env.P0_ARGS)
const swap = (cmd, argv, opts) =>
  spawn(cmd, [...argv.slice(0, argv.indexOf('--') + 1), '-e', script], opts)
await p0.dispatchOpenP0s(
  { repo, stateDir, findings: [finding] },
  { spawn: swap, startTimeoutMs: 60_000, pollMs: 20, say: () => {} },
)
`

test('a claimant killed after the spawn, before the start marker: the next pass is owned and spawns nothing', async t => {
  const { repo, stateDir } = p0Repo(t)
  let supervisor: number | undefined
  reapGroup(t, () => supervisor)
  const { child: claimant } = spawnDisposable(
    t,
    process.execPath,
    ['--input-type=module', '-e', CLAIMANT],
    {
      env: {
        ...env,
        P0_MOD: new URL('../scripts/lib/post-merge-p0-dispatch.mts', import.meta.url).href,
        P0_ARGS: JSON.stringify({ repo, stateDir, finding: FINDING, script: SILENT }),
      },
      stdio: 'ignore',
    },
  )
  // The claim names the supervisor while the claimant still waits for the start marker: handed over at spawn.
  await until('the claim handover to the supervisor', () => {
    const h = readPidLockHolder(pidFile(stateDir))
    return Number.isInteger(h) && h !== claimant.pid
  })
  supervisor = readPidLockHolder(pidFile(stateDir))
  const exited = new Promise(r => claimant.once('exit', r))
  claimant.kill('SIGKILL') // the merge-queue daemon restart
  await exited
  assert.ok(pidAlive(supervisor), 'the detached supervisor survives its claimant')
  assert.ok(
    !p0Rows(stateDir).some(r => r.kind === 'p0_dispatched'),
    'the claimant died before the start marker',
  )

  const calls: string[][] = []
  const out = await p0.dispatchOpenP0s(
    { repo, stateDir, findings: [FINDING] },
    { env, spawn: noSpawn(calls), pollMs: POLL_MS, say: () => {} },
  )
  assert.deepEqual(out, [{ id: ID, stream: p0.p0Stream(ID), status: 'owned', pid: supervisor }])
  assert.deepEqual(calls, [])
  assert.equal(p0Rows(stateDir).filter(r => r.kind === 'p0_claimed').length, 1, 'no reclaim')
})

test('a dead holder whose supervisor of the same id still runs is owned (fail-closed reclaim) and the claim names it', async t => {
  const { repo, stateDir } = p0Repo(t)
  // The orphan a pre-fix claimant left: the pid file names the dead claimant, its detached supervisor lives on.
  writeFileSync(pidFile(stateDir), `${deadPid()}\n`)
  const argv = p0.p0SupervisorArgv(ID, stateDir, ['scripts/kovo-dispatch.mjs'])
  const { child } = spawnDisposable(t, process.execPath, ['-e', SILENT, ...argv], {
    stdio: 'ignore',
  })
  await new Promise(r => child.once('spawn', r))
  // A supervisor of another id (same state dir) is not this P0's owner.
  const other = p0.p0SupervisorArgv('pmr-0000000000ff', stateDir, ['x'])
  spawnDisposable(t, process.execPath, ['-e', SILENT, ...other], { stdio: 'ignore' })

  const calls: string[][] = []
  const out = await p0.dispatchOpenP0s(
    { repo, stateDir, findings: [FINDING] },
    { env, spawn: noSpawn(calls), pollMs: POLL_MS, say: () => {} },
  )
  assert.deepEqual(out, [{ id: ID, stream: p0.p0Stream(ID), status: 'owned', pid: child.pid }])
  assert.deepEqual(calls, [])
  assert.equal(
    readPidLockHolder(pidFile(stateDir)),
    child.pid,
    'the claim now names the live owner',
  )
  assert.deepEqual(p0Rows(stateDir), [], 'no claim, no stall, no reclaim')
})

test('a start failure kills the supervisor process group, then releases the claim', async t => {
  const { root, repo, stateDir } = p0Repo(t)
  const grandFile = join(root, 'grandchild.pid')
  // Pre-start exit 3 that leaves a member of the supervisor's process group behind.
  const script = `
    const { spawn } = require('node:child_process')
    const g = spawn(process.execPath, ['-e', ${JSON.stringify(SILENT)}], { stdio: 'ignore' })
    require('node:fs').writeFileSync(${JSON.stringify(grandFile)}, String(g.pid))
    process.exit(3)
  `
  const seen: ChildProcess[] = []
  const lines: string[] = []
  const [out] = await p0.dispatchOpenP0s(
    { repo, stateDir, findings: [FINDING] },
    {
      env,
      spawn: realSupervisor(t, script, seen),
      startTimeoutMs: 20_000,
      pollMs: POLL_MS,
      say: l => void lines.push(l),
    },
  )
  assert.equal(out!.status, 'error', JSON.stringify(out))
  assert.match((out as { reason: string }).reason, /dispatcher exit 3/)
  assert.ok(
    !/claim kept/.test((out as { reason: string }).reason),
    'the group kill was not refused',
  )
  assert.ok(Number.isNaN(readPidLockHolder(pidFile(stateDir))), 'claim released')
  const grandchild = Number(readFileSync(grandFile, 'utf8'))
  await until('the supervisor group member to die', () => !pidAlive(grandchild))
  assert.equal(seen.length, 1)
  assert.ok(
    lines.some(l => l.startsWith(`POST_MERGE_P0_UNOWNED id=${ID}`)),
    lines.join('\n'),
  )
})

test('a dead claimant with no live supervisor reclaims exactly as before', async t => {
  const { repo, stateDir } = p0Repo(t)
  writeFileSync(pidFile(stateDir), `${deadPid()}\n`)
  const seen: ChildProcess[] = []
  const [out] = await p0.dispatchOpenP0s(
    { repo, stateDir, findings: [FINDING] },
    {
      env,
      spawn: realSupervisor(t, STARTS, seen),
      startTimeoutMs: 20_000,
      pollMs: POLL_MS,
      say: () => {},
    },
  )
  assert.equal(out!.status, 'dispatched', JSON.stringify(out))
  const pid = out!.status === 'dispatched' ? out!.pid : -1
  assert.equal(pid, seen[0]!.pid)
  assert.equal(readPidLockHolder(pidFile(stateDir)), pid, 'the claim names the supervisor')
  const claimed = p0Rows(stateDir).find(r => r.kind === 'p0_claimed')
  assert.ok(claimed?.kind === 'p0_claimed' && claimed.reclaim && claimed.pid === process.pid)
})
