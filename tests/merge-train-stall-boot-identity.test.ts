/**
 * Boot-safe claim liveness in merge-train stall detection (scripts/lib/merge-train-stall.mts): an in-flight claim
 * whose claimant PID is alive AND still carries the recorded boot identity is live (never a dead claim); a claim
 * whose PID was recycled (another start time, another boot of this host) or is gone is a dead claim. The merge-lock
 * `owner.json` identity round-trips through `readMergeLockOwner`. `merge-queue-daemon --status --json` (real process)
 * reports exactly the recycled claims as `dead_claims` and leaves the matching live claimant alone.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { hostname, tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const lib = (f: string) => pathToFileURL(join(ROOT, 'scripts', 'lib', f)).href
const stall = (await import(
  lib('merge-train-stall.mts')
)) as typeof import('../scripts/lib/merge-train-stall.mts')
const bsl = (await import(
  lib('boot-safe-lock.mts')
)) as typeof import('../scripts/lib/boot-safe-lock.mts')
const q = await import(lib('merge-train-queue-store.mts'))
const DAEMON = join(ROOT, 'scripts', 'merge-queue-daemon.mjs')

const LIVE = bsl.bootIdentity(process.pid)
const RECYCLED = { ...LIVE, pidStart: String(Number(LIVE.pidStart ?? '0') + 1) }
const OTHER_BOOT = { ...LIVE, bootId: `${LIVE.bootId ?? 'x'}-previous-boot` }
const procfs = LIVE.bootId !== null && LIVE.pidStart !== null

type Claim = { branch: string; claimedBy: number | null; claimOwner?: unknown }
const inFlight = (c: Claim, claimedAt: string) => ({
  branch: c.branch,
  state: 'in_flight',
  claimedBy: c.claimedBy,
  claimedAt,
  claimOwner: c.claimOwner,
})
const CLAIMS: Claim[] = [
  { branch: 'agents/live-match', claimedBy: process.pid, claimOwner: LIVE },
  { branch: 'agents/live-pre-boot-id', claimedBy: process.pid },
  { branch: 'agents/recycled-start', claimedBy: process.pid, claimOwner: RECYCLED },
  { branch: 'agents/recycled-boot', claimedBy: process.pid, claimOwner: OTHER_BOOT },
  { branch: 'agents/null-pid', claimedBy: null, claimOwner: LIVE },
]
const DEAD = ['agents/recycled-start', 'agents/recycled-boot', 'agents/null-pid']

test('evaluateTrainStall + real ownerAlive: matching identity is live, a recycled PID is a dead claim', t => {
  if (!procfs) return t.skip('no /proc boot identity on this host')
  const nowMs = Date.now()
  const at = new Date(nowMs - stall.DEAD_CLAIM_SILENT_THRESHOLD_MS - 60_000).toISOString()
  const s = stall.evaluateTrainStall({
    nowMs,
    entries: CLAIMS.map(c => inFlight(c, at)),
    mergeLock: null,
    holderArgv: null,
    pidAlive: bsl.ownerAlive,
    held: new Set(),
  })
  assert.deepEqual(s.deadClaims.map(d => d.branch).sort(), [...DEAD].sort())
  assert.equal(s.inFlightBatchSize, 2)
  assert.equal(s.silentCount, DEAD.length)
  assert.deepEqual(s.reasons, ['dead_claims'])
  // Clean twin: only the live claimants -> no stall at all.
  const clean = stall.evaluateTrainStall({
    nowMs,
    entries: CLAIMS.slice(0, 2).map(c => inFlight(c, at)),
    mergeLock: null,
    holderArgv: null,
    pidAlive: bsl.ownerAlive,
    held: new Set(),
  })
  assert.equal(clean.stalled, false)
  assert.deepEqual(clean.deadClaims, [])
})

test('evaluateTrainStall passes the parsed claimOwner identity (null when malformed) to the probe', () => {
  const seen: unknown[] = []
  stall.evaluateTrainStall({
    nowMs: 0,
    entries: [
      inFlight({ branch: 'a', claimedBy: 7, claimOwner: LIVE }, ''),
      inFlight({ branch: 'b', claimedBy: 8, claimOwner: { host: 42 } }, ''),
    ],
    mergeLock: null,
    holderArgv: null,
    pidAlive: (pid, id) => (seen.push([pid, id]), true),
    held: new Set(),
  })
  assert.deepEqual(seen, [
    [7, LIVE],
    [8, null],
  ])
})

test('readMergeLockOwner parses the owner.json boot identity; torn / pre-boot-id owners get null', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-mts-lock-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  assert.equal(stall.readMergeLockOwner(join(dir, 'absent')), null)
  const lock = join(dir, 'kovo-dispatch-merge.lock')
  mkdirSync(lock)
  const at = new Date(1_700_000_000_000).toISOString()
  writeFileSync(join(lock, 'owner.json'), JSON.stringify({ pid: process.pid, at, ...RECYCLED }))
  assert.deepEqual(stall.readMergeLockOwner(lock), {
    pid: process.pid,
    host: RECYCLED.host,
    atMs: Date.parse(at),
    identity: RECYCLED,
  })
  writeFileSync(join(lock, 'owner.json'), JSON.stringify({ pid: process.pid, at }))
  assert.equal(stall.readMergeLockOwner(lock)?.identity, null)
  writeFileSync(join(lock, 'owner.json'), '{torn')
  const torn = stall.readMergeLockOwner(lock)
  assert.equal(torn?.pid, null)
  assert.equal(torn?.identity, null)
})

function gitRepo(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-mts-git-'))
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
    KOVO_TMPDIR: join(dir, 'tmp'),
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@t',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@t',
  }
  for (const args of [
    ['init', '-q', '-b', 'main'],
    ['commit', '-q', '--allow-empty', '-m', 'base'],
  ]) {
    const r = spawnSync('git', args, { cwd: repo, env, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  }
  return { repo, env }
}

test('merge-queue-daemon --status --json (real process): only recycled claims are dead_claims', t => {
  if (!procfs) return t.skip('no /proc boot identity on this host')
  const { repo, env } = gitRepo(t)
  const file = q.queuePath(env)
  for (const [i, c] of CLAIMS.entries())
    q.enqueueBranch({ branch: c.branch, sha: String(i).repeat(40) }, { file })
  const at = new Date(Date.now() - stall.DEAD_CLAIM_SILENT_THRESHOLD_MS - 60_000).toISOString()
  q.withQueue(file, (d: { entries: Record<string, unknown>[] }) => {
    for (const e of d.entries)
      Object.assign(
        e,
        inFlight(
          CLAIMS.find(c => c.branch === e.branch)!,
          at,
        ),
      )
  })
  // A merge lock held by this (live, matching) process from this host.
  const lock = join(repo, '.git', 'kovo-dispatch-merge.lock')
  mkdirSync(lock)
  writeFileSync(join(lock, 'owner.json'), JSON.stringify({ pid: process.pid, at, ...LIVE }))
  assert.equal(LIVE.host, hostname())
  const r = spawnSync(process.execPath, [DAEMON, '--status', '--json', '--repo', repo], {
    cwd: repo,
    env,
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
  const s = JSON.parse(r.stdout).stall
  assert.deepEqual(s.deadClaims.map((d: { branch: string }) => d.branch).sort(), [...DEAD].sort())
  assert.equal(s.inFlightBatchSize, 2)
  assert.equal(s.lockHolder.pid, process.pid)
  assert.ok(s.reasons.includes('dead_claims'))
})
