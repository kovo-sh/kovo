/**
 * Power-cut recovery P1: red-revert infra faults are transient with a bounded backoff (G8), PID ownership is
 * boot-safe across locks, claims and worker rows (G9), and Proof-GT distill writes are atomic and re-validated on
 * resume (G11). Real git repos, real live / exited processes, the real CLI scripts, real `/proc` facts.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { hostname, tmpdir } from 'node:os'
import { Writable } from 'node:stream'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  acquireRunLock,
  bootIdentity,
  currentOwner,
  ownerAlive,
  ownerTag,
  ownerTagDead,
  parseOwnerRecord,
} from '../scripts/lib/boot-safe-lock.mts'
import { type BundleExec, ensureCachedGitBundle } from '../scripts/lib/git-bundle-cache.mts'
import { readLiveDag } from '../scripts/lib/coord-backlog-drainer-live-dag.mts'
import { readDagRunDir } from '../scripts/lib/dag-run-dir-reap.mts'
import { scanCriticalPathStragglers } from '../scripts/lib/velocity-watchdog-straggler.mts'
import { createRepoContext } from '../scripts/check-repo-invariants.mts'
import * as dagInbox from '../scripts/lib/kovo-dispatch-dag-inbox.mts'
import { findConflictingActiveLeases } from '../scripts/lib/kovo-dispatch-lease-queue.mts'
import { readLeaseSnapshot } from '../scripts/lib/pool-leases.mjs'
import * as priority from '../scripts/lib/pool-scheduler-priority.mts'
import { main as fleetSnapshotMain } from '../scripts/fleet-snapshot.mts'
import { main as postLandOrchestratorMain } from '../scripts/post-land-orchestrator.mts'
import { main as reapStaleLeasesMain } from '../scripts/reap-stale-leases.mts'
import { invariant as pidInvariant } from '../scripts/static-invariants/no-bare-pid-liveness.mts'
import { inconclusive } from '../scripts/lib/merge-infra-verdict.mts'
import { makeRemoteRerunOnBase } from '../scripts/lib/merge-batch-remote-rerun.mts'
import { attemptRedRevert, type RedRevertDeps } from '../scripts/lib/merge-train-red-revert.mts'
import {
  RED_REVERT_RECORD_SCHEMA,
  failedRecord,
  type RecordBase,
  readRedRevertRecord,
  recordState,
  redRevertStatusLine,
} from '../scripts/lib/merge-train-red-revert-record.mts'
import { publishScenario } from '../scripts/proof-gt-distill.mts'
import { decodeTpScenarioBytes } from '../scripts/lib/tp-scenario.ts'
import { resolveSteerTarget } from '../scripts/kovo-steer.mts'
import {
  activeRecordPath,
  publishDispatchedStream,
  readDispatchedRecord,
} from '../scripts/lib/worker-inbox.mts'
import {
  parkedRedispatchPid,
  registerParkedRedispatch,
} from '../scripts/lib/queue-parked-redispatch.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const LINUX = existsSync('/proc/sys/kernel/random/boot_id')
const onLinux = { skip: LINUX ? false : 'needs /proc boot_id + pid start times' }
const q = {
  ...(await import(
    pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue-store.mts')).href
  )),
  ...(await import(
    pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue-store.mts')).href
  )),
  ...(await import(pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')).href)),
}
const fast = (await import(pathToFileURL(join(ROOT, 'scripts', 'run-fast-tests.mjs')).href)) as {
  createTestSlotPool(o: { dir: string; slots: number }): { contendedByOther(): boolean }
}
const reg = await import(pathToFileURL(join(ROOT, 'scripts', 'lib', 'worker-registry.mjs')).href)

function tmp(t: TestContext, tag: string): string {
  const dir = mkdtempSync(join(tmpdir(), `kovo-powercut-p1-${tag}-`))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** A live process other than this one: the `node --test` runner that spawned this file (alive throughout). */
function livePeer(): { readonly pid: number } {
  assert.ok(process.ppid > 1)
  return { pid: process.ppid }
}

/** A PID that is gone (a child that already exited); one child per file, its PID reused by every case. */
let gonePid: number | undefined
function deadPid(): number {
  if (gonePid !== undefined) return gonePid
  const r = spawnSync(process.execPath, ['-e', 'console.log(process.pid)'], { encoding: 'utf8' })
  gonePid = Number(r.stdout.trim())
  return gonePid
}

/** Captured stdout / stderr for an in-process CLI `main()`. */
function capture(): { out: string; err: string; stdout: Writable; stderr: Writable } {
  const c = { out: '', err: '' }
  const sink = (k: 'out' | 'err') =>
    new Writable({
      write(chunk, _enc, done) {
        c[k] += String(chunk)
        done()
      },
    })
  return Object.assign(c, { stdout: sink('out'), stderr: sink('err') })
}

// ── G8: red-revert infra faults ────────────────────────────────────────────────────────────────────────────────

const BASE: RecordBase = {
  schema: RED_REVERT_RECORD_SCHEMA,
  lockKey: 'k1',
  lockId: 'rl-1',
  source: 'merge_batch_main_red',
  redSha: 'a'.repeat(40),
  tests: ['tests/x.test.ts'],
  at: '2026-01-01T00:00:00.000Z',
  ...{ head: '', searched: [], settled: [] },
}

test('G8: infra faults are INFRA_RETRY with a doubling, bounded backoff; verdicts stay FAIL_CLOSED', () => {
  const fail = {
    reason: 'inconclusive',
    detail: 'remote re-run @n1 node_lost',
    culprit: null,
  } as const
  const r1 = failedRecord(BASE, fail, false, null, BASE.at)
  assert.equal(r1.outcome, 'INFRA_RETRY')
  assert.ok(r1.outcome === 'INFRA_RETRY')
  assert.equal(r1.attempt, 1)
  assert.equal(r1.retryAt, '2026-01-01T00:01:00.000Z')
  assert.deepEqual(recordState(r1), {
    kind: 'transient',
    status: 'inconclusive',
    cause: 'no_verdict',
  })
  const r2 = failedRecord(BASE, { ...fail, reason: 'land_deadline' }, false, r1, BASE.at)
  assert.ok(r2.outcome === 'INFRA_RETRY')
  assert.equal(r2.attempt, 2)
  assert.equal(r2.retryAt, '2026-01-01T00:02:00.000Z')
  let prev = r2
  for (let i = 0; i < 20; i += 1) {
    const next = failedRecord(BASE, fail, false, prev, BASE.at)
    assert.ok(next.outcome === 'INFRA_RETRY')
    prev = next
  }
  assert.equal(prev.attempt, 22)
  assert.equal(prev.retryAt, '2026-01-01T00:30:00.000Z', 'backoff is bounded')
  assert.match(
    redRevertStatusLine(prev) ?? '',
    /RED_REVERT_INFRA_RETRY reason=inconclusive attempt=22 /,
  )
  // Another lock restarts the count; a stop signal stays INTERRUPTED; a real verdict stays FAIL_CLOSED.
  const other = failedRecord({ ...BASE, lockKey: 'k2' }, fail, false, prev, BASE.at)
  assert.ok(other.outcome === 'INFRA_RETRY' && other.attempt === 1)
  assert.equal(failedRecord(BASE, fail, true, null, BASE.at).outcome, 'INTERRUPTED')
  for (const reason of ['ambiguous', 'kernel_culprit', 'landing_unknown'] as const) {
    const rec = failedRecord(BASE, { ...fail, reason }, false, prev, BASE.at)
    assert.equal(rec.outcome, 'FAIL_CLOSED', reason)
    assert.equal(recordState(rec).kind, 'failed')
  }
})

const IDENTITY = {
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@example.invalid',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@example.invalid',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

test('G8: a node_lost probe during the bisect backs off and is re-attempted, never FAIL_CLOSED', async t => {
  const root = tmp(t, 'red-revert')
  const repo = join(root, 'repo')
  mkdirSync(repo)
  const git = (...args: string[]) =>
    execFileSync('git', args, { cwd: repo, encoding: 'utf8', env: { ...process.env, ...IDENTITY } })
      .toString()
      .trim()
  git('init', '-q', '-b', 'main')
  mkdirSync(join(repo, 'tests'))
  writeFileSync(join(repo, 'tests', 'x.test.ts'), 'ok\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'green')
  const green = git('rev-parse', 'HEAD')
  writeFileSync(join(repo, 'tests', 'x.test.ts'), 'broken\n')
  git('commit', '-q', '-am', 'red')
  const red = git('rev-parse', 'HEAD')
  const lockFile = join(root, 'main-red.lock')
  writeFileSync(
    lockFile,
    `source=merge_batch_main_red\nsha=${red}\nfailed_tests=tests/x.test.ts\nreason=red\n`,
  )
  const stateDir = join(root, 'state')
  mkdirSync(stateDir)
  // The pool loses its node mid-run (pool-scheduler: reason node_lost, INFRA_FAULT_EXIT) and `local` is disabled.
  let remoteRuns = 0
  const rerunOnBase = makeRemoteRerunOnBase({
    pickHosts: async () => ['n1'],
    runRemoteJob: async () => {
      remoteRuns += 1
      return { ok: false, exitCode: 75, reason: 'node_lost', error: 'ssh 255; re-probe failed' }
    },
    local: async () => inconclusive('remote', 'local disabled; pool re-run faulted: node_lost'),
    probe: (_repo, _sha, files) => ({ kind: 'conclusive', value: files }),
    say: () => {},
    observe: () => {},
  })
  let nowMs = Date.parse('2026-01-01T00:00:00.000Z')
  const lines: string[] = []
  const deps: RedRevertDeps = {
    repo,
    base: 'main',
    push: false,
    lockFile,
    stateDir,
    queueFile: join(root, 'queue.json'),
    greenBound: () => green,
    rerunOnBase,
    runMergeBatch: async () => {
      throw new Error('never lands: the bisect has no verdict')
    },
    clearProvenLock: async () => false, // main is still red
    landingWait: {
      budgetMs: 0,
      pollMs: 1,
      nowMs: () => nowMs,
      sleep: async () => {},
      signal: new AbortController().signal,
    },
    acquireLock: () => ({ release() {} }),
    log: l => lines.push(l),
    now: () => new Date(nowMs).toISOString(),
  }
  const first = await attemptRedRevert(deps)
  assert.equal(first?.outcome, 'INFRA_RETRY', lines.join('\n'))
  assert.ok(first?.outcome === 'INFRA_RETRY')
  assert.equal(first.reason, 'inconclusive')
  assert.equal(first.attempt, 1)
  assert.match(first.detail, /node_lost/)
  assert.ok(lines.some(l => /^RED_REVERT_INFRA_RETRY reason=inconclusive .*attempt=1/.test(l)))
  assert.deepEqual(readRedRevertRecord(stateDir), first)
  const runsAfterFirst = remoteRuns

  nowMs += 30_000 // inside the 60s backoff: no attempt, no probe
  assert.equal(await attemptRedRevert(deps), null)
  assert.equal(remoteRuns, runsAfterFirst)

  nowMs += 31_000 // past retryAt: re-attempted (the old code never retried a FAIL_CLOSED lock)
  const second = await attemptRedRevert(deps)
  assert.ok(second?.outcome === 'INFRA_RETRY')
  assert.equal(second.attempt, 2)
  assert.ok(remoteRuns > runsAfterFirst)
})

// ── G9: boot-safe ownership ────────────────────────────────────────────────────────────────────────────────────

test('G9: ownerAlive proves a reused PID / another boot / a gone PID dead', onLinux, t => {
  const peer = livePeer()
  const id = bootIdentity(peer.pid)
  assert.equal(id.host, hostname())
  assert.match(id.bootId ?? '', /^[0-9a-f-]{36}$/)
  assert.match(id.pidStart ?? '', /^\d+$/)
  assert.equal(ownerAlive(peer.pid, id), true)
  assert.equal(ownerAlive(peer.pid, null), true, 'a pre-boot-id record keeps the PID probe')
  assert.equal(
    ownerAlive(peer.pid, { ...id, bootId: 'old-boot' }),
    false,
    'recorded on another boot',
  )
  assert.equal(ownerAlive(peer.pid, { ...id, pidStart: '1' }), false, 'PID reused on this boot')
  assert.equal(ownerAlive(deadPid(), id), false)
  assert.equal(ownerAlive('42', id), false)
})

test('G9: dag-run readers drop a run whose owner PID was recorded on another boot', onLinux, t => {
  const runs = tmp(t, 'dag-readers')
  const peer = livePeer()
  const id = bootIdentity(peer.pid)
  const node = (stream: string) => ({
    id: stream,
    status: 'active',
    stream,
    lease: [`src/${stream}.ts`],
    dependsOn: [],
  })
  const run = (runId: string, owner: unknown) => {
    mkdirSync(join(runs, runId), { recursive: true })
    const meta = { version: 1, runId, pid: peer.pid, owner, repo: ROOT, closed: false }
    const nodes = [node(runId), { ...node(`${runId}-w1`), status: 'pending', dependsOn: [runId] }]
    const wait = { ...node(`${runId}-w2`), status: 'pending', dependsOn: [`${runId}-w1`] }
    writeFileSync(
      join(runs, runId, 'meta.json'),
      JSON.stringify({ ...meta, appendDeadlineTs: null, nodes: [...nodes, wait] }),
    )
  }
  run('live', id)
  run('legacy', undefined)
  run('rebooted', { ...id, bootId: 'old-boot' })
  run('reused', { ...id, pidStart: '1' })
  const busy = readLiveDag(runs).busyJobs.map(j => j.stream)
  assert.deepEqual([...new Set(busy)].sort(), [
    'legacy',
    'legacy-w1',
    'legacy-w2',
    'live',
    'live-w1',
    'live-w2',
  ])
  const now = Date.now()
  const rows = ['live', 'legacy', 'rebooted', 'reused'].map(stream => ({
    status: 'running',
    stream,
    startedAt: new Date(now - 3_600_000).toISOString(),
  }))
  const stragglers = scanCriticalPathStragglers({
    dagRunsDir: runs,
    registryRows: rows,
    nowMs: now,
    isAlive: () => true,
    stragglerThresholdMs: 60_000,
    commitProbe: () => null,
  }).map(s => s.job)
  assert.deepEqual(stragglers.sort(), ['legacy', 'live'])
})

test(
  'the straggler scan skips an abandoned DAG-run folder; a live-owner unreadable one fails closed',
  onLinux,
  t => {
    const runs = tmp(t, 'straggler-unreadable')
    const at = (pid: number) => join(runs, `20261221T120000-${pid}-ab12`)
    mkdirSync(at(deadPid()))
    const scan = () =>
      scanCriticalPathStragglers({
        dagRunsDir: runs,
        registryRows: [],
        nowMs: Date.now(),
        isAlive: ownerAlive,
        stragglerThresholdMs: 60_000,
      })
    assert.deepEqual(scan(), [], 'abandoned (no meta.json, owner dead): skipped')
    mkdirSync(at(livePeer().pid))
    assert.throws(
      scan,
      /no meta\.json \(owner=run-id\)/,
      'a missing meta.json no longer hides a live owner',
    )
    writeFileSync(join(at(livePeer().pid), 'meta.json'), '{"version":1,')
    assert.throws(scan, /unreadable meta\.json/)
  },
)

test(
  'G9: fleet snapshot, registry reaper and pool leases drop owners from another boot',
  onLinux,
  t => {
    const state = tmp(t, 'fleet-owners')
    const peer = livePeer()
    const id = bootIdentity(peer.pid)
    const owners: Record<string, unknown> = {
      live: id,
      legacy: undefined,
      rebooted: { ...id, bootId: 'old-boot' },
      reused: { ...id, pidStart: '1' },
    }
    // fleet-snapshot (the real CLI main, in-process): a DAG run whose dispatcher PID was recycled is stale, not live.
    for (const [runId, owner] of Object.entries(owners)) {
      mkdirSync(join(state, 'dag-runs', runId), { recursive: true })
      const meta = { version: 1, runId, pid: peer.pid, owner, repo: '/r', closed: false }
      const full = { ...meta, appendDeadlineTs: null, nodes: [] } // the shape-checked descriptor
      writeFileSync(join(state, 'dag-runs', runId, 'meta.json'), JSON.stringify(full))
    }
    const snap = capture()
    fleetSnapshotMain(['--json', '--no-radar', '--state-dir', state], snap)
    const runs = JSON.parse(snap.out).dag.runs as { runId: string; state: string }[]
    const dagState = Object.fromEntries(runs.map(r => [r.runId, r.state]))
    assert.deepEqual(dagState, { legacy: 'live', live: 'live', rebooted: 'stale', reused: 'stale' })

    // reap-stale-leases (the real CLI main, in-process): a local worker row on a recycled PID is reaped.
    const registry = join(state, 'worker-registry.json')
    const workers = Object.fromEntries(
      Object.entries(owners).map(([k, owner]) => [
        k,
        { pid: peer.pid, owner, host: hostname(), status: 'running' },
      ]),
    )
    writeFileSync(registry, JSON.stringify({ workers }))
    const reap = capture()
    const reapStatus = reapStaleLeasesMain(['--json', '--registry', registry], {
      env: { ...process.env },
      ...reap,
    })
    assert.equal(reapStatus, 0, reap.err)
    const plan = JSON.parse(reap.out) as { reaped: string[]; kept: string[] }
    assert.deepEqual(
      [plan.reaped.sort(), plan.kept.sort()],
      [
        ['rebooted', 'reused'],
        ['legacy', 'live'],
      ],
    )

    // pool-leases: a lease whose owner PID was recycled after a reboot is pruned on read.
    const ledger = join(state, 'pool-leases.json')
    const now = Date.now()
    const leases = Object.entries(owners).map(([leaseId, owner]) => ({
      id: leaseId,
      pid: peer.pid,
      owner,
      node: 'n1',
      jobKind: 'generic',
      startedAt: now,
      expiresAt: now + 60_000,
    }))
    writeFileSync(ledger, JSON.stringify({ version: 2, leases, lastPlacedAt: {} }))
    const live = readLeaseSnapshot({ path: ledger, now }).leases.map(l => l.id)
    assert.deepEqual([...live].sort(), ['legacy', 'live'])
  },
)

test(
  'G9: merge-lock CLI reaps an owner whose live PID was recorded on another boot',
  onLinux,
  t => {
    const dir = tmp(t, 'merge-lock')
    const lockDir = join(dir, 'kovo-dispatch-merge.lock')
    const peer = livePeer()
    const cli = (...args: string[]) =>
      execFileSync(
        process.execPath,
        [join(ROOT, 'scripts', 'lib', 'kovo-dispatch-merge-lock.mjs'), ...args],
        { encoding: 'utf8' },
      ).trim()
    const [state] = cli('acquire', lockDir, String(peer.pid)).split(' ')
    assert.equal(state, 'owned')
    const owner = JSON.parse(readFileSync(join(lockDir, 'owner.json'), 'utf8'))
    assert.deepEqual(
      { host: owner.host, bootId: owner.bootId, pidStart: owner.pidStart },
      bootIdentity(peer.pid),
    )
    assert.equal(cli('acquire', lockDir, String(process.pid)), `local ${peer.pid}`, 'live owner')
    // Power cut: the record names the previous boot, while PID peer.pid now runs something unrelated.
    writeFileSync(join(lockDir, 'owner.json'), JSON.stringify({ ...owner, bootId: 'old-boot' }))
    const [reaped, , reapedPid] = cli('acquire', lockDir, String(process.pid)).split(' ')
    assert.equal(reaped, 'owned')
    assert.equal(reapedPid, String(peer.pid))
  },
)

test(
  'G9: holds-queue CLI judges the queue lock owner by its recorded boot identity, not its PID alone',
  onLinux,
  t => {
    const lockPath = join(tmp(t, 'queue-lock'), 'merge-queue.lock')
    const held = q.acquireQueueLock(lockPath, 0)
    assert.ok(held, 'queue lock acquired')
    t.after(() => held.release())
    const ownerFile = `${lockPath}.owner`
    const owner = readFileSync(ownerFile, 'utf8')
    assert.deepEqual(
      JSON.parse(/^owner=(.*)$/m.exec(owner)![1]!),
      bootIdentity(process.pid),
      '.owner records boot-safe owner identity',
    )
    const { pid, nonce } = held.lease
    const env = {
      ...process.env,
      KOVO_QUEUE_LOCK_TOKEN: JSON.stringify({ lockPath: held.lease.lockPath, pid, nonce }),
    }
    const holds = () =>
      execFileSync(
        process.execPath,
        [join(ROOT, 'scripts', 'lib', 'kovo-dispatch-merge-lock.mjs'), 'holds-queue', lockPath],
        { encoding: 'utf8', env },
      ).trim()
    assert.equal(holds(), `held ${process.pid}`)
    // The same pid and nonce recorded on another boot: the identity check says no.
    const rebooted = JSON.stringify({ ...bootIdentity(process.pid), bootId: 'old-boot' })
    writeFileSync(ownerFile, owner.replace(/^owner=.*$/m, `owner=${rebooted}`))
    assert.match(holds(), /^not-held /)
  },
)

test('G9: a worker row whose PID was recycled after a reboot is a stale ghost row', onLinux, t => {
  const peer = livePeer()
  const now = Date.now()
  const row = (owner: unknown) => ({
    status: 'running',
    pid: peer.pid,
    owner,
    startedAt: new Date(now).toISOString(),
  })
  const id = bootIdentity(peer.pid)
  const out = reg.reconcileRegistry(
    {
      workers: {
        live: row(id),
        legacy: row(undefined),
        rebooted: row({ ...id, bootId: 'old-boot' }),
        reused: row({ ...id, pidStart: '1' }),
      },
    },
    { now },
  ).workers
  assert.equal(out.live.status, 'running')
  assert.equal(out.legacy.status, 'running')
  assert.equal(out.rebooted.status, 'exited (stale pid)')
  assert.equal(out.reused.status, 'exited (stale pid)')
})

test('G9: a queue claim held by a PID reused after a reboot is reclaimed', onLinux, t => {
  const file = join(tmp(t, 'queue'), 'merge-train-queue.json')
  const peer = livePeer()
  const branch = 'agents/powercut-claim'
  q.enqueueBranch({ branch, sha: 'c'.repeat(40) }, { file })
  const facts = { nowMs: Date.now(), tipOnMain: () => false, liveDispatcher: () => false }
  const claim = () =>
    q
      .dequeueReadyBatch({ file, soloSlots: 4, claimant: peer.pid, holdFacts: facts })
      .map((e: { branch: string }) => e.branch)
  assert.deepEqual(claim(), [branch])
  const entry = () => q.readQueue(file).entries.find((e: { branch: string }) => e.branch === branch)
  assert.deepEqual(entry().claimOwner, bootIdentity(peer.pid))
  assert.equal(q.claimableCount(file), 0, 'a live claimant keeps its claim')
  q.withQueue(file, (d: { entries: { branch: string; claimOwner: object }[] }) => {
    const e = d.entries.find(x => x.branch === branch)!
    e.claimOwner = { ...e.claimOwner, bootId: 'old-boot' }
  })
  assert.equal(q.claimableCount(file), 1, 'the pre-reboot claim is dead though the PID is live')
  assert.deepEqual(claim(), [branch], 're-claimed')
  assert.equal(entry().claimOwner.bootId, bootIdentity(peer.pid).bootId)
})

test(
  'G9: a live PID with another start time is a dead holder in every pid-record writer',
  onLinux,
  async t => {
    const dir = tmp(t, 'holders')
    const peer = livePeer()
    const id = bootIdentity(peer.pid)
    const reused = { ...id, pidStart: '1' } // the peer's PID, recorded for a process that started at another tick
    const lib = (f: string) => pathToFileURL(join(ROOT, 'scripts', 'lib', f)).href

    // Standing merge-train consumer record (the cmdline facet is neutralised: the peer is no daemon).
    const sc = await import(lib('merge-train-standing-consumer.mts'))
    const scFile = join(dir, sc.STANDING_CONSUMER_FILE)
    const probe = { host: hostname(), pidAlive: ownerAlive, cmdline: () => null }
    sc.registerStandingConsumer(scFile, peer.pid)
    assert.deepEqual(JSON.parse(readFileSync(scFile, 'utf8')).owner, id)
    assert.equal(sc.liveStandingConsumer(scFile, probe)?.pid, peer.pid)
    const rec = JSON.parse(readFileSync(scFile, 'utf8'))
    writeFileSync(scFile, JSON.stringify({ ...rec, owner: reused }))
    assert.equal(sc.liveStandingConsumer(scFile, probe), null, 'standing consumer: reused pid')

    // psi burst gate entries: the body's owner wins; a torn body falls back to the name-encoded start time.
    const psi = await import(lib('psi-burst-gate.mts'))
    const gateDir = join(dir, 'gate')
    mkdirSync(join(gateDir, 'bursts'), { recursive: true })
    const entry = (name: string, body: string) => writeFileSync(join(gateDir, 'bursts', name), body)
    entry(
      `${peer.pid}-${id.pidStart}-aa.json`,
      JSON.stringify({ pid: peer.pid, owner: id, label: 'live' }),
    )
    entry(`${peer.pid}-${id.pidStart}-bb.json`, JSON.stringify({ pid: peer.pid, owner: reused }))
    entry(`${peer.pid}-1-cc.json`, '{"pid":')
    const signalsReader = () => ({
      procsRunning: 0,
      procsBlocked: 0,
      cpuPsiAvg10: null,
      ioPsiAvg10: null,
      unavailable: [],
    })
    const status = psi.readBurstGateStatus({ gateDir, nproc: 4, signalsReader })
    assert.deepEqual(
      status.activeBursts.map((e: { label: string | null }) => e.label),
      ['live'],
      'psi burst gate: reused pid (body owner, torn body name start)',
    )

    // run-batch admission waiting board: a reused-pid waiter is pruned instead of claiming priority.
    const adm = await import(lib('run-batch-admission.mjs'))
    const boardDir = join(dir, 'board')
    const board = adm.createAdmissionBoard({
      env: {},
      dir: boardDir,
      stderr: { write: () => true },
    })
    const job = { name: 'mine', priority: 'low', pendingSince: Date.now() }
    const waiter = (boot: object) => ({
      owner: 'other',
      pid: peer.pid,
      boot,
      job: 'theirs',
      priority: 'critical',
      since: Date.now(),
      nodes: ['n1'],
    })
    mkdirSync(boardDir, { recursive: true })
    writeFileSync(join(boardDir, 'w.json'), JSON.stringify(waiter(id)))
    assert.equal(board.contested(job, [{ name: 'n1' }]).kind, 'yield')
    writeFileSync(join(boardDir, 'w.json'), JSON.stringify(waiter(reused)))
    assert.equal(
      board.contested(job, [{ name: 'n1' }]).kind,
      'clear',
      'admission board: reused pid',
    )
    assert.equal(existsSync(join(boardDir, 'w.json')), false, 'the dead waiter is pruned')

    // Shared subsystem lock: a holder whose pid was reused is reclaimed by the next owner.
    const sub = await import(lib('subsystem-bot-lock.mts'))
    const lockDir = join(dir, 'subsystem-locks')
    const take = (owner: string, pid: number) =>
      sub.acquireSubsystemLock({
        owner,
        botKind: 'test',
        files: ['scripts/lib/app-a.mts'],
        ticketId: `${owner}-t`,
        pid,
        ttlMs: null,
        lockDir,
      })
    assert.equal(take('first', peer.pid).ok, true)
    assert.equal(take('second', process.pid).ok, false, 'a live holder conflicts')
    for (const k of readdirSync(lockDir).filter(n => n.startsWith('k-'))) {
      const holder = join(lockDir, k, 'holder.json')
      const h = JSON.parse(readFileSync(holder, 'utf8'))
      assert.deepEqual(h.boot, id)
      writeFileSync(holder, JSON.stringify({ ...h, boot: reused }))
    }
    assert.equal(take('second', process.pid).ok, true, 'subsystem lock: reused pid')

    // recall-feeder: queue-lock owner records and running queue items.
    const feeder = await import(pathToFileURL(join(ROOT, 'scripts', 'recall-feeder.mjs')).href)
    assert.equal(feeder.pidAlive(peer.pid, id), true)
    assert.equal(
      feeder.pidAlive(peer.pid, undefined),
      true,
      'a record without owner keeps the PID probe',
    )
    assert.equal(feeder.pidAlive(peer.pid, reused), false, 'recall-feeder item: reused pid')
    assert.equal(
      feeder.isQueueLockStale({ pid: peer.pid, owner: id, token: 'x' }, Date.now()),
      false,
    )
    assert.equal(
      feeder.isQueueLockStale({ pid: peer.pid, owner: reused, token: 'x' }, Date.now()),
      true,
    )
    const queue = join(dir, 'recall-queue.json')
    const seen = feeder.withQueueLock(queue, () => feeder.readQueueLockOwner(`${queue}.lock`))
    assert.deepEqual(seen.owner, bootIdentity(process.pid))
  },
)

test(
  'G9: a dag run whose dispatcher PID was reused after a reboot takes no append and is pruned',
  onLinux,
  t => {
    const dir = tmp(t, 'dag-runs')
    const env = { KOVO_STATE_DIR: dir }
    const repo = join(dir, 'repo')
    const peer = livePeer()
    const id = bootIdentity(peer.pid)
    const runs = join(dir, 'dag-runs')
    const descriptor = (runId: string, owner: object | undefined) => {
      mkdirSync(join(runs, runId, 'inbox'), { recursive: true })
      const meta = {
        version: 1,
        runId,
        pid: peer.pid,
        owner,
        startTs: Date.now(),
        repo,
        ownerRoom: 'default',
      }
      const tail = {
        baseRef: 'b'.repeat(40),
        waveTitle: '',
        closed: false,
        closedTs: null,
        nodes: [],
      }
      const window = { appendDeadlineTs: Date.now() + 3_600_000 }
      writeFileSync(join(runs, runId, 'meta.json'), JSON.stringify({ ...meta, ...tail, ...window }))
    }
    class UsageError extends Error {}
    const append = (target: string) => {
      let err = ''
      const host = {
        env,
        cwd: dir,
        stdout: { write: () => true },
        stderr: { write: (s: string) => ((err += s), true) },
        normalizeJob: () => {
          throw new UsageError('RUN_ACCEPTED') // resolveLiveRun admitted the run; the plan starts here
        },
        resolveRepoContext: () => ({ repoRoot: repo, mainRepo: repo }),
        UsageError,
        branchPrefix: 'agents/',
        runModels: () => [],
      }
      const argv = [
        '--append',
        target,
        '--stream',
        'powercut-s',
        '--prompt-file',
        join(dir, 'brief.md'),
      ]
      assert.equal(dagInbox.runDagAppend(argv, host as never), 2)
      return err
    }
    descriptor('run-rebooted', { ...id, bootId: 'old-boot' })
    assert.match(
      append('run-rebooted'),
      new RegExp(`DAG_APPEND_NOT_RUNNING .*pid ${peer.pid} is not alive`),
    )
    assert.match(
      append('latest'),
      /DAG_APPEND_NOT_RUNNING/,
      '--append latest never picks the dead run',
    )
    descriptor('run-live', id)
    descriptor('run-legacy', undefined)
    assert.match(append('run-live'), /RUN_ACCEPTED/, 'a live owner takes appends')
    assert.match(
      append('run-legacy'),
      /RUN_ACCEPTED/,
      'a descriptor without owner keeps the PID probe',
    )
    assert.match(append('latest'), /RUN_ACCEPTED/)

    const lines: string[] = []
    const run = dagInbox.openDagRun({
      env,
      repo,
      baseRef: 'b'.repeat(40),
      waveTitle: '',
      kernelFlags: { allowKernel: false, kernelReview: false },
      appendWindowSec: 0,
      normalizeJob: (() => {
        throw new Error('unused')
      }) as never,
      UsageError,
      say: (l: string) => void lines.push(l),
      signoffs: { admit: () => {} },
    })
    t.after(() => run.close())
    assert.ok(
      lines.includes('[kovo-dispatch] DAG_RUN_PRUNED run_id=run-rebooted reason=dead-pid'),
      lines.join('\n'),
    )
    assert.equal(existsSync(join(runs, 'run-rebooted')), false)
    assert.equal(existsSync(join(runs, 'run-live')), true)
    assert.equal(existsSync(join(runs, 'run-legacy')), true)
    const own = readDagRunDir(run.dir, ownerAlive)
    assert.ok(own.kind === 'readable')
    assert.deepEqual(
      own.meta.owner,
      bootIdentity(process.pid),
      'meta.json records the dispatcher boot identity',
    )
  },
)

test(
  'G9: the lease scan prunes a dag run whose dispatcher PID was reused after a reboot',
  onLinux,
  async t => {
    const runs = tmp(t, 'lease-scan')
    const peer = livePeer()
    const id = bootIdentity(peer.pid)
    const node = { id: 'n1', stream: 's1', status: 'active', lease: ['src/a.ts'], exclusive: true }
    const descriptor = (runId: string, owner: object | undefined) => {
      mkdirSync(join(runs, runId), { recursive: true })
      const meta = { version: 1, runId, pid: peer.pid, owner, repo: '/r', closed: false }
      const nodes = [{ ...node, stream: runId, dependsOn: [] }]
      writeFileSync(
        join(runs, runId, 'meta.json'),
        JSON.stringify({ ...meta, appendDeadlineTs: null, nodes }),
      )
    }
    descriptor('run-rebooted', { ...id, bootId: 'old-boot' })
    descriptor('run-reused', { ...id, pidStart: '1' })
    descriptor('run-live', id)
    descriptor('run-legacy', undefined)
    const req = { files: ['src/a.ts'], exclusive: false, selfPid: process.pid }
    const blocking = await findConflictingActiveLeases(req, runs)
    assert.deepEqual(blocking.map(c => c.runId).sort(), ['run-legacy', 'run-live'])
    assert.deepEqual(
      readdirSync(runs).sort(),
      ['run-legacy', 'run-live'],
      'dead-owner runs are pruned',
    )
  },
)

test(
  'G9: a test-slot head claim held by a PID reused after a reboot defers no runner',
  onLinux,
  t => {
    const dir = tmp(t, 'slot-head')
    const peer = livePeer()
    const id = bootIdentity(peer.pid)
    const pool = fast.createTestSlotPool({ dir, slots: 1 })
    const head = (owner: object | undefined) =>
      writeFileSync(join(dir, 'head'), `${JSON.stringify({ pid: peer.pid, owner })}\n`)
    head(id)
    assert.equal(pool.contendedByOther(), true, 'a live head defers this runner')
    head(undefined)
    assert.equal(pool.contendedByOther(), true, 'a head without owner keeps the PID probe')
    writeFileSync(join(dir, 'head'), `${peer.pid}\n`)
    assert.equal(pool.contendedByOther(), true, 'a bare-pid head keeps the PID probe')
    head({ ...id, bootId: 'old-boot' })
    assert.equal(pool.contendedByOther(), false, 'a pre-reboot head is dead')
    head({ ...id, pidStart: '1' })
    assert.equal(pool.contendedByOther(), false, 'a head whose PID was reused on this boot is dead')
    writeFileSync(join(dir, 'head'), `${JSON.stringify({ pid: deadPid(), owner: id })}\n`)
    assert.equal(pool.contendedByOther(), false, 'a gone head is dead')
  },
)

test(
  'G9: a critical waiter whose PID was reused after a reboot is pruned off the file board',
  onLinux,
  t => {
    const dir = tmp(t, 'waiters')
    const peer = livePeer()
    const id = bootIdentity(peer.pid)
    const board = priority.fileBoard(dir)
    const key = priority.criticalWaiterKey(peer.pid, 'worker-gate')
    const waiter = {
      owner: key,
      pid: peer.pid,
      job: 'worker-gate',
      priority: 'critical',
      since: 1,
      nodes: ['n1'],
    }
    board.put(key, waiter)
    const file = join(dir, `${key}.json`)
    assert.deepEqual(
      JSON.parse(readFileSync(file, 'utf8')).boot,
      id,
      'put stamps the boot identity',
    )
    assert.deepEqual(
      board.list().map(w => w.owner),
      [key],
      'a live owner stays a waiter',
    )
    const yieldNow = () =>
      priority.yieldToCritical('coding-worker', 'normal', ['n1'], board.list(), process.pid).kind
    assert.equal(yieldNow(), 'yield')
    writeFileSync(file, JSON.stringify(waiter))
    assert.equal(board.list().length, 1, 'an entry without boot keeps the PID probe')
    writeFileSync(file, JSON.stringify({ ...waiter, boot: { ...id, bootId: 'old-boot' } }))
    assert.equal(yieldNow(), 'clear', 'a ghost critical waiter never makes a pick yield')
    assert.equal(existsSync(file), false, 'the ghost waiter is pruned')
  },
)

test('G9: no-bare-pid-liveness flags each read-side shape dropped into its clean tree, and passes the clean tree', () => {
  const run = (files: Readonly<Record<string, string>>, tag: string) => {
    const root = mkdtempSync(join(tmpdir(), `kovo-powercut-p1-inv-${tag}-`))
    try {
      for (const [rel, text] of Object.entries(files)) {
        mkdirSync(dirname(join(root, rel)), { recursive: true })
        writeFileSync(join(root, rel), text)
      }
      return pidInvariant.check(createRepoContext(root))
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  }
  const { clean, violating } = pidInvariant.fixtures
  // Each shape (same-file wrapper, direct read, cross-file import of a clean-tree wrapper, destructured
  // `const { pid } = meta`, an exported spawnedChildAlive) yields exactly its own one hit inside the clean tree.
  for (const [rel, text] of Object.entries(violating)) {
    const hits = run({ ...clean, [rel]: text }, 'bad')
    assert.equal(hits.length, 1, `${rel}: ${hits.join('; ')}`)
    assert.ok(hits[0]!.startsWith(`${rel}:`), hits[0])
    assert.match(hits[0]!, /\.pid\b/)
  }
  assert.deepEqual(run(clean, 'clean'), [])
})

const lockOpts = (over: Partial<Parameters<typeof acquireRunLock>[1]> = {}) => ({
  staleMs: 60_000,
  heartbeatMs: 20,
  waitMs: 200,
  pollMs: 10,
  aborted: () => false,
  log: () => {},
  ...over,
})

test('G9: run lock heartbeats, reclaims a past-TTL lock, and a waiter gives up after its limit', async t => {
  const lock = join(tmp(t, 'run-lock'), 'post-land-orchestrator.lock')
  const peer = livePeer()
  const holder = JSON.stringify({ pid: peer.pid, nonce: 'n', ...bootIdentity(peer.pid) })
  writeFileSync(lock, holder)
  // A live, fresh holder: the waiter gives up loudly instead of wedging.
  await assert.rejects(acquireRunLock(lock, lockOpts()), /still held by a live heartbeating owner/)
  assert.equal(readFileSync(lock, 'utf8'), holder)
  // The same holder stopped heartbeating past the TTL (frozen / wedged): reclaimed.
  const old = (Date.now() - 120_000) / 1000
  utimesSync(lock, old, old)
  const lines: string[] = []
  const lease = await acquireRunLock(lock, lockOpts({ log: l => lines.push(l) }))
  assert.match(lines.join('\n'), /RUN_LOCK_RECLAIMED .* mtime_ttl age_ms=/)
  assert.equal(readFileSync(lock, 'utf8'), lease.token)
  const before = statSync(lock).mtimeMs
  await new Promise(r => setTimeout(r, 120))
  assert.ok(statSync(lock).mtimeMs > before, 'the holder refreshes the mtime')
  lease.release()
  assert.equal(existsSync(lock), false)
  // A stop signal ends the wait.
  writeFileSync(lock, holder)
  await assert.rejects(acquireRunLock(lock, lockOpts({ aborted: () => true })), /SIGTERM/)
})

test('G9: a heartbeat that finds the run lock reclaimed raises the lease lost signal once and stops', async t => {
  const lock = join(tmp(t, 'run-lock-lost'), 'post-land-orchestrator.lock')
  const lines: string[] = []
  const lease = await acquireRunLock(lock, lockOpts({ log: l => lines.push(l) }))
  assert.equal(lease.lost.aborted, false)
  const lost = new Promise<void>(r =>
    lease.lost.addEventListener('abort', () => r(), { once: true }),
  )
  // Another run reclaimed it past the stale window (e.g. this host was suspended longer than staleMs).
  const other = JSON.stringify({ pid: process.pid, nonce: 'other-run' })
  writeFileSync(lock, other)
  await lost
  assert.match(String((lease.lost.reason as Error).message), /reclaimed by another run/)
  await new Promise(r => setTimeout(r, 80)) // several heartbeat periods: no second RUN_LOCK_LOST
  assert.equal(lines.filter(l => l.startsWith('RUN_LOCK_LOST')).length, 1, lines.join('\n'))
  lease.release()
  assert.equal(readFileSync(lock, 'utf8'), other, "release never removes the other run's lock")
})

test(
  'G9: post-land-orchestrator reclaims a pre-reboot / past-TTL run lock end to end',
  onLinux,
  async t => {
    const root = tmp(t, 'orchestrator')
    const repo = join(root, 'repo')
    const state = join(root, 'state')
    mkdirSync(repo)
    mkdirSync(state)
    const env = { ...process.env, ...IDENTITY, KOVO_STATE_DIR: state }
    execFileSync('git', ['init', '-q', '-b', 'main'], { cwd: repo, env })
    execFileSync('git', ['commit', '-q', '--allow-empty', '-m', 'base'], { cwd: repo, env })
    writeFileSync(
      join(state, 'post-land-triggers.json'),
      JSON.stringify({ schema: 'kovo.post-land-triggers/v2', triggers: [] }),
    )
    const lock = join(state, 'post-land-orchestrator.lock')
    const peer = livePeer()
    // The real CLI main, in-process, with KOVO_STATE_DIR passed through its injected env.
    const run = async () => {
      const io = capture()
      const argv = [
        '--state-dir',
        state,
        '--repo-dir',
        repo,
        '--json',
        '--pino-url',
        'http://127.0.0.1:9',
      ]
      const status = await postLandOrchestratorMain(argv, { env, ...io })
      return { status, stdout: io.out, stderr: io.err }
    }
    // The lock names a PID that is live now but was recorded on the previous boot.
    writeFileSync(
      lock,
      JSON.stringify({
        pid: peer.pid,
        nonce: 'n',
        ...bootIdentity(peer.pid),
        bootId: 'old-boot',
      }),
    )
    const a = await run()
    assert.equal(a.status, 0, a.stderr)
    assert.match(a.stderr, /RUN_LOCK_RECLAIMED .* dead_owner pid=/)
    assert.equal(JSON.parse(a.stdout).action, 'run')
    assert.equal(existsSync(lock), false, 'released after the run')
    // A live owner that stopped heartbeating 11 minutes ago (past the 10-minute TTL).
    writeFileSync(lock, JSON.stringify({ pid: peer.pid, nonce: 'n', ...bootIdentity(peer.pid) }))
    const old = (Date.now() - 11 * 60_000) / 1000
    utimesSync(lock, old, old)
    const b = await run()
    assert.equal(b.status, 0, b.stderr)
    assert.match(b.stderr, /RUN_LOCK_RECLAIMED .* mtime_ttl/)
    assert.equal(existsSync(lock), false)
  },
)

// ── G11: atomic, validated Proof-GT distill writes ────────────────────────────────────────────────────────────

test('G11: a torn / zero-byte registry file is re-distilled and published by temp + rename', t => {
  const src = join(ROOT, 'tests', 'parity', 'tp-scenarios')
  const name = readdirSync(src).find(f => f.endsWith('.json'))
  assert.ok(name)
  const stem = name.slice(0, -'.json'.length)
  const bytes = readFileSync(join(src, name))
  const decoded = decodeTpScenarioBytes(stem, bytes)
  assert.ok(decoded.ok)
  const entry = { stem, scenario: decoded.scenario }
  const registry = tmp(t, 'distill')
  const path = join(registry, name)

  writeFileSync(path, '') // power cut right after create
  assert.equal(publishScenario(registry, entry, false), 'distillable', 'never counted present')
  const tornIno = statSync(path).ino
  assert.equal(publishScenario(registry, entry, true), 'written')
  assert.deepEqual(readFileSync(path), bytes)
  assert.notEqual(statSync(path).ino, tornIno, 'replaced by rename, never rewritten in place')
  assert.deepEqual(readdirSync(registry), [name], 'no temp file left behind')
  assert.equal(publishScenario(registry, entry, true), 'already_present')

  writeFileSync(path, bytes.subarray(0, Math.floor(bytes.length / 2))) // torn mid-write
  assert.equal(publishScenario(registry, entry, true), 'written')
  assert.ok(decodeTpScenarioBytes(stem, readFileSync(path)).ok)
})

// ── PID-liveness S5: dispatch steer + parked re-dispatch judge the boot-safe owner ─────────────────────────────

test(
  'S5: a steer target whose dispatcher PID was recorded on another boot is exited',
  onLinux,
  t => {
    const env = { ...process.env, KOVO_STATE_DIR: tmp(t, 's5-steer') }
    const logDir = join(env.KOVO_STATE_DIR, 'logs')
    mkdirSync(logDir)
    publishDispatchedStream(
      { stream: 's1', backend: 'codex', jobLogDir: logDir, worktreeDir: null },
      env,
    )
    const read = readDispatchedRecord('s1', env)
    assert.equal(read.kind, 'ok')
    if (read.kind !== 'ok') return
    assert.deepEqual(read.record.owner, bootIdentity(process.pid), 'the writer stamps its owner')
    const ports = { env, isAlive: ownerAlive, spawnSync }
    assert.equal(resolveSteerTarget('s1', ports).kind, 'starting', 'a live dispatcher')
    const file = activeRecordPath('s1', env)
    const rec = JSON.parse(readFileSync(file, 'utf8'))
    writeFileSync(file, JSON.stringify({ ...rec, owner: { ...rec.owner, bootId: 'old-boot' } }))
    assert.equal(
      resolveSteerTarget('s1', ports).kind,
      'exited',
      'the live PID is a pre-reboot owner',
    )
    writeFileSync(file, JSON.stringify({ ...rec, owner: undefined }))
    assert.equal(
      resolveSteerTarget('s1', ports).kind,
      'starting',
      'a pre-boot-id record: PID probe',
    )
  },
)

test(
  'S5: a parked re-dispatch entry whose live PID was reused is pruned, a live owner holds',
  onLinux,
  t => {
    const stateDir = tmp(t, 's5-parked')
    const peer = livePeer().pid
    registerParkedRedispatch(stateDir, { pid: peer, streams: ['s1'], waitsOn: [], parkedAt: 1 })
    const file = join(stateDir, '.queue-parked', `${peer}.json`)
    const entry = JSON.parse(readFileSync(file, 'utf8'))
    assert.deepEqual(entry.owner, bootIdentity(peer), 'registration stamps the owner')
    const undecodable: string[] = []
    const deps = {
      selfPid: process.pid,
      isPidAlive: ownerAlive,
      onUndecodable: (f: string, why: string) => undecodable.push(`${f}: ${why}`),
    }
    assert.equal(parkedRedispatchPid(stateDir, 's1', deps), peer, 'a live parked dispatcher holds')
    writeFileSync(file, JSON.stringify({ ...entry, owner: { ...entry.owner, pidStart: '1' } }))
    assert.equal(parkedRedispatchPid(stateDir, 's1', deps), null, 'a reused PID holds nothing')
    assert.ok(!existsSync(file), 'and its entry is pruned')
    assert.deepEqual(undecodable, [])
  },
)

// ── G9 S2: owner records + tags (cache / review / fuzzer locks) ──────────────────────────────────────────────────

test(
  'G9 S2: owner records and tmp-name tags judge live, dead, recycled and torn owners',
  onLinux,
  () => {
    const me = currentOwner()
    const rec = parseOwnerRecord(JSON.stringify({ pid: process.pid, owner: me, nonce: 'n' }))
    assert.deepEqual(rec, { pid: process.pid, owner: me })
    // Legacy pre-owner texts still name their PID (PID probe only, module header), never "no owner".
    assert.deepEqual(parseOwnerRecord('4242:nonce'), { pid: 4242, owner: null })
    assert.deepEqual(parseOwnerRecord(String(process.pid)), { pid: process.pid, owner: null })
    assert.deepEqual(parseOwnerRecord(`hostA:${process.pid}`), {
      pid: process.pid,
      owner: { host: 'hostA', bootId: null, pidStart: null },
    })
    const legacy = parseOwnerRecord(`${process.pid}:1700000000000`)
    assert.ok(
      legacy !== null && ownerAlive(legacy.pid, legacy.owner),
      'a live legacy holder stays alive',
    )
    assert.equal(parseOwnerRecord('garbage'), null)
    assert.equal(parseOwnerRecord(JSON.stringify({ pid: 0, owner: me })), null)
    assert.equal(ownerTagDead(ownerTag()), false)
    assert.equal(ownerTagDead(`${process.pid}-1`), true, 'same PID, another start time: recycled')
    assert.equal(ownerTagDead(`${deadPid()}-x`), true)
    assert.equal(ownerTagDead(String(process.pid)), false, 'a live legacy bare-pid writer is kept')
    assert.equal(ownerTagDead(String(deadPid())), true, 'a dead legacy bare-pid writer is pruned')
    assert.equal(ownerTagDead('garbage'), false, 'a tag naming no PID proves nothing: kept')
    assert.equal(ownerTagDead('0'), false)
  },
)

test(
  'G9 S2: a live legacy (older checkout) bundle creator keeps its pid:nonce lock and bare-pid tmp',
  onLinux,
  async t => {
    const cacheDir = tmp(t, 'bundle-legacy')
    const sha = 'b'.repeat(40)
    const exec: BundleExec = async (_cmd, args) => {
      const at = args.indexOf('create')
      if (at >= 0) writeFileSync(args[at + 2]!, `# v2 git bundle\n${sha} ${args.at(-1)}\n\nPACK`)
      return { code: 0, stdout: '', stderr: '' }
    }
    // A live older-version creator of another key mid-bundle: its tmp must survive this create's prune.
    const liveTmp = join(cacheDir, `${'c'.repeat(40)}.bundle.tmp.${livePeer().pid}`)
    const deadTmp = join(cacheDir, `${'d'.repeat(40)}.bundle.tmp.${deadPid()}`)
    for (const f of [liveTmp, deadTmp]) writeFileSync(f, '')
    const r = await ensureCachedGitBundle('/repo', sha, { cacheDir, exec, keep: 4 })
    assert.equal(r.kind === 'ok' && r.created, true, JSON.stringify(r))
    assert.ok(existsSync(liveTmp), "a live legacy creator's bare-pid tmp is kept")
    assert.ok(!existsSync(deadTmp), "a dead legacy creator's tmp is pruned")

    // A live legacy holder's `pid:nonce` lock is single flight: never reclaimed while its pid lives.
    const sha2 = 'e'.repeat(40)
    const lock = join(cacheDir, `${sha2}.lock`)
    writeFileSync(lock, `${livePeer().pid}:abcdef012345`)
    let settled = false
    const pending = ensureCachedGitBundle('/repo', sha2, { cacheDir, exec, keep: 4 }).then(v => {
      settled = true
      return v
    })
    await new Promise(r => setTimeout(r, 150))
    assert.equal(settled, false, 'the waiter must not reclaim a live legacy lock')
    assert.equal(readFileSync(lock, 'utf8'), `${livePeer().pid}:abcdef012345`)
    rmSync(lock)
    const r2 = await pending
    assert.equal(r2.kind === 'ok' && r2.created, true, JSON.stringify(r2))

    // A dead legacy holder's lock is reclaimed.
    const sha3 = 'f'.repeat(40)
    writeFileSync(join(cacheDir, `${sha3}.lock`), `${deadPid()}:abcdef012345`)
    const r3 = await ensureCachedGitBundle('/repo', sha3, { cacheDir, exec, keep: 4 })
    assert.equal(r3.kind === 'ok' && r3.created, true, JSON.stringify(r3))
  },
)

test(
  "G9 S2: a recycled-PID bundle lock is reclaimed and dead creators' tmp files pruned",
  onLinux,
  async t => {
    const cacheDir = tmp(t, 'bundle')
    const sha = 'a'.repeat(40)
    // The git boundary: `bundle create -q <tmp> <ref>` writes a minimal header naming <ref> at sha.
    const exec: BundleExec = async (_cmd, args) => {
      const at = args.indexOf('create')
      if (at >= 0) writeFileSync(args[at + 2]!, `# v2 git bundle\n${sha} ${args.at(-1)}\n\nPACK`)
      return { code: 0, stdout: '', stderr: '' }
    }
    const recycled = { ...currentOwner(), pidStart: '1' }
    writeFileSync(
      join(cacheDir, `${sha}.lock`),
      JSON.stringify({ pid: process.pid, owner: recycled }),
    )
    const orphan = join(cacheDir, `old.bundle.tmp.${process.pid}-1`)
    const dead = join(cacheDir, `older.bundle.tmp.${deadPid()}-x`)
    const live = join(cacheDir, `mine.bundle.tmp.${ownerTag()}`)
    for (const f of [orphan, dead, live]) writeFileSync(f, '')
    const r = await ensureCachedGitBundle('/repo', sha, { cacheDir, exec, keep: 4 })
    assert.equal(r.kind === 'ok' && r.created, true, JSON.stringify(r))
    assert.ok(!existsSync(join(cacheDir, `${sha}.lock`)), 'the lock is released after the create')
    assert.ok(
      !existsSync(orphan) && !existsSync(dead),
      'dead / recycled creators leave no tmp behind',
    )
    assert.ok(existsSync(live), "a live creator's tmp is kept")
  },
)
