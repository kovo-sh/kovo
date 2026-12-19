// OPTIMISTIC-GIT-CONCURRENCY (decision a): DAG leases are soft hints.
// (1) Two jobs declaring overlapping src/ or tests/ leases never serialize and never park in QUEUE_WAIT.
// (2) An `"exclusive": true` job serializes (an implicit leaseWait edge + a per-node .queue-claims claim) and releases
//     its claim the instant the node terminates, while the dispatcher is still running.
// (3) A green branch that edited an extra non-kernel helper lands (SOFT_LEASE_WIDENED, the merge-train ticket's lease
//     widens); a src/server/kernel/** edit without allowKernel still fails closed (KERNEL_BOUNDARY_VIOLATION).

import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import {
  nodeExclusiveWaiter,
  waitForQueuePreconditions,
  withNodeExclusiveGate,
} from '../scripts/lib/kovo-dispatch-lease-queue.mts'
import { dagRunsDir } from '../scripts/lib/kovo-dispatch-dag-inbox.mts'

type Rec = Record<string, any> // eslint-disable-line @typescript-eslint/no-explicit-any
const REPO_ROOT = join(import.meta.dirname, '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
const lib = (rel: string) => pathToFileURL(join(REPO_ROOT, 'scripts', rel)).href
const kd = (await import(lib('kovo-dispatch.mjs'))) as Rec
const dag = (await import(lib('lib/kovo-dispatch-dag.mjs'))) as Rec

const tmp = mkdtempSync(join(tmpdir(), 'kovo-optimistic-concurrency-'))
after(() => rmSync(tmp, { recursive: true, force: true }))
let seq = 0
const sleep = (ms: number) => new Promise(r => setTimeout(r, ms))

/** A temp git repo with a kernel manifest, a worker brief and a `--dag` manifest of `nodes`. */
function fixture(nodes: Rec[]) {
  const dir = join(tmp, `r${seq++}`)
  mkdirSync(join(dir, 'scripts'), { recursive: true })
  const git = (...a: string[]) =>
    execFileSync('git', ['-C', dir, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a])
  git('init', '-q', '-b', 'main')
  const manifest = { version: 1, files: ['src/server/kernel/oracles/k.ts'] }
  writeFileSync(join(dir, 'scripts', 'kernel-manifest.json'), JSON.stringify(manifest))
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  for (const n of nodes) git('branch', `agents/${n.stream}`)
  const brief = join(dir, 'brief.md')
  writeFileSync(brief, 'Wire the option through the parser and cover it with a test.\n')
  const manifestPath = join(dir, 'dag.json')
  writeFileSync(manifestPath, JSON.stringify(nodes.map(n => ({ promptFile: brief, ...n }))))
  const state = join(dir, '.state')
  return { dir, dag: manifestPath, state, env: { KOVO_STATE_DIR: state } }
}

/**
 * In-process `kovo-dispatch --dag` with stub workers that go green with a pending merge. `touched[stream]` is the
 * branch's own diff; `onWorker(stream)` runs while that node's worker is "running".
 */
async function runDagDispatch(
  nodes: Rec[],
  touched: Record<string, string[]>,
  onWorker: (stream: string, f: ReturnType<typeof fixture>) => Promise<void> | void = () => {},
) {
  const f = fixture(nodes)
  const tickets: Rec[] = []
  const mergeTrain = {
    async enqueue(branch: string, ticket: Rec) {
      tickets.push({ branch, ...ticket })
      return { exit: 0, status: 'LANDED', line: `merge-train: LANDED ${branch}` }
    },
    resume: () => null,
  }
  const runBatch = async (opts: { onJobDone: string; jobs: Array<{ name: string }> }) => {
    const ctx = JSON.parse(readFileSync(/--ctx '([^']+)'/.exec(opts.onJobDone)![1]!, 'utf8'))
    for (const { name } of opts.jobs) {
      await onWorker(name, f)
      const done = {
        schema: 'kovo.job-done/v1',
        stream: name,
        node: 'local',
        exit: 0,
        detail: null,
      }
      const rest = { out: null, merge: null, worktree: null, handoffPath: null, mergePending: true }
      writeFileSync(join(ctx.resultsDir, `${name}.json`), JSON.stringify({ ...done, ...rest }))
    }
    return {
      jobs: opts.jobs.map(j => ({ name: j.name, exit: 0, logPath: join(f.dir, 'job.log') })),
    }
  }
  let err = ''
  const env = { ...process.env, KOVO_POOL_OFF: '1', CI: '', KOVO_STATE_DIR: f.state }
  const code = await kd.runKovoDispatch(['--dag', f.dag], {
    env: { ...env, KOVO_GATE_STATE_DIR: f.state },
    cwd: f.dir,
    runBatch,
    mergeTrain,
    leaseTouchedFiles: (q: Rec) => touched[String(q.branch).replace('agents/', '')] ?? [],
    stdout: { write: () => true },
    stderr: { write: (c: string) => ((err += c), true) },
  })
  return { code, err, tickets, f }
}

const claimFiles = (stateDir: string) => {
  const dir = join(stateDir, '.queue-claims')
  return existsSync(dir) ? readdirSync(dir).filter(n => n.endsWith('.json')) : []
}

describe('(1) overlapping src/ and tests/ leases never serialize by default', () => {
  const jobs = [
    { stream: 'a', lease: ['src/server/verify/**', 'tests/verify-*.test.ts'] },
    { stream: 'b', lease: ['src/server/verify/replay.ts', 'tests/verify-replay.test.ts'] },
  ]

  it('parses into one wave with no leaseWait edge and a SOFT_LEASE_OVERLAP_HINT', () => {
    const lines: string[] = []
    const nodes = dag.parseDagManifest(
      jobs.map(j => ({ ...j, promptFile: 'b.md' })),
      { baseDir: tmp, normalizeJob: (raw: Rec) => ({ mode: 'implement', model: 'opus', ...raw }) },
    )
    const ordered = dag.orderConcurrentLeases(nodes, Error, {
      repoRoot: tmp,
      say: (l: string) => lines.push(l),
    })
    assert.deepEqual(dag.dagWaves(ordered), [['a', 'b']])
    assert.equal(ordered[1].leaseWait, undefined)
    assert.match(
      lines.join('\n'),
      /SOFT_LEASE_OVERLAP_HINT jobs=a,b globs="src\/server\/verify\/\*\*"~/,
    )
  })

  it('the real CLI plans both into one wave and launches no lease mutex', () => {
    const f = fixture(jobs)
    const r = spawnSync(process.execPath, [SCRIPT, '--dag', f.dag, '--dry-run', '--json'], {
      cwd: f.dir,
      encoding: 'utf8',
      timeout: 10_000,
      env: { ...process.env, KOVO_POOL_OFF: '1', KOVO_STATE_DIR: f.state },
    })
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stderr, /SOFT_LEASE_OVERLAP_HINT jobs=a,b/)
    const rows = (JSON.parse(r.stdout) as Rec).dag as Rec[]
    assert.deepEqual(
      rows.map(e => e.leaseWait ?? []),
      [[], []],
      r.stdout,
    )
  })

  it('both nodes of a real --dag dispatch run at the same time (no QUEUE_WAIT)', async () => {
    const running = new Set<string>()
    let overlapSeen = false
    const h = await runDagDispatch(
      jobs,
      { a: ['src/server/verify/x.ts'], b: ['src/server/verify/replay.ts'] },
      async stream => {
        running.add(stream)
        for (let i = 0; i < 200 && running.size < 2; i++) await sleep(5)
        overlapSeen ||= running.size === 2
      },
    )
    assert.equal(h.code, 0, h.err)
    assert.equal(overlapSeen, true, 'both overlapping workers were in flight together')
    assert.doesNotMatch(h.err, /QUEUE_WAIT|EXCLUSIVE_LEASE_SERIALIZED/)
  })

  it('a live overlapping node of another dispatcher is only a hint, never a park', async () => {
    const f = fixture([])
    const runs = dagRunsDir(f.env)
    mkdirSync(join(runs, 'r-peer'), { recursive: true })
    const meta = {
      ...{ version: 1, runId: 'r-peer', pid: process.ppid, startTs: Date.now(), repo: f.dir },
      ...{ ownerRoom: null, baseRef: 'HEAD', waveTitle: '', appendDeadlineTs: null },
      ...{ closed: false, closedTs: null },
      nodes: [
        { id: 'p', stream: 'p', status: 'active', lease: ['tests/**'], mode: null, dependsOn: [] },
      ],
    }
    writeFileSync(join(runs, 'r-peer', 'meta.json'), JSON.stringify(meta))
    const lines: string[] = []
    const r = await waitForQueuePreconditions({
      ...{ afterBranches: [], waitLeases: true, requestedFiles: ['tests/verify-replay.test.ts'] },
      registeredAt: new Date().toISOString(),
      ...{ exclusive: false, claim: { kind: 'none' }, stateDir: runs, repoDir: f.dir },
      ...{ pollMs: 5, maxWaitSec: 0, log: (l: string) => lines.push(l), env: f.env },
    })
    assert.equal(r.ok, true, lines.join('\n'))
    assert.doesNotMatch(lines.join('\n'), /QUEUE_WAIT /)
    assert.match(lines.join('\n'), /SOFT_LEASE_OVERLAP_HINT run_id=r-peer stream=p/)
  })
})

describe('(2) "exclusive": true serializes and releases its claim on node completion', () => {
  it('chains the exclusive pair; the second node starts only after the first terminated', async () => {
    const jobs = [
      { stream: 'a', lease: ['src/server/verify/**'], exclusive: true },
      { stream: 'b', lease: ['src/server/verify/replay.ts'] },
    ]
    const order: string[] = []
    const h = await runDagDispatch(jobs, {}, async stream => {
      order.push(`start:${stream}`)
      await sleep(20)
      order.push(`end:${stream}`)
    })
    assert.equal(h.code, 0, h.err)
    assert.match(h.err, /DAG_START id=b lease_wait=a:ok/)
    assert.deepEqual(order, ['start:a', 'end:a', 'start:b', 'end:b'])
  })

  it('holds a per-node claim while running and drops it the instant the node terminates', async () => {
    const jobs = [
      { stream: 'x', lease: ['scripts/lib/x.mts'], exclusive: true },
      { stream: 'later', lease: ['docs/later.md'], dependsOn: ['x'] },
    ]
    const seen: Record<string, string[]> = {}
    const h = await runDagDispatch(jobs, {}, (stream, f) => {
      seen[stream] = claimFiles(dagRunsDir(f.env))
    })
    assert.equal(h.code, 0, h.err)
    assert.deepEqual(seen.x, [`${process.pid}.x.json`], 'the exclusive node held its claim')
    assert.deepEqual(seen.later, [], 'released at x terminal state, before the dispatcher exits')
  })

  it('the real CLI plans the exclusive pair as a lease-wait edge', () => {
    const f = fixture([
      { stream: 'a', lease: ['src/server/verify/**'], exclusive: true },
      { stream: 'b', lease: ['src/server/verify/replay.ts'] },
    ])
    const r = spawnSync(process.execPath, [SCRIPT, '--dag', f.dag, '--dry-run', '--json'], {
      cwd: f.dir,
      encoding: 'utf8',
      timeout: 10_000,
      env: { ...process.env, KOVO_POOL_OFF: '1', KOVO_STATE_DIR: f.state },
    })
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stderr, /EXCLUSIVE_LEASE_SERIALIZED first=a then=b/)
    const rows = (JSON.parse(r.stdout) as Rec).dag as Rec[]
    assert.deepEqual(
      rows.map(e => e.leaseWait ?? []),
      [[], ['a']],
      r.stdout,
    )
  })

  it('a foreign exclusive claim parks an overlapping node; a disjoint node goes at once', async () => {
    const stateDir = join(tmp, `claims${seq++}`)
    mkdirSync(join(stateDir, '.queue-claims'), { recursive: true })
    const foreign = join(stateDir, '.queue-claims', `${process.ppid}.peer.json`)
    const reservation = {
      streams: ['peer'],
      files: ['scripts/lib/*.mts'],
      exclusive: true,
      key: 'peer',
    }
    writeFileSync(foreign, JSON.stringify({ pid: process.ppid, ...reservation }))
    const lines: string[] = []
    const opts = { queuePollMs: 10, queueMaxWaitSec: 5 }
    const wait = nodeExclusiveWaiter(opts, { repoDir: tmp, stateDir, say: l => lines.push(l) })
    const signal = new AbortController().signal
    const gate = { wait, signal, abortExit: 130 }
    const disjoint = { id: 'd', lease: ['docs/d.md'], job: { stream: 'd' } }
    assert.deepEqual(await withNodeExclusiveGate(disjoint, gate, async () => ({ exit: 0 })), {
      exit: 0,
    })
    assert.equal(lines.length, 0, 'a non-colliding soft node never logs a queue line')
    let ran = false
    const overlap = { id: 'o', lease: ['scripts/lib/a.mts'], job: { stream: 'o' } }
    const pending = withNodeExclusiveGate(overlap, gate, async () => ((ran = true), { exit: 0 }))
    for (let i = 0; i < 200 && !lines.some(l => /QUEUE_WAIT /.test(l)); i++) await sleep(5)
    assert.equal(ran, false)
    assert.match(lines.join('\n'), new RegExp(`QUEUE_WAIT id=o reason="claim:${process.ppid}`))
    rmSync(foreign)
    assert.deepEqual(await pending, { exit: 0 })
    assert.equal(ran, true)
  })
})

describe('(3) landing: soft-hint widening vs the kernel boundary fence', () => {
  it('an extra non-kernel helper lands (SOFT_LEASE_WIDENED) and widens the merge-train ticket', async () => {
    const jobs = [{ stream: 'fx', lease: ['src/mine/**'] }]
    const touched = {
      fx: ['src/mine/a.ts', 'scripts/lib/new-helper.mts', 'src/server/other/caller.ts'],
    }
    const h = await runDagDispatch(jobs, touched)
    assert.equal(h.code, 0, h.err)
    assert.match(
      h.err,
      /SOFT_LEASE_WIDENED job=fx files=2 \(scripts\/lib\/new-helper\.mts,src\/server\/other\/caller\.ts\)/,
    )
    assert.doesNotMatch(h.err, /DAG_LEASE_VIOLATION/)
    assert.deepEqual(
      h.tickets.map(t => [t.branch, t.lease]),
      [['agents/fx', ['src/mine/**', 'scripts/lib/new-helper.mts', 'src/server/other/caller.ts']]],
    )
  })

  it('a src/server/kernel/** edit without allowKernel fails closed; with allowKernel it lands', async () => {
    const kernel = 'src/server/kernel/oracles/k.ts'
    const touched = { fx: ['src/mine/a.ts', kernel] }
    const refused = await runDagDispatch([{ stream: 'fx', lease: ['src/mine/**'] }], touched)
    assert.notEqual(refused.code, 0)
    assert.deepEqual(refused.tickets, [], 'never enqueued')
    assert.match(
      refused.err,
      /KERNEL_BOUNDARY_VIOLATION job=fx branch=agents\/fx reason=kernel_boundary/,
    )
    assert.match(
      refused.err,
      /DAG_LEASE_VIOLATION job=fx .*\(preserved; not landed\) reason=kernel_boundary/,
    )
    const inLease = await runDagDispatch([{ stream: 'fx', lease: ['src/**'] }], touched)
    assert.notEqual(inLease.code, 0, 'the kernel boundary binds in lease too')
    assert.match(
      inLease.err,
      /reason=kernel_boundary fence-violation \(1 file\(s\)\): src\/server\/kernel/,
    )
    const allowed = await runDagDispatch(
      [{ stream: 'fx', lease: ['src/mine/**'], allowKernel: true, kernelReview: true }],
      touched,
    )
    assert.doesNotMatch(allowed.err, /KERNEL_BOUNDARY_VIOLATION|DAG_LEASE_VIOLATION/)
    assert.match(
      allowed.err,
      /SOFT_LEASE_WIDENED job=fx files=1 \(src\/server\/kernel\/oracles\/k\.ts\)/,
    )
  })
})
