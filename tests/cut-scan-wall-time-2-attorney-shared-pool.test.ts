/**
 * Rung 1 (<5s, no Docker, no LLM): the post-loop reviewers' shell on the shared read-only container pool.
 *   (a) no review opens a container of its own or mounts a writable scratch;
 *   (b) `kovo-graph` is answered in the host process, plain or inside shell syntax, and no other builtin is served;
 *   (c) nothing one lead leaves behind reaches the next lead on the same warm container;
 *   (d) the reviews in flight follow the cases and the budget, never the run's worker width;
 *   (e) the end events of a live-bound pass carry its pool stats.
 * The pool, the plane, the graph build and the worker's shell runner are real; a container is a host `bash` with its own
 * `/tmp` and `/proc` (`helpers/host-bash-session.ts`).
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { type HostRuntime, liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { RELAY_DIRNAME } from '../src/server/engine/coding-swarm/builtin-sandbox-relay.ts'
import {
  createWorkerShellPool,
  type WorkerShellPool,
} from '../src/server/engine/worker-shell-pool.ts'
import {
  createAttorneyShell,
  createPinnedCodeGraph,
} from '../src/server/orchestration/judged-attorney-shell.ts'
import {
  attorneyLanesOf,
  bindLiveAttorney,
  TIER2_JUDGED_EVENT,
} from '../src/server/orchestration/run-session-judged.ts'
import type { WipeFailure } from '../src/server/orchestration/judged-attorney-sandbox.ts'
import type { WorkerSessionOptions } from '../src/server/runtime/sandbox/worker-backend.ts'
import { ACQUITS, closeScan } from './helpers/close-scan.ts'
import { hostBashSession, type HostBashSession } from './helpers/host-bash-session.ts'
import { board, close, modelServer, type Scan, scripted, SHELL } from './helpers/post-loop-close.ts'
import { STORE_SCRATCH_ROOT } from './helpers/store-scratch-root.ts'
import { stubWorkerBackend } from './helpers/worker-backend-stub.ts'

const SOURCES = {
  'repo.ts': 'export function loadRecord(id: string) {\n  return { id }\n}\n',
  'service.ts':
    "import { loadRecord } from './repo.ts'\nexport function readRecord(id: string) {\n  return loadRecord(id)\n}\n",
  // Past the inline reply ceiling (16 KiB), and past one transfer chunk.
  'hits.ts': Array.from({ length: 200 }, (_, i) => `export function hit${i}() {}\n`).join(''),
  'long.txt': Array.from({ length: 9_000 }, (_, i) => `line ${i + 1}\n`).join(''),
}

interface Lab {
  readonly shell: ReturnType<typeof createAttorneyShell>
  readonly pool: WorkerShellPool
  readonly opened: HostBashSession[]
  readonly mounts: WorkerSessionOptions[]
  readonly counts: Map<string, number>
  readonly wipeFailures: readonly WipeFailure[]
}

async function lab(
  t: TestContext,
  capacity: number,
  runtime: HostRuntime = liveHostRuntime,
): Promise<Lab> {
  const repo = mkdtempSync(join(STORE_SCRATCH_ROOT, 'kovo-attorney-pool-'))
  for (const [file, text] of Object.entries(SOURCES)) writeFileSync(join(repo, file), text)
  const opened: HostBashSession[] = []
  const mounts: WorkerSessionOptions[] = []
  const counts = new Map<string, number>()
  const bump = (name: string, delta = 1): void =>
    void counts.set(name, (counts.get(name) ?? 0) + delta)
  const pool = createWorkerShellPool({
    backend: stubWorkerBackend({
      openSession: async (_id, _signal, options) => {
        assert.ok(options)
        mounts.push(options)
        const container = hostBashSession(t, options)
        opened.push(container)
        return container.session
      },
    }),
    assignmentId: 'w-attorney',
    runId: 'run-attorney',
    reposDir: repo,
    capacity,
    onCloseFailed: err => assert.fail(String(err)),
  })
  const graph = createPinnedCodeGraph(repo, liveHostRuntime, bump)
  const { signal } = new AbortController()
  const wipeFailures: WipeFailure[] = []
  const shell = createAttorneyShell({
    ...{ pool, runtime, signal, bump, seedGraph: graph.seed },
    onWipeFailed: failure => void wipeFailures.push(failure),
  })
  t.after(async () => {
    await graph.drain()
    await shell.close()
    rmSync(repo, { recursive: true, force: true })
  })
  return { shell, pool, opened, mounts, counts, wipeFailures }
}

const { signal } = new AbortController()

test('(a) concurrent leads share pooled containers: none is dedicated, none mounts a scratch', async t => {
  const { shell, pool, opened, mounts } = await lab(t, 2)
  const leads = await Promise.all(Array.from({ length: 5 }, () => shell.open([])))
  assert.equal(pool.stats().created, 0, 'an open review holds no container')
  const outputs = await Promise.all(leads.map(bash => bash('cat /repos/repo.ts', signal)))
  for (const output of outputs) assert.equal(output, SOURCES['repo.ts'])
  const stats = pool.stats()
  assert.equal(stats.dedicated, 0)
  assert.equal(stats.created, 2, 'five leads ran on the two warm containers')
  assert.equal(stats.idle, 2)
  for (const m of mounts) assert.equal(m.scratchDir, undefined)
  assert.equal(new Set(mounts.map(m => m.sharedDir)).size, 1, 'one plane per pass')
  await shell.close()
  assert.ok(opened.every(c => c.closed()))
  assert.ok(!existsSync(mounts[0]!.sharedDir!), 'the plane is removed at close')
})

test('(b) a plain host builtin opens no container', async t => {
  const { shell, pool } = await lab(t, 1)
  const bash = await shell.open([])
  assert.match(await bash('kovo-graph overview', signal), /3 files/)
  assert.match(await bash('kovo-graph symbols loadRecord', signal), /repo\.ts:1/)
  assert.match(await bash('cd /repos && kovo-graph callers loadRecord', signal), /readRecord/)
  assert.match(await bash('kovo-graph callees readRecord', signal), /loadRecord/)
  assert.match(await bash('kovo-graph --db /tmp/x.sqlite overview', signal), /--db is not served/)
  assert.match(await bash('kovo-board list', signal), /^kovo-board: not served in this review/)
  assert.match(await bash("kovo-run <<'EOF'\n1\nEOF", signal), /^kovo-run: not served/)
  assert.equal(pool.stats().created, 0)
})

test('(b) inside shell syntax the same answers arrive, with no writable mount', async t => {
  const { shell, opened, mounts } = await lab(t, 1)
  const bash = await shell.open([])
  const direct = await bash('kovo-graph callers loadRecord', signal)
  assert.equal(await bash('kovo-graph callers loadRecord | cat', signal), `${direct}\n`)
  assert.match(
    await bash("cd /repos && grep -rn 'return loadRecord' . | kovo-graph symbols -", signal),
    /readRecord/,
  )
  const loop = 'for s in loadRecord readRecord; do kovo-graph symbols "$s"; done; echo "exit=$?"'
  assert.match(await bash(loop, signal), /repo\.ts:1[^]*service\.ts:2[^]*exit=0/)
  // A query built from an earlier answer, and one run by another program.
  const nested =
    'kovo-graph symbols "$(kovo-graph callers loadRecord | grep -o readRecord | head -1)" | cat'
  assert.match(await bash(nested, signal), /service\.ts:2/)
  assert.match(await bash('echo loadRecord | xargs kovo-graph symbols', signal), /repo\.ts:1/)
  assert.match(await bash('kovo-graph build /repos; echo "exit=$?"', signal), /host-run[^]*exit=2/)
  for (const name of ['kovo-run', 'kovo-board'])
    assert.match(
      await bash(`${name} list; echo "exit=$?"`, signal),
      new RegExp(`${name}: not served in this review[^]*exit=2`),
    )
  assert.ok(opened.flatMap(c => c.commands).every(c => !c.includes('/kovo-scratch')))
  assert.deepEqual(readdirSync(join(mounts[0]!.sharedDir!, RELAY_DIRNAME, 'bin')).sort(), [
    ...['kovo-board', 'kovo-graph', 'kovo-run'],
  ])
})

test('(b) a command whose query differs on every run is answered in its one execution', async t => {
  // Every clock read is 20 s later: a command that had to run again until its queries repeat would end timed out.
  let now = 0
  const runtime = { ...liveHostRuntime, wallNow: () => (now += 20_000) }
  const { shell, opened } = await lab(t, 1, runtime)
  const bash = await shell.open([])
  // Multi-threaded `rg` lists files in no stable order; `sort -R` plays that order for 200 hits.
  const hits = "cd /repos && grep -rn 'function hit' . | sort -R | kovo-graph symbols -"
  const answer = await bash(`${hits}; echo "exit=$?"`, signal)
  assert.match(answer, /hits\.ts:\d+[^]*exit=0/)
  assert.doesNotMatch(answer, /timed out/)
  assert.match(
    await bash('kovo-graph symbols "s$RANDOM$RANDOM" | cat', signal),
    /no symbols matching s/,
  )
  const runs = (text: string) => opened[0]!.commands.filter(c => c.includes(text)).length
  assert.deepEqual([runs('sort -R'), runs('$RANDOM')], [1, 1])
})

test('(c) what lead A leaves in a warm container is gone when lead B runs in it', async t => {
  const { shell, pool, opened } = await lab(t, 1)
  const [a, b] = [await shell.open([]), await shell.open([])]
  const marks =
    'echo A > /tmp/mark; mkdir -p /tmp/.d/e; echo A > /dev/shm/mark; echo A > /kovo-ipc/mark'
  assert.equal(await a(`${marks}; cat /tmp/mark`, signal), 'A\n')
  const look = 'find /tmp/ /dev/shm/ /kovo-ipc/ -name mark -o -name .d; echo done'
  assert.equal(await b(look, signal), 'done\n')
  assert.equal(pool.stats().created, 1, 'the container was reused')
  assert.deepEqual(readdirSync(opened[0]!.dirOf('/tmp')), [])
})

test('(c) a spilled output stays readable to its own lead alone', async t => {
  const { shell, pool, opened } = await lab(t, 1)
  const [a, b] = [await shell.open([]), await shell.open([])]
  const spilled = await a('cat /repos/long.txt', signal)
  assert.match(spilled, /^line 1\n/)
  assert.match(spilled, /full output: \/tmp\/output-1\.txt/)
  assert.equal(await b('cat /tmp/output-1.txt 2>/dev/null; echo "exit=$?"', signal), 'exit=1\n')
  assert.equal(await a("sed -n '4500,4501p' /tmp/output-1.txt", signal), 'line 4500\nline 4501\n')
  assert.match(
    await a('wc -c < /tmp/output-1.txt', signal),
    new RegExp(`${SOURCES['long.txt'].length}`),
  )
  assert.deepEqual(readdirSync(opened[0]!.dirOf('/tmp')), [])
  const { dedicated, created } = pool.stats()
  assert.deepEqual({ dedicated, created }, { dedicated: 0, created: 1 })
})

for (const { name, spoil, failure } of [
  {
    name: 'a process that outlived its command',
    spoil: (c: HostBashSession): void => {
      mkdirSync(join(c.dirOf('/proc'), '4242'))
      writeFileSync(
        join(c.dirOf('/proc'), '4242', 'status'),
        'Name:\tsleep\nState:\tS (sleeping)\n',
      )
    },
    failure: {
      kind: 'refused',
      exitCode: 1,
      stderr: 'process 4242 is still running (state S)\n',
    },
  },
  {
    name: 'a wipe that cannot run',
    spoil: (c: HostBashSession): void => {
      const run = c.session.shellExec.bind(c.session)
      c.session.shellExec = (req, s) =>
        req.command.includes('-delete') ? Promise.reject(new Error('gone')) : run(req, s)
    },
    failure: { kind: 'not_run', errorName: 'Error', message: 'gone' },
  },
])
  test(`(c) ${name} breaks the lease: the next lead gets a fresh container`, async t => {
    const { shell, pool, opened, counts, wipeFailures } = await lab(t, 1)
    const [a, b] = [await shell.open([]), await shell.open([])]
    assert.equal(await a('echo one', signal), 'one\n')
    spoil(opened[0]!)
    assert.equal(await a('echo two', signal), 'two\n', 'the finished command keeps its result')
    assert.ok(opened[0]!.closed())
    assert.equal(counts.get('attorney_shell.wipe_failed'), 1)
    assert.deepEqual(wipeFailures, [failure])
    assert.equal(await b('echo three', signal), 'three\n')
    assert.equal(pool.stats().created, 2)
    assert.ok(!opened[1]!.closed())
  })

test('(c) a container that dies under a command is replaced once', async t => {
  const { shell, opened, counts } = await lab(t, 1)
  const bash = await shell.open([])
  await bash('true', signal)
  opened[0]!.session.shellExec = () => Promise.reject(new Error('container died'))
  assert.equal(await bash('echo again', signal), 'again\n')
  assert.ok(opened[0]!.closed())
  assert.equal(counts.get('attorney_shell.replaced'), 1)
})

test('(d) every case is argued at once past the run worker width, and a spent budget opens one lane', async t => {
  const s = await closeScan(t)
  const { workerConcurrency } = s.storage.run(s.runId)
  const cases = workerConcurrency * 2 + 1
  // Distinct operations: two cases of one operation are argued one after the other.
  for (let i = 1; i <= cases; i += 1)
    board(s, i, `/api/orgs/org-a/${'item'.padEnd(4 + i, 's')}`, 'No role check.')
  let open = 0
  const all = Promise.withResolvers<void>()
  await close(
    s,
    scripted(async (_brief, wall) => {
      if ((open += 1) === cases) all.resolve()
      // Only the last case to open lets any of them answer; a capped pass would end at the wall instead.
      const walled = new Promise<void>(resolve =>
        wall.addEventListener('abort', () => resolve(), { once: true }),
      )
      await Promise.race([all.promise, walled])
      return ACQUITS
    }),
    { wallMs: 3_000 },
  )
  assert.equal(open, cases)
  const detailOf = (kind: string) =>
    s.storage.eventsAfter(s.runId, 0).find(e => e.kind === kind)?.detail
  assert.equal((detailOf(TIER2_JUDGED_EVENT.started) as { lanes: number }).lanes, cases)
  assert.equal(
    (detailOf(TIER2_JUDGED_EVENT.settled) as { peakSandboxes: number }).peakSandboxes,
    cases,
  )
  assert.equal(attorneyLanesOf({ caseCount: 5_000, remainingUsd: 0.01 }), 5_000, 'no fixed ceiling')
  assert.equal(attorneyLanesOf({ caseCount: 5_000, remainingUsd: 0 }), 1)
})

type Replies = Parameters<typeof modelServer>[1]

/** Closes a one-case run behind the production binder; `afterTeardown` runs once its own `close` is done. */
async function closeLive(
  t: TestContext,
  replies: Replies,
  wallMs: number,
  afterTeardown: () => void,
) {
  const s = await closeScan(t)
  const { profile } = await modelServer(t, replies)
  const opened: HostBashSession[] = []
  const backend = stubWorkerBackend({
    openSession: async (_id, _signal, options) => {
      assert.ok(options)
      const container = hostBashSession(t, options)
      opened.push(container)
      return container.session
    },
  })
  board(s, 1, '/api/orgs/org-a/items', 'No role check.')
  await close(
    s,
    input => {
      const graph = Object.create(input.session.graph, {
        backend: { value: backend },
        profiles: { value: [profile] },
      })
      const session = Object.create(input.session, { graph: { value: graph } })
      const binding = bindLiveAttorney({ ...input, session, config: { kind: 'run_pool' } })
      assert.ok(binding.kind === 'bound', JSON.stringify(binding))
      const teardown = binding.close
      // The same object: the pass finds the stats by the binding `bindLiveAttorney` returned.
      return Object.assign(binding, { close: () => teardown().then(afterTeardown) })
    },
    { wallMs },
  )
  const ends = s.storage
    .eventsAfter(s.runId, 0)
    .filter(e => e.kind === TIER2_JUDGED_EVENT.settled || e.kind === TIER2_JUDGED_EVENT.failed)
    .map(({ kind, detail }) => {
      const { errorName, poolStats } = detail as { errorName?: string; poolStats?: unknown }
      return { kind, errorName, poolStats }
    })
  return { opened, ends }
}

test('(e) `settled` of a live-bound pass carries its pool stats', async t => {
  assert.ok(ACQUITS.kind === 'submitted')
  const submit = { name: 'submit_verdict', arguments: ACQUITS.args as Record<string, unknown> }
  const replies = [
    { text: '', calls: [SHELL] },
    { text: '', calls: [submit] },
  ]
  const { opened, ends } = await closeLive(t, replies, 60_000, () => undefined)
  assert.equal(opened.length, 1)
  const poolStats = { created: 1, dedicated: 0, waiting: 0 }
  assert.deepEqual(ends, [{ kind: TIER2_JUDGED_EVENT.settled, errorName: undefined, poolStats }])
})

test('(e) every `failed` of a bound pass carries them: the wall, then a teardown fault', async t => {
  // The model reads on and never submits, so the pass ends at its wall.
  const { opened, ends } = await closeLive(t, [{ text: '', calls: [SHELL] }], 1_500, () => {
    throw new RangeError('teardown')
  })
  assert.ok(opened.length >= 1)
  const { failed: kind } = TIER2_JUDGED_EVENT
  const poolStats = { created: opened.length, dedicated: 0, waiting: 0 }
  assert.deepEqual(ends, [
    { kind, errorName: 'Tier2JudgedWallBudgetExhausted', poolStats },
    { kind, errorName: 'RangeError', poolStats },
  ])
})
