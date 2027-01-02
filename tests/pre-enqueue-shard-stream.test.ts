/**
 * A pre-enqueue test shard is ONE streamed suite runner (pre-enqueue-shard-stream.mts), end to end: the real
 * coordinator engine (`runStreamedShards` + in-place batch delivery) drives the real shard CLI, which spawns the real
 * `run-fast-tests.sh --files-stream --json` over a scratch repo's tiny suites.
 *   - per-file pull: a head file that finishes only after a file of a LATER batch ran passes (a batch barrier would
 *     hold that batch back until the head file timed out);
 *   - a delivered file without a verdict makes the shard inconclusive and hands every file back;
 *   - a failure in the middle still runs and reports every other delivered file;
 *   - a batch file that consumes the production bundle runs after it was built, and a failed build refuses the tree.
 *   - the runner's own sizing: auto runs are live under the core-based ceiling, explicit budgets stay fixed.
 * The pool's failure policy (`runUnitPool` onFailure) is pinned directly below them.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { availableParallelism, tmpdir, totalmem } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, test, type TestContext } from 'node:test'

import {
  BATCH_RECEIPTS_FLAG,
  createBatchReceipts,
  readBatchReceipt,
} from '../scripts/lib/fast-test-batch-receipts.mts'
import {
  type FailurePolicy,
  type PoolUnit,
  runUnitPool,
} from '../scripts/lib/fast-test-file-stream.mts'
import { hostTestSlotCount } from '../scripts/lib/dynamic-test-slots.mts'
import { deliverGateBatch, LOCAL_SHARD_HOST } from '../scripts/lib/gate-batch-dispatch.mts'
import { runStreamedShards } from '../scripts/lib/pre-enqueue-shard-run.mts'
import { resolveFastTestJobs } from '../scripts/lib/preflight-test-select.ts'
import { shardVerdict } from '../scripts/lib/pre-enqueue-tree-result.mts'
import { openFiles } from '../scripts/lib/tests-only-failures.mts'
import { spawnAsync } from './helpers/spawn-async.ts'

const ROOT = resolve(import.meta.dirname, '..')
const scratch = mkdtempSync(join(tmpdir(), 'pe-stream-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

const PASS = "import { test } from 'node:test'\ntest('ok', () => {})\n"
const failing = (why: string) =>
  `import { test } from 'node:test'\ntest('red', () => { throw new Error('${why}') })\n`

/** One shard over a scratch repo holding `suites`: head, then `batches` from the coordinator's queue. */
async function shard(
  t: TestContext,
  name: string,
  suites: Readonly<Record<string, string>>,
  head: readonly string[],
  batches: readonly (readonly string[])[],
  build = 'exit 1',
  receipts = false,
) {
  const repo = join(scratch, name)
  mkdirSync(join(repo, 'tests'), { recursive: true })
  for (const dir of ['scripts', 'node_modules']) symlinkSync(join(ROOT, dir), join(repo, dir))
  writeFileSync(
    join(repo, 'package.json'),
    `${JSON.stringify({ name: 'scratch', type: 'module', scripts: { build } })}\n`,
  )
  writeFileSync(
    join(repo, 'tests/QUARANTINE.json'),
    JSON.stringify({
      version: 2,
      maxQuarantinedCases: 0,
      maxKernelVerdictQuarantinedCases: 0,
      entries: [],
    }),
  )
  for (const [file, text] of Object.entries(suites)) {
    mkdirSync(dirname(join(repo, file)), { recursive: true })
    writeFileSync(join(repo, file), text)
  }
  const git = (...args: string[]) => {
    const r = spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
      cwd: repo,
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  git('add', 'tests', 'package.json')
  git('commit', '-qm', 'base')
  const sha = git('rev-parse', 'HEAD')
  const { NODE_TEST_CONTEXT: _ctx, KOVO_GATE_BATCH_SIGNAL: _signal, ...base } = process.env
  const env = {
    ...base,
    KOVO_ALLOW_LOCAL_HEAVY: '1',
    // Bytecode and guard derivations of the shards before this one, never the host's.
    KOVO_CACHE_DIR: join(scratch, 'cache'),
    KOVO_DATA_DIR: join(repo, '.data'),
    KOVO_FAST_TEST_COMPILE_CACHE: join(scratch, 'compile-cache'),
    KOVO_FAST_TEST_JOBS: '2',
    KOVO_FAST_TEST_TIMINGS: '0',
    KOVO_FLAKE_LEDGER: join(repo, '.flakes.jsonl'),
  }
  const logPath = join(scratch, `${name}.log`)
  const token = `pe-${name}-1`
  const out = await runStreamedShards({
    gate: name,
    shards: [
      {
        node: { node: 'n1', host: LOCAL_SHARD_HOST },
        leaseId: null,
        head,
        token,
        logPath,
        checks: false,
      },
    ],
    batches,
    late: null,
    primary: null,
    dir: scratch,
    signal: new AbortController().signal,
    deliver: deliverGateBatch,
    launch: s => {
      const argv = ['scripts/lib/pre-enqueue-check.mts', 'tree', '--main', sha, '--tip', sha]
      const stream = ['--test-only', '--files-stream', s.token]
      if (receipts) stream.push(BATCH_RECEIPTS_FLAG)
      // The coordinator tails the log while the shard writes it.
      const run = ['-c', 'exec "$@" >>"$0" 2>&1', s.logPath, process.execPath, ...argv]
      const stop = new AbortController()
      const child = spawnAsync(t, 'bash', [...run, '--files', JSON.stringify(s.head), ...stream], {
        cwd: repo,
        env,
        signal: AbortSignal.any([t.signal, stop.signal]),
      })
      return {
        done: child.then(
          r => r.status ?? 1,
          () => 1,
        ),
        cancel: () => stop.abort(),
      }
    },
    refused: () => false,
    secondRun: () => null,
    verdict: (s, status, attests) =>
      shardVerdict(status, readFileSync(s.logPath, 'utf8'), 'n1', attests, true),
    say: () => {},
  })
  return { ...out, only: out.settled[0], log: readFileSync(logPath, 'utf8') }
}

test('per-file pull: a slow head file never blocks a later batch, and the receipt covers both', async t => {
  const flag = join(scratch, 'quick-ran')
  const slow = `import { existsSync } from 'node:fs'
import { test } from 'node:test'
test('ends only after a later batch ran', async () => {
  const until = Date.now() + 15_000
  while (!existsSync(${JSON.stringify(flag)})) {
    if (Date.now() > until) throw new Error('the later batch never ran beside this file')
    await new Promise(r => setTimeout(r, 20))
  }
})
`
  const quick = `import { writeFileSync } from 'node:fs'
import { test } from 'node:test'
test('quick', () => writeFileSync(${JSON.stringify(flag)}, ''))
`
  const files = ['tests/slow.test.ts', 'tests/mid.test.ts', 'tests/quick.test.ts']
  const suites = { [files[0]]: slow, [files[1]]: PASS, [files[2]]: quick }
  const r = await shard(t, 'pull', suites, [files[0]], [[files[1]], [files[2]]])
  assert.ok(r.only.result.kind === 'conclusive' && r.only.result.value.ok, r.log)
  assert.deepEqual([...(r.only.result.value.ran ?? [])].sort(), [...files].sort())
  assert.deepEqual(r.pending, [])
  // The pool's own numbers: two real slots, every file a unit, busy + idle filling the wall.
  const line = r.log.split('\n').find(l => l.startsWith('GATE_POOL_TIMING '))
  assert.ok(line, r.log)
  const timing = JSON.parse(line.slice('GATE_POOL_TIMING '.length)) as Record<string, number>
  assert.equal(timing.slots, 2)
  assert.ok(timing.units >= files.length, line)
  const spent = timing.busyWorkerMs + timing.idleWorkerMs
  assert.ok(Math.abs(spent - 2 * timing.wallMs) <= 10, line)
})

test('a delivered file without a verdict: the shard is inconclusive and hands every file back', async t => {
  const [ok, gone] = ['tests/ok.test.ts', 'tests/gone.test.ts']
  const r = await shard(t, 'lost', { [ok]: PASS }, [ok], [[gone]])
  assert.equal(r.only.result.kind, 'inconclusive', r.log)
  assert.deepEqual([...r.only.handed].sort(), [gone, ok])
  assert.doesNotMatch(r.log, /^PRE_ENQUEUE_RESULT /m)
})

test('a failure in the middle: every other delivered file still runs and every failing one is reported', async t => {
  const [a, b, c] = ['tests/a-red.test.ts', 'tests/b-ok.test.ts', 'tests/c-red.test.ts']
  const suites = { [a]: failing('first boom'), [b]: PASS, [c]: failing('second boom') }
  const r = await shard(t, 'red', suites, [a], [[b, c]])
  const { result } = r.only
  assert.ok(result.kind === 'conclusive' && !result.value.ok, r.log)
  assert.equal(result.value.reason, 'fast-test')
  assert.deepEqual([...result.value.failedFiles].sort(), [a, c])
  assert.match(result.value.detail, /first boom/)
  assert.match(result.value.detail, /second boom/)
  assert.match(r.log, /GATE_FILE_VERDICT \{"file":"tests\/b-ok\.test\.ts","verdict":"pass"\}/)
})

test('a build-artifact consumer in a batch gets the bundle first; a failed build refuses the tree', async t => {
  const [ok, consumer] = ['tests/ok.test.ts', 'tests/bundle.test.ts']
  const suites = {
    [ok]: PASS,
    [consumer]: `import { readFileSync } from 'node:fs'
import { test } from 'node:test'
test('bundle', () => void readFileSync('build/server/server.js'))
`,
  }
  const build = 'mkdir -p build/server && echo built > build/server/server.js'
  const green = await shard(t, 'built', suites, [ok], [[consumer]], build)
  const { result } = green.only
  assert.ok(result.kind === 'conclusive' && result.value.ok, green.log)
  assert.deepEqual([...(result.value.ran ?? [])].sort(), [consumer, ok])
  const red = (await shard(t, 'unbuilt', suites, [ok], [[consumer]])).only.result
  assert.ok(red.kind === 'conclusive' && !red.value.ok, JSON.stringify(red))
  assert.match(red.value.detail, /npm run build did not produce the production server bundle/)
})

test('the bundle that an earlier tree left in the folder is not read: this tree gets its own', async t => {
  const [ok, consumer] = ['tests/ok.test.ts', 'tests/bundle.test.ts']
  const suites = {
    [ok]: PASS,
    [consumer]: `import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
test('bundle', () => assert.equal(readFileSync('build/server/server.js', 'utf8'), 'this tree\\n'))
`,
    'build/server/server.js': 'another tree\n',
    'build/client/app.js': '',
  }
  const build = 'mkdir -p build/server build/client && echo this tree > build/server/server.js'
  for (const [name, head, batches] of [
    ['kept-head', [consumer], [[ok]]],
    ['kept-batch', [ok], [[consumer]]],
  ] as const) {
    const { result } = (await shard(t, name, suites, head, batches, build)).only
    assert.ok(result.kind === 'conclusive' && result.value.ok, JSON.stringify(result))
  }
})

test('the receipt counts the cases of every file, so one that skipped some is told apart', async t => {
  const [ok, part, red] = ['tests/ok.test.ts', 'tests/part.test.ts', 'tests/red.test.ts']
  const block = 'tests/block.test.ts'
  const suites = {
    [ok]: PASS,
    [part]: `${PASS}test('needs a daemon', { skip: true }, () => {})\n`,
    [block]: `${PASS}import { describe } from 'node:test'
describe('needs a daemon', { skip: true }, () => { test('a', () => {}); test('b', () => {}) })\n`,
  }
  const green = (await shard(t, 'cases', suites, [ok], [[part, block]])).only.result
  assert.ok(green.kind === 'conclusive' && green.value.ok, JSON.stringify(green))
  assert.deepEqual(
    openFiles(green.value, [ok, part, block], new Map()).map(o => [o.file, o.why, o.reason]),
    [
      [part, 'skipped', '1 of 2 cases skipped'],
      [block, 'skipped', '1 of 2 cases skipped'],
    ],
  )
  const named = new Map(green.value.suites?.map(s => [s.file, s.skippedNames]))
  assert.deepEqual(
    [ok, part, block].map(f => named.get(f)),
    [[], ['test: needs a daemon'], ['describe: needs a daemon']],
  )
  const failed = (await shard(t, 'cases-red', { ...suites, [red]: failing('boom') }, [red], [[ok]]))
    .only.result
  assert.ok(failed.kind === 'conclusive' && !failed.value.ok, JSON.stringify(failed))
  const [open, ...others] = openFiles(failed.value, [red, ok], new Map())
  assert.deepEqual([open?.file, open?.why, others], [red, 'failed', []])
  assert.match(open?.reason ?? '', /boom/)
})

test('on request every finished list has a receipt of its own, with the rows of the report', async t => {
  const [ok, part, red] = ['tests/ok.test.ts', 'tests/part.test.ts', 'tests/red.test.ts']
  const suites = {
    [ok]: PASS,
    [part]: `${PASS}test('needs a daemon', { skip: true }, () => {})\n`,
    [red]: failing('boom'),
  }
  const lists = [[ok, part], [red]]
  const receiptsOf = (log: string) =>
    log.split('\n').flatMap(l => {
      const [tag, kind, , n, text = ''] = l.split(' ')
      return tag === '[gate-batch]' && kind === 'RECEIPT' ? [{ n: Number(n), text }] : []
    })
  const r = await shard(t, 'receipts', suites, lists[0]!, [lists[1]!], 'exit 1', true)
  const { result } = r.only
  assert.ok(result.kind === 'conclusive' && !result.value.ok, r.log)
  const rowOf = new Map(result.value.suites?.map(s => [s.file, s]))
  const told = receiptsOf(r.log).sort((x, y) => x.n - y.n)
  assert.deepEqual(
    told.map(({ n, text }) => readBatchReceipt(text, lists[n] ?? [])),
    lists.map(files => files.map(f => rowOf.get(f))),
    r.log,
  )
  assert.equal(readBatchReceipt(told[0]!.text, [ok]), null, 'it attests exactly its own list')
  assert.equal(readBatchReceipt(told[0]!.text.slice(0, 40), lists[0]!), null)

  const plain = await shard(t, 'no-receipts', { [ok]: PASS }, [ok], [])
  assert.deepEqual(receiptsOf(plain.log), [], 'a check that did not ask gets none')
})

test('a list whose files the report would not name has no receipt', () => {
  const clean = { ok: true, reason: '', nowPassingQuarantined: [], missingQuarantined: [] }
  const linesFor = (result: object, drift: readonly string[]) => {
    const lines: string[] = []
    const receipts = createBatchReceipts({
      ...{ token: 't', head: ['a', 'b'], drift: () => drift, write: l => void lines.push(l) },
      rowOf: r => ({ file: r.file, ok: r.ok, tests: 1, pass: 1 }),
    })
    receipts.settle({ ...clean, file: 'a' })
    assert.deepEqual(lines, [], 'not before its last file')
    receipts.settle({ ...clean, file: 'b', ...result })
    return lines.length
  }
  assert.equal(linesFor({}, []), 1)
  assert.equal(linesFor({}, ['M benchmarks/results/x']), 0)
  assert.equal(linesFor({ nowPassingQuarantined: [{}] }, []), 0)
  assert.equal(linesFor({ missingQuarantined: [{}] }, []), 0)
})

type Result = { file: string; ok: boolean }

/** One slot over the groups [red, queued] then [later]; the settle calls and the files that ran, in order. */
async function pool(after: 'in-flight' | 'delivered', cleared: boolean) {
  const groups = [['red', 'queued'], ['later']]
  const ran: string[] = []
  const settles: string[][] = []
  const settled: [number, boolean][] = []
  let n = 0
  const onFailure: FailurePolicy<Result> = {
    kind: 'settle',
    after,
    settle: async failed => (settles.push(failed.map(f => f.file)), cleared),
  }
  const out = await runUnitPool<PoolUnit, Result>({
    jobs: 1,
    limited: { test: () => false, max: 1 },
    source: {
      next: async () => {
        const files = groups[n]
        // Longest first: `red` runs before `queued`.
        const units = files?.map((f, i) => ({ files: [f], expectedMs: 9 - i, affected: false }))
        return units ? { id: n++, units } : null
      },
      settled: (id, _results, ok) => void settled.push([id, ok]),
      close: () => {},
    },
    run: async u => {
      ran.push(u.files[0])
      return { results: [{ file: u.files[0], ok: u.files[0] !== 'red' }], requeue: [] }
    },
    onFailure,
  })
  return { ran, settles, settled, stopped: out.stopped }
}

test('failure policy: `delivered` finishes queued units before the settle; `in-flight` abandons them', async () => {
  const drained = await pool('delivered', false)
  assert.deepEqual(drained.ran.slice(0, 2), ['red', 'queued'])
  assert.deepEqual(drained.settles, [['red']])
  assert.deepEqual(
    drained.settled.find(s => s[0] === 0),
    [0, false],
  )
  assert.equal(drained.stopped, true)
  assert.deepEqual((await pool('in-flight', false)).ran, ['red'])
})

test('failure policy: a cleared flake resumes the pool and the later batch runs', async () => {
  const r = await pool('delivered', true)
  assert.deepEqual(r.ran, ['red', 'queued', 'later'])
  assert.equal(r.stopped, false)
  assert.deepEqual(r.settled.sort(), [
    [0, true],
    [1, true],
  ])
})

function printJobs(extra: NodeJS.ProcessEnv, args: string[] = []): { jobs: number; live: boolean } {
  const env: NodeJS.ProcessEnv = { ...process.env, ...extra }
  for (const k of ['KOVO_FAST_TEST_JOBS', 'KOVO_FAST_TEST_JOBS_AUTO', 'KOVO_TEST_CONCURRENCY'])
    if (!(k in extra)) delete env[k]
  delete env.KOVO_TEST_SLOTS
  const r = spawnSync('bash', ['scripts/run-fast-tests.sh', '--print-jobs', ...args], {
    cwd: ROOT,
    env,
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, r.stderr)
  const { jobs, live } = JSON.parse(r.stdout.trim().split('\n').at(-1) ?? '')
  return { jobs, live }
}

test('run-fast-tests.sh: auto runs are live under the core-based ceiling, explicit budgets stay fixed', () => {
  const slots = hostTestSlotCount({ nproc: availableParallelism() })
  const auto = Math.min(48, slots, Math.max(4, Math.floor(totalmem() / (1.5 * 1024 ** 3))))
  assert.deepEqual(printJobs({}), { jobs: auto, live: true })
  assert.deepEqual(printJobs({ KOVO_FAST_TEST_JOBS: '4' }), { jobs: 4, live: false })
  assert.deepEqual(printJobs({ KOVO_TEST_CONCURRENCY: '3' }), { jobs: 3, live: false })
  assert.deepEqual(printJobs({}, ['--jobs', '5']), { jobs: 5, live: false })
  assert.deepEqual(printJobs({ KOVO_FAST_TEST_JOBS: '9', KOVO_FAST_TEST_JOBS_AUTO: '1' }), {
    jobs: 9,
    live: true,
  })
})

test('the preflight selection keeps its load-aware width, never the live ceiling', t => {
  // Only the load-aware width honours KOVO_TEST_CONCURRENCY; the ceiling ignores it.
  const prior = process.env.KOVO_TEST_CONCURRENCY
  t.after(() => {
    if (prior === undefined) delete process.env.KOVO_TEST_CONCURRENCY
    else process.env.KOVO_TEST_CONCURRENCY = prior
  })
  process.env.KOVO_TEST_CONCURRENCY = '47'
  assert.equal(resolveFastTestJobs(ROOT, {}), 47)
})
