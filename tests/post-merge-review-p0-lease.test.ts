/**
 * Post-merge P0 dispatches are finding-scoped and base-aligned (P0-DISPATCH-LEASE-ROOT-CAUSE):
 *   - the lease covers exactly the findings' files, their sibling tests and (kernel only) the R3-05 lane set with
 *     the P0's own corpus pin pattern (never all of `tests/parity/corpus/*.json`), named in the brief too;
 *   - a finding with no usable repo-relative file refuses the dispatch (never `lease: null`);
 *   - a repo whose HEAD is not the local main tip refuses the dispatch (no stale base);
 *   - the DAG manifest the dispatcher hands kovo-dispatch parses through the real DAG lease validator.
 * Hermetic: temp git repos, injected spawn (never a real dispatch).
 */
import './helpers/subsystem-lock-dir.ts' // before any env spread: a private lock dir
import assert from 'node:assert/strict'
import { type ChildProcess, spawnSync } from 'node:child_process'
import { EventEmitter } from 'node:events'
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

import * as p0 from '../scripts/lib/post-merge-p0-dispatch.mts'
import * as ledger from '../scripts/lib/post-merge-review-ledger.mts'
import {
  P0_KERNEL_LANE_LEASE,
  p0BaseAlignment,
  p0CorpusPinPattern,
  p0FindingLease,
  writeP0DagManifest,
} from '../scripts/lib/post-merge-review-p0.mts'

const LIB = join(dirname(fileURLToPath(import.meta.url)), '..', 'scripts', 'lib')
const { fileInLease, leaseGlobsOverlap } = (await import(
  join(LIB, 'kovo-dispatch-greening.mjs')
)) as {
  fileInLease(file: string, lease: readonly string[]): boolean
  leaseGlobsOverlap(a: string, b: string): boolean
}
const { parseLease } = (await import(join(LIB, 'kovo-dispatch-dag.mjs'))) as {
  parseLease(lease: readonly string[], where: string): string[]
}

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'p0-test',
  GIT_AUTHOR_EMAIL: 'p0@test.local',
  GIT_COMMITTER_NAME: 'p0-test',
  GIT_COMMITTER_EMAIL: 'p0@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const KERNEL_FILE = 'src/server/kernel/k.ts'
const notKernel = () => false

function repoFixture(t: TestContext) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-p0-lease-repo-'))
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-p0-lease-state-'))
  t.after(() => {
    rmSync(repo, { recursive: true, force: true })
    rmSync(stateDir, { recursive: true, force: true })
  })
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (files: Record<string, string>, msg: string) => {
    for (const [f, c] of Object.entries(files)) {
      mkdirSync(dirname(join(repo, f)), { recursive: true })
      writeFileSync(join(repo, f), c)
    }
    git('add', '-A')
    git('commit', '-q', '-m', msg)
    return git('rev-parse', 'HEAD')
  }
  git('init', '-q', '-b', 'main')
  const base = commit(
    {
      'src/feature.ts': 'export {}\n',
      'scripts/kernel-manifest.json': JSON.stringify({ version: 1, files: [KERNEL_FILE] }),
    },
    'base',
  )
  const head = commit({ 'src/feature.ts': 'export const f = 1\n' }, 'feat')
  return { repo, stateDir, git, base, head }
}

function finding(id: string, file: string): ledger.FindingRecord {
  return {
    kind: 'finding',
    id,
    reviewId: 'r1',
    severity: 'P0',
    ruleId: 'R6',
    file,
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
}

function countingSpawn() {
  const calls: string[][] = []
  const fn = ((_cmd: string, argv: string[]) => {
    calls.push(argv)
    const child = new EventEmitter() as ChildProcess
    child.unref = () => {}
    queueMicrotask(() => child.emit('exit', 0, null))
    return child
  }) as unknown as typeof import('node:child_process').spawn
  return { calls, fn }
}

describe('finding-scoped P0 lease', () => {
  test('the lease is the finding files plus their sibling tests, nothing else', () => {
    const plan = p0FindingLease(
      [
        { id: 'pmr-aaaaaaaaaaaa', file: './scripts/lib/merge-batch.mjs' },
        { id: 'pmr-bbbbbbbbbbbb', file: 'src/server/core/x.ts' },
      ],
      notKernel,
    )
    assert.equal(plan.kind, 'leased')
    if (plan.kind !== 'leased') return
    assert.deepEqual(plan.lease, [
      'scripts/lib/merge-batch.mjs',
      'tests/**/merge-batch*.test.*',
      'src/server/core/x.ts',
      'tests/**/x*.test.*',
    ])
    assert.equal(parseLease(plan.lease, 'p0').length, 4, 'the real DAG validator accepts it')
    for (const inside of ['src/server/core/x.ts', 'tests/merge-batch-landing.test.ts'])
      assert.ok(fileInLease(inside, plan.lease), `${inside} is leased`)
    for (const outside of ['src/server/core/y.ts', 'tests/other.test.ts', 'plans/p.md'])
      assert.ok(!fileInLease(outside, plan.lease), `${outside} stays outside the lease`)
  })

  test('a kernel-manifest file widens the lease to exactly the R3-05 lane set', () => {
    const plan = p0FindingLease(
      [{ id: 'pmr-cccccccccccc', file: KERNEL_FILE }],
      f => f === KERNEL_FILE,
    )
    assert.equal(plan.kind, 'leased')
    if (plan.kind !== 'leased') return
    assert.deepEqual(plan.lease, [
      KERNEL_FILE,
      'tests/**/k*.test.*',
      ...P0_KERNEL_LANE_LEASE,
      'tests/parity/corpus/*-cccccccccccc-fp.json',
    ])
  })

  test('a kernel P0 leases only its own corpus pin pattern, never the whole corpus directory', () => {
    const plan = p0FindingLease(
      [
        { id: 'pmr-2676ca316404', file: KERNEL_FILE },
        { id: 'pmr-111111111111', file: 'src/feature.ts' },
      ],
      f => f === KERNEL_FILE,
    )
    assert.equal(plan.kind, 'leased')
    if (plan.kind !== 'leased') return
    assert.ok(!plan.lease.includes('tests/parity/corpus/*.json'), JSON.stringify(plan.lease))
    const corpus = plan.lease.filter(g => g.startsWith('tests/parity/corpus/'))
    assert.deepEqual(
      corpus,
      ['tests/parity/corpus/*-2676ca316404-fp.json'],
      'the lead id names the pin',
    )
    assert.ok(fileInLease('tests/parity/corpus/r305-c108-bypass-2676ca316404-fp.json', plan.lease))
    assert.ok(!fileInLease('tests/parity/corpus/r305-example-fp.json', plan.lease))
    assert.equal(
      parseLease(plan.lease, 'p0').length,
      plan.lease.length,
      'the real DAG validator accepts it',
    )
  })

  test('two P0 corpus pin patterns never overlap under the lease queue overlap check', () => {
    const ids = [
      'pmr-2676ca316404',
      'pmr-0a1b2c3d4e5f',
      'kernel-r305-c95-e1-read-disclosure-p0-1',
      'kernel-r305-c95-e1-read-disclosure-p0-11',
      'kernel-c95-e1-read-disclosure-p0-1',
    ]
    const patterns = ids.map(p0CorpusPinPattern)
    assert.equal(new Set(patterns).size, ids.length)
    for (const p of patterns) assert.match(p, /^tests\/parity\/corpus\/\*-[0-9a-f]{12}-fp\.json$/)
    for (const [i, a] of patterns.entries())
      for (const b of patterns.slice(i + 1)) assert.ok(!leaseGlobsOverlap(a, b), `${a} vs ${b}`)
    assert.ok(leaseGlobsOverlap(patterns[0]!, patterns[0]!), 'the check itself sees a true overlap')
    assert.ok(
      leaseGlobsOverlap(patterns[0]!, 'tests/parity/corpus/*.json'),
      'and the old glob blocked it',
    )
  })

  test('an unrelated literal corpus file does not block the P0 corpus pin pattern', () => {
    const pattern = p0CorpusPinPattern('pmr-2676ca316404')
    for (const literal of [
      'tests/parity/corpus/r305-example-fp.json',
      'tests/parity/corpus/r305-c108-alpha-fp.json',
      'tests/parity/corpus/v10-2676ca316404-tp.json',
    ])
      assert.ok(!leaseGlobsOverlap(pattern, literal), literal)
  })

  test('no usable finding file refuses the lease (fail closed, never unleased)', () => {
    const bad = [
      '',
      '   ',
      '/etc/x.ts',
      '../x.ts',
      'src/../../x.ts',
      'src/*.ts',
      'src/{a,b}.ts',
      'src/',
    ]
    for (const file of bad) {
      const plan = p0FindingLease([{ id: 'pmr-dddddddddddd', file }], notKernel)
      assert.equal(plan.kind, 'refused', `file ${JSON.stringify(file)} refuses`)
    }
    assert.equal(p0FindingLease([], notKernel).kind, 'refused')
    const mixed = p0FindingLease(
      [
        { id: 'pmr-eeeeeeeeeeee', file: 'src/ok.ts' },
        { id: 'pmr-ffffffffffff', file: '' },
      ],
      notKernel,
    )
    assert.deepEqual(mixed, {
      kind: 'refused',
      reason: 'lease for pmr-ffffffffffff: finding has no file',
    })
  })

  test('the DAG manifest round-trips the job and its lease', t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-p0-dag-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const file = join(dir, 'x.dag.json')
    writeP0DagManifest(file, {
      stream: 'fix-p0-x',
      promptFile: '/p.md',
      lease: ['src/a.ts'],
      closesPostReviews: [],
    })
    assert.deepEqual(JSON.parse(readFileSync(file, 'utf8')), [
      {
        stream: 'fix-p0-x',
        promptFile: '/p.md',
        model: 'opus',
        mode: 'implement',
        lease: ['src/a.ts'],
      },
    ])
  })
})

describe('P0 dispatch base alignment', () => {
  test('HEAD on the main tip is aligned; a detached stale HEAD is refused', t => {
    const env = repoFixture(t)
    assert.deepEqual(p0BaseAlignment(env.repo), { kind: 'aligned', sha: env.head })
    env.git('checkout', '-q', '--detach', env.base)
    const r = p0BaseAlignment(env.repo)
    assert.equal(r.kind, 'refused')
    assert.ok(r.kind === 'refused' && r.reason.includes('stale checkout'), JSON.stringify(r))
  })
})

describe('dispatchOpenP0s refuses unscoped or stale dispatches', () => {
  const run = (env: ReturnType<typeof repoFixture>, file: string) => {
    const sp = countingSpawn()
    const lines: string[] = []
    const f = finding('pmr-0123456789ab', file)
    ledger.appendLedger(ledger.ledgerPath(env.stateDir), [f])
    const outcomes = p0.dispatchOpenP0s(
      { repo: env.repo, stateDir: env.stateDir, findings: [f] },
      {
        env: { ...process.env, [p0.AUTODISPATCH_ENV]: '1' },
        spawn: sp.fn,
        isAlive: () => false,
        say: m => lines.push(m),
        pollMs: 5,
      },
    )
    return { sp, lines, outcomes }
  }
  const kinds = (stateDir: string) =>
    ledger
      .readLedger(ledger.ledgerPath(stateDir))
      .records.map(r => r.kind)
      .filter(k => k.startsWith('p0_'))

  test('a finding without a scoped file is ledgered unowned and never spawned', async t => {
    const env = repoFixture(t)
    const { sp, lines, outcomes } = run(env, '')
    const [o] = await outcomes
    assert.equal(o!.status, 'error')
    assert.equal(sp.calls.length, 0, 'no unleased dispatch')
    assert.deepEqual(kinds(env.stateDir), ['p0_claimed', 'p0_dispatch_error'])
    assert.ok(lines.some(l => l.startsWith('POST_MERGE_P0_UNOWNED') && l.includes('reason=lease:')))
  })

  test('the kernel P0 prompt names the same corpus pin pattern its DAG lease holds', async t => {
    const env = repoFixture(t)
    const { outcomes } = run(env, KERNEL_FILE)
    await outcomes
    const pattern = p0CorpusPinPattern('pmr-0123456789ab')
    const files = readdirSync(env.stateDir, { recursive: true, encoding: 'utf8' })
    const one = (suffix: string) => {
      const hit = files.filter(f => f.endsWith(suffix))
      assert.equal(hit.length, 1, `${suffix} in ${JSON.stringify(files)}`)
      return readFileSync(join(env.stateDir, hit[0]!), 'utf8')
    }
    const [node] = JSON.parse(one('pmr-0123456789ab.dag.json')) as Array<{ lease: string[] }>
    assert.ok(node!.lease.includes(pattern), JSON.stringify(node!.lease))
    assert.ok(!node!.lease.includes('tests/parity/corpus/*.json'))
    assert.ok(
      one('pmr-0123456789ab.prompt.md').includes(`\`${pattern}\``),
      'the brief quotes the pattern',
    )
  })

  test('a repo whose HEAD is not main is ledgered unowned and never spawned', async t => {
    const env = repoFixture(t)
    env.git('checkout', '-q', '--detach', env.base)
    const { sp, lines, outcomes } = run(env, 'src/feature.ts')
    const [o] = await outcomes
    assert.equal(o!.status, 'error')
    assert.equal(sp.calls.length, 0, 'no stale-base dispatch')
    assert.ok(lines.some(l => l.startsWith('POST_MERGE_P0_UNOWNED') && l.includes('reason=base:')))
  })
})
