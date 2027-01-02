/**
 * Which backlog rows the drainer starts, and in what order: every open p0 / p1 pull row whatever its track, never a p2 /
 * p3 row, rows with a failing test on a local branch first inside their lane. Waiting merges hold nothing; a red main
 * and a stopped merge train still do. Real CLI dry runs in a temp state dir, and real plans over a temp git repo.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { resolveFleetPaths } from '../scripts/fleet-snapshot.mts'
import { failingTestOf } from '../scripts/lib/coord-backlog-drainer-failing-test.mts'
import { planWave, readDrainerFleet } from '../scripts/lib/coord-backlog-drainer.mts'
import type { StartingWave } from '../scripts/lib/coord-backlog-drainer.mts'
import { qaSerialSkip } from '../scripts/lib/coord-backlog-drainer-qa-serial.mts'
import { REMOTE_DEMAND } from '../scripts/lib/coord-backlog-drainer-capacity.mts'
import type { ProbedNode } from '../scripts/lib/coord-backlog-drainer-capacity.mts'
import type { BacklogItem } from '../scripts/lib/coord-backlog.mts'
import { suiteStateEnv } from '../scripts/lib/kovo-state-dir.mts'
import { compileCacheEnv, runNode } from './helpers/drainer-fixture.ts'

const ROOT = join(import.meta.dirname, '..')
const DRAINER = join(ROOT, 'scripts/coord-backlog-drainer.mts')
const GB_KB = 1024 * 1024
const STAMP = '2026-12-01T00:00:00.000Z'
const row = (id: string, over: Partial<BacklogItem> = {}): BacklogItem => ({
  ...{ id, source: 'qa', track: 'systemic', priority: 'p1', urgency: 'pull' },
  ...{ summary: 'Check the fixture contracts.', files: [`notes/${id}.md`], status: 'open' },
  ...{ createdAt: STAMP, updatedAt: STAMP },
  ...over,
})
const tempDir = (t: TestContext) => {
  const dir = mkdtempSync(join(tmpdir(), 'drainer-start-rules-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

const writeBacklog = (dir: string, rows: readonly BacklogItem[]) =>
  writeFileSync(join(dir, 'coord-backlog.jsonl'), rows.map(r => `${JSON.stringify(r)}\n`).join(''))
const QA = 'qa-bug-hunt-hygiene-ops'

const ROWS = [
  row('systemic-p1'),
  row('unlisted-p0', { track: 'some-new-track', priority: 'p0' }),
  row('systemic-p2', { priority: 'p2' }),
  row('infra-p2', { track: 'infra', priority: 'p2' }),
  row('recall-p3', { track: 'recall', priority: 'p3' }),
  row('interrupt-p1', { urgency: 'interrupt' }),
]
const STARTED = ['systemic-p1', 'unlisted-p0']

function cliFixture(t: TestContext, rows: readonly BacklogItem[] = ROWS) {
  const dir = tempDir(t)
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  const probe = `0.1 0.1 64 ${256 * GB_KB} ${240 * GB_KB} 1 1`
  writeFileSync(join(bin, 'ssh'), `#!/bin/sh\necho "${probe}"\n`, { mode: 0o700 })
  writeBacklog(dir, rows)
  const env = {
    ...suiteStateEnv(dir),
    ...compileCacheEnv(),
    PATH: `${bin}:${process.env.PATH}`,
    ...{ HOME: dir, TMPDIR: dir, KOVO_TMPDIR: dir },
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    KOVO_WORKTREES_DIR: join(dir, 'worktrees'),
    KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'kovo-worker-1', host: 'drainer-fixture' }]),
  }
  const drainer = async (...args: string[]) => {
    const r = await runNode(t, [DRAINER, ...args, '--json'], env)
    assert.equal(r.code, 0, r.stdout + r.stderr)
    return r.stdout
      .split('\n')
      .filter(Boolean)
      .map(line => JSON.parse(line) as Record<string, unknown>)
  }
  const dryRun = () => drainer('--once', '--dry-run')
  const queue = (at: string, states: readonly string[]) => {
    const entries = states.map((state, n) => ({
      ...{ branch: `agents/q${n}`, state, enqueuedAt: at, updatedAt: at },
      ...(state === 'in_flight' ? { claimedBy: process.pid, claimedAt: at } : {}),
    }))
    const path = resolveFleetPaths({ env }).queue
    mkdirSync(dirname(path), { recursive: true })
    writeFileSync(path, JSON.stringify({ schema: 'kovo.merge-train-queue/v1', entries }))
  }
  return { dir, drainer, dryRun, queue }
}
const planned = (events: readonly Record<string, unknown>[]) =>
  events.filter(e => e.status === 'planned').flatMap(e => e.ids as string[])

describe('drainer CLI', { concurrency: true }, () => {
  test('balanced: p0 and p1 rows of any track start, p2 / p3 and interrupt rows do not', async t => {
    assert.deepEqual(planned(await cliFixture(t).dryRun()).sort(), STARTED)
  })

  test('one wave of QA rows per tick: a later lane sees what an earlier one started', async t => {
    const started = async (source: string) => {
      const rows = [row('first', { source, track: 'recall' }), row('second', { source })]
      return planned(await cliFixture(t, rows).dryRun())
    }
    assert.deepEqual(await started(QA), ['first'])
    assert.deepEqual(await started('recall-strategist'), ['first', 'second'])
  })

  test('war room: an old settings file loads, and two waiting merges hold nothing', async t => {
    const { dir, drainer, dryRun, queue } = cliFixture(t)
    const file = join(dir, 'drainer-policy.json')
    const old = {
      ...{ schema: 'kovo_drainer_policy_v1', mode: 'proof-gt-war-room' },
      ...{ resumeMode: 'proof-gt-war-room', maxMergeQueueDepth: 2, updatedAt: STAMP },
    }
    writeFileSync(file, JSON.stringify(old))
    queue(new Date().toISOString(), ['queued', 'in_flight'])
    assert.deepEqual(planned(await dryRun()).sort(), STARTED)
    await drainer('--pause')
    assert.equal('maxMergeQueueDepth' in JSON.parse(readFileSync(file, 'utf8')), false)
    assert.equal((await dryRun())[0]?.reason, 'policy-paused')
  })

  test('a red main and a stopped merge train still hold everything', async t => {
    const { dir, dryRun, queue } = cliFixture(t)
    queue(STAMP, ['queued', 'queued'])
    const stalled = await dryRun()
    assert.deepEqual([stalled[0]?.reason, planned(stalled)], ['train-stalled', []])
    writeFileSync(join(dir, 'main-red.lock'), '{}')
    const red = await dryRun()
    assert.deepEqual([red[0]?.reason, planned(red)], ['red-lock', []])
  })
})

const BRANCH = 'agents/bh-proof-1'
const TEST = 'tests/widget-total.test.ts'

/** A repo whose `main` holds tests/old.test.ts, a proof branch adding TEST, and a landed branch. */
function repoFixture(t: TestContext) {
  const dir = tempDir(t)
  const repo = join(dir, 'repo')
  mkdirSync(join(repo, 'tests'), { recursive: true })
  mkdirSync(join(repo, 'scripts'))
  const git = (...args: string[]) => {
    const id = [
      '-c',
      'user.name=t',
      '-c',
      'user.email=t@example.test',
      '-c',
      'commit.gpgsign=false',
    ]
    const r = spawnSync('git', ['-C', repo, ...id, ...args], { encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout.trim()
  }
  const commit = (file: string) => {
    writeFileSync(join(repo, file), 'export {}\n')
    git('add', '-A')
    git('commit', '-qm', `add ${file}`)
  }
  git('init', '-q', '-b', 'main')
  const manifest = 'scripts/kernel-manifest.json'
  copyFileSync(join(ROOT, manifest), join(repo, manifest))
  commit('tests/old.test.ts')
  git('checkout', '-qb', 'agents/landed')
  commit('tests/landed.test.ts')
  git('checkout', '-q', 'main')
  git('merge', '-q', '--no-ff', '-m', 'Merge agents/landed', 'agents/landed')
  git('checkout', '-qb', BRANCH)
  commit(TEST)
  git('checkout', '-q', 'main')
  const env = { ...suiteStateEnv(dir), KOVO_POOL_LEASES_PATH: join(dir, 'leases.json') }
  const node = {
    ...{ name: 'w1', host: 'w1', local: false, interactive: false, online: true },
    ...{ hasClaude: true, hasDocker: true, load1: 0, load5: 0, nproc: 64, diskAvailGb: 500 },
    ...{ memTotalKb: 256 * GB_KB, memAvailKb: 240 * GB_KB, heavyProcs: { total: 0 } },
  } as unknown as ProbedNode
  const plan = async (
    rows: BacklogItem[],
    maxWip: number,
    waves: StartingWave[] = [],
    startedThisTick?: ReadonlySet<string>,
  ) => {
    const fleet = readDrainerFleet(env, waves, repo, startedThisTick)
    const config = { maxWip, stateDir: dir, repoDir: repo, probe: async () => [node] }
    const decision = await planWave(rows, fleet, config)
    assert.ok(decision.status === 'planned', JSON.stringify(decision))
    return decision.wave
  }
  return { dir, env, repo, sha: git('rev-parse', BRANCH), plan }
}

describe('rows with a failing test on a local branch', () => {
  const proven = row('proven-p1', { summary: `Totals drift. See ${TEST} on ${BRANCH}.` })

  test('they start first inside their lane, after p0 recall rows', async t => {
    const { plan } = repoFixture(t)
    const rows = [row('plain-p0', { priority: 'p0' }), proven]
    const first = async (...more: BacklogItem[]) =>
      (await plan([...rows, ...more], 1)).items.map(i => i.id)
    assert.deepEqual(await first(), ['proven-p1'])
    const recall = row('recall-p0', { track: 'recall', priority: 'p0' })
    assert.deepEqual(await first(recall), ['recall-p0'])
    // A shared lease goes to the proven row.
    const rival = row('rival-p0', { priority: 'p0', files: proven.files })
    assert.ok(!(await plan([rival, proven], 9)).items.some(i => i.id === 'rival-p0'))
  })

  test('the brief names the test and branch, and the worker gets the commit', async t => {
    const { plan, sha } = repoFixture(t)
    const wave = await plan([proven, row('plain-p1')], 9)
    const text = (id: string) => wave.briefs.find(b => b.path.endsWith(`/${id}.md`))?.text ?? ''
    assert.ok(text('proven-p1').includes(`git checkout ${sha} -- ${TEST}`))
    assert.ok(text('proven-p1').includes(`local branch \`${BRANCH}\``))
    assert.doesNotMatch(text('plain-p1'), /## Failing test/)
    const refs = wave.manifest.jobs.map(job => [job.stream, job.extraRef])
    assert.deepEqual(Object.fromEntries(refs), { 'proven-p1': [sha], 'plain-p1': undefined })
    // The dispatcher lints the finished brief: a finding there would refuse the whole wave.
    const brief = join(tempDir(t), 'brief.md')
    writeFileSync(brief, text('proven-p1'))
    const lint = [join(ROOT, 'scripts/check-worker-brief.mjs'), brief]
    const r = spawnSync(process.execPath, lint, { encoding: 'utf8' })
    assert.equal(r.status, 0, r.stdout + r.stderr)
  })

  test('only a test the named branch itself brings counts', t => {
    const { repo, sha } = repoFixture(t)
    const of = (summary: string, ref?: string) => failingTestOf(repo)(row('x', { summary, ref }))
    const found = { branch: BRANCH, sha, files: [TEST] }
    assert.deepEqual(of(`\`${BRANCH}\`: \`widget-total.test.ts\``), found)
    assert.deepEqual(of('Totals drift.', `${BRANCH}:${TEST}`), found)
    for (const summary of [
      `See ${TEST}.`,
      `See ${BRANCH}.`,
      `tests/old.test.ts on ${BRANCH}`,
      `${TEST} on agents/gone`,
      'tests/landed.test.ts on agents/landed',
    ])
      assert.equal(of(summary), null, summary)
  })
})

describe('rows the QA room filed start one wave at a time', () => {
  const qa = (id: string, over: Partial<BacklogItem> = {}) => row(id, { source: QA, ...over })
  const WAITING = [qa('qa-p1'), qa('qa-room', { source: 'design-jam', originRooms: ['x', QA] })]
  const UNAFFECTED = [
    qa('qa-p0', { priority: 'p0' }),
    qa('qa-wrong', { defect: 'wrong_confirmation' }),
    row('strategist-p1', { source: 'recall-strategist' }),
    row('merge-ops-p1', { source: 'merge-ops', originRooms: ['another-room'] }),
  ]
  const ids = (rows: readonly { id: string }[]) => rows.map(r => r.id).sort()

  /** The plan over every row above while `earlier` is in the backlog, with its merge ticket and job if it has them. */
  async function planBeside(
    t: TestContext,
    earlier: BacklogItem,
    {
      ticket,
      starting = false,
      started = false,
    }: { ticket?: string; starting?: boolean; started?: boolean } = {},
  ) {
    const { dir, env, plan } = repoFixture(t)
    const rows = [...WAITING, ...UNAFFECTED]
    writeBacklog(dir, [earlier, ...rows])
    if (ticket) {
      const at = new Date().toISOString()
      const claim = ticket === 'in_flight' ? { claimedBy: process.pid, claimedAt: at } : {}
      const branch = `agents/${earlier.id}`
      const entries = [{ branch, state: ticket, enqueuedAt: at, updatedAt: at, ...claim }]
      const path = resolveFleetPaths({ env }).queue
      mkdirSync(dirname(path), { recursive: true })
      writeFileSync(path, JSON.stringify({ schema: 'kovo.merge-train-queue/v1', entries }))
    }
    const job = { stream: earlier.id, files: earlier.files, demand: REMOTE_DEMAND }
    const wave = await plan(
      rows,
      99,
      starting ? [{ pid: process.pid, jobs: [job] }] : [],
      new Set(started ? [earlier.id] : []),
    )
    const held = wave.skippedBriefLint.filter(s => s.reason.startsWith('qa_hygiene_in_flight: '))
    return { started: ids(wave.items), held }
  }
  const claimed = { status: 'claimed', claimedBy: 'coord-backlog-drainer' } as const
  const done = { status: 'done' } as const

  const holding = [
    ['starting', qa('qa-earlier', claimed), { starting: true }],
    ['a starting p0', qa('qa-earlier', { ...claimed, priority: 'p0' }), { starting: true }],
    ['finished in this tick', qa('qa-earlier', done), { started: true }],
    ['queued to land', qa('qa-earlier', done), { ticket: 'queued' }],
    ['landing', qa('qa-earlier', done), { ticket: 'in_flight' }],
  ] as const
  for (const [what, earlier, work] of holding)
    test(`they wait while an earlier one is ${what}; p0, wrong confirmation and other rooms start`, async t => {
      const { started, held } = await planBeside(t, earlier, work)
      assert.deepEqual(started, ids(UNAFFECTED))
      assert.deepEqual(ids(held), ids(WAITING))
      for (const skip of held) assert.match(skip.reason, /qa-earlier/)
    })

  const free = [
    ['an idle drainer claim', qa('qa-earlier', claimed), {}],
    ['an idle human claim', qa('qa-earlier', { ...claimed, claimedBy: 'operator' }), {}],
    ['an idle p0 claim', qa('qa-earlier', { ...claimed, priority: 'p0' }), {}],
    ['landed', qa('qa-earlier', done), { ticket: 'landed' }],
    ['only open', qa('qa-earlier'), {}],
    ["another room's", row('other-earlier', claimed), { ticket: 'queued', starting: true }],
  ] as const
  for (const [what, earlier, work] of free)
    test(`they start together when the earlier one is ${what}`, async t => {
      const { started, held } = await planBeside(t, earlier, work)
      assert.deepEqual([started, held], [ids([...WAITING, ...UNAFFECTED]), []])
    })

  test('a p2 waits too, and no row waits for itself', () => {
    const p2 = qa('qa-p2', { priority: 'p2' })
    assert.match(
      qaSerialSkip(p2, ['qa-earlier'])?.reason ?? '',
      /^qa_hygiene_in_flight: qa-earlier /,
    )
    assert.equal(qaSerialSkip(p2, ['qa-p2']), null)
    assert.equal(qaSerialSkip({ ...p2, priority: 'p0' }, ['qa-earlier']), null)
  })
})
