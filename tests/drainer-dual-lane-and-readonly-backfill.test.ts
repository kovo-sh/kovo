/**
 * Drainer zero-work read-only backfill (FLEET-SAT-BC-DRAINER-DUAL-LANE-READONLY): the real drainer CLI over a real
 * merge-train queue (C89 h2: no train-depth lane pauses admission), and the backfill singleton against stub
 * `next-council-gate.mjs` / `kovo-dispatch.mjs` scripts in a temp git repo.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import type { TestContext } from 'node:test'
import { setTimeout } from 'node:timers/promises'
import { writeFileAtomic } from '../scripts/lib/coord-backlog.mts'
import type { BacklogItem } from '../scripts/lib/coord-backlog.mts'
import {
  createReadonlyBackfill,
  READONLY_BACKFILL_HEADROOM_RATIO,
} from '../scripts/lib/drainer-readonly-backfill.mts'
import { suiteStateEnv } from '../scripts/lib/kovo-state-dir.mts'
import { queuePath } from '../scripts/lib/merge-train-queue.mjs'
import { pidAlive } from '../scripts/lib/pid-claim.mts'

const ROOT = join(import.meta.dirname, '..')
const CLI = join(ROOT, 'scripts/coord-backlog-drainer.mts')
const { DEFAULT_THRESHOLDS } = (await import(
  new URL('../scripts/next-council-gate.mjs', import.meta.url).href
)) as { DEFAULT_THRESHOLDS: { minBlAuditHeadroomPct: number } }
const { lintDispatchJobs } = (await import(
  new URL('../scripts/check-worker-brief.mjs', import.meta.url).href
)) as {
  lintDispatchJobs(
    jobs: { stream: string; promptFile: string }[],
    options: { isClaudeJob: () => boolean; readFile: (path: string) => string },
  ): { jobs: { status: string }[] }
}
const GB_KB = 1024 * 1024
const NOW = Date.parse('2026-12-13T00:00:00.000Z')
const node = (name: string, fields: Record<string, unknown> = {}) => ({
  name,
  host: name,
  online: true,
  local: false,
  interactive: false,
  load1: 0.5,
  load5: 0.5,
  nproc: 16,
  memTotalKb: 64 * GB_KB,
  memAvailKb: 56 * GB_KB,
  ...fields,
})
const saturated = node('kovo-worker-1', { load1: 16, load5: 16, memAvailKb: 4 * GB_KB })

test('the backfill headroom floor matches the gate', () => {
  assert.equal(READONLY_BACKFILL_HEADROOM_RATIO * 100, DEFAULT_THRESHOLDS.minBlAuditHeadroomPct)
})

// ---------------------------------------------------------------------------------------------------------------
// Real drainer CLI over a real queue
// ---------------------------------------------------------------------------------------------------------------

const probeLine = (load: number, availKb: number) =>
  `echo "${load} ${load} 16 ${64 * GB_KB} ${availKb} 1 1"`
const item = (id: string, options: Partial<BacklogItem> = {}): BacklogItem => ({
  id,
  source: 'defensive-qa',
  track: 'qa',
  priority: 'p1',
  urgency: 'pull',
  summary: 'Check the fixture contracts.',
  files: [`notes/${id}.md`],
  status: 'open',
  createdAt: '2026-12-01T00:00:00.000Z',
  updatedAt: '2026-12-01T00:00:00.000Z',
  ...options,
})

function cliFixture(t: TestContext, probe: string) {
  const dir = mkdtempSync(join(tmpdir(), 'drainer-lanes-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  writeFileSync(join(bin, 'ssh'), `#!/bin/sh\n${probe}\n`, { mode: 0o700 })
  const env = {
    ...suiteStateEnv(dir),
    PATH: `${bin}:${process.env.PATH}`,
    HOME: dir,
    TMPDIR: dir,
    KOVO_TMPDIR: dir,
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'kovo-worker-1', host: 'drainer-fixture' }]),
  }
  // Unknown shas: git cannot diff them, so they fail closed into the kernel lane; main's own sha diffs empty.
  const mainSha = execFileSync('git', ['-C', ROOT, 'rev-parse', 'main'], {
    encoding: 'utf8',
  }).trim()
  const at = new Date().toISOString()
  const queue = (kernel: number, nonKernel: number) =>
    writeFileAtomic(
      queuePath(env),
      JSON.stringify({
        schema: 'kovo.merge-train-queue/v1',
        entries: [
          ...Array.from({ length: kernel }, (_, n) => ({
            sha: `${'d'.repeat(39)}${n}`,
            branch: `agents/k${n}`,
          })),
          ...Array.from({ length: nonKernel }, (_, n) => ({
            sha: mainSha,
            branch: `agents/n${n}`,
          })),
        ].map(ticket => ({ ...ticket, state: 'queued', enqueuedAt: at, updatedAt: at })),
      }),
    )
  const backlog = join(dir, 'coord-backlog.jsonl')
  writeFileAtomic(
    backlog,
    [
      item('kernel-item', {
        priority: 'p0',
        track: 'kernel-refactor',
        files: ['src/server/kernel/x.ts'],
      }),
      item('non-kernel-item'),
    ]
      .map(row => `${JSON.stringify(row)}\n`)
      .join(''),
  )
  const drain = (...args: string[]) => {
    const r = spawnSync(process.execPath, [CLI, '--once', '--json', ...args], {
      env,
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout
      .trim()
      .split('\n')
      .map(line => JSON.parse(line))
  }
  return { dir, env, backlog, queue, drain }
}

test('real CLI: a deep kernel and non-kernel merge train never pauses admission (no depth lanes)', async t => {
  const fx = cliFixture(t, probeLine(0.1, 56 * GB_KB))
  fx.queue(3, 6)
  const [planned, ...rest] = fx.drain('--dry-run')
  assert.deepEqual(rest, [])
  assert.equal(planned.status, 'planned')
  assert.deepEqual(planned.ids, ['kernel-item', 'non-kernel-item'])
  assert.deepEqual(
    planned.manifest.jobs.map((job: { kernelReview: boolean }) => job.kernelReview),
    [true, false],
  )
})

test('real CLI: lease-less read-only DAG jobs hold no files; a lease-less writer holds only its stream', async t => {
  const fx = cliFixture(t, probeLine(0.1, 56 * GB_KB))
  fx.queue(0, 0)
  const dag = (nodes: object[]) =>
    writeFileAtomic(
      join(fx.dir, 'dag-runs/live/meta.json'),
      JSON.stringify({
        ...{ version: 1, runId: 'live', pid: process.pid, repo: ROOT, closed: false },
        ...{ appendDeadlineTs: null, nodes },
      }),
    )
  const job = (id: string, status: string, mode: string, lease: string[] | null) => ({
    id,
    stream: id,
    status,
    mode,
    lease,
    dependsOn: [],
  })
  dag([
    job('writer', 'active', 'implement', ['src/server/kernel/**']),
    job('audit', 'active', 'ops', null),
    job('survey', 'pending', 'research', null),
  ])
  const [planned, ...rest] = fx.drain('--dry-run')
  assert.deepEqual(rest, [])
  assert.equal(planned.status, 'planned', JSON.stringify(planned))
  assert.deepEqual(planned.ids, ['non-kernel-item'])
  // An unresolvable writer lease fails closed against its own stream only, never every unrelated stream.
  dag([job('writer', 'active', 'implement', null), job('audit', 'active', 'ops', null)])
  const [unrelated, ...none] = fx.drain('--dry-run')
  assert.deepEqual(none, [])
  assert.equal(unrelated.status, 'planned', JSON.stringify(unrelated))
  assert.deepEqual(unrelated.ids, ['kernel-item', 'non-kernel-item'])
  dag([
    job('kernel-item', 'active', 'implement', null),
    job('non-kernel-item', 'active', 'implement', null),
  ])
  const blocked = fx.drain('--dry-run')
  assert.deepEqual(
    blocked.map(event => [event.status, event.reason, event.blockedByLeaselessStream]),
    [['blocked', 'no-eligible-items', ['kernel-item', 'non-kernel-item']]],
  )
})

test('real CLI: a tick with no eligible item asks the read-only backfill (lock holder)', async t => {
  const fx = cliFixture(t, probeLine(16, 4 * GB_KB))
  fx.queue(2, 6)
  writeFileAtomic(fx.backlog, '')
  // Without council inputs the gate can only yield: the backfill stays silent.
  const quiet = fx.drain()
  assert.deepEqual(
    quiet.map(event => [event.status, event.reason]),
    [['blocked', 'no-eligible-items']],
  )
  writeFileSync(join(fx.dir, 'priorities.md'), '## Plan C1 fixture\n- [ ] open item\n')
  const [, backfill, ...rest] = fx.drain()
  assert.deepEqual(rest, [])
  // A saturated fleet never reaches the gate (no tree scan, no spawn).
  assert.equal(backfill.status, 'readonly-backfill')
  assert.equal(backfill.outcome, 'low-headroom')
  assert.ok(backfill.headroomRatio < READONLY_BACKFILL_HEADROOM_RATIO)
  assert.equal(existsSync(join(fx.dir, 'drainer-readonly-backfill')), false)
})

// ---------------------------------------------------------------------------------------------------------------
// Backfill singleton against stub gate / dispatcher scripts
// ---------------------------------------------------------------------------------------------------------------

const STUB_GATE = `import { appendFileSync, existsSync } from 'node:fs'
import { join } from 'node:path'
const dir = process.env.FIXTURE_DIR
const argv = process.argv.slice(2)
appendFileSync(join(dir, 'gate.calls'), JSON.stringify(argv) + '\\n')
const at = argv.indexOf('--record-bl-audit')
if (at >= 0) {
  appendFileSync(join(dir, 'recorded'), argv[at + 1] + '@' + argv[argv.indexOf('--sha') + 1] + '\\n')
  process.stdout.write(JSON.stringify({ recorded: argv[at + 1] }))
} else if (existsSync(join(dir, 'recorded'))) {
  process.stdout.write(JSON.stringify({ action: 'YIELD', reason: 'council_pipeline_full' }))
} else {
  const candidate = { subdir: 'discovery', files: 12, loc: 12000, regexHits: 260, wordlistSets: 3 }
  process.stdout.write(JSON.stringify({ action: 'AUTO_BL_AUDIT', recommendedCluster: 'discovery',
    researchRoom: '@coordinator', blAuditCandidates: [candidate] }))
}
`
const STUB_DISPATCH = `import { existsSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
const dir = process.env.FIXTURE_DIR
const argv = process.argv.slice(2)
writeFileSync(join(dir, 'dispatch.argv'), JSON.stringify(argv))
while (!existsSync(join(dir, 'release'))) await new Promise(r => setTimeout(r, 20))
if (!existsSync(join(dir, 'fail'))) writeFileSync(argv[argv.indexOf('--out') + 1], 'ranked findings\\n')
`

function backfillFixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'drainer-backfill-'))
  const repo = join(dir, 'repo')
  const state = join(dir, 'state')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  mkdirSync(state)
  writeFileSync(join(repo, 'scripts/next-council-gate.mjs'), STUB_GATE)
  writeFileSync(join(repo, 'scripts/kovo-dispatch.mjs'), STUB_DISPATCH)
  const git = (...args: string[]) =>
    execFileSync('git', ['-C', repo, ...args], {
      encoding: 'utf8',
      env: { ...process.env, GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1' },
    }).trim()
  git('init', '-q')
  git('add', '.')
  git('-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-qm', 'fixture')
  const sha = git('rev-parse', 'HEAD')
  const env = { ...process.env, FIXTURE_DIR: dir }
  t.after(async () => {
    writeFileSync(join(dir, 'release'), '')
    await setTimeout(60)
    rmSync(dir, { recursive: true, force: true })
  })
  const paths = { stateDir: state, repoDir: repo, redLock: join(state, 'main-red.lock') }
  const gateCalls = () =>
    existsSync(join(dir, 'gate.calls'))
      ? readFileSync(join(dir, 'gate.calls'), 'utf8').trim().split('\n').length
      : 0
  const finish = async (pid: number) => {
    writeFileSync(join(dir, 'release'), '')
    while (pidAlive(pid)) await setTimeout(20)
    rmSync(join(dir, 'release'))
  }
  return { dir, state, sha, env, paths, gateCalls, finish }
}

const roomy = { nodes: async () => [node('kovo-worker-1')], leases: [], now: NOW }

test('backfill: AUTO_BL_AUDIT spawns one read-only research audit, singleton while live, settles via the gate', async t => {
  const fx = backfillFixture(t)
  const backfill = createReadonlyBackfill(fx.paths, fx.env)
  assert.equal((await backfill.check(roomy)).outcome, 'no-council-inputs')
  writeFileSync(join(fx.state, 'priorities.md'), '## Plan C1 fixture\n')
  const low = await backfill.check({ ...roomy, nodes: async () => [saturated] })
  assert.equal(low.outcome, 'low-headroom')
  assert.equal(fx.gateCalls(), 0)

  const first = await backfill.check(roomy)
  assert.equal(first.outcome, 'spawned')
  assert.ok(first.outcome === 'spawned')
  assert.equal(first.cluster, 'discovery')
  assert.equal(first.sha, fx.sha)
  while (!existsSync(join(fx.dir, 'dispatch.argv'))) await setTimeout(20)
  const argv: string[] = JSON.parse(readFileSync(join(fx.dir, 'dispatch.argv'), 'utf8'))
  assert.equal(argv[argv.indexOf('--mode') + 1], 'research')
  for (const coding of [
    '--dag',
    '--auto-merge',
    '--allow-kernel',
    '--kernel-review',
    '--promote-main',
  ])
    assert.equal(argv.includes(coding), false, coding)
  const promptFile = argv[argv.indexOf('--prompt-file') + 1]!
  const [lint] = lintDispatchJobs([{ stream: first.stream, promptFile }], {
    isClaudeJob: () => true,
    readFile: path => readFileSync(path, 'utf8'),
  }).jobs
  assert.notEqual(lint?.status, 'fail')

  // A live audit holds the singleton for this drainer and any other one; neither re-asks the gate.
  const calls = fx.gateCalls()
  assert.deepEqual(await backfill.check(roomy), {
    outcome: 'active',
    pid: first.pid,
    settled: null,
  })
  const sibling = createReadonlyBackfill(fx.paths, fx.env)
  assert.equal((await sibling.check(roomy)).outcome, 'active')
  assert.equal(fx.gateCalls(), calls)

  await fx.finish(first.pid)
  const settled = await backfill.check(roomy)
  assert.deepEqual(settled.settled, { cluster: 'discovery', sha: fx.sha, status: 'recorded' })
  assert.equal(readFileSync(join(fx.dir, 'recorded'), 'utf8'), `discovery@${fx.sha}\n`)
  assert.equal(settled.outcome, 'yield')
  const cached = await backfill.check(roomy)
  assert.deepEqual(cached, {
    outcome: 'yield',
    action: 'YIELD',
    reason: 'council_pipeline_full',
    cached: true,
    settled: null,
  })
  assert.equal(fx.gateCalls(), calls + 2) // record + one evaluation; the cached yield never re-ran the gate
})

test('backfill: a run that leaves no report holds its cluster at that HEAD instead of respawning', async t => {
  const fx = backfillFixture(t)
  writeFileSync(join(fx.state, 'priorities.md'), '## Plan C1 fixture\n')
  writeFileSync(join(fx.dir, 'fail'), '')
  const backfill = createReadonlyBackfill(fx.paths, fx.env)
  const first = await backfill.check(roomy)
  assert.ok(first.outcome === 'spawned')
  await fx.finish(first.pid)
  const after = await backfill.check(roomy)
  assert.deepEqual(after.settled, { cluster: 'discovery', sha: fx.sha, status: 'no-report' })
  assert.deepEqual(
    {
      outcome: after.outcome,
      ...(after.outcome === 'held-after-failure' ? { c: after.cluster } : {}),
    },
    { outcome: 'held-after-failure', c: 'discovery' },
  )
  assert.equal(existsSync(join(fx.dir, 'recorded')), false)
  assert.equal((await backfill.check(roomy)).outcome, 'held-after-failure')
})
