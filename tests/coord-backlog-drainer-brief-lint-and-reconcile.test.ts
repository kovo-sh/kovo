import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import test from 'node:test'
import type { TestContext } from 'node:test'
import { planWave, reconcileMergedClaims } from '../scripts/lib/coord-backlog-drainer.mts'
import { readBacklog, writeFileAtomic } from '../scripts/lib/coord-backlog.mts'
import type { BacklogItem } from '../scripts/lib/coord-backlog.mts'
import { suiteStateEnv } from '../scripts/lib/kovo-state-dir.mts'
import { queuePath } from '../scripts/lib/merge-train-queue.mjs'

const ROOT = join(import.meta.dirname, '..')
const CLI = join(ROOT, 'scripts/coord-backlog-drainer.mts')
const now = '2026-12-01T00:00:00.000Z'
const item = (id: string, options: Partial<BacklogItem> = {}): BacklogItem => ({
  id,
  source: 'defensive-qa',
  track: 'qa',
  priority: 'p1',
  urgency: 'pull',
  summary: 'Check the fixture contracts.',
  files: [`notes/${id}.md`],
  status: 'open',
  createdAt: now,
  updatedAt: now,
  ...options,
})
const GB_KB = 1024 * 1024
const node = (name: string, local: boolean) => ({
  name,
  host: name,
  online: true,
  local,
  interactive: local,
  hasClaude: true,
  hasDocker: true,
  hasCodex: local,
  load1: 0.5,
  load5: 0.5,
  nproc: 16,
  memTotalKb: 64 * GB_KB,
  memAvailKb: 56 * GB_KB,
})
const idleFleet = {
  red: false,
  trainStall: { stalled: false, reasons: [] },
  liveWip: 0,
  busyJobs: [],
  starting: [],
  unleased: [],
  pool: { leases: [], lastPlacedAt: {}, gateDemand: null },
  p0Streams: [],
  sprintLock: { kind: 'inactive' as const },
  subsystemLocks: {
    lockDir: '/nonexistent/subsystem-locks',
    queuePath: '/nonexistent/q.json',
    owner: 'coord-backlog-drainer',
    pid: process.pid,
  },
}
const config = {
  maxWip: Infinity,
  repoDir: ROOT,
  stateDir: join(tmpdir(), 'unused-drainer-lint-plan'),
  probe: async () => [node('kovo-worker-1', false), node('local', true)],
  now: Date.parse('2026-12-13T00:00:00.000Z'),
}
// Execution context ("Run", "curl") + a wording finding: the dispatcher's brief lint rejects this text.
const BAD_BRIEF = '# Stream\n\nRun curl against the fixture with the payload.\n'
const GOOD_BRIEF = '# Stream\n\nRun the targeted contract test for the fixture.\n'
const writeBacklog = (file: string, items: BacklogItem[]) =>
  writeFileAtomic(file, items.map(row => `${JSON.stringify(row)}\n`).join(''))
const scratch = (t: TestContext) => {
  const dir = mkdtempSync(join(tmpdir(), 'drainer-lint-reconcile-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}
const NO_QUEUE = '/nonexistent/merge-train-queue.json' // no train records: git ancestry alone
const GIT_ENV = {
  ...process.env,
  // Commits postdate every fixture item's `createdAt` (the landed-on-main freshness bound) on any host clock.
  GIT_AUTHOR_DATE: '2026-12-02T00:00:00Z',
  GIT_COMMITTER_DATE: '2026-12-02T00:00:00Z',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_AUTHOR_NAME: 'fixture',
  GIT_AUTHOR_EMAIL: 'fixture@example.invalid',
  GIT_COMMITTER_NAME: 'fixture',
  GIT_COMMITTER_EMAIL: 'fixture@example.invalid',
}
const git = (dir: string, ...args: string[]) => {
  const result = spawnSync('git', ['-C', dir, ...args], { env: GIT_ENV, encoding: 'utf8' })
  assert.equal(result.status, 0, result.stderr)
  return result.stdout.trim()
}

test('one bad brief is skipped alone; healthy siblings (even a file-overlapping one) still plan', async t => {
  const dir = scratch(t)
  const bad = join(dir, 'bad.md')
  const good = join(dir, 'good.md')
  writeFileSync(bad, BAD_BRIEF)
  writeFileSync(good, GOOD_BRIEF)
  const items = [
    // Ranked first (p0) and file-overlapping `sibling`: it must never displace it from the wave.
    item('poison', { priority: 'p0', briefPath: bad, files: ['notes/shared.md'] }),
    item('sibling', { files: ['notes/shared.md'] }),
    item('authored', { briefPath: good }),
    item('generated'),
  ]
  const decision = await planWave(items, idleFleet, config)
  assert.equal(decision.status, 'planned', JSON.stringify(decision))
  const { wave } = decision
  assert.deepEqual(wave.items.map(row => row.id).sort(), ['authored', 'generated', 'sibling'])
  assert.deepEqual(wave.manifest.jobs.map(job => job.stream).sort(), [
    'authored',
    'generated',
    'sibling',
  ])
  assert.equal(wave.skippedBriefLint.length, 1)
  assert.equal(wave.skippedBriefLint[0]?.id, 'poison')
  assert.equal(wave.skippedBriefLint[0]?.file, bad)
  assert.match(wave.skippedBriefLint[0]?.reason ?? '', /^brief_lint: noun-offensive-input@L3/)

  const onlyBad = await planWave([items[0]!], idleFleet, config)
  assert.equal(onlyBad.status, 'blocked')
  assert.equal(onlyBad.reason, 'no-eligible-items')
  assert.deepEqual(
    'skippedBriefLint' in onlyBad ? onlyBad.skippedBriefLint?.map(s => s.id) : null,
    ['poison'],
  )
})

test('merged claims reconcile to done and free their file lease; unmerged claims stay', async t => {
  const repo = scratch(t)
  git(repo, 'init', '-q', '-b', 'main')
  git(repo, 'commit', '-q', '--allow-empty', '-m', 'root')
  // `landed` merged via the merge train subject; `batched` merged under another subject: both land by ancestry
  // (the landed-on-main primitive), and the reconciled sha is the landed branch tip.
  for (const id of ['landed', 'batched']) {
    git(repo, 'checkout', '-q', '-b', `agents/${id}`, 'main')
    git(repo, 'commit', '-q', '--allow-empty', '-m', `work ${id}`)
    git(repo, 'checkout', '-q', 'main')
    const subject =
      id === 'landed' ? 'Merge agents/landed (merge batch)' : 'Merge integration batch'
    git(repo, 'merge', '-q', '--no-ff', '-m', subject, `agents/${id}`)
  }
  // `fresh` was just cut from main (an ancestor with no landed work); `pending` has unmerged commits.
  git(repo, 'branch', 'agents/fresh', 'main')
  git(repo, 'checkout', '-q', '-b', 'agents/pending', 'main')
  git(repo, 'commit', '-q', '--allow-empty', '-m', 'work pending')
  git(repo, 'checkout', '-q', 'main')
  const landedSha = git(repo, 'rev-parse', 'agents/landed')
  const batchedTip = git(repo, 'rev-parse', 'agents/batched')

  const backlog = join(repo, 'state', 'coord-backlog.jsonl')
  const claimed = { status: 'claimed' as const, claimedBy: 'coord-backlog-drainer' }
  writeBacklog(backlog, [
    item('landed', { ...claimed, files: ['notes/shared.md'] }),
    item('batched', claimed),
    item('fresh', claimed),
    item('pending', claimed),
    item('landed-prefix', claimed), // `Merge agents/landed` must not close `landed-prefix`.
    item('next', { files: ['notes/shared.md'] }),
  ])
  const dry = reconcileMergedClaims(backlog, repo, { write: false, trainQueue: NO_QUEUE })
  assert.deepEqual(dry.reconciled, [
    { id: 'landed', sha: landedSha },
    { id: 'batched', sha: batchedTip },
  ])
  assert.equal(readBacklog(backlog)[0]?.status, 'claimed', 'dry-run never writes')

  const { items, reconciled } = reconcileMergedClaims(backlog, repo, {
    write: true,
    trainQueue: NO_QUEUE,
  })
  assert.deepEqual(reconciled, dry.reconciled)
  const status = (rows: BacklogItem[]) =>
    rows.map(row => [row.id, row.status, row.landedSha ?? null])
  const expected = [
    ['landed', 'done', landedSha],
    ['batched', 'done', batchedTip],
    ['fresh', 'claimed', null],
    ['pending', 'claimed', null],
    ['landed-prefix', 'claimed', null],
    ['next', 'open', null],
  ]
  assert.deepEqual(status(readBacklog(backlog)), expected)
  assert.deepEqual(status(items), expected)
  assert.deepEqual(
    reconcileMergedClaims(backlog, repo, { write: true, trainQueue: NO_QUEUE }).reconciled,
    [],
  )

  // The open item on the landed item's file now plans.
  const decision = await planWave(items, idleFleet, config)
  assert.equal(decision.status, 'planned', JSON.stringify(decision))
  assert.deepEqual(
    decision.wave.items.map(row => row.id),
    ['next'],
  )
})

test('zero-commit agents branches behind main never reconcile; merged and fast-forwarded work does', t => {
  const repo = scratch(t)
  git(repo, 'init', '-q', '-b', 'main')
  git(repo, 'commit', '-q', '--allow-empty', '-m', 'root')
  // `ghost` is a failed dispatch cut from the then-current main with zero commits of its own.
  git(repo, 'branch', 'agents/ghost', 'main')
  // `merged` carries real work and lands through a non-train merge subject (ancestry evidence).
  git(repo, 'checkout', '-q', '-b', 'agents/merged', 'main')
  git(repo, 'commit', '-q', '--allow-empty', '-m', 'work merged')
  git(repo, 'checkout', '-q', 'main')
  git(repo, 'commit', '-q', '--allow-empty', '-m', 'main moves')
  git(repo, 'merge', '-q', '--no-ff', '-m', 'Merge integration batch', 'agents/merged')
  // `ff` carries real work and lands by fast-forward: no merge commit names it at all.
  git(repo, 'checkout', '-q', '-b', 'agents/ff', 'main')
  git(repo, 'commit', '-q', '--allow-empty', '-m', 'work ff')
  git(repo, 'checkout', '-q', 'main')
  git(repo, 'merge', '-q', '--ff-only', 'agents/ff')
  git(repo, 'commit', '-q', '--allow-empty', '-m', 'main moves again')
  const tip = (id: string) => git(repo, 'rev-parse', `agents/${id}`)

  const backlog = join(repo, 'state', 'coord-backlog.jsonl')
  const claimed = { status: 'claimed' as const, claimedBy: 'coord-backlog-drainer' }
  writeBacklog(
    backlog,
    ['ghost', 'merged', 'ff'].map(id => item(id, claimed)),
  )
  const { reconciled } = reconcileMergedClaims(backlog, repo, { write: true, trainQueue: NO_QUEUE })
  assert.deepEqual(reconciled, [
    { id: 'merged', sha: tip('merged') },
    { id: 'ff', sha: tip('ff') },
  ])
  assert.deepEqual(
    readBacklog(backlog).map(row => [row.id, row.status]),
    [
      ['ghost', 'claimed'],
      ['merged', 'done'],
      ['ff', 'done'],
    ],
  )
})

test('real CLI: reconciles a train-landed claim, skips the bad brief, and releases claims on a dispatch exit 2', t => {
  const dir = scratch(t)
  // The CLI locates the checkout from its script path. Point both Git paths at the fixture's train-landed merge.
  const repo = join(dir, 'repo')
  mkdirSync(repo)
  git(repo, 'init', '-q', '-b', 'main')
  git(repo, 'commit', '-q', '--allow-empty', '-m', 'root')
  const mergedId = 'drainer-lint-landed'
  git(repo, 'checkout', '-q', '-b', `agents/${mergedId}`, 'main')
  git(repo, 'commit', '-q', '--allow-empty', '-m', `work ${mergedId}`)
  const landedTip = git(repo, 'rev-parse', 'HEAD')
  git(repo, 'checkout', '-q', 'main')
  git(
    repo,
    'merge',
    '-q',
    '--no-ff',
    '-m',
    `Merge agents/${mergedId} (merge batch)`,
    `agents/${mergedId}`,
  )
  // The merge daemon deletes landed branches: only the train's MERGED record below names the tip.
  git(repo, 'branch', '-q', '-D', `agents/${mergedId}`)

  const bin = join(dir, 'bin')
  mkdirSync(bin)
  writeFileSync(
    join(bin, 'ssh'),
    `#!/bin/sh\necho "0.1 0.1 16 ${64 * GB_KB} ${56 * GB_KB} 1 1"\n`,
    {
      mode: 0o700,
    },
  )
  // kovo-dispatch's pre-spawn rejection boundary: the dispatcher process exits 2 before starting any stream.
  const reject = join(dir, 'dispatch-rejects.mjs')
  writeFileSync(
    reject,
    "if (process.argv[1]?.endsWith('kovo-dispatch.mjs')) {\n" +
      "  process.stderr.write('[kovo-dispatch] fixture pre-spawn rejection\\n')\n" +
      '  process.exit(2)\n}\n',
  )
  const bad = join(dir, 'bad.md')
  writeFileSync(bad, BAD_BRIEF)
  const healthy = `drainer-lint-healthy-${process.pid}`
  const backlog = join(dir, 'coord-backlog.jsonl')
  writeBacklog(backlog, [
    item(mergedId, { status: 'claimed', claimedBy: 'coord-backlog-drainer' }),
    item('drainer-lint-poison', { priority: 'p0', briefPath: bad }),
    item(healthy),
  ])
  const env = {
    ...suiteStateEnv(dir),
    PATH: `${bin}:${process.env.PATH}`,
    HOME: dir,
    TMPDIR: dir,
    KOVO_TMPDIR: dir,
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    KOVO_WORKTREES_DIR: join(dir, 'worktrees'),
    KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'kovo-worker-1', host: 'drainer-fixture' }]),
    NODE_OPTIONS: `--import=${pathToFileURL(reject).href}`,
    GIT_DIR: join(repo, '.git'),
    GIT_WORK_TREE: repo,
  }
  // The merge train's MERGED record for that tip: the landing evidence even when the branch ref is gone.
  const landedTicket = {
    branch: `agents/${mergedId}`,
    sha: landedTip,
    state: 'landed',
    status: 'MERGED',
  }
  const queueDoc = { schema: 'kovo.merge-train-queue/v1', entries: [landedTicket] }
  writeFileAtomic(queuePath(env), JSON.stringify(queueDoc))
  const result = spawnSync(process.execPath, [CLI, '--once', '--json'], { env, encoding: 'utf8' })
  assert.equal(result.status, 2, result.stderr)
  const events = result.stdout
    .trim()
    .split('\n')
    .map(line => JSON.parse(line))
  assert.deepEqual(
    events.map(event => event.status),
    ['reconciled', 'skipped-brief-lint', 'dispatched', 'dispatch-failed'],
  )
  assert.deepEqual(events[0].reconciled, [{ id: mergedId, sha: landedTip }])
  assert.deepEqual(
    events[1].skippedBriefLint.map((s: { id: string }) => s.id),
    ['drainer-lint-poison'],
  )
  assert.deepEqual(events[2].ids, [healthy])
  assert.deepEqual(events[3].released, [healthy])
  assert.deepEqual(events[3].retained, [])
  assert.match(result.stderr, /Released unstarted claims/)
  assert.deepEqual(
    readBacklog(backlog).map(row => [
      row.id,
      row.status,
      row.claimedBy ?? null,
      row.landedSha ?? null,
    ]),
    [
      [mergedId, 'done', 'coord-backlog-drainer', landedTip],
      ['drainer-lint-poison', 'open', null, null],
      [healthy, 'open', null, null],
    ],
  )
})
