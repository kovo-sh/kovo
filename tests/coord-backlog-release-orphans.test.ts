/**
 * Abandoned coord-backlog claims: `release` reopens a named claim, `reconcile-orphans` closes or reopens the claims
 * nothing owns any more. Real CLI over a real git repo, merge-train queue and DAG-run descriptor in a temp state dir.
 * The merge-log quarry files its rows into the same store.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { type TestContext, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { bootIdentity } from '../scripts/lib/boot-safe-lock.mts'
import { type BacklogItem, readBacklog } from '../scripts/lib/coord-backlog.mts'
import { runNode } from './helpers/drainer-fixture.ts'

const CLI = fileURLToPath(new URL('../scripts/coord-backlog.mts', import.meta.url))
const QUARRY = fileURLToPath(new URL('../scripts/test-tail-and-flake-quarry.mts', import.meta.url))
const OLD = '2026-01-01T00:00:00.000Z'
const NEW = '2026-02-01T00:00:00.000Z'
const BEFORE = ['--before', '2026-01-15']
const LIVE = 'src/live.ts'
/** Committed on main, then deleted. */
const GONE = 'src/old/gone.ts'
/** Never committed anywhere. */
const PLANNED = 'src/planned.ts'

const claimed = (id: string, files: string[], over: Partial<BacklogItem> = {}): BacklogItem => ({
  ...{ id, source: 'qa', track: 'systemic', priority: 'p2', urgency: 'pull', files, summary: id },
  ...{ status: 'claimed', claimedBy: 'old-drainer', createdAt: OLD, updatedAt: OLD },
  ...over,
})

function fixture(t: TestContext, items: readonly BacklogItem[]) {
  const root = mkdtempSync(join(tmpdir(), 'backlog-orphans-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const state = join(root, 'state')
  const store = join(state, 'coord-backlog.jsonl')
  const put = (path: string, text: string) => {
    mkdirSync(dirname(path), { recursive: true })
    writeFileSync(path, text)
  }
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
  }
  put(join(repo, LIVE), 'export {}\n')
  put(join(repo, GONE), 'export {}\n')
  git('init', '-q', '-b', 'main')
  git('add', '.')
  git('commit', '-q', '-m', 'init')
  git('rm', '-q', GONE)
  git('commit', '-q', '-m', 'drop')
  put(store, items.map(i => `${JSON.stringify(i)}\n`).join(''))
  return {
    root,
    state,
    git,
    commitFile: (path: string) => {
      put(join(repo, path), 'export {}\n')
      git('add', path)
      git('commit', '-q', '-m', `add ${path}`)
    },
    text: () => readFileSync(store, 'utf8'),
    row: (id: string) => readBacklog(store).find(i => i.id === id),
    queue: (entries: readonly { branch: string; state: string }[]) =>
      put(
        join(state, 'merge-train-queue.json'),
        JSON.stringify({ schema: 'kovo.merge-train-queue/v1', entries }),
      ),
    dagRun: (meta: string) =>
      put(join(state, 'dag-runs', `20260101T000000-${process.pid}-abcdef`, 'meta.json'), meta),
    run: (...args: string[]) =>
      runNode(
        t,
        [CLI, ...args],
        { ...process.env, HOME: root, KOVO_STATE_DIR: state, KOVO_GATE_STATE_DIR: state },
        repo,
      ),
  }
}

/** A live DAG run (owned by this test process) with one active node for `stream`. */
const liveDag = (stream: string): string =>
  JSON.stringify({
    ...{ version: 1, runId: 'r', pid: process.pid, owner: bootIdentity(process.pid), startTs: 0 },
    ...{ repo: '/r', ownerRoom: null, baseRef: 'main', waveTitle: 'w', appendDeadlineTs: null },
    ...{ closed: false, closedTs: null },
    nodes: [{ id: stream, stream, status: 'active', lease: [LIVE], dependsOn: [] }],
  })

test('release reopens a claimed row for its claimer, or for anyone with --all-claimers', async t => {
  const f = fixture(t, [claimed('a', [LIVE]), claimed('b', [LIVE])])
  const before = f.text()
  for (const args of [['a'], ['a', '--by', 'old-drainer', '--all-claimers'], ['a', '--by', 'x']])
    assert.equal((await f.run('release', ...args)).code, 2, args.join(' '))
  assert.equal(f.text(), before)

  const r = await f.run('release', 'a', '--by', 'old-drainer')
  assert.equal(r.code, 0, r.stderr)
  assert.equal(r.stdout, 'open a\n')
  assert.equal(f.row('a')?.status, 'open')
  assert.equal(f.row('a')?.claimedBy, undefined)
  assert.equal(f.row('b')?.status, 'claimed')
  assert.equal((await f.run('release', 'b', '--all-claimers')).code, 0)
  assert.equal(f.row('b')?.status, 'open')
  assert.equal(
    (await f.run('release', 'b', '--all-claimers')).code,
    2,
    'an open row is not a claim',
  )
})

test('reconcile-orphans --dry-run prints the plan and writes nothing', async t => {
  const f = fixture(t, [claimed('gone', [GONE]), claimed('kept', [GONE, LIVE])])
  const before = f.text()
  const r = await f.run('reconcile-orphans', ...BEFORE, '--dry-run')
  assert.equal(r.code, 0, r.stderr)
  assert.equal(
    r.stdout,
    'would close 1 orphaned claims (reason: missing_files): gone\n' +
      'would reopen 1 orphaned claims (reason: no live owner): kept\n' +
      'kept 0 claimed\n',
  )
  assert.equal(f.text(), before)
})

test('reconcile-orphans settles orphans and never touches an owned or newer claim', async t => {
  const owned = ['branch', 'followup', 'remote', 'dag', 'ticket', 'landed']
  const f = fixture(t, [
    claimed('gone', [GONE]),
    claimed('kept', [LIVE]),
    claimed('dir', ['src']),
    claimed('dropped', [LIVE]),
    claimed('newer', [GONE], { updatedAt: NEW }),
    claimed('open', [GONE], { status: 'open' }),
    // Files gone: only the owner keeps these rows from closing.
    ...owned.map(id => claimed(id, [GONE])),
  ])
  f.git('branch', 'agents/branch')
  f.git('branch', 'agents/followup-r2')
  f.git('update-ref', 'refs/remotes/origin/agents/remote', 'HEAD')
  f.dagRun(liveDag('dag'))
  f.queue([
    { branch: 'agents/ticket', state: 'queued' },
    { branch: 'agents/landed', state: 'landed' },
    { branch: 'agents/dropped', state: 'superseded' },
  ])
  const untouched = ['newer', 'open', ...owned]
  const before = untouched.map(f.row)

  const r = await f.run('reconcile-orphans', ...BEFORE, '--json')
  assert.equal(r.code, 0, r.stderr)
  assert.deepEqual(JSON.parse(r.stdout), {
    dryRun: false,
    closed: ['gone'],
    reopened: ['kept', 'dir', 'dropped'],
    held: [
      { id: 'newer', reason: 'newer_claim' },
      { id: 'branch', reason: 'live_branch' },
      { id: 'followup', reason: 'live_branch' },
      { id: 'remote', reason: 'live_branch' },
      { id: 'dag', reason: 'live_dag' },
      { id: 'ticket', reason: 'merge_ticket' },
      { id: 'landed', reason: 'landed_ticket' },
    ],
  })
  assert.equal(f.row('gone')?.status, 'done')
  assert.match(f.row('gone')?.resolutionNote ?? '', /^missing_files\b/)
  for (const id of ['kept', 'dir', 'dropped']) {
    assert.equal(f.row(id)?.status, 'open')
    assert.equal(f.row(id)?.claimedBy, undefined)
  }
  assert.deepEqual(untouched.map(f.row), before)
})

test('reconcile-orphans closes a claim whose file main deleted', async t => {
  const f = fixture(t, [
    claimed('file', [GONE]),
    claimed('dir', ['src/old']),
    claimed('mixed', [PLANNED, GONE]),
  ])
  const r = await f.run('reconcile-orphans', ...BEFORE, '--json')
  assert.equal(r.code, 0, r.stderr)
  assert.deepEqual(JSON.parse(r.stdout).closed, ['file', 'dir', 'mixed'])
  for (const id of ['file', 'dir', 'mixed']) {
    assert.equal(f.row(id)?.status, 'done')
    assert.match(f.row(id)?.resolutionNote ?? '', /^missing_files\b/)
  }
})

test('reconcile-orphans reopens a claim on planned files main never had', async t => {
  const sideOnly = 'src/side-only.ts'
  const f = fixture(t, [claimed('planned', [PLANNED]), claimed('side', [sideOnly])])
  // Added and removed inside a merged side branch: main itself never had the file.
  f.git('checkout', '-q', '-b', 'side')
  f.commitFile(sideOnly)
  f.git('rm', '-q', sideOnly)
  f.git('commit', '-q', '-m', 'drop side file')
  f.git('checkout', '-q', 'main')
  f.git('merge', '-q', '--no-ff', '-m', 'merge side', 'side')

  const r = await f.run('reconcile-orphans', ...BEFORE)
  assert.equal(r.code, 0, r.stderr)
  assert.match(
    r.stdout,
    /^closed 0 .*\nreopened 2 orphaned claims \(reason: no live owner\): planned, side\n/,
  )
  for (const id of ['planned', 'side']) {
    assert.equal(f.row(id)?.status, 'open')
    assert.equal(f.row(id)?.claimedBy, undefined)
    assert.equal(f.row(id)?.resolutionNote, undefined)
  }
})

test('--close-missing-only leaves claims with surviving or planned files claimed', async t => {
  const f = fixture(t, [
    claimed('gone', [GONE]),
    claimed('kept', [LIVE]),
    claimed('planned', [PLANNED]),
  ])
  const r = await f.run('reconcile-orphans', ...BEFORE, '--close-missing-only')
  assert.equal(r.code, 0, r.stderr)
  assert.match(
    r.stdout,
    /^closed 1 .*: gone\nreopened 0 .*\nkept 2 claimed\n {2}kept {2}files_present\n {2}planned {2}files_never_on_main\n$/,
  )
  assert.equal(f.row('gone')?.status, 'done')
  assert.equal(f.row('kept')?.status, 'claimed')
  assert.equal(f.row('planned')?.status, 'claimed')
})

test('reconcile-orphans refuses a missing or bad cutoff and unreadable owner evidence', async t => {
  const f = fixture(t, [claimed('gone', [GONE])])
  const before = f.text()
  for (const args of [[], ['--before', 'yesterday'], ['--before', '9999-01-01']])
    assert.equal((await f.run('reconcile-orphans', ...args)).code, 2, args.join(' '))
  f.dagRun('{')
  assert.equal(
    (await f.run('reconcile-orphans', ...BEFORE)).code,
    1,
    'a live writer may own the claim',
  )
  assert.equal(f.text(), before)
})

test('the merge-log quarry reports slow tests and repeat flakes but files only the flakes', async t => {
  const logs = mkdtempSync(join(tmpdir(), 'quarry-logs-'))
  t.after(() => rmSync(logs, { recursive: true, force: true }))
  const slow = 'tests/slow-example.test.ts'
  const flake = 'tests/flake-example.test.ts'
  for (const [index, branch] of ['agents_a', 'agents_b'].entries())
    writeFileSync(
      join(logs, `merge-batch-${index + 1}-${branch}-1.log`),
      `GATE_FILE_MS ${JSON.stringify({ [slow]: 9000, [flake]: 100 })}\nFLAKE_RETRY_FAIL: ${flake}\n`,
    )
  const f = fixture(t, [])
  const r = await runNode(
    t,
    [QUARRY, '--logs-dir', logs, '--file-backlog', '--json'],
    { ...process.env, HOME: f.root, KOVO_STATE_DIR: f.state, KOVO_GATE_STATE_DIR: f.state },
    f.root,
  )
  assert.equal(r.code, 0, r.stderr)
  const report = JSON.parse(r.stdout) as { testFile: string; slow: boolean; flaky: boolean }[]
  assert.deepEqual(
    report.map(({ testFile, slow, flaky }) => ({ testFile, slow, flaky })),
    [
      { testFile: flake, slow: false, flaky: true },
      { testFile: slow, slow: true, flaky: false },
    ],
  )
  const rows = readBacklog(join(f.state, 'coord-backlog.jsonl'))
  assert.deepEqual(
    rows.map(row => row.files),
    [[flake]],
  )
  assert.match(rows[0].id, /^flake-test-[0-9a-f]{32}$/)
})
