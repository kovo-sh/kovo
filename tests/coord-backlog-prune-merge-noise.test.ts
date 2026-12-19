import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import test from 'node:test'
import { defaultBacklogPath, readBacklog, type BacklogItem } from '../scripts/lib/coord-backlog.mts'

const CLI = join(import.meta.dirname, '../scripts/coord-backlog.mts')
const before = (hours: number) => new Date(Date.now() - hours * 3_600_000).toISOString()

function fixture(t: { after(fn: () => void): void }) {
  const cwd = mkdtempSync(join(tmpdir(), 'coord-backlog-prune-'))
  t.after(() => rmSync(cwd, { recursive: true, force: true }))
  const file = join(cwd, 'backlog.jsonl')
  const cli = (...args: string[]) => {
    const result = spawnSync(process.execPath, [CLI, ...args, '--file', file], {
      cwd,
      encoding: 'utf8',
    })
    assert.equal(result.signal, null)
    return result
  }
  return {
    cwd,
    file,
    seed: (rows: BacklogItem[]) =>
      writeFileSync(file, rows.map(i => `${JSON.stringify(i)}\n`).join('')),
    cli,
    run: (...args: string[]) => {
      const result = cli(...args)
      assert.equal(result.status, 0, result.stderr)
      return result.stdout
    },
  }
}

function noise(id: string, hours: number, file: string, shard: number): BacklogItem {
  const at = before(hours)
  const label = `status="GATE_FAILED" phases=fast behavioral suites shard ${shard}/4 message="gate failed" test=${JSON.stringify(file)}`
  return {
    id,
    status: 'open',
    createdAt: at,
    updatedAt: at,
    source: 'merge-train',
    track: 'systemic',
    priority: 'p1',
    urgency: 'pull',
    files: [file],
    ref: `merge-train-failure-class:${id}`,
    summary: `Systemic fix: merge failure class ${id} hit ${shard + 2} branches in 24h (${label})`,
  }
}

function input({
  status: _status,
  createdAt: _created,
  updatedAt: _updated,
  ...item
}: BacklogItem) {
  return JSON.stringify(item)
}

test('add deduplicates shard variants by normalized target and failure signature', t => {
  const f = fixture(t)
  const first = noise('first', 2, 'tests/shared.test.ts', 1)
  const again = noise('again', 1, 'tests/shared.test.ts', 2)
  first.summary = first.summary.replace('gate failed', 'gate failed; log: <path>')
  again.summary = again.summary.replace('gate failed', 'gate failed @<host>; log: <path>')
  assert.match(f.run('add', '--json', input(first)), /^added first /)
  assert.match(
    f.run('add', '--json', input({ ...again, files: ['./tests/shared.test.ts'] })),
    /^deduped first /,
  )
  const different = noise('different', 1, 'tests/shared.test.ts', 3)
  different.summary = different.summary.replace('gate failed', 'assertion failed')
  assert.match(f.run('add', '--json', input(different)), /^added different /)
  const otherFile = noise('other-file', 1, 'tests/other.test.ts', 4)
  assert.match(f.run('add', '--json', input(otherFile)), /^added other-file /)
  assert.deepEqual(
    readBacklog(f.file).map(i => i.id),
    ['first', 'different', 'other-file'],
  )
})

function greenMain(cwd: string): string {
  const git = (args: string[], at = before(48)) =>
    execFileSync(
      'git',
      [
        '-c',
        'core.hooksPath=/dev/null',
        '-c',
        'user.name=Backlog test',
        '-c',
        'user.email=backlog@example.invalid',
        ...args,
      ],
      {
        cwd,
        encoding: 'utf8',
        env: { ...process.env, GIT_COMMITTER_DATE: at, GIT_AUTHOR_DATE: at },
      },
    ).trim()
  git(['init', '-q'])
  const tree = git(['mktree'])
  const sha = git(['commit-tree', tree, '-m', 'Green merge'])
  git([
    'notes',
    '--ref=refs/notes/merge-gate',
    'add',
    '-m',
    `merge-gate: PASS ${'a'.repeat(64)} ${tree}`,
    sha,
  ])
  const unstamped = git(['commit-tree', tree, '-p', sha, '-m', 'An unstamped main tip'], before(12))
  git(['update-ref', 'refs/remotes/origin/main', unstamped])
  return sha
}

test('prune previews and closes only old duplicate or green-superseded open test classes', t => {
  const f = fixture(t)
  const green = greenMain(f.cwd)
  const nonTest = noise('non-test-class', 72, 'tests/green.test.ts', 1)
  nonTest.summary = nonTest.summary.replace('test="tests/green.test.ts"', 'checks=check-clones')
  const rows = [
    noise('superseded', 72, 'tests/green.test.ts', 1),
    noise('older-duplicate', 36, 'tests/repeat.test.ts', 1),
    noise('newest', 26, 'tests/repeat.test.ts', 2),
    noise('fresh', 1, 'tests/fresh.test.ts', 1),
    { ...noise('refreshed', 72, 'tests/refreshed.test.ts', 1), updatedAt: before(2) },
    { ...noise('claimed', 72, 'tests/claimed.test.ts', 1), status: 'claimed', claimedBy: 'worker' },
    { ...noise('done', 72, 'tests/done.test.ts', 1), status: 'done' },
    { ...noise('c60', 72, 'tests/green.test.ts', 1), track: 'c60' },
    { ...noise('infra', 72, 'tests/green.test.ts', 1), track: 'infra' },
    { ...noise('systemic', 72, 'tests/green.test.ts', 1), source: 'qa' },
    {
      ...noise('real-systemic', 72, 'tests/green.test.ts', 1),
      ref: 'root-cause',
      summary: 'Fix the runner',
    },
    nonTest,
  ] as const satisfies readonly BacklogItem[]
  f.seed([...rows])
  const beforePrune = readFileSync(f.file, 'utf8')
  const prune = 'prune-stale-merge-noise'
  const preview = f.run(prune, '--dry-run')
  assert.match(preview, /^would close 2 /)
  assert.equal(f.run(prune), preview)
  assert.equal(f.cli(prune, '--apply', '--dry-run').status, 2)
  assert.equal(f.cli(prune, '--older-than-hours', '-1').status, 2)
  assert.match(f.run(prune, '--older-than-hours', '60'), /^would close 1 /)
  assert.equal(readFileSync(f.file, 'utf8'), beforePrune)

  assert.match(f.run(prune, '--apply'), /^closed 2 /)
  const [superseded, duplicate, ...untouched] = readBacklog(f.file)
  assert.equal(superseded.status, 'done')
  assert.equal(
    superseded.resolutionNote,
    `Stale merge failure class superseded by green main commit ${green}`,
  )
  assert.equal(superseded.landedSha, undefined)
  assert.equal(duplicate.status, 'done')
  assert.match(duplicate.resolutionNote ?? '', /represented by newest/)
  assert.deepEqual(untouched, rows.slice(2))
  assert.match(f.run('list', '--status', 'done'), /represented by newest/)
  const afterPrune = readFileSync(f.file, 'utf8')
  assert.match(f.run(prune, '--apply'), /^closed 0 /)
  assert.equal(readFileSync(f.file, 'utf8'), afterPrune)
})

test('prune closes a green-superseded class filed by the real merge-train producer', async t => {
  const repo = join(import.meta.dirname, '..')
  const lib = (name: string) => import(pathToFileURL(join(repo, 'scripts/lib', name)).href)
  const queue = await lib('merge-train-queue.mjs')
  const { sweepOrphanRepairs } = await lib('merge-train-orphan-sweep.mts')
  const f = fixture(t)
  const green = greenMain(f.cwd)
  const state = realpathSync(mkdtempSync(join(tmpdir(), 'coord-backlog-prune-producer-')))
  t.after(() => rmSync(state, { recursive: true, force: true }))
  const queueFile = join(state, 'merge-train-queue.json')
  const flaky = 'tests/live-coupled.test.ts'
  let clock = Date.now()
  for (const [n, branch] of ['agents/alpha', 'agents/beta', 'agents/gamma'].entries()) {
    const sha = String(n + 1).padStart(40, 'c')
    const logPath = join(state, `gate-${n}.log`)
    const log = ['-- FAIL fast behavioral suites (last 40 log lines)', `   | not ok 1 - ${flaky}`]
    writeFileSync(
      logPath,
      [...log, 'worker-gate: FAILED_PHASES=fast behavioral suites', ''].join('\n'),
    )
    queue.enqueueBranch({ branch, sha }, { file: queueFile })
    queue.markFailed(branch, sha, { file: queueFile, status: 'GATE_FAILED', reason: 'gate failed' })
    clock += 1_000
    queue.withQueue(
      queueFile,
      (q: { entries: { branch: string; logPath: string; updatedAt: string }[] }) => {
        Object.assign(
          q.entries.find(e => e.branch === branch)!,
          {
            logPath,
            updatedAt: new Date(clock).toISOString(),
          },
        )
      },
    )
  }
  sweepOrphanRepairs({
    file: queueFile,
    env: { KOVO_STATE_DIR: state },
    repo,
    intervalMs: 60_000,
    now: () => clock + 1,
    say: () => {},
    processTable: () => [],
    acquireClaim: () => null,
  })
  const filed = readBacklog(defaultBacklogPath({ KOVO_STATE_DIR: state }))
  assert.equal(filed.length, 1, 'the producer files one class for the repeated test failure')
  assert.ok(filed[0].summary.includes(`test=${JSON.stringify(flaky)}`), filed[0].summary)
  // Only the timestamps age: the producer's summary, files and ref reach prune verbatim.
  f.seed([{ ...filed[0], createdAt: before(72), updatedAt: before(72) }])
  assert.match(f.run('prune-stale-merge-noise', '--apply'), /^closed 1 /)
  const [closed] = readBacklog(f.file)
  assert.equal(closed.status, 'done')
  assert.equal(
    closed.resolutionNote,
    `Stale merge failure class superseded by green main commit ${green}`,
  )
})

test('next picks regular work before same-priority merge failure classes even on a hot file', t => {
  const f = fixture(t)
  const hot = noise('hot', 72, 'tests/hot.test.ts', 1)
  f.seed([
    hot,
    noise('hot-duplicate', 48, 'tests/hot.test.ts', 2),
    noise('cold-noise', 24, 'tests/noise.test.ts', 1),
    { ...noise('p0-noise', 24, 'tests/urgent.test.ts', 1), priority: 'p0' },
    { ...hot, id: 'c60', track: 'c60', summary: 'Hot file follow-up' },
    { ...noise('infra', 18, 'lib/infra.ts', 1), track: 'infra', summary: 'Check the runner' },
    {
      ...noise('systemic', 12, 'lib/systemic.ts', 1),
      ref: 'root-cause',
      summary: 'Fix the shared logger',
    },
  ])
  const next = JSON.parse(f.run('next', '--json')) as BacklogItem[]
  assert.deepEqual(
    next.map(i => i.id),
    ['p0-noise', 'c60', 'infra', 'systemic', 'cold-noise'],
  )
})
