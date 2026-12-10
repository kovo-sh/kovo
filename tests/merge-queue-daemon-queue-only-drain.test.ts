/**
 * merge-queue-daemon.mjs `--drain` / `--daemon` consume ONLY merge-train queue tickets: local `agents/*`
 * branches are never discovered or enqueued, and parked (`failed` DROPPED) tickets are never re-armed.
 * Hermetic: temp git repo + temp queue/state dir, stub merge-batch gate (KOVO_MERGE_BATCH_GATE_CMD),
 * real daemon processes.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { spawnDisposable } from './helpers/disposable.ts'

const SCRIPTS = fileURLToPath(new URL('../scripts/', import.meta.url))
const DAEMON = join(SCRIPTS, 'merge-queue-daemon.mjs')
const q = await import(pathToFileURL(join(SCRIPTS, 'lib/merge-train-queue.mjs')).href)

type Ticket = { branch: string; sha: string; state: string; status: string | null }

function fixture(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-queue-only-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const state = join(root, 'state')
  mkdirSync(repo)
  const inherited = Object.entries(process.env).filter(([k]) => !/^(?:_?KOVO_|GIT_)/.test(k))
  const env: Record<string, string | undefined> = {
    ...Object.fromEntries(inherited),
    GIT_DIR: join(repo, '.git'),
    GIT_WORK_TREE: repo,
    GIT_AUTHOR_NAME: 'queue-only',
    GIT_AUTHOR_EMAIL: 'queue-only@test.local',
    GIT_COMMITTER_NAME: 'queue-only',
    GIT_COMMITTER_EMAIL: 'queue-only@test.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_TMPDIR: join(root, 'tmp'),
    KOVO_POOL_LEASES_PATH: join(root, 'pool-leases.json'),
    KOVO_GATE_CACHE_BYPASS: '1',
    KOVO_MERGE_AUTO_PUSH: '0',
    KOVO_MERGE_AUTO_SYNC_FARM: '0',
    KOVO_MERGE_BATCH_GATE_CMD: `echo gate >> ${JSON.stringify(join(root, 'gates'))}`,
    KOVO_MERGE_REMOTE_GATE: 'local',
    KOVO_MERGE_COALESCE_MS: '0',
    KOVO_NO_OPUS_REVIEW: '1',
  }
  // GIT_DIR / GIT_WORK_TREE isolate only the fixture's own git calls; the daemon resolves the repo from cwd.
  const daemonEnv = { ...env, GIT_DIR: undefined, GIT_WORK_TREE: undefined }
  const git = (args: string[], input?: string) => {
    const r = spawnSync('git', args, { cwd: repo, env, input, encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout.trim()
  }
  git(['init', '-q', '-b', 'main'])
  mkdirSync(join(repo, 'scripts'))
  writeFileSync(
    join(repo, 'scripts/kernel-manifest.json'),
    JSON.stringify({ version: 1, files: ['src/k.ts'] }),
  )
  git(['add', '-A'])
  const base = git(['commit-tree', git(['write-tree']), '-m', 'base'])
  git(['update-ref', 'refs/heads/main', base])
  git(['reset', '-q', '--hard', 'main'])
  const queueFile = join(state, 'merge-train-queue.json')
  const heads: Record<string, string> = {}
  for (const name of ['a', 'b', 'c', 'held']) {
    git(['read-tree', base])
    const blob = git(['hash-object', '-w', '--stdin'], `export const ${name} = 1\n`)
    git(['update-index', '--add', '--cacheinfo', `100644,${blob},src/waves/${name}.ts`])
    heads[name] = git(['commit-tree', git(['write-tree']), '-p', base, '-m', name])
    git(['update-ref', `refs/heads/agents/${name}`, heads[name]])
  }
  git(['read-tree', base])
  const enqueue = (name: string) =>
    q.enqueueBranch(
      { branch: `agents/${name}`, sha: heads[name], skipPreflightReview: true },
      { file: queueFile },
    )
  // A ticket parked by a human decision: failed + DROPPED on an OLDER main, so a discovery re-enqueue would re-arm it.
  enqueue('held')
  const queue = JSON.parse(readFileSync(queueFile, 'utf8'))
  Object.assign(queue.entries[0], {
    state: 'failed',
    status: 'DROPPED',
    reason: 'operator drop',
    failedMainSha: 'f'.repeat(40),
  })
  writeFileSync(queueFile, `${JSON.stringify(queue, null, 2)}\n`)
  const tickets = (): Ticket[] => q.readQueue(queueFile).entries
  const landed = (name: string) =>
    spawnSync('git', ['merge-base', '--is-ancestor', `agents/${name}`, 'main'], { cwd: repo, env })
      .status === 0
  return {
    root,
    repo,
    daemonEnv,
    enqueue,
    tickets,
    landed,
    held: () => tickets().find(e => e.branch === 'agents/held'),
  }
}

test('--drain lands exactly the queued ticket; never enqueues local agents/* branches or re-arms a DROPPED ticket', t => {
  const f = fixture(t)
  const heldBefore = f.held()
  f.enqueue('a')
  const r = spawnSync(process.execPath, [DAEMON, '--drain', '--json'], {
    cwd: f.repo,
    env: f.daemonEnv,
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
  const summary = JSON.parse(r.stdout.trim().split('\n').pop()!)
  assert.equal(summary.status, 'DRAINED', r.stdout)
  assert.deepEqual(
    summary.cycles.map((c: { dequeued: number; merged: string[] }) => [c.dequeued, c.merged]),
    [[1, ['agents/a']]],
  )
  assert.deepEqual(
    f
      .tickets()
      .map(e => e.branch)
      .sort(),
    ['agents/a', 'agents/held'],
    'queue gained no entries',
  )
  assert.deepEqual(f.held(), heldBefore, 'the DROPPED ticket is untouched')
  assert.ok(f.landed('a'))
  for (const b of ['b', 'c', 'held']) assert.ok(!f.landed(b), `${b} was never merged`)
  assert.equal(readFileSync(join(f.root, 'gates'), 'utf8'), 'gate\n')
})

test('--daemon wakes on a ticket appended after start, lands only it, and exits 0 on SIGTERM', async t => {
  const f = fixture(t)
  const heldBefore = f.held()
  // A huge interval: only the queue-file watcher can wake the consumer inside the test budget.
  // Own process group, killed by t.after even if an assertion fails first.
  const { child: d } = spawnDisposable(
    t,
    process.execPath,
    [DAEMON, '--daemon', '--interval', '3600', '--json'],
    {
      cwd: f.repo,
      env: f.daemonEnv,
      stdio: ['ignore', 'pipe', 'pipe'],
    },
  )
  let out = ''
  let err = ''
  d.stdout!.on('data', (c: Buffer) => (out += c))
  d.stderr!.on('data', (c: Buffer) => (err += c))
  const closed = new Promise<number | null>(r => d.on('close', r))
  for (let i = 0; i < 200 && !err.includes('daemon started'); i++) await delay(10)
  assert.match(err, /daemon started \(queued-only/)
  assert.deepEqual(
    f.tickets().map(e => e.branch),
    ['agents/held'],
    'startup discovered nothing',
  )

  f.enqueue('c')
  for (let i = 0; i < 400 && !out.includes('"status"'); i++) await delay(10)
  const summary = JSON.parse(out.trim().split('\n').pop()!)
  assert.equal(summary.status, 'DRAINED', `${out}\n${err}`)
  assert.deepEqual(
    summary.cycles.map((c: { merged: string[] }) => c.merged),
    [['agents/c']],
  )
  assert.ok(f.landed('c'))
  for (const b of ['a', 'b', 'held']) assert.ok(!f.landed(b), `${b} was never merged`)
  assert.deepEqual(
    f
      .tickets()
      .map(e => e.branch)
      .sort(),
    ['agents/c', 'agents/held'],
  )
  assert.deepEqual(f.held(), heldBefore, 'the DROPPED ticket is untouched')

  d.kill('SIGTERM')
  assert.equal(await closed, 0, err)
  assert.match(err, /daemon stopped/)
})
