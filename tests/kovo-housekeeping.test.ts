/**
 * kovo-housekeeping (scripts/kovo-housekeeping.mts) end to end against temp git repos + a temp KOVO_STATE_DIR (never
 * the real ~/.config/kovo or worktrees): merged idle branches / worktrees are pruned, while active, recent, unmerged,
 * queued, dispatch-held, DAG-held, held-namespace, dirty and process-held ones are NEVER touched; an unmerged worktree
 * goes only when it is idle >= 72h and its branch (which stays) keeps every commit; >14d logs are
 * pruned; an oversized dispatch-rejections.jsonl rotates by rename (2 archives) and its reader still sees the window;
 * a busy lock or an unreadable holder source fails closed; and the kovo-dispatch throttle spawns one detached run.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

import { spawnAsync } from './helpers/spawn-async.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(ROOT, 'scripts', 'kovo-housekeeping.mts')
const lib = (name: string) => pathToFileURL(join(ROOT, 'scripts', 'lib', name)).href
const q = {
  ...(await import(lib('merge-train-queue-store.mts'))),
  ...(await import(lib('merge-train-settlement.mts'))),
}
const { appendDispatchRejection } = await import(lib('dispatch-rejection-ledger.mts'))
const { readDispatchRejections } = await import(lib('merge-queue-silent-failures.mts'))
const { scheduleHousekeeping } = await import(lib('housekeeping-throttle.mts'))
const { bootIdentity } = await import(lib('boot-safe-lock.mts'))

const BOOT_ID = {
  skip: existsSync('/proc/sys/kernel/random/boot_id') ? false : 'needs /proc boot_id',
}
const DAY_S = 86_400
const nowS = Math.floor(Date.now() / 1000)
const gitDate = (daysAgo: number) => `@${nowS - daysAgo * DAY_S} +0000`

interface Fx {
  root: string
  repo: string
  worktrees: string
  state: string
  env: NodeJS.ProcessEnv
}

function git(cwd: string, args: string[], daysAgo: number | null = 3): string {
  const env = { ...process.env, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null' }
  if (daysAgo !== null)
    Object.assign(env, { GIT_AUTHOR_DATE: gitDate(daysAgo), GIT_COMMITTER_DATE: gitDate(daysAgo) })
  const r = spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
    cwd,
    env,
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}

function fixture(t: { after: (fn: () => void) => void }): Fx {
  const root = mkdtempSync(join(tmpdir(), 'kovo-housekeeping-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  mkdirSync(repo)
  git(repo, ['init', '-q', '-b', 'main'])
  git(repo, ['commit', '-q', '--allow-empty', '-m', 'base'])
  git(repo, ['update-ref', 'refs/remotes/origin/main', 'HEAD'])
  const state = join(root, 'state')
  mkdirSync(state)
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
  }
  delete env.KOVO_DISPATCH_LOG_DIR
  delete env.KOVO_WORKTREES_DIR
  return { root, repo, worktrees: join(root, 'worktrees'), state, env }
}

function run(fx: Fx, args: string[]): { code: number | null; report: any; stderr: string } {
  const r = spawnSync(process.execPath, [SCRIPT, '--json', '--repo', fx.repo, ...args], {
    env: fx.env,
    encoding: 'utf8',
  })
  return { code: r.status, report: JSON.parse(r.stdout), stderr: r.stderr }
}

const branches = (repo: string) =>
  git(repo, ['for-each-ref', '--format=%(refname:short)', 'refs/heads/agents/'])
    .split('\n')
    .filter(Boolean)
    .sort()

/** A worktree on a new branch at main, whose activity stamps (dir, index, HEAD) are `daysAgo` old. */
function oldWorktree(fx: Fx, name: string, daysAgo = 3): string {
  const wt = join(fx.worktrees, name)
  git(fx.repo, ['worktree', 'add', '-q', '-b', `agents/${name}`, wt])
  restamp(fx, name, daysAgo)
  return wt
}

/** Set a worktree's activity stamps (dir, index, HEAD) to `daysAgo`. */
function restamp(fx: Fx, name: string, daysAgo: number): void {
  const wt = join(fx.worktrees, name)
  const gitDir = join(fx.repo, '.git', 'worktrees', name)
  const t = nowS - daysAgo * DAY_S
  for (const p of [wt, join(gitDir, 'index'), join(gitDir, 'HEAD')])
    if (existsSync(p)) utimesSync(p, t, t)
}

/** An `oldWorktree` holding one commit that is not in origin/main; `detach` leaves that commit on no branch. */
function unmergedWorktree(fx: Fx, name: string, daysAgo: number, detach = false) {
  const path = oldWorktree(fx, name, daysAgo)
  if (detach) git(path, ['checkout', '-q', '--detach'], daysAgo)
  writeFileSync(join(path, 'work.txt'), 'committed\n')
  git(path, ['add', 'work.txt'], daysAgo)
  git(path, ['commit', '-q', '-m', `work on ${name}`], daysAgo)
  restamp(fx, name, daysAgo)
  return { path, branch: `agents/${name}`, sha: git(path, ['rev-parse', 'HEAD']) }
}

function aged(path: string, content: string, daysAgo: number): void {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, content)
  const t = nowS - daysAgo * DAY_S
  utimesSync(path, t, t)
}

test('dry-run plans only; --apply prunes merged idle branches / worktrees and never a held, recent or unmerged one', t => {
  const fx = fixture(t)
  const landedSha = git(fx.repo, ['rev-parse', 'HEAD'])
  git(fx.repo, ['branch', 'agents/merged-landed'])
  git(fx.repo, ['commit', '-q', '--allow-empty', '-m', 'second'])
  git(fx.repo, ['update-ref', 'refs/remotes/origin/main', 'HEAD'])
  const main = git(fx.repo, ['rev-parse', 'HEAD'])
  for (const b of ['merged-old', 'merged-queued', 'merged-dispatch', 'merged-dag', 'exp-held'])
    git(fx.repo, ['branch', `agents/${b}`])
  git(fx.repo, ['branch', 'agents/merged-recent'], null) // reflog entry written now
  git(fx.repo, ['checkout', '-q', '-b', 'agents/unmerged-8d'], 8)
  git(fx.repo, ['commit', '-q', '--allow-empty', '-m', 'wip'], 8)
  git(fx.repo, ['checkout', '-q', '-b', 'agents/unmerged-3d', 'main'], 3)
  git(fx.repo, ['commit', '-q', '--allow-empty', '-m', 'wip'], 3)
  git(fx.repo, ['checkout', '-q', 'main'])
  oldWorktree(fx, 'wt-orphan')
  const busy = oldWorktree(fx, 'wt-busy')
  const dirty = oldWorktree(fx, 'wt-dirty')
  writeFileSync(join(dirty, 'uncommitted.txt'), 'wip\n')
  void spawnAsync(t, 'sleep', ['30'], { cwd: busy, timeout: 30_000 }) // a live process inside wt-busy

  // Live holders, written by / in the shape of their real producers.
  const queueFile = join(fx.state, 'merge-train-queue.json')
  q.enqueueBranch({ branch: 'agents/merged-queued', sha: main }, { file: queueFile })
  q.enqueueBranch({ branch: 'agents/merged-landed', sha: landedSha }, { file: queueFile })
  q.markLanded('agents/merged-landed', landedSha, { file: queueFile, landedSha })
  mkdirSync(join(fx.state, 'dispatch-jobs'))
  writeFileSync(
    join(fx.state, 'dispatch-jobs', 'merged-dispatch.json'),
    JSON.stringify({
      schema: 'kovo.dispatch-job/v1',
      stream: 'merged-dispatch',
      branch: 'agents/merged-dispatch',
      pid: 2 ** 22 + 7,
      worktreePath: join(fx.worktrees, 'merged-dispatch'),
      session: null,
      node: null,
      state: { kind: 'running' },
      startedAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    }),
  )
  mkdirSync(join(fx.state, 'dag-runs', 'run-1'), { recursive: true })
  writeFileSync(
    join(fx.state, 'dag-runs', 'run-1', 'meta.json'),
    JSON.stringify({
      version: 1,
      runId: 'run-1',
      pid: process.pid,
      repo: fx.repo,
      ownerRoom: null,
      closed: false,
      appendDeadlineTs: null,
      nodes: [{ id: 'n1', status: 'active', stream: 'merged-dag', lease: null, dependsOn: [] }],
    }),
  )
  aged(join(fx.state, 'merge-logs', 'old.log'), 'x', 20)
  aged(join(fx.state, 'merge-logs', 'new.log'), 'x', 2)
  aged(join(fx.state, 'worker-logs', 'nested', 'old.log'), 'x', 15)

  const before = branches(fx.repo)
  const dry = run(fx, ['--dry-run'])
  assert.equal(dry.code, 0, dry.stderr + JSON.stringify(dry.report.errors))
  assert.deepEqual(branches(fx.repo), before, 'dry-run deletes nothing')
  assert.ok(existsSync(join(fx.worktrees, 'wt-orphan')))
  assert.ok(existsSync(join(fx.state, 'merge-logs', 'old.log')))
  const why = (b: string) => dry.report.branches.plan.find((e: any) => e.branch === b)
  assert.equal(why('agents/merged-old').action, 'prune')
  assert.equal(why('agents/merged-landed').action, 'prune', 'a landed ticket no longer holds')
  assert.deepEqual(why('agents/merged-recent').reasons, ['recent-activity'])
  assert.deepEqual(why('agents/merged-queued').reasons, ['live-holder'])
  assert.deepEqual(why('agents/merged-dispatch').reasons, ['live-holder'])
  assert.deepEqual(why('agents/merged-dag').reasons, ['live-holder'])
  assert.deepEqual(why('agents/exp-held').reasons, ['held-branch'])
  assert.deepEqual(why('agents/unmerged-8d').reasons, ['not-merged'])
  assert.deepEqual(why('agents/wt-busy').reasons, ['checked-out'])
  const wtPlan = (name: string) =>
    dry.report.worktrees.plan.find((e: any) => e.path.endsWith(`/${name}`))
  assert.equal(wtPlan('wt-orphan').action, 'prune')
  assert.ok(wtPlan('wt-busy').reasons.some((r: string) => r.startsWith('live-process:')))
  assert.ok(wtPlan('wt-dirty').reasons.includes('dirty'))

  const applied = run(fx, ['--apply'])
  assert.equal(applied.code, 0, applied.stderr + JSON.stringify(applied.report.errors))
  assert.ok(!existsSync(join(fx.worktrees, 'wt-orphan')), 'orphaned merged idle worktree removed')
  assert.ok(
    existsSync(busy) && existsSync(join(dirty, 'uncommitted.txt')),
    'busy / dirty worktrees kept',
  )
  assert.deepEqual(branches(fx.repo), [
    'agents/exp-held',
    'agents/merged-dag',
    'agents/merged-dispatch',
    'agents/merged-queued',
    'agents/merged-recent',
    'agents/unmerged-3d',
    'agents/unmerged-8d',
    'agents/wt-busy',
    'agents/wt-dirty',
  ])
  assert.deepEqual(applied.report.branches.deleted.map((d: any) => d.branch).sort(), [
    'agents/merged-landed',
    'agents/merged-old',
    'agents/wt-orphan',
  ])
  assert.ok(!existsSync(join(fx.state, 'merge-logs', 'old.log')))
  assert.ok(!existsSync(join(fx.state, 'worker-logs', 'nested', 'old.log')))
  assert.ok(
    existsSync(join(fx.state, 'merge-logs', 'new.log')),
    'a log inside the retention window stays',
  )

  const stale = run(fx, ['--apply', '--prune-stale-unmerged'])
  assert.equal(stale.code, 0, JSON.stringify(stale.report.errors))
  assert.deepEqual(
    stale.report.branches.deleted.map((d: any) => d.branch),
    ['agents/unmerged-8d'],
  )
  assert.ok(
    branches(fx.repo).includes('agents/unmerged-3d'),
    'an unmerged branch idle < 7d is never deleted',
  )
})

test('an unmerged worktree is removed only when idle >= 72h, clean, unheld and on its branch, which stays', t => {
  const fx = fixture(t)
  const merged = oldWorktree(fx, 'wt-merged', 4)
  const idle = unmergedWorktree(fx, 'wt-idle', 4)
  const recent = unmergedWorktree(fx, 'wt-recent', 2) // past the 24h floor, short of 72h
  const untracked = unmergedWorktree(fx, 'wt-untracked', 4)
  writeFileSync(join(untracked.path, 'new.txt'), 'wip\n')
  restamp(fx, 'wt-untracked', 4)
  const modified = unmergedWorktree(fx, 'wt-modified', 4)
  writeFileSync(join(modified.path, 'work.txt'), 'edited since\n')
  restamp(fx, 'wt-modified', 4)
  const detached = unmergedWorktree(fx, 'wt-detached', 4, true)
  const queued = unmergedWorktree(fx, 'wt-queued', 4)
  const queueFile = join(fx.state, 'merge-train-queue.json')
  q.enqueueBranch({ branch: queued.branch, sha: queued.sha }, { file: queueFile })
  const running = unmergedWorktree(fx, 'wt-running', 4)
  mkdirSync(join(fx.state, 'dispatch-jobs'))
  writeFileSync(
    join(fx.state, 'dispatch-jobs', 'wt-running.json'),
    JSON.stringify({
      ...{ schema: 'kovo.dispatch-job/v1', stream: 'wt-running', branch: running.branch },
      ...{ pid: 2 ** 22 + 7, worktreePath: running.path, session: null, node: null },
      state: { kind: 'running' },
      ...{ startedAt: new Date().toISOString(), updatedAt: new Date().toISOString() },
    }),
  )

  const r = run(fx, ['--apply'])
  assert.equal(r.code, 0, r.stderr + JSON.stringify(r.report.errors))
  assert.ok(!existsSync(merged), 'merged idle worktree removed')
  assert.ok(!existsSync(idle.path), 'unmerged idle worktree removed')
  const removed = r.report.worktrees.removed as { path: string; rule: string }[]
  assert.deepEqual(
    removed.map(w => [basename(w.path), w.rule]).sort(),
    [
      ['wt-idle', 'idle-on-branch'],
      ['wt-merged', 'merged'],
    ],
    'the report counts merged and idle removals apart',
  )
  assert.equal(git(fx.repo, ['rev-parse', `refs/heads/${idle.branch}`]), idle.sha, 'branch stays')

  const kept: [{ path: string; sha: string }, string[]][] = [
    [recent, ['not-merged']],
    [untracked, ['dirty']],
    [modified, ['dirty']],
    [detached, ['not-merged']],
    [queued, ['live-registry']],
    [running, ['live-registry']],
  ]
  for (const [wt, reasons] of kept) {
    const entry = r.report.worktrees.plan.find((e: any) => basename(e.path) === basename(wt.path))
    assert.deepEqual([entry.action, entry.reasons], ['keep', reasons], wt.path)
    assert.equal(git(wt.path, ['rev-parse', 'HEAD']), wt.sha, `${wt.path} is untouched`)
  }
})

test('an unreadable holder source or a busy lock keeps everything (fail closed)', async t => {
  const fx = fixture(t)
  git(fx.repo, ['branch', 'agents/merged-old'])
  writeFileSync(join(fx.state, 'merge-train-queue.json'), '{"schema":"other"}')
  const corrupt = run(fx, ['--apply'])
  assert.equal(corrupt.code, 1)
  assert.deepEqual(corrupt.report.branches.plan[0].reasons, ['liveness-unknown'])
  assert.ok(corrupt.report.errors.some((e: string) => e.includes('unexpected schema')))
  assert.deepEqual(branches(fx.repo), ['agents/merged-old'])

  rmSync(join(fx.state, 'merge-train-queue.json'))
  const ready = join(fx.root, 'lock-held')
  const lockArgs = [join(fx.state, 'housekeeping.lock'), '-c', `touch '${ready}'; exec sleep 30`]
  void spawnAsync(t, 'flock', lockArgs, { cwd: fx.root, timeout: 30_000 })
  for (let i = 0; i < 200 && !existsSync(ready); i++) await new Promise(ok => setTimeout(ok, 20))
  const busy = run(fx, ['--apply'])
  assert.equal(busy.code, 0)
  assert.equal(busy.report.skipped, 'lock-busy')
  assert.deepEqual(branches(fx.repo), ['agents/merged-old'])
})

test('an abandoned DAG-run folder holds no branch; a live-owner unreadable one keeps every branch', t => {
  const fx = fixture(t)
  git(fx.repo, ['branch', 'agents/merged-old'])
  const runs = join(fx.state, 'dag-runs')
  const gone = spawnSync(process.execPath, ['-e', 'console.log(process.pid)'], { encoding: 'utf8' })
  mkdirSync(join(runs, `20261221T120000-${Number(gone.stdout)}-ab12`), { recursive: true })
  const skipped = run(fx, ['--dry-run'])
  assert.equal(skipped.code, 0, JSON.stringify(skipped.report.errors))
  assert.equal(skipped.report.branches.plan[0].action, 'prune', 'abandoned (owner dead): skipped')

  const busy = `20261221T120000-${process.pid}-cd34`
  mkdirSync(join(runs, busy))
  writeFileSync(join(runs, busy, 'meta.json'), '{"version":1,')
  const closed = run(fx, ['--dry-run'])
  assert.equal(closed.code, 1)
  assert.deepEqual(closed.report.branches.plan[0].reasons, ['liveness-unknown'])
  assert.ok(closed.report.errors.some((e: string) => e.includes(`dag-runs/${busy}`)))
})

test('oversized dispatch-rejections.jsonl rotates by rename keeping 2 archives; its reader still sees the window', t => {
  const fx = fixture(t)
  const ledger = join(fx.state, 'dispatch-rejections.jsonl')
  writeFileSync(`${ledger}.2`, 'oldest\n')
  writeFileSync(`${ledger}.1`, 'older\n')
  for (const stream of ['a', 'b', 'c'])
    assert.equal(
      appendDispatchRejection(fx.state, {
        ts: new Date().toISOString(),
        reason: 'usage',
        streams: [stream],
      }),
      null,
    )
  const lines = readFileSync(ledger, 'utf8')
  const otherLedger = join(fx.state, 'flake-ledger.jsonl')
  writeFileSync(otherLedger, 'x'.repeat(200))

  const r = run(fx, ['--apply', '--rotate-bytes', '100'])
  assert.equal(r.code, 0, JSON.stringify(r.report.errors))
  assert.equal(r.report.rotation.rotation.kind, 'rotated')
  assert.ok(!existsSync(ledger))
  assert.equal(readFileSync(`${ledger}.1`, 'utf8'), lines, 'every line moved whole')
  assert.equal(readFileSync(`${ledger}.2`, 'utf8'), 'older\n', 'only 2 archives are kept')
  assert.deepEqual(r.report.rotation.oversizedUnrotated, [{ file: otherLedger, bytes: 200 }])
  assert.equal(
    readFileSync(otherLedger, 'utf8').length,
    200,
    'a correctness ledger is reported, never rotated',
  )

  appendDispatchRejection(fx.state, {
    ts: new Date().toISOString(),
    reason: 'usage',
    streams: ['d'],
  })
  const seen = readDispatchRejections(fx.state, Date.now())
  assert.deepEqual(seen.list.map((x: any) => x.record.streams[0]).sort(), ['a', 'b', 'c', 'd'])
  assert.equal(seen.malformed, 0)
})

test('the kovo-dispatch throttle spawns one detached --apply run per interval', async t => {
  const fx = fixture(t)
  git(fx.repo, ['branch', 'agents/merged-old'])
  const said: string[] = []
  const first = scheduleHousekeeping({
    env: fx.env,
    repo: fx.repo,
    now: Date.now(),
    say: (l: string) => said.push(l),
  })
  assert.equal(first.kind, 'spawned', said.join('\n'))
  const second = scheduleHousekeeping({
    env: fx.env,
    repo: fx.repo,
    now: Date.now(),
    say: (l: string) => said.push(l),
  })
  assert.equal(second.kind, 'not-due')
  for (let i = 0; i < 200 && !readFileSync(first.log, 'utf8').includes('logs:'); i++)
    await new Promise(ok => setTimeout(ok, 25))
  assert.match(
    readFileSync(first.log, 'utf8'),
    /kovo-housekeeping \(apply\)[\s\S]*deleted agents\/merged-old/,
  )
  assert.deepEqual(branches(fx.repo), [])
  const hermetic = scheduleHousekeeping({
    env: { ...fx.env, KOVO_STATE_DIR: '', NODE_TEST_CONTEXT: 'child-v8' },
    repo: fx.repo,
    now: Date.now(),
    say: () => {},
  })
  assert.equal(
    hermetic.kind,
    'hermetic',
    'a test runner without its own state dir never triggers housekeeping',
  )
})

test('S5: kovo-housekeeping keeps a live dispatcher job, never a reused-PID one', BOOT_ID, t => {
  const fx = fixture(t)
  const { root, repo, state } = fx
  mkdirSync(join(state, 'dispatch-jobs'))
  const peer = process.ppid // the live `node --test` runner
  const id = bootIdentity(peer)
  const job = (stream: string, owner: object) => {
    git(repo, ['branch', `agents/${stream}`])
    writeFileSync(
      join(state, 'dispatch-jobs', `${stream}.json`),
      JSON.stringify({
        ...{ schema: 'kovo.dispatch-job/v1', stream, branch: `agents/${stream}`, pid: peer, owner },
        ...{ worktreePath: join(root, 'worktrees', stream), session: null, node: null },
        state: { kind: 'landed' },
        ...{ startedAt: new Date().toISOString(), updatedAt: new Date().toISOString() },
      }),
    )
  }
  job('live-owner', id)
  job('rebooted-owner', { ...id, bootId: 'old-boot' })
  const r = run(fx, ['--dry-run'])
  assert.equal(r.code, 0, r.stderr + JSON.stringify(r.report.errors))
  const plan = r.report.branches.plan as { branch: string; action: string; reasons: string[] }[]
  const of = (b: string) => plan.find(e => e.branch === b)
  assert.deepEqual(of('agents/live-owner')?.reasons, ['live-holder'])
  assert.equal(
    of('agents/rebooted-owner')?.action,
    'prune',
    'a pre-reboot dispatcher holds nothing',
  )
})
