/**
 * The one owner-judging reader of JSON state records (scripts/lib/state-record-read.mts; QA bug-hunt 36a0da537) and
 * the readers routed through it beyond the two proof tests: a torn or zero-length record reads as `unreadable` (never
 * a throw), its writer is judged boot-safe (dead: pruned / rewritten, live: holds, none: fail closed), housekeeping
 * keeps only a torn dispatch-job record's own branch, the liveness tick rewrites a torn record, and a torn fast-lane
 * wait marker parks no train. Housekeeping and the liveness tick run as real processes.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { bootIdentity, ownerAlive } from '../scripts/lib/boot-safe-lock.mts'
import { readFastLaneWait } from '../scripts/lib/merge-train-fast-lane-wait.mts'
import { judgeUnreadableOwner, readStateRecord } from '../scripts/lib/state-record-read.mts'
import { readLivenessStatus } from '../scripts/merge-train-liveness.mts'

const ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const LINUX = existsSync('/proc/sys/kernel/random/boot_id')
const onLinux = { skip: LINUX ? false : 'needs /proc boot_id + pid start times' }

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-state-record-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

let gone: number | undefined
const deadPid = (): number =>
  (gone ??= Number(
    spawnSync(process.execPath, ['-e', 'console.log(process.pid)'], { encoding: 'utf8' }).stdout,
  ))
const livePid = () => process.ppid // the `node --test` runner: alive throughout

const decodePid = (v: unknown) =>
  typeof (v as { pid?: unknown })?.pid === 'number' ? (v as { pid: number }) : null

test('readStateRecord: absent, empty, torn, malformed and parsed records are typed, never thrown', t => {
  const dir = scratch(t)
  const at = (name: string, text: string | null) => {
    const file = join(dir, name)
    if (text !== null) writeFileSync(file, text)
    return readStateRecord(file, decodePid)
  }
  assert.deepEqual(at('missing.json', null), { kind: 'absent' })
  assert.deepEqual(at('empty.json', ''), { kind: 'unreadable', why: 'empty', text: '' })
  const torn = at('torn.json', '{"pid":4')
  assert.equal(torn.kind, 'unreadable')
  assert.match(torn.kind === 'unreadable' ? torn.why : '', /^torn: /)
  assert.deepEqual(at('off.json', '{"x":1}'), { kind: 'unreadable', why: 'malformed', text: '{"x":1}' })
  assert.deepEqual(at('ok.json', '{"pid":7}'), { kind: 'parsed', value: { pid: 7 }, text: '{"pid":7}' })
  mkdirSync(join(dir, 'a-dir.json'))
  assert.deepEqual(at('a-dir.json', null), { kind: 'unreadable', why: 'not a file', text: null })
})

test('judgeUnreadableOwner: the record text first, then the hint; no writer is unjudgeable', onLinux, () => {
  const none = { kind: 'none' } as const
  const salvage = (pid: number, owner: object | null) => JSON.stringify({ pid, owner })
  const live = livePid()
  const judge = (text: string | null, hint: Parameters<typeof judgeUnreadableOwner>[1]) =>
    judgeUnreadableOwner(text, hint, ownerAlive)
  assert.deepEqual(judge(salvage(live, bootIdentity(live)), none), { kind: 'live', source: 'record' })
  const rebooted = { ...bootIdentity(live), bootId: 'old-boot' }
  assert.deepEqual(judge(salvage(live, rebooted), none), { kind: 'dead', source: 'record' })
  assert.deepEqual(judge('', { kind: 'file-name', pid: deadPid() }), { kind: 'dead', source: 'file-name' })
  assert.deepEqual(judge('{', { kind: 'file-name', pid: live }), { kind: 'live', source: 'file-name' })
  const caller = { kind: 'caller', pid: live, owner: bootIdentity(live) } as const
  assert.deepEqual(judge('', caller), { kind: 'live', source: 'caller' })
  assert.deepEqual(judge('', { ...caller, owner: rebooted }), { kind: 'dead', source: 'caller' })
  assert.deepEqual(judge('', none), { kind: 'unjudgeable' })
  assert.deepEqual(judge(null, none), { kind: 'unjudgeable' })
})

// ------------------------------------------------------------------------------------- housekeeping (real process)

function git(cwd: string, args: string[]): void {
  const env = { ...process.env, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null' }
  const when = `@${Math.floor(Date.now() / 1000) - 3 * 86_400} +0000`
  Object.assign(env, { GIT_AUTHOR_DATE: when, GIT_COMMITTER_DATE: when })
  const r = spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...args], { cwd, env, encoding: 'utf8' })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
}

/** A repo whose `agents/<stream>` branches are all merged and idle, plus one dispatch-job record per stream. */
function housekeepingFixture(t: TestContext, jobs: Record<string, string>) {
  const root = scratch(t)
  const repo = join(root, 'repo')
  const state = join(root, 'state')
  mkdirSync(repo)
  mkdirSync(join(state, 'dispatch-jobs'), { recursive: true })
  git(repo, ['init', '-q', '-b', 'main'])
  git(repo, ['commit', '-q', '--allow-empty', '-m', 'base'])
  git(repo, ['update-ref', 'refs/remotes/origin/main', 'HEAD'])
  git(repo, ['branch', 'agents/bystander'])
  for (const [stream, text] of Object.entries(jobs)) {
    git(repo, ['branch', `agents/${stream}`])
    writeFileSync(join(state, 'dispatch-jobs', `${stream}.json`), text)
  }
  const env: NodeJS.ProcessEnv = { ...process.env, KOVO_STATE_DIR: state, KOVO_GATE_STATE_DIR: state }
  delete env.KOVO_DISPATCH_LOG_DIR
  delete env.KOVO_WORKTREES_DIR
  const r = spawnSync(process.execPath, [join(ROOT, 'scripts/kovo-housekeeping.mts'), '--json', '--repo', repo, '--dry-run'], {
    env,
    encoding: 'utf8',
  })
  const report = JSON.parse(r.stdout) as {
    errors: string[]
    branches: { plan: { branch: string; action: string; reasons: string[] }[] }
  }
  const of = (stream: string) => report.branches.plan.find(e => e.branch === `agents/${stream}`)
  return { code: r.status, report, of }
}

test('housekeeping: a torn dispatch-job record holds only its own branch; a dead writer holds nothing', onLinux, t => {
  const malformed = (pid: number) =>
    JSON.stringify({ pid, owner: bootIdentity(pid), state: { kind: 'running' } }) // no branch / worktreePath
  const r = housekeepingFixture(t, {
    'torn-unjudgeable': '',
    'torn-dead': malformed(deadPid()),
    'torn-live': malformed(livePid()),
  })
  assert.equal(r.code, 0, JSON.stringify(r.report.errors))
  assert.deepEqual(r.report.errors, [])
  assert.equal(r.of('bystander')?.action, 'prune', 'one torn record no longer keeps every branch')
  assert.equal(r.of('torn-dead')?.action, 'prune', 'its dispatcher is dead: the record holds nothing')
  assert.deepEqual(r.of('torn-live')?.reasons, ['live-holder'], 'a live dispatcher still holds its branch')
  assert.deepEqual(r.of('torn-unjudgeable')?.reasons, ['live-holder'], 'no owner to judge: fail closed for it')
})

// ------------------------------------------------------------------------------------- liveness tick (real process)

test('liveness: a torn tick record is read as absent and rewritten by the next tick', t => {
  const root = scratch(t)
  const repo = join(root, 'repo')
  const state = join(root, 'state')
  mkdirSync(state)
  assert.equal(spawnSync('git', ['init', '-q', repo]).status, 0)
  const record = join(state, 'merge-train-liveness.json')
  writeFileSync(record, '{"v":1,"at":')
  assert.equal(readLivenessStatus(state).kind, 'unreadable', '--status surfaces the torn record')
  const env = { ...process.env, HOME: root, KOVO_STATE_DIR: state, KOVO_GATE_STATE_DIR: state, KOVO_TMPDIR: join(root, 'tmp') }
  const r = spawnSync(process.execPath, [join(ROOT, 'scripts/merge-train-liveness.mts'), '--repo', repo, '--json'], {
    env,
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, r.stdout + r.stderr)
  assert.match(r.stdout + r.stderr, /MERGE_TRAIN_LIVENESS_RECORD_UNREADABLE/)
  const status = readLivenessStatus(state)
  assert.equal(status.kind, 'ok', readFileSync(record, 'utf8'))
  if (status.kind === 'ok') assert.equal(status.record.state, 'idle_queue')
})

// ------------------------------------------------------------------------------------- fast-lane wait marker

test('fast-lane wait: a torn marker is no live wait (the train is never parked by it)', t => {
  const dir = scratch(t)
  writeFileSync(join(dir, 'fast-lane-wait.json'), '')
  assert.equal(readFastLaneWait(dir), null)
  writeFileSync(join(dir, 'fast-lane-wait.json'), '{"schema":"kovo.merge-train.fast-lane-wait/v1","pid":')
  assert.equal(readFastLaneWait(dir), null)
})
