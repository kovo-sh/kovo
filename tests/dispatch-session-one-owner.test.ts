/**
 * One owner for the session of a dispatched job (scripts/lib/kovo-dispatch-session.mts), with real dispatcher processes, real
 * claims and real git in a temporary folder: an older dispatcher that ends late never removes the work folder, or
 * rewrites the record, of a newer one that took the same stream; commits on no branch keep their folder; and a
 * dispatcher killed between any two writes leaves a stream the next one can take.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { once } from 'node:events'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createInterface } from 'node:readline'
import { test, type TestContext } from 'node:test'
import { startForTest } from './helpers/spawn-async.ts'

const CHILD = join(import.meta.dirname, 'helpers', 'dispatch-session-child.ts')
const STREAM = 'feat-one-owner'
const BRANCH = `agents/${STREAM}`

function fixture(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-dispatch-session-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const folder = join(root, 'worktrees', STREAM)
  const state = join(root, 'state')
  mkdirSync(repo)
  mkdirSync(state)
  const env: NodeJS.ProcessEnv = {
    PATH: process.env.PATH,
    HOME: root,
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    GIT_CONFIG_GLOBAL: '/dev/null',
  }
  for (const who of ['AUTHOR', 'COMMITTER'])
    Object.assign(env, { [`GIT_${who}_NAME`]: 't', [`GIT_${who}_EMAIL`]: 't@example.test' })
  const git = (cwd: string, ...args: string[]) => {
    // Commits are dated after the dispatch that made them (git keeps whole seconds only).
    const date = `${Math.ceil(Date.now() / 1000) + 1} +0000`
    const r = spawnSync('git', args, {
      cwd,
      encoding: 'utf8',
      env: { ...env, GIT_COMMITTER_DATE: date },
    })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git(repo, 'init', '-q', '-b', 'main')
  git(repo, 'commit', '-q', '--allow-empty', '-m', 'base')
  const recordFile = join(state, 'dispatch-jobs', `${STREAM}.json`)
  return {
    ...{ root, repo, folder, git, recordFile },
    record: () => JSON.parse(readFileSync(recordFile, 'utf8')),
    commit: (name: string) => {
      writeFileSync(join(folder, name), `${name}\n`)
      git(folder, 'add', name)
      git(folder, 'commit', '-q', '-m', name)
      return git(folder, 'rev-parse', 'HEAD')
    },
    dispatcher: (model: string, extra: NodeJS.ProcessEnv = {}) =>
      dispatcher(t, [repo, STREAM, model], { ...env, ...extra }),
  }
}
type Fixture = ReturnType<typeof fixture>

interface Dispatcher {
  readonly pid: number
  /** The next line the process prints. */
  next(): Promise<Record<string, unknown>>
  tell(command: string): void
  run(...commands: string[]): Promise<unknown>
  /** Tells it everything at once and waits for its end. */
  end(...commands: string[]): Promise<NodeJS.Signals | null>
  log(): string
}

async function dispatcher(
  t: TestContext,
  args: readonly string[],
  env: NodeJS.ProcessEnv,
): Promise<Dispatcher> {
  const { child, output } = startForTest(t, process.execPath, [CHILD, ...args], {
    ...{ cwd: import.meta.dirname, env, stdin: 'pipe' },
  })
  const exited = once(child, 'exit')
  child.stdin!.on('error', () => {}) // a killed process reads no more
  const lines = createInterface({ input: child.stdout! })[Symbol.asyncIterator]()
  const next = async () => {
    const line = await lines.next()
    assert.ok(!line.done, `the dispatcher ended: ${output()}`)
    return JSON.parse(line.value) as Record<string, unknown>
  }
  const tell = (command: string) => void child.stdin!.write(`${command}\n`)
  const { pid } = await next()
  return {
    ...{ pid: Number(pid), next, tell, log: output },
    run: async (...commands) => {
      let value: unknown
      for (const c of commands) {
        tell(c)
        const done = await next()
        assert.equal(done.did, c)
        value = done.value
      }
      return value
    },
    end: async (...commands) => {
      for (const c of commands) tell(c)
      child.stdin!.end()
      const [, signal] = await exited
      return signal as NodeJS.Signals | null
    },
  }
}

/** A first dispatcher whose job has landed. It has given its claim back and ends later, as a run with more jobs does. */
async function landedJob(fx: Fixture, extra: NodeJS.ProcessEnv = {}): Promise<Dispatcher> {
  const first = await fx.dispatcher('opus', extra)
  assert.equal(await first.run('claim'), true)
  await first.run('arm')
  fx.git(fx.repo, 'worktree', 'add', '-q', '-b', BRANCH, fx.folder, 'main')
  await first.run('work', 'observe')
  fx.commit('work.txt')
  fx.git(fx.repo, 'merge', '-q', '--no-ff', '-m', 'land', BRANCH)
  await first.run('settled', 'release')
  return first
}

test('a dispatcher that ends alone removes the folder of its landed job', async t => {
  const fx = fixture(t)
  const first = await landedJob(fx)
  await first.run('close')
  assert.equal(existsSync(fx.folder), false, first.log())
  assert.equal(fx.record().state.kind, 'landed')
  // The fields a dispatcher or housekeeping started from older code reads.
  const fields = ['branch', 'node', 'owner', 'pid', 'schema', 'session', 'startedAt', 'state']
  assert.deepEqual(Object.keys(fx.record()).sort(), [
    ...fields,
    ...['stream', 'updatedAt', 'worktreePath'],
  ])
})

test('the folder stays when a newer dispatcher without a session works in it', async t => {
  const fx = fixture(t)
  const first = await landedJob(fx)
  const second = await fx.dispatcher('codex')
  assert.equal(await second.run('claim'), true)
  await second.run('arm')
  await first.run('close')
  assert.ok(existsSync(fx.folder), `the newer dispatcher lost its folder:\n${first.log()}`)
})

test('the folder stays after a newer dispatcher was killed: its worker may still run there', async t => {
  const fx = fixture(t)
  const first = await landedJob(fx)
  const second = await fx.dispatcher('codex')
  await second.run('claim', 'arm')
  process.kill(second.pid, 'SIGKILL')
  await second.end()
  await first.run('close')
  assert.ok(existsSync(fx.folder), `a folder of another dispatcher was removed:\n${first.log()}`)
})

test('a newer dispatcher that arrives during the removal is refused, or keeps its folder', async t => {
  const fx = fixture(t)
  const go = join(fx.root, 'go')
  const first = await landedJob(fx, { PAUSE: go })
  first.tell('close')
  assert.deepEqual(await first.next(), { at: 'remove' })
  const second = await fx.dispatcher('opus')
  const taken = await second.run('claim')
  if (taken) await second.run('arm')
  writeFileSync(go, '')
  await first.next()
  if (taken) {
    assert.ok(existsSync(fx.folder), 'the newer dispatcher took the stream and lost its folder')
    assert.equal(fx.record().pid, second.pid, 'its record was overwritten')
  }
  assert.equal(await second.run('claim'), true, 'the stream is free once the first one has ended')
  await second.run('arm')
  assert.equal(fx.record().pid, second.pid)
})

test('a late report of an older worker never lands in the record of a newer dispatcher', async t => {
  const fx = fixture(t)
  const first = await landedJob(fx)
  const second = await fx.dispatcher('opus')
  await second.run('claim', 'arm', 'work', 'observe')
  const before = fx.record()
  await first.run('observe')
  assert.deepEqual(fx.record(), before)
})

test('the folder stays when its HEAD is on no branch', async t => {
  const fx = fixture(t)
  const first = await landedJob(fx)
  fx.git(fx.folder, 'checkout', '-q', '--detach')
  const sha = fx.commit('only-here.txt')
  await first.run('close')
  assert.ok(existsSync(fx.folder), `commit ${sha} was on no branch:\n${first.log()}`)
  assert.equal(fx.record().state.kind, 'landed')
})

test('an unreadable record is not replaced while its writer may live', async t => {
  const fx = fixture(t)
  mkdirSync(join(fx.recordFile, '..'), { recursive: true })
  const newer = JSON.stringify({ schema: 'kovo.dispatch-job/v9', pid: process.pid })
  writeFileSync(fx.recordFile, newer)
  const d = await fx.dispatcher('opus')
  await d.run('claim', 'arm')
  assert.equal(readFileSync(fx.recordFile, 'utf8'), newer)
})

for (const [name, before, steps] of [
  ['starting', [], ['claim', 'arm', 'work', 'observe']],
  ['ending', ['landed'], ['close']],
] as const) {
  test(`killed between any two writes while ${name}, the stream is free for the next dispatcher`, async t => {
    for (let at = 1; ; at++) {
      const fx = fixture(t)
      const kill = { KILL_AT: String(at) }
      const first = before.length ? await landedJob(fx, kill) : await fx.dispatcher('opus', kill)
      const signal = await first.end('count', ...steps)
      if (signal === null) {
        assert.ok(at > 2, 'the sweep stopped the process at least twice')
        return
      }
      assert.equal(signal, 'SIGKILL', first.log())
      if (existsSync(fx.recordFile)) assert.equal(fx.record().pid, first.pid, `write ${at}`)
      if (before.length) assert.ok(fx.git(fx.repo, 'rev-parse', BRANCH), 'the commits stay')
      const second = await fx.dispatcher('opus')
      assert.equal(await second.run('claim'), true, `write ${at}: the stream is free`)
      await second.run('arm')
      assert.equal(fx.record().pid, second.pid, `write ${at}: the next dispatcher owns the record`)
      assert.equal(fx.record().state.kind, 'running')
    }
  })
}
