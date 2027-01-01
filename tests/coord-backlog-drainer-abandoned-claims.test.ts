/**
 * A backlog row the drainer works on becomes open again by itself once the drainer or its dispatch is gone, and never
 * before. The real drainer runs over its own state folder and is killed with SIGKILL after each of its writes; the next
 * drainer must start the row again. Only the work behind `kovo-dispatch.mjs` is a stand-in: its run folder, its DAG
 * runner, its summary, the filter that summary is printed through and its handling of a stop signal are the real ones.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { hostname, tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import { pathToFileURL } from 'node:url'
import { type BacklogItem, readBacklog } from '../scripts/lib/coord-backlog.mts'
import { suiteStateEnv } from '../scripts/lib/kovo-state-dir.mts'
import { RunScope } from '../src/server/core/fx/run-scope.ts'
import { spawnDisposable } from '../src/server/runtime/disposable-handles.ts'
import { compileCacheEnv } from './helpers/drainer-fixture.ts'

const ROOT = join(import.meta.dirname, '..')
const STAMP = '2026-12-15T00:00:00.000Z'
const timeout = 60_000 // Hang guard, never a speed budget.
const DRAINER = 'coord-backlog-drainer'
const lib = (name: string) => JSON.stringify(pathToFileURL(join(ROOT, 'scripts/lib', name)).href)

/**
 * Preloaded into the drainer and its children. `KILL_AFTER` names the write after which the drainer kills itself.
 * `DISPATCH` says what the dispatcher does: `silent` never registers its run, `hang` registers it and works until it is
 * stopped, any other text is the result of its job.
 */
const PRELOAD = `
import cp from 'node:child_process'
import fs from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
const { KILL_AFTER, DISPATCH = 'silent' } = process.env
const script = process.argv[1] ?? ''
const die = () => process.kill(process.pid, 'SIGKILL')
if (script.endsWith('/coord-backlog-drainer.mts') && KILL_AFTER) {
  const { renameSync, openSync } = fs
  const { spawn } = cp
  fs.renameSync = (from, to) => {
    renameSync(from, to)
    if (String(to).endsWith(KILL_AFTER)) die()
  }
  fs.openSync = (path, ...rest) => {
    const fd = openSync(path, ...rest)
    if (String(path).endsWith(KILL_AFTER)) die()
    return fd
  }
  cp.spawn = (program, args, ...rest) => {
    const child = spawn(program, args, ...rest)
    if (KILL_AFTER === 'spawn' && args.some?.(a => String(a).endsWith('/kovo-dispatch.mjs'))) die()
    return child
  }
  syncBuiltinESMExports()
}
if (script.endsWith('/kovo-dispatch.mjs')) {
  fs.writeFileSync(process.env.KOVO_STATE_DIR + '/dispatch.pid', String(process.pid))
  if (DISPATCH === 'silent') await new Promise(() => setInterval(() => {}, 1000))
  const { runDag, formatDagSummary } = await import(${lib('kovo-dispatch-dag-run.mts')})
  const { openDagRun } = await import(${lib('kovo-dispatch-dag-inbox.mts')})
  const { jobs } = JSON.parse(fs.readFileSync(process.argv[process.argv.indexOf('--dag') + 1], 'utf8'))
  const nodes = jobs.map(job => ({ id: job.stream, kind: 'job', job, lease: job.lease, dependsOn: [] }))
  const { env } = process
  const live = openDagRun({ env, repo: ${JSON.stringify(ROOT)}, baseRef: 'main', waveTitle: 'w', kernelFlags: { allowKernel: false, kernelReview: false }, appendWindowSec: 0, say() {} })
  const stop = new AbortController()
  process.on('SIGTERM', () => stop.abort())
  const stopped = { exit: 130, detail: 'aborted' }
  const runNode = () =>
    DISPATCH !== 'hang' ? JSON.parse(DISPATCH)
    : new Promise(done => {
        const alive = setInterval(() => {}, 1000)
        stop.signal.addEventListener('abort', () => (clearInterval(alive), done(stopped)))
      })
  const results = await runDag(nodes, { runNode, live, env, isAborted: () => stop.signal.aborted })
  live.close()
  const exit = Math.max(...[...results.values()].map(r => r.exit ?? 0))
  const { createCompactConsole } = await import(${lib('kovo-dispatch-compact-output.mts')})
  const sink = { write: text => (fs.writeSync(1, text), true) }
  const compact = createCompactConsole({ out: sink, err: sink, log: { path: 'x.log', write() {} } })
  compact.arm()
  compact.stdout.write(formatDagSummary(nodes, results, exit))
  compact.finish()
  process.exit(exit)
}
`

const row = (id: string, over: Partial<BacklogItem> = {}): BacklogItem => ({
  ...{ id, source: 'defensive-qa', track: 'qa', priority: 'p1', urgency: 'pull' },
  ...{ summary: 'Check the fixture contracts.', files: [`notes/${id}.md`], status: 'open' },
  ...{ createdAt: STAMP, updatedAt: STAMP },
  ...over,
})
const claimed = (id: string, claimedBy = DRAINER) => row(id, { status: 'claimed', claimedBy })

function fixture(t: TestContext, ...rows: readonly BacklogItem[]) {
  const scope = new RunScope()
  t.after(() => scope.dispose())
  const dir = mkdtempSync(join(tmpdir(), 'kovo-drainer-abandoned-'))
  scope.defer(() => rmSync(dir, { recursive: true, force: true }))
  const put = (path: string, text: string, mode = 0o600) => {
    mkdirSync(dirname(join(dir, path)), { recursive: true })
    writeFileSync(join(dir, path), text, { mode })
  }
  const GB_KB = 1024 * 1024
  const probe = `0.1 0.1 64 ${256 * GB_KB} ${240 * GB_KB} 1 1`
  put('bin/ssh', `#!/bin/sh\necho "${probe}"\n`, 0o700)
  put('preload.mjs', PRELOAD)
  put('coord-backlog.jsonl', rows.map(r => `${JSON.stringify(r)}\n`).join(''))
  const env = {
    ...suiteStateEnv(dir),
    ...compileCacheEnv(),
    PATH: `${join(dir, 'bin')}:${process.env.PATH}`,
    ...{ HOME: dir, TMPDIR: dir, KOVO_TMPDIR: dir },
    KOVO_SUBSYSTEM_LOCK_DIR: join(dir, 'subsystem-locks'),
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    KOVO_WORKTREES_DIR: join(dir, 'worktrees'),
    KOVO_WARM_FARM_AUTO_PAUSE: '0',
    KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'kovo-worker-1', host: 'drainer-fixture' }]),
    NODE_OPTIONS: `--import=${pathToFileURL(join(dir, 'preload.mjs')).href}`,
  }
  /** The real drainer. `ended` is its exit, not the end of its output: a dispatch that outlives it holds the same pipe. */
  const start = (vars: NodeJS.ProcessEnv, mode: readonly string[] = ['--once']) => {
    const { child } = spawnDisposable(
      scope,
      process.execPath,
      [join(ROOT, 'scripts/coord-backlog-drainer.mts'), ...mode, '--json'],
      { env: { ...env, ...vars }, stdio: ['ignore', 'pipe', 'pipe'] },
    )
    let out = ''
    for (const stream of [child.stdout, child.stderr])
      stream?.setEncoding('utf8').on('data', (chunk: string) => (out += chunk))
    const ended = new Promise<NodeJS.Signals | number | null>(done =>
      child.once('exit', (code, signal) => done(signal ?? code)),
    )
    const says = async (mark: string) => {
      while (!out.includes(mark)) {
        assert.ok(!t.signal.aborted && child.exitCode === null, `no ${mark}\n${out}`)
        await sleep(20)
      }
    }
    return { child, ended, says, out: () => out }
  }
  const pathExists = (path: string) => readdirSync(join(dir, dirname(path))).includes(path)
  const dispatchPid = async () => {
    while (!pathExists('dispatch.pid')) await sleep(20)
    const pid = Number(readFileSync(join(dir, 'dispatch.pid'), 'utf8'))
    rmSync(join(dir, 'dispatch.pid'))
    return pid
  }
  const kill = async (pid: number) => {
    process.kill(pid, 'SIGKILL')
    const alive = () => {
      try {
        return !/\) Z /.test(readFileSync(`/proc/${pid}/stat`, 'utf8'))
      } catch (err) {
        if (!['ENOENT', 'ESRCH'].includes((err as NodeJS.ErrnoException).code ?? '')) throw err
        return false
      }
    }
    while (alive()) await sleep(5)
  }
  const status = (id: string) =>
    readBacklog(join(dir, 'coord-backlog.jsonl')).find(r => r.id === id)?.status
  /** One tick of a paused drainer: it gives claims back and starts nothing. */
  const look = async () => {
    const paused = { schema: 'kovo_drainer_policy_v1', mode: 'paused', resumeMode: 'balanced' }
    put('drainer-policy.json', JSON.stringify({ ...paused, updatedAt: STAMP }))
    const drainer = start({})
    await drainer.ended
    rmSync(join(dir, 'drainer-policy.json'))
    return drainer.out()
  }
  return { dir, put, start, dispatchPid, kill, status, look }
}
type Fixture = ReturnType<typeof fixture>

/** The next drainer starts `id` again by itself. */
async function startsAgain(f: Fixture, id: string) {
  const next = f.start({ DISPATCH: '{"exit":0}' })
  await next.ended
  assert.match(next.out(), new RegExp(`"status":"dispatched","ids":\\["${id}"\\]`))
}

describe('a drainer killed after one of its writes', { concurrency: 2 }, () => {
  for (const [name, write] of [
    ['the brief', 'abandon-a.md'],
    ['the manifest', 'wave.dag.json'],
    ['the claim', 'coord-backlog.jsonl'],
    ['the log of the dispatch', 'dispatch.stdout.log'],
  ] as const)
    test(`${name}: the next drainer starts the row`, { timeout }, async t => {
      const f = fixture(t, row('abandon-a'))
      assert.equal(await f.start({ KILL_AFTER: write }).ended, 'SIGKILL')
      await startsAgain(f, 'abandon-a')
    })

  test('the claim, beside the log of an earlier wave in the same folder', { timeout }, async t => {
    const f = fixture(t, row('abandon-a'))
    const failed = '[kovo-dispatch] DAG_DONE exit=1 jobs=1\nID | KIND | STATUS\n'
    const log = `${failed}abandon-a | job | failed | 1 | 0 | test-failed\n`
    f.put(`${DRAINER}/abandon-a/dispatch.stdout.log`, log)
    await sleep(20) // the claim's manifest is newer than this log
    assert.equal(await f.start({ KILL_AFTER: 'coord-backlog.jsonl' }).ended, 'SIGKILL')
    await startsAgain(f, 'abandon-a')
  })

  for (const [name, dispatch] of [
    ['has not registered its run yet', 'silent'],
    ['works', 'hang'],
  ] as const)
    test(`its dispatch ${name}: claimed while it lives, then started`, { timeout }, async t => {
      const f = fixture(t, row('abandon-a'))
      assert.equal(await f.start({ KILL_AFTER: 'spawn', DISPATCH: dispatch }).ended, 'SIGKILL')
      const pid = await f.dispatchPid()
      await f.look()
      assert.equal(f.status('abandon-a'), 'claimed', 'the dispatch still lives')
      await f.kill(pid)
      await startsAgain(f, 'abandon-a')
    })

  test('the retry wait, before the claim is given back', { timeout }, async t => {
    const f = fixture(t, row('abandon-a'))
    const waited = '{"exit":75,"detail":"exclusive-wait-timeout"}'
    const first = f.start({ KILL_AFTER: 'drainer-requeue.json', DISPATCH: waited })
    assert.equal(await first.ended, 'SIGKILL')
    assert.equal(f.status('abandon-a'), 'claimed')
    await f.look()
    assert.equal(f.status('abandon-a'), 'open')
  })
})

describe('a dispatch that ends without its work', { concurrency: 2 }, () => {
  test('a stop signal to the drainer: the next one starts the row', { timeout }, async t => {
    const f = fixture(t, row('abandon-a'))
    const first = f.start({ DISPATCH: 'hang' }, ['--daemon', '--interval', '600'])
    await first.says('"status":"dispatched"')
    await f.dispatchPid()
    while (!readdirSync(f.dir).includes('dag-runs')) await sleep(20)
    await sleep(200) // the stop handler of the dispatch is in place
    first.child.kill('SIGTERM')
    assert.equal(await first.ended, 130)
    await startsAgain(f, 'abandon-a')
  })

  test('a killed dispatch: the drainer that lives opens the row', { timeout }, async t => {
    const f = fixture(t, row('abandon-a'))
    const drainer = f.start({ DISPATCH: 'hang' }, ['--daemon', '--interval', '600'])
    await drainer.says('"status":"dispatched"')
    await f.kill(await f.dispatchPid())
    await drainer.says('"status":"dispatch-failed"')
    drainer.child.kill('SIGUSR1')
    await drainer.says('"status":"reopened"')
    await f.dispatchPid() // the same tick started it again
  })

  test('a job that ran and failed waits for a person', { timeout }, async t => {
    const f = fixture(t, row('abandon-a'))
    await f.start({ DISPATCH: '{"exit":1,"detail":"test-failed"}' }).ended
    await f.look()
    assert.equal(f.status('abandon-a'), 'claimed')
  })
})

describe('claims that stay', { concurrency: 2 }, () => {
  test('one a person or a room made by hand', { timeout }, async t => {
    const f = fixture(t, claimed('abandon-hand', 'room-a'), claimed('abandon-own'))
    await f.look()
    assert.equal(f.status('abandon-hand'), 'claimed')
    assert.equal(f.status('abandon-own'), 'open')
  })

  test('one with a merge ticket', { timeout }, async t => {
    const f = fixture(t, claimed('abandon-ticket'), claimed('abandon-own'))
    const at = new Date().toISOString()
    const entry = {
      branch: 'agents/abandon-ticket',
      state: 'queued',
      enqueuedAt: at,
      updatedAt: at,
    }
    const queue = { schema: 'kovo.merge-train-queue/v1', entries: [entry] }
    f.put('merge-train-queue.json', JSON.stringify(queue))
    await f.look()
    assert.equal(f.status('abandon-ticket'), 'claimed')
    assert.equal(f.status('abandon-own'), 'open')
  })

  const run = (host: string) => ({
    ...{ version: 1, runId: 'r', pid: 2 ** 22 + 1, startTs: 0, repo: ROOT, ownerRoom: null },
    ...{ owner: { host, bootId: null, pidStart: null }, baseRef: 'main', waveTitle: 'w' },
    ...{ appendDeadlineTs: null, closed: false, closedTs: null },
    nodes: [
      { id: 'n', stream: 'abandon-a', status: 'active', lease: ['notes/a.md'], dependsOn: [] },
    ],
  })
  for (const [name, host, want] of [
    ['a run of another host is not judged from here', 'another-host', 'claimed'],
    ['a dead run of this host owns nothing', hostname(), 'open'],
  ] as const)
    test(name, { timeout }, async t => {
      const f = fixture(t, claimed('abandon-a'))
      f.put('dag-runs/20260101T000000-4194305-abcdef/meta.json', JSON.stringify(run(host)))
      await f.look()
      assert.equal(f.status('abandon-a'), want)
    })

  test('all of them while a live dispatch has an unreadable job list', { timeout }, async t => {
    const f = fixture(t, row('abandon-a'), claimed('abandon-own'))
    const first = f.start({ KILL_AFTER: 'spawn' })
    assert.equal(await first.ended, 'SIGKILL')
    const pid = await f.dispatchPid()
    f.put(`${DRAINER}/abandon-a/wave.dag.json`, '{')
    assert.match(await f.look(), /"status":"claims-unchecked","source":"processes"/)
    assert.equal(f.status('abandon-a'), 'claimed')
    await f.kill(pid)
  })
})
