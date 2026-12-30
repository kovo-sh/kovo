/**
 * A dispatcher that waited goes on with one version of the code (kovo-dispatch-code-restart.mts). Each case starts the
 * real scripts/kovo-dispatch.mjs from its own small checkout (the dispatcher's code only), parks it on merge-train
 * pressure or on `--after-branch`, moves the checkout under it and admits it. The worker is the fixture repository's
 * own scripts/kovo-dispatch.mjs, a stub; the pool is `local`, in a hermetic host.
 *
 * The moved checkout renames an export of a module that is in memory from the start (`host-counters.mts`) and its use
 * in one that is loaded only when a job is placed (`run-batch-pool-planner.mts` / `pool-orphan-reaper.mts`), as the
 * landing of 2026-12-30 did.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawn } from 'node:child_process'
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  readdirSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, relative, resolve } from 'node:path'
import { after, describe, test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import { makeFixtureRepo } from './helpers/git-fixture-template.ts'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'
import { IDLE_PROBE, probeFixture } from './helpers/pool-probe-fixture.ts'

const REPO = resolve(import.meta.dirname, '..')
const LOADED = `
import { registerHooks } from 'node:module'
const files = new Set()
registerHooks({ load(url, ctx, next) { if (url.startsWith('file:')) files.add(url); return next(url, ctx) } })
await import(process.env.KD_ENTRY)
process.stdout.write(JSON.stringify([...files]))`

/** The dispatcher's code: every file of scripts/ and scripts/lib, plus the modules it loads from elsewhere. */
function makeCheckout(): string {
  const at = realpathSync(mkdtempSync(join(tmpdir(), 'kd-code-')))
  after(() => rmSync(at, { recursive: true, force: true }))
  mkdirSync(join(at, 'scripts/lib'), { recursive: true })
  for (const dir of ['scripts', 'scripts/lib'])
    for (const e of readdirSync(join(REPO, dir), { withFileTypes: true }))
      if (e.isFile()) copyFileSync(join(REPO, dir, e.name), join(at, dir, e.name))
  const out = execFileSync(process.execPath, ['--input-type=module', '-e', LOADED], {
    env: { ...process.env, KD_ENTRY: join(REPO, 'scripts/kovo-dispatch.mjs') },
    encoding: 'utf8',
  })
  const loaded = (JSON.parse(out) as string[]).map(url => relative(REPO, fileURLToPath(url)))
  for (const rel of ['package.json', ...loaded]) {
    if (existsSync(join(at, rel))) continue
    mkdirSync(dirname(join(at, rel)), { recursive: true })
    copyFileSync(join(REPO, rel), join(at, rel))
  }
  // A fixed pool probe skips the orphan reaper; this copy loads its module there (as a live probe does), and never runs it.
  const probe = join(at, 'scripts/lib/pool-node-probe.mts')
  const text = readFileSync(probe, 'utf8')
  const fixed = "  if (source.kind === 'fixed')\n"
  assert.ok(text.includes(fixed))
  writeFileSync(probe, text.replace(fixed, `  if (source.kind === 'fixed') await loadOrphanReaper()\n${fixed}`))
  return at
}
/** Shared: the cases run one after the other, and each landing is one more change of the same two files. */
const CODE = makeCheckout()

type Row = Record<string, unknown>
const STUB = `
import { existsSync, writeFileSync } from 'node:fs'
const at = process.env.STUB_DIR
writeFileSync(at + '/worker-started', String(process.pid))
if (existsSync(at + '/hold')) setInterval(() => {}, 1000)
else console.log('[dispatch-worker] DONE exit=1')
`

function host(t: TestContext) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kd-restart-')))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  mkdirSync(repo)
  makeFixtureRepo('empty-main', { repo })
  mkdirSync(join(repo, 'scripts'))
  writeFileSync(join(repo, 'scripts/kovo-dispatch.mjs'), STUB)
  const git = (...args: string[]) =>
    execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args])
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  const brief = join(root, 'brief.md')
  writeFileSync(brief, 'Map the module graph and report the seams.\n')
  const env = hermeticHostEnv(join(root, 'host'), {
    STUB_DIR: root,
    KOVO_GATE_STATE_DIR: root,
    KOVO_POOL_PROBE_FIXTURE: probeFixture({ local: IDLE_PROBE }),
  })
  const state = env.KOVO_STATE_DIR!
  writeFileSync(join(state, 'housekeeping.last-run'), `${new Date().toISOString()}\n`)
  const queue = (waitingMin: number[]) => {
    const entries = waitingMin.map((min, i) => {
      const enqueuedAt = new Date(Date.now() - min * 60_000).toISOString()
      return { branch: `agents/q${i}`, state: 'queued', enqueuedAt }
    })
    const doc = { schema: 'kovo.merge-train-queue/v1', updatedAt: null, entries }
    writeFileSync(join(state, 'merge-train-queue.json'), JSON.stringify(doc))
  }
  const ledger = (): Row[] => {
    const file = join(state, 'dispatch-backpressure.jsonl')
    if (!existsSync(file)) return []
    return readFileSync(file, 'utf8').trim().split('\n').map(l => JSON.parse(l) as Row)
  }
  const start = (args: string[], stdin?: string) => {
    const input = stdin === undefined ? 'ignore' : openSync(stdin, 'r')
    const argv = [join(CODE, 'scripts/kovo-dispatch.mjs'), ...args, '--queue-poll-ms', '50']
    const child = spawn(process.execPath, argv, {
      cwd: repo,
      env,
      detached: true,
      stdio: [input, 'pipe', 'pipe'],
    })
    const io = { out: '', err: '' }
    child.stdout!.on('data', (c: Buffer) => (io.out += c))
    child.stderr!.on('data', (c: Buffer) => (io.err += c))
    const ended = new Promise<{ code: number | null; signal: string | null }>(done =>
      child.on('close', (exit, signal) => done({ code: exit, signal })),
    )
    t.after(() => {
      try {
        process.kill(-child.pid!, 'SIGKILL')
      } catch (err) {
        assert.equal((err as NodeJS.ErrnoException).code, 'ESRCH')
      }
    })
    const until = async (what: string, cond: () => boolean) => {
      while (!cond()) {
        t.signal.throwIfAborted()
        if (child.exitCode !== null || child.signalCode !== null)
          assert.fail(`ended before ${what}\n${io.out}\n${io.err}`)
        await delay(10)
      }
    }
    return { child, io, ended, until }
  }
  const single = (...extra: string[]) => [
    ...['--stream', 'feat-r', '--prompt-file', brief, '--pool', 'local', '--hold'],
    ...extra,
  ]
  const parked = () => ledger().some(r => r.kind === 'park')
  const started = () => existsSync(join(root, 'worker-started'))
  return { root, brief, state, git, queue, ledger, start, single, parked, started }
}
/** One landing: the old and the new files do not fit together. */
let landings = 0
function moveCheckout(): void {
  const [from, to] = [landings, landings + 1].map(n => (n ? `PS_ETIME_AWK_${n}_` : 'PS_ETIME_AWK'))
  landings++
  for (const name of ['host-counters.mts', 'pool-orphan-reaper.mts']) {
    const file = join(CODE, 'scripts/lib', name)
    const text = readFileSync(file, 'utf8')
    assert.ok(text.includes(from!))
    writeFileSync(file, text.replaceAll(from!, to!))
  }
}
const count = (text: string, re: RegExp) => text.match(new RegExp(re, 'g'))?.length ?? 0

describe('a dispatcher that waited', () => {
  test('nothing changed: the same process image goes on, without a restart', async t => {
    const h = host(t)
    h.queue([50])
    const d = h.start(h.single())
    await d.until('the park', h.parked)
    h.queue([])
    await d.ended
    assert.ok(h.started(), d.io.err)
    assert.doesNotMatch(d.io.err, /CODE_/)
    assert.equal(count(d.io.err, /PRESSURE_PARK /), 1)
  })

  test('changed: the admitted run goes on with the new code, in the same process, and parks only once', async t => {
    const h = host(t)
    h.queue([50])
    // The brief comes from standard input: the new image reads it again.
    const d = h.start(h.single().map(a => (a === h.brief ? '/dev/stdin' : a)), h.brief)
    await d.until('the park', h.parked)
    moveCheckout()
    h.queue([])
    await d.until('the restart', () => d.io.err.includes('CODE_RESTART '))
    h.queue([50]) // the train is over its target again: the place is the run's own, it never waits twice
    const end = await d.ended
    assert.ok(h.started(), d.io.err)
    assert.equal(end.signal, null)
    assert.match(d.io.err, new RegExp(`CODE_RESTART pid=${d.child.pid} passed=admission`))
    assert.doesNotMatch(d.io.err, /POOL-ERROR|does not provide an export/)
    assert.deepEqual(
      h.ledger().map(r => [r.kind, r.ownerPid ?? null]),
      [
        ['park', d.child.pid],
        ['admit', null],
      ],
    )
    assert.match(d.io.out, new RegExp(`DONE exit=${end.code} jobs=1`))
    const logs = [...d.io.out.matchAll(/LOG path=(.+)/g)].map(m => m[1]!)
    assert.equal(logs.length, 1, 'one dispatch log')
    const log = readFileSync(logs[0]!, 'utf8')
    for (const mark of ['PRESSURE_PARK ', 'CODE_RESTART ', 'DONE exit=']) assert.ok(log.includes(mark))
  })

  test('a signal while it restarts ends it with nothing started; one after it stops the job', async t => {
    const during = host(t)
    during.queue([50])
    const a = during.start(during.single())
    await a.until('the park', during.parked)
    moveCheckout()
    during.queue([])
    await a.until('the change', () => a.io.err.includes('CODE_CHANGED '))
    a.child.kill('SIGTERM')
    const cut = await a.ended
    // Caught by the old image (130), or by the kernel's default while the image is replaced.
    assert.ok(cut.code === 130 || cut.signal === 'SIGTERM', JSON.stringify(cut))
    assert.ok(!during.started())

    const later = host(t)
    writeFileSync(join(later.root, 'hold'), '')
    later.queue([50])
    const b = later.start(later.single())
    await b.until('the park', later.parked)
    moveCheckout()
    later.queue([])
    await b.until('the job', later.started)
    assert.match(b.io.err, /CODE_RESTART /)
    const worker = Number(readFileSync(join(later.root, 'worker-started'), 'utf8'))
    b.child.kill('SIGINT')
    const end = await b.ended
    assert.deepEqual(end, { code: 1, signal: null }, b.io.err) // as for a run that never restarted
    assert.throws(() => process.kill(worker, 0), { code: 'ESRCH' })
  })

  test('--dag --after-branch restarts before its first job and does not judge the landed branch again', async t => {
    const h = host(t)
    h.git('branch', 'agents/up')
    const commit = (msg: string) => h.git('commit', '-q', '--allow-empty', '-m', msg)
    h.git('checkout', '-q', 'agents/up')
    commit('up')
    h.git('checkout', '-q', 'main')
    const dag = join(h.root, 'dag.json')
    const jobs = [{ stream: 'feat-r', promptFile: h.brief, hold: true }]
    writeFileSync(dag, JSON.stringify(jobs))
    const d = h.start(['--dag', dag, '--pool', 'local', '--after-branch', 'agents/up'])
    await d.until('the queue', () => d.io.err.includes('QUEUE_WAIT '))
    moveCheckout()
    h.git('merge', '-q', '--no-ff', '-m', 'land', 'agents/up')
    await d.ended
    assert.ok(h.started(), d.io.err)
    assert.match(d.io.err, /CODE_RESTART pid=\d+ passed=queue/)
    assert.equal(count(d.io.err, /QUEUE_WAIT /), 1)
    assert.doesNotMatch(d.io.err, /POOL-ERROR|does not provide an export/)
    const claims = join(h.state, 'dag-runs/.queue-claims')
    assert.deepEqual(readdirSync(claims), [], 'the claim taken before the restart is released at exit')
  })

  test('--dag: a checkout that moves while a node is parked changes nothing for the live run', async t => {
    const h = host(t)
    h.queue([50])
    const dag = join(h.root, 'dag.json')
    const jobs = [{ stream: 'feat-r', promptFile: h.brief, hold: true }]
    writeFileSync(dag, JSON.stringify(jobs))
    const d = h.start(['--dag', dag, '--pool', 'local'])
    await d.until('the park', h.parked)
    moveCheckout()
    h.queue([])
    await d.ended
    assert.ok(h.started(), d.io.err)
    assert.doesNotMatch(d.io.err, /CODE_RESTART|POOL-ERROR|does not provide an export/)
  })
})
