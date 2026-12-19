/**
 * Post-merge P0 auto-dispatch coalesces per file (scripts/lib/post-merge-p0-coalesce.mts + post-merge-p0-dispatch.mts):
 *   - open P0s from different reviews on one file are ONE fix-forward spawn whose brief names every id;
 *   - a P0 whose file another live owner holds (running registry worker, live P0 owner stream, non-landed merge-queue
 *     ticket) is never spawned: one `p0_coalesced` row per id + holder, `POST_MERGE_P0_COALESCED` every pass, and
 *     `--status` shows it owned by the holder;
 *   - once the holder ends, the next pass dispatches once (still-open coalesced P0s on the file as one stream);
 *   - an unreadable registry or queue holds every file (fail closed: zero spawns, reason ledgered);
 *   - a waiting P0 is never stranded: a review pass handed only its NEW P0s still re-evaluates (and groups) it, and a
 *     landing with nothing released still starts a real `--dispatch-open` pass for it (pmr-c1c8d2d0722d).
 * Hermetic: temp git repo + temp state dir; injected holder sources + spawn, or a repo-local stub dispatcher.
 */
import './helpers/subsystem-lock-dir.ts' // before any env spread: a private lock dir
import assert from 'node:assert/strict'
import { type spawn, spawnSync } from 'node:child_process'
import { EventEmitter } from 'node:events'
import {
  appendFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
  writeSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { type HoldRead, type P0HolderSources } from '../scripts/lib/post-merge-p0-coalesce.mts'
import { type DisposableChild, spawnDisposable } from './helpers/disposable.ts'
import * as p0 from '../scripts/lib/post-merge-p0-dispatch.mts'
import * as ledger from '../scripts/lib/post-merge-review-ledger.mts'
import * as pmr from '../scripts/lib/post-merge-review.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CHECK = join(ROOT, 'scripts', 'check-post-merge-review.mts')
const ON_ENV = { ...process.env, [p0.AUTODISPATCH_ENV]: '1' }
const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'p0-test',
  GIT_AUTHOR_EMAIL: 'p0@test.local',
  GIT_COMMITTER_NAME: 'p0-test',
  GIT_COMMITTER_EMAIL: 'p0@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const HERMETIC = Object.fromEntries(
  Object.entries(process.env).filter(([k]) => !/^KOVO_(?:GATE_)?STATE_DIR$/.test(k)),
)
const FILE = 'src/handshake.ts'
const [A, B, C] = ['pmr-00000000000a', 'pmr-00000000000b', 'pmr-00000000000c']

function finding(id: string, extra: Partial<ledger.FindingRecord> = {}): ledger.FindingRecord {
  return {
    kind: 'finding',
    id,
    reviewId: `rv-${id}`,
    severity: 'P0',
    ruleId: 'R6',
    file: FILE,
    line: 1,
    edge: `${id}Caller -> ${id}Callee`,
    proof: 'p',
    branch: null,
    blame: '',
    landed: [],
    base: 'a'.repeat(40),
    head: 'b'.repeat(40),
    status: 'open',
    ts: new Date().toISOString(),
    ...extra,
  }
}

function setup(t: TestContext, rows: ledger.FindingRecord[]) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-p0-coalesce-repo-'))
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-p0-coalesce-state-'))
  t.after(() => {
    rmSync(repo, { recursive: true, force: true })
    rmSync(stateDir, { recursive: true, force: true })
  })
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  mkdirSync(join(repo, 'scripts'))
  writeFileSync(join(repo, 'scripts', 'kernel-manifest.json'), JSON.stringify({ files: [] }))
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  ledger.appendLedger(ledger.ledgerPath(stateDir), rows)
  return { repo, stateDir, git, rows }
}
const records = (stateDir: string) => ledger.readLedger(ledger.ledgerPath(stateDir)).records
const coalescedRows = (stateDir: string) =>
  records(stateDir).filter((r): r is ledger.P0CoalescedRecord => r.kind === 'p0_coalesced')

/**
 * `live`: each dispatcher pid is a real idle process (killed after the test), so the subsystem lock it is handed stays
 * held (the lock checks real PID liveness); otherwise a never-running pid whose lock is stale at once.
 */
function fakeSpawn(live?: TestContext) {
  const calls: string[][] = []
  const children: DisposableChild[] = []
  const fn = ((_cmd: string, argv: string[], opts: { stdio: [unknown, number, number] }) => {
    calls.push(argv)
    writeSync(opts.stdio[2], `${p0.START_MARKER}jobs=1\n`)
    const pid = live ? idle(live, children) : 900_000 + calls.length
    return Object.assign(new EventEmitter(), { pid, unref() {} })
  }) as unknown as typeof spawn
  /** Every live dispatcher exits (its process group gone): the locks they were handed go stale. */
  const stop = () => Promise.all(children.splice(0).map(c => c.killGroup('SIGKILL')))
  return { fn, calls, stop }
}
function idle(t: TestContext, children: DisposableChild[]): number {
  const idler = spawnDisposable(t, process.execPath, ['-e', 'setInterval(() => {}, 1000)'], {
    stdio: 'ignore',
  })
  children.push(idler)
  return idler.child.pid!
}

const FREE: HoldRead = { kind: 'read', holds: new Map() }
interface HolderState {
  registry: HoldRead
  queue: HoldRead
}
/** Injected registry + queue; `state` is mutated between passes to model a holder starting / ending. */
function holders(state: HolderState): P0HolderSources {
  return { registry: async () => state.registry, queue: async () => state.queue }
}

function harness(
  t: TestContext,
  rows: ledger.FindingRecord[],
  state: HolderState,
  live?: TestContext,
) {
  const env = setup(t, rows)
  const sp = fakeSpawn(live)
  const said: string[] = []
  const deps = {
    env: ON_ENV,
    spawn: sp.fn,
    isAlive: () => true,
    pollMs: 5,
    say: (m: string) => said.push(m),
    holders: holders(state),
  }
  const run = (findings = env.rows) =>
    p0.dispatchOpenP0s({ repo: env.repo, stateDir: env.stateDir, findings }, deps)
  return { ...env, sp, said, run }
}

describe('post-merge P0 per-file coalescing', () => {
  test('two open P0s from different reviews on one file: exactly ONE spawn listing both ids', async t => {
    const h = harness(t, [finding(A), finding(B, { line: 9 })], { registry: FREE, queue: FREE })
    const out = await h.run()
    assert.deepEqual(
      out.map(o => [o.id, o.status, o.stream]),
      [
        [A, 'dispatched', p0.p0Stream(A)],
        [B, 'grouped', p0.p0Stream(A)],
      ],
    )
    assert.equal(h.sp.calls.length, 1)
    const brief = readFileSync(join(h.stateDir, 'post-merge-p0', `${A}.prompt.md`), 'utf8')
    for (const id of [A, B]) assert.ok(brief.includes(`\`${p0.FIXES_TRAILER}: ${id}\``), id)
  })

  test('a running worker holding the file: zero spawns, one p0_coalesced row, status owned by the holder', async t => {
    const state: HolderState = {
      registry: { kind: 'read', holds: new Map([[FILE, ['structural-dag-job']]]) },
      queue: FREE,
    }
    const h = harness(t, [finding(A)], state)
    for (let pass = 0; pass < 2; pass++) {
      const out = await h.run()
      assert.deepEqual(
        out.map(o => [o.id, o.status]),
        [[A, 'coalesced']],
      )
    }
    assert.equal(h.sp.calls.length, 0)
    assert.deepEqual(
      coalescedRows(h.stateDir).map(r => [r.id, r.holder, r.holderKind, r.file, r.reason]),
      [[A, 'structural-dag-job', 'registry_worker', FILE, null]],
      'ledgered once per id + holder',
    )
    const line = `POST_MERGE_P0_COALESCED id=${A} holder=structural-dag-job kind=registry_worker file=${FILE}`
    assert.equal(h.said.filter(l => l === line).length, 2, 'printed every pass')
    assert.ok(readFileSync(ledger.p0LogPath(h.stateDir), 'utf8').includes(line))
    const [row] = p0.collectP0Status(h.stateDir)
    assert.deepEqual(
      [row!.owner, row!.claim, row!.coalescedBy],
      [
        'structural-dag-job',
        'coalesced',
        { holder: 'structural-dag-job', holderKind: 'registry_worker' },
      ],
    )
    assert.match(
      p0.p0StatusLines([row!])[0]!,
      /owner=structural-dag-job claim=coalesced holder_kind=registry_worker/,
    )
  })

  test("another P0's fix bot editing the file outside its locked finding file: zero spawns (pmr-85c609ac9104)", async t => {
    // B's fix-forward edits FILE through its lane / widened lease; its subsystem lock keys only B's own finding file.
    const other = p0.p0Stream(B)
    const state: HolderState = {
      registry: { kind: 'read', holds: new Map([[FILE, [other]]]) },
      queue: FREE,
    }
    const h = harness(t, [finding(A)], state)
    const out = await h.run()
    assert.deepEqual(
      out.map(o => [o.id, o.status]),
      [[A, 'coalesced']],
    )
    assert.equal(h.sp.calls.length, 0)
    assert.deepEqual(
      coalescedRows(h.stateDir).map(r => [r.id, r.holder, r.holderKind, r.file]),
      [[A, other, 'registry_worker', FILE]],
    )
    // The P0's own fix-forward streams (`fix-p0-<id>`, `-w`) never hold it.
    state.registry = {
      kind: 'read',
      holds: new Map([[FILE, [p0.p0Stream(A), `${p0.p0Stream(A)}-w`]]]),
    }
    assert.deepEqual(
      (await h.run()).map(o => [o.id, o.status]),
      [[A, 'dispatched']],
    )
  })

  test('after the holder ends, the next pass dispatches once (and the wait ends in the fold)', async t => {
    const state: HolderState = {
      registry: FREE,
      queue: { kind: 'read', holds: new Map([[FILE, ['agents/other']]]) },
    }
    const h = harness(t, [finding(A)], state)
    assert.deepEqual(
      (await h.run()).map(o => o.status),
      ['coalesced'],
    )
    assert.equal(coalescedRows(h.stateDir)[0]!.holderKind, 'merge_queue')
    state.queue = FREE // the ticket landed
    assert.deepEqual(
      (await h.run()).map(o => o.status),
      ['dispatched'],
    )
    assert.deepEqual(
      (await h.run()).map(o => o.status),
      ['owned'],
    )
    assert.equal(h.sp.calls.length, 1)
    assert.equal(ledger.foldLedger(records(h.stateDir)).coalesced.has(A), false)
  })

  test('P0s waiting behind a live P0 owner stream dispatch as ONE grouped stream once it lands', async t => {
    const h = harness(t, [finding(A)], { registry: FREE, queue: FREE }, t)
    assert.deepEqual(
      (await h.run()).map(o => o.status),
      ['dispatched'],
    )
    const later = [finding(B), finding(C, { line: 7 })]
    ledger.appendLedger(ledger.ledgerPath(h.stateDir), later)
    const all = [h.rows[0]!, ...later]
    assert.deepEqual(
      (await h.run(all)).map(o => [o.id, o.status]),
      [
        [A, 'owned'],
        [B, 'coalesced'],
        [C, 'coalesced'],
      ],
    )
    assert.deepEqual(
      coalescedRows(h.stateDir).map(r => [r.id, r.holder, r.holderKind]),
      [
        [B, `post-merge-p0:${p0.p0Stream(A)}`, 'subsystem_lock'],
        [C, `post-merge-p0:${p0.p0Stream(A)}`, 'subsystem_lock'],
      ],
    )
    assert.equal(h.sp.calls.length, 1)
    ledger.closeFinding(ledger.ledgerPath(h.stateDir), A, 'f'.repeat(40), { kind: 'fix' }) // A's stream landed
    await h.sp.stop() // ... and its dispatcher exited: the subsystem lock it held is released
    assert.deepEqual(
      (await h.run(all)).map(o => [o.id, o.status, o.stream]),
      [
        [B, 'dispatched', p0.p0Stream(B)],
        [C, 'grouped', p0.p0Stream(B)],
      ],
    )
    assert.equal(h.sp.calls.length, 2)
    const brief = readFileSync(join(h.stateDir, 'post-merge-p0', `${B}.prompt.md`), 'utf8')
    for (const id of [B, C]) assert.ok(brief.includes(`\`${p0.FIXES_TRAILER}: ${id}\``), id)
  })

  test('an unreadable registry or queue fails closed: zero spawns, reason ledgered', async t => {
    const state: HolderState = { registry: { kind: 'unreadable', reason: 'bad json' }, queue: FREE }
    const h = harness(t, [finding(A)], state)
    assert.deepEqual(
      (await h.run()).map(o => o.status),
      ['coalesced'],
    )
    state.registry = FREE
    state.queue = { kind: 'unreadable', reason: 'schema' }
    assert.deepEqual(
      (await h.run()).map(o => o.status),
      ['coalesced'],
    )
    assert.equal(h.sp.calls.length, 0)
    assert.deepEqual(
      coalescedRows(h.stateDir).map(r => [r.holder, r.holderKind, r.reason]),
      [
        ['worker-registry', 'registry_unreadable', 'bad json'],
        ['merge-train-queue', 'queue_unreadable', 'schema'],
      ],
    )
  })
})

describe('a waiting P0 is re-evaluated by the production triggers', () => {
  test('a later review pass handed only its new P0 groups the waiting same-file P0 into ONE spawn', async t => {
    const state: HolderState = {
      registry: FREE,
      queue: { kind: 'read', holds: new Map([[FILE, ['agents/other']]]) },
    }
    const h = harness(t, [finding(A)], state)
    assert.deepEqual(
      (await h.run()).map(o => o.status),
      ['coalesced'],
    )
    state.queue = FREE // the ticket landed
    const later = finding(B, { line: 4 })
    ledger.appendLedger(ledger.ledgerPath(h.stateDir), [later])
    // post-merge-review runReview passes only the review's own new P0s.
    assert.deepEqual(
      (await h.run([later])).map(o => [o.id, o.status, o.stream]),
      [
        [A, 'dispatched', p0.p0Stream(A)],
        [B, 'grouped', p0.p0Stream(A)],
      ],
    )
    assert.equal(h.sp.calls.length, 1)
    assert.deepEqual(p0.waitingP0s(ledger.ledgerPath(h.stateDir)), [])
  })

  test('a landing that releases nothing still starts a real --dispatch-open pass for a waiting P0', async t => {
    const env = setup(t, [finding(A)])
    const file = ledger.ledgerPath(env.stateDir)
    const wait = { holder: 'agents/other', holderKind: 'merge_queue' as const, file: FILE }
    ledger.appendLedger(file, [
      { kind: 'p0_coalesced', id: A, ...wait, reason: null, ts: new Date().toISOString() },
    ])
    assert.deepEqual(
      p0.waitingP0s(file).map(f => f.id),
      [A],
    )
    const head = env.git('rev-parse', 'HEAD')
    writeFileSync(
      join(env.repo, 'scripts', 'kovo-dispatch.mjs'),
      `process.stderr.write(${JSON.stringify(p0.START_MARKER)} + 'jobs=1\\n')\n`,
    )
    // Production spawn path (detached, env from process.env): dispatch on, holder sources read this state dir.
    const saved = { auto: process.env[p0.AUTODISPATCH_ENV], ...pickStateEnv() }
    process.env[p0.AUTODISPATCH_ENV] = '1'
    process.env.KOVO_STATE_DIR = env.stateDir
    delete process.env.KOVO_GATE_STATE_DIR
    t.after(() => {
      restoreEnv(p0.AUTODISPATCH_ENV, saved.auto)
      restoreEnv('KOVO_STATE_DIR', saved.state)
      restoreEnv('KOVO_GATE_STATE_DIR', saved.gate)
    })
    const out = pmr.startPostMergeReview({
      repo: env.repo,
      baseSha: head,
      headSha: head,
      branches: [{ name: 'agents/other', sha: head }],
      stateDir: env.stateDir,
      queueFile: join(env.stateDir, 'queue.json'),
    })
    assert.deepEqual([out.released, out.skipped], [[], 'no_prod_files'])
    const dispatchedA = () =>
      records(env.stateDir).some(r => r.kind === 'p0_dispatched' && r.id === A)
    const deadline = Date.now() + 4_000
    while (!dispatchedA() && Date.now() < deadline) await new Promise(r => setTimeout(r, 25))
    const passLog = join(env.stateDir, 'merge-logs', 'post-merge-p0-dispatch-open.log')
    let log = ''
    try {
      log = readFileSync(passLog, 'utf8')
    } catch (err) {
      log = `no pass log: ${(err as Error).message}`
    }
    assert.ok(dispatchedA(), `the landing re-evaluates the waiting P0: ${log}`)
    assert.equal(ledger.foldLedger(records(env.stateDir)).coalesced.has(A), false)
  })
})

function pickStateEnv() {
  return { state: process.env.KOVO_STATE_DIR, gate: process.env.KOVO_GATE_STATE_DIR }
}
function restoreEnv(key: string, value: string | undefined) {
  if (value === undefined) delete process.env[key]
  else process.env[key] = value
}

describe('real processes: check-post-merge-review --dispatch-open', () => {
  type Env = ReturnType<typeof setup>
  /** `stateEnv` is the caller's state-root env; default: registry + queue beside the ledger (`KOVO_STATE_DIR`). */
  function cli(
    t: TestContext,
    prepare: (env: Env) => void,
    stateEnv: (env: Env) => NodeJS.ProcessEnv = env => ({ KOVO_STATE_DIR: env.stateDir }),
  ) {
    const env = setup(t, [finding(A)])
    const argvLog = join(env.stateDir, 'dispatch-argv.jsonl')
    writeFileSync(
      join(env.repo, 'scripts', 'kovo-dispatch.mjs'),
      `import { appendFileSync } from 'node:fs'\n` +
        `appendFileSync(process.env.FAKE_ARGV_LOG, JSON.stringify(process.argv.slice(2)) + '\\n')\n` +
        `process.stderr.write(${JSON.stringify(p0.START_MARKER)} + 'jobs=1\\n')\n`,
    )
    appendFileSync(argvLog, '')
    prepare(env)
    const r = spawnSync(
      process.execPath,
      [CHECK, '--dispatch-open', '--json', '--state-dir', env.stateDir, '--root', env.repo],
      {
        cwd: env.repo,
        encoding: 'utf8',
        env: {
          ...HERMETIC,
          ...stateEnv(env),
          [p0.AUTODISPATCH_ENV]: '1',
          FAKE_ARGV_LOG: argvLog,
        },
        timeout: 10_000,
      },
    )
    assert.equal(r.status, 0, r.stderr)
    const outcomes = JSON.parse(r.stdout).outcomes as Array<{ status: string; holderKind?: string }>
    return { outcomes, spawned: readFileSync(argvLog, 'utf8').trim(), stderr: r.stderr, env }
  }

  test('an unparseable worker registry: coalesced, nothing spawned', t => {
    const { outcomes, spawned, stderr } = cli(t, env =>
      writeFileSync(join(env.stateDir, 'worker-registry.json'), '{not json'),
    )
    assert.deepEqual(
      outcomes.map(o => [o.status, o.holderKind]),
      [['coalesced', 'registry_unreadable']],
    )
    assert.equal(spawned, '')
    assert.match(
      stderr,
      /POST_MERGE_P0_COALESCED id=pmr-00000000000a holder=worker-registry kind=registry_unreadable/,
    )
  })

  test('a queued merge-train ticket touching the file: coalesced behind that branch', t => {
    const { outcomes, spawned } = cli(t, env => {
      env.git('checkout', '-q', '-b', 'agents/other')
      mkdirSync(join(env.repo, 'src'))
      writeFileSync(join(env.repo, FILE), 'x\n')
      env.git('add', FILE)
      env.git('commit', '-q', '-m', 'touch')
      const sha = env.git('rev-parse', 'HEAD')
      env.git('checkout', '-q', 'main')
      const ticket = { branch: 'agents/other', sha, state: 'queued' }
      const queue = { schema: 'kovo.merge-train-queue/v1', updatedAt: null, entries: [ticket] }
      writeFileSync(join(env.stateDir, 'merge-train-queue.json'), JSON.stringify(queue))
    })
    assert.deepEqual(
      outcomes.map(o => [o.status, o.holderKind]),
      [['coalesced', 'merge_queue']],
    )
    assert.equal(spawned, '')
  })

  // pmr-439df76dd457: holder reads follow the caller's env (where the registry / queue writers write), never the
  // gate ledger dir, which does not follow KOVO_STATE_DIR. Pinning them to the ledger dir read absent files (empty =
  // no holder) and spawned a fix-forward on a held file.
  const tempDir = (t: TestContext, prefix: string) => {
    const dir = mkdtempSync(join(tmpdir(), prefix))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    return dir
  }
  const badRegistry = (dir: string) => {
    mkdirSync(dir, { recursive: true })
    writeFileSync(join(dir, 'worker-registry.json'), '{not json')
  }

  test('KOVO_STATE_DIR apart from the ledger dir: the registry there holds the file', t => {
    const root = tempDir(t, 'kovo-p0-coalesce-root-')
    const { outcomes, spawned } = cli(
      t,
      () => badRegistry(root),
      env => ({ KOVO_STATE_DIR: root, KOVO_GATE_STATE_DIR: env.stateDir }),
    )
    assert.deepEqual(
      outcomes.map(o => [o.status, o.holderKind]),
      [['coalesced', 'registry_unreadable']],
    )
    assert.equal(spawned, '')
  })

  test('KOVO_GATE_STATE_DIR without KOVO_STATE_DIR: the registry stays under $HOME', t => {
    const home = tempDir(t, 'kovo-p0-coalesce-home-')
    const { outcomes, spawned } = cli(
      t,
      () => badRegistry(join(home, '.config', 'kovo')),
      // NODE_TEST_CONTEXT dropped: activeRegistryHolds skips the registry under a test runner without KOVO_STATE_DIR.
      env => ({ HOME: home, KOVO_GATE_STATE_DIR: env.stateDir, NODE_TEST_CONTEXT: undefined }),
    )
    assert.deepEqual(
      outcomes.map(o => [o.status, o.holderKind]),
      [['coalesced', 'registry_unreadable']],
    )
    assert.equal(spawned, '')
  })
})
