// @isolated: runs scripts in this process (helpers/scripts-in-test-process.ts replaces globals)
/**
 * A coding session's test files on a free tests-only machine (session-tests-run.mts, session-tests-broker.mts): the real
 * session command in a real worktree, the real broker processes, placement, lease ledger and `remote-gate` of
 * tests-only-fanout-rig.ts. Only ssh and what runs on the machine are stand-ins.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import {
  appendFileSync,
  chmodSync,
  cpSync,
  existsSync,
  linkSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  utimesSync,
  watch,
  writeFileSync,
} from 'node:fs'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { serveSessionTests } from '../scripts/lib/session-tests-broker.mts'
import { redOnMachine, runFaultTree } from '../scripts/lib/session-tests-fault.mts'
import {
  type AnswerLine,
  answerPath,
  openSessionTests,
  parseSessionTestsNotice,
  type SessionTestsNotice,
  snapshotWorktree,
} from '../scripts/lib/session-tests-run.mts'
import { ensureInfoExcludes, SESSION_TESTS_DIR } from '../scripts/lib/worker-inbox.mts'
import { quoteUntrusted } from '../scripts/lib/tests-only-trust.mts'
import { holdMachine, NO_POLL, refusals } from './helpers/held-machine.ts'
import { macGateRig } from './helpers/mac-gate-rig.ts'
import { IDLE_PROBE } from './helpers/pool-probe-fixture.ts'
import { spawnAsync, startForTest, UNTIL_THE_TEST_ENDS } from './helpers/spawn-async.ts'
import { fanoutRig, LINUX, MAC, type NodeScript, PRIMARY } from './helpers/tests-only-fanout-rig.ts'

const script = (rel: string) => fileURLToPath(new URL(`../scripts/${rel}`, import.meta.url))
const moduleUrl = (rel: string) => pathToFileURL(script(rel)).href
const STREAM = 'session-a'
const ASKED = '[kovo-dispatch] SESSION_TESTS b64='
/** More files than the machine has cores: it gets them in several batches. */
const MANY = Array.from({ length: 24 }, (_, i) => `tests/f${i}.test.ts`)
const [FIRST = ''] = MANY

/** A test file that notes its run; the first one ends only once `go` exists, so a machine has time to take the rest. */
const body = (dir: string, file: string) => `
import { appendFileSync, existsSync } from 'node:fs'
import { test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
test('case of ${file}', async () => {
  appendFileSync(${JSON.stringify(join(dir, 'here'))}, '${file}\\n')
  if (${file === FIRST}) while (!existsSync(${JSON.stringify(join(dir, 'go'))})) await delay(20)
  if (existsSync(${JSON.stringify(join(dir, 'break'))})) throw new Error('broken here')
})
`

const until = async (what: string, ready: () => boolean, t: TestContext) => {
  while (!ready()) {
    assert.ok(!t.signal.aborted, `gave up waiting for ${what}`)
    await delay(20)
  }
}

/** `apart`: the worktree belongs to a clone with objects of its own, as on another node. */
function rigOf(
  t: TestContext,
  files: readonly string[] = MANY,
  apart = false,
  moreMacs: readonly string[] = [],
) {
  const rig = fanoutRig(t, { files, keepsCalls: true, probes: { local: IDLE_PROBE }, moreMacs })
  rig.change(Object.fromEntries(files.map(f => [f, body(rig.dir, f)])))
  const wt = join(rig.dir, 'wt')
  if (apart) rig.git('clone', '-q', '--no-local', rig.local, wt)
  else rig.git('worktree', 'add', '-q', '-b', 'agents/session-a', wt)
  ensureInfoExcludes(wt)
  const env: NodeJS.ProcessEnv = { ...rig.env, KOVO_FAST_TEST_JOBS: '1' }
  const logs = join(rig.dir, 'logs')
  mkdirSync(logs)
  writeFileSync(rig.runsLog, '')
  const logOf = (pid: number | undefined) => join(logs, `batch-x-${pid}-${STREAM}.log`)
  const notices: SessionTestsNotice[] = []
  const said: string[] = []
  const rows = () =>
    readFileSync(rig.runsLog, 'utf8')
      .split('\n')
      .filter(Boolean)
      .map(l => JSON.parse(l) as { node: string; kind: string; files: string[]; phase: string })
  const here = () => {
    const path = join(rig.dir, 'here')
    return existsSync(path) ? readFileSync(path, 'utf8').split('\n').filter(Boolean) : []
  }
  return {
    ...rig,
    wt,
    env,
    logs,
    logOf,
    notices,
    said,
    rows,
    /** The files that ran in the session, in order. */
    here,
    go: () => writeFileSync(join(rig.dir, 'go'), ''),
    machine: (answers: Readonly<Record<string, NodeScript>>) =>
      writeFileSync(rig.scriptPath, JSON.stringify(answers)),
    /** The `worker-exec` side; its lines go into the job log of the dispatcher `pid`. */
    job: (pid = process.pid, node = 'local') => {
      const channel = openSessionTests({
        ...{ stream: STREAM, node, worktree: wt },
        announce: line => {
          const n = parseSessionTestsNotice(line)
          if (n) notices.push(n)
          // The rig's folder goes first when the test ends.
          if (existsSync(logs)) appendFileSync(logOf(pid), `${line}\n`)
        },
      })
      t.after(() => channel.close())
      return channel
    },
    serve: (repo = rig.local, hostOf: (node: string) => string | null = () => null) => {
      const say = (l: string) => void said.push(l)
      const at = { streams: [STREAM], jobLogDir: logs, repo, env, hostOf, say }
      const stop = serveSessionTests(at)
      t.after(stop)
      return stop
    },
    session: (asked: readonly string[] = files, more: NodeJS.ProcessEnv = {}) =>
      spawnAsync(t, process.execPath, [script('session-tests.mts'), ...asked], {
        cwd: wt,
        env: { ...env, ...more },
        signal: t.signal,
      }),
    /** Another worktree of the repository with `faults` planted in it, by path. */
    faultTree: (name: string, faults: Readonly<Record<string, string>>) => {
      const tree = join(rig.dir, name)
      rig.git('worktree', 'add', '-q', '--detach', tree)
      for (const [rel, text] of Object.entries(faults)) writeFileSync(join(tree, rel), text)
      return tree
    },
    /** The tests of `tree`, asked for from the session's worktree. */
    fault: (tree: string, asked: readonly string[]) =>
      spawnAsync(
        t,
        process.execPath,
        [script('session-tests.mts'), '--fault-tree', tree, ...asked],
        { cwd: wt, env, signal: t.signal },
      ),
    /** The same command, to be watched while it runs. */
    live: () =>
      startForTest(t, process.execPath, [script('session-tests.mts'), ...files], { cwd: wt, env }),
    /** A machine that is in its second batch until `release`; resolves to the files of the first one. */
    inSecond: async () => {
      await until('the second batch', () => existsSync(`${rig.runsLog}.${MAC}`), t)
      const head = rows().find(r => r.node === MAC)?.files ?? []
      assert.ok(head.length > 0 && head.length < files.length, `${head.length} files`)
      assert.ok(!rows().some(r => r.phase === 'end'))
      return head
    },
    release: () =>
      appendFileSync(rig.runsLog, `${JSON.stringify({ node: 'test', kind: 'go', files: [] })}\n`),
    taken: () => until('the machine', () => rows().some(r => r.node === MAC), t),
    /** Every trace of a run is gone: its ref, its lease and its request. */
    gone: async () => {
      const ledger = join(rig.dir, 'leases.json')
      const all = () =>
        existsSync(ledger)
          ? (JSON.parse(readFileSync(ledger, 'utf8')) as { leases: { caller?: string }[] }).leases
          : []
      // A dispatcher keeps its own node on a cooldown lease after a job; that is no lease of the run.
      const leases = () => all().filter(l => l.caller !== 'kovo-dispatch:cooldown')
      const refs = () => rig.git('for-each-ref', 'refs/kovo/')
      await until('the lease and the ref to go', () => !leases().length && refs() === '', t)
    },
  }
}

const SECOND = { holdSecondFor: 'test:go' }
/** The files a session's output calls proven by the machine, in order. */
const provenIn = (output: string) =>
  output.split('\n').flatMap(l => {
    const [ok, file = '', where] = l.split(' ')
    return ok === 'ok' && where === `(${MAC})` ? [file] : []
  })

const last = (text: string) => text.trimEnd().split('\n').at(-1)

describe('a session and its tests on a tests-only machine', { concurrency: 4 }, () => {
  test('the snapshot is the worktree, and touches neither branch, index nor files', t => {
    const rig = rigOf(t, MANY.slice(0, 4))
    const git = (...args: string[]) => rig.git('-C', rig.wt, ...args)
    const put = (rel: string, text: string) => writeFileSync(join(rig.wt, rel), text)
    put('README.md', 'changed\n')
    put('tests/new.test.ts', '// new\n')
    put('tests/staged.test.ts', '// staged\n')
    git('add', 'tests/staged.test.ts')
    rmSync(join(rig.wt, 'tests/f3.test.ts'))
    mkdirSync(join(rig.wt, 'sub/node_modules'), { recursive: true })
    put('sub/node_modules/x.js', '')
    put('.kovo-handoff.md', 'note\n')
    git('add', '-f', '.kovo-handoff.md') // staged, and excluded all the same
    mkdirSync(join(rig.wt, SESSION_TESTS_DIR))
    put(`${SESSION_TESTS_DIR}/r`, '')
    const facts = () =>
      [
        git('status', '--porcelain'),
        git('ls-files', '-s'),
        git('rev-parse', 'HEAD'),
        git('symbolic-ref', 'HEAD'),
        git('for-each-ref'),
      ].join('\n--\n')
    const before = facts()
    const sha = snapshotWorktree(rig.wt, rig.env)
    assert.equal(facts(), before)
    assert.equal(git('rev-parse', `${sha}^`), git('rev-parse', 'HEAD'))
    assert.deepEqual(git('diff', '--name-status', 'HEAD', sha).split('\n'), [
      'M\tREADME.md',
      'D\ttests/f3.test.ts',
      'A\ttests/new.test.ts',
      'A\ttests/staged.test.ts',
    ])
    assert.equal(git('show', `${sha}:README.md`), 'changed')
  })

  test('outside a job every file runs here; a red one decides and is shown in full', async t => {
    const files = MANY.slice(0, 3)
    const rig = rigOf(t, files)
    rig.go()
    const green = await rig.session()
    assert.equal(green.status, 0, green.stdout + green.stderr)
    assert.deepEqual(rig.here(), files, 'in the given order')
    assert.equal(last(green.stdout), 'session-tests: 3 file(s), 0 failed; ran 3 here')
    assert.ok(!green.stdout.includes('case of'), 'a passing file is one line')

    const missing = await rig.session([files[1]!, 'tests/none.test.ts'])
    assert.equal(missing.status, 1)
    assert.match(missing.stdout, /== FAILED tests\/none\.test\.ts\n.*none\.test\.ts/)
    assert.equal(last(missing.stdout), 'session-tests: 2 file(s), 1 failed; ran 2 here')

    writeFileSync(join(rig.dir, 'break'), '')
    const red = await rig.session([files[1]!])
    assert.equal(red.status, 1)
    assert.match(red.stdout, /== FAILED tests\/f1\.test\.ts\n[^]*broken here/)
    assert.equal((await rig.session([])).status, 2, 'no file is no pass')
  })

  test('nobody answers: every file runs here, and the request is withdrawn', async t => {
    const files = MANY.slice(0, 3)
    const rig = rigOf(t, files)
    const channel = rig.job()
    const run = rig.session()
    await until('the request', () => rig.notices.length > 0, t)
    rig.go()
    const r = await run
    assert.equal(r.status, 0, r.stdout + r.stderr)
    assert.deepEqual(rig.here(), files)
    await until('the withdrawal', () => rig.notices.length > 1, t)
    const [asked, over] = rig.notices
    assert.ok(asked?.state === 'asked' && over?.state === 'over')
    assert.equal(over.id, asked.request.id)
    assert.deepEqual(asked.request.files, files)
    assert.deepEqual(readdirSync(join(rig.wt, SESSION_TESTS_DIR)), [])
    channel.close()
    assert.ok(!existsSync(join(rig.wt, SESSION_TESTS_DIR)))
    assert.equal(rig.git('-C', rig.wt, 'status', '--porcelain', '--ignored'), '')
  })

  test('a machine takes the run: only its red and its open files run here as well', async t => {
    const rig = rigOf(t)
    const [red, skipped] = [MANY[20]!, MANY[21]!]
    rig.machine({ [MAC]: { fail: [red], skip: [skipped] } })
    writeFileSync(join(rig.wt, MANY[5]!), `${body(rig.dir, MANY[5]!)}// not committed\n`)
    rig.job()
    rig.serve()
    const run = rig.session()
    await until('the verdicts', () => rig.rows().some(r => r.node === MAC && r.phase === 'end'), t)
    const [asked] = rig.notices
    assert.ok(asked?.state === 'asked')
    const sent = rig.git('show', `${asked.request.sha}:${MANY[5]}`)
    assert.match(sent, /\/\/ not committed$/)
    assert.deepEqual(rig.here(), [FIRST], 'nothing else was started meanwhile')
    rig.go()
    const r = await run
    assert.equal(r.status, 0, r.stdout + r.stderr)
    assert.deepEqual(rig.here(), [FIRST, red, skipped])
    assert.match(r.stdout, new RegExp(`runs here again: ${red} \\(failed on ${MAC}: boom`))
    assert.match(r.stdout, new RegExp(`runs here again: ${skipped} \\(skipped on ${MAC}`))
    assert.equal(last(r.stdout), `session-tests: 24 file(s), 0 failed; ran 3 here, 21 on ${MAC}`)
    await rig.gone()
    assert.ok(rig.rows().every(row => row.node !== PRIMARY && row.node !== LINUX))
  })

  test('a worker on another node is reached over ssh, by the host of our own registry', async t => {
    const rig = rigOf(t, MANY, true)
    writeFileSync(join(rig.wt, 'tests/only-there.test.ts'), '// new\n')
    rig.machine({})
    const line = (n: SessionTestsNotice) =>
      `${ASKED}${Buffer.from(JSON.stringify(n)).toString('base64')}\n`
    rig.job(process.pid, 'worker-7')
    rig.serve(rig.local, node => (node === 'worker-7' ? 'host-of-7' : null))
    const run = rig.session()
    await rig.taken()
    rig.go()
    const r = await run
    assert.equal(last(r.stdout), `session-tests: 24 file(s), 0 failed; ran 1 here, 23 on ${MAC}`)
    const calls = rig.calls('ssh').filter(c => c.args.includes('host-of-7'))
    assert.equal(calls.length, 2, 'one fetch and one write')
    await rig.gone()

    const [asked] = rig.notices
    assert.ok(asked?.state === 'asked')
    const request = { ...asked.request, id: 'f'.repeat(24) }
    const forged = line({ ...asked, node: 'evil-host', request })
    appendFileSync(rig.logOf(process.pid), forged)
    await until('the refusal', () => rig.said.some(l => l.includes('no pool node evil-host')), t)
    assert.ok(rig.calls('ssh').every(c => !c.args.includes('evil-host')))
  })

  test('a machine that dies leaves every file to the session', async t => {
    const rig = rigOf(t)
    rig.machine({ [MAC]: { die: true } })
    rig.job()
    rig.serve()
    const run = rig.session()
    await rig.taken()
    rig.go()
    const r = await run
    assert.equal(r.status, 0, r.stdout + r.stderr)
    assert.deepEqual([...rig.here()].sort(), [...MANY].sort())
    assert.equal(last(r.stdout), 'session-tests: 24 file(s), 0 failed; ran 24 here')
    await rig.gone()
  })

  test('a batch is proven as soon as it is done, while the next one still runs', async t => {
    const rig = rigOf(t)
    rig.machine({ [MAC]: SECOND })
    rig.job()
    rig.serve()
    const run = rig.live()
    const closed = once(run.child, 'close')
    await rig.taken()
    const t0 = performance.now()
    const ms = () => Math.round(performance.now() - t0)
    const first = await rig.inSecond()
    await until('the first batch', () => provenIn(run.output()).length > 0, t)
    t.diagnostic(
      `first \`proven\` ${ms()} ms after the machine started, second batch still running`,
    )
    assert.deepEqual(provenIn(run.output()).sort(), [...first].sort())
    assert.ok(!rig.rows().some(r => r.phase === 'end'), 'the run goes on')
    rig.release()
    await until('the rest', () => provenIn(run.output()).length === MANY.length - 1, t)
    t.diagnostic(`last \`proven\` after ${ms()} ms`)
    rig.go()
    assert.deepEqual(await closed, [0, null], run.output())
    assert.deepEqual(provenIn(run.output()).sort(), MANY.slice(1).sort(), 'one verdict each')
    assert.deepEqual(rig.here(), [FIRST])
    await rig.gone()
  })

  test('a red file of the first batch runs here at once, and the second batch goes on', async t => {
    const rig = rigOf(t)
    const red = MANY.at(-1) ?? ''
    rig.machine({ [MAC]: { ...SECOND, fail: [red] } })
    rig.job()
    rig.serve()
    const run = rig.live()
    const closed = once(run.child, 'close')
    const first = await rig.inSecond()
    assert.ok(first.includes(red))
    rig.go() // the one slot here is free
    await until('the red file', () => rig.here().includes(red), t)
    assert.ok(!rig.rows().some(r => r.phase === 'end'), 'the run goes on')
    rig.release()
    assert.deepEqual(await closed, [0, null], run.output())
    assert.equal(run.output().split(`runs here again: ${red} (failed on ${MAC}: boom`).length, 2)
    assert.deepEqual(rig.here(), [FIRST, red])
    assert.equal(
      last(run.output()),
      `session-tests: 24 file(s), 0 failed; ran 2 here, 22 on ${MAC}`,
    )
  })

  test('a request withdrawn in the second batch keeps the verdicts of the first, and gets no other', async t => {
    const rig = rigOf(t)
    rig.machine({ [MAC]: SECOND })
    rig.job()
    rig.serve()
    const run = rig.live()
    const first = await rig.inSecond()
    await until('the first batch', () => provenIn(run.output()).length > 0, t)
    const [asked] = rig.notices
    assert.ok(asked?.state === 'asked')
    const kept = join(rig.dir, 'kept-answer') // the session removes its own name of the file
    linkSync(answerPath(rig.wt, asked.request.id), kept)
    run.child.kill('SIGTERM')
    const answer = () => readFileSync(kept, 'utf8')
    await until('the end of the answer', () => answer().includes('"end"'), t)
    await rig.gone()
    const lines = answer().split('\n').filter(Boolean)
    const [taken, proven, ...rest] = lines.map(l => JSON.parse(l) as AnswerLine)
    assert.equal(taken?.kind, 'taken')
    assert.deepEqual(proven, { kind: 'proven', files: first })
    assert.deepEqual(rest, [{ kind: 'end' }])
  })

  test('a machine lost in the second batch: the first stands, the rest runs here', async t => {
    const rig = rigOf(t)
    rig.machine({ [MAC]: { ...SECOND, dieInSecond: true } })
    rig.job()
    rig.serve()
    const run = rig.live()
    const closed = once(run.child, 'close')
    const first = await rig.inSecond()
    rig.release()
    rig.go()
    assert.deepEqual(await closed, [0, null], run.output())
    const others = MANY.filter(f => !first.includes(f))
    assert.deepEqual([...rig.here()].sort(), others.sort())
    assert.deepEqual(provenIn(run.output()).sort(), [...first].sort())
    await rig.gone()
  })

  test('the session takes the lines of several batches in any order, and the first verdict of a file', async t => {
    const files = MANY.slice(0, 6)
    const [, a = '', b = '', c = '', d = '', e = ''] = files
    const rig = rigOf(t, files)
    rig.job()
    const run = rig.session()
    await until('the request', () => rig.notices.length > 0, t)
    const [asked] = rig.notices
    assert.ok(asked?.state === 'asked')
    const open = (file: string): AnswerLine => ({ kind: 'open', files: [{ file, reason: 'why' }] })
    const lines: AnswerLine[] = [
      { kind: 'taken', node: 'm', files },
      open(d),
      { kind: 'proven', files: [b] },
      { kind: 'back', files: [e] },
      open(a),
      { kind: 'proven', files: [c, d] },
      open(b),
      { kind: 'end' },
    ]
    writeFileSync(
      answerPath(rig.wt, asked.request.id),
      lines.map(l => `${JSON.stringify(l)}\n`).join(''),
    )
    await until('the answer', () => existsSync(join(rig.dir, 'here')), t)
    rig.go()
    const r = await run
    assert.equal(r.status, 0, r.stdout + r.stderr)
    assert.deepEqual(rig.here(), [FIRST, a, d, e])
    assert.equal(last(r.stdout), 'session-tests: 6 file(s), 0 failed; ran 4 here, 2 on m')
  })

  for (const [name, tail] of [
    ['is cut', '{"kind":"proven","files":["tests/f1.te\n{"kind":"end"}\n'],
    [
      'names a file nobody asked for',
      '{"kind":"proven","files":["tests/f1.test.ts","tests/x.ts"]}\n',
    ],
    ['ends early', '{"kind":"end"}\n'],
  ] as const)
    test(`an answer that ${name} proves nothing`, async t => {
      const files = MANY.slice(0, 4)
      const rig = rigOf(t, files)
      rig.job()
      const run = rig.session()
      await until('the request', () => rig.notices.length > 0, t)
      const [asked] = rig.notices
      assert.ok(asked?.state === 'asked')
      const taken: AnswerLine = { kind: 'taken', node: 'm', files }
      writeFileSync(answerPath(rig.wt, asked.request.id), `${JSON.stringify(taken)}\n${tail}`)
      rig.go()
      const r = await run
      assert.equal(r.status, 0, r.stdout + r.stderr)
      assert.deepEqual(rig.here(), files)
      assert.equal(last(r.stdout), 'session-tests: 4 file(s), 0 failed; ran 4 here')
    })

  test('a waiting gate gets the machine after the current batch; before it, no session does', async t => {
    const rig = rigOf(t)
    rig.machine({ [MAC]: { holdFor: 'gate:waits' } })
    /** A gate process that wants one more machine until its stdin ends. */
    const gate = async () => {
      const program = `
        import { openTestsOnlySide } from ${JSON.stringify(moduleUrl('lib/tests-only-gate.mts'))}
        const range = { repo: ${JSON.stringify(rig.local)}, baseSha: '${rig.main}', tipSha: '${rig.tip()}', baseRef: 'main' }
        const side = await openTestsOnlySide(range, { files: [] }, console.error)
        side.waits(true)
        console.log('waits')
        process.stdin.resume().once('close', () => { side.waits(false); process.exit() })`
      const run = startForTest(t, process.execPath, ['--input-type=module', '-e', program], {
        ...{ cwd: rig.local, env: rig.env, stdin: 'pipe' },
      })
      await until('the gate', () => run.output().includes('waits'), t)
      return async () => {
        const exit = once(run.child, 'exit')
        run.child.stdin?.end()
        await exit
      }
    }
    const first = await gate()
    rig.job()
    rig.serve()
    const run = rig.session()
    await until('the request', () => rig.said.some(l => l.includes('SESSION_TESTS job=')), t)
    await delay(2_500) // two polls for a machine
    assert.deepEqual(rig.rows(), [], 'the machine is left to the gate')
    await first()
    await rig.taken()
    const second = await gate()
    appendFileSync(rig.runsLog, `${JSON.stringify({ node: 'gate', kind: 'waits', files: [] })}\n`)
    await rig.gone() // the lease is free while the gate still waits
    const end = rig.rows().find(r => r.node === MAC && r.phase === 'end')
    const there = end?.files ?? []
    assert.ok(there.length > 0 && there.length < MANY.length, `one batch: ${there.length}`)
    await second()
    rig.go()
    const r = await run
    assert.equal(r.status, 0, r.stdout + r.stderr)
    assert.deepEqual(
      rig.here(),
      MANY.filter(f => f === FIRST || !there.includes(f)),
    )
  })

  test('a machine is given back while the session alone waits on a long timer: it has it at once', async t => {
    const rig = rigOf(t)
    Object.assign(rig.env, NO_POLL)
    rig.machine({})
    const giveBack = holdMachine(rig.env, MAC)
    rig.job()
    rig.serve()
    const run = rig.session()
    await until('a look in vain', () => refusals(rig.dir) > 0, t)
    assert.deepEqual(rig.rows(), [])
    giveBack()
    await rig.taken()
    rig.go()
    const r = await run
    assert.equal(last(r.stdout), `session-tests: 24 file(s), 0 failed; ran 1 here, 23 on ${MAC}`)
    await rig.gone()
  })

  test('a merge gate that gets no machine stands where a session looks, until it is over', async t => {
    const rig = macGateRig(t, { probes: { [MAC]: null } })
    const board = join(rig.dir, 'pool-tests-only-gates')
    mkdirSync(board)
    const seen = new Set<string>()
    const watcher = watch(board, (_event, name) => void (name && seen.add(name)))
    t.after(() => watcher.close())
    const { r } = await rig.gate({})
    assert.equal(r.ok, true)
    await delay(50) // the last events
    assert.ok([...seen].some(n => n.endsWith('.json')))
    assert.deepEqual(readdirSync(board), [])
  })

  test('the dispatcher is killed in the middle: the session goes on, and nothing is left', async t => {
    const rig = rigOf(t)
    rig.machine({ [MAC]: { holdFor: 'never:comes' } })
    const program = `
      import { serveSessionTests } from ${JSON.stringify(moduleUrl('lib/session-tests-broker.mts'))}
      ${UNTIL_THE_TEST_ENDS}
      const at = ${JSON.stringify({ streams: [STREAM], jobLogDir: rig.logs, repo: rig.local })}
      serveSessionTests({ ...at, env: process.env, hostOf: () => null, say: console.log })
      console.log('serves')`
    const dispatcher = startForTest(t, process.execPath, ['--input-type=module', '-e', program], {
      ...{ cwd: rig.local, env: rig.env, stdin: 'pipe' },
    })
    await until('the dispatcher', () => dispatcher.output().includes('serves'), t)
    rig.job(dispatcher.child.pid)
    const run = rig.session()
    await rig.taken()
    dispatcher.child.kill('SIGKILL')
    rig.go()
    const r = await run
    assert.equal(r.status, 0, r.stdout + r.stderr)
    assert.deepEqual([...rig.here()].sort(), [...MANY].sort())
    await rig.gone()
  })

  test('a run that fails is one line of the dispatch log', async t => {
    const files = MANY.slice(0, 2)
    const rig = rigOf(t, files)
    rig.job()
    const stop = rig.serve(rig.dir) // no git repository
    const run = rig.session()
    await until('the fault', () => rig.said.some(l => l.includes('SESSION_TESTS_FAILED')), t)
    rig.go()
    assert.equal((await run).status, 0)
    assert.deepEqual(rig.here(), files)
    assert.doesNotThrow(stop)
  })
})

/** A test file with one failed case. */
const RED = `import { test } from 'node:test'
import assert from 'node:assert/strict'
test('sums', async t => {
  await t.test('adds', () => assert.equal(1, 2, 'one is not two'))
})
`
/** The row of the real runner for a red file (pinned below). */
const redRow = (file: string, reason: string) => ({
  [file]: {
    ...{ file, ok: false, tests: 1, pass: 0, skipped: 0, todo: 0, skippedNames: null, reason },
  },
})
const lines = (r: { readonly stdout: string }) => r.stdout.trimEnd().split('\n')

describe('a planted fault in another tree', { concurrency: 4 }, () => {
  const [, A = '', B = '', C = ''] = MANY
  const files = MANY.slice(0, 4)

  test('the machine names the failed case, and nothing runs here', async t => {
    const rig = rigOf(t, files)
    rig.machine({ [MAC]: { rows: redRow(A, 'sums > adds — one is not two') } })
    const tree = rig.faultTree('fault', { 'README.md': 'the fault\n' })
    rig.job()
    rig.serve()
    const r = await rig.fault(tree, [A, B])
    assert.equal(r.status, 1, r.stdout + r.stderr)
    assert.deepEqual(rig.here(), [])
    assert.deepEqual(lines(r).slice(-3), [
      `failed ${A} (${MAC}): sums > adds — one is not two`,
      `passed ${B} (${MAC})`,
      'session-tests: fault caught; 2 file(s): 1 passed, 1 failed, 0 without an answer',
    ])
    const [asked] = rig.notices
    assert.ok(asked?.state === 'asked')
    assert.equal(rig.git('show', `${asked.request.sha}:README.md`), 'the fault')
    assert.equal(readFileSync(join(rig.wt, 'README.md'), 'utf8'), 'base\n')
    await rig.gone()
  })

  test('a fault that no test notices', async t => {
    const rig = rigOf(t, files)
    rig.machine({})
    const tree = rig.faultTree('fault', { 'README.md': 'the fault\n' })
    rig.job()
    rig.serve()
    const r = await rig.fault(tree, [A, join(tree, B)])
    assert.equal(r.status, 0, r.stdout + r.stderr)
    assert.deepEqual(rig.here(), [])
    assert.match(last(r.stdout) ?? '', /fault NOT caught; 2 file\(s\): 2 passed/)
  })

  test('a machine lost midway: its answers stand, and the rest runs here in the fault tree', async t => {
    const rig = rigOf(t)
    const red = MANY.at(-1) ?? ''
    rig.machine({ [MAC]: { ...SECOND, dieInSecond: true, fail: [red] } })
    const tree = rig.faultTree('fault', { [A]: RED })
    rig.job()
    rig.serve()
    const run = rig.fault(tree, MANY)
    const first = await rig.inSecond()
    assert.ok(first.includes(red) && !first.includes(A))
    assert.deepEqual(rig.here(), [])
    rig.go()
    rig.release()
    const r = await run
    assert.equal(r.status, 1, r.stdout + r.stderr)
    const rest = MANY.filter(f => !first.includes(f) && f !== A)
    assert.deepEqual([...rig.here()].sort(), rest.sort())
    assert.ok(lines(r).includes(`failed ${red} (${MAC}): boom on ${MAC}`))
    const again = lines(r).filter(l => l.startsWith('runs here again: '))
    assert.ok(again.length > 0 && again.every(l => l.endsWith(` (unrun on ${MAC})`)), again[0])
    assert.ok(
      lines(r).includes(`failed ${A} (here): sums > adds — one is not two 1 !== 2`),
      r.stdout,
    )
    await rig.gone()
  })

  test('a file the machine skipped or stopped is no answer: it runs here', async t => {
    const rig = rigOf(t, files)
    const stopped = '<timeout> — TIMEOUT (>600s) killed at the 600s wall cap'
    rig.machine({ [MAC]: { skip: [B], rows: redRow(A, stopped) } })
    const tree = rig.faultTree('fault', {})
    rig.job()
    rig.serve()
    const r = await rig.fault(tree, [A, B, C])
    assert.equal(r.status, 0, r.stdout + r.stderr)
    assert.deepEqual([...rig.here()].sort(), [A, B])
    assert.ok(lines(r).includes(`passed ${C} (${MAC})`))
  })

  test('a tree that does not load is no verdict, on the machine and here', async t => {
    const rig = rigOf(t, files)
    const broken = 'const a = ;\n'
    const tree = rig.faultTree('fault', { [A]: broken, [B]: "import './none.ts'\n" })
    rig.go()
    const here = await rig.fault(tree, [A, B, C])
    assert.equal(here.status, 3, here.stdout + here.stderr)
    const [a = '', b = '', c, end] = lines(here)
    assert.equal(a, `no answer ${A} (here): the tree does not load: Expression expected`)
    assert.match(b, /^no answer .* \(here\): the tree does not load: Cannot find module .*none\.ts/)
    assert.equal(c, `passed ${C} (here)`)
    assert.match(
      end ?? '',
      /fault no verdict; 3 file\(s\): 1 passed, 0 failed, 2 without an answer/,
    )

    rig.machine({ [MAC]: { rows: redRow(A, `${A} — Expression expected`) } })
    rig.job()
    rig.serve()
    const there = await rig.fault(tree, [A, C])
    assert.equal(there.status, 3, there.stdout + there.stderr)
    assert.ok(
      lines(there).includes(`no answer ${A} (${MAC}): the tree does not load: Expression expected`),
    )
    assert.deepEqual(rig.here(), [C], 'only the run before the machine')
  })

  test('two trees at once on two machines, each with its own answer', async t => {
    const other = 'rig-mac-2'
    const rig = rigOf(t, files, false, [other])
    const red = { ...redRow(A, 'sums — one'), ...redRow(B, 'sums — two') }
    // Each ends only once the other has started.
    rig.machine({
      [MAC]: { rows: red, holdFor: `${other}:stream` },
      [other]: { rows: red, holdFor: `${MAC}:stream` },
    })
    const trees = ['one', 'two'].map(n => rig.faultTree(n, { 'README.md': `fault ${n}\n` }))
    rig.job()
    rig.serve()
    const [one, two] = await Promise.all([
      rig.fault(trees[0]!, [A, C]),
      rig.fault(trees[1]!, [B, C]),
    ])
    assert.deepEqual([one.status, two.status], [1, 1], one.stdout + two.stdout)
    assert.match(one.stdout, new RegExp(`failed ${A} \\(rig-mac(-2)?\\): sums — one`))
    assert.match(two.stdout, new RegExp(`failed ${B} \\(rig-mac(-2)?\\): sums — two`))
    assert.ok(!one.stdout.includes(B) && !two.stdout.includes(A))
    const sent = rig.notices.flatMap(n =>
      n.state === 'asked'
        ? [[n.request.files[0], rig.git('show', `${n.request.sha}:README.md`)]]
        : [],
    )
    assert.deepEqual(
      new Map(sent as [string, string][]),
      new Map([
        [A, 'fault one'],
        [B, 'fault two'],
      ]),
    )
    assert.deepEqual(rig.here(), [])
    await rig.gone()
  })

  test('one machine: an ordinary request goes first, then the trees in the order they came', async t => {
    const rig = rigOf(t, files)
    rig.machine({})
    const giveBack = holdMachine(rig.env, MAC)
    const tree = rig.faultTree('fault', {})
    rig.job()
    rig.serve()
    const served = (n: number) =>
      until(
        `request ${n}`,
        () => rig.said.filter(l => l.includes('SESSION_TESTS job=')).length === n,
        t,
      )
    const one = rig.fault(tree, [A])
    await served(1)
    const two = rig.fault(tree, [B])
    await served(2)
    const ordinary = rig.session([FIRST, C])
    await served(3)
    await until('a look in vain', () => refusals(rig.dir) > 0, t)
    assert.deepEqual(rig.rows(), [])
    giveBack()
    assert.deepEqual([(await one).status, (await two).status], [0, 0])
    rig.go()
    assert.equal((await ordinary).status, 0)
    const started = rig.rows().filter(r => r.node === MAC && r.phase === 'start')
    assert.deepEqual(
      started.map(r => r.files),
      [[C, FIRST], [A], [B]],
    )
    assert.deepEqual(rig.here(), [FIRST])
  })

  test('a request that nobody hears runs here, and is withdrawn', async t => {
    const rig = rigOf(t, files)
    const tree = rig.faultTree('fault', { [A]: RED })
    rig.job()
    const out: string[] = []
    const io = { cwd: rig.wt, env: rig.env, out: (l: string) => void out.push(l), unheardMs: 300 }
    assert.equal(await runFaultTree(tree, [A, B], io), 1, out.join('\n'))
    assert.deepEqual(rig.here(), [B])
    assert.ok(out.includes('session-tests: nobody answers; the files run here'))
    assert.deepEqual(readdirSync(join(rig.wt, SESSION_TESTS_DIR)), [])
  })

  test('no machine may run the file: the answer ends, and the file runs here', async t => {
    const rig = rigOf(t, files)
    const tree = rig.faultTree('fault', { [A]: `// /dev/kvm\n${RED}` })
    rig.machine({})
    rig.job()
    rig.serve()
    const r = await rig.fault(tree, [A])
    assert.equal(r.status, 1, r.stdout + r.stderr)
    assert.ok(!r.stdout.includes('nobody answers'), r.stdout)
    assert.deepEqual(rig.rows(), [])
  })

  test('a wrong call is told apart from a verdict', async t => {
    const rig = rigOf(t, files)
    const tree = rig.faultTree('fault', {})
    for (const [dir, ...asked] of [
      [join(rig.dir, 'none'), A],
      [tree, 'tests/none.test.ts'],
      [tree],
    ])
      assert.equal((await rig.fault(dir!, asked)).status, 2)
  })

  test('the snapshot of a worktree, a clone and a bare copy is what its files are now', t => {
    const rig = rigOf(t, files)
    const clone = join(rig.dir, 'clone')
    rig.git('clone', '-q', '--no-local', rig.local, clone)
    const copy = join(rig.dir, 'copy')
    cpSync(clone, copy, { recursive: true, filter: f => !f.startsWith(join(clone, '.git')) })
    for (const tree of [rig.faultTree('fault', {}), clone, copy]) {
      writeFileSync(join(tree, 'README.md'), 'the fault\n')
      writeFileSync(join(tree, 'tests/new.test.ts'), '// new\n')
      const sha = snapshotWorktree(rig.wt, rig.env, tree)
      const changes = rig.git('-C', rig.wt, 'diff', '--name-status', 'HEAD', sha)
      assert.deepEqual(changes.split('\n'), ['M\tREADME.md', 'A\ttests/new.test.ts'], tree)
      assert.equal(rig.git('-C', rig.wt, 'show', `${sha}:README.md`), 'the fault')
    }
    assert.equal(rig.git('-C', rig.wt, 'status', '--porcelain'), '')
  })

  test('a fault of the same size, planted in the second of the checkout, is in the snapshot', t => {
    const rig = rigOf(t, files)
    const tree = rig.faultTree('fault', {})
    const git = (...args: string[]) => rig.git('-C', tree, ...args)
    git('config', 'core.trustctime', 'false') // the ctime cannot be set; in one second it is the same
    const [file, second] = [join(tree, 'README.md'), Math.floor(Date.now() / 1000) - 100]
    const index = git('rev-parse', '--path-format=absolute', '--git-path', 'index')
    utimesSync(file, second, second)
    git('update-index', '--refresh')
    writeFileSync(file, 'bass\n') // it was `base`
    utimesSync(file, second, second)
    utimesSync(index, second, second)
    const sha = snapshotWorktree(rig.wt, rig.env, tree)
    assert.equal(rig.git('show', `${sha}:README.md`), 'bass')
  })

  test('the real runner names a file that does not load after the file', async t => {
    const rig = rigOf(t, files)
    const repo = join(rig.dir, 'real')
    mkdirSync(join(repo, 'tests'), { recursive: true })
    for (const dir of ['scripts', 'src', 'node_modules'])
      symlinkSync(fileURLToPath(new URL(`../${dir}`, import.meta.url)), join(repo, dir))
    const put = (rel: string, text: string) => writeFileSync(join(repo, rel), text)
    const quarantine = { version: 2, maxQuarantinedCases: 0, maxKernelVerdictQuarantinedCases: 0 }
    put('package.json', '{"type":"module"}')
    put('tests/QUARANTINE.json', JSON.stringify({ ...quarantine, entries: [] }))
    const long = `tests/${'long-'.repeat(20)}name.test.ts`
    const exits = `import { test } from 'node:test'\ntest('x', () => process.exit(3))\n`
    const texts = { 'tests/a_b.test.ts': 'const a = ;\n', [long]: 'const a = ;\n' }
    for (const [rel, text] of Object.entries({ ...texts, [A]: RED, [B]: exits })) put(rel, text)
    rig.git('-C', repo, 'init', '-q')
    rig.git('-C', repo, 'add', 'tests', 'package.json')
    rig.git('-C', repo, 'commit', '-qm', 'base')
    const asked = [...Object.keys(texts), A, B]
    const args = ['scripts/run-fast-tests.sh', '--suites-only', '--json']
    const r = await spawnAsync(t, 'bash', [...args, ...asked.flatMap(f => ['--file', f])], {
      cwd: repo,
      env: {
        ...rig.env,
        KOVO_ALLOW_LOCAL_HEAVY: '1',
        KOVO_CACHE_DIR: join(rig.dir, 'cache'),
        KOVO_DATA_DIR: join(rig.dir, 'data'),
        KOVO_FAST_TEST_COMPILE_CACHE: join(rig.dir, 'compile-cache'),
        KOVO_FAST_TEST_JOBS: '2',
        KOVO_FAST_TEST_TIMINGS: '0',
        KOVO_FLAKE_LEDGER: join(rig.dir, 'flakes.jsonl'),
      },
      signal: t.signal,
    })
    assert.equal(r.status, 1, r.stderr)
    const report = JSON.parse(r.stdout) as { failedFiles: { file: string; reason: string }[] }
    const reds = new Map(
      report.failedFiles.map(f => [f.file, redOnMachine(f.file, quoteUntrusted(f.reason))]),
    )
    const unloaded = { kind: 'unloaded', text: 'Expression expected' }
    assert.deepEqual(reds.get('tests/a_b.test.ts'), unloaded)
    assert.deepEqual(reds.get(long), unloaded)
    assert.deepEqual(reds.get(A), { kind: 'failed', text: 'sums > adds — one is not two 1 !== 2' })
    assert.equal(reds.get(B), null)
  })
})

/** One real dispatch of an implement job whose session runs its tests; `go` once `ready`. */
async function dispatchJob(
  t: TestContext,
  rig: ReturnType<typeof rigOf>,
  ready: (log: string) => boolean,
) {
  const real = script('kovo-dispatch.mjs')
  rig.change({
    'scripts/worker-gate.sh': '',
    'scripts/wt-new.sh':
      '[ "$1" = --reuse ] && shift\nexec git worktree add -q -b "$1" "$2" "$3"\n',
    // A job runs the dispatcher of its own checkout.
    'scripts/kovo-dispatch.mjs': `import { spawnSync } from 'node:child_process'
const args = [${JSON.stringify(real)}, ...process.argv.slice(2)]
process.exitCode = spawnSync(process.execPath, args, { stdio: 'inherit' }).status ?? 1\n`,
  })
  const codex = join(rig.dir, 'codex')
  writeFileSync(
    codex,
    `#!${process.execPath}
const { spawnSync } = require('node:child_process')
const fs = require('node:fs')
fs.writeFileSync('work.txt', 'work')
const r = spawnSync(process.execPath, ${JSON.stringify([script('session-tests.mts'), ...MANY])}, {
  encoding: 'utf8',
  env: { ...process.env, KOVO_FAST_TEST_JOBS: '1' }, // a dispatched session has more slots
})
fs.writeFileSync(${JSON.stringify(join(rig.dir, 'session'))}, r.stdout + r.stderr)
fs.writeFileSync(${JSON.stringify(join(rig.dir, 'job-wt'))}, process.cwd())
const out = e => console.log(JSON.stringify(e))
out({ type: 'thread.started', thread_id: 'thread-1' })
out({ type: 'item.completed', item: { type: 'agent_message', text: 'done' } })
out({ type: 'turn.completed', usage: { input_tokens: 1, output_tokens: 1 } })
`,
  )
  chmodSync(codex, 0o755)
  const brief = join(rig.dir, 'brief.md')
  writeFileSync(brief, 'Do the work.\n')
  const pool = JSON.parse(rig.env.KOVO_COMPUTE_POOL ?? '') as { nodes: { name: string }[] }
  // This test may itself run on a pool node, in a job.
  const own = Object.entries(rig.env).filter(([k]) => !/^KOVO_(POOL_(REMOTE|HOST)|WORKER_)/.test(k))
  const env = {
    ...Object.fromEntries(own),
    // The job itself runs on this node.
    KOVO_COMPUTE_POOL: JSON.stringify({
      nodes: [{ name: 'local' }, ...pool.nodes.filter(n => n.name !== 'local')],
    }),
    KOVO_DISPATCH_CODEX_BIN: codex,
    KOVO_DISPATCH_LOG_DIR: rig.logs,
    KOVO_WORKER_MEM_CAP: '0',
    KOVO_PRIORITIES_SYNC: '0',
  }
  const state = rig.env.KOVO_STATE_DIR ?? ''
  mkdirSync(state, { recursive: true })
  writeFileSync(join(state, 'housekeeping.last-run'), `${new Date().toISOString()}\n`) // not due
  const args = ['--stream', 'job-a', '--prompt-file', brief, '--model', 'sol', '--hold']
  const job = startForTest(t, process.execPath, [real, ...args, '--pool', 'local'], {
    ...{ cwd: rig.local, env },
  })
  const ended = once(job.child, 'close')
  await until('its test run', () => ready(job.output()) || job.child.exitCode !== null, t)
  rig.go()
  const [exit] = (await ended) as [number | null]
  const text = job.output()
  const read = (name: string) => {
    const path = join(rig.dir, name)
    assert.ok(existsSync(path), text)
    return readFileSync(path, 'utf8')
  }
  const wt = read('job-wt')
  await until('the channel to go', () => !existsSync(join(wt, SESSION_TESTS_DIR)), t)
  return { exit, text, session: read('session'), wt }
}

describe('a dispatched job', { concurrency: true }, () => {
  test('its session gets a machine, and a run that fails changes nothing for the job', async t => {
    const [works, broken] = [rigOf(t), rigOf(t)]
    works.machine({})
    writeFileSync(join(broken.local, '.git/refs/kovo'), `${broken.tip()}\n`) // no ref can be made below it
    const [a, b] = await Promise.all([
      dispatchJob(t, works, () => works.rows().some(r => r.node === MAC)),
      dispatchJob(t, broken, log => log.includes('SESSION_TESTS_FAILED job=job-a')),
    ])
    assert.equal(last(a.session), `session-tests: 24 file(s), 0 failed; ran 1 here, 23 on ${MAC}`)
    assert.equal(last(b.session), 'session-tests: 24 file(s), 0 failed; ran 24 here')
    for (const job of [a, b]) {
      assert.equal(job.exit, 0, job.text)
      assert.match(job.text, /^job-a \| implement \| sol \| local \| 0 \| clean /m)
    }
    assert.doesNotMatch(a.text, /SESSION_TESTS_FAILED/)
    await works.gone()
  })
})
