/**
 * `session-tests.mts --fault-list` (session-tests-fault-list.mts): the real command, broker, copies, patches and test
 * processes. What runs on a tests-only machine is the stand-in of tests-only-fanout-rig.ts; the last test pins the row that
 * the real fast-test runner makes of a generated file.
 */
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { packOutcome, redOfPlanted } from '../scripts/lib/session-tests-fault.mts'
import { runFaultList } from '../scripts/lib/session-tests-fault-list.mts'
import { type AnswerLine, answerPath } from '../scripts/lib/session-tests-run.mts'
import { openFiles, reportSuiteCases } from '../scripts/lib/tests-only-failures.mts'
import { holdMachine, NO_POLL, refusals } from './helpers/held-machine.ts'
import {
  last,
  lines,
  MANY,
  moduleUrl,
  rigOf,
  script,
  SECOND,
  until,
} from './helpers/session-tests-rig.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import { MAC } from './helpers/tests-only-fanout-rig.ts'

const OTHER = 'rig-mac-2'
const PLANTED = 'scripts/lib/session-tests-planted.mts'
/** The generated file of the `n`-th fault, which names one test file. */
const made = (n: number) => `tests/fault-list-${n}-0.test.ts`
const [, A = '', B = '', C = ''] = MANY

/** `git diff` of a file that gets one more line, or is new. */
const adds = (file: string, line: string) =>
  `diff --git a/${file} b/${file}\nnew file mode 100644\n--- /dev/null\n+++ b/${file}\n@@ -0,0 +1 @@\n+${line}\n`
const README = 'diff --git a/README.md b/README.md\n--- a/README.md\n+++ b/README.md\n@@ -1 +1 @@\n'
const readme = (was: string, now: string) => `${README}-${was}\n+${now}\n`

/** What the stand-in machine answers for generated files, by file. */
const said = (rows: Readonly<Record<string, Parameters<typeof packOutcome>[0]>>) =>
  Object.fromEntries(
    Object.entries(rows).map(([file, o]) => [
      file,
      {
        ...{ file, ok: true, tests: 2, pass: 1, skipped: 1, todo: 0, reason: '' },
        skippedNames: [`test: ${packOutcome(o)}`],
      },
    ]),
  )

function listRig(t: TestContext, moreMacs: readonly string[] = []) {
  const rig = rigOf(t, MANY, false, moreMacs)
  // The scripts of the rig's repository are stand-ins; a file that runs here needs the real one.
  writeFileSync(
    join(rig.wt, PLANTED),
    `export * from ${JSON.stringify(moduleUrl('lib/session-tests-planted.mts'))}\n`,
  )
  const put = (rel: string, text: string) => writeFileSync(join(rig.wt, rel), text)
  const dir = join(rig.dir, 'list')
  mkdirSync(dir)
  const write = (faults: readonly (readonly [string, readonly string[]])[]) => {
    const rows = faults.map(([patch, files], n) => {
      writeFileSync(join(dir, `${n}.patch`), patch)
      return `${JSON.stringify({ patch: `${n}.patch`, files })}\n`
    })
    writeFileSync(join(dir, 'faults.jsonl'), rows.join(''))
    return join(dir, 'faults.jsonl')
  }
  const notes = join(rig.dir, 'noted')
  return {
    ...rig,
    put,
    /** The faults that ran here, by number, in order. */
    noted: () =>
      existsSync(notes) ? readFileSync(notes, 'utf8').split('\n').filter(Boolean).map(Number) : [],
    /** The generated files that the machine ran to their end. */
    there: () => rig.rows().flatMap(r => (r.node === MAC && r.phase === 'end' ? r.files : [])),
    /**
     * `count` faults, of which the test notices `caught`, run by the command's own code with a short wait for a machine.
     * Fault 0 ends here only after `go`.
     */
    short: async (count: number, caught: readonly number[], jobs = 1) => {
      put(
        A,
        `import assert from 'node:assert/strict'
import { appendFileSync, existsSync, readdirSync, readFileSync } from 'node:fs'
import { test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
test('sees', async () => {
  const fault = readdirSync('.').find(f => f.startsWith('fault-'))
  appendFileSync(${JSON.stringify(notes)}, fault.slice(6) + '\\n')
  if (fault === 'fault-0') while (!existsSync(${JSON.stringify(join(rig.dir, 'go'))})) await delay(20)
  assert.equal(readFileSync(fault, 'utf8'), 'quiet\\n')
})\n`,
      )
      const faults = upTo(count).map(
        n => [adds(`fault-${n}`, caught.includes(n) ? 'loud' : 'quiet'), [A]] as const,
      )
      const out: string[] = []
      const env = { ...rig.env, KOVO_FAST_TEST_JOBS: String(jobs) }
      const io = { cwd: rig.wt, env, out: (l: string) => void out.push(l), waitMs: 300 }
      const status = await runFaultList(write(faults), io)
      const text = out.join('\n')
      assert.equal(status, 0, text)
      const verdicts = out.filter(l => /^(passed|failed|no answer) /.test(l))
      assert.equal(verdicts.length, count, text)
      const failed = upTo(count).filter(n => verdicts[n]?.startsWith('failed '))
      assert.deepEqual(failed, caught, text)
      return { out, ran: out.at(-2), where: verdicts.map(l => /\(([^)]+)\)/.exec(l)?.[1]) }
    },
    /** Run the list of `faults`: a patch and its test files each. */
    list: (faults: readonly (readonly [string, readonly string[]])[]) => {
      const args = [script('session-tests.mts'), '--fault-list', write(faults)]
      const at = { cwd: rig.wt, env: rig.env, signal: t.signal }
      return spawnAsync(t, process.execPath, args, at)
    },
  }
}
const upTo = (count: number) => Array.from({ length: count }, (_, n) => n)
/** How many faults the output says `node` answered. A machine's last answer may come before its run has ended. */
const answeredBy = (r: { readonly stdout: string }, node: string) =>
  lines(r).filter(l => /^(passed|failed|no answer) /.test(l) && l.includes(` (${node})`)).length

describe('a list of planted faults', { concurrency: 4 }, () => {
  test('without a machine: each fault runs here in a copy that is restored after it', async t => {
    const rig = listRig(t)
    const look = (file: string, text: string) =>
      rig.put(
        file,
        `import assert from 'node:assert/strict'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { test } from 'node:test'
test('sees', t => {
  ${text}
  assert.equal(readFileSync('README.md', 'utf8'), 'mine\\n')
  assert.ok(!existsSync('left'), 'a file of another fault')
  assert.ok(!readdirSync('tests').some(f => f.startsWith('fault-list-')), 'a generated file')
})\n`,
      )
    rig.put('README.md', 'mine\n') // not committed
    look(A, '')
    look(B, "if (existsSync('left')) t.skip()")
    const before = rig.git('-C', rig.wt, 'status', '--porcelain')
    const r = await rig.list([
      [readme('mine', 'fault_1'), [A]],
      [adds('left', 'x'), [A, B]],
      [adds('docs', 'x'), [A, B]],
      ['no patch\n', [C]],
      [readme('theirs', 'x'), [A]],
      [adds('tests/new.test.ts', 'const a = ;'), ['tests/new.test.ts']],
    ])
    const out = lines(r)
    assert.equal(r.status, 3, r.stdout + r.stderr)
    const verdicts = out
      .filter(l => l.startsWith('session-tests: fault '))
      .map(l => l.split(';')[0])
    assert.deepEqual(verdicts, [
      'session-tests: fault 0.patch caught',
      'session-tests: fault 1.patch caught',
      'session-tests: fault 2.patch NOT caught',
      'session-tests: fault 3.patch no verdict',
      'session-tests: fault 4.patch no verdict',
      'session-tests: fault 5.patch no verdict',
    ])
    assert.match(out[0] ?? '', new RegExp(`^failed ${A} \\(here\\): sees — .*fault_1`))
    assert.ok(r.stdout.includes(`no answer ${A} (here): the patch does not apply: `), r.stdout)
    assert.match(
      r.stdout,
      /no answer tests\/new\.test\.ts \(here\): the tree does not load: Expression/,
    )
    assert.equal(
      last(r.stdout),
      'session-tests: 6 fault(s): 2 caught, 1 NOT caught, 3 without a verdict',
    )
    assert.equal(rig.git('-C', rig.wt, 'status', '--porcelain'), before)
    assert.ok(!readdirSync(join(rig.dir, 'tmp')).some(n => n.startsWith('kovo-fault-tests-')))
  })

  test('here, a slow copy of the tree takes nothing from the time of the test', async t => {
    const rig = listRig(t)
    rig.put(
      A,
      `import { test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
test('takes its time', () => delay(3_000))\n`,
    )
    // As if 49.5 s had gone since each process started.
    const late =
      'const now = performance.now.bind(performance); performance.now = () => now() + 49_500'
    rig.env.NODE_OPTIONS = `--import=data:text/javascript,${encodeURIComponent(late)}`
    const r = await rig.list([[adds('docs', 'x'), [A]]])
    assert.equal(r.status, 0, r.stdout + r.stderr)
    assert.ok(r.stdout.includes(`passed ${A} (here)`), r.stdout)
  })

  test('two machines share one list, and nothing runs here', async t => {
    const rig = listRig(t, [OTHER])
    const rows = said({
      [made(0)]: { kind: 'failed', text: 'sums > adds — AN_ERROR' },
      [made(20)]: { kind: 'unloaded', text: 'Expression expected' },
    })
    // Each ends its first files only once the other has started.
    rig.machine({
      [MAC]: { rows, holdFor: `${OTHER}:stream` },
      [OTHER]: { rows, holdFor: `${MAC}:stream` },
    })
    rig.job()
    rig.serve()
    const r = await rig.list(MANY.map((_, n) => [adds(`fault-${n}`, 'x'), [n === 0 ? B : A]]))
    assert.equal(r.status, 3, r.stdout + r.stderr)
    assert.deepEqual(rig.here(), [])
    const [one, two] = [answeredBy(r, MAC), answeredBy(r, OTHER)]
    assert.ok(one > 0 && two > 0 && one + two === MANY.length, `${one} and ${two}`)
    assert.match(r.stdout, new RegExp(`failed ${B} \\(rig-mac(-2)?\\): sums > adds — AN-ERROR`))
    assert.match(
      r.stdout,
      new RegExp(`no answer ${A} \\(rig-mac.*\\): the tree does not load: Expr`),
    )
    assert.match(
      last(r.stdout) ?? '',
      /24 fault\(s\): 1 caught, 22 NOT caught, 1 without a verdict/,
    )
    const [asked] = rig.notices
    assert.ok(asked?.state === 'asked' && rig.notices.filter(n => n.state === 'asked').length === 1)
    assert.deepEqual(asked.request.behind?.slice(0, 2), [B, A])
    assert.match(rig.git('show', `${asked.request.sha}:${made(7)}`), /fault-7/)
    await rig.gone()
  })

  test('a machine that breaks gives no answer: its faults run here, the other goes on', async t => {
    const rig = listRig(t, [OTHER])
    rig.machine({
      [MAC]: { die: true, holdFor: `${OTHER}:stream` },
      [OTHER]: { holdFor: `${MAC}:stream` },
    })
    rig.job()
    rig.serve()
    const r = await rig.list(MANY.map((_, n) => [adds(`fault-${n}`, 'x'), [A]]))
    assert.equal(r.status, 0, r.stdout + r.stderr)
    const there = answeredBy(r, OTHER)
    assert.ok(there > 0 && there < MANY.length, `${there}`)
    assert.equal(rig.here().length, MANY.length - there)
    assert.ok(!r.stdout.includes(`passed ${A} (${MAC})`), 'nothing of the lost machine counts')
    assert.equal(
      rig.rows().filter(x => x.node === MAC && x.phase === 'start').length,
      1,
      'it gets no second run',
    )
    await rig.gone()
  })

  test('what is no answer of the machine runs here: a skip, a broken run, other words, a file it may not run', async t => {
    const rig = listRig(t)
    const kvm = MANY[4] ?? ''
    rig.put(kvm, `// /dev/kvm\nimport { test } from 'node:test'\ntest('x', () => {})\n`)
    rig.machine({
      [MAC]: {
        fail: [made(1)],
        skip: [made(2)],
        rows: said({
          [made(0)]: { kind: 'skipped', text: '1 of 2 cases skipped' },
          [made(3)]: { kind: 'open', text: 'ended by SIGKILL' },
        }),
      },
    })
    rig.job()
    rig.serve()
    const tests = [A, A, A, A, kvm, C]
    const r = await rig.list(tests.map((f, n) => [adds(`fault-${n}`, 'x'), [f]]))
    assert.equal(r.status, 0, r.stdout + r.stderr)
    assert.deepEqual(rig.here(), [A, A, A, A])
    assert.ok(
      r.stdout.includes(`passed ${kvm} (here)`) && r.stdout.includes(`passed ${C} (${MAC})`),
    )
    assert.ok(r.stdout.includes(`runs here again: ${A} with 1.patch (failed on ${MAC})`), r.stdout)
    assert.ok(!rig.rows().some(x => x.files.includes(made(4))))
  })

  test('a list that gives way to an ordinary run waits for the machine again', async t => {
    const rig = listRig(t)
    rig.machine({ [MAC]: SECOND })
    rig.job()
    rig.serve()
    const run = rig.list([...MANY, ...MANY].map((_, n) => [adds(`fault-${n}`, 'x'), [A]]))
    await until('the second batch', () => existsSync(`${rig.runsLog}.${MAC}`), t)
    const ordinary = rig.session([C, B])
    const served = () => rig.said.filter(l => l.includes('SESSION_TESTS job=')).length
    await until('the ordinary request', () => served() === 2, t)
    rig.release()
    assert.equal((await ordinary).status, 0)
    const r = await run
    assert.equal(r.status, 0, r.stdout + r.stderr)
    const runs = rig.rows().filter(x => x.phase === 'start' && x.files[0]?.includes('fault-list'))
    assert.ok(runs.length >= 2, 'more than one run on the machine')
    assert.ok(
      rig.here().every(f => f !== A),
      'no fault runs here',
    )
    await rig.gone()
  })

  test('no machine ever comes: every fault gets its verdict here', async t => {
    const rig = listRig(t)
    Object.assign(rig.env, NO_POLL)
    const giveBack = holdMachine(rig.env, MAC)
    rig.job()
    rig.serve()
    rig.go()
    const t0 = performance.now()
    const r = await rig.short(10, [0, 7], 2)
    t.diagnostic(`10 faults, two at a time: ${Math.round(performance.now() - t0)} ms`)
    assert.ok(r.out.includes('session-tests: no machine is free yet; the files run here'))
    const noted = rig.noted().sort((a, b) => a - b)
    assert.deepEqual(noted, upTo(10))
    assert.equal(r.ran, 'session-tests: ran 10 here')
    assert.deepEqual(rig.rows(), [])
    giveBack()
    await rig.gone()
  })

  test('a machine comes late: it takes only what has not started, from the other end', async t => {
    const rig = listRig(t)
    Object.assign(rig.env, NO_POLL)
    rig.machine({ [MAC]: { rows: said({ [made(11)]: { kind: 'failed', text: 'sees — loud' } }) } })
    const giveBack = holdMachine(rig.env, MAC)
    rig.job()
    rig.serve()
    const run = rig.short(12, [0, 11])
    const log = `${rig.logOf(process.pid)}.session-tests`
    const told = () =>
      existsSync(log) && readFileSync(log, 'utf8').includes(`the session started ${made(0)}\n`)
    await until('the broker to hear of the first fault', told, t)
    await until('a look in vain', () => refusals(rig.dir) > 0, t)
    giveBack()
    await until('the machine', () => rig.there().length >= 11, t)
    await rig.gone() // the machine is given back while the first fault still runs here
    rig.go()
    const r = await run
    assert.deepEqual(rig.noted(), [0])
    const others = upTo(12).slice(1)
    assert.deepEqual(rig.there().sort(), others.map(made).sort())
    assert.deepEqual(r.where, ['here', ...others.map(() => MAC)])
    assert.equal(r.ran, `session-tests: ran 1 here, 11 on ${MAC}`)
  })

  test('a machine is given back after one batch, and none comes again: the rest finishes here', async t => {
    const rig = listRig(t)
    const count = 14
    const rows = said({ [made(count - 1)]: { kind: 'failed', text: 'sees — loud' } })
    rig.machine({ [MAC]: { holdFor: 'gate:waits', rows } })
    rig.job()
    rig.serve()
    const run = rig.short(count, [0, count - 1])
    await rig.taken() // at most the first fault has started here by now
    rig.go()
    const gateGoes = await rig.gate() // it waits to the end
    rig.gateIsHere()
    const r = await run
    const there = rig.there()
    assert.ok(there.length > 0 && there.length < count, `one batch: ${there.length}`)
    const here = upTo(count - there.length)
    assert.deepEqual(rig.noted(), here, 'from the first one on, and none twice')
    assert.deepEqual(there.sort(), upTo(count).slice(here.length).map(made).sort())
    assert.deepEqual(
      r.where,
      upTo(count).map(n => (n < here.length ? 'here' : MAC)),
    )
    assert.equal(r.ran, `session-tests: ran ${here.length} here, ${there.length} on ${MAC}`)
    await gateGoes()
    await rig.gone()
  })

  test('the coordinator ends while the list waits for a machine: the list runs here', async t => {
    const rig = listRig(t)
    Object.assign(rig.env, NO_POLL)
    holdMachine(rig.env, MAC)
    rig.job()
    const stop = rig.serve()
    const run = rig.list([[adds('fault-0', 'x'), [A]]]) // with the real wait
    await until('a look in vain', () => refusals(rig.dir) > 0, t)
    assert.deepEqual(rig.here(), [])
    stop()
    const r = await run
    assert.equal(r.status, 0, r.stdout + r.stderr)
    assert.ok(!r.stdout.includes('the files run here'), 'it did not wait out its minute')
    assert.deepEqual(rig.here(), [A])
  })

  test('a file gets one verdict: of the run that had it first', async t => {
    const rig = listRig(t)
    rig.job()
    const run = rig.short(4, [0, 3])
    await until('the first fault', () => rig.noted().length > 0, t)
    const [asked] = rig.notices
    assert.ok(asked?.state === 'asked')
    const [a, b, c, d] = [made(0), made(1), made(2), made(3)]
    const red = { kind: 'failed', text: 'sees' } as const
    const answer: AnswerLine[] = [
      { kind: 'taken', node: 'm', files: [a, b, c, d] },
      { kind: 'proven', files: [a] }, // it runs here
      { kind: 'open', files: [{ file: d, reason: '', red }] },
      { kind: 'proven', files: [d] },
      { kind: 'waits', files: [b, c] },
      { kind: 'taken', node: 'n', files: [c] }, // no machine will run `b` any more
      { kind: 'proven', files: [b, c] },
      { kind: 'end' },
    ]
    const text = answer.map(l => `${JSON.stringify(l)}\n`).join('')
    writeFileSync(answerPath(rig.wt, asked.request.id), text)
    rig.go()
    const r = await run
    assert.deepEqual(r.where, ['here', 'here', 'n', 'm'])
    assert.deepEqual(rig.noted(), [0, 1])
  })

  test('a wrong list is told apart from a verdict', async t => {
    const rig = listRig(t)
    const patch = adds('x', 'x')
    for (const [faults, why] of [
      [[], 'it names no fault'],
      [[[patch, []]], 'line 1: needs'],
      [
        [
          [patch, [A]],
          [patch, ['tests/none.test.ts']],
        ],
        'line 2: no file tests/none.test.ts',
      ],
    ] as const) {
      const r = await rig.list(faults)
      assert.equal(r.status, 2)
      assert.ok(r.stdout.includes(why), r.stdout)
    }
  })

  test('the real runner: a generated file is green, and its row says what the fault did', async t => {
    const rig = rigOf(t, MANY.slice(0, 4))
    const repo = join(rig.dir, 'real')
    mkdirSync(join(repo, 'tests'), { recursive: true })
    for (const dir of ['scripts', 'src', 'node_modules'])
      symlinkSync(fileURLToPath(new URL(`../${dir}`, import.meta.url)), join(repo, dir))
    const put = (rel: string, text: string) => writeFileSync(join(repo, rel), text)
    const quarantine = { version: 2, maxQuarantinedCases: 0, maxKernelVerdictQuarantinedCases: 0 }
    put('package.json', '{"type":"module"}')
    put('README.md', 'base\n')
    put('tests/QUARANTINE.json', JSON.stringify({ ...quarantine, entries: [] }))
    const own = 'tests/own.test.ts'
    put(
      own,
      `import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
const text = readFileSync('README.md', 'utf8')
if (text === 'load\\n') throw new Error('no_load')
test('reads', t => (text === 'skip\\n' ? t.skip() : assert.equal(text, 'base\\n', 'an_error')))\n`,
    )
    const faults = [
      readme('base', 'red'),
      readme('base', 'load'),
      readme('base', 'skip'),
      adds('x', 'x'),
    ]
    for (const [n, patch] of faults.entries())
      put(
        made(n),
        `// @isolated\nimport { runPlanted } from '../${PLANTED}'\nawait runPlanted('${own}', ${JSON.stringify(patch)})\n`,
      )
    rig.git('-C', repo, 'init', '-q')
    rig.git('-C', repo, 'add', 'tests', 'package.json', 'README.md')
    rig.git('-C', repo, 'commit', '-qm', 'base')
    const asked = faults.map((_, n) => made(n))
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
    assert.equal(r.status, 0, r.stderr + r.stdout)
    const { suites } = reportSuiteCases(
      JSON.parse(r.stdout) as Parameters<typeof reportSuiteCases>[0],
    )
    const open = new Map(openFiles({ ok: true, suites }, asked, new Map()).map(o => [o.file, o]))
    const [red, load, skip, none] = asked.map(f => open.get(f))
    assert.ok(red && load && skip)
    assert.deepEqual(redOfPlanted(red), {
      kind: 'failed',
      text: `reads — an-error 'red\\n' !== 'base\\n'`,
    })
    const unloaded = redOfPlanted(load)
    assert.equal(unloaded?.kind, 'unloaded')
    assert.equal(redOfPlanted(skip), null)
    assert.equal(none, undefined, 'a fault nobody notices is proven')
  })
})
