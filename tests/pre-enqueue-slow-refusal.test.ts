/**
 * The check before queueing refuses a changed test file that needs more processor time than a test file may use
 * (pre-enqueue-test-cpu.mts). The real check and the real suite runner run over a small repository with a main and a
 * branch. Only the limit is small here: it is an input of the check, so no run burns more than about two seconds.
 *
 * Which runs the check makes, and what each of their times decides, is asked of a stand-in for the runner, which burns
 * nothing and reports written times. So is the limit in use: the CLI on a node reads it from the runner's report, and only
 * for a pre-queue check. That the real runner reports its own limit is in
 * fast-test-worker-pool.test.ts; that the check's fan-out asks for it, in pre-enqueue-sharded-checks-retry-e2e.test.ts.
 */
import assert from 'node:assert/strict'
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, test, type TestContext } from 'node:test'
import { defaultGit } from '../scripts/lib/fork-diff.mts'
import {
  type BatchShard,
  deliverGateBatch,
  LOCAL_SHARD_HOST,
} from '../scripts/lib/gate-batch-dispatch.mts'
import { conclusive } from '../scripts/lib/merge-infra-verdict.mts'
import type { PreEnqueueResult } from '../scripts/lib/pre-enqueue-check.mts'
import { mergeShardFailures } from '../scripts/lib/pre-enqueue-shard-failures.mts'
import { runStreamShard } from '../scripts/lib/pre-enqueue-shard-stream.mts'
import { slowTestLines, TEST_TOO_SLOW } from '../scripts/lib/pre-enqueue-slow-tests.mts'
import {
  type CpuLimitOf,
  JUDGE_CPU_FLAG,
  runnerCpuLimit,
  withCpuVerdict,
} from '../scripts/lib/pre-enqueue-test-cpu.mts'
import { checkMergedTree } from '../scripts/lib/pre-enqueue-tree-check.mts'
import {
  fromTestsOnly,
  parseTreeResult,
  RESULT_MARKER,
} from '../scripts/lib/pre-enqueue-tree-result.mts'
import { openFiles } from '../scripts/lib/tests-only-failures.mts'
import { spawnAsync } from './helpers/spawn-async.ts'

const ROOT = resolve(import.meta.dirname, '..')
const scratch = mkdtempSync(join(tmpdir(), 'pe-slow-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

const LIMIT_MS = 200
/** Above it, and far above it. */
const [SLOW, SLOWEST] = [300, 500]
/** A test file that uses `ms` of processor time. */
const burns = (ms: number, note = '') => `import { test } from 'node:test'
test('burns', () => {
  const from = process.cpuUsage()
  const used = () => process.cpuUsage(from)
  while ((used().user + used().system) / 1000 < ${ms});
})
${note}`
/** The same work on every run, far above the limit: its times differ from run to run. */
const WORK = `import { test } from 'node:test'
import { createHash } from 'node:crypto'
test('fixed work', () => { let h = 'x'; for (let i = 0; i < 300_000; i++) h = createHash('sha256').update(h).digest('hex') })
`
const t = (name: string) => `tests/${name}.test.ts`
const [NEW, WAITS, SAME, FASTER, WORSE, SLOWED, MOVED, UNTIMED] = [
  ...['new', 'waits', 'same', 'faster', 'worse', 'slowed', 'moved', 'untimed'],
].map(t) as [string, string, string, string, string, string, string, string]
const COMMENTED = ['commented-1', 'commented-2', 'commented-3'].map(t)
const OLD_PATH = t('before-the-move')

/** A repository whose main holds `main`, with the checkout of a branch that wrote `branch` and deleted `removed`. */
function repository(
  name: string,
  main: Readonly<Record<string, string>>,
  branch: Readonly<Record<string, string>>,
  removed: readonly string[] = [],
  runner: 'real' | 'stand-in' = 'real',
) {
  const repo = join(scratch, name)
  const write = (files: Readonly<Record<string, string>>) => {
    for (const [file, text] of Object.entries(files)) {
      mkdirSync(dirname(join(repo, file)), { recursive: true })
      writeFileSync(join(repo, file), text)
    }
  }
  const git = (...args: string[]) => {
    const who = ['-c', 'user.name=t', '-c', 'user.email=t@t']
    const r = defaultGit(repo, [...who, ...args])
    assert.equal(r.code, 0, r.stderr ?? '')
    return r.stdout
  }
  const noCases = { maxQuarantinedCases: 0, maxKernelVerdictQuarantinedCases: 0 }
  write({
    'package.json': '{"name":"scratch","type":"module"}\n',
    'tests/QUARANTINE.json': JSON.stringify({ version: 2, ...noCases, entries: [] }),
    '.gitignore': 'node_modules\n.kovo\n.data\n',
    ...main,
  })
  // Tracked, so that the checkout of main has the runner too.
  if (runner === 'real') symlinkSync(join(ROOT, 'scripts'), join(repo, 'scripts'))
  symlinkSync(join(ROOT, 'node_modules'), join(repo, 'node_modules'))
  git('init', '-q', '-b', 'main')
  git('add', '-A')
  git('commit', '-qm', 'main')
  const sha = git('rev-parse', 'HEAD')
  git('checkout', '-qb', 'branch')
  write(branch)
  for (const file of removed) rmSync(join(repo, file))
  git('add', '-A')
  git('commit', '-qm', 'branch')
  const { NODE_TEST_CONTEXT: _ctx, KOVO_GATE_BATCH_SIGNAL: _signal, ...base } = process.env
  const env = {
    ...base,
    KOVO_ALLOW_LOCAL_HEAVY: '1',
    KOVO_CACHE_DIR: join(scratch, 'cache'),
    KOVO_DATA_DIR: join(repo, '.data'),
    KOVO_FAST_TEST_COMPILE_CACHE: join(scratch, 'compile-cache'),
    KOVO_FAST_TEST_TIMINGS: '0',
    KOVO_FLAKE_LEDGER: join(scratch, 'flakes.jsonl'),
  }
  return { repo, main: sha, tip: git('rev-parse', 'HEAD'), env }
}

const stats = (selected: number, deferredBuild: number, selection: string) => ({
  ...{ elapsedMs: 1, selected, deferredBuild, selection },
})
function check(
  r: ReturnType<typeof repository>,
  tests: readonly string[],
  cpuLimitOf: CpuLimitOf = () => LIMIT_MS,
): PreEnqueueResult {
  const prep = { main: r.main, changedFiles: [] }
  const got = checkMergedTree(r.repo, prep, stats, {
    ...{ git: defaultGit, env: r.env, tests, shard: 'tests' },
    cpuLimitOf,
  })
  assert.equal(got.kind, 'conclusive', JSON.stringify(got))
  // As a coordinator reads it: through the receipt.
  const read = got.kind === 'conclusive' && parseTreeResult(JSON.stringify(got.value))
  assert.ok(read)
  return read
}
const timesOf = (line: string) =>
  Object.fromEntries([...line.matchAll(/ (\w+)=([\d.]+)s/g)].map(m => [m[1], Number(m[2])]))

const all = (files: readonly string[], text: string) =>
  Object.fromEntries(files.map(f => [f, text]))

test('a branch is refused for its new slow file and the one it made slow, and for nothing else', () => {
  const r = repository(
    'refused',
    {
      ...{ [SAME]: burns(SLOW), [FASTER]: burns(SLOWEST), [WORSE]: burns(SLOW) },
      ...{ [SLOWED]: burns(0), ...all(COMMENTED, WORK) },
      [OLD_PATH]: burns(SLOW, '// moved\n'),
    },
    {
      [NEW]: burns(SLOW),
      [WAITS]: `import { test } from 'node:test'\ntest('waits', () => new Promise(r => setTimeout(r, ${3 * LIMIT_MS})))\n`,
      [FASTER]: burns(SLOW),
      ...{ [WORSE]: burns(SLOWEST), [SLOWED]: burns(SLOW) },
      ...all(COMMENTED, `${WORK}// a comment\n`),
      [MOVED]: burns(SLOW, '// moved\n'),
      // Its own process, whose exit hooks (the one that writes the time too) are gone.
      [UNTIMED]: `// @isolated: it takes the meter away\n${burns(SLOW, "test('no meter', () => void process.removeAllListeners('exit'))\n")}`,
    },
    [OLD_PATH],
  )
  const handed = [NEW, WAITS, SAME, FASTER, WORSE, SLOWED, MOVED, UNTIMED, ...COMMENTED]
  const got = check(r, handed)
  assert.ok(!got.ok, JSON.stringify(got))
  assert.equal(got.reason, 'fast-test', 'a fault of the branch, like a failing test')
  assert.deepEqual([...got.failedFiles].sort(), [NEW, SLOWED], got.detail)
  const lines = got.detail.split('\n')
  const lineOf = (file: string) => lines.find(l => l.includes(`file=${file} `)) ?? ''
  assert.equal(lines.length, 2, got.detail)
  for (const file of [NEW, SLOWED]) {
    const { check: inCheck, alone, limit } = timesOf(lineOf(file))
    assert.ok(inCheck! > limit! && alone! > limit! && limit === LIMIT_MS / 1000, lineOf(file))
    assert.match(lineOf(file), /s Too much processor time: make it faster or split it\.$/)
  }
  assert.equal(timesOf(lineOf(NEW)).main, undefined)
  const { main, main_again: again, limit } = timesOf(lineOf(SLOWED))
  assert.ok(main! <= limit! && again! <= limit!, lineOf(SLOWED))

  // No time, no refusal, and the log says so.
  const said = slowTestLines('job=j', got.slowTests)
  assert.equal(said.length, 1, said.join('\n'))
  assert.match(
    said[0]!,
    /^PRE_ENQUEUE_TEST_CPU_UNKNOWN job=j file=tests\/untimed\.test\.ts \(not refused/,
  )

  // From a tests-only machine only these two files are open: a pool node runs and measures them again.
  const mac = fromTestsOnly(conclusive(got))
  assert.ok(mac.kind === 'conclusive')
  const open = openFiles(mac.value, handed, new Map())
  assert.deepEqual(
    open.map(o => [o.file, o.why]),
    [NEW, SLOWED].map(f => [f, 'failed']),
  )
  assert.deepEqual(slowTestLines('job=j', mac.value.slowTests), said)

  // Beside a failing test, of the same shard or of another one, the line stays and both files are named.
  const red = { ...got, detail: 'boom', failedFiles: [t('red')], firstError: 'boom' }
  const both = mergeShardFailures([red, got])
  assert.deepEqual(both?.failedFiles, [NEW, t('red'), SLOWED].sort())
  assert.ok(both?.detail.includes(lineOf(NEW)), both?.detail)
  const cpu = { tooSlow: new Map([[NEW, lineOf(NEW)]]), unjudged: new Map() }
  const same = withCpuVerdict(red, [], cpu)
  assert.ok(!same.ok)
  assert.deepEqual(same.failedFiles, [NEW, t('red')])
  assert.equal(same.detail, `boom\n${lineOf(NEW)}`)
})

test('a streamed shard refuses a new slow file too', async () => {
  const r = repository('stream', {}, { [NEW]: burns(SLOW) })
  const out: string[] = []
  const here: BatchShard = { token: 'pe-slow-1', logPath: '', host: LOCAL_SHARD_HOST }
  const io = {
    ...{ cwd: r.repo, env: r.env },
    out: (line: string) => {
      out.push(line)
      const [tag, kind, , n, inbox] = line.split(' ')
      if (tag === '[gate-batch]' && kind === 'WANT')
        void deliverGateBatch(here, inbox!, Number(n), null).then(ok => assert.ok(ok))
    },
  }
  const shard = { main: r.main, head: [NEW], token: here.token, batchReceipts: false }
  const code = await runStreamShard({ ...shard, cpuLimitOf: () => LIMIT_MS }, io)
  const receipt = out.findLast(l => l.startsWith(RESULT_MARKER))?.slice(RESULT_MARKER.length)
  const got = parseTreeResult(receipt ?? '')
  assert.equal(code, 1, out.join('\n'))
  assert.ok(got && !got.ok, receipt ?? '')
  assert.deepEqual([got.reason, got.failedFiles], ['fast-test', [NEW]])
  assert.match(got.firstError, /^PRE_ENQUEUE_TEST_TOO_SLOW file=tests\/new\.test\.ts check=/)
})

/**
 * The real runner stops a file at its limit. Its clock alone runs 30x here, so that the 55 s end after about 3 s, of
 * which the stop sees the processor time but for the first second.
 */
test('a file the runner stops at its limit counts as above it when its processor time at the stop is, else it has no time', () => {
  const never = (body: string) => `// @isolated: it is stopped
import { test } from 'node:test'
test('never ends', () => new Promise(() => { ${body} }))\n`
  const [BUSY, HUNG] = [t('busy'), t('hung')]
  const spin =
    'const spin = () => { const t = Date.now(); while (Date.now() < t + 20); setImmediate(spin) }; spin()'
  const r = repository(
    'killed',
    {},
    { [BUSY]: never(spin), [HUNG]: never('setInterval(() => {}, 1000)') },
  )
  const edge = join(scratch, 'edge.mjs')
  writeFileSync(
    edge,
    `if (process.argv[1] === undefined) {
  const now = performance.now.bind(performance)
  performance.now = () => now() * 30
}
`,
  )
  const env = { ...r.env, NODE_OPTIONS: `--import=${edge}`, KOVO_NO_FLAKE_RETRY: '1' }
  const got = check({ ...r, env }, [BUSY, HUNG], () => 2 * LIMIT_MS)
  assert.ok(!got.ok)
  assert.deepEqual([...got.failedFiles].sort(), [BUSY, HUNG], 'both were stopped')
  const refused = got.detail.split('\n').filter(l => l.startsWith(TEST_TOO_SLOW))
  const untimed = slowTestLines('job=j', got.slowTests).filter(l => l.includes('_CPU_UNKNOWN '))
  // macOS: the stop reads no processor time.
  const mac = process.platform === 'darwin'
  assert.equal(refused.length, mac ? 0 : 1, got.detail)
  assert.equal(untimed.length, mac ? 2 : 1, untimed.join('\n'))
  assert.match(
    untimed.at(-1)!,
    / file=tests\/hung\.test\.ts \(.*: check: the runner stopped it, (after 0\.\ds|and read no time)\)$/,
  )
  // A case that failed before the stop is a failed test: nothing is measured.
  const FAILS = t('fails-first')
  const failsFirst = never(spin).replace(
    "test('never",
    "test('fails first', () => { throw new Error('broken') })\ntest('never",
  )
  const f = repository('fails-first', {}, { [FAILS]: failsFirst })
  const redEnv = { ...f.env, NODE_OPTIONS: env.NODE_OPTIONS }
  const red = check({ ...f, env: redEnv }, [FAILS], () => LIMIT_MS)
  assert.ok(
    !red.ok && /1 case\(s\) failed before the kill: fails first/.test(red.detail),
    JSON.stringify(red),
  )
  assert.ok(!red.detail.includes(TEST_TOO_SLOW), red.detail)
  assert.ok(!slowTestLines('job=j', red.slowTests).some(l => l.includes('_CPU_UNKNOWN ')))
  if (mac) return
  const { check: inCheck, alone, limit } = timesOf(refused[0]!)
  assert.ok(refused[0]!.includes(`file=${BUSY} `) && inCheck! > limit! && alone! > limit!)
  // The number of the file's row is the one in the runner's own text.
  const inText = /; (\d+\.\d)s CPU\], while running never ends \(tests\/busy\./g
  const told = [...got.detail.matchAll(inText)].map(m => Number(m[1]))
  assert.ok(told.length > 0 && told.every(s => s === inCheck), `${inCheck} ${got.detail}`)
})

/**
 * A runner that burns nothing: a file's row says 56 s, or what the plan `<PLAN>` has for the file in this run. It notes
 * each run, and reports the limit in the words of the real one.
 */
const STAND_IN = `node -e '
const fs = require("node:fs")
const files = fs.readFileSync(".kovo/pre-enqueue-tests.txt", "utf8").split("\\n").filter(Boolean)
const { PLAN } = process.env
const { runs, plan } = PLAN ? JSON.parse(fs.readFileSync(PLAN, "utf8")) : { runs: [], plan: [] }
if (PLAN) fs.writeFileSync(PLAN, JSON.stringify({ runs: [...runs, { cwd: process.cwd(), files }], plan }))
const row = file => ({ file, ok: true, ms: 9000, cpuMs: 56000, limitMs: 110000, cpuLimitMs: 55000, tests: 1, pass: 1, skipped: 0, ...plan[runs.length]?.[file] })
const rows = files.map(row)
const failedFiles = rows.filter(r => !r.ok).map(r => ({ file: r.file, reason: "boom", unlistedFailures: [{ error: "boom" }] }))
console.log(JSON.stringify({ ok: !failedFiles.length, files: rows, failedFiles, staleEntries: [], ledgerDrift: [] }))
process.exitCode = failedFiles.length ? 1 : 0
'
`

test('which runs the check makes, and what each time decides', async c => {
  const [OLD, RED] = [t('old'), t('red')]
  const more = [1, 2, 3, 4].map(n => t(`old-${n}`))
  const r = repository(
    'rule',
    { 'scripts/run-fast-tests.sh': STAND_IN, ...all([OLD, RED, ...more], burns(0)) },
    { ...all([OLD, RED, ...more], burns(0, '// a comment\n')), [NEW]: burns(0) },
    [],
    'stand-in',
  )
  const plan = join(scratch, 'plan.json')
  type Row = { ok?: boolean; ms?: number; cpuMs?: number | null; killed?: { cpuMs: number | null } }
  const took = (s: number): Row => ({ cpuMs: s * 1000 })
  const killed = (s: number | null): Row => {
    const cpuMs = s === null ? null : s * 1000
    return { ok: false, cpuMs: null, killed: { cpuMs } }
  }
  const [failed, untimed]: Row[] = [{ ok: false }, { ms: 0, cpuMs: null }]
  /** Judge `files` with what each run reports: the runs made, the refusals and what is said of a file without a time. */
  const judge = (files: readonly string[], ...rows: Readonly<Record<string, Row>>[]) => {
    writeFileSync(plan, JSON.stringify({ runs: [], plan: rows }))
    const got = check(
      { ...r, env: { ...r.env, PLAN: plan } as typeof r.env },
      files,
      runnerCpuLimit,
    )
    const { runs } = JSON.parse(readFileSync(plan, 'utf8')) as {
      runs: { cwd: string; files: string[] }[]
    }
    const where = (cwd: string) => (cwd === realpathSync(r.repo) ? 'branch' : 'main')
    const detail = got.ok ? [] : got.detail.split('\n')
    return {
      got,
      runs: runs.map(run => [where(run.cwd), ...run.files]),
      refused: detail.filter(l => l.startsWith(TEST_TOO_SLOW)),
      said: slowTestLines('job=j', got.slowTests).map(l => /not known: (.*)\)$/.exec(l)?.[1]),
    }
  }
  type Case = {
    readonly file: string
    readonly rows: readonly Row[]
    readonly runs: readonly string[]
    /** The times in the refusal, or why there is no time; absent: accepted without a word. */
    readonly refused?: string
    readonly said?: string
  }
  const [inCheck, onMain, alone] = ['branch', 'main', 'branch']
  const four = [inCheck, onMain, alone, onMain]
  const cases: Readonly<Record<string, Case>> = {
    "main's version is above the limit, by less than the branch's: nothing more runs": {
      ...{ file: OLD, rows: [took(57.4), took(57.1)], runs: [inCheck, onMain] },
    },
    "main's version is above the limit, far below the branch's": {
      ...{ file: OLD, rows: [took(90), took(55.1)], runs: [inCheck, onMain] },
    },
    "main's version is not, the second run of the branch's is not either": {
      ...{ file: OLD, rows: [took(57), took(54), took(55)], runs: [inCheck, onMain, alone] },
    },
    "the second run of main's version is above the limit": {
      ...{ file: OLD, rows: [took(57), took(54), took(57), took(55.1)], runs: four },
    },
    'two runs of the branch are above the limit, two of main are not': {
      ...{ file: OLD, rows: [took(57), took(54), took(58), took(55)], runs: four },
      refused: 'check=57.0s main=54.0s alone=58.0s main_again=55.0s limit=55.0s',
    },
    'a new file is above the limit twice': {
      ...{ file: NEW, rows: [took(57), took(58)], runs: [inCheck, alone] },
      refused: 'check=57.0s alone=58.0s limit=55.0s',
    },
    'a new file is above the limit once': {
      ...{ file: NEW, rows: [took(57), took(55)], runs: [inCheck, alone] },
    },
    'the check gives no time': {
      ...{ file: OLD, rows: [untimed!], runs: [inCheck] },
      said: 'check: none reported: a stored pass, or not readable on that machine',
    },
    "main's version gives no time": {
      ...{ file: OLD, rows: [took(57), failed!], runs: [inCheck, onMain] },
      said: 'main: the run did not pass',
    },
    'the run alone gives no time': {
      ...{ file: NEW, rows: [took(57), failed!], runs: [inCheck, alone] },
      said: 'alone: the run did not pass',
    },
    'the last run gives no time': {
      ...{ file: OLD, rows: [took(57), took(54), took(57), untimed!], runs: four },
      said: 'main_again: none reported: a stored pass, or not readable on that machine',
    },
    'both runs of the branch were stopped above the limit': {
      ...{ file: OLD, rows: [killed(70), took(54), killed(80), took(54)], runs: four },
      refused: 'check=70.0s main=54.0s alone=80.0s main_again=54.0s limit=55.0s',
    },
    "main's version was stopped above the limit": {
      ...{ file: OLD, rows: [took(57), killed(70)], runs: [inCheck, onMain] },
    },
    'the file was stopped below the limit': {
      ...{ file: NEW, rows: [killed(55)], runs: [inCheck] },
      said: 'check: the runner stopped it, after 55.0s',
    },
    'the file was stopped, and no time was read': {
      ...{ file: NEW, rows: [killed(null)], runs: [inCheck] },
      said: 'check: the runner stopped it, and read no time',
    },
  }
  for (const [what, { file, rows, runs, refused, said }] of Object.entries(cases)) {
    await c.test(what, () => {
      const j = judge([file], ...rows.map(row => ({ [file]: row })))
      assert.deepEqual(
        j.runs,
        runs.map(where => [where, file]),
      )
      const line = `${TEST_TOO_SLOW} file=${file} ${refused} Too much processor time: make it faster or split it.`
      assert.deepEqual(j.refused, refused === undefined ? [] : [line])
      assert.deepEqual(j.said, said === undefined ? [] : [said])
      assert.equal(j.got.ok, refused === undefined && rows[0]!.ok !== false, JSON.stringify(j.got))
    })
  }

  await c.test('a failed test is reported at once: no slow file runs again', () => {
    const { got, runs, said } = judge([OLD, RED, ...more, NEW], { [RED]: failed! })
    assert.ok(!got.ok)
    assert.deepEqual(got.failedFiles, [RED])
    assert.deepEqual([runs.length, said], [1, []])
  })
  await c.test('a stopped file is no failed test: the others are still measured', () => {
    const { runs, refused, said } = judge([OLD, NEW], { [OLD]: killed(3) }, {})
    assert.deepEqual(runs, [
      ['branch', OLD, NEW],
      ['branch', NEW],
    ])
    assert.deepEqual([refused.length, said.length], [1, 1])
  })
  await c.test('files that are too slow on main too cost one more run each', () => {
    const { got, runs } = judge([OLD, ...more], {}, {})
    assert.ok(got.ok)
    assert.deepEqual(runs, [
      ['branch', OLD, ...more],
      ...[OLD, ...more].map(file => ['main', file]),
    ])
  })
})

test('the CLI on a node takes the limit from the report, and judges a test shard only for a pre-queue check', async (c: TestContext) => {
  const runner = { 'scripts/run-fast-tests.sh': STAND_IN }
  const r = repository('cli', runner, { [NEW]: burns(0) }, [], 'stand-in')
  const run = async (...role: string[]) => {
    const cli = join(ROOT, 'scripts/lib/pre-enqueue-check.mts')
    const range = ['--main', r.main, '--tip', r.tip, '--files', JSON.stringify([NEW])]
    const io = { cwd: r.repo, env: r.env, signal: c.signal }
    const p = await spawnAsync(c, process.execPath, [cli, 'tree', ...range, ...role], io)
    const line = p.stdout.split('\n').find(l => l.startsWith(RESULT_MARKER))
    const got = parseTreeResult(line?.slice(RESULT_MARKER.length) ?? '')
    assert.ok(got, p.stdout + p.stderr)
    return got
  }
  const [judged, other] = await Promise.all([
    run('--test-only', JUDGE_CPU_FLAG),
    run('--test-only'),
  ])
  assert.ok(!judged.ok)
  assert.match(judged.firstError, / check=56\.0s alone=56\.0s limit=55\.0s Too much/)
  assert.ok(other.ok, 'a shard of a landing or a coding session')
})
