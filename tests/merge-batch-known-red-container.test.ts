/**
 * A container suite that main has broken blocks no landing group (scripts/lib/merge-batch-known-red-container.mts).
 *
 * Recorded 2027-01-02 (batch 85037d6f-1798857893734): five branches failed in their landing check on one suite that was
 * broken on their base, and the group was split three times to find a guilty branch. Real runMergeBatch over a temp git repo,
 * with injected answers of the gate, the landing lanes and the base; the later cases run the real lanes, the real suite
 * runner and its real node:test run on a simulated pool of two nodes, the last ones under the real landing step too.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { pathToFileURL } from 'node:url'
import { BACKLOG_FILENAME, mutateBacklog, readBacklog } from '../scripts/lib/coord-backlog.mts'
import { appendFlakyRows } from '../scripts/lib/flaky-test-ledger.mts'
import {
  BATCH_DECISION_LEDGER_FILE,
  type BatchDecisionRow,
} from '../scripts/lib/merge-batch-decision-ledger.mts'
import {
  type BaseAnswer,
  type CaseEnds,
  createAskBase,
  type RunCases,
  type RunSuiteOnBase,
  type SuiteRecord,
} from '../scripts/lib/merge-batch-known-red-container.mts'
import type {
  LandingCheckRequest,
  LandingCheckResult,
} from '../scripts/lib/merge-batch-landing.mts'
import { runSuiteOnTwoNodes } from '../scripts/lib/merge-docker-suite.mts'
import { conclusive, SUITE_TIMED_OUT_EXIT } from '../scripts/lib/merge-infra-verdict.mts'
import type { RowToolOutcome } from '../scripts/lib/merge-train-manifest-conflict.mts'
import type { GateRequest } from '../scripts/lib/merge-train-speculative.mts'
import { BOTH, git as gitIn, inTurn, lib, ROOT, sandbox } from './helpers/docker-suite-rig.ts'
import { fakeTool } from './helpers/fake-tool.ts'
import { FAILS, macRig } from './helpers/mac-docker-rig.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import { ENV, MERGE_BATCH } from './helpers/waived-lock-repo.ts'

const { runMergeBatch } = await import(pathToFileURL(MERGE_BATCH).href)

const SUITE = 'tests/boxes-docker.test.ts'
const OTHER = 'tests/other-docker.test.ts'
const FIVE = ['b1', 'b2', 'b3', 'b4', 'b5']
const SPLITS = ['solo_fanout', 'binary_split', 'triage_eject']
const TWO = ['boxes > mounts the data', 'boxes > keeps the data']
const MORE = 'boxes > a case the branches broke'
/** Each case ended once. */
const ends = (failed: readonly string[], passed: readonly string[] = []): readonly CaseEnds[] => [
  ...failed.map(name => ({ name, passed: 0, failed: 1 })),
  ...passed.map(name => ({ name, passed: 1, failed: 0 })),
]
const redRuns = (...runs: RunCases[]): SuiteRecord => ({ suite: SUITE, end: 'failed', runs })
const red = (...runs: (readonly string[] | null)[]) => redRuns(...runs.map(r => r && ends(r)))
const answered = (failed: readonly string[], passed: readonly string[] = []): BaseAnswer => ({
  ...{ kind: 'answered', cases: ends(failed, passed) },
})

interface Case {
  /** What the suites say on the tip; those that are settled do not run again. */
  readonly records: readonly SuiteRecord[]
  readonly onBase: BaseAnswer
  readonly gate?: (req: GateRequest, e: Repo) => Promise<object>
  readonly branches?: readonly string[]
  /** Suites the lane stops when the first one fails, and what they say once they run. */
  readonly stopped?: readonly SuiteRecord[]
}
type Repo = ReturnType<typeof repoOf>

function repoOf(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-known-red-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const [repo, stateDir] = [join(root, 'repo'), join(root, 'state')]
  mkdirSync(repo)
  mkdirSync(stateDir)
  const saved = process.env.KOVO_STATE_DIR
  process.env.KOVO_STATE_DIR = stateDir
  t.after(() => {
    if (saved === undefined) delete process.env.KOVO_STATE_DIR
    else process.env.KOVO_STATE_DIR = saved
  })
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (file: string) => {
    mkdirSync(dirname(join(repo, file)), { recursive: true })
    writeFileSync(join(repo, file), '1\n')
    git('add', '-A')
    git('commit', '-q', '-m', file)
  }
  git('init', '-q', '-b', 'main')
  mkdirSync(join(repo, 'scripts'))
  writeFileSync(join(repo, 'scripts/kernel-manifest.json'), '{"files":[]}\n')
  commit(SUITE)
  const branch = (name: string) => {
    git('checkout', '-q', '-b', name, 'main')
    commit(`${name}.md`)
    git('checkout', '-q', 'main')
  }
  const backlog = join(stateDir, BACKLOG_FILENAME)
  return { repo, stateDir, git, branch, backlog, main: () => git('rev-parse', 'main') }
}

const failedOf = (records: readonly SuiteRecord[]) =>
  records.filter(r => r.end !== 'passed').map(r => r.suite)

async function batch(t: TestContext, c: Case, e = repoOf(t)) {
  const branches = c.branches ?? FIVE
  const base = e.main()
  for (const b of branches) e.branch(b)
  const logPath = join(e.stateDir, 'landing.log')
  const asked: string[] = []
  const lines: string[] = []
  t.mock.method(process.stderr, 'write', (l: string) => lines.push(String(l)) > 0)
  const landingChecks = async (
    _req: LandingCheckRequest,
    settled: readonly string[],
  ): Promise<LandingCheckResult> => {
    const all = settled.length ? [...c.records, ...(c.stopped ?? [])] : c.records
    const records = all.filter(r => !settled.includes(r.suite))
    const failed = failedOf(records)
    if (!failed.length) return { ok: true, reason: '' }
    writeFileSync(logPath, failed.map(f => `FAIL ${f}\n`).join(''))
    const reason = `suites failed: ${failed.join()}`
    return { ok: false, fault: 'lane', reason, logPath, suites: { failed, records } }
  }
  const s = await runMergeBatch(
    {
      ...{ repo: e.repo, branches, base: 'main', stateDir: e.stateDir },
      ...{ remoteGate: 'off', opusReview: false },
    },
    {
      gate: (req: GateRequest) => c.gate?.(req, e) ?? Promise.resolve({ ok: true }),
      kernelReview: () => ({ ok: true }),
      landingChecks,
      skipSync: true,
      flakyDispatch: { env: { KOVO_FLAKY_AUTODISPATCH: '0' } },
      rerunOnBase: async () => conclusive({}), // the scoped runner skips container cases and passes the file
      rerunChecksOnBase: async () => conclusive({ failing: new Map() }),
      smartTriageModel: async () => ({ ok: false, error: 'no model here' }),
      runSuiteOnBase: (async ({ sha, suite }) => {
        asked.push(`${sha} ${suite}`)
        return c.onBase
      }) satisfies RunSuiteOnBase,
    },
  )
  t.mock.restoreAll()
  const ledger = join(e.stateDir, BATCH_DECISION_LEDGER_FILE)
  const rows = existsSync(ledger)
    ? readFileSync(ledger, 'utf8')
        .trim()
        .split('\n')
        .map(l => JSON.parse(l) as BatchDecisionRow)
    : []
  const log = lines.join('')
  return {
    ...{ e, base, asked, log, branches },
    statuses: s.results.map((r: { status: string }) => r.status) as string[],
    splits: rows.filter(r => SPLITS.includes(r.kind)),
    known: log.split('\n').filter(l => l.startsWith('KNOWN_RED_CONTAINER')),
    rows: () => readBacklog(e.backlog),
    locked: existsSync(join(e.stateDir, 'main-red.lock')),
  }
}
type Ran = Awaited<ReturnType<typeof batch>>

const all = (r: Ran, status: string) => Array(r.branches.length).fill(status)
function landedAll(r: Ran) {
  assert.deepEqual(r.statuses, all(r, 'MERGED'), r.log)
  assert.deepEqual([r.splits, r.locked], [[], false], r.log)
}
/** The search for a guilty branch went on, and nothing landed by the rule. */
function searched(r: Ran) {
  assert.deepEqual(r.statuses, all(r, 'GATE_FAILED'), r.log)
  assert.ok(r.splits.length > 0, r.log)
  assert.deepEqual([r.known, r.rows(), r.locked], [[], [], false], r.log)
  assert.equal(r.e.main(), r.base)
}

test('the recorded case: five branches land over two cases that are red on their base, with one line and one row', async t => {
  const c: Case = { records: [red(TWO, TWO)], onBase: answered(TWO) }
  const r = await batch(t, c)
  landedAll(r)
  assert.deepEqual(r.asked, [`${r.base} ${SUITE}`])
  assert.equal(r.known.length, 1, r.log)
  const batchId = /batch=(\S+)/.exec(r.known[0]!)?.[1] ?? ''
  assert.match(batchId, new RegExp(`^${r.base.slice(0, 8)}-\\d+$`))
  const at = `suite=${SUITE} base=${r.base.slice(0, 12)} batch=${batchId}`
  assert.equal(
    r.known[0],
    `KNOWN_RED_CONTAINER ${at} branches=${FIVE.join(',')} cases=${JSON.stringify(TWO)}`,
  )
  const before = r.rows()
  const [row, ...more] = before
  assert.ok(row && more.length === 0)
  assert.deepEqual(
    [row.track, row.priority, row.urgency, row.source, row.files, row.ref, row.status],
    ['infra', 'p0', 'pull', 'merge-train', [SUITE], `known-red-container:${SUITE}`, 'open'],
  )
  for (const part of [SUITE, ...TWO, r.base.slice(0, 12)]) assert.ok(row.summary.includes(part))

  const again = await batch(t, { ...c, branches: ['b6'] }, r.e)
  landedAll(again)
  assert.equal(again.known.length, 1)
  assert.deepEqual(again.rows(), before, 'the open row stays as it is')
  mutateBacklog(r.e.backlog, items => ({
    items: items.map(i => ({ ...i, status: 'done' as const })),
    result: null,
  }))
  const later = await batch(t, { ...c, branches: ['b7'] }, r.e)
  assert.deepEqual(
    later.rows().map(i => i.status),
    ['done', 'open'],
  )
})

test('a row that cannot be written is one line, and the group lands', async t => {
  const e = repoOf(t)
  writeFileSync(e.backlog, 'not a row\n')
  const c: Case = { records: [red(TWO, TWO)], onBase: answered(TWO), branches: ['b1'] }
  const r = await batch(t, c, e)
  landedAll(r)
  assert.equal(r.known.length, 2, r.log)
  assert.match(
    r.known[1]!,
    new RegExp(`^KNOWN_RED_CONTAINER_ROW_NOT_WRITTEN suite=${SUITE} error="`),
  )
  assert.equal(readFileSync(e.backlog, 'utf8'), 'not a row\n')
})

for (const [name, c] of [
  ['the group fails one case more', { records: [red(TWO, [...TWO, MORE])], onBase: answered(TWO) }],
  [
    'the base fails a case in only one of its runs',
    { records: [red(TWO, TWO)], onBase: answered(TWO.slice(1)) },
  ],
  [
    'the base has no result',
    { records: [red(TWO, TWO)], onBase: { kind: 'no_result', why: 'image x:1 is missing' } },
  ],
  [
    'a suite that the first failure had stopped fails on its own',
    {
      records: [red(TWO, TWO)],
      stopped: [{ suite: OTHER, end: 'failed', runs: [ends([MORE]), ends([MORE])] }],
      onBase: answered(TWO),
    },
  ],
] satisfies [string, Case][])
  test(`${name}: searched as today`, async t => {
    const r = await batch(t, c)
    searched(r)
    assert.ok(r.asked.includes(`${r.base} ${SUITE}`))
  })

const OK = 'boxes > works'
/** A case of this name that ended so often. */
const many = (passed: number, failed: number): readonly CaseEnds[] => [
  ...ends(TWO),
  { name: OK, passed, failed },
]
for (const [name, run, base, lands] of [
  ['a case that passes on the base is missing', ends(TWO), ends(TWO, [OK]), false],
  ['a case more passes', ends(TWO, [OK]), ends(TWO), true],
  ['one of two cases of a name is missing', many(1, 0), many(2, 0), false],
  ['the other one of two cases of a name fails too', many(0, 2), many(1, 1), false],
  ['a name fails as often, but passes less often', many(0, 1), many(1, 1), false],
  ['one of two broken cases of a name is repaired', many(1, 1), many(0, 2), true],
  ['a broken case is gone', ends(TWO.slice(1)), ends(TWO), true],
] satisfies [string, RunCases, readonly CaseEnds[], boolean][])
  test(`on the group ${name}: ${lands ? 'it lands' : 'searched as today'}`, async t => {
    const onBase: BaseAnswer = { kind: 'answered', cases: base }
    // One run like the base does not excuse the other one.
    const r = await batch(t, { records: [redRuns(base, run)], onBase, branches: ['b1', 'b2'] })
    if (lands) landedAll(r)
    else searched(r)
  })

for (const [name, records] of [
  ['timed out', [{ suite: SUITE, end: 'no_result' }]],
  ['timed out on its first node', [red(null, TWO)]],
  ['failed as a file without a case', [red(null, null)]],
  ['failed beside one that was lost', [red(TWO, TWO), { suite: OTHER, end: 'no_result' }]],
] satisfies [string, SuiteRecord[]][])
  test(`a suite that ${name}: searched as today, and the base is not asked`, async t => {
    const r = await batch(t, { records, onBase: answered(TWO) })
    searched(r)
    assert.deepEqual(r.asked, [])
  })

test('the ordinary gate fails too, on a plain case of the same file: searched as today', async t => {
  const r = await batch(t, {
    records: [red(TWO, TWO)],
    onBase: answered(TWO),
    gate: async (req, e) => {
      req.onStarted?.()
      const logPath = join(e.stateDir, 'gate.log')
      writeFileSync(logPath, `FAIL ${SUITE} (1 unlisted failure)\n  - [unlisted] a plain case\n`)
      return { ok: false, logPath }
    },
  })
  searched(r)
})

test('a red gate that could land as an unreachable flake does not land by this rule', async t => {
  const UNREACHED = 'tests/unreached.test.ts'
  const phase = 'fast behavioral suites / quarantine / orphan check'
  const log = `== gate scope
Scoped fast-test run: 2/2 file(s) selected (skipped full 9-suite corpus; concurrency=2)
Fast-test summary (3s): 1/2 files passed, 1 failed (5/6 cases passed)

Failing test files (unlisted failures):
  FAIL ${UNREACHED} (1 unlisted / 3 cases, 12ms) — boom
    - [unlisted] a case (${UNREACHED}:9:3)

== phase summary
  FAIL        9.0s  ${phase}
worker-gate: FAILED_PHASES=${phase}

worker-gate: FAIL (42s)
`
  const flaky = async (records: readonly SuiteRecord[]) => {
    const e = repoOf(t)
    appendFlakyRows(e.stateDir, [
      {
        ...{ kind: 'flaky_test', origin: 'gate_rerun', id: 'f', test: UNREACHED, cases: [] },
        ...{ baseSha: e.main(), fails: 1, runs: 3, log: '', cause: 'unknown' },
        ...{ quarantine: 'skipped:cap_zero', ts: new Date().toISOString() },
      },
    ])
    const gate = async (req: GateRequest) => {
      req.onStarted?.()
      const logPath = join(e.stateDir, 'gate.log')
      writeFileSync(logPath, log)
      return { ok: false, logPath }
    }
    return batch(t, { records, onBase: answered(TWO), gate, branches: ['b1'] }, e)
  }
  const green = await flaky([])
  assert.deepEqual(green.statuses, ['MERGED'], green.log) // else this case proves nothing
  const r = await flaky([red(TWO, TWO)])
  assert.deepEqual([r.statuses, r.known], [['GATE_FAILED'], []], r.log)
  assert.equal(r.e.main(), r.base)
})

test('the landing check fails before the gate ends: the gate goes on, and nothing lands until it passed', async t => {
  const seen: string[] = []
  const r = await batch(t, {
    records: [red(TWO, TWO)],
    onBase: answered(TWO),
    gate: async (req, e) => {
      const before = e.main()
      req.onStarted?.()
      await delay(300) // the check, the base and the rest of the check have all answered
      seen.push(req.dropped?.aborted ? 'ended early' : 'ran to its end')
      assert.equal(e.main(), before)
      return { ok: true }
    },
  })
  landedAll(r)
  assert.deepEqual(seen, ['ran to its end'])
})

test('one run per base and suite serves all who ask; it ends with the last of them, and no result is not remembered', async () => {
  const at = { repo: 'r', sha: 's', suite: SUITE }
  let runs = 0
  let end: (a: BaseAnswer) => void = () => {}
  const ask = createAskBase((_at, stop) => {
    runs += 1
    return new Promise((res, rej) => {
      end = res
      stop.addEventListener('abort', () => rej(stop.reason as Error), { once: true })
    })
  })
  const [a, b] = [new AbortController(), new AbortController()]
  const first = ask(at, a.signal)
  const second = ask(at, b.signal)
  a.abort()
  await assert.rejects(first, { name: 'AbortError' })
  end({ kind: 'no_result', why: 'no node' })
  assert.equal((await second).kind, 'no_result', 'the other one still got its answer')
  const alone = ask(at, b.signal)
  b.abort()
  await assert.rejects(alone, { name: 'AbortError' })
  const last = ask(at, null)
  end(answered(TWO))
  assert.deepEqual([await last, await ask(at, null), runs], [answered(TWO), answered(TWO), 3])
})

test('the cases of each run come from its own last line, on a Mac too; any other end names none', () => {
  const ran = (node: string, output: string, code = 1): RowToolOutcome => ({
    ...{ kind: 'failed', node, detail: 'x', output, exit: { kind: 'exited', code } },
  })
  const line = (json: string) => `suite failed cases: ${json}`
  const onMac = `mac-1 | ${line('[{"name":"from the suite","passed":0,"failed":1}]')}\nmac-1 | ${line('[{"name":"a > \\u005fb","passed":2,"failed":1}]')}\nmac-1 | more`
  const c = ends(['c'])
  const said = line(JSON.stringify(c))
  const aB = [{ name: 'a > _b', passed: 2, failed: 1 }]
  for (const [first, second, runs] of [
    [ran('mac-1', onMac), ran('b', said), [aB, c]],
    [ran('a', said), ran('b', line('null')), [c, null]],
    [ran('a', line('{"c":1}')), ran('b', line('[c')), [null, null]],
    [ran('a', line('["c"]')), ran('b', line('[{"name":"c","failed":1}]')), [null, null]],
    [ran('a', said, SUITE_TIMED_OUT_EXIT), ran('b', said), [null, c]],
    [ran('a', said), ran('b', '', SUITE_TIMED_OUT_EXIT), [c, null]],
  ] as const) {
    const got = runSuiteOnTwoNodes(
      's',
      'pool',
      avoid => (avoid === null ? first : second),
      () => {},
    )
    assert.deepEqual(got.kind === 'failed' && got.runs, runs)
  }
})

/** What a run of the suite prints at its end. */
const names = (...cases: string[]) =>
  `echo 'suite failed cases: ${JSON.stringify(ends(cases))}' >&2; exit 1`

/** A repository whose main holds SUITE and whose tip changes it, on the pool of two nodes. */
function rig(t: TestContext, text: string, cmd: (dir: string) => string) {
  const s = sandbox(t, 1)
  const { dir, local } = s
  mkdirSync(join(local, 'tests'))
  mkdirSync(join(dir, 'tmp'), { recursive: true })
  const commit = (body: string) => {
    writeFileSync(join(local, SUITE), body)
    gitIn(local, 'add', '-A')
    gitIn(local, 'commit', '-qm', 'suite')
    return gitIn(local, 'rev-parse', 'HEAD')
  }
  const [baseSha, tipSha] = [commit(text), commit(`${text}// changed\n`)]
  const bin = join(dir, 'docker-bin')
  mkdirSync(bin)
  const { env } = s.suiteRun(BOTH, cmd(dir))
  /** `body` computes `got` in a process of its own. */
  const ask = async (docker: string, body: string, over: NodeJS.ProcessEnv = {}) => {
    fakeTool(join(bin, 'docker'), docker)
    const driver = join(dir, 'driver.mts')
    writeFileSync(
      driver,
      `const known = await import(${JSON.stringify(lib('merge-batch-known-red-container.mts'))})
const { runLandingChecks } = await import(${JSON.stringify(lib('merge-batch-landing.mts'))})
const at = ${JSON.stringify({ repo: local, baseSha, tipSha })}
const req = { ...at, refs: [], integration: false, stateDir: ${JSON.stringify(join(dir, 'gate'))}, stop: null }
let ticks = 0
const beat = setInterval(() => void (ticks += 1), 5)
const got = await (${body})
clearInterval(beat)
process.stdout.write(JSON.stringify({ got, ticks }))
`,
    )
    const r = await spawnAsync(t, process.execPath, [driver], {
      ...{ cwd: local, signal: t.signal },
      env: { ...env, PATH: `${bin}:${process.env.PATH}`, ...over },
    })
    assert.equal(r.status, 0, r.stderr)
    const { got, ticks } = JSON.parse(r.stdout) as { got: unknown; ticks: number }
    assert.ok(ticks > 5, `the asking process was blocked: ${ticks} ticks`)
    return { got, stderr: r.stderr, runs: r.stderr.match(/^POST_JOB_OFFLOAD host=/gm)?.length }
  }
  return { ask, baseSha, tipSha }
}
/** In two parts: a file that holds the whole tag is a container suite itself for the landing step, which then asks for image `x`. */
const TAG = ['@landing', 'docker-images x'].join('-')
const TAGGED = `/**\n * ${TAG}\n */\n`
const NO_DAEMON = 'exit 1\n'
const onBase = `known.suiteInChild({ ...at, sha: at.baseSha, suite: '${SUITE}' }, new AbortController().signal)`

test('the real lanes and suite runner on a pool of two nodes', { concurrency: 2 }, async t => {
  await Promise.all([
    t.test('a failed landing check has the cases of both runs', async t => {
      const r = rig(t, TAGGED, inTurn(names('a', 'b > c'), names('b > c')))
      const { got } = await r.ask(NO_DAEMON, 'runLandingChecks(req)')
      const { fault, suites } = got as { fault: string; suites: unknown }
      const record = { suite: SUITE, end: 'failed', runs: [ends(['a', 'b > c']), ends(['b > c'])] }
      assert.deepEqual([fault, suites], ['lane', { failed: [SUITE], records: [record] }])
    }),
    t.test('the base answers with the cases that failed in both runs', async t => {
      const r = rig(t, TAGGED, inTurn(names('a', 'b > c'), names('b > c')))
      const { got, stderr } = await r.ask(NO_DAEMON, onBase)
      assert.deepEqual(got, answered(['b > c']), stderr)
      assert.match(stderr, / caller=landing suite=/)
    }),
    t.test('a run on the base without named cases is no result', async t => {
      const r = rig(t, TAGGED, inTurn(names('a'), 'exit 1'))
      const { got, stderr } = await r.ask(NO_DAEMON, onBase)
      assert.equal((got as BaseAnswer).kind, 'no_result', stderr)
    }),
    t.test('the whole check: red on tip and base, and the suite does not run again', async t => {
      const r = rig(t, TAGGED, () => names(...TWO))
      const { got, runs, stderr } = await r.ask(
        NO_DAEMON,
        `known.withKnownRed(runLandingChecks, known.createAskBase(known.suiteInChild), () => {})(req)`,
      )
      const { fault, known } = got as { fault: string; known: unknown }
      assert.deepEqual([fault, known], ['known_red', [{ suite: SUITE, cases: TWO }]], stderr)
      assert.equal(runs, 4, 'two runs on the tip and two on the base')
    }),
    t.test('the real node:test run names its cases with their parents', async t => {
      const r = rig(
        t,
        `${TAGGED}import assert from 'node:assert/strict'
import { existsSync, writeFileSync } from 'node:fs'
import { describe, it, test } from 'node:test'
const seen = process.env.HOME + '/seen'
describe('böxes', () => {
  it('keeps KOVO_DATA_DIR', () => { throw new Error('x') })
  it('works', () => {})
})
test('has the environment of any suite', () => assert.doesNotMatch(JSON.stringify(process.env), /test-reporter/))
test.skip('is skipped', () => {})
test('is still to do', { todo: true }, () => { throw new Error('z') })
test('once', () => { if (!existsSync(seen)) { writeFileSync(seen, ''); throw new Error('y') } })
`,
        () => 'unused',
      )
      const { got, stderr } = await r.ask('exit 0\n', onBase, {
        KOVO_MERGE_DOCKER_SUITE_CMD: '',
      })
      const [works, env] = ['böxes > works', 'has the environment of any suite']
      assert.deepEqual(got, answered(['böxes > keeps KOVO_DATA_DIR'], [works, env]), stderr)
      const both = [...ends(['böxes > keeps KOVO_DATA_DIR'], [works, env]), ...ends(['once'])]
      const said = [...stderr.matchAll(/^suite failed cases: (.*)$/gm)].map(m => m[1]!)
      assert.deepEqual(said.map(s => JSON.parse(s) as unknown)[0], both, stderr)
    }),
    t.test('a suite whose file fails without a case names none', async t => {
      const r = rig(t, `${TAGGED}throw new Error('no case')\n`, () => 'unused')
      const { got, stderr } = await r.ask('exit 0\n', onBase, {
        KOVO_MERGE_DOCKER_SUITE_CMD: '',
      })
      assert.equal((got as BaseAnswer).kind, 'no_result', stderr)
      assert.match(stderr, /^suite failed cases: null$/m)
    }),
  ])
})

// --- the real landing step over the real lanes ---------------------------------------------------------------------

/** Main's own broken case, then a case of the product code that the branch changes. */
const MAIN_RED = `/**
 * ${TAG}
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { stop } from '../product.mjs'
test('main has broken this one', () => assert.equal(1, 2))
`
const LATER = `test('a stop gives the box back', async () => { await delay(200); assert.equal(await stop(), 'given back') })
test('a box starts again', () => {})
`
const GOOD = `export const stop = async () => 'given back'\n`

/**
 * Main holds `suite` over GOOD product code, and a branch changes the product code and the suite. Only the ordinary gate and
 * the kernel review are injected.
 */
async function land(t: TestContext, suite: string, product: string, changed = suite) {
  const s = sandbox(t, 1)
  const { dir, local } = s
  const write = (file: string, text: string) => writeFileSync(join(local, file), text)
  const commit = (m: string) => {
    gitIn(local, 'add', '-A')
    gitIn(local, 'commit', '-qm', m)
  }
  for (const d of ['tests', 'scripts']) mkdirSync(join(local, d))
  for (const d of ['tmp', 'gate', 'docker-bin']) mkdirSync(join(dir, d))
  gitIn(local, 'checkout', '-q', 'main')
  write('scripts/kernel-manifest.json', '{"files":[]}\n')
  write(SUITE, suite)
  write('product.mjs', GOOD)
  commit('main')
  const base = gitIn(local, 'rev-parse', 'main')
  gitIn(local, 'checkout', '-qb', 'b1')
  write('product.mjs', product)
  write(SUITE, `${changed}// touched, so that the landing runs it\n`)
  commit('b1')
  gitIn(local, 'checkout', '-q', 'main')
  // The landing host, in its checkout of the tip, has no daemon; the pool nodes have one.
  const noDaemon = 'case "$PWD" in *kovo-merge-batch-landing-*) exit 1 ;; esac\nexit 0\n'
  fakeTool(join(dir, 'docker-bin/docker'), noDaemon)
  const driver = join(dir, 'driver.mts')
  const batch = pathToFileURL(join(ROOT, 'scripts/merge-batch.mjs')).href
  const opts = {
    ...{ repo: local, branches: ['b1'], base: 'main', stateDir: join(dir, 'gate') },
    ...{ remoteGate: 'off', opusReview: false },
  }
  writeFileSync(
    driver,
    `const { runMergeBatch } = await import(${JSON.stringify(batch)})
const s = await runMergeBatch(${JSON.stringify(opts)}, {
  gate: async () => ({ ok: true }),
  kernelReview: () => ({ ok: true }),
  skipSync: true,
  flakyDispatch: { env: { KOVO_FLAKY_AUTODISPATCH: '0' } },
  rerunOnBase: async () => ({ kind: 'conclusive', value: {} }),
  rerunChecksOnBase: async () => ({ kind: 'conclusive', value: { failing: new Map() } }),
  smartTriageModel: async () => ({ ok: false, error: 'no model here' }),
})
process.stdout.write('\\nSTATUS ' + s.results.map(r => r.status).join() + '\\n')
`,
  )
  const who = { NAME: 't', EMAIL: 't@t' }
  const ids = Object.entries(who).flatMap(([k, v]) => [
    [`GIT_AUTHOR_${k}`, v],
    [`GIT_COMMITTER_${k}`, v],
  ])
  const env = {
    ...s.suiteRun(BOTH, 'unused').env,
    ...Object.fromEntries(ids),
    KOVO_MERGE_DOCKER_SUITE_CMD: '',
    PATH: `${join(dir, 'docker-bin')}:${process.env.PATH}`,
  }
  const r = await spawnAsync(t, process.execPath, [driver], { cwd: local, env, signal: t.signal })
  const status = /^STATUS (.*)$/m.exec(r.stdout)?.[1]
  const moved = gitIn(local, 'rev-parse', 'main') !== base
  const ran = r.stderr.match(/^POST_JOB_OFFLOAD host=/gm)?.length ?? 0
  assert.ok(ran >= 2, `the suite ran on the pool: ${r.stderr}`)
  const said = r.stderr.split('\n').filter(l => /KNOWN_RED_CONTAINER|failed cases:/.test(l))
  return { got: [status, moved], log: `${said.join('\n')}\n${r.stderr.slice(-3000)}` }
}
const REFUSED = ['GATE_FAILED', false]
const LANDED = ['MERGED', true]
const NO_TIMER = (text: string) => text.replace(/^import \{ setTimeout.*\n/m, '')

describe('the real landing step over the real lanes', { concurrency: 3 }, () => {
  test('control: a later case that the branch breaks by a plain failure keeps it out', async t => {
    const r = await land(t, MAIN_RED + LATER, `export const stop = async () => 'lost'\n`)
    assert.deepEqual(r.got, REFUSED, r.log)
  })

  test('a branch whose product code ends the test process in a later case stays out', async t => {
    const r = await land(
      t,
      MAIN_RED + LATER,
      `export const stop = async () => { console.error('no box to give back'); process.exit(1) }\n`,
    )
    assert.deepEqual(r.got, REFUSED, r.log)
  })

  test('a branch that breaks the second of two cases of one name stays out', async t => {
    const twice = `for (const want of ['another answer', 'given back'])
  test('a stop gives the box back', async () => assert.equal(await stop(), want))
`
    const head = NO_TIMER(MAIN_RED.replace(/^test\(.*\n/m, ''))
    const r = await land(t, head + twice, `export const stop = async () => 'lost'\n`)
    assert.deepEqual(r.got, REFUSED, r.log)
  })

  for (const [where, suite] of [
    [
      'in an `after` hook',
      `test('a box starts again', () => {})\nafter(async () => { await delay(200); await stop() })\n`,
    ],
    ['after the last case', `test('a box starts again', () => { setTimeout(stop, 200) })\n`],
  ] as const)
    test(`a branch whose product code ends the test process ${where}, once every case has ended, stays out`, async t => {
      const head = MAIN_RED.replace('{ test }', '{ after, test }')
      const exits = `export const stop = async () => process.exit(1)\n`
      const r = await land(t, head + suite, exits)
      assert.deepEqual(r.got, REFUSED, r.log)
      assert.match(r.log, /^suite failed cases: null$/m, r.log)
    })

  for (const [what, changed, got] of [
    [
      'renames a case that passes on the base',
      LATER.replace('starts again', 'starts anew'),
      REFUSED,
    ],
    ['adds a case that passes', `${LATER}test('one more', () => {})\n`, LANDED],
    ['adds a case that fails', `${LATER}test('one more', () => assert.equal(1, 2))\n`, REFUSED],
  ] as const)
    test(`a branch that ${what} ${got === LANDED ? 'lands' : 'stays out'}`, async t => {
      const r = await land(t, MAIN_RED + LATER, GOOD, MAIN_RED + changed)
      assert.deepEqual(r.got, got, r.log)
      const known = `cases=${JSON.stringify(['main has broken this one'])}`
      assert.equal(r.log.includes(known), got === LANDED, r.log)
    })

  test('two cases of one name, both broken on the base and on the branch: it lands', async t => {
    const twice = `test('main has broken this one', () => assert.equal(2, 3))\n`
    const r = await land(t, MAIN_RED + twice + LATER, GOOD)
    assert.deepEqual(r.got, LANDED, r.log)
    assert.match(r.log, /"name":"main has broken this one","passed":0,"failed":2/)
  })

  test('a case that passes in one run of the base and fails in the other, and fails on the branch: it stays out', async t => {
    // One file per checkout's commit, in the home that both nodes share: the base's first run passes the case.
    const flaky = `import { execFileSync } from 'node:child_process'
import { existsSync, writeFileSync } from 'node:fs'
test('now and then', async () => {
  const sha = execFileSync('git', ['rev-parse', 'HEAD:product.mjs'], { encoding: 'utf8' }).trim()
  const seen = process.env.HOME + '/seen-' + sha
  const again = existsSync(seen)
  writeFileSync(seen, '')
  assert.equal(await stop(), 'given back')
  assert.equal(again, false)
})
`
    const r = await land(t, MAIN_RED + flaky, `export const stop = async () => 'lost'\n`)
    assert.deepEqual(r.got, REFUSED, r.log)
    assert.match(r.log, / is better on \["now and then"\]/)
  })
})

test('a suite that has its result on the tip already is not given to the Mac, and the others are', async t => {
  const r = macRig(t, { [SUITE]: FAILS, [OTHER]: FAILS })
  const settledOn = (suites: readonly string[]) => {
    const dir = mkdtempSync(r.at('records-'))
    mkdirSync(join(dir, 'records'))
    writeFileSync(join(dir, 'settled-suites'), suites.map(s => `${s}\n`).join(''))
    return { KOVO_DOCKER_SUITE_RECORDS: dir }
  }
  const one = await r.lane('landing', 'exit 0', settledOn([SUITE])).end
  assert.deepEqual([one.status, one.linuxSuites, one.group.length], [0, [OTHER], 1], one.stderr)
  assert.match(one.group[0]!, / failed_to_linux=1 /)
  const none = await r.lane('landing', 'exit 0', settledOn([SUITE, OTHER])).end
  assert.deepEqual([none.status, none.linuxSuites, none.group], [0, [], []], none.stderr)
})
