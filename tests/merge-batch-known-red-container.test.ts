/**
 * A container suite that main has broken blocks no landing group (scripts/lib/merge-batch-known-red-container.mts).
 *
 * Recorded 2027-01-02 (batch 85037d6f-1798857893734): five branches failed in their landing check on one suite that was
 * broken on their base, and the group was split three times to find a guilty branch. Real runMergeBatch over a temp git repo,
 * with injected answers of the gate, the landing lanes and the base. The real lanes and suite runner:
 * `merge-batch-known-red-container-lanes.test.ts`, and under the real landing step: `...-landing.test.ts`.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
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
  withKnownRed,
} from '../scripts/lib/merge-batch-known-red-container.mts'
import type {
  LandingCheckRequest,
  LandingCheckResult,
} from '../scripts/lib/merge-batch-landing.mts'
import { runSuiteOnTwoNodes } from '../scripts/lib/merge-docker-suite.mts'
import { conclusive, SUITE_TIMED_OUT_EXIT } from '../scripts/lib/merge-infra-verdict.mts'
import type { RowToolOutcome } from '../scripts/lib/merge-train-manifest-conflict.mts'
import type { GateRequest } from '../scripts/lib/merge-train-speculative.mts'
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
  const branches = c.branches ?? ['b1', 'b2']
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
    return { ok: false, fault: 'lane', reason, logPath, suites: { failed, records, whole: false } }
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
  const c: Case = { records: [red(TWO, TWO)], onBase: answered(TWO), branches: FIVE }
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
    const r = await batch(t, { records: [redRuns(base, run)], onBase })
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

/** One landing check whose lane tells of `records` one after the other; `end` is what it says at its end. */
function checked(
  records: readonly SuiteRecord[],
  end: (failed: LandingCheckResult) => LandingCheckResult,
) {
  const req = { repo: 'r', baseSha: 's', tipSha: 't', refs: [], integration: false, stateDir: '' }
  const seen = { asked: [] as string[], checks: 0, atEnd: 0, stopped: 0 }
  const answers = new Map<string, (a: BaseAnswer) => void>()
  const ask = createAskBase(({ suite }, stop) => {
    seen.asked.push(suite)
    return new Promise((res, rej) => {
      answers.set(suite, res)
      const gone = () => ((seen.stopped += 1), rej(stop.reason as Error))
      stop.addEventListener('abort', gone, { once: true })
    })
  })
  const check = withKnownRed(
    async (_req, settled, heard) => {
      seen.checks += 1
      const left = records.filter(r => !settled.includes(r.suite))
      for (const r of left) {
        heard(r)
        await delay(1)
      }
      seen.atEnd = seen.asked.length
      const suites = { failed: failedOf(left), records: left, whole: true }
      return end({ ok: false, fault: 'lane', reason: 'x', logPath: '', suites })
    },
    ask,
    () => {},
  )
  return { seen, answers, run: () => check({ ...req, stop: null }) }
}
const THREE = [SUITE, OTHER, 'tests/third-docker.test.ts']
const broken = THREE.map((suite): SuiteRecord => ({ ...red(TWO, TWO), suite }))

test('three broken suites: one check, and the base is asked about all three before it ends; the next group asks nothing', async () => {
  const c = checked([...broken, { suite: 'tests/ok.test.ts', end: 'passed' }], r => r)
  const first = c.run()
  while (c.seen.checks === 0 || c.seen.atEnd === 0) await delay(1)
  assert.deepEqual([c.seen.asked, c.seen.atEnd], [THREE, 3], 'no question had its answer yet')
  for (const give of c.answers.values()) give(answered(TWO))
  const known = THREE.map(suite => ({ suite, cases: TWO }))
  const want = { ok: false, fault: 'known_red', known, reason: 'x', logPath: '' }
  assert.deepEqual([await first, c.seen.checks], [want, 1])
  assert.deepEqual([await c.run(), c.seen.asked, c.seen.stopped], [want, THREE, 0])
})

for (const [what, records, end, fault] of [
  [
    'gave no verdict',
    broken,
    (): LandingCheckResult => ({ ok: false, fault: 'infra', reason: 'y', logPath: '' }),
    'infra',
  ],
  ['lost a suite', [...broken, { suite: 'tests/l.test.ts', end: 'no_result' }], undefined, 'lane'],
] satisfies [string, readonly SuiteRecord[], (() => LandingCheckResult) | undefined, string][])
  test(`a check that ${what} waits for no answer, and leaves no question running`, async () => {
    const c = checked(records, end ?? (r => r))
    const got = await c.run()
    assert.equal(!got.ok && got.fault, fault)
    assert.deepEqual([c.seen.checks, c.seen.asked.length, c.seen.stopped], [1, 3, 3])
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
