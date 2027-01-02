/**
 * What `scripts/prove-review.mts` reports, over its ports: a given answer of the review job in a real repository. The
 * proof tests really run, each commit in a checkout of its own; only the way to a pool machine is a stand-in.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { redact } from '../scripts/lib/log-redact.mts'
import { poolTests, type RunTests } from '../scripts/lib/post-merge-review-absence-proof-run.mts'
import { proofPrefix, reviewBrief } from '../scripts/lib/prove-review-brief.mts'
import type { RunReview } from '../scripts/lib/prove-review-job.mts'
import { proveReview } from '../scripts/lib/prove-review.mts'
import { answerText, oldGap, PROOF, regression, scenario } from './helpers/prove-review-rig.ts'

const FAKE_SCHEDULER = resolve(import.meta.dirname, 'helpers/fake-pool-scheduler.mts')
type Rig = ReturnType<typeof scenario>

interface Given {
  /** The findings for the proof file `proof`. */
  readonly findings?: (proof: string) => readonly unknown[]
  readonly answer?: (stream: string) => string
  readonly proof?: string
  /** Files the job commits beside its proof. */
  readonly other?: Readonly<Record<string, string>>
  readonly commits?: boolean
  readonly runTests?: RunTests
  readonly review?: RunReview
  readonly base?: string
  readonly head?: string
}

function rig(t: TestContext, f: Rig = scenario(t)) {
  const proofsDir = join(f.dir, 'proofs')
  const runTests = poolTests(
    f.repo,
    'prove-review',
    f.env,
    () => {},
    (args, { cwd }) => {
      const argv = [FAKE_SCHEDULER, ...args]
      const r = spawnSync(process.execPath, argv, { cwd, env: f.env, encoding: 'utf8' })
      return { status: r.status, stdout: r.stdout, stderr: r.stderr }
    },
  )
  const run = async (given: Given = {}) => {
    const asked: Parameters<RunReview>[0][] = []
    const review: RunReview = async range => {
      asked.push(range)
      const proof = `${proofPrefix(range.stream)}size.test.mjs`
      const findings = given.findings?.(proof) ?? [regression(proof)]
      const answer = given.answer?.(range.stream) ?? answerText(range.stream, findings)
      if (given.commits === false) return { answer, branch: { kind: 'none' } }
      const files = { [proof]: given.proof ?? PROOF, ...given.other }
      f.git('checkout', '-q', '-b', 'job')
      const tip = f.commit(files)
      f.git('checkout', '-q', 'main')
      f.git('branch', '-q', '-D', 'job')
      return { answer, branch: { kind: 'commits', tip, touched: Object.keys(files) } }
    }
    const question = {
      ...{ root: f.repo, base: given.base ?? 'main', head: given.head ?? 'change' },
      ...{ proofsDir, defaultProofs: join(f.dir, 'unused') },
    }
    const ports = { runTests: given.runTests ?? runTests, env: f.env, now: Date.now }
    const result = await proveReview(question, { ...ports, review: given.review ?? review })
    return { result, asked }
  }
  return { ...f, run, proofsDir }
}

const never: RunTests = () => assert.fail('no test may run')

test('a regression of a head that is not on main is proven, and its test is handed over', async t => {
  const f = rig(t)
  const refs = f.git('for-each-ref')
  const { result, asked } = await f.run()
  assert.equal(result.kind, 'proven', JSON.stringify(result))
  assert.deepEqual([asked[0]?.base, asked[0]?.head], [f.base, f.head], 'from where it left main')
  const brief = reviewBrief(asked[0]!)
  assert.ok(brief.includes(`git diff ${f.base} ${f.head}`))
  // Swapped values and a second derivation of a fact are looked for too (FACT-REVIEW a).
  assert.match(
    brief,
    /SWAPPED: a value from the wrong step, run, account or lab copy that the types accept/,
  )
  assert.equal(redact(brief), brief, 'the writer of briefs leaves its commits as they are')
  assert.deepEqual([result.base, result.head, result.dropped], [f.base, f.head, 0])
  const [bug] = result.bugs
  assert.deepEqual([result.bugs.length, bug?.kind, bug?.severity], [1, 'regression', 'P1'])
  assert.equal(readFileSync(bug!.proof, 'utf8'), PROOF)
  assert.deepEqual(readdirSync(f.proofsDir).length, 1)
  assert.equal(f.git('for-each-ref'), refs)
  assert.equal(f.git('status', '--porcelain'), '')
})

test('claims the tests do not show are dropped and counted, each with its reason', async t => {
  const f = rig(t)
  const claims: readonly [(proof: string) => unknown, string, RegExp][] = [
    [p => regression(p, { testName: 'size > a number is read' }), 'not_shown', /passed at head/],
    [
      p => regression(p, { testName: 'a negative number is read' }),
      'not_shown',
      /failed at base, failed at head/,
    ],
    [p => oldGap(p, { testName: 'an empty text is 0' }), 'not_shown', /passed at base/],
    [p => oldGap(p, { lostFinding: null }), 'no_lost_finding', /loses no finding/],
    [p => oldGap(p, { file: 'src/server/kernel/rule.ts' }), 'kernel_old_gap', /only a regression/],
    [p => oldGap(p, { file: 'src/listed.ts' }), 'kernel_old_gap', /only a regression/],
  ]
  const { result } = await f.run({ findings: p => claims.map(([claim]) => claim(p)) })
  assert.equal(result.kind, 'clean', JSON.stringify(result))
  assert.deepEqual([result.reviewed, result.dropped], [true, claims.length])
  for (const [i, [, reason, detail]] of claims.entries()) {
    assert.equal(result.droppedClaims[i]?.reason, reason)
    assert.match(result.droppedClaims[i].detail, detail)
  }
  assert.equal(existsSync(f.proofsDir), false)

  const kept = await f.run({
    findings: p => [
      oldGap(p),
      regression(p, { file: 'src/server/kernel/rule.ts' }),
      regression(p, { testName: 'size > a number is read' }),
    ],
  })
  assert.equal(kept.result.kind, 'proven')
  assert.deepEqual(
    kept.result.bugs.map(b => b.kind),
    ['old_gap', 'regression'],
  )
  assert.equal(kept.result.dropped, 1)
})

test('a claim whose test never ran is dropped, and alone it is no verdict', async t => {
  const f = rig(t)
  const gone = (p: string) => regression(p, { testName: 'size > no such test' })
  const alone = await f.run({ findings: p => [gone(p)] })
  assert.equal(alone.result.kind, 'error', JSON.stringify(alone.result))
  assert.deepEqual([alone.result.fault, alone.result.dropped], ['no_verdict', 1])
  assert.match(alone.result.message, /"size > no such test" names no test/)
  const beside = await f.run({ findings: p => [gone(p), regression(p)] })
  assert.equal(beside.result.kind, 'proven')
  assert.deepEqual([beside.result.bugs.length, beside.result.dropped], [1, 1])

  const cases: readonly [Given, RegExp][] = [
    [{ commits: false }, /committed no tests\/prove-review-/],
    [{ findings: p => [regression(p.replace('size', 'other'))] }, /committed no .*other/],
    [{ proof: "import '../src/none.mjs'\n" }, /did not load/],
    [{ proof: PROOF.replaceAll("test('an", "test.skip('an") }, /not run at base, not run at head/],
  ]
  for (const [given, why] of cases) {
    const { result } = await f.run(given)
    assert.equal(result.kind, 'error', String(why))
    assert.match(result.message, why)
  }
})

test('a claim with a result at only one commit is no verdict, and the message names the other', async t => {
  const f = rig(t)
  f.git('checkout', '-q', 'change')
  f.commit({ 'src/only-head.mjs': 'export {}\n' })
  f.git('checkout', '-q', 'main')
  const empty = "test('an empty text is 0', () =>"
  const negative = "test('a negative number is read', () =>"
  assert.ok(PROOF.includes(empty) && PROOF.includes(negative))
  const atBase = "size('') === 0"
  const atHead = "size('') !== 0"
  /** The test that starts with `start`, stopped by its runner where `where` holds. */
  const cancelled = (start: string, where: string) =>
    `import { setTimeout as sleep } from 'node:timers/promises'\n${PROOF}`.replace(
      start,
      `${start.slice(0, -'() =>'.length)}{ timeout: 100 }, async t =>
    ${where} ? sleep(30_000, null, { signal: t.signal }) :`,
    )
  const skippedAtBase = PROOF.replace(
    empty,
    `test('an empty text is 0', { skip: ${atBase} }, () =>`,
  )
  const gap = (p: string) => [oldGap(p)]
  const cases: readonly [Given, RegExp][] = [
    [
      { proof: `import '../src/only-head.mjs'\n${PROOF}` },
      /not run at base, failed at head \(did not load at base\).*must load at both commits/,
    ],
    [{ proof: cancelled(empty, atBase) }, /not run at base, failed at head \(cancelled at base\)$/],
    [{ proof: cancelled(empty, atHead) }, /passed at base, not run at head \(cancelled at head\)$/],
    [{ proof: skippedAtBase }, /not run at base, failed at head \(skipped at base\)$/],
    [
      { proof: cancelled(negative, atBase), findings: gap },
      /not run at base, failed at head \(cancelled at base\)$/,
    ],
    [
      { proof: cancelled(negative, atHead), findings: gap },
      /failed at base, not run at head \(cancelled at head\)$/,
    ],
  ]
  for (const [given, why] of cases) {
    const { result } = await f.run(given)
    assert.equal(result.kind, 'error', `${why}: ${JSON.stringify(result)}`)
    assert.deepEqual([result.fault, result.dropped], ['no_verdict', 1])
    assert.match(result.message, why)
  }

  const beside = await f.run({
    proof: cancelled(negative, atBase),
    findings: p => [oldGap(p), regression(p)],
  })
  assert.equal(beside.result.kind, 'proven', JSON.stringify(beside.result))
  assert.deepEqual([beside.result.bugs.length, beside.result.dropped], [1, 1])
  assert.equal(beside.result.droppedClaims[0]?.reason, 'never_ran')
})

test('an answer that cannot be read is an error, never an empty list', async t => {
  const f = rig(t)
  const good = (s: string) => answerText(s, [])
  const proof = 'tests/x.test.mjs'
  const answers: readonly [(stream: string) => string, RegExp][] = [
    [() => 'I found nothing.', /0 json blocks/],
    [s => good(s) + good(s), /2 json blocks/],
    [s => good(s).replace('[]', '['), /no JSON/],
    [s => good(s).replace('"findings": []', '"findings": null'), /findings is no list/],
    [
      s => good(s).replace('"findings": []', '"found": []'),
      /findings is missing, found is not asked for/,
    ],
    [() => good('prove-review-other'), /is for "prove-review-other"/],
    [s => answerText(s, [regression(proof, { severity: 'high' as 'P0' })]), /severity is "high"/],
    [s => answerText(s, [{ ...regression(proof), kind: 'bug' }]), /kind is "bug"/],
    [s => answerText(s, [regression(proof, { line: 0 })]), /line is no line number/],
    [s => answerText(s, [regression(proof, { input: ' ' })]), /input is no text/],
    [s => answerText(s, [oldGap(proof, { lostFinding: undefined })]), /lostFinding is missing/],
  ]
  for (const [answer, why] of answers) {
    const { result } = await f.run({ answer, runTests: never })
    assert.equal(result.kind, 'error', String(why))
    assert.equal(result.fault, 'unreadable_answer')
    assert.match(result.message, why)
  }
  const { result } = await f.run({ answer: good, commits: false, runTests: never })
  assert.deepEqual([result.kind, result.dropped], ['clean', 0])
})

test('a worker that fails is no verdict, in the review and in the tests', async t => {
  const f = rig(t)
  const review = await f.run({ review: () => Promise.reject(new Error('node lost')) })
  const tests = await f.run({
    runTests: () => {
      throw new Error('no pool machine')
    },
  })
  for (const [{ result }, why] of [
    [review, /node lost/],
    [tests, /no pool machine/],
  ] as const) {
    assert.equal(result.kind, 'error')
    assert.equal(result.fault, 'no_verdict')
    assert.match(result.message, why)
  }
})

test('a review that touched anything but its own new tests is refused', async t => {
  const f = rig(t)
  for (const path of ['src/size.mjs', 'tests/other.test.mjs', 'package.json']) {
    const { result } = await f.run({ other: { [path]: '// x\n' }, runTests: never })
    assert.equal(result.kind, 'error', path)
    assert.equal(result.fault, 'refused_proof')
    assert.ok(result.message.includes(path))
  }
})

test('no job for a range without production code; a range that is none is an error', async t => {
  const f = rig(t)
  f.git('checkout', '-q', '-b', 'docs', 'change')
  f.commit({ 'docs/a.md': 'a\n', 'tests/a.test.mjs': '' })
  f.git('checkout', '-q', 'main')
  const review: RunReview = () => assert.fail('no job may run')
  const docs = await f.run({ base: 'change', head: 'docs', review })
  assert.equal(docs.result.kind, 'clean')
  assert.deepEqual([docs.result.reviewed, docs.result.dropped], [false, 0])
  f.git('checkout', '-q', '-b', 'workflow', 'docs')
  f.commit({ '.github/workflows/release.yml': 'name: release\n' })
  f.git('checkout', '-q', 'main')
  const asked: RunReview = () => Promise.reject(new Error('the job was asked'))
  const workflow = await f.run({ base: 'docs', head: 'workflow', review: asked })
  assert.equal(workflow.result.kind, 'error')
  assert.equal(workflow.result.message, 'the job was asked')
  f.git('merge', '-q', '--no-edit', 'change')
  for (const [base, head, why] of [
    ['main', 'change', /main already holds change/],
    ['none', 'change', /none is no commit/],
  ] as const) {
    const { result } = await f.run({ base, head, review })
    assert.equal(result.kind, 'error')
    assert.equal(result.fault, 'bad_range')
    assert.match(result.message, why)
  }
})
