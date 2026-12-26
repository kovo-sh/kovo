/**
 * The kernel review loop refreshes the TP-invariance baseline before the approval preflight
 * (`scripts/kernel-review-loop.mjs` `refreshTpBaseline`): a branch that adds a `side: "tp"` parity corpus case is
 * preflighted at a host commit holding only `scripts/tp-invariance-baseline.json`.
 *
 * The real `scripts/kernel-review-loop.mjs` process over a real git worktree; the reviewer session (an LLM) and the pool
 * scheduler are the usual stand-ins, and the worktree's own fuzzer / gate scripts are small stubs that log their call.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { type TestContext, test } from 'node:test'

const ROOT = resolve(import.meta.dirname, '..')
const LOOP = join(ROOT, 'scripts', 'kernel-review-loop.mjs')
const FAKE_POOL = join(ROOT, 'tests', 'helpers', 'fake-pool-scheduler.mts')
const BYPASS = 'k1-tp-baseline-refresh-fp'
const BASELINE = 'scripts/tp-invariance-baseline.json'
const UPDATE = 'tp-baseline --update-baseline'
const logStep = (name: string) =>
  `import { appendFileSync } from 'node:fs'\n` +
  `appendFileSync(process.env.STEP_LOG, ['${name}', ...process.argv.slice(2)].join(' ') + '\\n')\n`
/** Exit $TP_RC; a green run records `$TP_WRITES`. */
const FUZZER = `${logStep('tp-baseline')}
import { writeFileSync } from 'node:fs'
const rc = Number(process.env.TP_RC)
if (rc === 0) writeFileSync('${BASELINE}', process.env.TP_WRITES)
else console.error('kernel-tp-invariance-fuzzer: baseline not written: stub refusal')
process.exit(rc)
`
/** The reviewer stand-in: pins the FP case (and edits the baseline when $REVIEWER_EDITS), then writes APPROVED. */
const DISPATCH = `
import { execFileSync } from 'node:child_process'
import { mkdirSync, writeFileSync } from 'node:fs'
const wt = process.argv[process.argv.indexOf('--worktree') + 1]
const put = (rel, doc) => writeFileSync(wt + '/' + rel, JSON.stringify(doc))
mkdirSync(wt + '/tests/parity/pin-signatures', { recursive: true })
put('tests/parity/corpus/${BYPASS}.json', { id: '${BYPASS}', side: 'fp', expected: { confirmed: false } })
put('tests/parity/pin-signatures/${BYPASS}.json', { id: '${BYPASS}', signature: 'sig' })
if (process.env.REVIEWER_EDITS) put('${BASELINE}', 'reviewer edit')
execFileSync('git', ['-C', wt, 'add', '-A'])
const msg = 'test(parity): pin ${BYPASS}\\n\\nReviewed-by: claude-opus-5-6 ${BYPASS}\\n'
execFileSync('git', ['-C', wt, 'commit', '-q', '-m', msg])
writeFileSync(process.env.KOVO_REDBLUE_VERDICT_FILE, JSON.stringify({ verdict: 'APPROVED', findings: [] }))
`

interface Scenario {
  /** The side of the corpus case the author's commit adds. */
  readonly side: 'tp' | 'fp'
  readonly fuzzerExit?: number
  readonly writes?: string
  /** A non-parity file the reviewer commits (an independence breach). */
  readonly foreign?: boolean
}

function review(t: TestContext, s: Scenario) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-tp-baseline-loop-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: dir,
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@example.invalid',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@example.invalid',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_CYBER_ENV_FILE: join(dir, 'absent-cyber.env'),
    KOVO_REDBLUE_DISPATCH_BIN: join(dir, 'dispatch.mjs'),
    KOVO_R305_POOL_SCHEDULER_BIN: FAKE_POOL,
    KOVO_FAKE_POOL_LOG: join(dir, 'pool.jsonl'),
    STEP_LOG: join(dir, 'steps.log'),
    REVIEWER_EDITS: s.foreign ? '1' : '',
    TP_RC: String(s.fuzzerExit ?? 0),
    TP_WRITES: s.writes ?? 'refreshed\n',
  }
  const wt = join(dir, 'wt')
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: wt, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (files: Record<string, string>, msg: string) => {
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(join(wt, rel, '..'), { recursive: true })
      writeFileSync(join(wt, rel), text)
    }
    git('add', '-A')
    git('commit', '-q', '-m', msg)
    return git('rev-parse', 'HEAD')
  }
  mkdirSync(wt)
  git('init', '-q', '-b', 'main')
  const base = commit(
    {
      'scripts/check-kernel-review.ts': logStep('review-gate'),
      'scripts/worker-gate.sh': 'exit 0\n',
      'scripts/kernel-tp-invariance-fuzzer.mts': FUZZER,
      [BASELINE]: 'recorded\n',
      'tests/kernel-property-fn-fp-fuzzer.test.ts': '',
      'tests/parity/corpus/old-tp.json': JSON.stringify({ id: 'old-tp', side: 'tp' }),
    },
    'base',
  )
  git('checkout', '-q', '-b', 'agents/k')
  const authored = commit(
    { 'tests/parity/corpus/new-case.json': JSON.stringify({ id: 'new-case', side: s.side }) },
    'kernel change',
  )

  writeFileSync(join(dir, 'dispatch.mjs'), DISPATCH)
  const argv = ['--worktree', wt, '--base', base, '--bypass-id', BYPASS, '--max-rounds', '1']
  argv.push('--max-fuzz-fixes', '0', '--fuzz-attested', authored, '--log-dir', join(dir, 'logs'))
  const run = spawnSync(process.execPath, [LOOP, ...argv], { cwd: wt, encoding: 'utf8', env })
  const lines = (file: string) =>
    existsSync(file) ? readFileSync(file, 'utf8').split('\n').filter(Boolean) : []
  const preflight = lines(join(dir, 'pool.jsonl'))
    .map(l => JSON.parse(l) as string[])
    .find(a => a[0] === 'remote-exec')
  return {
    status: / DONE status=(\S+)/.exec(run.stdout)?.[1],
    exitCode: run.status,
    out: run.stdout + run.stderr,
    /** The worktree scripts the loop ran, in order. */
    steps: lines(join(dir, 'steps.log')),
    /** The reviewer's commit: the first one after the author's. */
    reviewed: git('rev-list', '--reverse', `${authored}..HEAD`).split('\n')[0],
    preflightHead: preflight ? preflight[preflight.indexOf('--base-ref') + 1] : null,
    git,
    baseline: readFileSync(join(wt, BASELINE), 'utf8'),
  }
}

test('a new TP corpus case: the baseline is refreshed after the review gate and preflighted at its commit', t => {
  const r = review(t, { side: 'tp' })
  assert.equal(r.status, 'approved', r.out)
  assert.equal(r.steps.length, 2)
  assert.match(r.steps[0]!, /^review-gate --base /)
  assert.equal(r.steps[1], UPDATE)
  assert.equal(r.preflightHead, r.git('rev-parse', 'HEAD'))
  assert.equal(r.git('rev-parse', 'HEAD^'), r.reviewed)
  assert.equal(r.git('diff', '--name-only', 'HEAD^', 'HEAD'), BASELINE)
  assert.equal(r.baseline, 'refreshed\n')
  assert.equal(r.git('status', '--porcelain'), '')
})

test('a no-op refresh makes no commit', t => {
  const r = review(t, { side: 'tp', writes: 'recorded\n' })
  assert.equal(r.status, 'approved', r.out)
  assert.ok(r.steps.includes(UPDATE))
  assert.equal(r.preflightHead, r.reviewed)
  assert.equal(r.git('rev-parse', 'HEAD'), r.reviewed)
})

test('a refused refresh fails the approval closed: no preflight, no commit, a clean tree', t => {
  for (const [fuzzerExit, status] of [
    [1, 'exhausted'],
    [2, 'inconclusive'],
  ] as const) {
    const r = review(t, { side: 'tp', fuzzerExit })
    assert.equal(r.status, status, r.out)
    assert.notEqual(r.exitCode, 0)
    assert.match(r.out, /kernel-tp-invariance-fuzzer\.mts --update-baseline/)
    assert.ok(r.steps.includes(UPDATE))
    assert.equal(r.preflightHead, null)
    assert.equal(r.git('rev-parse', 'HEAD'), r.reviewed)
    assert.equal(r.git('status', '--porcelain'), '')
  }
})

test('without a new TP corpus case the fuzzer never runs', t => {
  const r = review(t, { side: 'fp' })
  assert.equal(r.status, 'approved', r.out)
  assert.ok(!r.steps.includes(UPDATE), r.steps.join('\n'))
  assert.equal(r.preflightHead, r.reviewed)
})

test('a reviewer that edits the baseline itself is still an independence breach, and the host adds no commit', t => {
  const r = review(t, { side: 'tp', foreign: true })
  assert.notEqual(r.exitCode, 0)
  assert.match(r.out, /independence breach/)
  assert.ok(!r.steps.includes(UPDATE), r.steps.join('\n'))
  assert.equal(r.git('rev-parse', 'HEAD'), r.reviewed)
})
