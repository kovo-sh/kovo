/**
 * The kernel review loop's command line (`scripts/lib/kernel-review-loop-options.mts`) and its plan and corpus / pin file
 * checks (`scripts/lib/kernel-review-loop-plan.mts`), plus the real `scripts/kernel-review-loop.mjs` process printing them.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { type TestContext, test } from 'node:test'
import {
  RedBlueUsageError,
  type ReviewLoopOptions,
  TIMEOUT_CEILING_MS,
  USAGE,
  optionsToArgv,
  parseArgs,
  resolveLogDir,
} from '../scripts/lib/kernel-review-loop-options.mts'
import {
  buildPlan,
  checkCorpusCase,
  checkPinSignature,
} from '../scripts/lib/kernel-review-loop-plan.mts'

const LOOP = join(resolve(import.meta.dirname, '..'), 'scripts', 'kernel-review-loop.mjs')
const SHA = 'a'.repeat(40)
const REQUIRED = ['--worktree', '/w', '--base', 'main', '--bypass-id', 'case-1']

function parsed(...extra: string[]): ReviewLoopOptions {
  const opts = parseArgs([...REQUIRED, ...extra])
  assert.ok(!opts.help)
  return opts
}

test('argv: values are validated, and optionsToArgv gives the same options back', () => {
  const opts = parsed(
    '--max-rounds=2',
    '--review-id',
    'k1-guard-r1',
    '--prior-gate-failures',
    '["g"]',
  )
  assert.equal(opts.maxRounds, 2)
  assert.deepEqual(opts.priorGateFailures, ['g'])
  assert.deepEqual(parseArgs(optionsToArgv({ ...opts })), opts)
  assert.equal(parseArgs(['--help']).help, true)
})

test('argv: every bad value is a usage error naming its flag', () => {
  const attested = ['--fuzz-attested', SHA, '--max-rounds', '1']
  const bad: [string[], RegExp][] = [
    [[], /^--worktree is required$/],
    [['--worktree', '/w'], /^--base is required$/],
    [['--worktree', '/w', '--base', 'main'], /^--bypass-id is required$/],
    [['--nope'], /^unknown option --nope$/],
    [['stray'], /^unexpected positional argument "stray"$/],
    [['--base', '--dry-run'], /^--base requires a value$/],
    [[...REQUIRED, '--base=-x'], /^--base must be a git ref/],
    [[...REQUIRED, '--bypass-id', '../x'], /^--bypass-id must match/],
    [[...REQUIRED, '--reviewer-model', 'opus'], /^--reviewer-model must be a concrete/],
    [[...REQUIRED, '--reviewer-model', 'other-model-5'], /^--reviewer-model must be the Opus/],
    [[...REQUIRED, '--reviewer-route', 'other'], /^--reviewer-route must be cyber/],
    [[...REQUIRED, '--review-id', 'TBD'], /^--review-id must be a concrete/],
    [[...REQUIRED, '--max-rounds', '0'], /^--max-rounds must be between 1 and 20/],
    [[...REQUIRED, '--max-rounds', '1.5'], /^--max-rounds must be an integer/],
    [
      [...REQUIRED, '--step-timeout-ms', String(TIMEOUT_CEILING_MS + 1)],
      /^--step-timeout-ms must be between/,
    ],
    [[...REQUIRED, ...attested], /^--fuzz-attested needs/],
    [[...REQUIRED, '--recut-from', 'abc'], /^--recut-from needs/],
    [[...REQUIRED, '--prior-gate-failures', '[1]'], /^--prior-gate-failures must be a JSON array/],
    [[...REQUIRED, '--fuzz-test', 'a/../b'], /^--fuzz-test must be a worktree-relative path/],
  ]
  for (const [argv, message] of bad)
    assert.throws(
      () => parseArgs(argv),
      (err: unknown) => err instanceof RedBlueUsageError && message.test(err.message),
      argv.join(' '),
    )
  assert.equal(parsed(...attested, '--max-fuzz-fixes', '0').fuzzAttested, SHA)
})

test('log dir: the flag, then KOVO_REDBLUE_LOG_DIR, then the state dir', () => {
  const at = { worktree: '/w/a b', now: 0 }
  const leaf = 'a_b-1970-01-01T00-00-00-000Z'
  const both = { KOVO_REDBLUE_LOG_DIR: '/logs', KOVO_STATE_DIR: '/state' }
  assert.equal(resolveLogDir({ ...at, opts: { logDir: '/x' }, env: both }), '/x')
  assert.equal(resolveLogDir({ ...at, opts: {}, env: both }), `/logs/${leaf}`)
  assert.equal(
    resolveLogDir({ ...at, opts: {}, env: { KOVO_STATE_DIR: '/state' } }),
    `/state/redblue-logs/${leaf}`,
  )
})

test('corpus case and pin: only a rejecting fp case and a non-empty signature under the asked id pass', () => {
  const corpus = (doc: unknown) => checkCorpusCase('/w', 'case-1', () => JSON.stringify(doc))
  const fp = { id: 'case-1', side: 'fp', expected: { confirmed: false } }
  assert.deepEqual(corpus(fp), { ok: true, reason: null })
  for (const doc of [
    null,
    { ...fp, side: 'tp' },
    { ...fp, expected: { confirmed: true } },
    { ...fp, id: 'case-2' },
  ])
    assert.equal(corpus(doc).ok, false, JSON.stringify(doc))
  assert.match(checkCorpusCase('/nonexistent', 'case-1').reason ?? '', /not valid JSON \(ENOENT\)/)

  const pin = (text: string) => checkPinSignature('/w', 'case-1', () => text)
  assert.equal(pin('{"id":"case-1","signature":"s"}'), null)
  assert.match(pin('{') ?? '', /parse error\): scaffold it with/)
  for (const text of ['null', '{"id":"case-2","signature":"s"}', '{"id":"case-1","signature":""}'])
    assert.match(pin(text) ?? '', /must carry id case-1/)
})

test('plan: closure gates only with a review id, an attested fuzz run is not run again', () => {
  const at = { worktree: '/w', env: {}, logDir: '/l' }
  const gates = (...extra: string[]) => buildPlan(parsed(...extra), at).approvalGates.join('\n')
  assert.doesNotMatch(gates(), /Closes-post-review/)
  assert.match(gates('--review-id', 'k1-guard-r1'), /Closes-post-review: k1-guard-r1 trailer/)
  assert.match(gates('--recut-from', SHA), new RegExp(`${SHA}\\.\\.HEAD recut onto main`))
  const attested = ['--fuzz-attested', SHA, '--max-rounds', '1', '--max-fuzz-fixes', '0']
  assert.deepEqual(buildPlan(parsed(...attested), at).fuzzGate, { attested: SHA })
})

test('real process: --help, a usage error and --dry-run', (t: TestContext) => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-kr-options-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const wt = join(dir, 'wt')
  mkdirSync(wt)
  const logDir = join(dir, 'logs')
  const run = (...argv: string[]) =>
    spawnSync(process.execPath, [LOOP, ...argv], {
      encoding: 'utf8',
      env: { ...process.env, HOME: dir },
    })
  const help = run('--help')
  assert.deepEqual([help.status, help.stdout], [0, USAGE])
  const bad = run('--nope')
  assert.equal(bad.status, 2)
  assert.equal(bad.stderr, `[kernel-redblue] error: unknown option --nope\n\n${USAGE}`)
  const argv = ['--worktree', wt, '--base', 'main', '--bypass-id', 'case-1', '--log-dir', logDir]
  const dry = run(...argv, '--dry-run')
  assert.equal(dry.status, 0, dry.stderr)
  const plan = JSON.parse(dry.stdout)
  assert.equal(plan.corpusCase, 'tests/parity/corpus/case-1.json')
  assert.deepEqual(plan.exitCodes, { approved: 0, notApproved: 1, usage: 2, handoff: 42 })
  assert.equal(existsSync(logDir), false)
})
