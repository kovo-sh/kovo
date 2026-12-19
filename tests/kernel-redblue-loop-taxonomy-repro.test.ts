/**
 * R305-FLOOD-HOLISTIC-FIX pins for `scripts/kernel-redblue-loop.mjs`:
 *   - typed verdict taxonomy (lib/redblue-verdict.mts): classification -> severity, fail-closed default, derived verdict;
 *   - identifier-safe `sanitizeText` (900 chars, code refs kept, probes / URLs / credentials redacted);
 *   - host-executed base-vs-HEAD repro gate (lib/redblue-repro-gate.mts) on a real git repo with real sandboxed node
 *     children: verified P0, pre-existing P1, unverified P1 (missing / refuted / crash / sandbox-denied write);
 *   - one in-round reviewer retry for an APPROVED that fails ONLY the format gates;
 *   - the real CLI end to end with a mock dispatch-worker (KOVO_REDBLUE_DISPATCH_BIN).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { runProcess } from '../scripts/lib/redblue-dispatch-process.mts'
import { gateRepros, type GateRunner } from '../scripts/lib/redblue-repro-gate.mts'
import {
  formatFinding,
  gatedVerdictDoc,
  parseVerdict,
  sanitizeText,
} from '../scripts/lib/redblue-verdict.mts'

const SCRIPT = join(
  resolve(dirname(fileURLToPath(import.meta.url)), '..'),
  'scripts',
  'kernel-redblue-loop.mjs',
)
const BYPASS = 'k9-redblue-taxonomy-fp'
const FAKE_BIN = '/fake/bin/dispatch-worker.mjs'
type LoopResult = { exitCode: number; status: string; rounds?: number }
const loopMod = (await import(pathToFileURL(SCRIPT).href)) as {
  runRedBlueLoop(o: Record<string, unknown>, deps: Record<string, unknown>): Promise<LoopResult>
}
class Sink {
  text = ''
  write(s: string) {
    this.text += s
    return true
  }
}

const GIT_ENV: NodeJS.ProcessEnv = {
  ...process.env,
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@example.invalid',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@example.invalid',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
  NODE_TEST_CONTEXT: undefined,
}
for (const k of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE']) delete GIT_ENV[k]

/** A real two-commit repo: `src/k.mjs` says which tree it is; `src/new-oracle.mjs` exists only at HEAD. */
function fixtureRepo(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-redblue-repro-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const wt = join(root, 'wt')
  mkdirSync(join(wt, 'src'), { recursive: true })
  mkdirSync(join(wt, 'tests'), { recursive: true })
  const g = (...a: string[]) => {
    const r = spawnSync('git', a, { cwd: wt, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${a.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  writeFileSync(join(wt, 'src/k.mjs'), "export const tree = 'base'\n")
  writeFileSync(
    join(wt, 'tests/fuzz.test.ts'),
    "import test from 'node:test'\ntest('fuzz', () => {})\n",
  )
  g('init', '-q', '-b', 'main')
  g('add', '-A')
  g('commit', '-q', '--no-verify', '-m', 'base')
  const base = g('rev-parse', 'HEAD')
  writeFileSync(join(wt, 'src/k.mjs'), "export const tree = 'head'\n")
  writeFileSync(join(wt, 'src/new-oracle.mjs'), 'export const admits = true\n')
  g('add', '-A')
  g('commit', '-q', '--no-verify', '-m', 'head')
  const logDir = join(root, 'logs')
  mkdirSync(logDir)
  return { root, wt, base, logDir, g }
}

const repro = (expr: string) =>
  [
    "import { join } from 'node:path'",
    "import { pathToFileURL } from 'node:url'",
    "const { tree } = await import(pathToFileURL(join(process.argv[2], 'src/k.mjs')).href)",
    `console.log(JSON.stringify({ confirmed: ${expr} }))`,
  ].join('\n')
const REGRESSION = repro("tree === 'head'")
const PRE_EXISTING = repro('true')
const REFUTED = repro('false')
const CRASH = "throw new Error('boom')"
const WRITES =
  "import { writeFileSync } from 'node:fs'\nwriteFileSync(process.argv[2] + '/pwned', 'x')\nconsole.log('{\"confirmed\":true}')"
const finding = (classification: string | undefined, file: string, reproScript?: string) => ({
  file,
  line: 7,
  invariant: 'a clean twin never confirms',
  probeClass: 'clean_twin',
  summary: 'benign twin confirms at `probeAnswersWrite`',
  ...(classification ? { classification } : {}),
  ...(reproScript ? { reproScript } : {}),
})
const realRun: GateRunner = (command, args, opts) => runProcess(command, [...args], opts)

test('taxonomy: severity follows classification, missing/invalid fails closed to P0, the verdict is derived', () => {
  const v = parseVerdict({
    verdictFileText: JSON.stringify({
      verdict: 'REJECTED',
      findings: [
        finding(undefined, 'src/a.ts'),
        { ...finding('non-blocking', 'src/b.ts'), severity: 'P1' },
        { ...finding('pre_existing_monotone', 'src/c.ts'), severity: 'P0' },
        finding('hardening_advisory', 'src/d.ts'),
        finding('new_oracle_fp', 'src/e.ts'),
      ],
    }),
  })!
  assert.deepEqual(
    v.findings.map(f => [f.file, f.classification, f.severity, f.provenance.kind]),
    [
      ['src/a.ts', 'blocking_fp_regression', 'P0', 'legacy_unclassified'],
      ['src/b.ts', 'blocking_fp_regression', 'P0', 'legacy_unclassified'],
      ['src/e.ts', 'new_oracle_fp', 'P0', 'reviewer_typed'],
    ],
  )
  assert.deepEqual(
    v.advisories.map(f => [f.file, f.classification, f.severity]),
    [
      ['src/c.ts', 'pre_existing_monotone', 'P1'],
      ['src/d.ts', 'hardening_advisory', 'P1'],
    ],
  )
  assert.equal(v.verdict, 'REJECTED')
  const doc = (verdict: string, findings: unknown[]) =>
    parseVerdict({ verdictFileText: JSON.stringify({ verdict, findings }) })!
  const advisory = doc('REJECTED', [
    finding('pre_existing_monotone', 'src/c.ts'),
    finding('hardening_advisory', 'src/d.ts'),
  ])
  assert.equal(advisory.verdict, 'ADVISORY', 'P1-only rejection never blocks')
  assert.deepEqual([advisory.findings.length, advisory.advisories.length], [0, 2])
  const approvedWithNotes = doc('APPROVED', [finding('hardening_advisory', 'src/d.ts')])
  assert.deepEqual(
    [approvedWithNotes.verdict, approvedWithNotes.advisories.length],
    ['APPROVED', 1],
  )
  assert.equal(
    doc('APPROVED', [finding('blocking_fp_regression', 'src/a.ts')]).verdict,
    'REJECTED',
    'a P0 claim beats approval',
  )
  assert.equal(doc('REJECTED', []).verdict, 'REJECTED', 'finding-less rejection stays fail closed')
  // The host-gated rewrite re-parses to the same verdict (the async lane reads the rewritten file).
  for (const x of [v, advisory, approvedWithNotes]) {
    const again = parseVerdict({ verdictFileText: JSON.stringify(gatedVerdictDoc(x)) })!
    assert.deepEqual(
      [again.verdict, again.findings.length, again.advisories.length],
      [x.verdict, x.findings.length, x.advisories.length],
    )
  }
})

test('sanitizeText keeps code identifiers up to 900 chars; still redacts probes, URLs and credentials', () => {
  const s = sanitizeText(
    '`probeAnswersWrite` reads `input.transcript` when `!exchangeMentions` at `anti-abuse-envelope.ts:351`; ' +
      '\'resolved\' vs "sent" and `a.status === 200` hold',
  )
  for (const keep of [
    'probeAnswersWrite',
    'input.transcript',
    '!exchangeMentions',
    'anti-abuse-envelope.ts:351',
    'resolved',
    'sent',
    'a.status === 200',
  ])
    assert.ok(s.includes(keep), `${keep} in ${s}`)
  assert.ok(!s.includes('[redacted-probe]'), s)
  const r = sanitizeText(
    'see https://evil.example/x and `https://evil.example/y` token ' +
      ['sk', 'live', '51HxQ2abcdEFGH1234567890'].join('_') +
      ' ' +
      '"<script>alert(1)</script>" \'1 OR 1=1\' "the quick brown fox jumps" `quoted probe`',
  )
  for (const leak of [
    'evil.example',
    'sk_live',
    '51HxQ2',
    'script',
    'OR 1=1',
    'quick brown',
    'quoted probe',
  ])
    assert.ok(!r.includes(leak), `${leak}: ${r}`)
  assert.match(r, /^see \[redacted-probe\] and \[redacted-probe\] token \[redacted-probe\]$/)
  const long = sanitizeText('`probeAnswersWrite` '.repeat(80))
  assert.equal(long.length, 900)
  assert.ok(long.startsWith('probeAnswersWrite probeAnswersWrite'))
  assert.equal(sanitizeText(s), s, 'sanitizing twice is stable')
})

test('real-process repro gate: verified P0, pre-existing P1, unverified P1 (missing/refuted/crash/sandbox), legacy untouched', async t => {
  const r = fixtureRepo(t)
  const parsed = parseVerdict({
    verdictFileText: JSON.stringify({
      verdict: 'REJECTED',
      findings: [
        finding('blocking_fp_regression', 'src/k.mjs', REGRESSION),
        finding('blocking_fp_regression', 'src/k.mjs', PRE_EXISTING),
        finding('blocking_fp_regression', 'src/k.mjs', REFUTED),
        finding('blocking_fp_regression', 'src/k.mjs', CRASH),
        finding('blocking_fp_regression', 'src/k.mjs'),
        finding('blocking_fp_regression', 'src/new-oracle.mjs', PRE_EXISTING),
        finding('new_oracle_fp', 'src/k.mjs', WRITES),
        finding(undefined, 'src/k.mjs'),
      ],
    }),
  })!
  const t0 = Date.now()
  const gate = await gateRepros(parsed, {
    run: realRun,
    worktree: r.wt,
    base: r.base,
    logDir: r.logDir,
    round: 1,
    env: GIT_ENV,
    gitTimeoutMs: 30_000,
  })
  checkPerfBudget({
    file: import.meta.filename,
    name: 'repro-gate',
    ms: Date.now() - t0,
    budgetMs: 5_000,
  })
  const all = [...gate.verdict.findings, ...gate.verdict.advisories].sort(
    (a, b) => a.index - b.index,
  )
  assert.deepEqual(
    all.map(f => [f.index, f.classification, f.severity, f.provenance.kind]),
    [
      [1, 'blocking_fp_regression', 'P0', 'repro_verified'],
      [2, 'pre_existing_monotone', 'P1', 'repro_pre_existing'],
      [3, 'hardening_advisory', 'P1', 'repro_unverified'],
      [4, 'hardening_advisory', 'P1', 'repro_unverified'],
      [5, 'hardening_advisory', 'P1', 'repro_unverified'],
      [6, 'new_oracle_fp', 'P0', 'repro_verified'],
      [7, 'hardening_advisory', 'P1', 'repro_unverified'],
      [8, 'blocking_fp_regression', 'P0', 'legacy_unclassified'],
    ],
  )
  const detail = (i: number) => {
    const p = all[i - 1]!.provenance
    return 'detail' in p ? p.detail : ''
  }
  assert.match(detail(1), /^HEAD: confirmed; base [0-9a-f]{40}: refuted$/)
  assert.match(detail(3), /^HEAD: refuted$/)
  assert.match(detail(4), /^HEAD: failed \(exited 1/)
  assert.equal(detail(5), 'no reproScript in the verdict')
  assert.match(detail(6), /src\/new-oracle\.mjs is new in/)
  assert.match(detail(7), /^HEAD: failed \(exited 1/, 'the sandbox denies writes')
  assert.equal(existsSync(join(r.wt, 'pwned')), false)
  const verified = all[0]!.provenance
  assert.ok(
    verified.kind === 'repro_verified' && existsSync(verified.reproPath),
    'the author gets an executable repro',
  )
  assert.match(
    formatFinding(all[0]!, 0),
    /P0 blocking_fp_regression — .*host repro confirms at HEAD, not at base; run: node \S+repro-r1-1\.mjs/,
  )
  assert.equal(gate.verdict.verdict, 'REJECTED')
  assert.equal(
    gate.runs,
    8,
    '6 HEAD runs (one finding has no script) + 2 base runs (new-oracle and unverified skip base)',
  )
  assert.equal(gate.cleanupFailure, null)
  assert.equal(
    existsSync(join(r.logDir, 'base-r1')),
    false,
    'the detached base worktree is removed',
  )
  assert.equal(r.g('worktree', 'list').split('\n').length, 1)
})

test('repro gate: a timed-out repro is unverified; an unavailable base keeps the verified P0 (fail closed)', async () => {
  const parsed = parseVerdict({
    verdictFileText: JSON.stringify({
      verdict: 'REJECTED',
      findings: [
        finding('blocking_fp_regression', 'src/k.mjs', 'slow'),
        finding('blocking_fp_regression', 'src/k.mjs', 'fast'),
      ],
    }),
  })!
  const logDir = mkdtempSync(join(tmpdir(), 'kovo-redblue-repro-fake-'))
  try {
    const run: GateRunner = async (command, args) => {
      if (command === 'git' && args[0] === 'ls-tree') return { code: 0, output: 'src/k.mjs\n' }
      if (command === 'git' && args[0] === 'worktree')
        return { code: 128, output: 'fatal: invalid reference' }
      const src = readFileSync(args.at(-2)!, 'utf8')
      return src === 'slow'
        ? { code: 124, output: '', timedOut: true }
        : { code: 0, output: '{"confirmed":true}\n' }
    }
    const gate = await gateRepros(parsed, {
      run,
      worktree: '/wt',
      base: 'main',
      logDir,
      round: 2,
      env: {},
      gitTimeoutMs: 1_000,
    })
    const [slow] = gate.verdict.advisories
    const [fast] = gate.verdict.findings
    assert.ok(
      slow?.provenance.kind === 'repro_unverified' &&
        /timed out after 5000ms/.test(slow.provenance.detail),
    )
    assert.ok(
      fast?.provenance.kind === 'repro_verified' &&
        /base unavailable \(git worktree add main exited 128/.test(fast.provenance.detail),
    )
    assert.equal(gate.cleanupFailure, null)
  } finally {
    rmSync(logDir, { recursive: true, force: true })
  }
})

/** In-process loop with a scripted runner: `reviews[i]` is what the i-th reviewer session does. */
async function scriptedLoop(
  t: TestContext,
  reviews: Array<{ verdict: unknown; commitFiles?: string[]; pin: boolean }>,
  extra: Record<string, unknown> = {},
  repro: (cwd: string) => boolean = () => false,
) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-redblue-taxonomy-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const worktree = join(root, 'wt')
  mkdirSync(join(worktree, 'tests'), { recursive: true })
  writeFileSync(join(worktree, 'tests', 'kernel-property-fn-fp-fuzzer.test.ts'), '// stub\n')
  const calls: Array<{ kind: string; role?: string; round?: string; prompt?: string }> = []
  let pin = false
  let files: string[] = []
  const queue = [...reviews]
  const run = async (
    command: string,
    args: string[],
    opts: { cwd?: string; env?: Record<string, string> },
  ) => {
    if (command === 'git') {
      if (args[0] === 'rev-parse') return { code: 0, output: 'a'.repeat(40) }
      if (args[0] === 'log')
        return {
          code: 0,
          output: files.length
            ? `test(parity): case\n\nReviewed-by: claude-opus-5-5 ${BYPASS}\n`
            : '',
        }
      if (args[0] === 'diff') return { code: 0, output: files.join('\n') }
      if (args[0] === 'ls-tree') return { code: 0, output: args.at(-1)! }
      return { code: 0, output: '' }
    }
    if (args.includes('--permission')) {
      calls.push({ kind: 'repro' })
      return { code: 0, output: JSON.stringify({ confirmed: repro(opts.cwd!) }) }
    }
    if (args[0] === '--test') {
      calls.push({ kind: 'fuzz' })
      return { code: 0, output: '' }
    }
    if (args[0] === 'scripts/check-kernel-review.ts') return { code: 0, output: '' }
    if (args[0] === FAKE_BIN) {
      const role = opts.env!.KOVO_REDBLUE_ROLE!
      calls.push({
        kind: 'dispatch',
        role,
        round: opts.env!.KOVO_REDBLUE_ROUND,
        prompt: readFileSync(args[args.indexOf('--prompt-file') + 1]!, 'utf8'),
      })
      const step = role === 'reviewer' ? queue.shift() : undefined
      if (step) {
        pin = step.pin
        files = step.commitFiles ?? [
          `tests/parity/corpus/${BYPASS}.json`,
          `tests/parity/pin-signatures/${BYPASS}.json`,
        ]
        writeFileSync(opts.env!.KOVO_REDBLUE_VERDICT_FILE!, JSON.stringify(step.verdict))
      }
      return { code: 0, output: '[dispatch-worker] DONE status=clean exit=0 mode=implement' }
    }
    throw new Error(`unexpected ${command} ${args.join(' ')}`)
  }
  const readFile = (p: string) => {
    if (p.endsWith(`corpus/${BYPASS}.json`))
      return JSON.stringify({ id: BYPASS, side: 'fp', expected: { confirmed: false } })
    if (p.endsWith(`pin-signatures/${BYPASS}.json`)) {
      if (!pin) throw Object.assign(new Error('missing'), { code: 'ENOENT' })
      return JSON.stringify({ id: BYPASS, signature: 'proof/-:gap' })
    }
    return readFileSync(p, 'utf8')
  }
  const logDir = join(root, 'logs')
  const stdout = new Sink()
  const res = await loopMod.runRedBlueLoop(
    { worktree, base: 'main', bypassId: BYPASS, logDir, maxRounds: 1, ...extra },
    {
      run,
      readFile,
      stdout,
      stderr: new Sink(),
      env: { ...process.env, KOVO_REDBLUE_DISPATCH_BIN: FAKE_BIN },
      preflight: async () => ({
        verdict: { kind: 'conclusive', value: 0 },
        node: 'fake-node',
        output: '',
      }),
    },
  )
  const events = readFileSync(join(logDir, 'loop.jsonl'), 'utf8')
    .trim()
    .split('\n')
    .map(l => JSON.parse(l) as Record<string, unknown>)
  return { res, calls, events, logDir, stdout: stdout.text }
}

test('format-only approval failure: ONE in-round reviewer retry fixes the pin and approves (no new round, fuzz or author)', async t => {
  const approve = {
    verdict: 'APPROVED',
    findings: [{ ...finding('hardening_advisory', 'src/x.ts') }],
  }
  const { res, calls, events, logDir } = await scriptedLoop(t, [
    { verdict: approve, pin: false },
    { verdict: approve, pin: true },
  ])
  assert.equal(res.status, 'approved')
  assert.equal(res.rounds, 1)
  const reviewers = calls.filter(c => c.role === 'reviewer')
  assert.deepEqual(
    reviewers.map(c => c.round),
    ['1', '1'],
    'the retry stays inside round 1 even with --max-rounds 1',
  )
  assert.equal(calls.filter(c => c.kind === 'fuzz').length, 1)
  assert.equal(calls.filter(c => c.role === 'author').length, 0)
  for (const s of ["failed ONLY the loop's format gates", `pin-signatures/${BYPASS}.json missing`])
    assert.ok(reviewers[1]!.prompt!.includes(s), s)
  for (const s of [
    'blocking_fp_regression',
    'pre_existing_monotone',
    'reproScript',
    '{"confirmed": true|false}',
  ]) {
    assert.ok(reviewers[0]!.prompt!.includes(s), s)
  }
  assert.equal(events.filter(e => e.kind === 'format_retry').length, 1)
  assert.ok(
    existsSync(join(logDir, 'review-r1-a0.verdict.json')) &&
      existsSync(join(logDir, 'review-r1-retry1.reviewer-verdict.json')),
  )
  assert.equal(
    events.filter(e => e.kind === 'verdict').at(-1)!.advisories,
    1,
    'the approval records its P1 advisory',
  )
})

test('a non-format approval failure (independence breach) gets no retry; a second format failure is exhausted', async t => {
  const approve = { verdict: 'APPROVED', findings: [] }
  const breach = await scriptedLoop(t, [
    { verdict: approve, pin: true, commitFiles: ['src/server/kernel/x.ts'] },
  ])
  assert.equal(breach.res.status, 'exhausted')
  assert.equal(breach.calls.filter(c => c.role === 'reviewer').length, 1)
  const twice = await scriptedLoop(t, [
    { verdict: approve, pin: false },
    { verdict: approve, pin: false },
  ])
  assert.equal(twice.res.status, 'exhausted')
  assert.equal(twice.calls.filter(c => c.role === 'reviewer').length, 2)
  assert.ok(twice.stdout.includes(`pin-signatures/${BYPASS}.json missing`), twice.stdout)
})

test('REJECTED whose P0 the host proves pre-existing is ADVISORY: no author fix; the next reviewer is told to approve', async t => {
  const reject = {
    verdict: 'REJECTED',
    findings: [finding('blocking_fp_regression', 'src/k.mjs', PRE_EXISTING)],
  }
  const approve = { verdict: 'APPROVED', findings: [] }
  const { res, calls, logDir } = await scriptedLoop(
    t,
    [
      { verdict: reject, pin: true },
      { verdict: approve, pin: true },
    ],
    { maxRounds: 2 },
    () => true,
  )
  assert.equal(res.status, 'approved')
  assert.equal(calls.filter(c => c.role === 'author').length, 0)
  assert.equal(calls.filter(c => c.kind === 'repro').length, 2, 'HEAD + base')
  const second = calls.filter(c => c.role === 'reviewer')[1]!.prompt!
  assert.ok(
    second.includes('only P1 advisories') && second.includes('pre_existing_monotone'),
    second,
  )
  const gated = JSON.parse(readFileSync(join(logDir, 'review-r1.verdict.json'), 'utf8')) as {
    verdict: string
    findings: Array<Record<string, unknown>>
  }
  assert.equal(gated.verdict, 'ADVISORY')
  assert.deepEqual(
    [
      gated.findings[0]!.classification,
      gated.findings[0]!.severity,
      gated.findings[0]!.reproVerified,
    ],
    ['pre_existing_monotone', 'P1', true],
  )
  assert.ok(
    readFileSync(join(logDir, 'review-r1.reviewer-verdict.json'), 'utf8').includes('reproScript'),
    'raw verdict kept',
  )
})

test('real CLI: host-verified HEAD-only repro stays P0 (exhausted); a base-confirmed one is ADVISORY with no P0 filed', async t => {
  for (const [script, expectP0] of [
    [REGRESSION, true],
    [PRE_EXISTING, false],
  ] as const) {
    const r = fixtureRepo(t)
    const verdict = JSON.stringify({
      verdict: 'REJECTED',
      findings: [finding('blocking_fp_regression', 'src/k.mjs', script)],
    })
    const bin = join(r.root, 'mock-dispatch.mjs')
    writeFileSync(
      bin,
      [
        "import { writeFileSync } from 'node:fs'",
        `writeFileSync(process.env.KOVO_REDBLUE_VERDICT_FILE, ${JSON.stringify(verdict)})`,
        "console.log('VERDICT: REJECTED')",
        "console.log('[dispatch-worker] DONE status=clean exit=0 mode=implement')",
      ].join('\n'),
    )
    const p = spawnSync(
      process.execPath,
      [
        SCRIPT,
        '--worktree',
        r.wt,
        '--base',
        r.base,
        '--bypass-id',
        BYPASS,
        '--max-rounds',
        '1',
        '--fuzz-test',
        'tests/fuzz.test.ts',
        '--log-dir',
        r.logDir,
      ],
      {
        encoding: 'utf8',
        timeout: 30_000,
        env: { ...GIT_ENV, KOVO_REDBLUE_DISPATCH_BIN: bin, KOVO_STATE_DIR: join(r.root, 'state') },
      },
    )
    assert.equal(p.status, 1, `${p.stdout}\n${p.stderr}`)
    assert.match(p.stdout, /^\[kernel-redblue\] DONE status=exhausted exit=1 rounds=1 /)
    const file = readFileSync(join(r.logDir, 'review-r1.verdict.json'), 'utf8')
    const lane = parseVerdict({ verdictFileText: file })!
    if (expectP0) {
      assert.ok(
        p.stdout.includes('P0 blocking_fp_regression') &&
          p.stdout.includes('host repro confirms at HEAD, not at base'),
        p.stdout,
      )
      assert.deepEqual([lane.verdict, lane.findings.length], ['REJECTED', 1])
      const rec = (
        JSON.parse(file) as { findings: Array<{ reproVerified: boolean; reproPath: string }> }
      ).findings[0]!
      assert.ok(rec.reproVerified && existsSync(rec.reproPath))
    } else {
      assert.ok(
        p.stdout.includes('only P1 advisories') && p.stdout.includes('P1 pre_existing_monotone'),
        p.stdout,
      )
      assert.deepEqual(
        [lane.verdict, lane.findings.length, lane.advisories.length],
        ['ADVISORY', 0, 1],
        'the async lane files no P0',
      )
    }
    assert.deepEqual(
      readdirSync(r.logDir).filter(f => f.startsWith('base-r')),
      [],
      'base worktree removed',
    )
  }
})
