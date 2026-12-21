/**
 * S2 shift-left clean-twin gate, real processes end to end:
 * - single-pass corpus load: `loadAllCorpusSeeds` is exactly the two historical lanes (`corpusCausalSeeds`,
 *   `corpusLifecycleSeeds`) from one walk;
 * - the seeded `worker_threads` property fuzzer: the real `--fast --worlds 10000` CLI exits 0 (0 FP) with
 *   `property_worlds=10000`, the same `--seed` reproduces the same report on pools of different sizes, bad flags exit
 *   2, a fuzz job that throws exits 2;
 * - base-pinned grader `extraBasePaths`: the base's helper is what the base grader reads, never the candidate's;
 * - `PRE_ENQUEUE_CLEAN_TWIN_FUZZ`: a scratch repo whose base fuzzer exits as told (0 pass, 1 / 2 `static`, 75 / 3
 *   inconclusive), a non-kernel diff runs nothing, and the real base-pinned fuzzer passes this checkout's kernel with
 *   the CLI run's exact summary (the CLI runs first and alone: the file's two 10k runs never contend for the CPU);
 * - the R3-05 `Mutator-family:` closed loop: a kernel P0 fix (a `Fixes-kernel-review:` trailer or a `Fixes-post-merge:`
 *   kernel P0 id) passes with a registered mutator trailer or a mutator diff and fails closed without (or with an
 *   unknown name); a host branch ref is never consulted (pmr-3bee25ff84d1: a pool node holds no such ref);
 * - a property worker that cannot start exits the real CLI 75 (inconclusive), never 2 / `static` (pmr-2070c21535ae).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, test } from 'node:test'
import { basePinnedGraderCmd, runBasePinnedGrader } from '../scripts/lib/base-pinned-grader.mts'
import {
  corpusCausalSeeds,
  corpusLifecycleSeeds,
  loadAllCorpusSeeds,
} from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { runPropertyWorlds } from '../scripts/lib/clean-twin-property-fuzzer.mts'
import { createCleanTwinPool } from '../scripts/lib/clean-twin-worker-pool.mts'
import {
  CLEAN_TWIN_FUZZ_TAG,
  cleanTwinFuzzFailure,
} from '../scripts/lib/pre-enqueue-clean-twin-fuzz.mts'
import { kernelP0Id } from '../scripts/lib/post-merge-p0-id.mts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO = resolve(import.meta.dirname, '..')
const { NODE_TEST_CONTEXT: _parent, ...baseEnv } = process.env
const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-ct-fuzz-gate-')))
after(() => rmSync(root, { recursive: true, force: true }))

const gitEnv = {
  ...baseEnv,
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@example.invalid',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@example.invalid',
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_CONFIG_GLOBAL: '/dev/null',
  KOVO_TMPDIR: root,
}
const git = (cwd: string, args: string[]) => {
  const r = spawnSync('git', ['-C', cwd, ...args], { env: gitEnv, encoding: 'utf8' })
  return { code: r.status ?? 1, stdout: String(r.stdout ?? '').trim(), stderr: String(r.stderr) }
}

/** The run's summary line without its wall-clock field. */
const summaryOf = (stdout: string): string | undefined =>
  /OK fixtures=.* (?=elapsedMs=)/.exec(stdout)?.[0]

/** The real 10k CLI run's summary (the first test), which the base-pinned run of the same kernel must reproduce. */
let cliSummary: string | undefined

// First and alone: no other test of this file runs (or blocks this event loop) while the real CLI runs, so its wall
// clock measures the fuzzer, not this file's own contention.
test('the real --fast --worlds 10000 CLI exits 0 with the preserved summary + property_worlds', async t => {
  const started = performance.now()
  const r = await spawnAsync(
    t,
    process.execPath,
    [join('scripts', 'kernel-clean-twin-fuzzer.mts'), '--fast', '--worlds', '10000'],
    { cwd: REPO, env: baseEnv, signal: t.signal },
  )
  const ms = performance.now() - started
  cliSummary = r.status === 0 ? summaryOf(r.stdout) : undefined
  checkPerfBudget({
    file: import.meta.filename,
    name: 'clean-twin-fuzzer-10k-worlds',
    ms,
    budgetMs: 4500,
  })
  assert.equal(r.status, 0, r.stderr)
  assert.match(
    r.stdout,
    /OK fixtures=\d+ applied=\d+ skipped=\d+ fp=0 .*lifecycle_checked=\d+ property_worlds=10000 elapsedMs=\d+/,
  )
})

test('single-pass corpus load is exactly the causal and lifecycle seed lanes', () => {
  const all = loadAllCorpusSeeds(REPO)
  assert.ok(all.causal.length > 0 && all.lifecycle.length > 0)
  assert.deepEqual(all.causal, corpusCausalSeeds(REPO))
  const ids = (xs: readonly { seed: string; evaluator: { name: string } }[]) =>
    xs.map(x => `${x.seed}@${x.evaluator.name}`)
  assert.deepEqual(ids(all.lifecycle), ids(corpusLifecycleSeeds(REPO)))
})

test('the worker pool replays the same seeded worlds to the same report, 0 FP', async () => {
  const { causal } = loadAllCorpusSeeds(REPO)
  // Two pool sizes partition the worlds differently: a world's verdict never depends on the partition.
  const [two, three] = [createCleanTwinPool(2), createCleanTwinPool(3)]
  after(() => Promise.all([two.close(), three.close()]))
  const a = await runPropertyWorlds(two, causal, { worlds: 240, seed: 42 })
  const b = await runPropertyWorlds(three, causal, { worlds: 240, seed: 42 })
  assert.deepEqual({ ...a, workers: 3 }, b)
  assert.deepEqual([a.workers, b.workers], [2, 3])
  assert.equal(a.applied + a.vacant, 240)
  assert.ok(
    a.depths.every(n => n > 0),
    `every stack depth 1..3 realized: ${a.depths.join(',')}`,
  )
  assert.deepEqual(a.counterexamples, [])
})

test('bad --worlds / --seed values exit 2', () => {
  for (const args of [
    ['--worlds', 'x'],
    ['--worlds', '-1'],
    ['--seed', String(2 ** 32)],
  ]) {
    const r = spawnSync(
      process.execPath,
      [join('scripts', 'kernel-clean-twin-fuzzer.mts'), '--fast', ...args],
      { cwd: REPO, env: baseEnv, encoding: 'utf8' },
    )
    assert.equal(r.status, 2, `${args.join(' ')}: ${r.stderr}`)
    assert.match(r.stderr, /needs an integer/)
  }
})

test('a property worker that cannot start exits the real CLI 75 (inconclusive), never 2', () => {
  const preload = join(root, 'worker-crash.mjs')
  writeFileSync(
    preload,
    "import { isMainThread } from 'node:worker_threads'\n" +
      "if (!isMainThread) throw new Error('injected worker init fault')\n",
  )
  const r = spawnSync(
    process.execPath,
    [
      '--import',
      preload,
      join('scripts', 'kernel-clean-twin-fuzzer.mts'),
      '--fast',
      '--worlds',
      '16',
    ],
    { cwd: REPO, env: baseEnv, encoding: 'utf8' },
  )
  assert.equal(r.status, 75, r.stderr)
  assert.match(r.stderr, /property worlds: injected worker init fault/)
})

/** A scratch repo whose `main` holds a stub base fuzzer reading a base helper and the candidate kernel. */
const STUB_FUZZER = `import { appendFileSync, readFileSync } from 'node:fs'
const read = p => readFileSync(new URL('../' + p, import.meta.url), 'utf8').trim()
appendFileSync(process.env.FUZZ_RUNS, process.argv.slice(2).join(' ') + ' helper=' + read('tests/helpers/seed.txt') +
  ' corpus=' + read('tests/parity/corpus/c.json') + ' kernel=' + read('src/server/kernel/k.txt') + '\\n')
const exit = Number(process.env.FUZZ_EXIT)
if (exit === 1) process.stderr.write('CLEAN_TWIN_FP {"property":{"world":3}}\\n')
process.exit(exit)
`
const repo = join(root, 'repo')
mkdirSync(repo)
const put = (rel: string, body: string) => {
  mkdirSync(dirname(join(repo, rel)), { recursive: true })
  writeFileSync(join(repo, rel), body)
}
const sh = (...args: string[]): string => {
  const r = git(repo, args)
  assert.equal(r.code, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout
}
sh('init', '-q', '-b', 'main')
put('scripts/kernel-clean-twin-fuzzer.mts', STUB_FUZZER)
put('tests/helpers/seed.txt', 'base-helper\n')
put('tests/parity/corpus/c.json', 'base-corpus\n')
put('src/server/kernel/k.txt', 'v1\n')
sh('add', '-A')
sh('commit', '-q', '-m', 'base')
const MAIN = sh('rev-parse', 'HEAD')

/**
 * A detached worktree of the pre-enqueue merge of a branch off `main`: the branch rewrites the fuzzer to exit 0,
 * the helper and the corpus (base-pinned: never read), and changes the kernel plus `extra` paths, in one commit `message`.
 */
function mergedTree(name: string, message: string, extra: readonly string[] = [], ref?: string) {
  sh('checkout', '-q', '-b', `case/${name}`, MAIN)
  put('scripts/kernel-clean-twin-fuzzer.mts', 'process.exit(0)\n')
  put('tests/helpers/seed.txt', 'candidate-helper\n')
  put('tests/parity/corpus/c.json', 'candidate-corpus\n')
  put('src/server/kernel/k.txt', `v2-${name}\n`)
  for (const p of extra) put(p, `${name}\n`)
  sh('add', '-A')
  sh('commit', '-q', '-m', message)
  const tip = sh('rev-parse', 'HEAD')
  if (ref) sh('update-ref', ref, tip)
  const merged = sh(
    'commit-tree',
    `${tip}^{tree}`,
    '-p',
    MAIN,
    '-p',
    tip,
    '-m',
    'pre-enqueue merge',
  )
  sh('checkout', '-q', 'main')
  const wt = join(root, `wt-${name}`)
  sh('worktree', 'add', '-q', '--detach', wt, merged)
  const changedFiles = ['src/server/kernel/k.txt', ...extra]
  return { wt, changedFiles }
}

function gate(t: { wt: string; changedFiles: readonly string[] }, exit: number) {
  const runs = join(root, `runs-${Math.random().toString(36).slice(2)}`)
  writeFileSync(runs, '')
  const lines: string[] = []
  const verdict = cleanTwinFuzzFailure(
    t.wt,
    { main: MAIN, changedFiles: t.changedFiles },
    {
      env: { ...gitEnv, FUZZ_EXIT: String(exit), FUZZ_RUNS: runs },
      git,
      log: l => lines.push(l),
    },
  )
  return { verdict, lines, runs: readFileSync(runs, 'utf8').trim() }
}

test('extraBasePaths materializes the base copy of each extra path; a bad path is refused', () => {
  const t = mergedTree('extra', 'plain kernel change')
  const runs = join(root, 'extra-runs')
  writeFileSync(runs, '')
  const grader = {
    base: MAIN,
    entry: 'scripts/kernel-clean-twin-fuzzer.mts',
    args: ['--fast'],
    subject: ['src'],
    extraBasePaths: ['tests/helpers', 'tests/parity/corpus'],
  }
  const env = { ...gitEnv, FUZZ_EXIT: '0', FUZZ_RUNS: runs }
  const r = runBasePinnedGrader(grader, {
    cwd: t.wt,
    env,
    timeoutMs: 60_000,
    maxBufferBytes: 1 << 20,
  })
  assert.equal(r.status, 0, r.stderr)
  assert.equal(
    readFileSync(runs, 'utf8').trim(),
    '--fast helper=base-helper corpus=base-corpus kernel=v2-extra',
  )
  assert.throws(
    () => basePinnedGraderCmd({ ...grader, extraBasePaths: ['../etc'] }),
    /bad base path/,
  )
})

test('PRE_ENQUEUE_CLEAN_TWIN_FUZZ: exit 0 passes, 1 / 2 fail static, 75 / 3 are inconclusive', () => {
  const t = mergedTree('exits', 'kernel change, no R3-05 fix')
  const pass = gate(t, 0)
  assert.deepEqual(pass.verdict, { kind: 'conclusive', value: null })
  assert.equal(
    pass.runs,
    '--fast --worlds 10000 helper=base-helper corpus=base-corpus kernel=v2-exits',
  )
  assert.match(
    pass.lines.join('\n'),
    new RegExp(`^${CLEAN_TWIN_FUZZ_TAG} elapsed_ms=\\d+ status=pass$`),
  )
  const fp = gate(t, 1)
  assert.equal(fp.verdict.kind, 'conclusive')
  const fail = fp.verdict.kind === 'conclusive' ? fp.verdict.value : null
  assert.equal(fail?.reason, 'static')
  assert.equal(fail?.firstError, 'CLEAN_TWIN_FP {"property":{"world":3}}')
  assert.match(fp.lines[0]!, /status=fail exit=1$/)
  const vacuous = gate(t, 2)
  assert.equal(vacuous.verdict.kind === 'conclusive' && vacuous.verdict.value?.reason, 'static')
  for (const exit of [75, 3]) {
    const r = gate(t, exit)
    assert.equal(r.verdict.kind, 'inconclusive', `exit ${exit}`)
    assert.match(r.lines[0]!, /status=inconclusive fault=/)
  }
  const docs = gate({ wt: t.wt, changedFiles: ['docs/x.md'] }, 1)
  assert.deepEqual(docs, { verdict: { kind: 'conclusive', value: null }, lines: [], runs: '' })
})

test('R3-05 closed loop: a kernel P0 fix must link a registered mutator, else it fails closed', () => {
  const fix = 'Fixes-kernel-review: review-abc'
  const missing = gate(mergedTree('no-link', `fix kernel FP\n\n${fix}`), 0)
  const failure = missing.verdict.kind === 'conclusive' ? missing.verdict.value : null
  assert.equal(failure?.reason, 'static')
  assert.match(
    failure?.firstError ?? '',
    /R3-05 closed loop: .*Mutator-family: <name>.*\(none given\)/,
  )
  assert.equal(missing.runs, '', 'the fuzzer never runs for an unlinked fix')
  assert.match(missing.lines[0]!, /status=mutator_link_missing$/)

  const unknown = gate(mergedTree('unknown', `fix\n\n${fix}\nMutator-family: notARealMutator`), 0)
  assert.match(
    unknown.verdict.kind === 'conclusive' ? (unknown.verdict.value?.firstError ?? '') : '',
    /unknown: notARealMutator/,
  )
  // Placement parity: the verdict reads commit content only, so a host-held fix ref changes nothing.
  const ref = 'refs/heads/agents/fix-p0-kernel-r305-sample'
  const byRef = gate(mergedTree('by-ref', 'kernel change without trailer', [], ref), 0)
  assert.deepEqual(byRef.verdict, { kind: 'conclusive', value: null })
  // The dispatcher's kernel P0 fix-forward trailer identifies the fix on any node.
  const kernelP0 = kernelP0Id('review-sample-01', { file: 'f.ts', line: 1, edge: 'e', proof: 'p' })
  const pmr = gate(mergedTree('by-pmr', `fix\n\nFixes-post-merge: ${kernelP0}`), 0)
  assert.match(
    pmr.verdict.kind === 'conclusive' ? (pmr.verdict.value?.firstError ?? '') : '',
    new RegExp(`kernel P0 fix \\(Fixes-post-merge: ${kernelP0}\\).*\\(none given\\)`),
  )
  const nonKernel = gate(mergedTree('by-pmr-8rule', 'fix\n\nFixes-post-merge: pmr-0123456789ab'), 0)
  assert.deepEqual(nonKernel.verdict, { kind: 'conclusive', value: null })

  const linked = gate(mergedTree('linked', `fix\n\n${fix}\nMutator-family: markBodyCut`), 0)
  assert.deepEqual(linked.verdict, { kind: 'conclusive', value: null })
  assert.match(linked.runs, /kernel=v2-linked$/)
  const diff = gate(
    mergedTree('diff', `fix\n\n${fix}`, ['scripts/lib/clean-twin-mutators-r305-z.mts']),
    0,
  )
  assert.deepEqual(diff.verdict, { kind: 'conclusive', value: null })
})

test("the real base-pinned fuzzer passes this checkout's kernel (0 FP) with the CLI run's summary", () => {
  assert.ok(cliSummary !== undefined, 'the first test records the CLI run this one must reproduce')
  const head = git(REPO, ['rev-parse', 'HEAD']).stdout
  const lines: string[] = []
  let stdout = ''
  const verdict = cleanTwinFuzzFailure(
    REPO,
    { main: head, changedFiles: ['src/server/kernel/index.ts'] },
    {
      env: gitEnv,
      git,
      log: l => lines.push(l),
      spawn: (cmd, args, opts) => {
        const r = spawnSync(cmd, args, { ...opts, encoding: 'utf8' })
        stdout = r.stdout
        return r
      },
    },
  )
  assert.deepEqual(verdict, { kind: 'conclusive', value: null }, lines.join('\n'))
  assert.match(lines.join('\n'), /status=pass/)
  assert.equal(summaryOf(stdout), cliSummary)
})

test('a fuzz job that throws (an unsupported oracle-input case) exits the real CLI 2, never 75', () => {
  const input = join(root, 'unsupported-oracle.json')
  writeFileSync(input, JSON.stringify({ oracle: 'not_an_oracle', vulnerable: { input: {} } }))
  const r = spawnSync(
    process.execPath,
    [join('scripts', 'kernel-clean-twin-fuzzer.mts'), '--no-scenarios', '--input', input],
    { cwd: REPO, env: baseEnv, encoding: 'utf8' },
  )
  assert.equal(r.status, 2, r.stderr)
  assert.match(r.stderr, /fuzz: unsupported oracle-input oracle "not_an_oracle"/)
})
