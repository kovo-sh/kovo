/**
 * KERNEL-REFACTOR-SPEED-C: delta-scoped independent R3-05 re-review after a verified prior full pass.
 *   - `deltaReviewEligibility` (kernel-reviewer-sessions.mts): no ancestor `pass=full` session, an unreadable ledger
 *     or a kernel delta above MAX_KERNEL_REVIEW_DELTA_KERNEL_LINES -> `pass=full`; a small / tests-only delta chained
 *     to a recorded full pass of an ancestor -> `pass=delta`.
 *   - The real `check-kernel-review.ts --delta-session` CLI accepts a proposed delta record only on a verified chain
 *     and fails closed on a missing / non-ancestor / tampered prior, an unaudited delta file or an over-budget delta.
 *   - `runKernelReviewChain` (kovo-dispatch-kernel-review.mjs) runs the first review `pass=full`, a fix-up retry as
 *     `pass=delta` (the range gate is the real checker with `--delta-session`), records the delta in the session
 *     ledger and the memo, and falls back to `pass=full` on ESCALATE_FULL_REVIEW or a red delta-chain gate.
 * Hermetic: temp git repos, temp KOVO_STATE_DIR / KOVO_GATE_STATE_DIR; reviewer sessions are a spawn shim; the chain's
 *   range gates run the real checker's `main` in-process (the --delta-session cases above spawn its CLI).
 */
import assert from 'node:assert/strict'
import { spawnSync, type SpawnSyncOptions } from 'node:child_process'
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, before, describe, test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  kernelDeltaLineCount,
  kernelReviewMemoPath,
  MAX_KERNEL_REVIEW_DELTA_KERNEL_LINES,
} from '../scripts/lib/kernel-review-memo.mts'
import {
  deltaReviewEligibility,
  readReviewerSessions,
  recordReviewerSession,
  reviewChainGit,
} from '../scripts/lib/kernel-reviewer-sessions.mts'
import { main as checkKernelReviewMain } from '../scripts/check-kernel-review.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CHECKER = join(REPO_ROOT, 'scripts/check-kernel-review.ts')
const krv = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/kovo-dispatch-kernel-review.mjs')).href
)) as {
  runKernelReviewChain: (job: object, deps: object) => { ok: boolean; reason?: string }
}

const K1 = 'src/server/kernel/alpha.ts'
const K2 = 'src/server/kernel/beta.ts'
const MANIFEST = 'scripts/kernel-manifest.json'
const CASE_ID = 'fp-delta-case'
const BRANCH = 'agents/feat'
const body = (tag: string, n = 10) =>
  `${Array.from({ length: n }, (_, i) => `export const l${i} = '${tag}'`).join('\n')}\n`

function cleanEnv(state: string): NodeJS.ProcessEnv {
  const {
    NODE_TEST_CONTEXT: _ctx,
    KOVO_STATE_DIR: _s,
    KOVO_GATE_STATE_DIR: _g,
    KOVO_DATA_DIR: _d,
    GIT_DIR: _gd,
    GIT_WORK_TREE: _gw,
    GIT_INDEX_FILE: _gi,
    ...rest
  } = process.env
  return {
    ...rest,
    KOVO_STATE_DIR: join(state, 'state'),
    KOVO_GATE_STATE_DIR: join(state, 'gate'),
    GIT_AUTHOR_NAME: 'delta-test',
    GIT_AUTHOR_EMAIL: 'delta@test.local',
    GIT_COMMITTER_NAME: 'delta-test',
    GIT_COMMITTER_EMAIL: 'delta@test.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
  }
}

/**
 * main (manifest {K1,K2}) + agents/feat: a K1 change and the full review's pin + Reviewed-by commit (= `prior`).
 * `template`: copy a root this function already built (repo + state + gate dirs, which hold only SHAs and branch
 * names) instead of re-creating it; the commits, and so every SHA, are identical.
 */
function setup(t: TestContext, template?: string) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-krdelta-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  return setupAt(root, template)
}
function setupAt(root: string, template?: string) {
  const repo = join(root, 'repo')
  const env = cleanEnv(root)
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const write = (file: string, text: string) => {
    mkdirSync(dirname(join(repo, file)), { recursive: true })
    writeFileSync(join(repo, file), text)
  }
  const commit = (msg: string) => {
    git('add', '-A')
    git('commit', '-q', '--allow-empty', '-m', msg)
    return git('rev-parse', 'HEAD')
  }
  let k1 = body('base').replace("l0 = 'base'", "l0 = 'feat'")
  const init = () => {
    mkdirSync(repo)
    git('init', '-q', '-b', 'main')
    write(MANIFEST, JSON.stringify({ version: 1, files: [K1, K2] }))
    write(K1, body('base'))
    write(K2, 'export const k2 = 0\n')
    const main = commit('base')
    git('checkout', '-q', '-b', BRANCH)
    write(K1, k1)
    const from = commit('feat: kernel change')
    const pin = { id: CASE_ID, side: 'fp', expected: { confirmed: false } }
    write(`tests/parity/corpus/${CASE_ID}.json`, JSON.stringify(pin))
    write(
      `tests/parity/pin-signatures/${CASE_ID}.json`,
      JSON.stringify({ id: CASE_ID, signature: 's' }),
    )
    const prior = commit(
      `review: independent kernel review pin ${CASE_ID}\n\nReviewer verdict: pass. prior full audit\n\n` +
        `Reviewed-by: claude-opus-5-5 ${CASE_ID}\nAuthor-model: claude-opus-5-5`,
    )
    return { main, from, prior }
  }
  if (template !== undefined) cpSync(template, root, { recursive: true })
  const { main, from, prior } =
    template === undefined
      ? init()
      : {
          main: git('rev-parse', 'main'),
          from: git('rev-parse', `${BRANCH}~1`),
          prior: git('rev-parse', BRANCH),
        }
  /** A follow-up K1 edit of `n` changed lines (each line changed = 2 numstat lines). */
  const fixup = (n: number, tag = 'fix') => {
    const lines = k1.trimEnd().split('\n')
    const edited = lines.map((l, i) => (i < n ? `${l} // ${tag}` : l))
    const extra = Math.max(0, n - lines.length)
    const added = Array.from({ length: extra }, (_, i) => `export const x${i} = 1`)
    k1 = `${[...edited, ...added].join('\n')}\n`
    write(K1, k1)
    return commit(`fix: ${tag}`)
  }
  const recordFull = (to = prior, start = from, branch = BRANCH) =>
    recordReviewerSession(env, { branch, from: start, to }, () => {})
  return { root, repo, env, git, write, commit, main, from, prior, fixup, recordFull }
}
type Repo = ReturnType<typeof setup>

const kernel = new Set([K1, K2])
const eligibility = (s: Repo) =>
  deltaReviewEligibility({
    git: reviewChainGit(s.repo),
    isKernel: p => kernel.has(p) || p === MANIFEST || p.startsWith('src/server/kernel/'),
    kernelLines: (a, b) => kernelDeltaLineCount({ repoRoot: s.repo, spawnSync, kernel }, a, b),
    ledger: readReviewerSessions(s.env),
    branch: BRANCH,
    base: 'main',
    head: s.git('rev-parse', BRANCH),
  })

const deltaRecord = (s: Repo, over: Record<string, unknown> = {}) => {
  const to = s.git('rev-parse', 'HEAD')
  return JSON.stringify({
    branch: BRANCH,
    from: s.prior,
    to,
    pass: 'delta',
    priorFullReviewHead: s.prior,
    range: `${s.prior}..${to}`,
    files: [K1],
    escalated: false,
    ...over,
  })
}
/** The real checker CLI, awaited asynchronously so independent records (and cases) overlap. */
const check = async (t: TestContext, s: Repo, record: string) => {
  const args = [CHECKER, '--root', s.repo, '--base', 'main', '--delta-session', record, '--json']
  const r = await spawnAsync(t, process.execPath, args, {
    cwd: s.repo,
    env: s.env,
    timeout: 60_000,
  })
  const violations: string[] = JSON.parse(r.stdout || '{"violations":[]}').violations
  return { status: r.status, violations: violations.join('\n'), stderr: r.stderr }
}

describe('delta eligibility (kernel-reviewer-sessions.mts, real git)', () => {
  test('initial branch with no ancestor full pass forces pass=full', t => {
    const s = setup(t)
    const e = eligibility(s)
    assert.equal(e.pass, 'full')
    assert.match(e.pass === 'full' ? e.reason : '', /no recorded pass=full review/)
  })

  test('a small kernel fix-up chained to a recorded full pass is pass=delta', t => {
    const s = setup(t)
    s.recordFull()
    s.fixup(3)
    const e = eligibility(s)
    assert.equal(e.pass, 'delta', JSON.stringify(e))
    if (e.pass !== 'delta') return
    assert.equal(e.prior.to, s.prior)
    assert.deepEqual([e.deltaFiles, e.priorFiles], [[K1], [K1]])
    assert.match(e.priorSummary, /Reviewer verdict: pass\. prior full audit/)
  })

  test('a tests-only delta (0 kernel lines) is pass=delta with no kernel files', t => {
    const s = setup(t)
    s.recordFull()
    s.write('tests/feat.test.ts', 'export {}\n')
    s.commit('test: cover the fix')
    const e = eligibility(s)
    assert.equal(e.pass, 'delta')
    assert.deepEqual(e.pass === 'delta' ? e.deltaFiles : null, [])
  })

  test('a kernel delta above the budget forces pass=full', t => {
    const s = setup(t)
    s.recordFull()
    s.fixup(MAX_KERNEL_REVIEW_DELTA_KERNEL_LINES + 5)
    const e = eligibility(s)
    assert.equal(e.pass, 'full')
    assert.match(e.pass === 'full' ? e.reason : '', /kernel lines > 50/)
  })

  test('an unreadable ledger, another branch, or a non-ancestor full pass forces pass=full', t => {
    const s = setup(t)
    s.recordFull(s.prior, s.from, 'agents/other')
    s.fixup(2)
    assert.equal(eligibility(s).pass, 'full', 'another branch never anchors')
    s.git('checkout', '-q', '-b', 'agents/side', 'main')
    s.write('README.md', 'side\n')
    const side = s.commit('side')
    s.git('checkout', '-q', BRANCH)
    s.recordFull(side, s.main)
    assert.equal(eligibility(s).pass, 'full', 'a non-ancestor full pass never anchors')
    const ledger = join(s.env.KOVO_STATE_DIR!, 'kernel-reviewer-sessions.jsonl')
    rmSync(ledger)
    mkdirSync(ledger)
    const e = eligibility(s)
    assert.match(e.pass === 'full' ? e.reason : '', /ledger unreadable/)
  })
})

describe(
  'check-kernel-review.ts --delta-session (real CLI, fail closed)',
  { concurrency: true },
  () => {
    test('a verified chain exits 0; a missing ancestor full pass fails closed', async t => {
      const s = setup(t)
      s.fixup(3)
      const missing = await check(t, s, deltaRecord(s))
      assert.equal(missing.status, 1, missing.stderr)
      assert.match(missing.violations, /no recorded pass=full session of agents\/feat/)
      s.recordFull()
      const ok = await check(t, s, deltaRecord(s))
      assert.equal(ok.status, 0, `${ok.violations}\n${ok.stderr}`)
    })

    test('non-ancestor, tampered and over-budget delta records fail closed', async t => {
      const s = setup(t)
      s.recordFull()
      s.fixup(3)
      const head = s.git('rev-parse', 'HEAD')
      s.git('checkout', '-q', '-b', 'agents/side', 'main')
      s.write('README.md', 'side\n')
      const side = s.commit('side')
      s.git('checkout', '-q', BRANCH)
      s.recordFull(side, s.main)
      const cases: Array<[string, Record<string, unknown>, RegExp]> = [
        [
          'non-ancestor prior',
          { priorFullReviewHead: side, range: `${side}..${head}` },
          /not an ancestor of HEAD/,
        ],
        [
          'prior without full record',
          { priorFullReviewHead: s.from, range: `${s.from}..${head}` },
          /no recorded pass=full/,
        ],
        ['unaudited delta file', { files: [] }, /did not audit src\/server\/kernel\/alpha\.ts/],
        ['escalated record', { escalated: true }, /not a well-formed, non-escalated/],
        ['range not ending at to', { range: `${s.prior}..${s.prior}` }, /not a well-formed/],
        [
          'to is not HEAD',
          { to: s.prior, range: `${s.prior}..${s.prior}` },
          /not a well-formed|does not end at HEAD/,
        ],
        [
          'full pass instead of delta',
          { pass: undefined },
          /not a well-formed, non-escalated pass=delta/,
        ],
      ]
      // The checker only reads the repo and the ledger, so every record is checked at once.
      const results = await Promise.all(cases.map(([, over]) => check(t, s, deltaRecord(s, over))))
      for (const [i, [name, , re]] of cases.entries()) {
        const r = results[i]!
        assert.equal(r.status, 1, `${name}: ${r.stderr}`)
        assert.match(r.violations, re, name)
      }
      s.fixup(MAX_KERNEL_REVIEW_DELTA_KERNEL_LINES, 'large')
      const large = await check(t, s, deltaRecord(s))
      assert.equal(large.status, 1)
      assert.match(large.violations, /kernel lines > 50/)
    })

    test('a forged full record whose from..to is not a commit chain fails closed', async t => {
      const s = setup(t)
      s.git('checkout', '-q', '-b', 'agents/side', 'main')
      s.write('README.md', 'side\n')
      const side = s.commit('side')
      s.git('checkout', '-q', BRANCH)
      s.recordFull(s.prior, side)
      s.fixup(2)
      const r = await check(t, s, deltaRecord(s))
      assert.equal(r.status, 1)
      assert.match(r.violations, /is not a commit chain/)
    })
  },
)

/**
 * The real checker's CLI entry (`main`, which never calls process.exit: git-read faults return an exit code) run
 * in-process with the spawned gate's env, stdout and stderr. The chain spawns it synchronously, so nothing else in
 * this process runs while process.env points at the fixture env (the ledger dir and every git child read it).
 */
function inProcessChecker(env: NodeJS.ProcessEnv, argv: string[]) {
  const saved = { env: process.env, out: process.stdout.write, err: process.stderr.write }
  const text = { stdout: '', stderr: '' }
  const sink = (key: 'stdout' | 'stderr') =>
    ((chunk: string | Uint8Array) => {
      text[key] += typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8')
      return true
    }) as typeof process.stdout.write
  process.env = env
  process.stdout.write = sink('stdout')
  process.stderr.write = sink('stderr')
  try {
    const status = checkKernelReviewMain(argv)
    return { status, signal: null, ...text }
  } finally {
    process.env = saved.env
    process.stdout.write = saved.out
    process.stderr.write = saved.err
  }
}

type ChainRun = {
  r: { ok: boolean; reason?: string }
  prompts: string[]
  gates: string[][]
  log: string
}
/** The real chain; reviewer sessions are shimmed (stdout from `reviewer`), every gate is the REAL checker. */
function runChain(
  s: Repo,
  reviewer: (n: number) => string = () => '',
  gate: (args: string[]) => number | null = () => null,
): ChainRun {
  const prompts: string[] = []
  const gates: string[][] = []
  const say: string[] = []
  const spawn = (cmd: string, args: string[], opts: SpawnSyncOptions) => {
    const line = [cmd, ...args].join(' ')
    if (cmd === 'git') return spawnSync(cmd, args, { ...opts, env: s.env })
    if (line.includes('kernel-format-equivalence.ts')) return { status: 1, stdout: '', stderr: '' }
    if (line.includes('scripts/dispatch-worker.mjs')) {
      prompts.push(readFileSync(args[args.indexOf('--prompt-file') + 1]!, 'utf8'))
      return { status: 0, stdout: reviewer(prompts.length), stderr: '' }
    }
    if (args[0] === 'scripts/check-kernel-review.ts') {
      gates.push(args.slice(1))
      const forced = gate(args.slice(1))
      if (forced !== null) return { status: forced, stdout: '', stderr: 'forced red' }
      return inProcessChecker(s.env, ['--root', String(opts.cwd), ...args.slice(1)])
    }
    return { status: 0, stdout: '', stderr: '' }
  }
  const job = { stream: 'feat', branch: BRANCH, localWorktree: s.repo, baseSha: s.main }
  const r = krv.runKernelReviewChain(job, {
    repoRoot: s.repo,
    env: s.env,
    say: (l: string) => say.push(l),
    spawnSync: spawn,
    exists: () => true,
  })
  return { r, prompts, gates, log: say.join('\n') }
}
const ledgerLines = (s: Repo) =>
  readFileSync(join(s.env.KOVO_STATE_DIR!, 'kernel-reviewer-sessions.jsonl'), 'utf8')
    .trim()
    .split('\n')
    .map(l => JSON.parse(l) as Record<string, unknown>)
const deltaGate = (args: string[]) => args.includes('--delta-session')

describe(
  'runKernelReviewChain: full first pass, delta retry, escalation',
  { concurrency: true },
  () => {
    /**
     * Every case below starts from the SAME first chain run (`pass=full`) on the same fixture: it runs once into a
     * template root, and each case copies it (repo, reviewer-session ledger, memo) and asserts that first result.
     */
    let template: { readonly root: string; readonly first: ChainRun } | undefined
    before(() => {
      const root = mkdtempSync(join(tmpdir(), 'kovo-krdelta-template-'))
      template = { root, first: runChain(setupAt(root)) }
    })
    after(() => {
      if (template) rmSync(template.root, { recursive: true, force: true })
    })
    /** A private copy of the root after the shared first pass, plus that pass's result. */
    const afterFirstPass = (t: TestContext) => {
      if (!template) throw new Error('first-pass template missing (before() did not run)')
      return { s: setup(t, template.root), first: template.first }
    }

    test('first pass is full; a small fix-up retry runs pass=delta through the real chain gate', t => {
      const { s, first } = afterFirstPass(t)
      assert.equal(first.r.ok, true, first.log)
      assert.match(first.log, /KERNEL_REVIEW_DELTA_ELIGIBILITY job=feat pass=full/)
      assert.match(first.log, /KERNEL_REVIEW_START job=feat files=1 model=\S+ pass=full/)
      assert.match(first.prompts[0]!, /## Scope\n- Raw diff: `git diff main\.\.\.HEAD`/)
      assert.deepEqual(ledgerLines(s), [{ branch: BRANCH, from: s.prior, to: s.prior }])

      const head = s.fixup(3)
      const retry = runChain(s)
      assert.equal(retry.r.ok, true, retry.log)
      assert.match(
        retry.log,
        new RegExp(`DELTA_ELIGIBILITY job=feat pass=delta prior=${s.prior.slice(0, 12)} files=1`),
      )
      assert.match(retry.log, /KERNEL_REVIEW_START job=feat files=1 model=\S+ pass=delta/)
      assert.equal(retry.prompts.length, 1, 'one focused reviewer session')
      assert.match(retry.prompts[0]!, /## Scope: pass=delta/)
      assert.ok(retry.prompts[0]!.includes(`git diff ${s.prior}..HEAD`))
      assert.match(retry.prompts[0]!, /Its verdict: Reviewer verdict: pass\. prior full audit/)
      assert.match(retry.prompts[0]!, /exactly `ESCALATE_FULL_REVIEW`/)
      assert.ok(retry.gates.some(deltaGate), 'the range gate verifies the delta chain')
      const recorded = ledgerLines(s).at(-1)
      assert.deepEqual(recorded, {
        branch: BRANCH,
        from: head,
        to: head,
        pass: 'delta',
        priorFullReviewHead: s.prior,
        range: `${s.prior}..${head}`,
        files: [K1],
        escalated: false,
      })
      const memo = readFileSync(kernelReviewMemoPath(s.env), 'utf8')
        .trim()
        .split('\n')
        .map(l => JSON.parse(l))
      assert.deepEqual(
        [memo[0].pass, memo.at(-1).pass, memo.at(-1).priorFullReviewHead, memo.at(-1).range],
        ['full', 'delta', s.prior, `${s.prior}..${head}`],
      )
    })

    test('a large kernel delta forces pass=full', t => {
      const { s, first } = afterFirstPass(t)
      assert.equal(first.r.ok, true, first.log)
      s.fixup(MAX_KERNEL_REVIEW_DELTA_KERNEL_LINES, 'large')
      const retry = runChain(s)
      assert.equal(retry.r.ok, true, retry.log)
      assert.match(retry.log, /DELTA_ELIGIBILITY job=feat pass=full reason=".*kernel lines > 50"/)
      assert.match(retry.log, /pass=full/)
      assert.equal(retry.gates.some(deltaGate), false)
      assert.equal(
        ledgerLines(s).at(-1)!.pass,
        undefined,
        'a full pass keeps the { branch, from, to } record',
      )
    })

    test('ESCALATE_FULL_REVIEW from the delta reviewer falls back to a fresh full pass', t => {
      const { s, first } = afterFirstPass(t)
      assert.equal(first.r.ok, true, first.log)
      s.fixup(2)
      const retry = runChain(s, n =>
        n === 1 ? 'ESCALATE_FULL_REVIEW\nthe delta adds an accept path\n' : '',
      )
      assert.equal(retry.r.ok, true, retry.log)
      assert.match(
        retry.log,
        /KERNEL_REVIEW_DELTA_ESCALATED job=feat reason="the delta adds an accept path"/,
      )
      assert.equal(retry.prompts.length, 2)
      assert.match(retry.prompts[1]!, /## Scope\n- Raw diff/)
      assert.equal(
        retry.gates.some(deltaGate),
        false,
        'an escalated delta never reaches the chain gate',
      )
      const last = ledgerLines(s).at(-1)!
      assert.equal(last.pass, undefined, 'only the full pass is recorded')
    })

    test('a red delta-chain gate escalates to a full pass (never records the delta)', t => {
      const { s, first } = afterFirstPass(t)
      assert.equal(first.r.ok, true, first.log)
      s.fixup(2)
      const retry = runChain(
        s,
        () => '',
        args => (deltaGate(args) ? 1 : null),
      )
      assert.equal(retry.r.ok, true, retry.log)
      assert.match(retry.log, /KERNEL_REVIEW_DELTA_ESCALATED job=feat reason="delta chain gate red/)
      assert.equal(retry.prompts.length, 2)
      assert.ok(ledgerLines(s).every(l => l.pass === undefined))
    })
  },
)
