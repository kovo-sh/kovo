/**
 * The real job-done hook on a hermetic kernel branch, with every child scripted: the reviewer / repair session
 * (`scripts/dispatch-worker.mjs`), the clean-twin fuzzer, one check and one suite of the kernel fast guard and a commit
 * guard of the pre-enqueue check are the fixture repo's own scripts. Each logs when it starts and ends, and may wait for another's line first, so an order is proven by
 * construction and never by a clock. The review chain, its child process, the guard child and the fuzz child are real. In a
 * case that stops none of them (`here: 'all'`), or none but the review (`'checks'`), the others have no process of their own
 * (review-steps-here.ts).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  appendFileSync,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { runJobDoneWithResume } from '../../scripts/lib/kovo-dispatch-job-done.mts'
import type { FlakeRecheckVerdict } from '../../scripts/lib/kovo-dispatch-auto-merge.mts'
import type { GuardRecheck } from '../../scripts/lib/kovo-dispatch-flake-rechecks.mts'
import type { PreEnqueueFailReason } from '../../scripts/lib/pre-enqueue-check.mts'
import { formatDispatchSummary } from '../../scripts/lib/dispatch-worker-summary.mts'
import { hermeticHostEnv } from './hermetic-host-env.ts'
import { type Here, reviewStepsHere } from './review-steps-here.ts'
import { runCliBeside } from './run-cli-in-process.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..')
const LEASES = pathToFileURL(join(REPO_ROOT, 'scripts/lib/pool-leases.mjs')).href
const JOB_DONE = join(REPO_ROOT, 'scripts/lib/kovo-dispatch-job-done.mts')
export const BRANCH = 'agents/feat'
const KERNEL_FILE = 'src/server/kernel/a.ts'
const CASE_ID = 'fp-steps-case'
const MODEL = 'claude-opus-5-6'

/** What the n-th run of a scripted child does. */
export interface Act {
  /** Log lines (`<child>:<start|end>:<n>`) it waits for before it ends. */
  readonly after?: readonly string[]
  readonly sleepMs?: number
  /** What a SIGTERM takes to end it, as on a busy machine. */
  readonly diesInMs?: number
  readonly exit?: number
  /** Printed on stderr (fuzzer, guard) or as the session's final message. */
  readonly says?: string
  /** A file it writes, and the message it commits everything with. */
  readonly writes?: string
  readonly commits?: string
  /** It takes a pool lease for the process that waits for its caller (the pre-enqueue check's own). */
  readonly leases?: boolean
}
/**
 * `suite`: a suite of the fast guard, on main (absent: none). `check`: the first commit guard of a real check. `flip`: the
 * second one, which the fast guard runs too. `gate`: the range gate, the first thing after a session's approval.
 */
export type Plan = Readonly<
  Partial<
    Record<'guard' | 'fuzz' | 'session' | 'suite' | 'check' | 'flip' | 'gate', readonly Act[]>
  >
>
export const SUITE = 'tests/kernel-parity-pin.test.ts'

export const verdict = (v: 'pass' | 'reject') =>
  `KERNEL_REVIEW_VERDICT ${JSON.stringify({ verdict: v, bypassCaseId: CASE_ID, summary: 'audited', findings: [] })}`
export const REVIEWER_COMMIT = `review: note\n\nReviewed-by: ${MODEL} ${CASE_ID}\nAuthor-model: ${MODEL}`
/** A rejection the host reproduces: the change made `a` 1. */
export const REPRODUCED_REJECT = `KERNEL_REVIEW_VERDICT ${JSON.stringify({
  verdict: 'reject',
  bypassCaseId: CASE_ID,
  summary: 'a is one',
  findings: [
    {
      classification: 'blocking_fp_regression',
      file: KERNEL_FILE,
      summary: 'a safe app is reported',
      reproScript:
        `import { readFileSync } from 'node:fs'\n` +
        `const text = readFileSync(process.argv[2] + '/${KERNEL_FILE}', 'utf8')\n` +
        `console.log(JSON.stringify({ confirmed: text.includes('a = 1') }))\n`,
    },
  ],
})}`
export const COUNTEREXAMPLE = 'CLEAN_TWIN_FP {"case":"mutant-1"}'

/** Shared body of the scripted children: `CHILD` names the plan entry. */
const actor = (dir: string) => `
import { appendFileSync, existsSync, readFileSync, writeFileSync } from 'node:fs'
import { spawnSync } from 'node:child_process'
const log = ${JSON.stringify(join(dir, 'events.log'))}
const lines = () => (existsSync(log) ? readFileSync(log, 'utf8').split('\\n') : [])
export async function act(child) {
  const n = lines().filter(l => l.startsWith(child + ':start:')).length + 1
  const say = what => appendFileSync(log, child + ':' + what + ':' + n + '\\n')
  const plan = JSON.parse(readFileSync(${JSON.stringify(join(dir, 'plan.json'))}, 'utf8'))
  const a = (plan[child] ?? [])[n - 1] ?? {}
  process.once('SIGTERM', () => { say('killed'); setTimeout(() => process.exit(143), a.diesInMs ?? 0) })
  if (a.writes) writeFileSync(a.writes, child + n + '\\n')
  appendFileSync(${JSON.stringify(join(dir, 'pids'))}, process.pid + '\\n')
  if (a.leases) {
    const { transactPlacement } = await import(${JSON.stringify(LEASES)})
    const pid = Number(spawnSync('ps', ['-o', 'ppid=', '-p', String(process.ppid)], { encoding: 'utf8' }).stdout)
    const jobKind = 'pre-enqueue-check'
    const lease = () => ({ jobKind, caller: 'rig', pid, ttlMs: 600_000, cores: 1, ramGb: 1, containers: 0 })
    transactPlacement({ jobKind, lease, select: () => ({ action: 'place', node: 'w1' }) })
  }
  say('start')
  while (!(a.after ?? []).every(l => lines().includes(l))) await new Promise(r => setTimeout(r, 20))
  if (a.sleepMs) await new Promise(r => setTimeout(r, a.sleepMs))
  if (a.commits) {
    spawnSync('git', ['add', '-A'])
    spawnSync('git', ['commit', '-q', '--allow-empty', '-m', a.commits])
  }
  say('end')
  return { ...a, n }
}
`

/** A scripted child finds its rig here: the repositories of two cases are the same. */
const ACT = `const { act } = await import(process.env.RIG_CTL + '/actor.mjs')\n`
/** A file of the repository that is a link. */
interface Link {
  readonly to: string
}
const SCRIPTED: Link = { to: join(import.meta.dirname, 'scripted-step.mts') }

/** What `dispatch-worker.mjs` prints of a session's final message. */
const summaryOf = ({ says = '' }: Act) =>
  formatDispatchSummary({
    res: { action: 'claude', exitCode: 0 },
    mode: 'review',
    resultText: says,
  })

/** What main has; `plan` decides which scripts are there. */
function filesOfMain(plan: Plan): Record<string, string | Link> {
  const check = 'scripts/check-provider-secrets.mts'
  const flip = 'scripts/check-verdict-flip.ts'
  const specs = [
    ['provider secrets', 'node', check, '--base', 'main'],
    ...(plan.flip ? [['verdict-flip guard', 'node', flip, '--base', 'main']] : []),
  ].map(s => s.join('\\t'))
  return {
    '.gitignore': 'node_modules\n',
    'scripts/kernel-manifest.json': JSON.stringify({ version: 1, files: [KERNEL_FILE] }),
    [KERNEL_FILE]: 'export const a = 0\n',
    'scripts/worker-gate.sh': `#!/usr/bin/env bash\nprintf '${specs.join('\\n')}\\n'\n`,
    ...(plan.flip ? { [flip]: SCRIPTED } : {}),
    [check]: SCRIPTED,
    'scripts/kernel-clean-twin-fuzzer.mts': SCRIPTED,
    'scripts/check-kernel-review.ts': SCRIPTED,
    'scripts/dispatch-worker.mjs':
      `import { readFileSync, writeFileSync } from 'node:fs'\n${ACT}` +
      `const brief = readFileSync(process.argv.find(x => x.endsWith('prompt.md')), 'utf8')\n` +
      `const a = await act('session')\n` +
      `writeFileSync(process.env.RIG_CTL + '/brief-' + a.n + '.md', brief)\n` +
      `console.log(a.summary ?? ${JSON.stringify(summaryOf({}))})\nprocess.exitCode = a.exit ?? 0\n`,
    ...(plan.check ? { 'scripts/check-contract-change.ts': SCRIPTED } : {}),
    ...(plan.suite
      ? {
          [SUITE]:
            `import assert from 'node:assert/strict'\nimport { test } from 'node:test'\n${ACT}` +
            `test('pins hold', async () => assert.equal((await act('suite')).exit ?? 0, 0))\n`,
        }
      : {}),
  }
}
/** The change under review: the kernel file and its pinned case. */
const FILES_OF_BRANCH = {
  [KERNEL_FILE]: 'export const a = 1\n',
  [`tests/parity/corpus/${CASE_ID}.json`]: JSON.stringify({
    ...{ id: CASE_ID, side: 'fp', expected: { confirmed: false } },
  }),
  [`tests/parity/pin-signatures/${CASE_ID}.json`]: JSON.stringify({ id: CASE_ID, signature: 's' }),
}

const writeIn = (repo: string, files: Readonly<Record<string, string | Link>>) => {
  for (const [file, text] of Object.entries(files)) {
    mkdirSync(dirname(join(repo, file)), { recursive: true })
    if (typeof text === 'string') writeFileSync(join(repo, file), text)
    else symlinkSync(text.to, join(repo, file))
  }
}
const gitIn = (cwd: string, env: NodeJS.ProcessEnv, ...args: string[]): string => {
  const r = spawnSync('git', args, { cwd, encoding: 'utf8', env })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}

const prepared = new Map<string, { readonly dir: string; readonly baseSha: string }>()
after(() => {
  for (const { dir } of prepared.values()) rmSync(dir, { recursive: true, force: true })
})
/** The repository on its branch, made once in this process for each set of files; every case gets a copy. */
function repositoryOf(plan: Plan, env: NodeJS.ProcessEnv) {
  const files = filesOfMain(plan)
  const key = JSON.stringify(files)
  const known = prepared.get(key)
  if (known) return known
  const dir = mkdtempSync(join(tmpdir(), 'kovo-review-steps-repo-'))
  const git = (...args: string[]) => gitIn(dir, env, ...args)
  writeIn(dir, files)
  git('init', '-q', '-b', 'main')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const baseSha = git('rev-parse', 'HEAD')
  git('checkout', '-q', '-b', BRANCH)
  writeIn(dir, FILES_OF_BRANCH)
  git('add', '-A')
  git('commit', '-q', '-m', 'feat: kernel change')
  const made = { dir, baseSha }
  prepared.set(key, made)
  return made
}

export function kernelStepsRig(t: TestContext, plan: Plan, o: { readonly here?: Here } = {}) {
  const { here } = o
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-review-steps-')))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const [repo, ctl] = [join(root, 'repo'), join(root, 'ctl')]
  mkdirSync(join(ctl, 'results'), { recursive: true })
  const jobLog = join(ctl, 'job.log')
  const env = hermeticHostEnv(join(root, 'host'), {
    KOVO_POOL_LEASES_PATH: join(ctl, 'leases.json'),
    KOVO_POOL_OFF: '1',
    KOVO_ALLOW_LOCAL_HEAVY: '1',
    JOB_NAME: 'feat',
    JOB_EXIT: '0',
    JOB_LOG: jobLog,
    RIG_CTL: ctl,
  })
  const { dir, baseSha } = repositoryOf(plan, env)
  cpSync(dir, repo, { recursive: true, verbatimSymlinks: true })
  mkdirSync(join(repo, 'node_modules')) // ignored; without it the host runs no repro
  const git = (...args: string[]) => gitIn(repo, env, ...args)
  const write = (file: string, text: string) => writeIn(repo, { [file]: text })
  writeFileSync(join(ctl, 'actor.mjs'), actor(ctl))
  const session = (plan.session ?? []).map(a => ({ ...a, summary: summaryOf(a) }))
  writeFileSync(join(ctl, 'plan.json'), JSON.stringify({ ...plan, session }))
  writeFileSync(jobLog, '[kovo-dispatch] DONE status=clean exit=0 stream=feat\n')
  const tip = () => git('rev-parse', `refs/heads/${BRANCH}`)
  const events = () =>
    existsSync(join(ctl, 'events.log'))
      ? readFileSync(join(ctl, 'events.log'), 'utf8').trim().split('\n')
      : []

  /** A line of the rig's own, for children that wait for it. */
  const note = (line: string) => appendFileSync(join(ctl, 'events.log'), `${line}\n`)
  const until = async (...lines: string[]) => {
    while (!lines.every(l => events().includes(l))) await new Promise(r => setTimeout(r, 20))
  }
  /** What the n-th session was asked. */
  const brief = (n: number) => readFileSync(join(ctl, `brief-${n}.md`), 'utf8')

  /** The scripted children that still run. */
  const alive = () =>
    readFileSync(join(ctl, 'pids'), 'utf8')
      .trim()
      .split('\n')
      .filter(
        pid => existsSync(`/proc/${pid}/cmdline`) && readFileSync(`/proc/${pid}/cmdline`).length,
      )
  /** No process, checkout, lock or lease of a cancelled step is left. */
  const assertNothingLeft = () => {
    assert.deepEqual(alive(), [], 'no scripted child runs any more')
    assert.equal(git('worktree', 'list').split('\n').length, 1, git('worktree', 'list'))
    const left = (f: string) => f.endsWith('.lock') || f.startsWith('kovo-pinned-grader')
    assert.deepEqual(readdirSync(env.KOVO_TMPDIR!).filter(left), [])
    const ledger = env.KOVO_POOL_LEASES_PATH! // absent: nothing ever took a lease
    if (existsSync(ledger)) assert.deepEqual(JSON.parse(readFileSync(ledger, 'utf8')).leases, [])
  }
  /**
   * job-done of the finished job. The concurrent merged-tree check is scripted (`pre` runs in it, `preFails`: its first run, or each run
   * it names, fails on `failedFile` for `reason`; a cancelled one rejects), or the real child with `real: 'all'`. The flake rechecks are scripted too, unless `real` is set.
   */
  const jobDone = async (
    o: {
      job?: object
      preFails?: boolean | readonly number[]
      reason?: PreEnqueueFailReason
      /** Runs in the recheck of a failed check, before it answers `recheck`. */
      rechecking?: () => Promise<void>
      failedFile?: string
      recheck?: FlakeRecheckVerdict['kind']
      guardRecheck?: GuardRecheck
      real?: 'rechecks' | 'all'
      /** `said` waits for a line of the job-done log. */
      pre?: (n: number, said: (line: RegExp) => Promise<void>) => Promise<void>
    } = {},
  ) => {
    const job = {
      stream: 'feat',
      mode: 'implement',
      branch: BRANCH,
      baseSha,
      localWorktree: repo,
      out: null,
      autoMerge: true,
      deferMerge: true,
      kernelReview: true,
      kernelLane: true,
      reviewModel: 'opus',
      ...o.job,
    }
    const ctxFile = join(ctl, 'ctx.json')
    const ctx = { repoRoot: repo, resultsDir: join(ctl, 'results'), jobs: { feat: job } }
    writeFileSync(ctxFile, JSON.stringify(ctx))
    const stats = { elapsedMs: 1, selected: 0, deferredBuild: 0, selection: 'scoped' }
    const failure = {
      detail: 'red',
      failedFiles: [o.failedFile ?? 'tests/a.test.ts'],
      firstError: 'red',
    }
    const recheck = () => ({ kind: o.recheck ?? 'still-failing', files: [] })
    const lines: string[] = []
    const said = async (line: RegExp) => {
      while (!lines.some(l => line.test(l))) await new Promise(r => setTimeout(r, 20))
    }
    let checks = 0
    const check = async () => {
      const [n, startedAt, headStart] = [++checks, Date.now(), tip()]
      await o.pre?.(n, said)
      const fails = Array.isArray(o.preFails) ? o.preFails.includes(n) : o.preFails
      const pre = fails
        ? { ...stats, ok: false, reason: o.reason ?? 'fast-test', ...failure }
        : { ...stats, ok: true, tsc: 'ok' }
      return { pre, headStart, headEnd: tip(), startedAt, finishedAt: Date.now() }
    }
    const deps = {
      env,
      stderr: { write: (l: string) => void lines.push(l) },
      preGateOxfmt: () => ({ fixed: false, reason: null }),
      enqueueAutofix: () => undefined,
      proofGtEnqueueGates: () => ({ kind: 'pass' }),
      ...(o.real
        ? {}
        : {
            flakeRechecks: () => ({
              now: recheck,
              beside: async () => {
                await o.rechecking?.()
                return recheck()
              },
              cancel: async () => {},
              guard: async () => o.guardRecheck ?? { kind: 'open', why: 'scripted' },
            }),
          }),
      ...(o.real === 'all'
        ? {}
        : {
            startPreEnqueue: () => {
              const { promise, reject } = Promise.withResolvers<never>()
              const done = Promise.race([check(), promise])
              return { done, cancel: async (why: string) => reject(new Error(why)) }
            },
          }),
    }
    const run = () => runJobDoneWithResume(['--ctx', ctxFile], deps)
    const at = { script: JOB_DONE, env: process.env, cwd: process.cwd() }
    const beside = () => runCliBeside(run, [], { ...at, startsHere: reviewStepsHere(here) })
    assert.equal(here ? (await beside()).status : await run(), 0)
    const result = JSON.parse(readFileSync(join(ctl, 'results', 'feat.json'), 'utf8'))
    return { result, log: lines.join(''), events: events(), checks }
  }
  const seen = { events, note, until, brief, alive, assertNothingLeft }
  return { repo, env, git, tip, jobDone, write, baseSha, ...seen }
}
