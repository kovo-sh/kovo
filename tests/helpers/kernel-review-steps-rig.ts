/**
 * The real job-done hook on a hermetic kernel branch, with every child scripted: the reviewer / repair session
 * (`scripts/dispatch-worker.mjs`), the clean-twin fuzzer, one check and one suite of the kernel fast guard and a commit
 * guard of the pre-enqueue check are the fixture repo's own scripts. Each logs when it starts and ends, and may wait for another's line first, so an order is proven by
 * construction and never by a clock. The review chain, its child process, the guard child and the fuzz child are real.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import type { TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { runJobDoneWithResume } from '../../scripts/lib/kovo-dispatch-job-done.mts'
import type { FlakeRecheckVerdict } from '../../scripts/lib/kovo-dispatch-auto-merge.mts'
import type { GuardRecheck } from '../../scripts/lib/kovo-dispatch-flake-rechecks.mts'
import { hermeticHostEnv } from './hermetic-host-env.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..')
const LEASES = pathToFileURL(join(REPO_ROOT, 'scripts/lib/pool-leases.mjs')).href
const SUMMARY = pathToFileURL(join(REPO_ROOT, 'scripts/lib/dispatch-worker-summary.mts')).href
export const BRANCH = 'agents/feat'
const KERNEL_FILE = 'src/server/kernel/a.ts'
const CASE_ID = 'fp-steps-case'
const MODEL = 'claude-opus-5-6'

/** What the n-th run of a scripted child does. */
export interface Act {
  /** Log lines (`<child>:<start|end>:<n>`) it waits for before it ends. */
  readonly after?: readonly string[]
  readonly sleepMs?: number
  readonly exit?: number
  /** Printed on stderr (fuzzer, guard) or as the session's final message. */
  readonly says?: string
  /** A file it writes, and the message it commits everything with. */
  readonly writes?: string
  readonly commits?: string
  /** It takes a pool lease for the process that waits for its caller (the pre-enqueue check's own). */
  readonly leases?: boolean
}
/** `suite`: a suite of the fast guard, on main (absent: none). `check`: the first commit guard of a real check. */
export type Plan = Readonly<
  Partial<Record<'guard' | 'fuzz' | 'session' | 'suite' | 'check', readonly Act[]>>
>
export const SUITE = 'tests/kernel-parity-pin.test.ts'

export const verdict = (v: 'pass' | 'reject') =>
  `KERNEL_REVIEW_VERDICT ${JSON.stringify({ verdict: v, bypassCaseId: CASE_ID, summary: 'audited', findings: [] })}`
export const REVIEWER_COMMIT = `review: note\n\nReviewed-by: ${MODEL} ${CASE_ID}\nAuthor-model: ${MODEL}`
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
  process.on('SIGTERM', () => { say('killed'); process.exit(143) })
  const plan = JSON.parse(readFileSync(${JSON.stringify(join(dir, 'plan.json'))}, 'utf8'))
  const a = (plan[child] ?? [])[n - 1] ?? {}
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
  return a
}
`

export function kernelStepsRig(t: TestContext, plan: Plan) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-review-steps-')))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const [repo, ctl] = [join(root, 'repo'), join(root, 'ctl')]
  mkdirSync(repo)
  mkdirSync(join(ctl, 'results'), { recursive: true })
  const jobLog = join(ctl, 'job.log')
  const env = hermeticHostEnv(join(root, 'host'), {
    KOVO_POOL_LEASES_PATH: join(ctl, 'leases.json'),
    KOVO_POOL_OFF: '1',
    KOVO_ALLOW_LOCAL_HEAVY: '1',
    JOB_NAME: 'feat',
    JOB_EXIT: '0',
    JOB_LOG: jobLog,
  })
  const git = (...args: string[]): string => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const write = (file: string, text: string) => {
    mkdirSync(dirname(join(repo, file)), { recursive: true })
    writeFileSync(join(repo, file), text)
  }
  writeFileSync(join(ctl, 'actor.mjs'), actor(ctl))
  writeFileSync(join(ctl, 'plan.json'), JSON.stringify(plan))
  writeFileSync(jobLog, '[kovo-dispatch] DONE status=clean exit=0 stream=feat\n')
  const act = `import { act } from ${JSON.stringify(pathToFileURL(join(ctl, 'actor.mjs')).href)}\n`
  const scripted = (child: string) =>
    `${act}const a = await act('${child}')\nif (a.says) console.error(a.says)\nprocess.exitCode = a.exit ?? 0\n`
  write('.gitignore', 'node_modules\n')
  write('scripts/kernel-manifest.json', JSON.stringify({ version: 1, files: [KERNEL_FILE] }))
  write(KERNEL_FILE, 'export const a = 0\n')
  const check = 'scripts/check-provider-secrets.mts'
  const spec = ['provider secrets', 'node', check, '--base', 'main'].join('\\t')
  write('scripts/worker-gate.sh', `#!/usr/bin/env bash\nprintf '${spec}\\n'\n`)
  write(check, scripted('guard'))
  write('scripts/kernel-clean-twin-fuzzer.mts', scripted('fuzz'))
  const ok = `console.log(${JSON.stringify(JSON.stringify({ ok: true, violations: [] }))})\n`
  write('scripts/check-kernel-review.ts', ok)
  write(
    'scripts/dispatch-worker.mjs',
    `${act}import { formatDispatchSummary } from ${JSON.stringify(SUMMARY)}\n` +
      `const a = await act('session')\nconst res = { action: 'claude', exitCode: 0 }\n` +
      `console.log(formatDispatchSummary({ res, mode: 'review', resultText: a.says ?? '' }))\nprocess.exitCode = a.exit ?? 0\n`,
  )
  if (plan.check) write('scripts/check-contract-change.ts', scripted('check'))
  if (plan.suite)
    write(
      SUITE,
      `import assert from 'node:assert/strict'\nimport { test } from 'node:test'\n${act}` +
        `test('pins hold', async () => assert.equal((await act('suite')).exit ?? 0, 0))\n`,
    )
  git('init', '-q', '-b', 'main')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const baseSha = git('rev-parse', 'HEAD')
  git('checkout', '-q', '-b', BRANCH)
  write(KERNEL_FILE, 'export const a = 1\n')
  const pin = { id: CASE_ID, side: 'fp', expected: { confirmed: false } }
  write(`tests/parity/corpus/${CASE_ID}.json`, JSON.stringify(pin))
  const signature = JSON.stringify({ id: CASE_ID, signature: 's' })
  write(`tests/parity/pin-signatures/${CASE_ID}.json`, signature)
  git('add', '-A')
  git('commit', '-q', '-m', 'feat: kernel change')
  const tip = () => git('rev-parse', `refs/heads/${BRANCH}`)
  const events = () =>
    existsSync(join(ctl, 'events.log'))
      ? readFileSync(join(ctl, 'events.log'), 'utf8').trim().split('\n')
      : []

  /** The scripted children that still run. */
  const alive = () =>
    readFileSync(join(ctl, 'pids'), 'utf8')
      .trim()
      .split('\n')
      .filter(
        pid => existsSync(`/proc/${pid}/cmdline`) && readFileSync(`/proc/${pid}/cmdline`).length,
      )
  /**
   * job-done of the finished job. The concurrent merged-tree check is scripted (`pre` runs in it, `preFails`: it fails on
   * `failedFile`), or the real child with `real: 'all'`. The flake rechecks are scripted too, unless `real` is set.
   */
  const jobDone = async (
    o: {
      job?: object
      preFails?: boolean
      failedFile?: string
      recheck?: FlakeRecheckVerdict['kind']
      guardRecheck?: GuardRecheck
      real?: 'rechecks' | 'all'
      pre?: () => Promise<void>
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
    const check = async () => {
      const [startedAt, headStart] = [Date.now(), tip()]
      await o.pre?.()
      const pre = o.preFails
        ? { ...stats, ok: false, reason: 'fast-test', ...failure }
        : { ...stats, ok: true, tsc: 'ok' }
      return { pre, headStart, headEnd: tip(), startedAt, finishedAt: Date.now() }
    }
    const deps = {
      env,
      stderr: { write: (l: string) => void lines.push(l) },
      preGateOxfmt: () => ({ fixed: false, reason: null }),
      enqueueAutofix: () => undefined,
      proofGtEnqueueGates: () => ({ kind: 'pass' }),
      preR305StaticGate: async () => null,
      ...(o.real
        ? {}
        : {
            flakeRechecks: () => ({
              now: recheck,
              beside: async () => recheck(),
              guard: async () => o.guardRecheck ?? { kind: 'open', why: 'scripted' },
            }),
          }),
      ...(o.real === 'all'
        ? {}
        : { startPreEnqueue: () => ({ done: check(), cancel: async () => {} }) }),
    }
    assert.equal(await runJobDoneWithResume(['--ctx', ctxFile], deps), 0)
    const result = JSON.parse(readFileSync(join(ctl, 'results', 'feat.json'), 'utf8'))
    return { result, log: lines.join(''), events: events() }
  }
  return { repo, env, git, tip, jobDone, write, baseSha, events, alive }
}
