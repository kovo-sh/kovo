/**
 * R3-05 auto-revise end to end over the REAL process boundaries (scripts/lib/kovo-dispatch-kernel-review.mjs
 * `runKernelReviewChain` with no injected spawn): every reviewer / author session is a spawned
 * `scripts/dispatch-worker.mjs` (the fixture repo's stand-in at the argv path the chain runs), placed either on
 * the dispatcher host (pool off) or on a pool node through the real `pool-scheduler.mjs pick` + `remote-exec`
 * over loopback ssh / scp shims (bundle ship, remote worktree, pull-back). The post-review gates and the
 * `train-parity` child run the real check-kernel-review.ts. The structured `KERNEL_REVIEW_REJECT` final message
 * must drive the same single revision round in both placements (mode parity of the session's stdout).
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { runKernelReviewChainInChild } from './helpers/kernel-review-chain-child.ts'
import { probeFixture, IDLE_PROBE, HALF_LOADED_PROBE } from './helpers/pool-probe-fixture.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = (rel: string) => import(pathToFileURL(join(REPO_ROOT, rel)).href)
const krv = await load('scripts/lib/kovo-dispatch-kernel-review.mjs')
const pjp = await load('scripts/lib/post-job-placement.mts')
const CHECKER = join(REPO_ROOT, 'scripts/check-kernel-review.ts')

const IMPL = 'src/server/kernel/oracles/alpha-oracle.ts'
const CASE_ID = 'fp-auto-revise-e2e-case'
const NODE = 'kovo-worker-1'
const fn = (op: string) => `export function alpha(n: number): boolean {\n  return n ${op} 0\n}\n`
const FIXED = fn('>=')

/**
 * The session stand-in: an author brief commits the fix; a reviewer rejects the unfixed head with a structured
 * KERNEL_REVIEW_REJECT final message on stdout and, on the fixed head, pins an FP case + the R3-05 trailers.
 */
const DISPATCH_WORKER = `import { execFileSync } from 'node:child_process'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
const arg = f => process.argv[process.argv.indexOf(f) + 1]
const wt = arg('--worktree')
const brief = readFileSync(arg('--prompt-file'), 'utf8')
const git = (...a) => execFileSync('git', ['-C', wt, '-c', 'user.name=e2e', '-c', 'user.email=e2e@t', ...a])
const commit = msg => (git('add', '-A'), git('commit', '-q', '-m', msg))
const impl = join(wt, ${JSON.stringify(IMPL)})
console.log('[dispatch-worker] DONE status=clean exit=0')
if (brief.startsWith('# Kernel review auto-revision')) {
  writeFileSync(impl, ${JSON.stringify(FIXED)})
  commit('fix: reject the counterexample')
} else if (readFileSync(impl, 'utf8') === ${JSON.stringify(FIXED)}) {
  mkdirSync(join(wt, 'tests/parity/corpus'), { recursive: true })
  const pin = { id: ${JSON.stringify(CASE_ID)}, side: 'fp', expected: { confirmed: false } }
  writeFileSync(join(wt, 'tests/parity/corpus/${CASE_ID}.json'), JSON.stringify(pin))
  commit('review: pin ${CASE_ID}\\n\\nReviewed-by: claude-opus-5-5 ${CASE_ID}\\nAuthor-model: claude-opus-5-5')
} else {
  console.log('${krv.KERNEL_REVIEW_REJECT}\\ncounterexample: zero accepted as positive (boundary-class probe)')
}
`
/**
 * The host-commit protocol stand-in (pmr-cb60ece2b3f8): the reviewer speaks ONLY through its commits and its final
 * message, the two channels a pool-node session returns. Unfixed head: a `reject` verdict line alone (no marker
 * first line). Fixed head: it commits the pin + pin signature with only its Author-model trailer (no Reviewed-by)
 * and ends with a `pass` verdict line, so the HOST must add the Reviewed-by commit on the pulled head.
 */
const VERDICT_WORKER = `import { execFileSync } from 'node:child_process'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
const arg = f => process.argv[process.argv.indexOf(f) + 1]
const wt = arg('--worktree')
const brief = readFileSync(arg('--prompt-file'), 'utf8')
const git = (...a) => execFileSync('git', ['-C', wt, '-c', 'user.name=e2e', '-c', 'user.email=e2e@t', ...a])
const commit = msg => (git('add', '-A'), git('commit', '-q', '-m', msg))
const impl = join(wt, ${JSON.stringify(IMPL)})
const verdict = v => console.log('KERNEL_REVIEW_VERDICT ' + JSON.stringify({ bypassCaseId: ${JSON.stringify(CASE_ID)}, ...v }))
console.log('[dispatch-worker] DONE status=clean exit=0')
if (brief.startsWith('# Kernel review auto-revision')) {
  writeFileSync(impl, ${JSON.stringify(FIXED)})
  commit('fix: reject the counterexample')
} else if (readFileSync(impl, 'utf8') === ${JSON.stringify(FIXED)}) {
  for (const dir of ['corpus', 'pin-signatures']) mkdirSync(join(wt, 'tests/parity', dir), { recursive: true })
  const pin = { id: ${JSON.stringify(CASE_ID)}, side: 'fp', expected: { confirmed: false } }
  writeFileSync(join(wt, 'tests/parity/corpus/${CASE_ID}.json'), JSON.stringify(pin))
  const sig = { id: ${JSON.stringify(CASE_ID)}, signature: 'alpha/boundary' }
  writeFileSync(join(wt, 'tests/parity/pin-signatures/${CASE_ID}.json'), JSON.stringify(sig))
  commit('test: pin ${CASE_ID}\\n\\nAuthor-model: claude-opus-5-5')
  verdict({ verdict: 'pass', summary: 'zero boundary pinned' })
} else {
  verdict({ verdict: 'reject', summary: 'zero accepted', counterexample: 'boundary-class probe confirmed' })
}
`
/** The gate argv the chain runs in the branch worktree -> the real checker rooted there. */
const CHECK_WRAPPER = `import { spawnSync } from 'node:child_process'
const argv = [${JSON.stringify(CHECKER)}, ...process.argv.slice(2), '--root', process.cwd()]
process.exitCode = spawnSync(process.execPath, argv, { stdio: 'inherit' }).status ?? 1
`

function setup(t: TestContext, worker = DISPATCH_WORKER) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-krv-e2e-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const wt = join(root, 'wt', 'feat')
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    GIT_AUTHOR_NAME: 'krv-e2e',
    GIT_AUTHOR_EMAIL: 'krv-e2e@test.local',
    GIT_COMMITTER_NAME: 'krv-e2e',
    GIT_COMMITTER_EMAIL: 'krv-e2e@test.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_GATE_STATE_DIR: join(root, 'state'),
    KOVO_STATE_DIR: join(root, 'state'),
    CI: '',
    KOVO_POOL_OFF: '',
  }
  for (const k of [
    'GIT_DIR',
    'GIT_WORK_TREE',
    'GIT_INDEX_FILE',
    'KOVO_SSH_BIN',
    'KOVO_COMPUTE_POOL',
  ])
    delete env[k]
  const git = (cwd: string, ...args: string[]) => {
    const r = spawnSync('git', args, { cwd, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const write = (cwd: string, file: string, body: string) => {
    mkdirSync(dirname(join(cwd, file)), { recursive: true })
    writeFileSync(join(cwd, file), body)
  }
  mkdirSync(repo)
  git(repo, 'init', '-q', '-b', 'main')
  // A pool-served repo (placement reads POOL_REPO_GENESIS from the object store).
  git(repo, 'fetch', '-q', '--no-tags', REPO_ROOT, pjp.POOL_REPO_GENESIS)
  write(repo, 'tsconfig.json', readFileSync(join(REPO_ROOT, 'tsconfig.json'), 'utf8'))
  write(repo, 'scripts/kernel-manifest.json', JSON.stringify({ version: 1, files: [IMPL] }))
  write(repo, 'scripts/dispatch-worker.mjs', worker)
  write(repo, 'scripts/check-kernel-review.ts', CHECK_WRAPPER)
  write(repo, IMPL, fn('>'))
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'base')
  const base = git(repo, 'rev-parse', 'HEAD')
  git(repo, 'worktree', 'add', '-q', '-b', 'agents/feat', wt, 'main')
  write(wt, IMPL, fn('!=='))
  git(wt, 'add', '-A')
  git(wt, 'commit', '-q', '-m', 'feat: kernel change')
  const job: { localWorktree: string; kernelReviewRevisionsUsed?: number } & Record<
    string,
    unknown
  > = {
    stream: 'feat',
    mode: 'implement',
    branch: 'agents/feat',
    localWorktree: wt,
    baseSha: base,
  }
  return { root, repo, env, git, job }
}
type Setup = ReturnType<typeof setup>

/** Loopback ssh / scp: run locally with HOME=<remoteHome>; the fixed pool probe pins NODE idle, local half loaded. */
function poolNodeEnv(s: Setup): NodeJS.ProcessEnv {
  const remoteHome = join(s.root, 'remote-home')
  mkdirSync(join(remoteHome, 'guardian-lab'), { recursive: true })
  s.git(s.root, 'clone', '-q', s.repo, join(remoteHome, 'guardian-lab', 'repo'))
  const bin = join(s.root, 'bin')
  mkdirSync(bin)
  const strip =
    'while [[ $# -gt 0 ]]; do case "$1" in -o) shift 2 ;; --) shift; break ;; -*) shift ;; *) break ;; esac; done'
  const shims = {
    ssh: `#!/usr/bin/env bash
set -euo pipefail
${strip}
shift; SCRIPT="$*"
HOME=${JSON.stringify(remoteHome)} /bin/sh -c "$SCRIPT"
`,
    scp: `#!/usr/bin/env bash
set -euo pipefail
${strip}
cp "\${1#*:}" "\${2#*:}"
`,
  }
  for (const [name, body] of Object.entries(shims)) {
    writeFileSync(join(bin, name), body)
    chmodSync(join(bin, name), 0o755)
  }
  return {
    ...s.env,
    KOVO_COMPUTE_POOL: `local,${NODE}`,
    KOVO_POOL_PROBE_FIXTURE: probeFixture({ local: HALF_LOADED_PROBE, [NODE]: IDLE_PROBE }),
    KOVO_SSH_BIN: join(bin, 'ssh'),
    KOVO_SCP_BIN: join(bin, 'scp'),
    KOVO_POOL_LEASES_PATH: join(s.root, 'pool-leases.json'),
    KOVO_REMOTE_REPO_DIR: '~/guardian-lab/repo',
  }
}

/**
 * The real chain in its own child process (it is synchronous end to end), so the four independent placements overlap;
 * the job the chain mutated (e.g. `kernelReviewRevisionsUsed`) is copied back onto `s.job`.
 */
async function runChain(t: TestContext, s: Setup, env: NodeJS.ProcessEnv) {
  const { r, log, job } = await runKernelReviewChainInChild(t, s.root, {
    job: s.job,
    repoRoot: s.repo,
    env,
  })
  Object.assign(s.job, job)
  return { r: r as { ok: boolean; reason?: string }, log }
}

const placements = [
  {
    where: 'dispatcher host (pool off)',
    host: 'local',
    env: (s: Setup) => ({ ...s.env, KOVO_POOL_OFF: '1' }),
  },
  { where: 'pool node (remote-exec over ssh shim)', host: NODE, env: poolNodeEnv },
]

// Every case owns its temp root (repo, worktree, state dir, pool leases, remote home), so all four overlap.
describe('kernel review real-transport placements', { concurrency: true }, () => {
  describe(
    'kernel review auto-revise over real session processes (local and pool-node placement)',
    { concurrency: true },
    () => {
      for (const p of placements) {
        test(`${p.where}: structured rejection -> one author revision -> fresh review passes`, async t => {
          const s = setup(t)
          const { r, log } = await runChain(t, s, p.env(s))
          assert.equal(r.ok, true, `${r.reason ?? ''}\n${log}`)
          const placed = log.split('\n').filter(l => l.includes('POST_JOB_PLACEMENT job=feat'))
          assert.equal(placed.length, 3, log)
          for (const l of placed) assert.ok(l.includes(`kind=kernel-review host=${p.host} `), l)
          assert.match(log, /KERNEL_REVIEW_AUTO_REVISE job=feat attempt=1\/1/)
          assert.match(
            log,
            /KERNEL_REVIEW_REVISED job=feat head=[0-9a-f]{12} \(memo bypassed; fresh reviewer\)/,
          )
          assert.match(log, /pass=fresh-after-revision/)
          assert.match(log, /KERNEL_REVIEW_PASS job=feat files=1/)
          assert.equal(s.job.kernelReviewRevisionsUsed, 1)
          assert.deepEqual(s.git(s.repo, 'log', '--format=%s', 'main..agents/feat').split('\n'), [
            `review: pin ${CASE_ID}`,
            'fix: reject the counterexample',
            'feat: kernel change',
          ])
          assert.equal(
            s.git(s.job.localWorktree, 'rev-parse', 'HEAD'),
            s.git(s.repo, 'rev-parse', 'agents/feat'),
          )
          // Host custody (pmr-c6f6181c9eb0): only the passing fresh review's range is recorded; the worker and author
          // revision commits sit at or below `from`, so the landing gate never counts them as reviewer output.
          const ledger = join(s.env.KOVO_STATE_DIR as string, 'kernel-reviewer-sessions.jsonl')
          const sessions = readFileSync(ledger, 'utf8')
            .trim()
            .split('\n')
            .map(l => JSON.parse(l))
          assert.deepEqual(sessions, [
            {
              branch: 'agents/feat',
              from: s.git(s.repo, 'rev-parse', 'agents/feat~1'),
              to: s.git(s.repo, 'rev-parse', 'agents/feat'),
            },
          ])
        })
      }
    },
  )

  describe(
    'host review commit over real session processes (pmr-cb60ece2b3f8: local and pool-node parity)',
    { concurrency: true },
    () => {
      for (const p of placements) {
        test(`${p.where}: reject + pass verdict lines and a committed pin reach the host`, async t => {
          const s = setup(t, VERDICT_WORKER)
          const { r, log } = await runChain(t, s, p.env(s))
          assert.equal(r.ok, true, `${r.reason ?? ''}\n${log}`)
          const placed = log.split('\n').filter(l => l.includes('POST_JOB_PLACEMENT job=feat'))
          assert.equal(placed.length, 3, log)
          for (const l of placed) assert.ok(l.includes(`kind=kernel-review host=${p.host} `), l)
          assert.match(log, /KERNEL_REVIEW_AUTO_REVISE job=feat attempt=1\/1/)
          assert.match(log, new RegExp(`KERNEL_REVIEW_HOST_COMMIT job=feat case=${CASE_ID} sha=`))
          assert.match(log, /KERNEL_REVIEW_PASS job=feat files=1/)
          assert.deepEqual(s.git(s.repo, 'log', '--format=%s', 'main..agents/feat').split('\n'), [
            `review: independent kernel review pin ${CASE_ID}`,
            `test: pin ${CASE_ID}`,
            'fix: reject the counterexample',
            'feat: kernel change',
          ])
          const trailers = s.git(
            s.repo,
            'log',
            '-1',
            '--format=%(trailers:only,unfold)',
            'agents/feat',
          )
          assert.match(
            trailers,
            new RegExp(`^Reviewed-by: ${krv.KERNEL_REVIEW_MODEL} ${CASE_ID}$`, 'm'),
          )
        })
      }
    },
  )
})
