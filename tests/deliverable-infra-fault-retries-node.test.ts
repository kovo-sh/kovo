/**
 * A deliverable infra fault retries, never drops the node (QA bug-hunt 791906465, prosecutor P1).
 *
 * The host deliverable gate's typed `deliverable-check-infra-fault` (saturated pool, checker exit 75 / 2: no verdict)
 * used to fold into exit 1 like a real deliverable FAIL, and dag-runner salvageDecision read it as non-transient, so a
 * finished implement node and every DAG dependent were dropped. Now job-done writes it with the declared
 * INFRA_FAULT_EXIT, and the DAG retries it: ONE re-run of the deliverable check on the tip, then ONE landing on a pass.
 * The job-done half drives the real runJobDone with the gate verdict injected; the DAG half the real onDagNodeFailed.
 */
import assert from 'node:assert/strict'
import { execFile, spawnSync, type SpawnSyncReturns } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import { onDagNodeFailed, salvageDecision, type NodeFailure } from '../scripts/lib/dag-runner.mts'
import {
  DELIVERABLE_CHECK_FAILED_DETAIL,
  DELIVERABLE_CHECK_INFRA_FAULT_DETAIL,
  type HostDeliverableVerdict,
} from '../scripts/lib/host-deliverable-gate.mts'
import { JOB_LOG_INFRA_FAULT } from '../scripts/lib/kovo-dispatch-job-log.mts'
import type { GitRun } from '../scripts/lib/landed-on-main.mts'
import { INFRA_FAULT_EXIT } from '../scripts/lib/merge-infra-verdict.mts'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'
import { commit, noCommitsFixture, sh } from './helpers/no-commits-fixture.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const dir = mkdtempSync(join(tmpdir(), 'deliverable-infra-retry-'))
after(() => rmSync(dir, { recursive: true, force: true }))

const plainEnv = Object.fromEntries(
  Object.entries(process.env).filter(
    ([k]) => !k.startsWith('GIT_') && !/^_?KOVO_/.test(k) && k !== 'CI',
  ),
)
const gitIn = (cwd: string, args: string[], env: Record<string, string | undefined> = plainEnv) =>
  spawnSync('git', args, { cwd, encoding: 'utf8', env })
const must = (r: SpawnSyncReturns<string>, what: string) => {
  assert.equal(r.status, 0, `${what}: ${r.stderr}`)
  return r.stdout.trim()
}

// A repo sharing this checkout's objects with main at its HEAD and a one-file branch commit on top (plumbing only).
const repo = join(dir, 'repo')
mkdirSync(repo)
const commonDir = resolve(ROOT, must(gitIn(ROOT, ['rev-parse', '--git-common-dir']), 'common dir'))
const head = must(gitIn(ROOT, ['rev-parse', 'HEAD']), 'HEAD')
must(gitIn(repo, ['init', '-q', '-b', 'scratch']), 'init')
writeFileSync(join(repo, '.git/objects/info/alternates'), `${join(commonDir, 'objects')}\n`)
must(gitIn(repo, ['update-ref', 'refs/heads/main', head]), 'main')
const idx = { ...plainEnv, GIT_INDEX_FILE: join(dir, 'index') }
must(gitIn(repo, ['read-tree', 'main'], idx), 'read-tree')
const blob = must(
  spawnSync('git', ['hash-object', '-w', '--stdin'], { cwd: repo, encoding: 'utf8', input: 'x\n' }),
  'blob',
)
must(
  gitIn(repo, ['update-index', '--add', '--cacheinfo', `100644,${blob},docs/fixture.md`], idx),
  'idx',
)
const tree = must(gitIn(repo, ['write-tree'], idx), 'write-tree')
const author = {
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t',
}
const tip = must(
  gitIn(repo, ['commit-tree', tree, '-p', 'main', '-m', 'fixture'], { ...plainEnv, ...author }),
  'tip',
)
must(gitIn(repo, ['update-ref', 'refs/heads/agents/s1', tip]), 'branch')

const state = join(dir, 'state')
mkdirSync(state)
const env = {
  ...plainEnv,
  KOVO_STATE_DIR: state,
  KOVO_GATE_STATE_DIR: state,
  KOVO_TMPDIR: join(dir, 'tmp'),
  KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
  KOVO_POST_JOB_REMOTE_WAIT_MAX_MS: '0',
}

/** runJobDone on the branch with the deliverable verdict injected: the row it writes. */
async function jobDone(name: string, verdict: HostDeliverableVerdict) {
  const resultsDir = join(dir, `results-${name}`)
  mkdirSync(resultsDir, { recursive: true })
  const ctxFile = join(resultsDir, 'ctx.json')
  const job = {
    stream: 's1',
    mode: 'implement',
    branch: 'agents/s1',
    baseSha: head,
    autoMerge: true,
    deferMerge: true,
  }
  writeFileSync(ctxFile, JSON.stringify({ repoRoot: repo, resultsDir, jobs: { s1: job } }))
  const logFile = join(resultsDir, 'job.log')
  writeFileSync(logFile, '[kovo-dispatch] DONE status=clean exit=0 stream=s1\n')
  // kovo-dispatch-results.mjs ships no declarations: the real job-done entry, loaded untyped.
  const results = (await import(
    new URL('../scripts/lib/kovo-dispatch-results.mjs', import.meta.url).href
  )) as {
    runJobDone: (argv: string[], deps: Record<string, unknown>) => Promise<number>
  }
  await results.runJobDone(['--ctx', ctxFile], {
    env: { ...env, JOB_NAME: 's1', JOB_EXIT: '0', JOB_LOG: logFile, JOB_NODE: 'node-a' },
    stderr: { write: () => true },
    hostDeliverableGate: () => verdict,
  })
  return JSON.parse(readFileSync(join(resultsDir, 's1.json'), 'utf8')) as {
    exit: number
    detail: string | null
    mergePending?: boolean
  }
}

test('job-done: a deliverable infra fault is the declared infra exit; a checker FAIL stays exit 1', async () => {
  const fault = await jobDone('fault', {
    ok: false,
    detail: DELIVERABLE_CHECK_INFRA_FAULT_DETAIL,
    why: 'pool saturated (status null)',
  })
  assert.equal(fault.exit, INFRA_FAULT_EXIT)
  assert.equal(fault.detail, DELIVERABLE_CHECK_INFRA_FAULT_DETAIL)
  assert.equal(fault.mergePending, undefined) // never landed without a verdict
  const red = await jobDone('fail', {
    ok: false,
    detail: DELIVERABLE_CHECK_FAILED_DETAIL,
    why: 'exit=1',
  })
  assert.equal(red.exit, 1)
  assert.equal(red.detail, DELIVERABLE_CHECK_FAILED_DETAIL)
})

const BASE = 'b'.repeat(40)
const TIP = 'a'.repeat(40)
const factGit: GitRun = args => {
  if (args[0] === 'rev-parse') return { status: 0, stdout: `${TIP}\n`, stderr: '' }
  if (args[0] === 'rev-list') return { status: 0, stdout: '2\n', stderr: '' }
  return { status: 128, stdout: '', stderr: `unexpected git ${args.join(' ')}` }
}

/** A failed `s1` node with a dependent `s2`, its row carrying the deliverable infra fault. */
function dagFixture(name: string, resumed: { exit: number; detail: string | null } | null) {
  const lines: string[] = []
  const calls: string[] = []
  const failure: NodeFailure = {
    exit: INFRA_FAULT_EXIT,
    detail: DELIVERABLE_CHECK_INFRA_FAULT_DETAIL,
    branch: 'agents/s1',
    baseSha: BASE,
    landedOnMainline: false,
    verdict: null,
    land: async () => {
      calls.push('land')
      return { exit: 0, detail: null }
    },
    resumeJobDone: resumed
      ? async () => {
          calls.push('resume')
          return resumed
        }
      : null,
  }
  const deps = {
    nodes: [
      { id: 's1', dependsOn: [] },
      { id: 's2', dependsOn: ['s1'] },
    ],
    runId: () => 'run-1',
    git: factGit,
    env: { KOVO_STATE_DIR: join(dir, `dag-${name}`), HOME: dir },
    say: (l: string) => void lines.push(l),
  }
  return { failure, deps, lines, calls }
}

test('dag: a deliverable infra fault is a transient retry, never a drop', () => {
  const land = async () => ({ exit: 0, detail: null })
  assert.deepEqual(salvageDecision({ detail: DELIVERABLE_CHECK_INFRA_FAULT_DETAIL, land }, 2), {
    kind: 'retry',
    reason: `transient:${DELIVERABLE_CHECK_INFRA_FAULT_DETAIL}`,
  })
  // A real checker verdict stays final.
  assert.equal(salvageDecision({ detail: DELIVERABLE_CHECK_FAILED_DETAIL, land }, 2).kind, 'skip')
})

test('dag: the node and its dependents are kept: the resumed job-done chain lands, node ok', async () => {
  const fx = dagFixture('pass', { exit: 0, detail: null })
  const out = await onDagNodeFailed('s1', fx.failure, fx.deps)
  assert.deepEqual(out, { exit: 0, detail: null, salvaged: true })
  // job-done resumes at the deliverable step and lands through its own first-pass path: never the bare land()
  assert.deepEqual(fx.calls, ['resume'])
  const log = fx.lines.join('\n')
  assert.match(log, /downstream=1 .*salvage=retry:transient:deliverable-check-infra-fault/)
  assert.match(
    log,
    /DELIVERABLE_INFRA_SALVAGE_RETRY id=s1 branch=agents\/s1 sha=a{12} .*job-done resumed/,
  )
})

test('dag: a resumed FAIL, a second fault, or no resume wired never lands (fail closed)', async () => {
  const red = dagFixture('red', { exit: 1, detail: DELIVERABLE_CHECK_FAILED_DETAIL })
  assert.deepEqual(await onDagNodeFailed('s1', red.failure, red.deps), {
    exit: 1, // the resumed chain named a verdict: the branch's FAIL
    detail: DELIVERABLE_CHECK_FAILED_DETAIL,
    salvaged: false,
  })
  assert.deepEqual(red.calls, ['resume'])
  const again = dagFixture('again', {
    exit: INFRA_FAULT_EXIT,
    detail: DELIVERABLE_CHECK_INFRA_FAULT_DETAIL,
  })
  assert.deepEqual(await onDagNodeFailed('s1', again.failure, again.deps), {
    exit: INFRA_FAULT_EXIT,
    detail: DELIVERABLE_CHECK_INFRA_FAULT_DETAIL,
    salvaged: false,
  })
  assert.deepEqual(again.calls, ['resume'])
  const unwired = dagFixture('unwired', null)
  assert.deepEqual(await onDagNodeFailed('s1', unwired.failure, unwired.deps), {
    exit: INFRA_FAULT_EXIT,
    detail: DELIVERABLE_CHECK_INFRA_FAULT_DETAIL,
    salvaged: false,
  })
  assert.deepEqual(unwired.calls, [])
  assert.match(
    unwired.lines.join('\n'),
    /DELIVERABLE_INFRA_SALVAGE_RETRY id=s1 .*skipped=resume-unwired/,
  )
})

/**
 * job-done takes a transport exit 0 only when the job log names the worker's exit: worker-exec returns transport exit 0
 * for a failed remote implement worker (its RESCUE marker carries the real exit), so an unreadable or cut log settles
 * as a typed infra fault and never enqueues the rescued WIP. Real `kovo-dispatch.mjs job-done` on a real repo.
 */
const f = noCommitsFixture()
after(() => f.dispose())
sh(f.repo, 'checkout', '-q', 'agents/feat')
commit(f.repo, 'docs/note.txt', 'work\n', 'own commit')
sh(f.repo, 'checkout', '-q', 'main')

let runs = 0
/** Run the hook with transport exit 0 on an auto-merge implement job; `log` null = JOB_LOG is a directory (EISDIR). */
async function hookOnLog(log: string | null) {
  const dir = join(f.root, `run-${(runs += 1)}`)
  const resultsDir = join(dir, 'results')
  mkdirSync(resultsDir, { recursive: true })
  const job = {
    stream: 'feat',
    mode: 'implement',
    branch: 'agents/feat',
    baseSha: f.base,
    localWorktree: join(dir, 'wt'),
    promptFile: f.brief(null),
    out: null,
    autoMerge: true,
    deferMerge: true,
    noPreEnqueueCheck: true, // the merged-tree gate's own check, not under test
  }
  const ctxFile = join(dir, 'ctx.json')
  writeFileSync(ctxFile, JSON.stringify({ repoRoot: f.repo, resultsDir, jobs: { feat: job } }))
  const logFile = log === null ? dir : join(dir, 'job.log')
  if (log !== null) writeFileSync(logFile, log)
  const r = await promisify(execFile)(
    process.execPath,
    [join(ROOT, 'scripts/kovo-dispatch.mjs'), 'job-done', '--ctx', ctxFile],
    {
      cwd: f.repo,
      encoding: 'utf8',
      timeout: 30_000,
      env: hermeticHostEnv(join(dir, 'host'), {
        KOVO_POOL_OFF: '1',
        JOB_NAME: 'feat',
        JOB_LOG: logFile,
        JOB_EXIT: '0',
        JOB_NODE: 'node-a',
      }),
    },
  )
  const row = JSON.parse(readFileSync(join(resultsDir, 'feat.json'), 'utf8'))
  return { exit: row.exit, detail: row.detail, merges: row.mergePending === true, stderr: r.stderr }
}

test('an unreadable log, or one naming no worker exit, is a typed infra fault that never merges', async () => {
  const cut = '[kovo-dispatch] RESCUE exit='
  const cases = [
    [null, /JOB_LOG_INFRA_FAULT job=feat .*EISDIR/],
    ['worker output\n', /JOB_LOG_INFRA_FAULT job=feat .*no RESCUE or DONE marker/],
    [cut, /JOB_LOG_INFRA_FAULT job=feat .*no RESCUE or DONE marker/],
  ] as const
  const rows = await Promise.all(cases.map(([log]) => hookOnLog(log)))
  for (const [i, r] of rows.entries()) {
    assert.deepEqual([r.exit, r.detail, r.merges], [INFRA_FAULT_EXIT, JOB_LOG_INFRA_FAULT, false])
    assert.match(r.stderr, cases[i]![1])
  }
})

test('an unparsable RESCUE exit falls back to the exit DONE names', async () => {
  const r = await hookOnLog(
    '[kovo-dispatch] RESCUE exit=? committed=1 handoff_b64=-\n' +
      '[kovo-dispatch] DONE status=failed exit=1 stream=feat mode=implement rescued=1\n',
  )
  assert.deepEqual([r.exit, r.merges], [1, false])
})

test('a readable log with a clean DONE still lands', async () => {
  const r = await hookOnLog('worker output\n[kovo-dispatch] DONE status=clean exit=0 stream=feat\n')
  assert.deepEqual([r.exit, r.detail, r.merges], [0, null, true], r.stderr)
})
