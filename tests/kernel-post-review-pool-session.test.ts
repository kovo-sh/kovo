/**
 * DEVBOX-LOAD: a: the async R3-05 kernel post-review's reviewer session (the redblue loop's dispatch-worker) runs on a
 * pool node through the gate's own pick / remote-exec / release wire (`KOVO_R305_POOL_SCHEDULER_BIN` stand-in), never
 * on the dispatch host:
 *   - the reviewer argv reaches the node inside the remote-exec command and runs in the node's checkout; the node's
 *     verdict file and stdout come back, so a rejection files the same `review_done R305_REJECTED` + P0 rows;
 *   - no pool node for the session is `review_error { transport_failed }`: no reviewer spawn, no verdict, no P0;
 *   - an approving reviewer's commit is pulled back and fast-forwards the host worktree: the loop's own approval
 *     gates (corpus case + pin signature, trailers, check-kernel-review closure, pool preflight) approve it;
 *   - settled review worktrees are pruned, in-flight ones kept.
 * Real git, the real check-kernel-review.ts, the real `kernel-post-merge-review.mts run` child, the real redblue loop
 * and the real node-side driver; only the pool scheduler and the reviewer session are stand-ins.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { runPostMergeKernelLane } from '../scripts/lib/kernel-async-post-review.mts'
import {
  pruneSettledReviewWorktrees,
  runPooledRedblue,
} from '../scripts/lib/kernel-post-review-pool-session.mts'
import { schedulerPool } from '../scripts/lib/post-land-pool-verifier.mts'
import {
  type LedgerRecord,
  appendLedger,
  ledgerPath,
} from '../scripts/lib/post-merge-review-ledger.mts'
import { withKernelReviewerHost } from './helpers/review-host-unit.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CHILD = join(REPO_ROOT, 'scripts/lib/kernel-post-merge-review.mts')
const FAKE_POOL = join(REPO_ROOT, 'tests/helpers/fake-pool-scheduler.mts')
const CHECKER = join(REPO_ROOT, 'scripts/check-kernel-review.ts')
const IMPL = 'src/server/kernel/oracles/alpha-oracle.ts'
const FUZZ_TEST = 'tests/kernel-property-fn-fp-fuzzer.test.ts'
/** Per real-process child; a hang guard, not a latency budget. */
const CHILD_HANG_GUARD_MS = 30_000
const CHECK_WRAPPER = `import { spawnSync } from 'node:child_process'
const argv = [${JSON.stringify(CHECKER)}, ...process.argv.slice(2), '--root', process.cwd()]
process.exitCode = spawnSync(process.execPath, argv, { stdio: 'inherit' }).status ?? 1
`
/**
 * Scheduler stand-in that answers the first `PLACE_FIRST` picks like fake-pool-scheduler and then `local` (no remote
 * node); its remote-exec runs the command in a real detached worktree at `--base-ref` and pulls a moved HEAD back as
 * `refs/heads/kovo-remote/<job>` (the real transport's `resultSha` / `resultBranch`).
 */
const POOL_STAND_IN = `import { spawnSync } from 'node:child_process'
import { appendFileSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
const argv = process.argv.slice(2)
const flag = n => argv[argv.indexOf(n) + 1]
const log = process.env.KOVO_FAKE_POOL_LOG
appendFileSync(log, JSON.stringify(argv) + '\\n')
const out = v => process.stdout.write(JSON.stringify(v) + '\\n')
const picks = readFileSync(log, 'utf8').split('\\n').filter(l => l.startsWith('["pick"')).length
if (argv[0] === 'pick') {
  const remote = picks <= Number(process.env.PLACE_FIRST ?? '99')
  out(remote ? { action: 'place', node: 'pull-node', host: 'pull-node', leaseId: null }
    : { action: 'place', node: 'local', host: 'local', leaseId: null })
} else if (argv[0] === 'release') out({ released: true })
else if (argv[0] === 'remote-exec') {
  const repo = flag('--repo')
  const dir = join(mkdtempSync(join(tmpdir(), 'kovo-pull-node-')), 'wt')
  const git = (...a) => spawnSync('git', ['-C', repo, ...a], { encoding: 'utf8' })
  git('worktree', 'add', '--detach', '-q', dir, flag('--base-ref'))
  const base = git('rev-parse', flag('--base-ref')).stdout.trim()
  const r = spawnSync('bash', ['-c', flag('--cmd')], { cwd: dir, stdio: ['ignore', 2, 2] })
  const head = spawnSync('git', ['-C', dir, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).stdout.trim()
  git('worktree', 'remove', '--force', '--force', dir)
  const res = { ok: r.status === 0, host: flag('--host') }
  if (head && head !== base) {
    const branch = 'kovo-remote/' + flag('--job-name')
    git('update-ref', 'refs/heads/' + branch, head)
    Object.assign(res, { resultSha: head, resultBranch: branch })
  }
  out(res)
}
`

type Row = Record<string, unknown> & { kind: string; reviewId?: string }

function sandbox(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-r305-pool-session-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const [repo, state, home] = ['repo', 'state', 'home'].map(d => join(root, d))
  for (const d of [state, home]) mkdirSync(d, { recursive: true })
  const poolLog = join(root, 'pool.jsonl')
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    ...{ GIT_AUTHOR_NAME: 'r305', GIT_AUTHOR_EMAIL: 'r305@test.local' },
    ...{ GIT_COMMITTER_NAME: 'r305', GIT_COMMITTER_EMAIL: 'r305@test.local' },
    ...{ GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1', HOME: home },
    ...{ KOVO_STATE_DIR: state, KOVO_GATE_STATE_DIR: state, KOVO_FAKE_POOL_LOG: poolLog },
    KOVO_R305_POOL_SCHEDULER_BIN: FAKE_POOL,
    KOVO_WORKER_MEM_CAP: '0',
  }
  for (const k of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'NODE_TEST_CONTEXT']) delete env[k]
  for (const k of ['KOVO_COMPUTE_POOL', 'CI', 'KOVO_REDBLUE_LOG_DIR']) delete env[k]
  Object.assign(env, withKernelReviewerHost(t, env))
  const git = (cwd: string, ...args: string[]) => {
    const r = spawnSync('git', args, { cwd, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const write = (cwd: string, file: string, body: string) => {
    mkdirSync(dirname(join(cwd, file)), { recursive: true })
    writeFileSync(join(cwd, file), body)
  }
  const fn = (op: string) => `export function alpha(n: number): boolean {\n  return n ${op} 0\n}\n`
  mkdirSync(repo)
  git(repo, 'init', '-q', '-b', 'main')
  write(repo, 'scripts/kernel-manifest.json', JSON.stringify({ version: 1, files: [IMPL] }))
  write(repo, 'scripts/check-kernel-review.ts', CHECK_WRAPPER)
  write(repo, 'scripts/worker-gate.sh', 'exit 0\n')
  write(repo, FUZZ_TEST, "import { test } from 'node:test'\ntest('fp fuzz stand-in', () => {})\n")
  write(repo, IMPL, fn('>'))
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'base')
  const wt = join(root, 'wt', 'feat-a')
  const branch = 'agents/feat-a'
  git(repo, 'worktree', 'add', '-q', '-b', branch, wt, 'main')
  write(wt, IMPL, fn('>='))
  git(wt, 'add', '-A')
  git(wt, 'commit', '-q', '-m', 'feat: kernel boundary >=')
  const job = {
    stream: 'feat-a',
    branch,
    localWorktree: wt,
    baseSha: git(repo, 'rev-parse', 'main'),
  }
  const lines: string[] = []
  const lane = runPostMergeKernelLane(job, { repoRoot: repo, env, say: l => void lines.push(l) })
  assert.ok(lane.ok && lane.postReviewId, lines.join('\n'))
  const pending = git(repo, 'rev-parse', branch)
  git(repo, 'merge', '-q', '--no-ff', '-m', `Merge ${branch} (merge batch)`, branch)
  const m = git(repo, 'rev-parse', 'HEAD')
  const id = lane.postReviewId
  const marker = join(root, 'reviewer-ran.json')
  /** A reviewer stand-in: records where / how it ran, then runs `body` (verdict file path in `vf`). */
  const reviewer = (body: string) => {
    const file = join(root, 'reviewer.mjs')
    writeFileSync(
      file,
      `import { appendFileSync, readFileSync, writeFileSync } from 'node:fs'
import { execFileSync } from 'node:child_process'
const argv = process.argv.slice(2)
const vf = process.env.KOVO_REDBLUE_VERDICT_FILE
const prompt = readFileSync(argv[argv.indexOf('--prompt-file') + 1], 'utf8')
appendFileSync(${JSON.stringify(marker)}, JSON.stringify({ cwd: process.cwd(), argv, vf,
  promptVerdict: /^VERDICT_FILE: (.*)$/m.exec(prompt)?.[1] ?? null, remote: process.env.KOVO_REDBLUE_ROLE }) + '\\n')
${body}
`,
    )
    return file
  }
  const ran = (): Array<Record<string, unknown>> =>
    existsSync(marker)
      ? readFileSync(marker, 'utf8')
          .split('\n')
          .filter(Boolean)
          .map(l => JSON.parse(l) as Record<string, unknown>)
      : []
  const pool = (): string[][] =>
    existsSync(poolLog)
      ? readFileSync(poolLog, 'utf8')
          .split('\n')
          .filter(Boolean)
          .map(l => JSON.parse(l) as string[])
      : []
  const runChild = (extra: NodeJS.ProcessEnv) => {
    const args = ['run', '--review-id', id, '--pending-sha', pending]
    args.push('--base', git(repo, 'rev-parse', `${m}^1`), '--head', m)
    const p = spawnSync(
      process.execPath,
      [CHILD, ...args, '--repo-dir', repo, '--state-dir', state],
      {
        cwd: repo,
        env: { ...env, ...extra },
        encoding: 'utf8',
        timeout: CHILD_HANG_GUARD_MS,
      },
    )
    const ledger = join(state, 'post-merge-reviews.jsonl')
    const rows = existsSync(ledger)
      ? readFileSync(ledger, 'utf8')
          .split('\n')
          .filter(Boolean)
          .map(l => JSON.parse(l) as Row)
      : []
    return { status: p.status, stderr: p.stderr, rows }
  }
  return { root, repo, home, env, git, id, m, pending, reviewer, ran, pool, runChild, poolLog }
}

const REJECTING = `writeFileSync(vf, JSON.stringify({ verdict: 'REJECTED', findings: [{ file: 'src/server/kernel/oracles/alpha-oracle.ts',
  line: 2, invariant: 'clean twin never confirms', probeClass: 'boundary', summary: 'zero admitted on the node' }] }))
console.log('[dispatch-worker] DONE status=clean exit=0 mode=implement')
`

test('the reviewer argv runs on the pool node through remote-exec; its node verdict files the same rejection', t => {
  const s = sandbox(t)
  const bin = s.reviewer(REJECTING)
  const r = s.runChild({ KOVO_REDBLUE_DISPATCH_BIN: bin })
  assert.equal(r.status, 1, r.stderr)
  const [session, ...more] = s.ran()
  assert.equal(more.length, 0, 'one reviewer session')
  // Ran in the node's checkout (fake-pool-scheduler: a `git archive` temp dir), never the host's review worktree.
  assert.match(String(session?.cwd), /kovo-fake-node-/)
  assert.ok(!String(session?.cwd).includes(join('.cache', 'kovo', 'r305-post-merge')))
  const argv = session?.argv as string[]
  assert.deepEqual(argv.slice(0, 4), ['--tier', 'standard', '--mode', 'implement'])
  assert.equal(argv[argv.indexOf('--worktree') + 1], session?.cwd)
  assert.ok(argv.includes('--no-preamble') && argv.includes('--prompt-cache-ttl'), argv.join(' '))
  // The host-built prompt names the node's verdict file, which is the one the session got.
  assert.equal(session?.promptVerdict, session?.vf)
  assert.match(String(session?.vf), /r305-session-[0-9a-f]+\/verdict\.json$/)
  const execs = s.pool().filter(a => a[0] === 'remote-exec')
  assert.equal(execs.length, 2, 'fuzz + reviewer session')
  const cmd = execs[1]![execs[1]!.indexOf('--cmd') + 1]!
  assert.match(cmd, /kernel-post-review-node-session\.mts/)
  assert.ok(cmd.includes(bin), 'the reviewer argv rides the remote command')
  const done = r.rows.find(x => x.kind === 'review_done')
  assert.equal(done?.verdict, 'R305_REJECTED', JSON.stringify(r.rows))
  assert.equal(done?.openP0, 1)
  assert.equal(done?.tier, 'opus')
  const p0 = r.rows.filter(x => x.kind === 'finding')
  assert.equal(p0.length, 1)
  assert.equal(p0[0]?.file, IMPL)
  assert.match(String(p0[0]?.proof), /zero admitted on the node/)
  assert.deepEqual(
    r.rows.slice(-3).map(x => x.kind),
    ['finding', 'review_done', 'findings_filed'],
  )
  // Settled: its review worktree is pruned.
  assert.match(r.stderr, /R305_POST_MERGE_PRUNED worktrees=1/)
})

test('no pool node for the reviewer session is review_error transport_failed: no spawn, no verdict, no P0', t => {
  const s = sandbox(t)
  const bin = s.reviewer(REJECTING)
  const standIn = join(s.root, 'pool-stand-in.mjs')
  writeFileSync(standIn, POOL_STAND_IN)
  // The pre-round fuzz is placed (pick 1); the reviewer session finds no remote node.
  const r = s.runChild({
    KOVO_REDBLUE_DISPATCH_BIN: bin,
    KOVO_R305_POOL_SCHEDULER_BIN: standIn,
    PLACE_FIRST: '1',
  })
  assert.equal(r.status, 1, r.stderr)
  assert.deepEqual(s.ran(), [], 'the reviewer never ran, here or anywhere')
  assert.equal(s.pool().filter(a => a[0] === 'remote-exec').length, 1, 'only the fuzz ran')
  const err = r.rows.find(x => x.kind === 'review_error')
  assert.equal(err?.errorClass, 'transport_failed', JSON.stringify(r.rows))
  assert.match(String(err?.reason), /^pool reviewer session: pick returned no remote placement/)
  assert.ok(!r.rows.some(x => x.kind === 'review_done' || x.kind === 'finding'))
  assert.doesNotMatch(r.stderr, /R305_POST_MERGE_REJECTED|auth/)
})

test('a signal-killed host tar is an infra fault (transport_failed), never a shipped session or a verdict', t => {
  const s = sandbox(t)
  const bin = s.reviewer(REJECTING)
  // A `tar` on PATH that dies by SIGKILL when packing the session tarball (every other tar call is the real one):
  // the exit has no status, so it must fail closed, never pass.
  const realTar = spawnSync('sh', ['-c', 'command -v tar'], { encoding: 'utf8' }).stdout.trim()
  const shimDir = join(s.root, 'shim')
  mkdirSync(shimDir)
  const shim = `#!/bin/sh
case " $* " in *' kernel-post-review-node-session.mts '*) kill -KILL $$ ;; esac
exec ${realTar} "$@"
`
  writeFileSync(join(shimDir, 'tar'), shim, { mode: 0o755 })
  const r = s.runChild({ KOVO_REDBLUE_DISPATCH_BIN: bin, PATH: `${shimDir}:${s.env.PATH ?? ''}` })
  assert.equal(r.status, 1, r.stderr)
  assert.deepEqual(s.ran(), [], 'the reviewer never ran, here or anywhere')
  const err = r.rows.find(x => x.kind === 'review_error')
  assert.equal(err?.errorClass, 'transport_failed', JSON.stringify(r.rows))
  assert.match(String(err?.reason), /^pool reviewer session: tar: killed by SIGKILL/)
  assert.ok(!r.rows.some(x => x.kind === 'review_done' || x.kind === 'finding'))
})

test('an approving reviewer commit is pulled back from the node and passes the loop approval gates', async t => {
  const s = sandbox(t)
  const bypass = `${s.id}-fp`
  const bin = s.reviewer(`const corpus = 'tests/parity/corpus/${bypass}.json'
const pin = 'tests/parity/pin-signatures/${bypass}.json'
execFileSync('mkdir', ['-p', 'tests/parity/corpus', 'tests/parity/pin-signatures'])
writeFileSync(corpus, JSON.stringify({ id: '${bypass}', side: 'fp', expected: { confirmed: false } }))
writeFileSync(pin, JSON.stringify({ id: '${bypass}', signature: 'stand-in-signature' }))
execFileSync('git', ['add', corpus, pin])
// The in-process scheduler's children inherit the test runner's env (no sandbox identity): commit with its own.
execFileSync('git', ['-c', 'user.name=r305', '-c', 'user.email=r305@test.local', 'commit', '-q', '-m', 'test(parity): pin ${bypass}\\n\\nReviewed-by: claude-opus-5-5 ${bypass}\\nCloses-post-review: ${s.id}'])
writeFileSync(vf, JSON.stringify({ verdict: 'APPROVED', findings: [] }))
console.log('[dispatch-worker] DONE status=clean exit=0 mode=implement')
`)
  const standIn = join(s.root, 'pool-stand-in.mjs')
  writeFileSync(standIn, POOL_STAND_IN)
  const wt = join(s.root, 'close-wt')
  s.git(s.repo, 'worktree', 'add', '-q', '-b', 'agents/r305-close-t', wt, s.m)
  const env = { ...s.env, KOVO_REDBLUE_DISPATCH_BIN: bin, KOVO_R305_POOL_SCHEDULER_BIN: standIn }
  // In process: the scheduler children inherit this process's env.
  const prior = process.env.KOVO_FAKE_POOL_LOG
  process.env.KOVO_FAKE_POOL_LOG = s.poolLog
  t.after(() => {
    if (prior === undefined) delete process.env.KOVO_FAKE_POOL_LOG
    else process.env.KOVO_FAKE_POOL_LOG = prior
  })
  const argv = [
    '--worktree',
    wt,
    '--base',
    s.git(s.repo, 'rev-parse', `${s.m}^1`),
    '--bypass-id',
    bypass,
  ]
  argv.push(
    '--review-id',
    s.id,
    '--max-rounds',
    '1',
    '--max-fuzz-fixes',
    '0',
    '--fuzz-attested',
    s.m,
  )
  argv.push('--log-dir', join(s.root, 'loop-log'))
  const said: string[] = []
  const res = await runPooledRedblue({
    argv,
    env,
    pool: schedulerPool(s.repo, standIn),
    say: l => void said.push(l),
  })
  assert.deepEqual(res, { status: 'approved', exit: 0, transportFault: null }, said.join('\n'))
  const [session] = s.ran()
  assert.match(String(session?.cwd), /kovo-pull-node-/)
  const head = s.git(wt, 'log', '-1', '--format=%B')
  assert.match(head, new RegExp(`Closes-post-review: ${s.id}`))
  assert.equal(s.git(wt, 'rev-parse', 'HEAD^'), s.m, 'fast-forwarded onto M')
  assert.equal(s.git(s.repo, 'branch', '--list', 'kovo-remote/*'), '', 'pull-back ref dropped')
  const execs = s.pool().filter(a => a[0] === 'remote-exec')
  assert.equal(execs.length, 2, 'reviewer session + approval preflight, both on the pool')
  assert.match(execs[1]![execs[1]!.indexOf('--cmd') + 1]!, /worker-gate\.sh --preflight/)
})

test('a placed session whose pool wait cut its clock and then timed out is transport_failed, never review_failed', async t => {
  const s = sandbox(t)
  // A reviewer that would outlive any clock: only the node driver's timeout ends it.
  const bin = s.reviewer('await new Promise(done => setTimeout(done, 60_000))\n')
  const standIn = join(s.root, 'pool-stand-in.mjs')
  writeFileSync(standIn, POOL_STAND_IN)
  const wt = join(s.root, 'late-wt')
  s.git(s.repo, 'worktree', 'add', '-q', '--detach', wt, s.m)
  const env = { ...s.env, KOVO_REDBLUE_DISPATCH_BIN: bin, KOVO_R305_POOL_SCHEDULER_BIN: standIn }
  const prior = process.env.KOVO_FAKE_POOL_LOG
  process.env.KOVO_FAKE_POOL_LOG = s.poolLog
  t.after(() => {
    if (prior === undefined) delete process.env.KOVO_FAKE_POOL_LOG
    else process.env.KOVO_FAKE_POOL_LOG = prior
  })
  // The pick is the pool wait: it spends all but ~1.5s of the session's 60s --dispatch-timeout-ms.
  const base = schedulerPool(s.repo, standIn)
  let waitedMs = 0
  const pool = {
    ...base,
    now: () => Date.now() + waitedMs,
    scheduler: (args: readonly string[]) => {
      if (args[0] === 'pick') waitedMs += 58_500
      return base.scheduler(args)
    },
  }
  const argv = ['--worktree', wt, '--base', s.git(s.repo, 'rev-parse', `${s.m}^1`)]
  argv.push('--bypass-id', `${s.id}-fp`, '--review-id', s.id, '--max-rounds', '1')
  argv.push('--max-fuzz-fixes', '0', '--fuzz-attested', s.m, '--dispatch-timeout-ms', '60000')
  argv.push('--log-dir', join(s.root, 'loop-log'))
  const said: string[] = []
  const res = await runPooledRedblue({ argv, env, pool, say: l => void said.push(l) })
  assert.equal(s.ran().length, 1, 'the late-placed session ran on the node')
  assert.notEqual(res.status, 'approved')
  assert.match(
    String(res.transportFault),
    /^session timed out on pull-node after \d+ms of its 60000ms --dispatch-timeout-ms \(pool wait\)$/,
    said.join('\n'),
  )
})

test('pruning removes the run own and settled review worktrees, keeps in-flight ones', t => {
  const s = sandbox(t)
  const root = join(s.home, '.cache', 'kovo', 'r305-post-merge')
  const [busy, done] = [join(root, 'busy-id-100'), join(root, 'done-id-200')]
  s.git(s.repo, 'worktree', 'add', '-q', '--detach', busy, s.m)
  s.git(s.repo, 'worktree', 'add', '-q', '--detach', done, s.m)
  const range = { base: s.m, head: s.m, landed: [s.m], ts: '2026-12-17T00:00:00.000Z' }
  const records: LedgerRecord[] = [
    { kind: 'review_started', reviewId: 'kernel-busy-id', ...range, backstopSec: 1 },
    { kind: 'review_started', reviewId: 'kernel-done-id', ...range, backstopSec: 1 },
    {
      kind: 'review_error',
      gateFailures: [],
      reviewId: 'kernel-done-id',
      ...range,
      reason: 'x',
      errorClass: 'transport_failed',
    },
  ]
  const said: string[] = []
  const own = join(root, 'busy-id-300') // the finished run's own worktree: its review row is still pending
  s.git(s.repo, 'worktree', 'add', '-q', '--detach', own, s.m)
  const say = (l: string) => void said.push(l)
  appendLedger(ledgerPath(String(s.env.KOVO_GATE_STATE_DIR)), records)
  pruneSettledReviewWorktrees({ repoDir: s.repo, own, env: s.env, say })
  assert.ok(existsSync(busy), said.join('\n'))
  assert.ok(!existsSync(done) && !existsSync(own), said.join('\n'))
  assert.deepEqual(said, ['[kernel-post-merge-review] R305_POST_MERGE_PRUNED worktrees=2'])
})
