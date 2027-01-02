/**
 * TARGET_SYNC resolver repair and early sync, on real git repos.
 *
 *   - A conflicted sync whose resolution fails a static ratchet once is repaired inside the resolver's own lease (the
 *     real pre-merge chain) and lands. A repair that raises the ratchet, or touches a kernel file, is refused.
 *   - A resolver that stays red names the check, the files and a retry command that really relaunches it (real child).
 *   - Landing on a target (the real `runKovoDispatch`, stubbed run-batch) syncs it at once when main changed a file the
 *     target also changed, and not after an unrelated main landing.
 *   - A job that starts again in an old work folder keeps the commits its branch got elsewhere.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { JOB_DONE_RESULT_SCHEMA } from '../scripts/lib/harness-contracts.mts'
import { createEarlyTargetSync } from '../scripts/lib/kovo-dispatch-target-early-sync.mts'
import {
  type Git,
  type ResolverRequest,
  type ResolverRun,
  resolveTargetSyncConflict,
  resolverLease,
  spawnResolverDispatch,
  syncTargetBranch,
  type TargetSync,
} from '../scripts/lib/kovo-dispatch-target-branch.mts'
import {
  checkpointDirtyResumes,
  WORKTREE_CHECKPOINT_EXCLUDES,
} from '../scripts/lib/kovo-dispatch-timeout-rescue.mjs'
import { targetSyncJobDetail } from '../scripts/lib/kovo-dispatch-target-sync-report.mts'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'

const REVIEW_LIB = new URL('../scripts/lib/kovo-dispatch-preflight-review.mjs', import.meta.url)
  .href
const { runPreMergeChain } = await import(REVIEW_LIB)
const DISPATCH = new URL('../scripts/kovo-dispatch.mjs', import.meta.url).href
const { parseDispatchArgs, runKovoDispatch } = await import(DISPATCH)

const TARGET = 'agents/app-a-cutover'
const BASELINE = 'scripts/todo-baseline.json'
const RATCHET = 'todo ratchet'

/** Stand-in gate: the count of TODO in src/*.ts may not exceed the committed baseline (worker-gate's own log shape). */
const GATE = `
import { readdirSync, readFileSync } from 'node:fs'
const todos = readdirSync('src').filter(f => f.endsWith('.ts')).map(f => readFileSync('src/' + f, 'utf8').split('TODO').length - 1)
const have = todos.reduce((a, b) => a + b, 0)
const max = JSON.parse(readFileSync('${BASELINE}', 'utf8')).max
if (have > max) {
  console.log('worker-gate: FAILED_PHASES=static: ${RATCHET}')
  console.log('-- FAIL static: ${RATCHET} (last 1 log lines)')
  console.log('   | src/a.ts: TODO ' + max + ' -> ' + have)
  process.exit(1)
}
`

function fixture(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'target-sync-repair-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const gate = join(root, 'gate.mjs')
  writeFileSync(gate, GATE)
  const noop = JSON.stringify([process.execPath, '-e', ''])
  const env = hermeticHostEnv(join(root, 'host'), {
    KOVO_POOL_OFF: '1',
    KOVO_MANIFEST_REGEN_CMD: noop,
    KOVO_MANIFEST_CHECK_CMD: noop,
    KOVO_PREFLIGHT_GATE_CMD: `${JSON.stringify(process.execPath)} ${JSON.stringify(gate)}`,
  })
  const repo = join(root, 'repo')
  mkdirSync(repo)
  const run: Git = (cwd, args) => {
    const r = spawnSync('git', args, { cwd, env, encoding: 'utf8' })
    return { code: r.status ?? 1, stdout: r.stdout.trim(), stderr: r.stderr.trim() }
  }
  const git = (cwd: string, ...args: string[]) => {
    const r = run(cwd, args)
    assert.equal(r.code, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout
  }
  const commit = (cwd: string, msg: string, files: Record<string, string>) => {
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(dirname(join(cwd, rel)), { recursive: true })
      writeFileSync(join(cwd, rel), text)
    }
    git(cwd, 'add', '-A')
    git(cwd, 'commit', '-qm', msg)
    return git(cwd, 'rev-parse', 'HEAD')
  }
  /** Commit onto TARGET without leaving the main checkout. */
  const onTarget = (msg: string, files: Record<string, string>) => {
    git(repo, 'checkout', '-q', TARGET)
    commit(repo, msg, files)
    git(repo, 'checkout', '-q', 'main')
  }
  const body = (first: string, last: string) =>
    `${first}\n${Array.from({ length: 12 }, (_, i) => `// line ${i}`).join('\n')}\n${last}\n`
  git(repo, 'init', '-q', '-b', 'main')
  commit(repo, 'base', {
    'src/a.ts': 'export const a = 1\n',
    'src/b.ts': body('// top', '// end'),
    'src/c.ts': 'export const c = 1\n',
    'src/server/kernel/k.ts': 'export const k = 1\n',
    'scripts/kernel-manifest.json': '{"files":["src/server/kernel/k.ts"]}\n',
    'AGENTS.md': body('# top', '# end'),
    [BASELINE]: '{\n  "max": 0\n}\n',
  })
  git(repo, 'branch', TARGET)
  const scratch = join(root, 'scratch')
  mkdirSync(scratch)
  const lines: string[] = []
  const say = (l: string) => void lines.push(l)
  const sync = () =>
    syncTargetBranch({ repoRoot: repo, ref: TARGET, git: run, scratchRoot: scratch })
  const targetTip = () => git(repo, 'rev-parse', TARGET)
  return { root, repo, env, run, git, commit, onTarget, body, scratch, lines, say, sync, targetTip }
}
type Fixture = ReturnType<typeof fixture>

/** src/a.ts conflicts; src/b.ts and AGENTS.md changed on both sides and merge cleanly; src/c.ts changed on main only. */
function diverge(f: Fixture) {
  f.onTarget('target side', {
    'src/a.ts': 'export const a = 2\n',
    'src/b.ts': f.body('// target', '// end'),
    'AGENTS.md': f.body('# target', '# end'),
  })
  f.commit(f.repo, 'main side', {
    'src/a.ts': 'export const a = 3\n',
    'src/b.ts': f.body('// top', '// main'),
    'src/c.ts': 'export const c = 2\n',
    'AGENTS.md': f.body('# top', '# main'),
  })
}

/** The resolver job without its LLM turns: a real merge whose resolution adds a TODO, then the real pre-merge chain. */
function resolverJob(f: Fixture, repair: (wt: string) => void): ResolverRun {
  return async req => {
    const wt = join(f.root, req.stream)
    const branch = `agents/${req.stream}`
    f.git(f.repo, 'worktree', 'add', '-q', '-b', branch, wt, TARGET)
    assert.notEqual(f.run(wt, ['merge', '--no-edit', req.upstream.sha]).code, 0)
    const resolved = '{\n  "m": 0,\n  "max": 0,\n  "t": 0\n}\n'
    const baseline: Record<string, string> = req.lease.includes(BASELINE)
      ? { [BASELINE]: resolved }
      : {}
    f.commit(wt, 'resolve', { 'src/a.ts': 'export const a = 5 // TODO\n', ...baseline })
    const opts = parseDispatchArgs(req.argv.slice(1))
    const job = {
      stream: req.stream,
      branch,
      localWorktree: wt,
      mode: 'implement',
      kernelLane: false,
      preflightReview: false,
      targetPreflight: true,
      reviewBase: TARGET,
      allowKernel: opts.allowKernel,
      lease: opts.jobs[0].lease ?? null,
    }
    const out = runPreMergeChain(job, {
      repoRoot: f.repo,
      env: f.env,
      say: f.say,
      runRepair: () => (repair(wt), { ok: true, infra: null, exit: 0 }),
    })
    if (!out.ok) return { exit: 1, failedCheck: `static: ${RATCHET}` }
    f.git(f.repo, 'update-ref', `refs/heads/${TARGET}`, out.head)
    return { exit: 0, failedCheck: null }
  }
}

async function resolve(f: Fixture, run: ResolverRun, script = 'scripts/kovo-dispatch.mjs') {
  const conflict = f.sync()
  assert.equal(conflict.status, 'conflict', conflict.line)
  if (conflict.status !== 'conflict') throw new Error('unreachable')
  const reqs: ResolverRequest[] = []
  const out: TargetSync = await resolveTargetSyncConflict({
    conflict,
    ref: TARGET,
    repoRoot: f.repo,
    script,
    scratchRoot: f.scratch,
    pool: 'local',
    run: req => (reqs.push(req), run(req)),
    resync: async () => f.sync(),
    say: f.say,
  })
  return { out, req: reqs[0]! }
}

test('a resolution that fails a ratchet once is repaired inside the resolver lease and lands', async t => {
  const f = fixture(t)
  diverge(f)
  const main = f.git(f.repo, 'rev-parse', 'main')
  const { out, req } = await resolve(
    f,
    resolverJob(f, wt => f.commit(wt, 'repair', { 'src/a.ts': 'export const a = 5\n' })),
  )
  assert.equal(out.ok, true, `${out.line}\n${f.lines.join('\n')}`)
  // Conflicted + both-sides-changed; main-only src/c.ts and the agent doc (no worker may lease it) stay out.
  assert.deepEqual(req.lease, ['src/a.ts', 'src/b.ts'])
  assert.ok(f.lines.some(l => l.includes('TARGET_SYNC_LEASE_OMITTED') && l.includes('AGENTS.md')))
  assert.ok(f.lines.some(l => /PREFLIGHT_AUTO_REPAIR job=\S+ tests=0 outcome=ok/.test(l)))
  assert.equal(f.run(f.repo, ['merge-base', '--is-ancestor', main, TARGET]).code, 0)
  assert.equal(f.git(f.repo, 'show', `${TARGET}:src/a.ts`), 'export const a = 5')
  assert.equal(existsSync(join(f.scratch, req.stream)), false, 'a green resolver leaves no scratch')
})

test('a repair that raises the ratchet baseline is refused, even when the baseline is leased', async t => {
  const f = fixture(t)
  diverge(f)
  f.onTarget('target baseline', { [BASELINE]: '{\n  "max": 0,\n  "t": 0\n}\n' })
  f.commit(f.repo, 'main baseline', { [BASELINE]: '{\n  "m": 0,\n  "max": 0\n}\n' })
  const before = f.targetTip()
  const run = resolverJob(f, wt =>
    f.commit(wt, 'cheat', { [BASELINE]: '{\n  "m": 0,\n  "max": 1,\n  "t": 0\n}\n' }),
  )
  const withBaseline: ResolverRun = async req => {
    assert.ok(req.lease.includes(BASELINE))
    return run(req)
  }
  const { out } = await resolve(f, withBaseline)
  assert.equal(out.status, 'unresolved', f.lines.join('\n'))
  assert.ok(f.lines.some(l => l.includes('auto-repair raised a ratchet baseline')))
  assert.equal(f.targetTip(), before)
})

test('a kernel file stays fenced: the repair may not touch it, and only a kernel merge opens the kernel lane', async t => {
  const f = fixture(t)
  diverge(f)
  const before = f.targetTip()
  const { out, req } = await resolve(
    f,
    resolverJob(f, wt =>
      f.commit(wt, 'repair', {
        'src/a.ts': 'export const a = 5\n',
        'src/server/kernel/k.ts': 'export const k = 9\n',
      }),
    ),
  )
  assert.equal(req.argv.includes('--allow-kernel'), false)
  assert.equal(out.status, 'unresolved')
  assert.ok(f.lines.some(l => /outside the lease: src\/server\/kernel\/k\.ts/.test(l)))
  assert.equal(f.targetTip(), before)

  // A kernel file in the merge itself: leased, but only beside the R3-05 lane.
  f.onTarget('target kernel', { 'src/server/kernel/k.ts': 'export const k = 2\n' })
  f.commit(f.repo, 'main kernel', { 'src/server/kernel/k.ts': 'export const k = 3\n' })
  const red: ResolverRun = async () => ({ exit: 1, failedCheck: null })
  const kernel = (await resolve(f, red)).req
  assert.ok(kernel.lease.includes('src/server/kernel/k.ts'))
  assert.ok(kernel.argv.includes('--allow-kernel') && kernel.argv.includes('--kernel-review'))
})

test('train-regenerated files are never leased', t => {
  const f = fixture(t)
  const upstream = { ref: 'main', sha: f.git(f.repo, 'rev-parse', 'main') }
  const files = ['scripts/unwired-baseline.json', 'src/a.ts']
  const c = { ok: false, status: 'conflict', line: '', upstream, files } as const
  assert.deepEqual(resolverLease(f.repo, TARGET, { ...c, files: [...files] }, f.say), ['src/a.ts'])
})

test('a failed resolver names the check, the files and a retry command that relaunches it', async t => {
  const f = fixture(t)
  diverge(f)
  // A real child in the dispatcher's place: logs its argv, prints the gate's cause line, fails.
  const calls = join(f.root, 'calls.jsonl')
  const script = join(f.root, 'dispatch-stub.mjs')
  writeFileSync(
    script,
    `import { appendFileSync } from 'node:fs'
const argv = process.argv.slice(2)
appendFileSync(${JSON.stringify(calls)}, JSON.stringify(argv) + '\\n')
const job = argv[argv.indexOf('--stream') + 1]
console.error('[kovo-dispatch] PREFLIGHT_GATE_CAUSE job=' + job + ' phase="static: ${RATCHET}" check="${RATCHET}" log=/x')
process.exit(1)
`,
  )
  const run = spawnResolverDispatch({ cwd: f.repo, env: f.env, write: () => {} })
  const { out, req } = await resolve(f, run, script)
  assert.equal(out.status, 'unresolved')
  if (out.status !== 'unresolved') return
  assert.equal(out.failedCheck, `static: ${RATCHET}`)
  assert.deepEqual(out.files, ['src/a.ts'])
  const detail = targetSyncJobDetail(out)
  assert.match(
    detail,
    /^target-branch check="static: todo ratchet" retry="bash '?\/[^" ]*retry\.sh'?" files=src\/a\.ts$/,
  )
  const again = spawnSync('bash', ['-c', out.retry], { env: f.env, encoding: 'utf8' })
  assert.equal(again.status, 1, again.stderr)
  const argvs = readFileSync(calls, 'utf8').trim().split('\n')
  assert.equal(argvs.length, 2)
  assert.equal(argvs[1], argvs[0])
  assert.deepEqual(JSON.parse(argvs[0]!), req.argv.slice(1))
  const brief = readFileSync(req.argv[req.argv.indexOf('--prompt-file') + 1]!, 'utf8')
  assert.match(brief, /## Previous attempt[\s\S]*static: todo ratchet/)
})

/** Run one real `kovo-dispatch` job onto TARGET; run-batch is stubbed: main moves mid-job, the job commits and passes. */
async function dispatchOnto(f: Fixture, mainLanding: Record<string, string>, extra: string[] = []) {
  const brief = join(f.root, 'brief.md')
  writeFileSync(brief, '# Update app-a\n\nAdd the job file.\n')
  const log: string[] = []
  const sink = { write: (s: string) => (log.push(s), true) }
  const runBatch = async (o: { jobs: { name: string }[]; onJobDone: string }) => {
    const ctx = JSON.parse(readFileSync(/--ctx '?([^' ]+)/.exec(o.onJobDone)![1]!, 'utf8'))
    const name = o.jobs[0]!.name
    const job = ctx.jobs[name]
    f.git(f.repo, 'worktree', 'add', '-q', '-b', job.branch, job.localWorktree, job.baseSha)
    const head = f.commit(job.localWorktree, 'job', { 'src/job.ts': 'export const j = 1\n' })
    f.commit(f.repo, 'main landing', mainLanding)
    writeFileSync(
      join(ctx.resultsDir, `${name}.json`),
      JSON.stringify({
        schema: JOB_DONE_RESULT_SCHEMA,
        stream: name,
        node: 'local',
        exit: 0,
        detail: null,
        out: null,
        merge: null,
        worktree: job.localWorktree,
        handoffPath: null,
        attestedHead: head,
      }),
    )
    return { jobs: [{ name, exit: 0, node: 'local', logPath: null, tail: '', endedAt: 1 }] }
  }
  const argv = ['--stream', 'app-a-job', '--prompt-file', brief, '--pool', 'local']
  const env = { ...f.env, KOVO_WORKTREES_DIR: join(f.root, 'wts') }
  const code = await runKovoDispatch([...argv, '--target-branch', TARGET, ...extra], {
    env,
    cwd: f.repo,
    stdout: sink,
    stderr: sink,
    runBatch,
  })
  const main = f.git(f.repo, 'rev-parse', 'main')
  const synced = f.run(f.repo, ['merge-base', '--is-ancestor', main, TARGET]).code === 0
  return { code, log: log.join(''), synced }
}

for (const c of [
  { name: 'an overlapping main landing', files: 'src/b.ts', extra: [], synced: true },
  { name: 'an unrelated main landing', files: 'src/c.ts', extra: [], synced: false },
  { name: '--no-target-sync', files: 'src/b.ts', extra: ['--no-target-sync'], synced: false },
])
  test(`landing on a target after ${c.name}: early sync ${c.synced}`, async t => {
    const f = fixture(t)
    f.onTarget('target side', { 'src/b.ts': f.body('// target', '// end') })
    const r = await dispatchOnto(f, { [c.files]: f.body('// top', '// main') }, c.extra)
    assert.equal(r.code, 0, r.log)
    assert.match(r.log, /INT_MERGE_DONE job=app-a-job .* exit=0/)
    assert.equal(r.synced, c.synced, r.log)
    assert.equal(r.log.includes('TARGET_EARLY_SYNC target='), c.synced, r.log)
  })

test('a failed early sync is tried once per run, then left to the next sync a job needs', async t => {
  const f = fixture(t)
  diverge(f)
  let calls = 0
  const early = createEarlyTargetSync({
    git: f.run,
    repoRoot: f.repo,
    ensure: async () => (calls++, { ok: false }),
    say: f.say,
  })
  await early({ targetBranch: TARGET })
  await early({ targetBranch: TARGET })
  assert.equal(calls, 1)
  assert.ok(f.lines.some(l => l.includes('TARGET_EARLY_SYNC_HELD')))
})

// ---------------------------------------------------------------------------------------------
// The checkpoint before a job starts again: a work folder whose branch moved on in another folder is brought forward. Its
// old files are never committed on top of the newer commits.
// ---------------------------------------------------------------------------------------------

const JOB_BRANCH = 'agents/job'
const jobGit = (cwd: string, args: string[]) => {
  const who = ['-c', 'user.name=t', '-c', 'user.email=t@example.test']
  const r = spawnSync('git', [...who, ...args], { cwd, encoding: 'utf8' })
  return { code: r.status ?? 1, stdout: r.stdout.trim(), stderr: r.stderr }
}

/** `folder` is where the job worked; in `elsewhere` the same branch then got a commit that changes, adds and deletes. */
function movedBranch(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-restart-checkpoint-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const [repo, folder, elsewhere] = ['repo', 'folder', 'elsewhere'].map(d => join(root, d)) as [
    string,
    string,
    string,
  ]
  const ok = (cwd: string, ...args: string[]) => {
    const r = jobGit(cwd, args)
    assert.equal(r.code, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout
  }
  ok(root, 'init', '-q', '-b', 'main', repo)
  for (const f of ['changed', 'deleted', 'same']) writeFileSync(join(repo, f), 'old\n')
  ok(repo, 'add', '.')
  ok(repo, 'commit', '-q', '-m', 'base')
  ok(repo, 'worktree', 'add', '-q', '-b', JOB_BRANCH, folder)
  ok(repo, 'worktree', 'add', '-q', '--force', elsewhere, JOB_BRANCH)
  writeFileSync(join(elsewhere, 'changed'), 'new\n')
  writeFileSync(join(elsewhere, 'added'), 'new\n')
  rmSync(join(elsewhere, 'deleted'))
  ok(elsewhere, 'add', '-A')
  ok(elsewhere, 'commit', '-q', '-m', 'moved on')
  const tip = ok(repo, 'rev-parse', JOB_BRANCH)
  const checkpoint = () => {
    const [done] = checkpointDirtyResumes(
      { pool: 'remote', jobs: [{ stream: 'job', mode: 'implement' }] },
      {
        worktreeByBranch: new Map([[JOB_BRANCH, folder]]),
        worktreeDirty: (wt: string) => jobGit(wt, ['status', '--porcelain']).stdout !== '',
      },
      {
        branchPrefix: 'agents/',
        git: jobGit,
        excludes: WORKTREE_CHECKPOINT_EXCLUDES,
        claim: () => ({ claim: { release() {} } }),
        isDocsAuthor: () => false,
      },
    )
    return done
  }
  return { folder, tip, checkpoint, ok, read: (f: string) => readFileSync(join(folder, f), 'utf8') }
}

test('a folder without edits of its own only comes forward: nothing is committed', t => {
  const fx = movedBranch(t)
  assert.equal(fx.checkpoint()?.error, null)
  assert.equal(fx.ok(fx.folder, 'rev-parse', 'HEAD'), fx.tip)
  assert.equal(fx.ok(fx.folder, 'status', '--porcelain'), '')
  assert.deepEqual([fx.read('changed'), fx.read('added')], ['new\n', 'new\n'])
  assert.equal(existsSync(join(fx.folder, 'deleted')), false)
})

test('only the edits made in the folder are committed on top of the newer commits', t => {
  const fx = movedBranch(t)
  writeFileSync(join(fx.folder, 'same'), 'edited\n')
  writeFileSync(join(fx.folder, 'mine'), 'mine\n')
  assert.equal(fx.checkpoint()?.committed, true)
  assert.equal(fx.ok(fx.folder, 'rev-parse', 'HEAD~1'), fx.tip)
  const files = fx.ok(fx.folder, 'diff', '--name-status', fx.tip, 'HEAD')
  assert.equal(files, 'A\tmine\nM\tsame')
})

test('an edit to a file that changed on the branch stays in the folder, and nothing is committed', t => {
  const fx = movedBranch(t)
  writeFileSync(join(fx.folder, 'changed'), 'edited\n')
  assert.equal(fx.checkpoint()?.error, 'branch-moved-elsewhere')
  assert.equal(fx.ok(fx.folder, 'rev-parse', 'HEAD'), fx.tip)
  assert.equal(fx.read('changed'), 'edited\n')
})

test('a folder that came forward is committed as usual afterwards', t => {
  const fx = movedBranch(t)
  fx.checkpoint()
  writeFileSync(join(fx.folder, 'changed'), 'edited\n')
  assert.equal(fx.checkpoint()?.committed, true)
  assert.equal(fx.ok(fx.folder, 'diff', '--name-status', fx.tip, 'HEAD'), 'M\tchanged')
})

test('a merge with open conflicts is left to whoever started it', t => {
  const fx = movedBranch(t)
  fx.checkpoint()
  fx.ok(fx.folder, 'checkout', '-q', '-b', 'other', 'main')
  writeFileSync(join(fx.folder, 'changed'), 'other\n')
  fx.ok(fx.folder, 'commit', '-q', '-a', '-m', 'other')
  assert.notEqual(jobGit(fx.folder, ['merge', '-q', JOB_BRANCH]).code, 0)
  const done = fx.checkpoint()
  assert.deepEqual(done && [done.committed, done.error], [false, 'merge-unfinished'])
  assert.match(done?.detail ?? '', /changed$/)
  assert.ok(fx.ok(fx.folder, 'rev-parse', 'MERGE_HEAD'))
})
