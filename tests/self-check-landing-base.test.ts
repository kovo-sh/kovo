/**
 * A coding session's self-check covers everything its branch will land, not only what the session itself adds.
 *
 * Before: the remote job script's session-start commit was the self-check's base, so a repair of a branch with three
 * earlier commits was checked for the repair commit alone and the rest failed later, in the merge gate.
 *
 * Every step is the real one: `buildDispatchPlan` on a real coordinator repo -> run-batch's remote-exec argv -> a real
 * `pool-scheduler.mjs remote-exec` over PATH-shim ssh / scp into a separate, older clone -> the delivered job script ->
 * worker-self-check.sh in the job's worktree. The worker is a script that commits one file; tsc, oxfmt, the ratchets and
 * the test ranking are stubs, and the changed `node --test` files really run.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  chmodSync,
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'
import { forwardToRepo, SELF_CHECK_RUN } from './helpers/self-check-checkout.ts'

const ROOT = resolve(import.meta.dirname, '..')
const url = (rel: string) => pathToFileURL(join(ROOT, rel)).href
const NODE = 'kovo-test-a'
const STREAM = 'landing-base-fixture'
const BRANCH = `agents/${STREAM}`

interface Ctx {
  readonly headSha: string
  readonly landingSha: string | null
}
interface BatchJob {
  readonly name: string
  readonly cmd: string
  readonly remoteBaseRef: string
  readonly remoteExtraRefs?: readonly string[]
}
const dispatch = (await import(url('scripts/kovo-dispatch.mjs'))) as {
  parseDispatchArgs(argv: readonly string[]): object
  resolveRepoContext(cwd: string, o: { env: NodeJS.ProcessEnv }): Ctx
  targetContext(ctx: Ctx, ref: string): Ctx
  buildDispatchPlan(opts: object, ctx: Ctx): { jobs: { runBatchJob: BatchJob }[] }
}
const batch = (await import(url('scripts/run-batch.mjs'))) as {
  resolveRemoteBundleConfig(job: BatchJob): object
  buildRemoteExecArgs(job: BatchJob, node: { name: string }, cfg: object): string[]
}
const { createEarlyStarts } = await import('../scripts/lib/kovo-dispatch-dag-early-start.mts')

const PASSING = "import test from 'node:test'\ntest('ok', () => {})\n"
const BROKEN =
  "import test from 'node:test'\ntest('broken by an earlier commit', () => { throw new Error('x') })\n"

/** The worker: one commit, then the self-check. It prints the base env a real dispatch-worker would hand its child. */
const WORKER = `
import { execFileSync, spawnSync } from 'node:child_process'
import { writeFileSync } from 'node:fs'
import { resolveGateBaseEnv } from ${JSON.stringify(url('scripts/lib/dispatch-gate-base.mts'))}
const git = (...a) => execFileSync('git', a, { encoding: 'utf8' }).trim()
const gate = resolveGateBaseEnv(process.cwd(), process.env, (cwd, a) => {
  const r = spawnSync('git', ['-C', cwd, ...a], { encoding: 'utf8' })
  return r.status === 0 ? r.stdout.trim() : null
})
console.log('GATE_ENV ' + JSON.stringify(gate))
const merge = process.env.FIXTURE_MERGE
if (merge) git('merge', '-q', '--no-edit', merge === '1' ? process.env.KOVO_LANDING_BASE : merge)
writeFileSync('session.txt', String(process.pid))
git('add', 'session.txt')
git('commit', '-qm', 'session')
const r = spawnSync('bash', ['scripts/worker-self-check.sh'], { stdio: 'inherit', env: { ...process.env, ...gate } })
process.exit(r.status ?? 1)
`
/** Lists the changed files it was given and selects the changed test files. */
const SELECT = `
import { readFileSync } from 'node:fs'
const list = process.argv[process.argv.indexOf('--changed-from') + 1]
const changed = readFileSync(list, 'utf8').split('\\n').filter(Boolean)
const selectedTests = changed.filter(f => f.endsWith('.test.ts'))
const classByTest = Object.fromEntries(selectedTests.map(f => [f, 'must-run']))
const rest = { classByTest, deferredTests: [], budgetMs: 15000, jobs: 1 }
console.log(JSON.stringify({ mode: 'scoped', reason: 'CHANGED=' + changed.join(','), selectedTests, ...rest }))
`

function fixture(t: TestContext) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'self-check-landing-')))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const node = join(root, 'node-repo')
  const bin = (name: string, body: string[]) => {
    const path = join(root, name)
    writeFileSync(
      path,
      ['#!/bin/sh', 'while [ "$1" != -- ]; do shift; done', ...body, ''].join('\n'),
    )
    chmodSync(path, 0o755)
    return path
  }
  const env: Record<string, string> = hermeticHostEnv(join(root, 'host'), {
    KOVO_WORKTREES_DIR: join(root, 'worktrees'),
    KOVO_POOL_LEASES_PATH: join(root, 'leases.json'),
    KOVO_TSC_CACHE_FILE: join(root, 'no-seed'),
    KOVO_STRICT_CACHE_FILE: join(root, 'no-strict-seed'),
    KOVO_COMPUTE_POOL: JSON.stringify({
      nodes: [
        { name: 'local', disabled: true },
        { name: NODE, repoDir: node },
      ],
    }),
    KOVO_SSH_BIN: bin('ssh', ['shift 2', 'exec sh -c "$*"']),
    KOVO_SCP_BIN: bin('scp', ['shift', `exec cp "\${1#${NODE}:}" "\${2#${NODE}:}"`]),
  })
  const repo = join(root, 'repo')
  mkdirSync(repo)
  const git = (...args: string[]) =>
    execFileSync('git', args, { cwd: repo, env, encoding: 'utf8', stdio: 'pipe' }).trim()
  const put = (rel: string, body: string) => {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), body)
  }
  /** One commit per file on the checked-out branch. */
  const commit = (files: Record<string, string>) => {
    for (const [rel, body] of Object.entries(files)) {
      put(rel, body)
      git('add', '-A')
      git('commit', '-qm', `add ${rel}`)
    }
    return git('rev-parse', 'HEAD')
  }
  const script = 'scripts/worker-self-check.sh'
  put(script, '')
  copyFileSync(join(ROOT, script), join(repo, script))
  put(SELF_CHECK_RUN, forwardToRepo(SELF_CHECK_RUN))
  put('scripts/lib/prefer-mise-node.sh', 'prefer_mise_node() { :; }\n')
  put('scripts/self-check-kernel-parity.sh', 'echo "PARITY $*"\n')
  put('scripts/kernel-manifest.json', '{"files":[]}')
  put('scripts/kovo-dispatch.mjs', WORKER)
  put('scripts/lib/worker-self-check-select.mts', SELECT)
  const argvEcho = (tag: string) => `console.log('${tag} ' + process.argv.slice(2).join(' '))\n`
  put('scripts/lib/pre-enqueue-static-ratchets.mts', argvEcho('RATCHETS'))
  put('scripts/check-zero-contention-registries.ts', argvEcho('REGISTRIES'))
  put('scripts/lib/stale-revert-guard.mts', argvEcho('STALE_REVERT'))
  put('scripts/check-oxfmt-changed.mjs', '')
  put('.gitignore', 'node_modules\n.kovo/\n')
  git('init', '-q', '-b', 'main')
  const base = commit({ 'main.txt': 'base\n' })
  git('update-ref', 'refs/remotes/origin/main', base)
  // The node's clone stays at this commit: whatever comes later must ride with the job.
  execFileSync('git', ['clone', '-q', repo, node], { env })
  mkdirSync(join(node, 'node_modules/typescript/bin'), { recursive: true })
  writeFileSync(join(node, 'node_modules/typescript/bin/tsc'), '')

  const brief = join(root, 'brief.md')
  writeFileSync(brief, 'Write one file.\n')
  const plan = (o: { argv?: string[]; ctx?: (c: Ctx) => Ctx } = {}): BatchJob => {
    const argv = ['--stream', STREAM, '--mode', 'implement', '--model', 'opus', '--pool', 'remote']
    const opts = dispatch.parseDispatchArgs([...argv, '--prompt-file', brief, ...(o.argv ?? [])])
    const ctx = dispatch.resolveRepoContext(repo, { env })
    return dispatch.buildDispatchPlan(opts, (o.ctx ?? (c => c))(ctx)).jobs[0]!.runBatchJob
  }
  const run = (job: BatchJob, extraEnv: Record<string, string> = {}) => {
    const args = batch.buildRemoteExecArgs(
      job,
      { name: NODE },
      batch.resolveRemoteBundleConfig(job),
    )
    const r = spawnSync(process.execPath, args, {
      cwd: repo,
      env: { ...env, ...extraEnv },
      encoding: 'utf8',
    })
    const out = `${r.stdout}\n${r.stderr}`
    const changed = /^selection: CHANGED=(.*)$/m.exec(out)?.[1]?.split(',') ?? null
    const gate = JSON.parse(/^GATE_ENV (.*)$/m.exec(out)?.[1] ?? 'null') as unknown
    return { status: r.status, out, changed, gate }
  }
  /** `agents/<stream>` with three earlier commits, cut from the current main. */
  const branch = (files: Record<string, string>) => {
    git('switch', '-qc', BRANCH)
    const tip = commit(files)
    git('switch', '-q', 'main')
    return tip
  }
  return { git, commit, branch, plan, run, repo, env, base }
}
const pair = (sha: string) => ({ KOVO_GATE_BASE_REF: sha, KOVO_CONTRACT_BASE: sha })
const THREE = { 'a.txt': 'a\n', 'b.txt': 'b\n', 'c.test.ts': PASSING }

test('first session: the base is main, and only the session is checked', t => {
  const f = fixture(t)
  const r = f.run(f.plan())
  assert.equal(r.status, 0, r.out)
  assert.deepEqual(r.changed, ['session.txt'])
  assert.deepEqual(r.gate, pair(f.base))
})

test('repair of a branch with three earlier commits: every one of them is checked, and only the repair comes back', t => {
  const f = fixture(t)
  const tip = f.branch(THREE)
  // main moved on after the branch was cut, and the node has not seen it.
  const main = f.commit({ 'landed.txt': 'another branch\n' })
  const job = f.plan()
  assert.equal(job.remoteBaseRef, tip, 'the session still starts on the branch tip')
  const r = f.run(job)
  assert.equal(r.status, 0, r.out)
  assert.deepEqual(r.changed, ['a.txt', 'b.txt', 'c.test.ts', 'session.txt'])
  assert.deepEqual(r.gate, pair(f.base), 'checks run by hand get the fork point')
  assert.match(r.out, new RegExp(`^worker-self-check: base ${main} \\(${f.base}\\)`, 'm'))
  // Tree comparisons get the fork point; the stale-revert guard needs the real target.
  assert.match(r.out, new RegExp(`^RATCHETS --root \\S+ --base ${f.base}$`, 'm'))
  assert.match(r.out, new RegExp(`^REGISTRIES --root \\S+ --base ${f.base}$`, 'm'))
  assert.match(r.out, new RegExp(`^STALE_REVERT --repo \\S+ --target ${main}$`, 'm'))
  assert.match(r.out, new RegExp(`^PARITY --base ${main}$`, 'm'))
  assert.equal(f.git('rev-parse', `${BRANCH}~1`), tip)
})

test("a mistake in an earlier commit of the branch fails the repair session's self-check", t => {
  const f = fixture(t)
  f.branch({ 'early.test.ts': BROKEN, 'b.txt': 'b\n', 'c.txt': 'c\n' })
  const r = f.run(f.plan())
  assert.equal(r.status, 1, r.out)
  assert.match(r.out, /FAILED_TEST_FILES=1\n {3}- early\.test\.ts$/m)
})

test("a repair that merges main checks the branch's files, never main's", t => {
  const f = fixture(t)
  f.branch(THREE)
  const main = f.commit({ 'landed.txt': 'another branch\n' })
  const job = f.plan()
  const r = f.run({ ...job, cmd: `export FIXTURE_MERGE=1\n${job.cmd}` })
  assert.equal(r.status, 0, r.out)
  assert.deepEqual(r.changed, ['a.txt', 'b.txt', 'c.test.ts', 'session.txt'])
  assert.match(r.out, new RegExp(`^RATCHETS --root \\S+ --base ${main}$`, 'm'))
})

test('target-branch job: the base is the target, so its unpromoted commits are not the job’s', t => {
  const f = fixture(t)
  f.git('switch', '-qc', 'agents/target')
  const target = f.commit({ 'target.txt': 'on the target only\n' })
  f.branch(THREE)
  const argv = ['--target-branch', 'agents/target']
  const r = f.run(f.plan({ argv, ctx: c => dispatch.targetContext(c, 'agents/target') }))
  assert.equal(r.status, 0, r.out)
  assert.deepEqual(r.changed, ['a.txt', 'b.txt', 'c.test.ts', 'session.txt'])
  assert.deepEqual(r.gate, pair(target))
})

test("a target-branch job that merges a newer main checks the target's files, never main's", t => {
  const f = fixture(t)
  f.git('switch', '-qc', 'agents/target')
  const target = f.commit({ 'target.test.ts': PASSING })
  f.git('switch', '-q', 'main')
  const main = f.commit({ 'landed.test.ts': PASSING })
  const node = join(f.repo, '..', 'node-repo')
  execFileSync('git', ['fetch', '-q', 'origin', 'main'], { cwd: node, env: f.env })
  execFileSync('git', ['update-ref', 'refs/heads/main', main], { cwd: node, env: f.env })
  f.git('branch', BRANCH, target)
  const argv = ['--target-branch', 'agents/target']
  const job = f.plan({ argv, ctx: c => dispatch.targetContext(c, 'agents/target') })
  const r = f.run({ ...job, cmd: `export FIXTURE_MERGE=${main}\n${job.cmd}` })
  assert.equal(r.status, 0, r.out)
  assert.deepEqual(r.changed, ['session.txt', 'target.test.ts'])
  assert.match(r.out, new RegExp(`^RATCHETS --root \\S+ --base ${main}$`, 'm'))
  assert.match(r.out, new RegExp(`^PARITY --base ${main}$`, 'm'))
  assert.match(r.out, new RegExp(`^STALE_REVERT --repo \\S+ --target ${target}$`, 'm'))
})

test('early-started job: the base is main plus the unlanded upstream heads', async t => {
  const f = fixture(t)
  const upstream = (name: string) => {
    f.git('switch', '-qc', `agents/${name}`, 'main')
    const sha = f.commit({ [`${name}.txt`]: 'upstream\n' })
    f.git('switch', '-q', 'main')
    return { id: name, branch: `agents/${name}`, sha }
  }
  const unlanded = [upstream('up-one'), upstream('up-two')]
  const git = (cwd: string, args: string[]) => {
    const r = spawnSync('git', args, { cwd, env: f.env, encoding: 'utf8' })
    return { code: r.status ?? 1, stdout: r.stdout.trim(), stderr: r.stderr.trim() }
  }
  const starts = createEarlyStarts({
    repoRoot: f.repo,
    git,
    say: () => {},
    kernelScope: () => ({ touchesKernel: false }),
    env: f.env,
    now: () => 0,
  })
  const pending = new Promise<never>(() => {})
  const opened = await starts.open('job', STREAM, {
    unlanded,
    upstreams: pending,
    setChecked: () => {},
  })
  assert.ok(opened.kind === 'run')
  const job = f.plan({ ctx: c => opened.nodeStart.context(c) })
  assert.notEqual(job.remoteBaseRef, f.base)
  const r = f.run(job)
  assert.equal(r.status, 0, r.out)
  assert.deepEqual(r.changed, ['session.txt'])
  assert.deepEqual(r.gate, pair(job.remoteBaseRef))
})

test('a landing base the node cannot resolve fails the self-check; the session start is never used instead', t => {
  const f = fixture(t)
  f.branch(THREE)
  const main = f.commit({ 'landed.txt': 'another branch\n' })
  const { remoteExtraRefs, ...unshipped } = f.plan()
  assert.deepEqual(remoteExtraRefs, [main])
  const lost = f.run(unshipped)
  assert.equal(lost.status, 1, lost.out)
  assert.match(lost.out, new RegExp(`FAILED: base '${main}' .*does not resolve in this checkout`))
  assert.equal(lost.changed, null, 'nothing was checked against another base')
  assert.deepEqual(lost.gate, pair(main), 'the base stays unresolvable for checks run by hand')

  const none = f.run(f.plan({ ctx: c => ({ ...c, landingSha: null }) }))
  assert.equal(none.status, 1, none.out)
  assert.match(none.out, /FAILED: base 'unresolved-landing-base' .*does not resolve/)
})

test('the dispatcher takes the newer of origin/main and main, origin/main when they diverged', t => {
  const f = fixture(t)
  const landing = () => dispatch.resolveRepoContext(f.repo, { env: f.env }).landingSha
  const ahead = f.commit({ 'x.txt': 'x\n' })
  assert.equal(landing(), ahead, 'local main is ahead of the last push')
  f.git('update-ref', 'refs/remotes/origin/main', ahead)
  f.git('reset', '-q', '--hard', f.base)
  assert.equal(landing(), ahead, 'origin/main is ahead')
  f.commit({ 'y.txt': 'y\n' })
  assert.equal(landing(), ahead, 'diverged')
})

test('read-only jobs keep the checkout commit: they land nothing', t => {
  const f = fixture(t)
  const brief = join(f.repo, '..', 'brief.md')
  const argv = ['--stream', 'audit', '--mode', 'review', '--model', 'opus', '--pool', 'remote']
  const opts = dispatch.parseDispatchArgs([...argv, '--prompt-file', brief])
  const ctx = dispatch.resolveRepoContext(f.repo, { env: f.env })
  const job = dispatch.buildDispatchPlan(opts, ctx).jobs[0]!.runBatchJob
  assert.doesNotMatch(job.cmd, /KOVO_LANDING_BASE/)
})
