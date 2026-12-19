/**
 * kovo-dispatch `--repo <dir>` (scripts/lib/kovo-dispatch-repo.mts), zero live LLM calls.
 *
 * Real-process: `node <this checkout>/scripts/kovo-dispatch.mjs` runs from an EXTERNAL cwd against a temp git repo
 * that has no `scripts/` of its own, so every helper must resolve from the dispatcher's own checkout. The dry runs pin
 * the plan (external root, hold, local pin, absolute worker-exec); the live run drives worker-exec + run-batch +
 * wt-new.sh + dispatch-worker for real against PATH-free stubs (`claude` safety stop -> exit 42, `codex` clean edit)
 * and proves the in-process opus -> sol-fast auto-escalation lands on the external repo's agents/<stream>, unmerged.
 */
import { after, describe, it, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import {
  chmodSync,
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
import { fileURLToPath } from 'node:url'
import { spawnAsync } from './helpers/spawn-async.ts'
import { runKovoDispatchCli } from './helpers/dispatch-cli.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const KOVO_DISPATCH = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
const MODEL = 'claude-opus-5-5'

const tmpRoots: string[] = []
after(() => {
  for (const d of tmpRoots) rmSync(d, { recursive: true, force: true })
})
const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
    encoding: 'utf8',
  }).trim()

function stub(path: string, body: string) {
  writeFileSync(path, body)
  chmodSync(path, 0o755)
}

/** Mock `claude`: an exit-42 safety stop (stream-json frames after stdin closes; the worker kills on the stop). */
const CLAUDE_STUB = `#!/usr/bin/env node
const M = ${JSON.stringify(MODEL)}
const init = { type: 'system', subtype: 'init', model: M, session_id: 's' }
const said = { type: 'assistant', message: { model: M, content: [{ type: 'text', text: 'ok' }] }, safety_stops: 1 }
process.stdin.resume().on('end', () => {
  for (const f of [init, said]) process.stdout.write(JSON.stringify(f) + '\\n')
  setTimeout(() => {}, 15000)
})
`

/** Stub `codex --json`: a clean turn that edits its `-C` worktree (logs the cwd). */
const CODEX_STUB = `#!/usr/bin/env node
const fs = require('node:fs'); const path = require('node:path')
const argv = process.argv.slice(2)
process.stdin.resume().on('end', () => {
  const cwd = argv[argv.indexOf('-C') + 1]
  fs.appendFileSync(process.env.FAKE_CODEX_LOG, cwd + '\\n')
  if (argv.includes('--yolo')) fs.writeFileSync(path.join(cwd, 'codex-edit.txt'), 'edit\\n')
  const evs = [{ type: 'item.completed', item: { type: 'agent_message', text: 'OK' } }, { type: 'turn.completed', usage: {} }]
  for (const e of evs) process.stdout.write(JSON.stringify(e) + '\\n')
})
`

/** A temp HOME holding an external git repo `ext` (no guardian scripts), a brief, stubs and a hermetic env. */
function makeExternal() {
  const home = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-repo-flag-')))
  tmpRoots.push(home)
  const repo = join(home, 'ext')
  const bin = join(home, 'bin')
  const state = join(home, 'state')
  for (const d of [repo, bin, state]) mkdirSync(d)
  git(repo, 'init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'README.md'), 'x\n')
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'init')
  writeFileSync(join(home, 'brief.md'), 'Tidy the README wording.\n')
  stub(join(bin, 'claude'), CLAUDE_STUB)
  stub(join(bin, 'codex'), CODEX_STUB)
  const env: Record<string, string> = {
    HOME: home,
    PATH: `${bin}:${process.env.PATH}`,
    KOVO_DISPATCH_CLAUDE_BIN: join(bin, 'claude'),
    KOVO_DISPATCH_CODEX_BIN: join(bin, 'codex'),
    FAKE_CODEX_LOG: join(home, 'codex.log'),
    KOVO_COMPUTE_POOL: 'local',
    KOVO_CYBER_ENV_FILE: join(home, 'no-cyber.env'), // hermetic: no Tier-1.5 opus-cyber hop
    KOVO_POOL_LEASES_OFF: '1',
    KOVO_STATE_DIR: state,
    KOVO_DISPATCH_LOG_DIR: join(state, 'logs'),
    KOVO_DISPATCH_TRANSIENT_RETRY_MS: '0',
    KOVO_DISPATCH_AUTO_FALLBACK: 'none',
    KOVO_WORKER_REGISTRY: '0',
    KOVO_WORKER_MEM_CAP: '0',
    KOVO_WORKTREES_DIR: '',
  }
  return { home, repo, env, brief: join(home, 'brief.md') }
}

const assertModulesResolved = (all: string) =>
  assert.doesNotMatch(all, /MODULE_NOT_FOUND|ERR_MODULE_NOT_FOUND|Cannot find module/)

/**
 * The dispatcher in-process (its exported `main`, no node boot) for plan / fail-closed cases that never reach a job
 * child, with the env a real child of this test process would get.
 */
async function dispatchCli(args: string[], cwd: string, env: Record<string, string> = {}) {
  const r = await runKovoDispatchCli(args, {
    cwd,
    env: { ...process.env, KOVO_POOL_OFF: '', CI: '', ...env },
  })
  const all = `${r.stdout}\n${r.stderr}`
  assertModulesResolved(all)
  return { ...r, all }
}

/** Real dispatcher child (a job child runs; async, so the concurrent cases overlap). */
async function cli(t: TestContext, args: string[], cwd: string, env: Record<string, string> = {}) {
  const r = await spawnAsync(t, process.execPath, [KOVO_DISPATCH, ...args], {
    cwd,
    env: { ...process.env, KOVO_POOL_OFF: '', CI: '', ...env },
    timeout: 60_000,
  })
  const all = `${r.stdout}\n${r.stderr}`
  assertModulesResolved(all)
  return { code: r.status, stdout: r.stdout, stderr: r.stderr, all }
}

type PlanJob = {
  autoMerge: unknown
  placement: { candidates: string[]; pinnedLocal: string | null }
  local: { worktree: string }
  runBatchJob: { cmd: string; cwd: string }
}

// Every case owns its temp HOME, repo, state and stream names; the guardian-default case only dry-runs.
describe('kovo-dispatch --repo <dir>', { concurrency: true }, () => {
  it('a single-job dry run from an external cwd targets the external repo, holds and pins local', async t => {
    const { home, repo, env, brief } = makeExternal()
    // Real process: `--repo ~/ext` expands against the child's own home (parseDispatchArgs reads os.homedir()).
    const r = await cli(
      t,
      ['--repo', '~/ext', '--stream', 'test-ext', '--prompt-file', brief, '--dry-run'],
      tmpdir(),
      env,
    )
    assert.equal(r.code, 0, r.all)
    assert.match(r.stderr, /REPO root=\S+\/ext external=1 hold=1 guardian=/)
    const plan = JSON.parse(r.stdout) as {
      repoRoot: string
      external: boolean
      hold: boolean
      autoMerge: boolean
      jobs: PlanJob[]
    }
    assert.equal(plan.repoRoot, repo)
    assert.equal(plan.external, true)
    assert.equal(plan.hold, true)
    assert.equal(plan.autoMerge, false, 'no guardian merge-train enqueue')
    const [job] = plan.jobs
    assert.equal(job.autoMerge, null)
    assert.deepEqual(job.placement.candidates, ['local'])
    assert.match(job.placement.pinnedLocal ?? '', /external repo .* runs local only/)
    assert.equal(job.runBatchJob.cwd, repo)
    assert.equal(
      job.local.worktree,
      join(home, 'worktrees', 'ext-ext', 'test-ext'),
      'per-repo worktree namespace',
    )
    const lines = job.runBatchJob.cmd.split('\n')
    const exec = lines.at(-1) ?? ''
    assert.ok(
      exec.startsWith(`exec node "$KOVO_DISPATCH_SELF" 'worker-exec' '--external-repo'`),
      exec,
    )
    const self = lines.at(-2) ?? ''
    assert.ok(self.startsWith(`KOVO_DISPATCH_SELF='${KOVO_DISPATCH}'; `), self)
  })

  it('a --dag dry run from inside the external repo holds every node; --json plans it there', async t => {
    const { home, repo, env, brief } = makeExternal()
    const dag = join(home, 'dag.json')
    writeFileSync(
      dag,
      JSON.stringify([
        { stream: 'ext-a', promptFile: brief },
        { stream: 'ext-b', promptFile: brief, dependsOn: ['ext-a'] },
      ]),
    )
    const r = await dispatchCli(['--dag', dag, '--repo', repo, '--dry-run'], repo, env)
    assert.equal(r.code, 0, r.all)
    assert.match(r.stderr, /REPO root=\S+ external=1 hold=1/)
    assert.match(r.stdout, /ext-a/)
    assert.doesNotMatch(r.stdout, /auto-merge/)
    const j = await dispatchCli(['--dag', dag, '--repo', repo, '--dry-run', '--json'], repo, env)
    assert.equal(j.code, 0, j.all)
    const plan = JSON.parse(j.stdout) as {
      repoRoot: string
      hold: boolean
      autoMerge: boolean
      jobs: PlanJob[]
    }
    assert.equal(plan.repoRoot, repo)
    assert.equal(plan.hold, true)
    assert.equal(plan.autoMerge, false)
    assert.ok(plan.jobs.every(x => x.placement.candidates.join() === 'local'))
  })

  it('guardian-only flags (CLI and per DAG job) and --pool remote fail closed on an external repo', async t => {
    const { home, repo, env, brief } = makeExternal()
    const single = ['--repo', repo, '--stream', 'test-ext', '--prompt-file', brief, '--dry-run']
    for (const flag of [
      '--kernel-review',
      '--auto-merge',
      '--allow-kernel',
      '--preflight-review',
    ]) {
      const r = await dispatchCli([...single, flag], tmpdir(), env)
      assert.equal(r.code, 2, r.all)
      assert.match(r.stderr, new RegExp(`external repo .*guardian-only ${flag}`))
    }
    const dag = join(home, 'dag.json')
    writeFileSync(dag, JSON.stringify([{ stream: 'ext-k', promptFile: brief, kernelReview: true }]))
    const d = await dispatchCli(['--dag', dag, '--repo', repo, '--dry-run'], tmpdir(), env)
    assert.equal(d.code, 2, d.all)
    assert.match(d.stderr, /guardian-only job ext-k "kernelReview": true/)
    const remote = await dispatchCli([...single, '--pool', 'remote'], tmpdir(), env)
    assert.equal(remote.code, 2, remote.all)
    assert.match(remote.stderr, /--pool remote impossible: external repo/)
    const notGit = await dispatchCli(
      ['--repo', home, '--stream', 'test-ext', '--prompt-file', brief, '--dry-run'],
      tmpdir(),
      env,
    )
    assert.equal(notGit.code, 2, notGit.all)
    assert.match(notGit.stderr, /--repo \S+: not inside a git repository/)
  })

  it('guardian default (no --repo, or --repo at this checkout) is unchanged', async t => {
    const { brief } = makeExternal()
    const top = git(REPO_ROOT, 'rev-parse', '--show-toplevel')
    const base = [
      '--stream',
      'test-guardian',
      '--prompt-file',
      brief,
      '--pool',
      'local',
      '--dry-run',
    ]
    for (const args of [base, ['--repo', REPO_ROOT, ...base]]) {
      const r = await dispatchCli(args, REPO_ROOT)
      assert.equal(r.code, 0, r.all)
      const plan = JSON.parse(r.stdout) as {
        repoRoot: string
        external?: boolean
        autoMerge: boolean
        jobs: PlanJob[]
      }
      assert.equal(plan.repoRoot, top)
      assert.equal(plan.external, undefined)
      assert.equal(plan.autoMerge, true, 'implement jobs still auto-merge by default')
      const exec = plan.jobs[0].runBatchJob.cmd.split('\n').at(-1) ?? ''
      assert.ok(
        exec.startsWith("exec node scripts/kovo-dispatch.mjs 'worker-exec' '--stream'"),
        exec,
      )
    }
    assert.match(
      (await dispatchCli(['--repo', REPO_ROOT, ...base], REPO_ROOT)).stderr,
      /REPO root=\S+ external=0\n/,
    )
  })

  it('a live external dispatch escalates opus exit 42 -> sol-fast in-process and leaves agents/<stream> unmerged', async t => {
    const { home, repo, env, brief } = makeExternal()
    const r = await cli(
      t,
      ['--repo', repo, '--stream', 'ext-esc', '--prompt-file', brief, '--model', 'opus'],
      tmpdir(),
      env,
    )
    assert.equal(r.code, 0, r.all)
    assert.match(
      r.stderr,
      /start jobs=1 pool=auto base=\w+ auto_merge=0 hold=1 ext-esc:implement\/opus@local/,
    )
    assert.match(
      r.stderr,
      /AUTO_ESCALATE job=ext-esc from=opus to=sol-fast reason=genuine-safety-stop/,
    )
    assert.match(r.stdout, /ext-esc \| implement \| sol-fast \| local \| 0 \| clean/)
    assert.doesNotMatch(r.all, /MERGE_DEFERRED|KERNEL_MANIFEST|PRE_ENQUEUE/)
    const worktree = join(home, 'worktrees', 'ext-ext', 'ext-esc')
    assert.equal(readFileSync(join(home, 'codex.log'), 'utf8').trim(), worktree)
    assert.ok(existsSync(join(worktree, 'codex-edit.txt')))
    assert.equal(git(repo, 'show', '--format=', '--name-only', 'agents/ext-esc'), 'codex-edit.txt')
    assert.equal(git(repo, 'rev-parse', 'HEAD'), git(repo, 'rev-parse', 'main'), 'main untouched')
  })
})
