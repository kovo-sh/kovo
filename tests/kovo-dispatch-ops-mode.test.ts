/**
 * `--mode ops` (scripts/lib/dispatch-ops-mode.mjs): a live-ops Claude Code worker (`Bash,Read,Grep,Glob`, never
 * Edit/Write) that runs in the current checkout, is always placed on the local node, creates no worktree / bundle /
 * branch, and refuses merge / kernel-review flags. Hermetic: temp git repos, dry-run plans + pure argv builders only.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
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
import { basename, dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const KOVO_DISPATCH = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
const DISPATCH_WORKER = join(REPO_ROOT, 'scripts', 'dispatch-worker.mjs')
const OPS_TOOLS = 'Bash,Read,Grep,Glob'

const dw = (await import(pathToFileURL(DISPATCH_WORKER).href)) as Record<string, any>
const kd = (await import(pathToFileURL(KOVO_DISPATCH).href)) as Record<string, any>
const opsLib = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'dispatch-ops-mode.mjs')).href
)) as Record<string, any>

const tmpRoots: string[] = []
after(() => {
  for (const d of tmpRoots) rmSync(d, { recursive: true, force: true })
})
function tmp(): string {
  const d = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-dispatch-ops-')))
  tmpRoots.push(d)
  return d
}
// kovo-dispatch rejection ledger for spawned CLIs: never the operator's ~/.config/kovo.
const REJECTION_STATE_DIR = tmp()
const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
    encoding: 'utf8',
  }).trim()

function makeRepo() {
  const root = tmp()
  const repo = join(root, 'repo')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  git(repo, 'init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'README.md'), 'x\n')
  writeFileSync(join(repo, 'scripts', 'kovo-dispatch.mjs'), '// stub\n')
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'init')
  writeFileSync(join(root, 'brief.md'), 'Report node uptime and disk headroom for the pool.\n')
  return { root, repo, brief: join(root, 'brief.md') }
}

function kovoCli(args: string[], cwd: string) {
  const r = spawnSync(process.execPath, [KOVO_DISPATCH, ...args], {
    cwd,
    encoding: 'utf8',
    env: { ...process.env, KOVO_POOL_OFF: '', CI: '', KOVO_GATE_STATE_DIR: REJECTION_STATE_DIR },
    timeout: 15_000,
  })
  return { code: r.status, stdout: r.stdout, stderr: r.stderr }
}
const worktreeCount = (repo: string) =>
  git(repo, 'worktree', 'list', '--porcelain')
    .split('\n')
    .filter(l => l.startsWith('worktree ')).length

describe('kovo-dispatch --mode ops', () => {
  it('--dry-run pins the job local under --pool auto: Bash,Read,Grep,Glob, no worktree, no bundle, --out relayed', () => {
    const { repo, brief } = makeRepo()
    const r = kovoCli(
      [
        '--stream',
        'ops-uptime',
        '--prompt-file',
        brief,
        '--mode',
        'ops',
        '--out',
        'out/ops.md',
        '--dry-run',
      ],
      repo,
    )
    assert.equal(r.code, 0, r.stderr)
    const plan = JSON.parse(r.stdout)
    assert.equal(plan.pool, 'auto')
    const j = plan.jobs[0]
    assert.equal(j.mode, 'ops')
    assert.equal(j.node, 'local')
    assert.equal(j.tools, OPS_TOOLS)
    assert.equal(j.worktree, false)
    assert.equal(j.branch, null)
    assert.equal(j.out, join(repo, 'out', 'ops.md'))
    assert.deepEqual(j.placement.candidates, ['local'])
    assert.equal(j.placement.pinnedLocal, opsLib.OPS_LOCAL_PIN_REASON)
    assert.equal(j.remote, null)
    assert.equal(j.runBatchJob.remoteBundle, false)
    assert.equal(j.runBatchJob.remoteBranch, undefined)
    assert.equal(j.local.worktree, repo)
    assert.equal(j.local.setup, null)
    assert.equal(j.autoMerge, null)
    assert.equal(j.kernelReview, false)
    const argv: string[] = j.worker.argv
    assert.equal(argv[argv.indexOf('--mode') + 1], 'ops')
    assert.equal(argv[argv.indexOf('--expected-model') + 1], 'claude-opus-5-5')
    assert.equal(worktreeCount(repo), 1, 'dry-run creates no worktree')
    assert.equal(git(repo, 'status', '--porcelain'), '')
    assert.equal(existsSync(join(repo, 'out')), false)
  })

  it('--pool remote is impossible for an ops job (usage exit 2)', () => {
    const { repo, brief } = makeRepo()
    const r = kovoCli(
      [
        '--stream',
        'ops-r',
        '--prompt-file',
        brief,
        '--mode',
        'ops',
        '--pool',
        'remote',
        '--dry-run',
      ],
      repo,
    )
    assert.equal(r.code, 2)
    assert.match(r.stderr, /--pool remote impossible: ops mode runs on the local node/)
  })

  for (const flag of ['--auto-merge', '--kernel-review']) {
    it(`--mode ops ${flag} fails fast with usage exit 2`, () => {
      const { repo, brief } = makeRepo()
      const r = kovoCli(
        ['--stream', 'ops-x', '--prompt-file', brief, '--mode', 'ops', flag, '--dry-run'],
        repo,
      )
      assert.equal(r.code, 2, r.stdout)
      assert.match(r.stderr, new RegExp(`--mode ops cannot be combined with [^\\n]*${flag}`))
    })
  }

  it('--dag accepts {"mode":"ops"} jobs; a mixed batch keeps --auto-merge for implement only', () => {
    const { root, repo, brief } = makeRepo()
    const manifest = join(root, 'jobs.json')
    writeFileSync(
      manifest,
      JSON.stringify([
        { stream: 'ops-a', promptFile: brief, mode: 'ops', out: 'ops-a.md' },
        { stream: 'impl-b', promptFile: brief },
      ]),
    )
    const plan = JSON.parse(
      kovoCli(['--dag', manifest, '--auto-merge', '--dry-run', '--json'], repo).stdout,
    )
    const [ops, impl] = plan.jobs
    assert.equal(ops.mode, 'ops')
    assert.equal(ops.node, 'local')
    assert.equal(ops.out, join(root, 'ops-a.md'))
    assert.equal(ops.autoMerge, null)
    assert.equal(ops.runBatchJob.remoteBundle, false)
    assert.equal(impl.mode, 'implement')
    assert.ok(impl.autoMerge, 'implement job keeps its merge wiring')
    assert.equal(worktreeCount(repo), 1)

    const opsOnly = join(root, 'ops-only.json')
    writeFileSync(opsOnly, JSON.stringify([{ stream: 'ops-c', promptFile: brief, mode: 'ops' }]))
    assert.equal(kovoCli(['--dag', opsOnly, '--auto-merge', '--dry-run'], repo).code, 2)
    const kernelKey = join(root, 'ops-kernel.json')
    writeFileSync(
      kernelKey,
      JSON.stringify([{ stream: 'ops-d', promptFile: brief, mode: 'ops', kernelReview: true }]),
    )
    assert.equal(kovoCli(['--dag', kernelKey, '--dry-run'], repo).code, 2)
  })

  it('--dag accepts ops nodes and rejects a per-node autoMerge on them', () => {
    const { root, repo, brief } = makeRepo()
    const ok = join(root, 'dag.json')
    writeFileSync(ok, JSON.stringify([{ stream: 'ops-e', promptFile: brief, mode: 'ops' }]))
    const opts = kd.parseDispatchArgs(['--dag', ok], { cwd: repo })
    assert.equal(opts.jobs[0].mode, 'ops')
    const bad = join(root, 'dag-bad.json')
    writeFileSync(
      bad,
      JSON.stringify([{ stream: 'ops-f', promptFile: brief, mode: 'ops', autoMerge: true }]),
    )
    assert.throws(
      () => kd.parseDispatchArgs(['--dag', bad], { cwd: repo }),
      /autoMerge does not apply to mode ops/,
    )
  })
})

describe('dispatch-worker --mode ops', () => {
  it('argv builder passes --tools Bash,Read,Grep,Glob (never Edit/Write) on the pinned-model watchdog', () => {
    const inv = dw.buildClaudeInvocation({ mode: 'ops', worktree: '/w', prompt: 'p', baseEnv: {} })
    const tools = inv.args[inv.args.indexOf('--tools') + 1]
    assert.equal(tools, OPS_TOOLS)
    assert.ok(!/Edit|Write|NotebookEdit/.test(tools))
    assert.ok(!inv.args.some((a: string) => /\b(Edit|Write)\b/.test(a)))
    assert.ok(inv.args.includes('bypassPermissions'), 'headless Bash needs no permission prompts')
    assert.equal(inv.args[inv.args.indexOf('--model') + 1], 'opus')
    assert.ok(!inv.args.includes('--fallback-model'))
    assert.equal(inv.cwd, '/w')
    assert.equal(
      kd.rewriteClaudeModelArgs(inv.args, 'fable')[inv.args.indexOf('--model') + 1],
      'fable',
    )
  })

  it('handoff lands outside the repo; the OpenCode fallback prompt carries the ops directive', () => {
    const p = dw.resolveHandoffPath({
      mode: 'ops',
      worktree: '/repo',
      env: { KOVO_DISPATCH_RESEARCH_HANDOFF_DIR: '/ho' },
    })
    assert.ok(p.startsWith('/ho/'), p)
    const oc = dw.buildOpencodeInvocation({
      worktree: '/repo',
      prompt: 'TASK',
      mode: 'ops',
      baseEnv: {},
    })
    assert.ok(oc.args.at(-1).startsWith(opsLib.OPS_OPENCODE_DIRECTIVE))
    assert.ok(oc.args.at(-1).endsWith('TASK'))
  })

  it('--dry-run plan: ops tools, read-only, no worktree created, nothing written', () => {
    const { root, repo } = makeRepo()
    const hoDir = join(root, 'handoffs')
    const r = spawnSync(
      process.execPath,
      [DISPATCH_WORKER, '--dry-run', '--mode', 'ops', '--worktree', repo, '--prompt', 'Plan only.'],
      {
        encoding: 'utf8',
        timeout: 10_000,
        env: {
          ...process.env,
          KOVO_DISPATCH_RESEARCH_HANDOFF_DIR: hoDir,
          KOVO_WORKER_REGISTRY: '0',
          KOVO_DISPATCH_CLAUDE_BIN: '/nonexistent/claude',
        },
      },
    )
    assert.equal(r.status, 0, r.stderr)
    const plan = JSON.parse(r.stdout)
    assert.equal(plan.mode, 'ops')
    assert.equal(plan.action, 'spawn-claude')
    assert.equal(plan.readOnly, true)
    assert.equal(plan.tools, OPS_TOOLS)
    assert.equal(plan.worktreeCreated, false)
    assert.equal(plan.args[plan.args.indexOf('--tools') + 1], OPS_TOOLS)
    assert.ok(String(plan.handoffPath).startsWith(`${hoDir}/`))
    assert.equal(existsSync(hoDir), false)
    assert.equal(worktreeCount(repo), 1)
    assert.equal(git(repo, 'status', '--porcelain'), '')
  })
})

describe('shared-checkout worker registry + log naming (local ops / research)', () => {
  const spawnImpl = () => ({ on() {}, unref() {} })
  const quiet = { write: () => true }
  const opts = (mode: string) => ({ tier: 'standard', mode, expectedModel: 'claude-opus-5-5' })
  const rows = (path: string) =>
    (JSON.parse(readFileSync(path, 'utf8')) as { workers: Record<string, any> }).workers

  for (const mode of ['ops', 'research']) {
    it(`${mode}: overlapping jobs in one checkout get distinct <mode>:<stream>:<pid> rows; exit is pid-guarded`, () => {
      const { root, repo } = makeRepo()
      const env = { PATH: process.env.PATH, KOVO_STATE_DIR: join(root, 'state') }
      const start = (stream: string, pid: number) =>
        dw.registerWorkerStart(
          { worktree: repo, opts: opts(mode) },
          { env: { ...env, KOVO_WORKER_STREAM: stream }, spawnImpl, pid },
        )
      const a = start(`${mode}-a`, 71001)
      const b = start(`${mode}-b`, process.pid)
      assert.ok(a && b)
      assert.equal(a.stream, `${mode}:${mode}-a:71001`)
      assert.equal(b.stream, `${mode}:${mode}-b:${process.pid}`)
      const reg = rows(a.path)
      assert.equal(reg.repo, undefined, 'never keyed by the shared checkout basename')
      assert.equal(reg[b.stream].checkoutBranch, 'main')
      assert.equal(reg[b.stream].branch, undefined, 'never shadows the writer row for main')
      dw.registerWorkerExit(a, 0, { stderr: quiet })
      const after = rows(a.path)
      assert.equal(after[a.stream].status, 'done')
      assert.equal(after[b.stream].status, 'running', 'A finishing never touches sibling B')
      assert.equal(after[b.stream].finishedAt, null)

      // Same stream + same key re-claimed by another live pid: the old owner's exit is skipped.
      const stale = { ...b, pid: 71002 }
      dw.registerWorkerExit(stale, 1, { stderr: quiet })
      assert.equal(rows(b.path)[b.stream].status, 'running')
      dw.registerWorkerExit(b, 0, { stderr: quiet })
      assert.equal(rows(b.path)[b.stream].status, 'done')
    })
  }

  it('an explicit info.stream wins; without any stream the checkout basename is the fallback label', () => {
    const { root, repo } = makeRepo()
    const env = { PATH: process.env.PATH, KOVO_STATE_DIR: join(root, 'state') }
    const named = dw.registerWorkerStart(
      { worktree: repo, opts: opts('ops'), stream: 'ops-info' },
      { env, spawnImpl, pid: 71010 },
    )
    assert.equal(named.stream, 'ops:ops-info:71010')
    const bare = dw.registerWorkerStart(
      { worktree: repo, opts: opts('ops') },
      { env, spawnImpl, pid: 71011 },
    )
    assert.equal(bare.stream, 'ops:repo:71011')
  })

  it('log files are named after the stream for ops/research, never the shared branch; implement keeps its branch', () => {
    const dir = tmp()
    const log = (mode: string, stream: string | undefined, branch: string) =>
      basename(
        dw.resolveWorkerLogPath({
          opts: { mode },
          worktree: '/x/guardian',
          branch,
          env: { KOVO_DISPATCH_LOG_DIR: dir, ...(stream ? { KOVO_WORKER_STREAM: stream } : {}) },
        }),
      )
    const a = log('ops', 'ops-a', 'main')
    const b = log('ops', 'ops-b', 'main')
    assert.match(a, /^ops-a-\d/)
    assert.match(b, /^ops-b-\d/)
    assert.match(log('research', 'res-a', 'main'), /^res-a-\d/)
    assert.match(log('ops', undefined, 'main'), /^main-\d/)
    assert.match(log('ops', 'bad name!', 'main'), /^main-\d/, 'invalid stream names are ignored')
    assert.match(log('implement', 'impl-a', 'agents/impl-a'), /^agents_impl-a-\d/)
  })

  it('worker-exec forwards --stream to dispatch-worker as KOVO_WORKER_STREAM and onWorkerStart info.stream', async () => {
    const { repo } = makeRepo()
    const base = git(repo, 'rev-parse', 'HEAD')
    const seen: Record<string, any> = {}
    const out = { write: () => true }
    const code = await kd.runWorkerExec(
      [
        '--stream',
        'ops-fwd',
        '--mode',
        'ops',
        '--model',
        'opus',
        '--base',
        base,
        '--prompt-b64',
        'eA==',
      ],
      {
        cwd: repo,
        env: { ...process.env, KOVO_WORKER_STREAM: '' },
        stdout: out,
        stderr: out,
        runDispatch: async (_argv: string[], d: any) => {
          seen.env = d.env.KOVO_WORKER_STREAM
          d.onWorkerStart({ worktree: repo, opts: opts('ops'), stream: d.env.KOVO_WORKER_STREAM })
          return { exitCode: 0, text: 'ok' }
        },
        registerWorkerStart: (info: any) => {
          seen.info = info.stream
          return null
        },
        registerWorkerExit: () => {},
      },
    )
    assert.equal(code, 0)
    assert.equal(seen.env, 'ops-fwd')
    assert.equal(seen.info, 'ops-fwd')
  })
})
