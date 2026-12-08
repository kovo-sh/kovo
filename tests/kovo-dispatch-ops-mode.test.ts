/**
 * `--mode ops` (scripts/lib/dispatch-ops-mode.mjs): a live-ops Claude Code worker (`Bash,Read,Grep,Glob`, never
 * Edit/Write) that runs in the current checkout, is always placed on the local node, creates no worktree / bundle /
 * branch, and refuses merge / kernel-review flags. Hermetic: temp git repos, dry-run plans + pure argv builders only.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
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
    env: { ...process.env, KOVO_POOL_OFF: '', CI: '' },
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

  for (const flag of ['--auto-merge', '--enqueue-merge', '--kernel-review']) {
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

  it('--batch accepts {"mode":"ops"} jobs; a mixed batch keeps --auto-merge for implement only', () => {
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
      kovoCli(['--batch', manifest, '--auto-merge', '--dry-run'], repo).stdout,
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
    assert.equal(kovoCli(['--batch', opsOnly, '--auto-merge', '--dry-run'], repo).code, 2)
    const kernelKey = join(root, 'ops-kernel.json')
    writeFileSync(
      kernelKey,
      JSON.stringify([{ stream: 'ops-d', promptFile: brief, mode: 'ops', kernelReview: true }]),
    )
    assert.equal(kovoCli(['--batch', kernelKey, '--dry-run'], repo).code, 2)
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
