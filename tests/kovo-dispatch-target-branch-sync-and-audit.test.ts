/**
 * kovo-dispatch `--target-branch` auto-sync with origin/main / main and the read-only `--audit-branch` mirror
 * (scripts/lib/kovo-dispatch-target-branch.mts). Hermetic temp git repos, zero live LLM calls.
 *
 * Unit: fast-forward / ort merge in a temporary worktree / genuine conflict / dirty checked-out target / a stale
 * origin/main never wins over local main; the audit mirror's `<ref>.diff` is the branch's own three-dot diff.
 * Real-process: `node scripts/kovo-dispatch.mjs --repo <tmp> --mode research --target-branch ... --audit-branch ...`
 * (run-batch + worker-exec + dispatch-worker for real, a stub `claude`) syncs the integration branch before launch,
 * runs the worker inside the mirror, relays its result and removes the mirror on exit.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  auditBranchProblem,
  auditDiffName,
  openAuditMirror,
  syncTargetBranch,
} from '../scripts/lib/kovo-dispatch-target-branch.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const KOVO_DISPATCH = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
const MODEL = 'claude-opus-5-5'

const tmpRoots: string[] = []
after(() => {
  for (const d of tmpRoots) rmSync(d, { recursive: true, force: true })
})
const sh = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
    encoding: 'utf8',
  }).trim()
const git = (cwd: string, args: string[]) => {
  const r = spawnSync('git', ['-C', cwd, ...args], { encoding: 'utf8' })
  return { code: r.status ?? 1, stdout: (r.stdout ?? '').trim(), stderr: (r.stderr ?? '').trim() }
}

/** Temp HOME with repo `repo` on main + a `scratch` dir; `commit` writes one file on the current branch. */
function makeRepo() {
  const home = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-target-sync-')))
  tmpRoots.push(home)
  const repo = join(home, 'repo')
  const scratch = join(home, 'scratch')
  mkdirSync(repo)
  mkdirSync(scratch)
  sh(repo, 'init', '-q', '-b', 'main')
  sh(repo, 'config', 'user.email', 't@t')
  sh(repo, 'config', 'user.name', 't')
  const commit = (file: string, text: string) => {
    writeFileSync(join(repo, file), text)
    sh(repo, 'add', file)
    sh(repo, 'commit', '-q', '-m', `edit ${file}`)
    return sh(repo, 'rev-parse', 'HEAD')
  }
  commit('README.md', 'x\n')
  return { home, repo, scratch, commit }
}
const worktreeCount = (repo: string) =>
  sh(repo, 'worktree', 'list', '--porcelain')
    .split('\n')
    .filter(l => l.startsWith('worktree ')).length

describe('syncTargetBranch', () => {
  it('fast-forwards a behind integration branch by CAS (no worktree) and is a no-op once current', () => {
    const { repo, scratch, commit } = makeRepo()
    sh(repo, 'branch', 'agents/int')
    const mainTip = commit('main.txt', 'm\n')
    const s = syncTargetBranch({ repoRoot: repo, ref: 'agents/int', git, scratchRoot: scratch })
    assert.equal(s.status, 'fast-forward', JSON.stringify(s))
    assert.equal(sh(repo, 'rev-parse', 'agents/int'), mainTip)
    const again = syncTargetBranch({ repoRoot: repo, ref: 'agents/int', git, scratchRoot: scratch })
    assert.equal(again.status, 'up-to-date')
  })

  it('a diverged branch gets a --no-edit merge in a temporary worktree that is removed afterwards', () => {
    const { repo, scratch, commit } = makeRepo()
    sh(repo, 'checkout', '-q', '-b', 'agents/int')
    const intTip = commit('int.txt', 'i\n')
    sh(repo, 'checkout', '-q', 'main')
    const mainTip = commit('main.txt', 'm\n')
    const s = syncTargetBranch({ repoRoot: repo, ref: 'agents/int', git, scratchRoot: scratch })
    assert.equal(s.status, 'merged', JSON.stringify(s))
    assert.equal(sh(repo, 'rev-parse', 'agents/int^1'), intTip)
    assert.equal(sh(repo, 'rev-parse', 'agents/int^2'), mainTip)
    assert.match(sh(repo, 'log', '-1', '--format=%s', 'agents/int'), /Merge main into agents\/int/)
    assert.equal(worktreeCount(repo), 1)
    assert.deepEqual(readdirSync(scratch), [])
  })

  it('a genuine conflict aborts cleanly: the branch is untouched and the scratch worktree is gone', () => {
    const { repo, scratch, commit } = makeRepo()
    sh(repo, 'checkout', '-q', '-b', 'agents/int')
    const intTip = commit('README.md', 'int\n')
    sh(repo, 'checkout', '-q', 'main')
    commit('README.md', 'main\n')
    const s = syncTargetBranch({ repoRoot: repo, ref: 'agents/int', git, scratchRoot: scratch })
    assert.equal(s.ok, false)
    assert.equal(s.status, 'conflict')
    assert.match(s.line, /agents\/int: conflicts with main in README\.md/)
    assert.equal(sh(repo, 'rev-parse', 'agents/int'), intTip)
    assert.equal(worktreeCount(repo), 1)
    assert.deepEqual(readdirSync(scratch), [])
  })

  it('a checked-out target merges in place when clean and refuses when dirty', () => {
    const { home, repo, scratch, commit } = makeRepo()
    const wt = join(home, 'int-wt')
    sh(repo, 'worktree', 'add', '-q', '-b', 'agents/int', wt)
    commit('main.txt', 'm\n')
    writeFileSync(join(wt, 'dirty.txt'), 'd\n')
    const input = {
      repoRoot: repo,
      ref: 'agents/int',
      git,
      scratchRoot: scratch,
      targetWorktree: wt,
    }
    const isDirty = (d: string) => git(d, ['status', '--porcelain']).stdout !== ''
    const dirty = syncTargetBranch({ ...input, isDirty })
    assert.equal(dirty.ok, false)
    assert.match(dirty.line, /checked out at .*int-wt with uncommitted changes/)
    rmSync(join(wt, 'dirty.txt'))
    const clean = syncTargetBranch({ ...input, isDirty })
    assert.equal(clean.status, 'merged', JSON.stringify(clean))
    assert.ok(existsSync(join(wt, 'main.txt')), 'the checked-out worktree moved with its branch')
  })

  it('merges only the freshest upstream: a stale origin/main never wins, a newer one does', () => {
    const { repo, scratch, commit } = makeRepo()
    const stale = sh(repo, 'rev-parse', 'HEAD')
    sh(repo, 'branch', 'agents/int')
    const mainTip = commit('main.txt', 'm\n')
    sh(repo, 'update-ref', 'refs/remotes/origin/main', stale)
    const s = syncTargetBranch({ repoRoot: repo, ref: 'agents/int', git, scratchRoot: scratch })
    assert.match(s.line, /fast-forward main at/)
    assert.equal(sh(repo, 'rev-parse', 'agents/int'), mainTip)
    sh(repo, 'checkout', '-q', '--detach')
    const originTip = commit('origin.txt', 'o\n')
    sh(repo, 'update-ref', 'refs/remotes/origin/main', originTip)
    const o = syncTargetBranch({ repoRoot: repo, ref: 'agents/int', git, scratchRoot: scratch })
    assert.match(o.line, /fast-forward origin\/main at/)
    assert.equal(sh(repo, 'rev-parse', 'agents/int'), originTip)
  })
})

describe('openAuditMirror', () => {
  it('writes the branch-only three-dot diff into a detached worktree; close() removes it', () => {
    const { repo, scratch, commit } = makeRepo()
    sh(repo, 'checkout', '-q', '-b', 'agents/feat')
    commit('feat.txt', 'feature\n')
    sh(repo, 'checkout', '-q', 'main')
    commit('later-main.txt', 'unrelated\n')
    const m = openAuditMirror({ repoRoot: repo, ref: 'agents/feat', git, scratchRoot: scratch })
    assert.ok(m.ok, JSON.stringify(m))
    assert.equal(auditDiffName('agents/feat'), 'agents_feat.diff')
    const diff = readFileSync(m.diffPath, 'utf8')
    assert.match(diff, /\+\+\+ b\/feat\.txt/)
    assert.doesNotMatch(diff, /later-main/)
    assert.equal(git(m.dir, ['symbolic-ref', '-q', 'HEAD']).code, 1, 'detached')
    m.close()
    assert.ok(!existsSync(m.dir))
    assert.equal(worktreeCount(repo), 1)
    const missing = openAuditMirror({
      repoRoot: repo,
      ref: 'agents/nope',
      git,
      scratchRoot: scratch,
    })
    assert.deepEqual(missing, { ok: false, reason: 'agents/nope does not resolve to a commit' })
    assert.match(auditBranchProblem('agents/../x') ?? '', /invalid branch name/)
  })
})

/** Stub `claude`: records its cwd + the mirror diff, then a clean research result naming them. */
const CLAUDE_STUB = `#!/usr/bin/env node
const fs = require('node:fs')
const M = ${JSON.stringify(MODEL)}
process.stdin.resume().on('end', () => {
  const diff = fs.existsSync('agents_feat.diff') ? fs.readFileSync('agents_feat.diff', 'utf8') : ''
  fs.writeFileSync(process.env.FAKE_PROBE, JSON.stringify({ cwd: process.cwd(), diff }))
  const usage = { input_tokens: 1, output_tokens: 1 }
  for (const f of [
    { type: 'system', subtype: 'init', model: M, session_id: 's' },
    { type: 'assistant', message: { model: M, role: 'assistant', content: [{ type: 'text', text: 'ok' }] } },
    { type: 'result', subtype: 'success', is_error: false, safety_stops: 0, result: 'AUDITED ' + process.cwd(),
      usage, modelUsage: { [M]: { inputTokens: 1, outputTokens: 1 } } },
  ]) process.stdout.write(JSON.stringify(f) + '\\n')
})
`

describe('kovo-dispatch real process: --target-branch sync + --audit-branch mirror', () => {
  it('syncs agents/int with main before launch, runs research inside the agents/feat mirror, removes it', () => {
    const { home, repo, commit } = makeRepo()
    sh(repo, 'branch', 'agents/int')
    sh(repo, 'checkout', '-q', '-b', 'agents/feat')
    commit('feat.txt', 'feature\n')
    sh(repo, 'checkout', '-q', 'main')
    const mainTip = commit('main.txt', 'm\n')
    const bin = join(home, 'bin')
    const state = join(home, 'state')
    mkdirSync(bin)
    writeFileSync(join(bin, 'claude'), CLAUDE_STUB)
    chmodSync(join(bin, 'claude'), 0o755)
    writeFileSync(join(home, 'brief.md'), 'Audit the feature diff.\n')
    const out = join(home, 'result.txt')
    const probe = join(home, 'probe.json')
    const args = ['--repo', repo, '--stream', 'audit-feat', '--prompt-file', join(home, 'brief.md')]
    args.push('--mode', 'research', '--out', out, '--pool', 'local')
    args.push('--target-branch', 'agents/int', '--audit-branch', 'agents/feat')
    const r = spawnSync(process.execPath, [KOVO_DISPATCH, ...args], {
      cwd: repo,
      encoding: 'utf8',
      timeout: 30_000,
      env: {
        ...process.env,
        HOME: home,
        KOVO_TMPDIR: join(home, 'kovo-tmp'),
        PATH: `${bin}:${process.env.PATH}`,
        KOVO_DISPATCH_CLAUDE_BIN: join(bin, 'claude'),
        KOVO_COMPUTE_POOL: 'local',
        KOVO_POOL_OFF: '',
        CI: '',
        KOVO_POOL_LEASES_OFF: '1',
        KOVO_CYBER_ENV_FILE: join(home, 'no-cyber.env'),
        KOVO_STATE_DIR: state,
        KOVO_DISPATCH_LOG_DIR: join(state, 'logs'),
        KOVO_DISPATCH_RESEARCH_HANDOFF_DIR: join(state, 'handoffs'),
        KOVO_DISPATCH_AUTO_FALLBACK: 'none',
        KOVO_WORKER_REGISTRY: '0',
        KOVO_WORKER_MEM_CAP: '0',
        FAKE_PROBE: probe,
      },
    })
    const all = `${r.stdout}\n${r.stderr}`
    assert.equal(r.status, 0, all)
    assert.match(r.stderr, /TARGET_SYNC status=fast-forward agents\/int fast-forward main at/)
    assert.equal(sh(repo, 'rev-parse', 'agents/int'), mainTip, 'synced before launch')
    assert.match(r.stderr, new RegExp(`start jobs=1 pool=local base=${mainTip.slice(0, 8)} `))
    const seen = JSON.parse(readFileSync(probe, 'utf8')) as { cwd: string; diff: string }
    assert.match(seen.cwd, /kovo-audit-mirror-[^/]+\/mirror$/)
    assert.match(seen.diff, /\+\+\+ b\/feat\.txt/)
    assert.doesNotMatch(seen.diff, /main\.txt/)
    assert.equal(readFileSync(out, 'utf8').trim(), `AUDITED ${seen.cwd}`)
    assert.ok(!existsSync(seen.cwd), 'mirror removed on exit')
    assert.equal(worktreeCount(repo), 1)
  })

  it('--audit-branch is refused for implement jobs and alongside --target-mirror (usage, exit 2)', () => {
    const { home, repo } = makeRepo()
    writeFileSync(join(home, 'brief.md'), 'x\n')
    const base = [
      '--repo',
      repo,
      '--stream',
      's',
      '--prompt-file',
      join(home, 'brief.md'),
      '--dry-run',
    ]
    const run = (extra: string[]) =>
      spawnSync(process.execPath, [KOVO_DISPATCH, ...base, ...extra], {
        encoding: 'utf8',
        cwd: repo,
      })
    const impl = run(['--audit-branch', 'agents/feat'])
    assert.equal(impl.status, 2, impl.stderr)
    assert.match(impl.stderr, /auditBranch only applies to research\/review/)
    const both = run(['--mode', 'review', '--audit-branch', 'main', '--target-mirror', repo])
    assert.equal(both.status, 2, both.stderr)
    assert.match(both.stderr, /auditBranch cannot be combined with targetMirror/)
    // Explicit auto pool: CI / KOVO_POOL_OFF=1 default to `local`, which (by design) reports no pin reason.
    const plan = run(['--mode', 'review', '--audit-branch', 'main', '--pool', 'auto'])
    assert.equal(plan.status, 0, plan.stderr)
    const job = (JSON.parse(plan.stdout) as { jobs: Array<Record<string, any>> }).jobs[0]
    assert.equal(job.auditBranch, 'main')
    assert.match(job.placement.pinnedLocal, /external repo|audit mirror/)
    assert.match(job.runBatchJob.cmd, /'--audit-branch' 'main'/)
  })
})
