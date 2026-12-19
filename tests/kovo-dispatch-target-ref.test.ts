/**
 * kovo-dispatch: a finished job's head moves its branch and the `--target-branch` ref by compare-and-swap
 * fast-forward (never forced: TARGET_REF_NOT_FF), and the preflight gate's `--base` range checks start at the
 * newest merge-base with the integration branch / origin/main / main, so commits a job merged in from main are
 * never the branch's to account for. Hermetic temp git repos; the end-to-end cases run the REAL
 * `scripts/kovo-dispatch.mjs` with a stub `claude` on PATH (zero live LLM calls).
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  TARGET_REF_NOT_FF,
  advanceRefToHead,
  gateRangeBase,
  refAdvanceLine,
} from '../scripts/lib/kovo-dispatch-target-ref.mts'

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

/** Temp HOME + repo on main (README); `withScripts` links the real scripts/ in for an in-repo dispatch. */
function makeRepo({ withScripts = false } = {}) {
  const home = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-target-ref-')))
  tmpRoots.push(home)
  const repo = join(home, 'repo')
  mkdirSync(repo)
  sh(repo, 'init', '-q', '-b', 'main')
  sh(repo, 'config', 'user.email', 't@t')
  sh(repo, 'config', 'user.name', 't')
  const commit = (file: string, text: string) => {
    writeFileSync(join(repo, file), text)
    sh(repo, 'add', file)
    sh(repo, 'commit', '-q', '-m', `edit ${file}`)
    return sh(repo, 'rev-parse', 'HEAD')
  }
  if (withScripts) {
    symlinkSync(join(REPO_ROOT, 'scripts'), join(repo, 'scripts'))
    sh(repo, 'add', 'scripts')
  }
  commit('README.md', 'x\n')
  return { home, repo, commit }
}

/** agents/int carries its own commit; main then moves on with a tunable-only commit the integration branch lacks. */
function integrationRepo(o: { withScripts?: boolean } = {}) {
  const r = makeRepo(o)
  sh(r.repo, 'checkout', '-q', '-b', 'agents/int')
  const intTip = r.commit('int.txt', 'int\n')
  sh(r.repo, 'checkout', '-q', 'main')
  const mainTip = r.commit('tunable.txt', 'MAX_TUNABLE=2\n')
  return { ...r, intTip, mainTip }
}

describe('advanceRefToHead: compare-and-swap fast-forward, never forced', () => {
  it('fast-forwards a descendant head, no-ops a contained one, refuses a diverged one', () => {
    const { repo, commit } = makeRepo()
    const base = sh(repo, 'rev-parse', 'HEAD')
    sh(repo, 'branch', 'agents/t')
    const ahead = commit('a.txt', 'a\n')
    const isDirty = () => false
    const at = { git, repoRoot: repo, ref: 'agents/t', worktree: null, isDirty }
    assert.deepEqual(advanceRefToHead({ ...at, head: ahead }), {
      ok: true,
      status: 'fast-forward',
      sha: ahead,
    })
    assert.equal(sh(repo, 'rev-parse', 'agents/t'), ahead)
    assert.deepEqual(advanceRefToHead({ ...at, head: base }), {
      ok: true,
      status: 'noop',
      sha: ahead,
    })
    sh(repo, 'checkout', '-q', '--detach', base)
    const diverged = commit('b.txt', 'b\n')
    const r = advanceRefToHead({ ...at, head: diverged })
    assert.equal(r.ok, false)
    assert.equal(r.status, 'not-ff')
    assert.equal(sh(repo, 'rev-parse', 'agents/t'), ahead, 'a non-fast-forward never moves the ref')
    assert.match(
      refAdvanceLine('agents/t', diverged, r),
      new RegExp(`${TARGET_REF_NOT_FF} ref=agents/t `),
    )
  })

  it('a ref that moves between the read and the update is refused by the compare-and-swap', () => {
    const { repo, commit } = makeRepo()
    sh(repo, 'branch', 'agents/t')
    const ahead = commit('a.txt', 'a\n')
    const racer = commit('c.txt', 'c\n')
    const racing = (cwd: string, args: string[]) => {
      if (args[0] === 'update-ref') sh(repo, 'update-ref', 'refs/heads/agents/t', racer)
      return git(cwd, args)
    }
    const r = advanceRefToHead({
      git: racing,
      repoRoot: repo,
      ref: 'agents/t',
      head: ahead,
      worktree: null,
      isDirty: () => false,
    })
    assert.equal(r.ok, false)
    assert.equal(r.status, 'not-ff')
    assert.equal(
      sh(repo, 'rev-parse', 'agents/t'),
      racer,
      'the racing writer wins; nothing is forced over it',
    )
  })
})

describe('gateRangeBase: main merged into a job is excluded from the gate range', () => {
  it('uses merge-base(main) when the job merged main, the integration tip otherwise; origin/main wins when newer', () => {
    const { repo, commit, intTip, mainTip } = integrationRepo()
    sh(repo, 'checkout', '-q', '-b', 'agents/feat', intTip)
    const plain = commit('feat.txt', 'f\n')
    assert.equal(
      gateRangeBase({ git, repoRoot: repo, reviewBase: 'agents/int', head: plain }),
      intTip,
    )
    sh(repo, 'merge', '-q', '--no-edit', 'main')
    const merged = commit('feat2.txt', 'f2\n')
    assert.equal(
      git(repo, ['merge-base', 'agents/int', merged]).stdout,
      intTip,
      'the old base would own main',
    )
    assert.equal(
      gateRangeBase({ git, repoRoot: repo, reviewBase: 'agents/int', head: merged }),
      mainTip,
    )
    // A fresher origin/main the job merged beats a lagging local main.
    sh(repo, 'checkout', '-q', '-b', 'upstream', 'main')
    const originTip = commit('origin.txt', 'o\n')
    sh(repo, 'update-ref', 'refs/remotes/origin/main', originTip)
    sh(repo, 'checkout', '-q', 'agents/feat')
    sh(repo, 'merge', '-q', '--no-edit', originTip)
    const head = sh(repo, 'rev-parse', 'HEAD')
    assert.equal(gateRangeBase({ git, repoRoot: repo, reviewBase: 'agents/int', head }), originTip)
    assert.equal(gateRangeBase({ git, repoRoot: repo, reviewBase: 'agents/nope', head }), null)
  })
})

/**
 * Stub `claude` (implement job): detaches HEAD, merges `main` (FAKE_MODE=merge-main) or forks off the base's
 * parent (FAKE_MODE=diverge), then commits feat.txt, leaving the job's commits on a detached HEAD.
 */
const CLAUDE_STUB = `#!/usr/bin/env node
const fs = require('node:fs')
const { spawnSync } = require('node:child_process')
const M = ${JSON.stringify(MODEL)}
process.stdin.resume()
process.stdin.on('end', () => {
  const g = (...a) => spawnSync('git', ['-c', 'user.name=w', '-c', 'user.email=w@w', ...a], { encoding: 'utf8' })
  if (process.env.FAKE_MODE === 'diverge') g('checkout', '-q', '--detach', 'HEAD~1')
  else {
    g('checkout', '-q', '--detach')
    g('merge', '-q', '--no-edit', 'main')
  }
  fs.writeFileSync('feat.txt', 'feature\\n')
  g('add', 'feat.txt')
  g('commit', '-q', '-m', 'feat: the job commit')
  const usage = { input_tokens: 1, output_tokens: 1 }
  for (const f of [
    { type: 'system', subtype: 'init', model: M, session_id: 's' },
    { type: 'assistant', message: { model: M, role: 'assistant', content: [{ type: 'text', text: 'ok' }] } },
    { type: 'result', subtype: 'success', is_error: false, safety_stops: 0, result: 'DONE', usage,
      modelUsage: { [M]: { inputTokens: 1, outputTokens: 1 } } },
  ]) process.stdout.write(JSON.stringify(f) + '\\n')
})
`
/** Stand-in for the contract-change lint: fails when main's tunable commit is inside the gate's --base range. */
const GATE_CMD = 'test -z "$(git log --format=%H "$KOVO_GATE_BASE_REF"..HEAD -- tunable.txt)"'

/** Real `node scripts/kovo-dispatch.mjs`: one implement job `feat` onto `--target-branch agents/int --no-target-sync`. */
function dispatchFeat(home: string, repo: string, mode: 'merge-main' | 'diverge') {
  const bin = join(home, 'bin')
  const state = join(home, 'state')
  mkdirSync(bin, { recursive: true })
  writeFileSync(join(bin, 'claude'), CLAUDE_STUB)
  chmodSync(join(bin, 'claude'), 0o755)
  writeFileSync(join(home, 'brief.md'), 'Add feat.txt.\n')
  const args = ['--stream', 'feat', '--prompt-file', join(home, 'brief.md'), '--mode', 'implement']
  args.push(
    '--model',
    'opus',
    '--pool',
    'local',
    '--target-branch',
    'agents/int',
    '--no-target-sync',
  )
  const r = spawnSync(process.execPath, [KOVO_DISPATCH, ...args], {
    cwd: repo,
    encoding: 'utf8',
    timeout: 60_000,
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
      KOVO_DISPATCH_TRANSIENT_RETRY_MS: '1',
      KOVO_WORKER_REGISTRY: '0',
      KOVO_WORKER_MEM_CAP: '0',
      KOVO_NO_REMOTE_SYNC: '1',
      KOVO_PREFLIGHT_GATE_CMD: GATE_CMD,
      KOVO_TSC_CACHE_DIR: join(home, 'no-tsc-cache'),
      KOVO_TSC_CACHE_FILE: '',
      FAKE_MODE: mode,
    },
  })
  return { ...r, all: `${r.stdout}\n${r.stderr}` }
}

describe(
  'kovo-dispatch --target-branch: the job head moves the refs (real process)',
  { concurrency: true },
  () => {
    it('a detached-HEAD job that merged main fast-forwards agents/feat and agents/int; the gate range excludes main', () => {
      const { home, repo, intTip, mainTip } = integrationRepo({ withScripts: true })
      const r = dispatchFeat(home, repo, 'merge-main')
      assert.equal(r.status, 0, r.all)
      const feat = sh(repo, 'rev-parse', 'agents/feat')
      assert.equal(sh(repo, 'log', '-1', '--format=%s', feat), 'feat: the job commit', r.all)
      assert.match(r.stderr, new RegExp(`TARGET_REF_FF ref=agents/feat sha=${feat.slice(0, 12)}`))
      assert.match(r.stderr, /PREFLIGHT_GATE_PASS job=feat base=agents\/int/)
      assert.match(
        r.stderr,
        /INT_MERGE_DONE job=feat into=agents\/int exit=0 int-merge: fast-forward/,
      )
      assert.equal(
        sh(repo, 'rev-parse', 'agents/int'),
        feat,
        'the target branch moved to the job head',
      )
      for (const sha of [intTip, mainTip])
        assert.equal(git(repo, ['merge-base', '--is-ancestor', sha, feat]).code, 0)
    })

    it('a job head that does not descend from its branch fails TARGET_REF_NOT_FF; neither ref moves', () => {
      const { home, repo, intTip } = integrationRepo({ withScripts: true })
      const r = dispatchFeat(home, repo, 'diverge')
      assert.notEqual(r.status, 0, r.all)
      assert.match(r.stderr, new RegExp(`${TARGET_REF_NOT_FF} ref=agents/feat `), r.all)
      assert.doesNotMatch(r.stderr, /INT_MERGE_DONE/)
      assert.equal(sh(repo, 'rev-parse', 'agents/feat'), intTip, 'the job branch is never forced')
      assert.equal(sh(repo, 'rev-parse', 'agents/int'), intTip, 'the target branch never moves')
    })
  },
)
