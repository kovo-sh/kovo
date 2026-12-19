/**
 * kovo-dispatch `--no-target-sync` (held experiments keep their base; never with `--promote-main`) and the default
 * TARGET_SYNC conflict path (no opt-in flag; nested-resolver E2E cases: kovo-dispatch-target-sync-autoresolve-default).
 * Hermetic temp git repos, a stub `claude` on PATH, zero live LLM calls; the resolver itself runs in-process.
 */
import { after, describe, it, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  symlinkSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  resolveTargetSyncConflict,
  syncTargetBranch,
  targetSyncFlagProblem,
  type ResolverRequest,
} from '../scripts/lib/kovo-dispatch-target-branch.mts'
import { makeFixtureRepo } from './helpers/git-fixture-template.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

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

/**
 * Temp HOME with `repo` on main; `commit` writes one file on the current branch. The real scripts/ is linked in
 * (an in-repo dispatch: job worktrees exec `node scripts/kovo-dispatch.mjs`) unless `bare`.
 */
function makeRepo({ bare = false } = {}) {
  const home = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-tsync-resolve-')))
  tmpRoots.push(home)
  const repo = join(home, 'repo')
  mkdirSync(repo)
  makeFixtureRepo('empty-main', { repo, identity: { name: 't', email: 't@t' } })
  const commit = (file: string, text: string) => {
    mkdirSync(dirname(join(repo, file)), { recursive: true })
    writeFileSync(join(repo, file), text)
    sh(repo, 'add', file)
    sh(repo, 'commit', '-q', '-m', `edit ${file}`)
    return sh(repo, 'rev-parse', 'HEAD')
  }
  if (!bare) {
    symlinkSync(join(REPO_ROOT, 'scripts'), join(repo, 'scripts'))
    sh(repo, 'add', 'scripts')
  }
  commit('README.md', 'x\n')
  return { home, repo, commit }
}

/** Stub `claude`: a research job records its cwd. */
const CLAUDE_STUB = `#!/usr/bin/env node
const fs = require('node:fs')
const M = ${JSON.stringify(MODEL)}
process.stdin.resume()
process.stdin.on('end', () => {
  fs.writeFileSync(process.env.FAKE_PROBE, JSON.stringify({ cwd: process.cwd() }))
  const usage = { input_tokens: 1, output_tokens: 1 }
  for (const f of [
    { type: 'system', subtype: 'init', model: M, session_id: 's' },
    { type: 'assistant', message: { model: M, role: 'assistant', content: [{ type: 'text', text: 'ok' }] } },
    { type: 'result', subtype: 'success', is_error: false, safety_stops: 0, result: 'DONE', usage,
      modelUsage: { [M]: { inputTokens: 1, outputTokens: 1 } } },
  ]) process.stdout.write(JSON.stringify(f) + '\\n')
})
`

/**
 * Host vars the dispatcher tree may read. Everything else (gate/runner `KOVO_*`, `XDG_*`, `NODE_OPTIONS`, ...) is
 * dropped so a run behaves the same under `run-fast-tests` as under plain `node --test`.
 */
const HOST_ENV_KEYS = ['USER', 'LOGNAME', 'SHELL', 'LANG', 'LC_ALL', 'TZ']
/** `node` on PATH (job scripts `exec node`, the stub's shebang) is the test's own node, never a HOME-keyed shim. */
const hostPath = (bin: string) => [bin, dirname(process.execPath), process.env.PATH].join(':')

/** Teardown + lifetime owner of one dispatcher tree: a case's `TestContext`, or the file-level suite context below. */
type DispatchOwner = Pick<TestContext, 'after' | 'signal'>

/**
 * Real `node scripts/kovo-dispatch.mjs` (one research job) run inside the temp repo (`--repo` only via `extra`).
 * Async, so the cases of each concurrent describe overlap their dispatcher trees.
 * The parent's terminal is uncapped (`KOVO_DISPATCH_VERBOSE=1`): the compact 2 KB console keeps a head + tail, so a
 * long nested resolver transcript (path-length and host-load dependent) can drop TARGET_SYNC_RESOLVED mid-run.
 * The owner's signal is the only clock: a fixed child timeout killed still-progressing nested trees under gate load.
 */
async function dispatch(
  t: DispatchOwner,
  home: string,
  repo: string,
  extra: string[],
  env: Record<string, string> = {},
) {
  const bin = join(home, 'bin')
  const state = join(home, 'state')
  mkdirSync(bin, { recursive: true })
  writeFileSync(join(bin, 'claude'), CLAUDE_STUB)
  chmodSync(join(bin, 'claude'), 0o755)
  writeFileSync(join(home, 'brief.md'), 'Summarize the integration branch.\n')
  const args = ['--stream', 'held-audit', '--prompt-file', join(home, 'brief.md')]
  args.push('--mode', 'research', '--out', join(home, 'result.txt'), '--pool', 'local', ...extra)
  const r = await spawnAsync(t, process.execPath, [KOVO_DISPATCH, ...args], {
    cwd: repo,
    signal: t.signal,
    env: {
      ...Object.fromEntries(
        HOST_ENV_KEYS.flatMap(k => (process.env[k] ? [[k, process.env[k]]] : [])),
      ),
      HOME: home,
      KOVO_TMPDIR: join(home, 'kovo-tmp'),
      PATH: hostPath(bin),
      KOVO_DISPATCH_CLAUDE_BIN: join(bin, 'claude'),
      KOVO_COMPUTE_POOL: 'local',
      KOVO_POOL_OFF: '',
      CI: '',
      KOVO_POOL_LEASES_OFF: '1',
      KOVO_CYBER_ENV_FILE: join(home, 'no-cyber.env'),
      KOVO_STATE_DIR: state,
      KOVO_DISPATCH_LOG_DIR: join(state, 'logs'),
      KOVO_DISPATCH_VERBOSE: '1',
      KOVO_DISPATCH_RESEARCH_HANDOFF_DIR: join(state, 'handoffs'),
      KOVO_DISPATCH_AUTO_FALLBACK: 'none',
      KOVO_DISPATCH_TRANSIENT_RETRY_MS: '1',
      KOVO_WORKER_REGISTRY: '0',
      KOVO_WORKER_MEM_CAP: '0',
      KOVO_NO_REMOTE_SYNC: '1',
      KOVO_PREFLIGHT_GATE_CMD: 'true',
      KOVO_TSC_CACHE_DIR: join(home, 'no-tsc-cache'),
      KOVO_TSC_CACHE_FILE: '',
      FAKE_PROBE: join(home, 'probe.json'),
      ...env,
    },
  })
  const all = `${r.stdout}\n${r.stderr}`
  assert.equal(r.signal, null, `dispatch killed by ${r.signal}\n${all}`)
  assert.doesNotMatch(all, /OUTPUT_TRUNCATED|\] LOG path=/, `compact terminal cap active:\n${all}`)
  return { ...r, all }
}
describe('--no-target-sync (held experimental branches)', { concurrency: true }, () => {
  it('--no-target-sync --promote-main is rejected fail-closed (usage, exit 2, nothing synced)', async t => {
    const { home, repo, commit } = makeRepo()
    sh(repo, 'branch', 'agents/exp-held')
    const heldTip = sh(repo, 'rev-parse', 'agents/exp-held')
    commit('main.txt', 'm\n')
    const r = await dispatch(t, home, repo, [
      '--target-branch',
      'agents/exp-held',
      '--promote-main',
      '--no-target-sync',
    ])
    assert.equal(r.status, 2, r.all)
    assert.match(r.stderr, /--no-target-sync cannot be combined with --promote-main/)
    assert.equal(sh(repo, 'rev-parse', 'agents/exp-held'), heldTip)
    assert.ok(!existsSync(join(home, 'probe.json')), 'no job launched')
    const base = { targetBranch: 'agents/x', promoteMain: false }
    assert.match(
      targetSyncFlagProblem({ ...base, targetBranch: null, noTargetSync: true }) ?? '',
      /requires --target-branch/,
    )
    assert.equal(targetSyncFlagProblem({ ...base, noTargetSync: true }), null)
    assert.equal(targetSyncFlagProblem({ ...base, promoteMain: true }), null)
  })
})

describe(
  'TARGET_SYNC conflict resolver by default (bounded 1-attempt, no flag)',
  { concurrency: true },
  () => {
    it('passes --allow-kernel only when the target diff carries kernel-lane files', async () => {
      const { home, repo, commit } = makeRepo({ bare: true })
      commit(
        'scripts/kernel-manifest.json',
        JSON.stringify({ files: ['src/server/kernel/oracle.ts'] }),
      )
      sh(repo, 'checkout', '-q', '-b', 'agents/int')
      commit('src/server/kernel/oracle.ts', 'int\n')
      commit('README.md', 'int\n')
      sh(repo, 'checkout', '-q', 'main')
      commit('README.md', 'main\n')
      const scratchRoot = join(home, 'scratch')
      mkdirSync(scratchRoot)
      const s = syncTargetBranch({ repoRoot: repo, ref: 'agents/int', git, scratchRoot })
      assert.equal(s.status, 'conflict', JSON.stringify(s))
      if (s.status !== 'conflict') return
      const seen: ResolverRequest[] = []
      const lines: string[] = []
      const out = await resolveTargetSyncConflict({
        conflict: s,
        ref: 'agents/int',
        repoRoot: repo,
        script: KOVO_DISPATCH,
        scratchRoot,
        pool: 'local',
        run: async req => {
          seen.push(req)
          assert.match(
            readFileSync(req.argv[req.argv.indexOf('--prompt-file') + 1], 'utf8'),
            /- `README\.md`/,
          )
          return { exit: 0 }
        },
        resync: async () => ({ ok: false, status: 'failed', line: 'agents/int: still conflicted' }),
        say: l => lines.push(l),
        now: () => new Date('2026-12-12T01:02:03Z'),
      })
      assert.equal(seen.length, 1)
      assert.deepEqual(seen[0].kernelFiles, ['src/server/kernel/oracle.ts'])
      assert.ok(seen[0].argv.includes('--allow-kernel'))
      assert.equal(seen[0].stream, 'tsync-agents-int-20261212010203')
      for (const f of ['--no-target-sync', '--no-auto-escalate', '--auto-merge'])
        assert.ok(seen[0].argv.includes(f))
      assert.equal(seen[0].argv[seen[0].argv.indexOf('--auto-repair') + 1], '0')
      assert.equal(out.ok, false)
      assert.match(
        out.line,
        /still not synced after resolver agents\/tsync-agents-int-20261212010203/,
      )
      assert.deepEqual(readdirSync(scratchRoot), [], 'the brief scratch dir is removed')
    })
  },
)

/** agents/int and main both rewrote each of `files` (bare repo: no linked scripts/ to collide with the seed). */
function generatedConflictRepo(files: string[]) {
  const r = makeRepo({ bare: true })
  sh(r.repo, 'checkout', '-q', '-b', 'agents/int')
  for (const f of files) r.commit(f, `int ${f}\n`)
  sh(r.repo, 'checkout', '-q', 'main')
  for (const f of files) r.commit(f, `main ${f}\n`)
  sh(r.repo, 'checkout', '-q', '--detach')
  const scratchRoot = join(r.home, 'scratch')
  mkdirSync(scratchRoot)
  return { ...r, scratchRoot }
}

describe(
  'TARGET_SYNC takes main for train-owned generated JSON conflicts',
  { concurrency: true },
  () => {
    const TIMINGS = 'scripts/fast-test-timings.json'

    it("a timings-only conflict merges with main's copy and names the waived file", () => {
      const { repo, scratchRoot } = generatedConflictRepo([TIMINGS])
      const s = syncTargetBranch({ repoRoot: repo, ref: 'agents/int', git, scratchRoot })
      assert.equal(s.status, 'merged-train-owned', s.line)
      assert.ok(s.ok && s.status === 'merged-train-owned')
      assert.deepEqual(s.waived, [TIMINGS])
      assert.match(
        s.line,
        /train-owned, rebuilt by the merge train: scripts\/fast-test-timings\.json/,
      )
      assert.equal(sh(repo, 'show', `agents/int:${TIMINGS}`), `main ${TIMINGS}`)
      assert.equal(sh(repo, 'rev-list', '--parents', '-n1', 'agents/int').split(' ').length, 3)
      assert.match(
        sh(repo, 'log', '-1', '--format=%B', 'agents/int'),
        /train-owned, rebuilt by the merge train/,
      )
    })

    it('merges in place in a clean target worktree too', () => {
      const { repo, home, scratchRoot } = generatedConflictRepo([TIMINGS])
      const wt = join(home, 'int-wt')
      sh(repo, 'worktree', 'add', '-q', wt, 'agents/int')
      const s = syncTargetBranch({
        repoRoot: repo,
        ref: 'agents/int',
        git,
        scratchRoot,
        targetWorktree: wt,
      })
      assert.equal(s.status, 'merged-train-owned', s.line)
      assert.equal(readFileSync(join(wt, TIMINGS), 'utf8'), `main ${TIMINGS}\n`)
      assert.equal(git(wt, ['status', '--porcelain']).stdout, '')
    })

    it('timings + a source conflict aborts and reports only the source file', () => {
      const { repo, scratchRoot } = generatedConflictRepo([TIMINGS, 'src/a.ts'])
      const before = sh(repo, 'rev-parse', 'agents/int')
      const s = syncTargetBranch({ repoRoot: repo, ref: 'agents/int', git, scratchRoot })
      assert.equal(s.status, 'conflict')
      assert.ok(!s.ok && s.status === 'conflict')
      assert.deepEqual(s.files, ['src/a.ts'])
      assert.doesNotMatch(s.line, /fast-test-timings/)
      assert.equal(sh(repo, 'rev-parse', 'agents/int'), before)
    })

    it('no generated files: a source conflict is unchanged, a clean merge stays plain merged', () => {
      const c = generatedConflictRepo(['src/b.ts'])
      const s = syncTargetBranch({
        repoRoot: c.repo,
        ref: 'agents/int',
        git,
        scratchRoot: c.scratchRoot,
      })
      assert.ok(!s.ok && s.status === 'conflict')
      assert.deepEqual(s.files, ['src/b.ts'])
      const m = makeRepo({ bare: true })
      sh(m.repo, 'checkout', '-q', '-b', 'agents/int')
      m.commit('int.txt', 'i\n')
      sh(m.repo, 'checkout', '-q', 'main')
      m.commit('main.txt', 'm\n')
      const scratchRoot = join(m.home, 'scratch')
      mkdirSync(scratchRoot)
      assert.equal(
        syncTargetBranch({ repoRoot: m.repo, ref: 'agents/int', git, scratchRoot }).status,
        'merged',
      )
    })
  },
)
