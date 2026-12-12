/**
 * kovo-dispatch `--no-target-sync` (held experiments keep their base; never with `--promote-main`) and
 * `--auto-resolve-target-sync` (one bounded resolver job on a TARGET_SYNC conflict, then a clean re-sync).
 * Hermetic temp git repos, a stub `claude` on PATH, zero live LLM calls. The resolver runs as the REAL nested
 * `kovo-dispatch.mjs` child (implement job onto the target branch), spawned by the real parent process.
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
  sh(repo, 'init', '-q', '-b', 'main')
  sh(repo, 'config', 'user.email', 't@t')
  sh(repo, 'config', 'user.name', 't')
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

/** agents/int and main both rewrote README.md: TARGET_SYNC conflicts. */
function conflictedRepo() {
  const r = makeRepo()
  sh(r.repo, 'checkout', '-q', '-b', 'agents/int')
  const intTip = r.commit('README.md', 'int\n')
  sh(r.repo, 'checkout', '-q', 'main')
  const mainTip = r.commit('README.md', 'main\n')
  return { ...r, intTip, mainTip }
}

/**
 * Stub `claude`: a research job records its cwd + writes a result; the resolver's implement job merges the
 * brief's upstream sha and commits the resolution (FAKE_RESOLVE=fail: aborts the merge, commits nothing).
 */
const CLAUDE_STUB = `#!/usr/bin/env node
const fs = require('node:fs')
const { spawnSync } = require('node:child_process')
const M = ${JSON.stringify(MODEL)}
let prompt = ''
process.stdin.on('data', (c) => (prompt += c))
process.stdin.on('end', () => {
  const g = (...a) => spawnSync('git', ['-c', 'user.name=w', '-c', 'user.email=w@w', ...a], { encoding: 'utf8' })
  const sha = (prompt.match(/git merge --no-edit ([0-9a-f]{40})/) || [])[1]
  if (sha) {
    fs.appendFileSync(process.env.FAKE_RESOLVER_CALLS, process.cwd() + '\\n')
    g('merge', '--no-edit', sha)
    if (process.env.FAKE_RESOLVE === 'fail') g('merge', '--abort')
    else {
      fs.writeFileSync('README.md', 'int+main\\n')
      g('add', 'README.md')
      g('commit', '-q', '--no-edit')
    }
  } else fs.writeFileSync(process.env.FAKE_PROBE, JSON.stringify({ cwd: process.cwd() }))
  const usage = { input_tokens: 1, output_tokens: 1 }
  for (const f of [
    { type: 'system', subtype: 'init', model: M, session_id: 's' },
    { type: 'assistant', message: { model: M, role: 'assistant', content: [{ type: 'text', text: 'ok' }] } },
    { type: 'result', subtype: 'success', is_error: false, safety_stops: 0, result: 'DONE', usage,
      modelUsage: { [M]: { inputTokens: 1, outputTokens: 1 } } },
  ]) process.stdout.write(JSON.stringify(f) + '\\n')
})
`

/** Real `node scripts/kovo-dispatch.mjs` (one research job) run inside the temp repo (`--repo` only via `extra`). */
function dispatch(home: string, repo: string, extra: string[], env: Record<string, string> = {}) {
  const bin = join(home, 'bin')
  const state = join(home, 'state')
  mkdirSync(bin, { recursive: true })
  writeFileSync(join(bin, 'claude'), CLAUDE_STUB)
  chmodSync(join(bin, 'claude'), 0o755)
  writeFileSync(join(home, 'brief.md'), 'Summarize the integration branch.\n')
  const args = ['--stream', 'held-audit', '--prompt-file', join(home, 'brief.md')]
  args.push('--mode', 'research', '--out', join(home, 'result.txt'), '--pool', 'local', ...extra)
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
      KOVO_DISPATCH_TRANSIENT_RETRY_MS: '1',
      KOVO_WORKER_REGISTRY: '0',
      KOVO_WORKER_MEM_CAP: '0',
      KOVO_NO_REMOTE_SYNC: '1',
      KOVO_PREFLIGHT_GATE_CMD: 'true',
      KOVO_TSC_CACHE_DIR: join(home, 'no-tsc-cache'),
      KOVO_TSC_CACHE_FILE: '',
      FAKE_PROBE: join(home, 'probe.json'),
      FAKE_RESOLVER_CALLS: join(home, 'resolver-calls.log'),
      ...env,
    },
  })
  return { ...r, all: `${r.stdout}\n${r.stderr}` }
}
const resolverCalls = (home: string) => {
  const f = join(home, 'resolver-calls.log')
  return existsSync(f) ? readFileSync(f, 'utf8').trim().split('\n').filter(Boolean) : []
}

describe('--no-target-sync (held experimental branches)', { concurrency: true }, () => {
  it('skips TARGET_SYNC on a non-promote target: the job launches from the unsynced branch tip', () => {
    const { home, repo, commit } = makeRepo()
    sh(repo, 'checkout', '-q', '-b', 'agents/exp-held')
    const heldTip = commit('exp.txt', 'experiment\n')
    sh(repo, 'checkout', '-q', 'main')
    commit('main.txt', 'fast-moving main\n')
    const r = dispatch(home, repo, ['--target-branch', 'agents/exp-held', '--no-target-sync'])
    assert.equal(r.status, 0, r.all)
    assert.match(r.stderr, /TARGET_SYNC_SKIPPED target=agents\/exp-held reason=--no-target-sync/)
    assert.doesNotMatch(r.stderr, /TARGET_SYNC status=/)
    assert.equal(sh(repo, 'rev-parse', 'agents/exp-held'), heldTip, 'main was never merged in')
    assert.match(r.stderr, new RegExp(`start jobs=1 pool=local base=${heldTip.slice(0, 8)} `))
    assert.ok(existsSync(join(home, 'probe.json')), 'the job ran')
  })

  it('--no-target-sync --promote-main is rejected fail-closed (usage, exit 2, nothing synced)', () => {
    const { home, repo, commit } = makeRepo()
    sh(repo, 'branch', 'agents/exp-held')
    const heldTip = sh(repo, 'rev-parse', 'agents/exp-held')
    commit('main.txt', 'm\n')
    const r = dispatch(home, repo, [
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
    const both = { ...base, noTargetSync: true, autoResolveTargetSync: true }
    assert.match(
      targetSyncFlagProblem(both) ?? '',
      /cannot be combined with --auto-resolve-target-sync/,
    )
    assert.equal(
      targetSyncFlagProblem({ ...base, autoResolveTargetSync: true, promoteMain: true }),
      null,
    )
  })
})

describe(
  '--auto-resolve-target-sync (bounded 1-attempt conflict resolver)',
  { concurrency: true },
  () => {
    it('a TARGET_SYNC conflict runs ONE nested resolver job, re-syncs clean, then launches the job', () => {
      const { home, repo, intTip, mainTip } = conflictedRepo()
      const r = dispatch(home, repo, [
        '--target-branch',
        'agents/int',
        '--auto-resolve-target-sync',
      ])
      assert.equal(r.status, 0, r.all)
      assert.match(
        r.stderr,
        /TARGET_SYNC_FAILED status=conflict agents\/int: conflicts with main in README\.md/,
      )
      const m = r.stderr.match(
        /TARGET_SYNC_RESOLVE target=agents\/int upstream=main@\w{8} stream=(\S+) attempt=1\/1 allow_kernel=0 files=README\.md/,
      )
      assert.ok(m, r.all)
      assert.equal(resolverCalls(home).length, 1, 'exactly one resolver attempt')
      assert.match(
        r.stderr,
        /TARGET_SYNC_RESOLVED agents\/int resolved via agents\/tsync-agents-int-\d{14}/,
      )
      assert.equal(git(repo, ['merge-base', '--is-ancestor', mainTip, 'agents/int']).code, 0)
      assert.equal(git(repo, ['merge-base', '--is-ancestor', intTip, 'agents/int']).code, 0)
      assert.equal(sh(repo, 'show', 'agents/int:README.md'), 'int+main')
      const tip = sh(repo, 'rev-parse', 'agents/int')
      assert.match(r.stderr, new RegExp(`start jobs=1 pool=local base=${tip.slice(0, 8)} `))
      assert.ok(existsSync(join(home, 'probe.json')), 'the dispatch continued after the resolution')
    })

    it('a failed resolver aborts cleanly: TARGET_SYNC_FAILED, branch untouched, no job, no retry', () => {
      const { home, repo, intTip } = conflictedRepo()
      const r = dispatch(
        home,
        repo,
        ['--target-branch', 'agents/int', '--auto-resolve-target-sync'],
        {
          FAKE_RESOLVE: 'fail',
        },
      )
      assert.equal(r.status, 2, r.all)
      assert.equal(resolverCalls(home).length, 1, 'one attempt, never retried or escalated')
      assert.match(
        r.stderr,
        /TARGET_SYNC_FAILED status=resolve-failed agents\/int: resolver agents\/tsync-\S+ exit=\d+ \(1\/1 attempt/,
      )
      assert.equal(sh(repo, 'rev-parse', 'agents/int'), intTip)
      assert.ok(!existsSync(join(home, 'probe.json')), 'no job launched')
      const ext = makeRepo({ bare: true })
      const flags = ['--target-branch', 'agents/int', '--auto-resolve-target-sync', '--dry-run']
      const refused = dispatch(ext.home, ext.repo, ['--repo', ext.repo, ...flags])
      assert.equal(refused.status, 2, refused.all)
      assert.match(refused.stderr, /--auto-resolve-target-sync cannot apply to an external --repo/)
    })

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
