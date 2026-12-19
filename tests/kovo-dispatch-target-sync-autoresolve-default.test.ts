/**
 * TARGET_SYNC conflicts auto-resolve by default (no opt-in flag) and never fail silently:
 *   - a conflict with no flag runs the ONE bounded resolver job, then re-syncs clean and launches the DAG;
 *   - a resolver failure aborts the dispatch AND appends one `target_sync_failed` row to
 *     `<state>/dispatch-rejections.jsonl` (the `merge-queue-daemon.mjs --status` silent-failure ledger);
 *   - `--no-target-sync` (held experiments) stays untouched: no sync, no resolver, no ledger row;
 *   - an external `--repo` always holds: its conflict is ledgered without a resolver.
 * Hermetic: temp git repos, the real `runKovoDispatch` CLI body with a `--dag` cmd node (no worker, no LLM) and an
 * injected resolver port in place of the nested dispatcher child (the child itself is covered end to end by
 * tests/kovo-dispatch-target-sync-conflict-resolve.test.ts).
 */
import { describe, it, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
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
import { join } from 'node:path'
import {
  TARGET_SYNC_FAILED_KIND,
  settleTargetSyncConflict,
  type ResolverRequest,
  type TargetSyncConflict,
} from '../scripts/lib/kovo-dispatch-target-branch.mts'
import { DISPATCH_REJECTIONS_FILE } from '../scripts/lib/dispatch-rejection-ledger.mts'

type Fn = (...a: any[]) => any
const { runKovoDispatch } = (await import(
  new URL('../scripts/kovo-dispatch.mjs', import.meta.url).href
)) as Record<string, Fn>

const sh = (cwd: string, ...args: string[]) =>
  execFileSync(
    'git',
    ['-C', cwd, '-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'rerere.enabled=false', ...args],
    {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    },
  ).trim()

/** agents/int and main both rewrote README.md, so TARGET_SYNC conflicts. */
function conflictedRepo(t: TestContext) {
  const home = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-tsync-default-')))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const repo = join(home, 'repo')
  mkdirSync(repo)
  sh(repo, 'init', '-q', '-b', 'main')
  const commit = (text: string) => {
    writeFileSync(join(repo, 'README.md'), text)
    sh(repo, 'add', 'README.md')
    sh(repo, 'commit', '-q', '-m', text.trim())
    return sh(repo, 'rev-parse', 'HEAD')
  }
  commit('base\n')
  sh(repo, 'checkout', '-q', '-b', 'agents/int')
  const intTip = commit('int\n')
  sh(repo, 'checkout', '-q', 'main')
  const mainTip = commit('main\n')
  const state = join(home, 'state')
  const env: NodeJS.ProcessEnv = {
    HOME: home,
    PATH: process.env.PATH,
    KOVO_TMPDIR: join(home, 'kovo-tmp'),
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state, // the dispatch-rejections ledger (kovo-state-dir.mts `gate`)
    KOVO_DISPATCH_LOG_DIR: join(state, 'logs'),
    KOVO_WORKTREES_DIR: join(home, 'worktrees'),
    KOVO_COMPUTE_POOL: 'local',
    KOVO_POOL_LEASES_OFF: '1',
    KOVO_WORKER_REGISTRY: '0',
    KOVO_NO_REMOTE_SYNC: '1',
    KOVO_CYBER_ENV_FILE: join(home, 'no-cyber.env'),
  }
  const marker = join(home, 'cmd-ran')
  const dag = join(home, 'dag.json')
  writeFileSync(dag, JSON.stringify([{ id: 'probe', cmd: `git rev-parse HEAD > ${marker}` }]))
  return { home, repo, env, state, intTip, mainTip, marker, dag }
}

type Fixture = ReturnType<typeof conflictedRepo>

/** The real CLI body (`--dag` with one cmd node onto `agents/int`), with `resolver` as the resolver port. */
async function dispatch(fx: Fixture, extra: string[], resolver: (req: ResolverRequest) => number) {
  const calls: ResolverRequest[] = []
  let err = ''
  let out = ''
  const code = await runKovoDispatch(['--dag', fx.dag, '--target-branch', 'agents/int', ...extra], {
    env: fx.env,
    cwd: fx.repo,
    stdout: { write: (c: string) => ((out += c), true) },
    stderr: { write: (c: string) => ((err += c), true) },
    targetSyncResolver: async (req: ResolverRequest) => {
      calls.push(req)
      return { exit: resolver(req) }
    },
  })
  return { code, err, out, calls }
}

const ledgerRows = (dir: string): Record<string, unknown>[] => {
  const f = join(dir, DISPATCH_REJECTIONS_FILE)
  if (!existsSync(f)) return []
  return readFileSync(f, 'utf8')
    .split('\n')
    .filter(Boolean)
    .map(l => JSON.parse(l) as Record<string, unknown>)
}

/** Stand-in for the resolver job: merge main into agents/int in a scratch worktree, keeping both sides. */
function resolveForReal(fx: Fixture, req: ResolverRequest): number {
  const wt = join(fx.home, 'resolver-wt')
  sh(fx.repo, 'worktree', 'add', '-q', wt, req.ref)
  try {
    try {
      sh(wt, 'merge', '--no-edit', req.upstream.sha)
    } catch {
      // the expected conflict: resolved below
    }
    writeFileSync(join(wt, 'README.md'), 'int+main\n')
    sh(wt, 'add', 'README.md')
    sh(wt, 'commit', '-q', '--no-edit')
  } finally {
    sh(fx.repo, 'worktree', 'remove', '--force', wt)
  }
  return 0
}

describe('TARGET_SYNC conflict auto-resolves by default', { concurrency: true }, () => {
  it('a conflict with no flag runs the ONE resolver, re-syncs clean, then runs the DAG', async t => {
    const fx = conflictedRepo(t)
    const r = await dispatch(fx, [], req => resolveForReal(fx, req))
    assert.equal(r.code, 0, r.err)
    assert.equal(r.calls.length, 1, 'exactly one resolver attempt')
    const [req] = r.calls
    assert.deepEqual(
      [req!.ref, req!.upstream.ref, req!.files],
      ['agents/int', 'main', ['README.md']],
    )
    for (const f of ['--no-target-sync', '--auto-merge', '--no-auto-escalate'])
      assert.ok(req!.argv.includes(f), req!.argv.join(' '))
    assert.ok(!req!.argv.includes('--allow-kernel'), 'no kernel files in the diff')
    assert.match(
      r.err,
      /TARGET_SYNC_FAILED status=conflict agents\/int: conflicts with main in README\.md/,
    )
    assert.match(
      r.err,
      /TARGET_SYNC_RESOLVE target=agents\/int upstream=main@\w{8} stream=tsync-agents-int-\d{14}/,
    )
    assert.match(
      r.err,
      /TARGET_SYNC_RESOLVED agents\/int resolved via agents\/tsync-agents-int-\d{14}/,
    )
    assert.equal(sh(fx.repo, 'merge-base', '--is-ancestor', fx.mainTip, 'agents/int'), '')
    assert.equal(sh(fx.repo, 'show', 'agents/int:README.md'), 'int+main')
    assert.ok(existsSync(fx.marker), `the DAG ran after the resolution\n${r.err}`)
    assert.deepEqual(ledgerRows(fx.state), [], 'a resolved sync ledgers nothing')
  })

  it('a resolver failure aborts the dispatch and writes ONE target_sync_failed ledger row', async t => {
    const fx = conflictedRepo(t)
    const r = await dispatch(fx, [], () => 1)
    assert.equal(r.code, 2, r.err)
    assert.equal(r.calls.length, 1, 'one attempt, never retried')
    assert.match(
      r.err,
      /TARGET_SYNC_FAILED status=resolve-failed agents\/int: resolver agents\/tsync-\S+ exit=1/,
    )
    assert.equal(sh(fx.repo, 'rev-parse', 'agents/int'), fx.intTip, 'branch untouched')
    assert.ok(!existsSync(fx.marker), 'no DAG node ran')
    const rows = ledgerRows(fx.state).filter(x => x.kind === TARGET_SYNC_FAILED_KIND)
    assert.equal(rows.length, 1, JSON.stringify(ledgerRows(fx.state)))
    const [row] = rows
    assert.deepEqual(
      [row!.kind, row!.target, row!.files],
      ['target_sync_failed', 'agents/int', ['README.md']],
    )
    assert.match(
      String(row!.reason),
      /resolver agents\/tsync-agents-int-\d{14} exit=1 \(1\/1 attempt, branch kept\)/,
    )
    assert.ok(
      Number.isFinite(Date.parse(String(row!.ts))),
      'dated: the --status 24h window keeps it',
    )
  })

  it('--no-target-sync stays untouched: no sync, no resolver, no ledger row', async t => {
    const fx = conflictedRepo(t)
    const r = await dispatch(fx, ['--no-target-sync'], () => assert.fail('resolver must not run'))
    assert.equal(r.code, 0, r.err)
    assert.equal(r.calls.length, 0)
    assert.match(r.err, /TARGET_SYNC_SKIPPED target=agents\/int reason=--no-target-sync/)
    assert.doesNotMatch(r.err, /TARGET_SYNC(_FAILED)? status=/)
    assert.equal(sh(fx.repo, 'rev-parse', 'agents/int'), fx.intTip, 'main was never merged in')
    assert.ok(existsSync(fx.marker), 'the DAG ran on the held branch')
    assert.deepEqual(ledgerRows(fx.state), [])
  })

  it('an external --repo conflict is ledgered without a resolver (external dispatches always hold)', async t => {
    const state = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-tsync-ext-')))
    t.after(() => rmSync(state, { recursive: true, force: true }))
    const conflict: TargetSyncConflict = {
      ok: false,
      status: 'conflict',
      line: 'agents/int: conflicts with main in a.ts',
      upstream: { ref: 'main', sha: 'a'.repeat(40) },
      files: ['a.ts'],
    }
    const lines: string[] = []
    const s = await settleTargetSyncConflict({
      conflict,
      ref: 'agents/int',
      external: true,
      resolve: () => assert.fail('an external repo never runs the resolver'),
      env: { HOME: state, KOVO_GATE_STATE_DIR: state },
      say: l => lines.push(l),
    })
    assert.equal(s.ok, false)
    assert.match(
      lines.join('\n'),
      /TARGET_SYNC_FAILED status=external-hold agents\/int: conflicts with main in a\.ts/,
    )
    const rows = ledgerRows(state)
    assert.equal(rows.length, 1)
    assert.deepEqual(
      [rows[0]!.kind, rows[0]!.target, rows[0]!.files],
      ['target_sync_failed', 'agents/int', ['a.ts']],
    )
  })
})
