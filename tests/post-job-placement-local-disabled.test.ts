/**
 * Post-job placement with `local` disabled in the compute-pool registry (post-job-remote-offload
 * `isLocalNodeDisabled`): nothing post-job ever runs on the dispatcher host. The remote-only pick is re-probed up to
 * KOVO_POST_JOB_REMOTE_WAIT_MAX_MS (past the 30s heavy-gate spill grace) and then the placement is `unplaced`; the
 * preflight gate, the self-repair / reviewer session and the pre-enqueue check fail closed (inconclusive) instead of
 * spilling onto `local`. The same scripted pools with `local` enabled keep the local fallbacks (control arm).
 * Hermetic temp repos; the pool is scripted through spawnSync, and one case drives the real pool-scheduler.mjs over
 * an ssh shim.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync, type SpawnSyncOptions } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { probeFixture, SATURATED_PROBE } from './helpers/pool-probe-fixture.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
type Rec = Record<string, any>
const load = async (rel: string) => (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as Rec
const pjp = await load('scripts/lib/post-job-placement.mts')
const pr = await load('scripts/lib/kovo-dispatch-preflight-review.mjs')
const pre = await load('scripts/lib/pre-enqueue-check.mts')
const results = await load('scripts/lib/kovo-dispatch-results.mjs')

const NODE = 'kovo-worker-1'
const LOCAL_DISABLED_POOL = JSON.stringify({ nodes: [{ name: 'local', disabled: true }, NODE] })
const LOCAL_ENABLED_POOL = `local,${NODE}`
const SATURATED = { action: 'wait', reason: 'pool_saturated' }
const PLACED = { action: 'place', node: NODE, host: NODE, local: false, leaseId: 'lease-1' }
const UNREACHABLE = {
  status: 75,
  stdout: `${JSON.stringify({ ok: false, exitCode: 75, fallbackLocal: true, reason: 'ssh_unreachable' })}\n`,
}
type Res = { status: number | null; stdout?: string; stderr?: string }

function baseEnv(root: string, pool: string): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    GIT_AUTHOR_NAME: 'pjld-test',
    GIT_AUTHOR_EMAIL: 'pjld@test.local',
    GIT_COMMITTER_NAME: 'pjld-test',
    GIT_COMMITTER_EMAIL: 'pjld@test.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_STATE_DIR: join(root, 'state'),
    KOVO_GATE_STATE_DIR: join(root, 'state'),
    KOVO_TMPDIR: join(root, 'tmp'),
    KOVO_POOL_LEASES_PATH: join(root, 'pool-leases.json'),
    KOVO_COMPUTE_POOL: pool,
    CI: '',
    KOVO_POOL_OFF: '',
  }
  for (const k of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'KOVO_PREFLIGHT_GATE_CMD'])
    delete env[k]
  for (const k of ['KOVO_POST_JOB_REMOTE_WAIT_MAX_MS', 'KOVO_SSH_BIN']) delete env[k]
  return env
}

/** A pool-served repo (POOL_REPO_GENESIS fetched): main + agents/feat (one commit ahead) in its own worktree. */
function setup(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-pjld-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  mkdirSync(join(root, 'tmp'))
  mkdirSync(join(root, 'state'))
  const repo = join(root, 'repo')
  const wt = join(root, 'wt', 'feat')
  const env = baseEnv(root, LOCAL_DISABLED_POOL)
  const git = (cwd: string, ...args: string[]) => {
    const r = spawnSync('git', ['-C', cwd, ...args], { encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (cwd: string, file: string, body: string) => {
    mkdirSync(dirname(join(cwd, file)), { recursive: true })
    writeFileSync(join(cwd, file), body)
    git(cwd, 'add', '-A')
    git(cwd, 'commit', '-q', '-m', `touch ${file}`)
  }
  mkdirSync(repo)
  git(repo, 'init', '-q', '-b', 'main')
  git(repo, 'fetch', '-q', '--no-tags', REPO_ROOT, pjp.POOL_REPO_GENESIS)
  commit(repo, 'README.md', 'base\n')
  git(repo, 'worktree', 'add', '-q', '-b', 'agents/feat', wt, 'main')
  commit(wt, 'src/a.mjs', 'export const a = 1\n')
  const job = { stream: 'feat', mode: 'implement', branch: 'agents/feat', localWorktree: wt }
  return { root, repo, wt, env, job }
}
type Setup = ReturnType<typeof setup>

/** A fake wall clock: `sleep` advances `now`. */
function fakeClock() {
  let t = 1_000_000
  const sleeps: number[] = []
  return {
    sleeps,
    elapsed: () => t - 1_000_000,
    clock: { now: () => t, sleep: (ms: number) => void (sleeps.push(ms), (t += ms)) },
  }
}

/**
 * Real git; scripted pool-scheduler subcommands (`picks` answered in order, the last one repeating); every other child
 * (the local worker-gate / session / pre-enqueue tsc or test runner) is recorded as `local` and never run.
 */
function fakePool(s: Setup, script: { picks: object[]; gate?: Res; remote?: Res }) {
  const seen: { what: string; args: string[] }[] = []
  let pickNo = 0
  const spawnSync_ = (cmd: string, args: string[], opts: SpawnSyncOptions): Res => {
    if (cmd === 'git') return spawnSync(cmd, args, { ...opts, encoding: 'utf8' }) as Res
    const sub = args[0]?.endsWith('pool-scheduler.mjs') ? args[1] : null
    seen.push({ what: sub ?? 'local', args: [cmd, ...args] })
    if (sub === 'pick') {
      const d = script.picks[Math.min(pickNo++, script.picks.length - 1)]
      return { status: (d as Rec).action === 'place' ? 0 : 3, stdout: `${JSON.stringify(d)}\n` }
    }
    if (sub === 'remote-gate') return script.gate!
    if (sub === 'remote-exec') return script.remote!
    if (sub !== null) return { status: 0, stdout: '', stderr: '' }
    return { status: 0, stdout: 'local ran\n', stderr: '' }
  }
  const lines: string[] = []
  const say = (l: string) => lines.push(l)
  return {
    seen,
    lines,
    say,
    spawnSync: spawnSync_,
    of: (w: string) => seen.filter(c => c.what === w),
  }
}

describe('placeOrWait with local disabled', () => {
  test('a saturated pool is re-probed past the 30s spill grace, then unplaced: never local', t => {
    const s = setup(t)
    const f = fakePool(s, { picks: [SATURATED] })
    const c = fakeClock()
    const env = { ...s.env, KOVO_POST_JOB_REMOTE_WAIT_MAX_MS: '90000' }
    const deps = { repoRoot: s.repo, env, say: f.say, spawnSync: f.spawnSync, clock: c.clock }
    const got = pjp.withPostJobPlacement(s.job, pjp.POST_JOB_KIND.gate, deps, (p: Rec) => p)
    assert.equal(got.where, 'unplaced', f.lines.join('\n'))
    assert.match(got.reason, /^local_disabled \(pick: pool_saturated\); remote wait deadline$/)
    assert.ok(c.elapsed() >= 90_000 && c.elapsed() > 30_000, `waited ${c.elapsed()}ms`)
    assert.deepEqual(c.sleeps, [20_000, 20_000, 20_000, 20_000, 10_000])
    assert.equal(f.of('pick').length, 6, 'the first pick + one remote-only re-pick per probe')
    for (const p of f.of('pick')) assert.ok(p.args.includes('--exclude-node'))
    assert.deepEqual(f.of('local'), [], 'nothing ran on the dispatcher host')
    assert.ok(
      f.lines.includes(
        '[kovo-dispatch] POST_JOB_PLACEMENT job=feat kind=preflight-review host=none ' +
          'reason=unplaced (local_disabled (pick: pool_saturated); remote wait deadline) waited_ms=90000',
      ),
      f.lines.join('\n'),
    )
  })

  test('a non-capacity pick reason waits too, and a remote that frees up mid-wait is taken', t => {
    const s = setup(t)
    const f = fakePool(s, {
      picks: [{ action: 'wait', reason: 'no_eligible_node' }, SATURATED, SATURATED, PLACED],
    })
    const c = fakeClock()
    const deps = {
      repoRoot: s.repo,
      env: s.env,
      say: f.say,
      spawnSync: f.spawnSync,
      clock: c.clock,
    }
    const got = pjp.withPostJobPlacement(s.job, pjp.POST_JOB_KIND.preEnqueue, deps, (p: Rec) => p)
    assert.deepEqual([got.where, got.node], ['remote', NODE], f.lines.join('\n'))
    assert.equal(c.elapsed(), 60_000, 'remote placed after the 30s spill grace, never local')
    assert.equal(flag(f.of('release')[0].args, '--lease-id'), 'lease-1')
  })

  test('control: with local enabled the same saturated pool spills local after the 30s grace', t => {
    const s = setup(t)
    const f = fakePool(s, { picks: [SATURATED] })
    const c = fakeClock()
    const env = { ...s.env, KOVO_COMPUTE_POOL: LOCAL_ENABLED_POOL }
    const deps = { repoRoot: s.repo, env, say: f.say, spawnSync: f.spawnSync, clock: c.clock }
    const got = pjp.withPostJobPlacement(s.job, pjp.POST_JOB_KIND.gate, deps, (p: Rec) => p)
    assert.equal(got.where, 'local', f.lines.join('\n'))
    assert.equal(c.elapsed(), 30_000)
  })
})

describe('sessions with local disabled', () => {
  const spec = (ran: string[]) => ({
    prompt: 'p',
    argv: (at: { worktree: string; promptFile: string }) => ['-e', '0', at.worktree, at.promptFile],
    runLocal: () => {
      ran.push('local')
      return { status: 0, stdout: '', stderr: '' }
    },
  })

  test('a dispatcher-host pin, an unplaced pick and an unreachable remote all refuse runLocal (EX_TEMPFAIL)', t => {
    const s = setup(t)
    const env = { ...s.env, KOVO_POST_JOB_REMOTE_WAIT_MAX_MS: '0' }
    const cases: { picks: object[]; remote?: Res; node: string | null; why: RegExp }[] = [
      { picks: [PLACED], node: 'local', why: /local_disabled: node pinned to the dispatcher host/ },
      { picks: [SATURATED], node: null, why: /local_disabled \(pick: pool_saturated\)/ },
      {
        picks: [PLACED],
        remote: UNREACHABLE,
        node: null,
        why: /remote kovo-worker-1 ssh_unreachable/,
      },
    ]
    for (const k of cases) {
      const f = fakePool(s, k)
      const ran: string[] = []
      const deps = { repoRoot: s.repo, env, say: f.say, spawnSync: f.spawnSync }
      const r = pjp.runPostJobSession(s.job, spec(ran), deps, k.node)
      assert.equal(r.status, 75, `${r.stderr}\n${f.lines.join('\n')}`)
      assert.match(String(r.stderr), /POST_JOB_UNPLACED job=feat reason=/)
      assert.match(String(r.stderr), k.why)
      assert.deepEqual(ran, [], 'the session never ran on the dispatcher host')
      assert.ok(
        f.lines.some(l => l.includes('host=none reason=unplaced (')),
        f.lines.join('\n'),
      )
    }
  })

  test('the real pool-scheduler over an ssh shim: a saturated pool leaves the session unplaced', t => {
    const s = setup(t)
    const bin = join(s.root, 'bin')
    mkdirSync(bin)
    // The fixed probe saturates the node (load 46 on 64 cores); any ssh use is refused (never reached).
    const ssh = `#!/usr/bin/env bash
echo "unexpected ssh: $*" >&2; exit 99
`
    writeFileSync(join(bin, 'ssh'), ssh)
    chmodSync(join(bin, 'ssh'), 0o755)
    const env = {
      ...s.env,
      KOVO_SSH_BIN: join(bin, 'ssh'),
      KOVO_SCP_BIN: join(bin, 'ssh'),
      KOVO_POOL_PROBE_FIXTURE: probeFixture({ [NODE]: SATURATED_PROBE }),
      KOVO_POST_JOB_REMOTE_WAIT_MAX_MS: '40000',
    }
    const lines: string[] = []
    const ran: string[] = []
    const c = fakeClock()
    const deps = { repoRoot: s.repo, env, say: (l: string) => lines.push(l), clock: c.clock }
    const r = pjp.runPostJobSession(s.job, spec(ran), deps)
    assert.equal(r.status, 75, `${r.stderr}\n${lines.join('\n')}`)
    assert.deepEqual(ran, [])
    assert.deepEqual(c.sleeps, [20_000, 20_000])
    assert.ok(
      lines.some(l =>
        l.includes('host=none reason=unplaced (local_disabled (pick: pool_saturated)'),
      ),
      lines.join('\n'),
    )
  })
})

describe('preflight gate with local disabled', () => {
  const deps = (s: Setup, f: ReturnType<typeof fakePool>, env: NodeJS.ProcessEnv) => ({
    repoRoot: s.repo,
    env,
    say: f.say,
    spawnSync: f.spawnSync,
  })

  test('no remote placed, KOVO_PREFLIGHT_GATE_CMD, or an unreachable remote: inconclusive, never the local gate', t => {
    const s = setup(t)
    const wait0 = { ...s.env, KOVO_POST_JOB_REMOTE_WAIT_MAX_MS: '0' }
    const cases: { picks: object[]; gate?: Res; env: NodeJS.ProcessEnv }[] = [
      { picks: [SATURATED], env: wait0 },
      { picks: [PLACED], env: { ...wait0, KOVO_PREFLIGHT_GATE_CMD: 'true' } },
      { picks: [PLACED], gate: UNREACHABLE, env: wait0 },
    ]
    for (const k of cases) {
      const f = fakePool(s, k)
      const out = pr.runTargetPreflightGate(s.job, deps(s, f, k.env))
      assert.equal(out.ok, false, f.lines.join('\n'))
      assert.notEqual(out.detail, pr.PREFLIGHT_GATE_FAILED, 'no FAIL verdict on the branch')
      assert.match(out.reason, /inconclusive: preflight gate unplaced: local_disabled/)
      assert.deepEqual(f.of('local'), [], 'worker-gate never ran on the dispatcher host')
    }
  })

  test('control: with local enabled an unreachable remote still falls back to the local gate', t => {
    const s = setup(t)
    const f = fakePool(s, { picks: [PLACED], gate: UNREACHABLE })
    const env = { ...s.env, KOVO_COMPUTE_POOL: LOCAL_ENABLED_POOL }
    assert.equal(pr.runTargetPreflightGate(s.job, deps(s, f, env)).ok, true, f.lines.join('\n'))
    assert.equal(f.of('local').length, 1)
  })
})

describe('pre-enqueue check with local disabled', () => {
  const run = (s: Setup, f: ReturnType<typeof fakePool>, env: NodeJS.ProcessEnv) =>
    pre.preEnqueueCheckJob(
      { stream: 'feat', branch: 'agents/feat', localWorktree: null },
      { repoRoot: s.repo, git: results.defaultGit, say: f.say, env, spawnSync: f.spawnSync },
    )

  test('no remote placed or an unreachable remote: deferred to the merge gate, never a local tsc / test run', t => {
    const s = setup(t)
    const wait0 = { ...s.env, KOVO_POST_JOB_REMOTE_WAIT_MAX_MS: '0' }
    for (const k of [{ picks: [SATURATED] }, { picks: [PLACED], gate: UNREACHABLE }]) {
      const f = fakePool(s, k)
      const r = run(s, f, wait0)
      assert.equal(r.ok, true, f.lines.join('\n'))
      assert.match(r.skipped, /^infra-inconclusive:setup pre-enqueue unplaced: local_disabled/)
      assert.ok(
        f.lines.some(l =>
          /PRE_ENQUEUE_INCONCLUSIVE job=feat .*\(deferred to merge gate\)$/.test(l),
        ),
        f.lines.join('\n'),
      )
      assert.deepEqual(f.of('local'), [], 'no tsc / test runner on the dispatcher host')
    }
  })

  test('control: with local enabled an unplaced pick still runs the check on this host', t => {
    const s = setup(t)
    const f = fakePool(s, { picks: [{ action: 'wait', reason: 'no_eligible_node' }] })
    run(s, f, { ...s.env, KOVO_COMPUTE_POOL: LOCAL_ENABLED_POOL })
    assert.ok(
      f.lines.some(l => l.includes('kind=pre-enqueue-check host=local reason=no_remote_eligible')),
      f.lines.join('\n'),
    )
    assert.notDeepEqual(f.of('local'), [], 'the local check spawned its runner')
  })
})

const flag = (args: string[], f: string) => args[args.indexOf(f) + 1]
