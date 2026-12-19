/**
 * Pre-enqueue check placement (scripts/lib/pre-enqueue-check.mts `runPlacedPreEnqueueCheck`): the tsc +
 * impacted-test run of a finished job is placed on the compute pool (kind `pre-enqueue-check`, the post-job
 * `pick` + `remote-gate` path), and a remote FAIL is the verdict. Injected pool via spawnSync.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync, type SpawnSyncOptions } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { REPO_ROOT } from './helpers/pre-enqueue-fixture.ts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'
// These cases pin the default impacted-suite runner path (KOVO_PRE_ENQUEUE_RUN_TESTS=0 is the static-only opt-out).
delete process.env.KOVO_PRE_ENQUEUE_RUN_TESTS

type Rec = Record<string, any>
const load = async (rel: string) => (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as Rec
const pre = await load('scripts/lib/pre-enqueue-check.mts')
const pjp = await load('scripts/lib/post-job-placement.mts')
const results = await load('scripts/lib/kovo-dispatch-results.mjs')
const NODE = 'kovo-worker-1'
const PLACED = { job: 'pre-enqueue-check', action: 'place', node: NODE, host: NODE, local: false }

function gitEnv(root: string): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    GIT_AUTHOR_NAME: 'pec-test',
    GIT_AUTHOR_EMAIL: 'pec@test.local',
    GIT_COMMITTER_NAME: 'pec-test',
    GIT_COMMITTER_EMAIL: 'pec@test.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_STATE_DIR: seedThisHostTrainRecord(join(root, 'state')),
    KOVO_TMPDIR: join(root, 'tmp'),
    CI: '',
    KOVO_POOL_OFF: '',
  }
  for (const k of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'NODE_TEST_CONTEXT']) delete env[k]
  return env
}

/** Tiny repo (no tsconfig): main advanced past the fork of agents/feat, which adds a source + a test. */
function setup(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-pec-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  mkdirSync(join(root, 'tmp'))
  const env = gitEnv(root)
  const git = (...args: string[]) => {
    const r = spawnSync('git', ['-C', repo, ...args], { encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (files: Record<string, string>) => {
    for (const [p, body] of Object.entries(files)) {
      mkdirSync(dirname(join(repo, p)), { recursive: true })
      writeFileSync(join(repo, p), body)
    }
    git('add', '-A')
    git('commit', '-qm', `touch ${Object.keys(files).join(' ')}`)
    return git('rev-parse', 'HEAD')
  }
  mkdirSync(repo)
  git('init', '-q', '-b', 'main')
  // Opt in as a pool-served repo (the guard reads POOL_REPO_GENESIS from the object store).
  git('fetch', '-q', '--no-tags', REPO_ROOT, pjp.POOL_REPO_GENESIS)
  commit({ 'README.md': 'base\n' })
  git('checkout', '-qb', 'agents/feat')
  const tip = commit({
    'src/a.mjs': 'export const a = 1\n',
    'tests/a.test.ts': "import test from 'node:test'\ntest('a', () => {})\n",
  })
  git('checkout', '-q', 'main')
  const main = commit({ 'docs/main.md': 'main moved\n' })
  return { root, repo, env, git, commit, main, tip }
}

type Res = { status: number | null; stdout?: string; stderr?: string }

/** Scripted pool-scheduler subcommands + the local runner; git and everything else run for real. */
function fakeSpawn(s: ReturnType<typeof setup>, gate?: Res) {
  const seen: { what: string; args: string[] }[] = []
  const spawn = (cmd: string, args: string[], opts: SpawnSyncOptions): Res => {
    const sub = args[0]?.endsWith('pool-scheduler.mjs') ? args[1] : null
    const what = sub ?? (cmd === 'bash' && args[0]?.includes('run-fast-tests') ? 'runner' : null)
    if (what === null) return spawnSync(cmd, args, { ...opts, encoding: 'utf8' }) as Res
    seen.push({ what, args })
    if (what === 'pick') {
      const d = gate
        ? { ...PLACED, leaseId: 'lease-1' }
        : { action: 'wait', reason: 'no_eligible_node' }
      return { status: gate ? 0 : 3, stdout: `${JSON.stringify(d)}\n` }
    }
    if (what === 'remote-gate') return gate!
    return { status: 0, stdout: '', stderr: '' }
  }
  const lines: string[] = []
  const run = (job: Rec = {}) =>
    pre.preEnqueueCheckJob(
      { stream: 'feat', branch: 'agents/feat', localWorktree: null, ...job },
      {
        repoRoot: s.repo,
        git: results.defaultGit,
        say: (l: string) => lines.push(l),
        env: s.env,
        spawnSync: spawn,
      },
    )
  return { seen, lines, run, of: (w: string) => seen.filter(c => c.what === w) }
}
const flag = (args: string[], f: string) => args[args.indexOf(f) + 1]
const verdict = (r: Rec) => `PRE_ENQUEUE_RESULT ${JSON.stringify(r)}`
const STATS = { elapsedMs: 9, selected: 1, deferredBuild: 0, selection: 'scoped: 1 test' }

describe('pre-enqueue check placement', () => {
  test('a remote is eligible: the merged commit + main ship to the node, which runs tree mode', t => {
    const s = setup(t)
    const gateRes = {
      status: 0,
      stdout: `${JSON.stringify({ ok: true, exitCode: 0, fallbackLocal: false })}\n`,
      stderr: `noise\n${verdict({ ok: true, tsc: 'ok', ...STATS })}\n`,
    }
    const f = fakeSpawn(s, gateRes)
    const r = f.run()
    assert.equal(r.ok, true, f.lines.join('\n'))
    assert.equal(r.selected, 1)
    assert.equal(flag(f.of('pick')[0].args, '--job'), 'pre-enqueue-check')
    assert.equal(flag(f.of('pick')[0].args, '--exclude-node'), 'local')
    const g = f.of('remote-gate')[0].args
    const merged = flag(g, '--sha')
    assert.equal(s.git('rev-parse', `${merged}^1`, `${merged}^2`), `${s.main}\n${s.tip}`)
    assert.equal(flag(g, '--base-sha'), s.main)
    assert.equal(flag(g, '--host'), NODE)
    // GATE-CPU-PRIORITY: the tree check runs in the advisory lane on the node (gate-priority-lane.sh exec mode).
    const tree = `bash scripts/lib/gate-priority-lane.sh advisory node scripts/lib/pre-enqueue-check.mts tree --main ${s.main} --tip ${s.tip}`
    const cmd = `KOVO_PRE_ENQUEUE_RUN_TESTS=1 ${tree}` // the default rides to the node explicitly
    assert.equal(flag(g, '--gate-cmd'), cmd)
    assert.equal(f.of('runner').length, 0, 'never ran on the dispatcher host')
    assert.deepEqual(flag(f.of('release')[0].args, '--lease-id'), 'lease-1')
    assert.ok(
      f.lines.includes(
        `[kovo-dispatch] POST_JOB_PLACEMENT job=feat kind=pre-enqueue-check host=${NODE} reason=placed`,
      ),
      f.lines.join('\n'),
    )
    assert.match(
      f.lines.at(-1)!,
      /PRE_ENQUEUE_CHECK job=feat ok=1 selected=1 elapsed_ms=\d+ tsc=ok/,
    )
  })

  test('a remote FAIL is the verdict (never rerun locally); a verdict-less remote run throws', t => {
    const s = setup(t)
    const failure = {
      detail: 'not ok 1 - a\nboom',
      failedFiles: ['tests/a.test.ts'],
      firstError: 'boom',
    }
    const fail = { ok: false, reason: 'fast-test', ...failure, ...STATS }
    const f = fakeSpawn(s, { status: 1, stdout: '{}\n', stderr: `${verdict(fail)}\n` })
    const r = f.run()
    assert.deepEqual([r.ok, r.reason, r.detail], [false, 'fast-test', 'not ok 1 - a\nboom'])
    assert.equal(f.of('runner').length, 0)
    const text = pre.formatPreEnqueueFailure('feat', r)
    assert.deepEqual(results.classifyMergeFailure(text), { repairable: true, reason: 'fast-test' })
    const torn = fakeSpawn(s, { status: 1, stdout: '{}\n', stderr: 'ssh: broken pipe\n' })
    assert.throws(() => torn.run(), /remote check on kovo-worker-1 returned no verdict \(exit 1\)/)
    assert.equal(torn.of('release').length, 1, 'the lease is released even when the check throws')
    const lying = fakeSpawn(s, {
      status: 1,
      stderr: `${verdict({ ok: true, tsc: 'ok', ...STATS })}\n`,
    })
    assert.throws(() => lying.run(), /no verdict/)
    const interrupted = fakeSpawn(s, { status: 75, stderr: verdict(fail) })
    assert.equal(interrupted.run().ok, true)
    assert.equal(interrupted.of('runner').length, 1)
    assert.ok(interrupted.lines.some(l => /remote kovo-worker-1 .*exit 75/.test(l)))
    const off = {
      status: 75,
      stdout: `${JSON.stringify({ fallbackLocal: true, reason: 'ssh_unreachable' })}\n`,
    }
    const down = fakeSpawn(s, off)
    assert.equal(down.run().ok, true)
    assert.equal(down.of('runner').length, 1, 'unreachable before it ran: local fallback')
    assert.ok(
      down.lines.some(l =>
        /reason=no_remote_eligible \(remote kovo-worker-1 ssh_unreachable\)/.test(l),
      ),
    )
  })
})
