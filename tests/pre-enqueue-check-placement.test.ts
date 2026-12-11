/**
 * Pre-enqueue check placement (scripts/lib/pre-enqueue-check.mts `runPlacedPreEnqueueCheck`): the tsc +
 * impacted-test run of a finished job is placed on the compute pool (kind `pre-enqueue-check`, the post-job
 * `pick` + `remote-gate` path), on the dispatcher host only when no remote is eligible, and a same-SHA
 * `merge-train-queue.mjs enqueue` bump skips it. Injected pool via spawnSync, one real pool-scheduler run over
 * ssh/scp shims into a job-done merge-failed row, and real-process `merge-train-queue.mjs enqueue` runs.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync, type SpawnSyncOptions } from 'node:child_process'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { FAILING_TEST, preEnqueueRepo, REPO_ROOT } from './helpers/pre-enqueue-fixture.ts'

type Rec = Record<string, any>
const load = async (rel: string) => (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as Rec
const pre = await load('scripts/lib/pre-enqueue-check.mts')
const pjp = await load('scripts/lib/post-job-placement.mts')
const results = await load('scripts/lib/kovo-dispatch-results.mjs')
const QUEUE_SCRIPT = join(REPO_ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')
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
    KOVO_STATE_DIR: join(root, 'state'),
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
    const cmd = `node scripts/lib/pre-enqueue-check.mts tree --main ${s.main} --tip ${s.tip}`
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

  test('no eligible remote: the check runs locally and the placement logs why', t => {
    const s = setup(t)
    const f = fakeSpawn(s)
    const r = f.run()
    assert.equal(r.ok, true, f.lines.join('\n'))
    assert.equal(f.of('runner').length, 1)
    assert.equal(f.of('remote-gate').length, 0)
    assert.ok(
      f.lines.includes(
        '[kovo-dispatch] POST_JOB_PLACEMENT job=feat kind=pre-enqueue-check host=local' +
          ' reason=no_remote_eligible (pick: no_eligible_node)',
      ),
      f.lines.join('\n'),
    )
    const pinned = fakeSpawn(s, { status: 0 })
    assert.equal(pinned.run({ postJobPool: 'local' }).ok, true)
    assert.equal(pinned.of('pick').length, 0, '--pool local never consults the pool')
    assert.match(pinned.lines[0], /host=local reason=no_remote_eligible \(dispatch --pool local\)/)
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

/** Fake ssh + scp running locally with HOME=<remoteHome>; the pool probe sees an idle node. */
function sshShims(root: string, remoteHome: string) {
  const bin = join(root, 'bin')
  mkdirSync(bin)
  const strip =
    'while [[ $# -gt 0 ]]; do case "$1" in -o) shift 2 ;; --) shift; break ;; -*) shift ;; *) break ;; esac; done'
  const ssh = `#!/usr/bin/env bash
set -euo pipefail
${strip}
shift; SCRIPT="$*"
if [[ "$SCRIPT" == *"KOVO_POOL_PROBE=1"* ]]; then echo '0.00 0.00 64 268435456 268435456 1 1 1 0'; exit 0; fi
HOME=${JSON.stringify(remoteHome)} /bin/sh -c "$SCRIPT"
`
  const scp = `#!/usr/bin/env bash
set -euo pipefail
${strip}
cp "\${1#*:}" "\${2#*:}"
`
  writeFileSync(join(bin, 'ssh'), ssh)
  writeFileSync(join(bin, 'scp'), scp)
  chmodSync(join(bin, 'ssh'), 0o755)
  chmodSync(join(bin, 'scp'), 0o755)
  return { ssh: join(bin, 'ssh'), scp: join(bin, 'scp') }
}

describe('real pool-scheduler transport', () => {
  test('job-done: the node runs the check over an ssh shim; its failure is the merge-failed row', async t => {
    const fx = preEnqueueRepo()
    t.after(() => fx.dispose())
    fx.git('fetch', '-q', '--no-tags', REPO_ROOT, pjp.POOL_REPO_GENESIS) // pool-served opt-in
    fx.git('checkout', '-q', '-b', 'agents/remote', 'main')
    fx.commit({ 'tests/pulled.test.ts': FAILING_TEST })
    fx.git('checkout', '-q', 'main')
    const remoteHome = join(fx.root, 'remote-home')
    const remoteRepo = join(remoteHome, 'guardian-lab', 'repo')
    mkdirSync(dirname(remoteRepo), { recursive: true })
    spawnSync('git', ['clone', '-q', fx.repo, remoteRepo])
    symlinkSync(join(REPO_ROOT, 'node_modules'), join(remoteRepo, 'node_modules'))
    const shims = sshShims(fx.root, remoteHome)
    const resultsDir = join(fx.root, 'results')
    mkdirSync(resultsDir)
    const job = {
      stream: 'remote',
      mode: 'implement',
      branch: 'agents/remote',
      localWorktree: fx.repo,
    }
    const ctxFile = join(resultsDir, 'ctx.json')
    const full = { ...job, out: null, autoMerge: true, deferMerge: true }
    writeFileSync(
      ctxFile,
      JSON.stringify({ repoRoot: fx.repo, resultsDir, jobs: { remote: full } }),
    )
    writeFileSync(join(resultsDir, 'job.log'), '')
    const env = {
      ...gitEnv(fx.root),
      KOVO_TMPDIR: mkdtempSync(join(fx.root, 'tmp-')),
      KOVO_COMPUTE_POOL: `local,${NODE}`,
      KOVO_SSH_BIN: shims.ssh,
      KOVO_SCP_BIN: shims.scp,
      KOVO_POOL_LEASES_PATH: join(fx.root, 'pool-leases.json'),
      KOVO_REMOTE_REPO_DIR: '~/guardian-lab/repo',
      KOVO_TSC_CACHE_DIR: join(fx.root, 'no-tsc-cache'),
      JOB_NAME: 'remote',
      JOB_EXIT: '0',
      JOB_LOG: join(resultsDir, 'job.log'),
    }
    let said = ''
    const stderr = { write: (l: string) => ((said += l), true) }
    assert.equal(await results.runJobDone(['--ctx', ctxFile], { env, stderr }), 0)
    const res = JSON.parse(readFileSync(join(resultsDir, 'remote.json'), 'utf8'))
    assert.match(
      said,
      /POST_JOB_PLACEMENT job=remote kind=pre-enqueue-check host=kovo-worker-1 reason=placed/,
    )
    assert.match(said, /PRE_ENQUEUE_FAIL job=remote reason=fast-test selected=\d+/)
    assert.doesNotMatch(said, /MERGE_DEFERRED|MERGE_START/)
    assert.deepEqual([res.exit, res.detail, res.mergePending], [1, 'merge-failed', undefined])
    assert.match(res.merge.summary, /pre-enqueue boom/)
    const leases = JSON.parse(readFileSync(env.KOVO_POOL_LEASES_PATH, 'utf8')).leases
    assert.equal(leases.length, 0, 'placement lease released')
  })
})

describe('merge-train-queue.mjs enqueue (real process)', () => {
  test('a same-SHA priority bump skips the check; a new SHA runs it (placed, local when no remote)', t => {
    const s = setup(t)
    s.git('checkout', '-qb', 'agents/docs')
    const first = s.commit({ 'docs/a.md': 'docs only\n' })
    const enqueue = (...extra: string[]) =>
      spawnSync(
        process.execPath,
        [QUEUE_SCRIPT, 'enqueue', '--repo', s.repo, '--branch', 'agents/docs', ...extra],
        { encoding: 'utf8', env: { ...s.env, KOVO_POOL_OFF: '1' }, timeout: 20_000 },
      )
    const seeded = enqueue('--skip-check')
    assert.equal(seeded.status, 0, seeded.stderr)
    const bump = enqueue('--priority', 'critical')
    assert.equal(bump.status, 0, bump.stderr)
    const who = (sha: string) => `branch=agents/docs sha=${sha.slice(0, 12)}`
    const skip = `PRE_ENQUEUE_CHECK ${who(first)} skipped=same_sha_ticket state=queued`
    assert.ok(bump.stderr.includes(skip), bump.stderr)
    assert.doesNotMatch(bump.stderr, /POST_JOB_PLACEMENT/)
    assert.equal(JSON.parse(bump.stdout).priority, 'critical')

    const next = s.commit({ 'docs/b.md': 'more docs\n' })
    const moved = enqueue()
    assert.equal(moved.status, 0, moved.stderr)
    const placed =
      'POST_JOB_PLACEMENT job=agents/docs kind=pre-enqueue-check host=local' +
      ' reason=no_remote_eligible (KOVO_POOL_OFF=1 / CI)'
    assert.ok(moved.stderr.includes(placed), moved.stderr)
    assert.ok(moved.stderr.includes(`PRE_ENQUEUE_CHECK ${who(next)} ok=1`), moved.stderr)
    assert.equal(JSON.parse(moved.stdout).sha, next)
  })
})
