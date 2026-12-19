/**
 * Merge gate with `local` parked in the compute-pool registry (`disabled: true`): no merge-batch or merge-stream gate
 * ever runs worker-gate, a build or the fast suites on this host. `auto` (and `off` / a custom gate command) behaves
 * like `--remote-gate force`: an unplaceable or unreachable remote is a typed GATE_UNAVAILABLE retry, never a local
 * gate. The solo fan-out / bisect never invent a `local` slot or hint. With `local` enabled nothing changes.
 * Hermetic, < 5s: the registry comes from KOVO_COMPUTE_POOL; picks, rescue and gate runners are stubs or PATH-free
 * scheduler shims; merge-batch.mjs and merge-stream.sh are spawned for real against a temp git repo.
 */
import { DEFAULT_SHARD_REQUEST } from '../scripts/lib/merge-batch-shard-request.mts'
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { soloFanoutSlots } from '../scripts/lib/merge-batch-solo-fanout.mts'
import { gateResultOutcome } from '../scripts/lib/merge-infra-verdict.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const MERGE_BATCH = join(ROOT, 'scripts', 'merge-batch.mjs')
const MERGE_STREAM = join(ROOT, 'scripts', 'merge-stream.sh')
const mb = (await import(pathToFileURL(MERGE_BATCH).href)) as Record<string, any>

const registry = (local: 'enabled' | 'disabled') =>
  JSON.stringify({
    nodes: [{ name: 'local', ...(local === 'disabled' ? { disabled: true } : {}) }, { name: 'w1' }],
  })
const GIT_ENV = {
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t.local',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
/** The caller's env minus every KOVO_ / GIT_ / CI knob (a CI=1 host would read the pool as off: local enabled). */
const cleanEnv = () =>
  Object.fromEntries(
    Object.entries(process.env).filter(([k]) => !/^(?:_?KOVO_|GIT_|CI$|GITHUB_ACTIONS$)/.test(k)),
  ) as Record<string, string>

function scratch(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** Repo with `main` (a.txt) and branch `b1` (+ b1.txt); returns the git runner and both shas. */
function repoFixture(t: TestContext) {
  const repo = scratch(t, 'kovo-mg-local-off-repo-')
  const git = (...args: string[]) =>
    execFileSync('git', args, {
      cwd: repo,
      env: { ...cleanEnv(), ...GIT_ENV },
      encoding: 'utf8',
    }).trim()
  git('init', '-q', '-b', 'main')
  git('config', 'core.hooksPath', '.no-hooks')
  writeFileSync(join(repo, 'a.txt'), 'a\n')
  git('add', '-A')
  git('commit', '-qm', 'base')
  const base = git('rev-parse', 'HEAD')
  git('checkout', '-qb', 'b1')
  writeFileSync(join(repo, 'b1.txt'), '1\n')
  git('add', '-A')
  git('commit', '-qm', 'b1')
  const tip = git('rev-parse', 'HEAD')
  git('checkout', '-q', 'main')
  return { repo, git, base, tip }
}

/** Process env for the in-process default gate (restored after the test). */
function withEnv(t: TestContext, set: Record<string, string>, unset: readonly string[]) {
  const keys = [...Object.keys(set), ...unset]
  const prev = new Map(keys.map(k => [k, process.env[k]]))
  for (const k of unset) delete process.env[k]
  Object.assign(process.env, set)
  t.after(() => {
    for (const [k, v] of prev) {
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
    }
  })
}

const WAIT = {
  action: 'wait',
  host: '',
  leaseId: '',
  node: '',
  reason: 'no_eligible_node',
  scores: [],
}

/** makeDefaultGate over stub picks (`replies` in order; the last repeats) and a recording gate runner. */
function stubGate(
  t: TestContext,
  local: 'enabled' | 'disabled',
  remoteGate: string,
  replies: Record<string, unknown>[],
  rcs: number[] = [],
) {
  const fx = repoFixture(t)
  const stateDir = scratch(t, 'kovo-mg-local-off-state-')
  withEnv(t, { KOVO_COMPUTE_POOL: registry(local), KOVO_GATE_CACHE_BYPASS: '1', CI: '0' }, [
    'KOVO_MERGE_BATCH_GATE_CMD',
    'KOVO_POOL_OFF',
  ])
  const picks: string[][] = []
  const runs: string[] = []
  const gate = mb.makeDefaultGate(
    { repo: fx.repo, base: 'main', remoteGate, stateDir, dryRun: true },
    {
      spawnSync: (_bin: string, argv: string[]) => {
        if (argv[1] === 'release') return { status: 0, stdout: '{}', stderr: '' }
        picks.push(argv.slice(2))
        const reply = replies.length > 1 ? replies.shift() : replies[0]
        return { status: 0, stdout: `${JSON.stringify(reply)}\n`, stderr: '' }
      },
      headlessRescue: async () => ({ ...WAIT, reason: 'headless_rescue_failed' }),
      renewLease: () => null,
      runLogged: async (cmd: string) => {
        runs.push(cmd === 'bash' ? 'local' : 'remote')
        return cmd === 'bash' ? 0 : (rcs.shift() ?? 0)
      },
    },
  )
  const run = (hint = 'any') =>
    gate({
      baseSha: fx.base,
      tipSha: fx.tip,
      label: 'b1',
      hint,
      priorityLane: 'landing',
      shardRequest: DEFAULT_SHARD_REQUEST,
    })
  return { run, picks, runs }
}

test('auto with local disabled: an unplaceable remote is GATE_UNAVAILABLE, never a local gate', async t => {
  const g = stubGate(t, 'disabled', 'auto', [WAIT])
  const r = await g.run()
  assert.deepEqual([r.ok, r.unavailable, r.host, r.rc], [false, true, 'no-headless-node', 75])
  assert.equal(r.fault, 'local node disabled; no headless node placeable')
  assert.deepEqual(g.runs, [], 'no gate child ran')
  assert.doesNotMatch(readFileSync(r.logPath, 'utf8'), /GATE_PLACEMENT node=local/)
  assert.equal(gateResultOutcome(r).kind, 'infra_fault', 'GATE_UNAVAILABLE (retried), never blame')
})

test('auto with local disabled: unreachable remote + unplaceable sibling is GATE_UNAVAILABLE', async t => {
  const placed = {
    action: 'place',
    local: false,
    host: 'w1',
    node: 'w1',
    leaseId: 'L1',
    reason: '',
    scores: [],
  }
  const g = stubGate(t, 'disabled', 'auto', [placed, WAIT], [mb.REMOTE_UNREACHABLE])
  const r = await g.run()
  assert.deepEqual([r.ok, r.unavailable, r.host, r.rc], [false, true, 'w1', 75])
  assert.deepEqual(g.runs, ['remote'], 'the remote gate ran once; no local fallback')
  assert.deepEqual(g.picks.at(-1)?.slice(-2), ['--exclude-node', 'w1'])
})

test('--remote-gate off and a bisect `local` hint never gate locally with local disabled', async t => {
  const off = stubGate(t, 'disabled', 'off', [WAIT])
  const r = await off.run()
  assert.deepEqual([r.ok, r.unavailable, off.runs, off.picks], [false, true, [], []])

  const hinted = stubGate(t, 'disabled', 'auto', [WAIT])
  await hinted.run('local')
  assert.ok(hinted.picks.length > 0)
  assert.ok(
    hinted.picks.every(p => !p.includes('--node-name')),
    `a local hint never pins local: ${JSON.stringify(hinted.picks)}`,
  )
  assert.deepEqual(hinted.runs, [])
})

test('local enabled: the same unplaceable remote still gates locally (behaviour unchanged)', async t => {
  const g = stubGate(t, 'enabled', 'auto', [WAIT])
  const r = await g.run()
  assert.deepEqual([r.ok, r.host, g.runs], [true, 'local', ['local']])
})

test('solo fan-out / bisect never invent a local slot or pad when local is disabled', () => {
  assert.deepEqual(soloFanoutSlots(null, 'disabled'), [{ hint: 'remote', host: '' }])
  assert.deepEqual(soloFanoutSlots(['w1', 'local'], 'disabled'), [{ hint: 'remote', host: 'w1' }])
  assert.deepEqual(soloFanoutSlots(null, 'enabled'), [
    { hint: 'remote', host: '' },
    { hint: 'local', host: '' },
  ])
  const GB = 1024 * 1024
  const w1 = {
    ...{
      name: 'w1',
      host: 'w1',
      online: true,
      nproc: 32,
      load1: 0,
      memTotalKb: 64 * GB,
      memAvailKb: 60 * GB,
    },
    ...{ hasClaude: true, hasDocker: true, hasKvm: true, heavyProcs: { total: 0 } },
  }
  // loadPoolConfig drops a disabled `local`: the probed nodes hold no local entry, so none is padded.
  assert.deepEqual(mb.pickSoloFanoutNodes([w1]), ['w1'])
  assert.deepEqual(mb.pickBisectNodes([w1]), ['w1', 'w1'])
})

test('localGateState reads the registry and fails closed on a malformed one', t => {
  withEnv(t, { KOVO_COMPUTE_POOL: registry('disabled'), CI: '0' }, ['KOVO_POOL_OFF'])
  assert.equal(mb.localGateState(), 'disabled')
  process.env.KOVO_COMPUTE_POOL = registry('enabled')
  assert.equal(mb.localGateState(), 'enabled')
  process.env.KOVO_COMPUTE_POOL = '{"nodes": 7}'
  assert.equal(mb.localGateState(), 'disabled')
})

test('merge-batch.mjs CLI: local disabled -> GATE_UNAVAILABLE and the gate command never runs', t => {
  const fx = repoFixture(t)
  const state = scratch(t, 'kovo-mg-local-off-cli-')
  const marker = join(state, 'gate-ran')
  const cli = (local: 'enabled' | 'disabled') =>
    spawnSync(
      process.execPath,
      [MERGE_BATCH, 'b1', '--remote-gate', 'off', '--dry-run', '--json'],
      {
        cwd: fx.repo,
        encoding: 'utf8',
        timeout: 60_000,
        env: {
          ...cleanEnv(),
          ...GIT_ENV,
          CI: '0',
          KOVO_TMPDIR: state,
          KOVO_GATE_STATE_DIR: state,
          KOVO_STATE_DIR: state,
          KOVO_COMPUTE_POOL: registry(local),
          KOVO_GATE_CACHE_BYPASS: '1',
          KOVO_MERGE_BATCH_GATE_CMD: `touch ${JSON.stringify(marker)}`,
          KOVO_NO_OPUS_REVIEW: '1',
          KOVO_MERGE_AUTO_PUSH: '0',
          KOVO_MERGE_AUTO_SYNC_FARM: '0',
        },
      },
    )
  const off = cli('disabled')
  const rows = JSON.parse(off.stdout).results.map((r: { branch: string; status: string }) => [
    r.branch,
    r.status,
  ])
  assert.deepEqual(rows, [['b1', 'GATE_UNAVAILABLE']], off.stderr)
  assert.equal(existsSync(marker), false, 'no local gate ran')
  assert.equal(fx.git('rev-parse', 'main'), fx.base)

  const on = cli('enabled')
  assert.equal(on.status, 0, on.stderr)
  assert.equal(JSON.parse(on.stdout).results[0].status, 'WOULD_MERGE')
  assert.equal(existsSync(marker), true, 'local enabled: the gate runs locally as before')
})

test('merge-stream.sh: local disabled -> GATE_UNAVAILABLE (exit 75), no local gate; unset registry gates locally', t => {
  const fx = repoFixture(t)
  const dir = scratch(t, 'kovo-mg-local-off-ms-')
  const trace = join(dir, 'pool-trace')
  const gateTrace = join(dir, 'gate-trace')
  writeFileSync(trace, '')
  const scheduler = join(dir, 'scheduler.mjs')
  // Places w1 unless the pick excludes a node; w1's remote gate is unreachable (exit 75).
  writeFileSync(
    scheduler,
    String.raw`import { appendFileSync } from 'node:fs'
const [command, ...args] = process.argv.slice(2)
appendFileSync(process.env.POOL_TRACE, [command, ...args].join(' ') + '\n')
if (command === 'pick') {
  const place = process.env.SHIM_PLACE === '1' && !args.includes('--exclude-node')
  console.log(JSON.stringify(place ? { action: 'place', local: false, host: 'w1', node: 'w1', leaseId: '' }
    : { action: 'wait', reason: 'no_eligible_node' }))
} else if (command === 'remote-gate') process.exitCode = 75
`,
  )
  mkdirSync(join(dir, 'bin'))
  writeFileSync(join(dir, 'bin', 'ssh'), '#!/bin/sh\nexit 1\n', { mode: 0o755 })
  // `pool`: the KOVO_COMPUTE_POOL registry, or null for none (KOVO_STATE_DIR holds no compute-pool.json either).
  const run = (
    place: '0' | '1',
    pool: string | null = registry('disabled'),
    extra: string[] = [],
  ) => {
    const r = spawnSync(
      'bash',
      [
        MERGE_STREAM,
        'b1',
        '--remote-gate',
        'auto',
        '--gate-cmd',
        `echo ran >> ${JSON.stringify(gateTrace)}`,
        '--json',
        '--skip-ci-check',
        '--skip-kernel-review',
        '--no-warm-slot',
        ...extra,
      ],
      {
        cwd: fx.repo,
        encoding: 'utf8',
        input: '',
        timeout: 60_000,
        env: {
          ...cleanEnv(),
          ...GIT_ENV,
          CI: '0',
          GITHUB_ACTIONS: 'false',
          PATH: `${join(dir, 'bin')}:${process.env.PATH}`,
          TMPDIR: dir,
          POOL_TRACE: trace,
          SHIM_PLACE: place,
          KOVO_GATE_STATE_DIR: dir,
          KOVO_STATE_DIR: dir,
          KOVO_PROC_ROOT: dir,
          ...(pool === null ? {} : { KOVO_COMPUTE_POOL: pool }),
          KOVO_POOL_SCHEDULER_BIN: scheduler,
          KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
          KOVO_NO_REMOTE_SYNC: '1',
        },
      },
    )
    return { code: r.status, stdout: r.stdout, stderr: r.stderr }
  }
  const verdict = (out: string) => JSON.parse(out.trim().split('\n').at(-1) ?? '{}')

  const unplaced = run('0')
  assert.equal(unplaced.code, 75, unplaced.stderr)
  assert.equal(verdict(unplaced.stdout).status, 'GATE_UNAVAILABLE')
  assert.match(unplaced.stderr, /merge-stream: local node disabled; no local gate/)
  assert.doesNotMatch(readFileSync(trace, 'utf8'), /node-name/, 'no local-first pin')

  writeFileSync(trace, '')
  const unreachable = run('1')
  assert.equal(unreachable.code, 75, unreachable.stderr)
  assert.equal(verdict(unreachable.stdout).status, 'GATE_UNAVAILABLE')
  assert.match(readFileSync(trace, 'utf8'), /^remote-gate --host w1 /m)
  assert.doesNotMatch(unreachable.stderr, /falling back to local gate/)

  assert.equal(existsSync(gateTrace), false, 'the gate command never ran on this host')
  assert.equal(fx.git('rev-parse', 'main'), fx.base)

  // No registry at all (unset KOVO_COMPUTE_POOL, no compute-pool.json): `local` is enabled, the gate runs here.
  writeFileSync(trace, '')
  const unset = run('0', null, ['--dry-run'])
  assert.equal(unset.code, 0, unset.stderr)
  assert.doesNotMatch(unset.stderr, /local node disabled|no local gate/)
  assert.match(readFileSync(trace, 'utf8'), /node-name local/, 'local-first pin as before')
  assert.equal(readFileSync(gateTrace, 'utf8'), 'ran\n', 'the gate ran locally once')
  assert.equal(fx.git('rev-parse', 'main'), fx.base)
})
