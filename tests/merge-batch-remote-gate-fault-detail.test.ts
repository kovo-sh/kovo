/**
 * A no-verdict remote gate names its cause. `pool-scheduler remote-gate` prints `no verdict @<host> reason=<r>
 * error=<e>` on stderr on EVERY no-verdict exit (with or without --json; an unspawnable ssh reported E2BIG / ENOENT
 * only in the --json result before). merge-batch's default gate appends the remote-gate's last log lines to the gate
 * fault, which is the MERGE_INFRA_FAULT detail (never a bare "exit 75").
 *
 * Real processes: the pool-scheduler CLI with an ssh binary that cannot be spawned (ENOENT, the same spawn-error path
 * as E2BIG), driven directly and through makeDefaultGate's real runLogged. No network, no Docker.
 */
import { DEFAULT_SHARD_REQUEST } from '../scripts/lib/merge-batch-shard-request.mts'
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { INFRA_FAULT_EXIT, infraFaultLine } from '../scripts/lib/merge-infra-verdict.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCHEDULER = join(REPO_ROOT, 'scripts/pool-scheduler.mjs')
const mb = await import(pathToFileURL(join(REPO_ROOT, 'scripts/merge-batch.mjs')).href)

function fixture(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'remote-gate-fault-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const git = (...args: string[]) =>
    execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
      cwd: repo,
      encoding: 'utf8',
      env: { ...process.env, GIT_CONFIG_GLOBAL: '/dev/null' },
    }).trim()
  execFileSync('git', ['init', '-q', '-b', 'main', repo])
  writeFileSync(join(repo, 'README.md'), 'base\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const base = git('rev-parse', 'HEAD')
  writeFileSync(join(repo, 'b1.txt'), '1\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'b1')
  const tip = git('rev-parse', 'HEAD')
  // The registry default (local + kovo-worker-1..3) resolves the host; ssh itself can never be spawned.
  const env: Record<string, string> = {
    KOVO_STATE_DIR: join(root, 'state'),
    KOVO_TMPDIR: root,
    KOVO_SSH_BIN: join(root, 'no-such-ssh'),
    KOVO_SCP_BIN: join(root, 'no-such-scp'),
  }
  return { root, repo, base, tip, env }
}

const childEnv = (env: Record<string, string>): NodeJS.ProcessEnv => {
  const e: NodeJS.ProcessEnv = { ...process.env, ...env }
  delete e.KOVO_COMPUTE_POOL
  return e
}

test('remote-gate prints reason + error on stderr for an ssh spawn error, with and without --json', t => {
  const fx = fixture(t)
  for (const json of [false, true]) {
    const argv = [SCHEDULER, 'remote-gate', '--host', 'kovo-worker-1', '--repo', fx.repo]
    argv.push('--sha', fx.tip, '--base-sha', fx.base, ...(json ? ['--json'] : []))
    const r = spawnSync(process.execPath, argv, {
      encoding: 'utf8',
      env: childEnv(fx.env),
      timeout: 20_000,
    })
    assert.equal(r.status, INFRA_FAULT_EXIT, r.stderr)
    assert.match(
      r.stderr,
      /\[pool-scheduler\] remote-gate: no verdict @kovo-worker-1 reason=ssh_unreachable error=ENOENT \(exit 75\)/,
    )
    if (json) assert.equal(JSON.parse(r.stdout.trim()).error, 'ENOENT')
  }
})

test('merge-batch default gate: a no-verdict remote gate puts remote-gate stderr into the MERGE_INFRA_FAULT detail', async t => {
  const fx = fixture(t)
  const keys = [...Object.keys(fx.env), 'KOVO_COMPUTE_POOL', 'KOVO_MERGE_BATCH_GATE_CMD']
  const saved = Object.fromEntries(keys.map(k => [k, process.env[k]]))
  t.after(() => {
    for (const [k, v] of Object.entries(saved))
      v === undefined ? delete process.env[k] : (process.env[k] = v)
  })
  Object.assign(process.env, fx.env)
  delete process.env.KOVO_COMPUTE_POOL
  delete process.env.KOVO_MERGE_BATCH_GATE_CMD
  const pick = {
    action: 'place',
    local: false,
    node: 'kovo-worker-1',
    host: 'kovo-worker-1',
    leaseId: 'L1',
  }
  const gate = mb.makeDefaultGate(
    {
      repo: fx.repo,
      base: 'main',
      remoteGate: 'force',
      stateDir: fx.env.KOVO_STATE_DIR,
      dryRun: true,
    },
    {
      // Scheduler pick / release only: the remote gate itself is the real pool-scheduler CLI (real runLogged).
      spawnSync: (_c: string, argv: string[]) =>
        argv.includes('pick')
          ? { status: 0, stdout: JSON.stringify(pick) }
          : { status: 0, stdout: '' },
      renewLease: () => {},
      fastImpactPlan: async () => ({ kind: 'normal', reason: 'not p0' }),
    },
  )
  const r = await gate({
    baseSha: fx.base,
    tipSha: fx.tip,
    label: 'b1',
    priorityLane: 'landing',
    shardRequest: DEFAULT_SHARD_REQUEST,
  })
  assert.deepEqual([r.ok, r.unavailable, r.rc], [false, true, INFRA_FAULT_EXIT], JSON.stringify(r))
  assert.match(
    r.fault,
    /^remote gate @kovo-worker-1: exit 75 \(infra fault, no verdict; retry elsewhere\); remote-gate: /,
  )
  assert.match(r.fault, /no verdict @kovo-worker-1 reason=ssh_unreachable error=ENOENT/)
  // merge-batch fault() logs exactly this detail.
  const line = infraFaultLine({ site: 'gate', branches: ['b1'], fault: 'setup', detail: r.fault })
  assert.match(
    line,
    /^MERGE_INFRA_FAULT site=gate fault=setup branches=b1 detail=".*reason=ssh_unreachable error=ENOENT/,
  )
})
