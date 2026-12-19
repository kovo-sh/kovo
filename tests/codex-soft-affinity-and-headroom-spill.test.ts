/**
 * Codex soft affinity + headroom-driven overflow spill (scripts/lib/codex-headroom-spill.mts).
 *
 *  - pool-scheduler `selectNode`: a non-Codex job prefers non-attested nodes over a remote codexAttested node when
 *    both have headroom, still falls back to the attested node when the others are saturated (work-conserving), and a
 *    codex job runs on its attested node with no job-count cap while that node has headroom.
 *  - Spill streak: due only after MORE than CODEX_SPILL_SATURATED_MS of capacity waits; any other outcome resets it.
 *  - Real scripts/run-batch.mjs process (ssh-shim probes, temp ledger): a codex job queued behind a saturated attested
 *    node spills to the free worker (CODEX_HEADROOM_SPILL), and a non-Codex job lands on the free worker first.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  CODEX_SPILL_SATURATED_MS,
  codexAffinityCandidates,
  codexSpillFields,
  enterSpill,
  spillDue,
  withSpillPoolNodes,
  type SpillableJob,
} from '../scripts/lib/codex-headroom-spill.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
type Decision = { action: string; node?: string }
type SelectNode = (nodes: unknown[], kind: string, inflight: Record<string, unknown>) => Decision
const { selectNode } = (await import(
  new URL('../scripts/pool-scheduler.mjs', import.meta.url).href
)) as {
  selectNode: SelectNode
}
const RUN_BATCH = join(REPO_ROOT, 'scripts', 'run-batch.mjs')
const GB_KB = 1024 * 1024

/** A probed headless 16-core remote node at `load` (0 = idle, 16 = saturated). */
const node = (name: string, load: number, extra: Record<string, unknown> = {}) => ({
  name,
  host: name,
  online: true,
  interactive: false,
  load1: load,
  load5: load,
  nproc: 16,
  memTotalKb: 64 * GB_KB,
  memAvailKb: 48 * GB_KB,
  hasClaude: true,
  hasDocker: true,
  ...extra,
})
const W0 = (load: number) => node('kovo-worker-0', load, { codexAttested: true })

describe('codex soft affinity (selectNode)', () => {
  it('a non-Codex job prefers a non-attested worker over the freer codex-attested node', () => {
    for (const kind of ['coding-worker', 'merge-gate']) {
      const d = selectNode([W0(0), node('kovo-worker-1', 6), node('kovo-worker-2', 7)], kind, {})
      assert.equal(d.action, 'place', kind)
      assert.notEqual(d.node, 'kovo-worker-0', kind)
    }
  })

  it('falls back to the codex-attested node when every other worker is saturated (work-conserving)', () => {
    const d = selectNode(
      [W0(2), node('kovo-worker-1', 16), node('kovo-worker-2', 16)],
      'coding-worker',
      {},
    )
    assert.equal(d.action, 'place')
    assert.equal(d.node, 'kovo-worker-0')
  })

  it('a codex job runs on the attested node with no job-count cap while it has headroom', () => {
    const inflight = { 'kovo-worker-0': { cores: 2, ramGb: 8, jobs: 12 } }
    const d = selectNode([W0(1)], 'codex-worker', inflight)
    assert.equal(d.action, 'place')
    assert.equal(d.node, 'kovo-worker-0')
    assert.equal(
      codexAffinityCandidates([W0(1), node('w1', 0)], {
        jobKind: 'codex-worker',
        requiredCap: undefined,
      }),
      null,
    )
  })

  it('no preference without a remote attested node (implicit local attestation is not reserved)', () => {
    const local = { ...node('local', 0), local: true }
    assert.equal(
      codexAffinityCandidates([local, node('w1', 0)], {
        jobKind: 'coding-worker',
        requiredCap: undefined,
      }),
      null,
    )
  })
})

describe('codex headroom spill streak', () => {
  const spill = {
    afterMs: CODEX_SPILL_SATURATED_MS,
    cmd: 'opus',
    kind: 'coding-worker',
    nodes: ['w1'],
    from: 'sol-fast',
    to: 'opus-medium',
  }

  it('spills only after more than 60s of capacity waits; any other outcome resets the streak', () => {
    const job: SpillableJob = {
      name: 'j',
      cmd: 'codex',
      kind: 'codex-worker',
      nodes: ['kovo-worker-0'],
      spill,
    }
    assert.equal(spillDue(job, true, 1_000), false)
    assert.equal(spillDue(job, true, 1_000 + CODEX_SPILL_SATURATED_MS), false)
    assert.equal(
      spillDue(job, false, 1_000 + CODEX_SPILL_SATURATED_MS + 1),
      false,
      'priority yield / ledger error',
    )
    assert.equal(spillDue(job, true, 100_000), false, 'streak restarted')
    assert.equal(spillDue(job, true, 100_001 + CODEX_SPILL_SATURATED_MS), true)
    assert.equal(spillDue({ name: 'n', cmd: 'x' }, true, 10 ** 9), false, 'no spill variant')
  })

  it('enterSpill swaps cmd / kind / node scope and its undo restores the codex job', () => {
    const job: SpillableJob = {
      name: 'j',
      cmd: 'codex',
      kind: 'codex-worker',
      nodes: ['kovo-worker-0'],
      spill,
    }
    const undo = enterSpill(job)
    assert.deepEqual(
      [job.cmd, job.kind, job.nodes, job.spill],
      ['opus', 'coding-worker', ['w1'], undefined],
    )
    undo()
    assert.deepEqual(
      [job.cmd, job.kind, job.nodes, job.spill],
      ['codex', 'codex-worker', ['kovo-worker-0'], spill],
    )
  })

  it('kovo-dispatch fields: remote codex placement only, never a kernel job; batch nodes gain the spill nodes', () => {
    const registry = [
      { name: 'local', local: true },
      { name: 'kovo-worker-0', codexAttested: true },
      { name: 'kovo-worker-1' },
    ]
    const job = {
      model: 'sol-fast',
      gate: { kernel: false, claudeQuotaAdmitted: true },
      spillCmd: 'opus-cmd',
      spillKind: 'coding-worker',
    }
    const remote = { kind: 'remote', nodes: ['kovo-worker-0'] }
    const fields = codexSpillFields(remote, job, registry)
    assert.deepEqual(fields.nodes, ['kovo-worker-0'])
    assert.deepEqual(fields.spill, {
      afterMs: CODEX_SPILL_SATURATED_MS,
      cmd: 'opus-cmd',
      kind: 'coding-worker',
      nodes: ['kovo-worker-1'],
      from: 'sol-fast',
      to: 'opus-medium',
    })
    const kernelGate = { kernel: true, claudeQuotaAdmitted: true }
    assert.deepEqual(codexSpillFields(remote, { ...job, gate: kernelGate }, registry), {})
    const quotaGate = { kernel: false, claudeQuotaAdmitted: false }
    assert.deepEqual(codexSpillFields(remote, { ...job, gate: quotaGate }, registry), {})
    assert.deepEqual(codexSpillFields({ kind: 'local' }, job, registry), {})
    const pool = withSpillPoolNodes([{ runBatchJob: fields }], [registry[1]], () => registry)
    assert.deepEqual(
      pool?.map(n => n.name),
      ['kovo-worker-0', 'kovo-worker-1'],
    )
    assert.equal(
      withSpillPoolNodes([{ runBatchJob: fields }], null, () => registry),
      null,
      'CODEX_AUTH_MISSING stays',
    )
  })
})

// ---- real run-batch process ----
const PROBE = (load: number) => `${load} ${load} 16 ${64 * GB_KB} ${32 * GB_KB} 1 0 0`
const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

function fixture(loads: Record<string, number>, foreignLeaseOn: string | null) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-codex-spill-')))
  roots.push(dir)
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  const ssh = join(bin, 'ssh')
  const arms = Object.entries(loads).map(([h, l]) => `  *" ${h} "*) echo "${PROBE(l)}" ;;`)
  writeFileSync(ssh, `#!/bin/sh\ncase " $* " in\n${arms.join('\n')}\nesac\n`)
  chmodSync(ssh, 0o755)
  const now = Date.now()
  const leases = foreignLeaseOn
    ? [
        {
          id: 'pl-foreign',
          pid: process.pid,
          caller: 'kovo-dispatch:other',
          node: foreignLeaseOn,
          jobKind: 'coding-worker',
          cores: 0.5,
          ramGb: 2,
          containers: 0,
          startedAt: now,
          renewedAt: now,
          ttlMs: 3_600_000,
          expiresAt: now + 3_600_000,
        },
      ]
    : []
  writeFileSync(
    join(dir, 'pool-leases.json'),
    JSON.stringify({ version: 2, leases, lastPlacedAt: {} }),
  )
  const env: Record<string, string> = {}
  for (const [k, v] of Object.entries(process.env))
    if (v !== undefined && !k.startsWith('NODE_TEST')) env[k] = v
  const pool = Object.keys(loads).map(name => ({
    name,
    host: name,
    ...(name === 'box-codex' ? { codexAttested: true } : {}),
  }))
  Object.assign(env, {
    PATH: `${bin}:${process.env.PATH ?? ''}`,
    KOVO_SSH_BIN: ssh,
    KOVO_STATE_DIR: dir,
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    KOVO_POOL_EVENTS_PATH: join(dir, 'pool-events.jsonl'),
    KOVO_COMPUTE_POOL: JSON.stringify(pool),
    KOVO_POOL_OFF: '',
    CI: '',
  })
  return { dir, env }
}

function runBatch(dir: string, env: Record<string, string>, jobs: unknown[]) {
  const file = join(dir, 'jobs.json')
  writeFileSync(file, JSON.stringify(jobs))
  const args = [
    RUN_BATCH,
    '--pool',
    'remote',
    '--pool-poll-sec',
    '1',
    '--jobs-file',
    file,
    '--log-dir',
    join(dir, 'logs'),
  ]
  // Sync: this process stays alive (it owns the foreign lease) and no child handle outlives the call.
  const r = spawnSync(process.execPath, args, {
    cwd: dir,
    env,
    encoding: 'utf8',
    timeout: 15_000,
    killSignal: 'SIGKILL',
  })
  return { code: r.status, stdout: r.stdout, stderr: r.stderr }
}

describe('run-batch codex placement (real process, ssh-shim probes)', { concurrency: true }, () => {
  it('a codex job behind a saturated attested node spills to Opus medium on the free worker', async () => {
    const { dir, env } = fixture({ 'box-codex': 16, 'box-free': 9.4 }, 'box-codex')
    const r = await runBatch(dir, env, [
      {
        name: 'codex-job',
        cmd: 'false',
        remoteCmd: 'echo "codex-ran on $KOVO_POOL_NODE"',
        kind: 'codex-worker',
        nodes: ['box-codex'],
        spill: {
          afterMs: 1500,
          cmd: 'echo "opus-ran on $KOVO_POOL_NODE"',
          kind: 'coding-worker',
          nodes: ['box-free'],
          from: 'sol-fast',
          to: 'opus-medium',
        },
      },
    ])
    assert.equal(r.code, 0, r.stderr)
    assert.match(r.stderr, /POOL_WAIT reason=pool_saturated best=box-codex:0%/)
    assert.match(
      r.stderr,
      /CODEX_HEADROOM_SPILL job=codex-job from=sol-fast to=opus-medium node=box-free waited_sec=\d+ reason=codex_nodes_saturated/,
    )
    assert.match(r.stdout, /opus-ran on box-free/)
    assert.doesNotMatch(r.stdout, /codex-ran/)
  })

  it('a non-Codex job lands on the non-attested worker even when the attested node is idler', async () => {
    const { dir, env } = fixture({ 'box-codex': 0, 'box-free': 6 }, null)
    const r = await runBatch(dir, env, [
      { name: 'claude-job', cmd: 'false', remoteCmd: 'echo "ran on $KOVO_POOL_NODE"' },
    ])
    assert.equal(r.code, 0, r.stderr)
    assert.match(r.stdout, /ran on box-free/)
    assert.doesNotMatch(r.stderr, /CODEX_HEADROOM_SPILL/)
  })
})
