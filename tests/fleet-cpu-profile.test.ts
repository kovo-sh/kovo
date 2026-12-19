/**
 * Real-process tests for scripts/fleet-cpu-profile.mts: the actual CLI runs end to end against synthetic state dirs,
 * with only the external boundaries shimmed on PATH (`ps`, `docker`, `ssh`). PRE_ENQUEUE_CHECK fixture lines come
 * from the real producer formatter (pre-enqueue-check.mts formatPreEnqueueLine).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { formatPreEnqueueLine } from '../scripts/lib/pre-enqueue-check.mts'
import type { PreEnqueueResult } from '../scripts/lib/pre-enqueue-check.mts'

const REPO_ROOT = join(import.meta.dirname, '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'fleet-cpu-profile.mts')
const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))

const okLine = (who: string, selection: string, elapsedMs: number) =>
  formatPreEnqueueLine(who, {
    ok: true,
    tsc: 'pass',
    selected: 3,
    deferredBuild: 0,
    elapsedMs,
    selection,
  } satisfies PreEnqueueResult)

function shim(dir: string, name: string, body: string): void {
  writeFileSync(join(dir, name), `#!/bin/sh\n${body}\n`)
  chmodSync(join(dir, name), 0o755)
}

/** A fresh root with state + gate dirs, PATH shims (`ps` prints `<root>/ps.txt`), and the report paths. */
function setup(docker = 'printf "web\\t0.20%%\\napi\\t12.50%%\\n"') {
  const root = mkdtempSync(join(tmpdir(), 'fleet-cpu-'))
  roots.push(root)
  const bin = join(root, 'bin')
  const state = join(root, 'state')
  mkdirSync(bin)
  mkdirSync(state)
  shim(bin, 'ps', `cat "${root}/ps.txt"`)
  shim(bin, 'docker', docker)
  // The 2s CPU sample window shrinks to 50ms (uptime still advances).
  shim(bin, 'sleep', 'PATH="${PATH#*:}" exec sleep 0.05')
  // ssh shim: records every call; host `dead` is unreachable, any other host runs the collector locally.
  shim(
    bin,
    'ssh',
    [
      `echo "$*" >> "${root}/ssh-calls"`,
      'for a; do [ "$a" = dead ] && { echo "ssh: connect to host dead port 22: Connection refused" >&2; exit 255; }; done',
      `for a; do [ -f "${root}/canned-$a.txt" ] && exec cat "${root}/canned-$a.txt"; done`,
      'exec sh -s',
    ].join('\n'),
  )
  writeFileSync(
    join(root, 'ps.txt'),
    [
      // Pids above PID_MAX_LIMIT (2^22) never exist in the real /proc: every one of them is unmeasured.
      '4194401   7200 node --test tests/a.test.ts',
      '4194402     30 node ./node_modules/typescript/bin/tsc --noEmit',
      '4194403   2400 /usr/bin/claude --print secret-token-abc',
      '4194404   4000 git fetch origin',
      '4194405     10 /usr/bin/dockerd -H fd://',
      '4194406  90000 /usr/bin/foo',
    ].join('\n') + '\n',
  )
  const env = {
    ...process.env,
    PATH: `${bin}:${process.env.PATH}`,
    HOME: root,
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: join(root, 'gate'),
    KOVO_COMPUTE_POOL: '',
  }
  return {
    root,
    state,
    env,
    out: join(root, 'runs', 'health.md'),
    history: join(root, 'runs', 'history.jsonl'),
  }
}

function run(
  s: ReturnType<typeof setup>,
  extra: string[] = ['--local-only'],
  env: NodeJS.ProcessEnv = s.env,
) {
  const r = spawnSync(
    process.execPath,
    [SCRIPT, '--out', s.out, '--history', s.history, '--json', ...extra],
    { env, encoding: 'utf8', timeout: 15_000 },
  )
  assert.equal(r.status, 0, `exit ${r.status}\n${r.stderr}`)
  return JSON.parse(r.stdout)
}

test('parses PRE_ENQUEUE_CHECK selections and typecheck seeds; writes dashboard + history; 2nd run deltas', () => {
  const s = setup()
  const workers = join(s.state, 'worker-logs')
  const merges = join(s.state, 'merge-logs')
  mkdirSync(workers)
  mkdirSync(merges)
  const relayed = okLine('job=alpha', 'full: graph selector: lockfile changed', 41000)
  writeFileSync(
    join(workers, 'alpha.log'),
    [
      relayed,
      okLine('job=beta', 'graph: 12 impacted', 9000),
      `[pre-enqueue] ${okLine('job=gamma', 'full: graph selection error (fail-closed): boom', 60000)}`,
      okLine('job=delta', 'full: graph selector: lockfile changed', 30000),
      'PRE_ENQUEUE_CHECK job=eps skipped=--skip-check (already-gated ticket)',
      formatPreEnqueueLine('job=eta', {
        ok: true,
        skipped: 'docs-only',
        tsc: '-',
        selected: 0,
        deferredBuild: 0,
        elapsedMs: 0,
        selection: 'docs-only',
      }),
      'typecheck: seed=base-cache tree=0123456789ab',
      '[pre-enqueue] typecheck: seed=cold tree=0123456789ab',
      'typecheck: seed=bootstrap tree=0123456789ab',
      'typecheck: seed=base-cache tree=0123456789ab',
      // JSON transcript echo: never counted.
      `{"type":"tool_result","content":"${okLine('job=zeta', 'full: echoed', 1).replaceAll('"', '\\"')}\\ntypecheck: seed=cold"}`,
    ].join('\n') + '\n',
  )
  writeFileSync(join(workers, 'kovo-dispatch-1.log'), `${relayed}\n`) // relayed duplicate: counted once
  const old = join(workers, 'old.log')
  writeFileSync(old, `${okLine('job=old', 'full: stale', 5)}\ntypecheck: seed=cold tree=x\n`)
  const twoDaysAgo = (Date.now() - 48 * 3600_000) / 1000
  utimesSync(old, twoDaysAgo, twoDaysAgo)
  writeFileSync(
    join(merges, 'merge-batch-1.log'),
    [
      'GATE_FILE_MS {"tests/slow.test.ts":9100,"tests/fast.test.ts":120}',
      '  PASS 30.5s  typecheck',
      '  PASS 200.0s  fast behavioral suites',
      'worker-gate: PASS (240s)',
    ].join('\n') + '\n',
  )
  writeFileSync(
    join(merges, 'merge-batch-2.log'),
    'GATE_FILE_MS {"tests/slow.test.ts":8000,"tests/mid.test.ts":4000}\n  PASS 100.0s  typecheck\nworker-gate: FAIL (120s)\n',
  )

  // Sharded gate: wall = max over `<log>.shard-<k>` siblings; their GATE_FILE_MS lines count too.
  writeFileSync(join(merges, 'merge-batch-3.log'), 'sharded gate\n')
  writeFileSync(
    join(merges, 'merge-batch-3.log.shard-1'),
    'GATE_FILE_MS {"tests/sharded.test.ts":7000}\n  PASS 50.0s  typecheck\nworker-gate: PASS (300s)\n',
  )
  writeFileSync(
    join(merges, 'merge-batch-3.log.shard-2'),
    '  PASS 40.0s  typecheck\nworker-gate: PASS (180s)\n',
  )
  const first = run(s)
  const pe = first.logs.preEnqueue
  assert.equal(pe.checks, 6) // alpha (deduped), beta, gamma, delta, eps + eta (skipped)
  assert.equal(pe.skipped, 2)
  assert.deepEqual(pe.lanes, { full: 3, graph: 1 })
  assert.deepEqual(pe.fullReasons, {
    'graph selector: lockfile changed': 2,
    'graph selection error (fail-closed): boom': 1,
  })
  assert.equal(pe.fullRate, 75)
  assert.deepEqual(pe.elapsedMs, { n: 5, p50: 30000, p95: 60000 })
  assert.deepEqual(first.logs.typecheckSeed, {
    counts: { 'base-cache': 2, cold: 1, bootstrap: 1 },
    total: 4,
    coldRate: 25,
  })
  assert.deepEqual(first.logs.gateWallS, { n: 3, p50: 240, p95: 300 })
  assert.deepEqual(first.logs.slowestTests.slice(0, 2), [
    { file: 'tests/slow.test.ts', ms: 9100, cpuToWallRatio: null, cpuClassification: null },
    { file: 'tests/sharded.test.ts', ms: 7000, cpuToWallRatio: null, cpuClassification: null },
  ])
  assert.deepEqual(first.logs.files, { worker: 2, merge: 3 })
  assert.equal(first.logs.slowestTestsTotal, 4)

  const [local] = first.nodes
  assert.equal(first.nodes.length, 1)
  assert.equal(local.reachable, true)
  assert.equal(local.unmeasuredProcesses, 6)
  assert.ok(
    Object.values(local.cpuByCategory).every(v => v === 0),
    'unmeasured is never guessed',
  )
  assert.ok(local.sampleWindowMs > 0 && local.sampleWindowMs < 1000, `${local.sampleWindowMs}`)
  assert.deepEqual(
    local.runaways.map((r: { pid: number; why: string; label: string }) => [r.pid, r.why, r.label]),
    [[4194401, 'long-gate', 'node a.test.ts']],
  )
  assert.deepEqual(local.docker, { status: 'ok', containers: 2, idle: 1, cpuPct: 12.7 })
  assert.ok(!existsSync(join(s.root, 'ssh-calls')), '--local-only never invokes ssh')

  const md = readFileSync(s.out, 'utf8')
  assert.ok(md.startsWith('<pino-facts>\n'))
  assert.match(
    md,
    /full_fallback_rate_pct=75% \(Δprev -\) full=3\/4 top_reason="graph selector: lockfile changed"/,
  )
  assert.match(md, /cold_seed_rate_pct=25%/)
  assert.ok(!md.includes('secret-token-abc'), 'process arguments are never printed')
  assert.deepEqual(
    readdirSync(join(s.root, 'runs')).sort(),
    ['health.md', 'history.jsonl'],
    'no tmp leftovers',
  )

  // 2nd run: a new long-running tsc and one more cold seed -> deltas vs the first record.
  writeFileSync(
    join(s.root, 'ps.txt'),
    `${readFileSync(join(s.root, 'ps.txt'), 'utf8')}4194407   2400 node ./node_modules/typescript/bin/tsc -p .\n`,
  )
  writeFileSync(
    join(workers, 'beta.log'),
    'typecheck: seed=cold tree=1\ntypecheck: seed=cold tree=2\n',
  )
  const second = run(s)
  const lines = readFileSync(s.history, 'utf8').trim().split('\n')
  assert.equal(lines.length, 2)
  const byMetric = Object.fromEntries(second.trend.map((t: { metric: string }) => [t.metric, t]))
  assert.deepEqual(byMetric.runaways, { metric: 'runaways', now: 2, prev: 1, delta: 1, mean7d: 1 })
  assert.equal(byMetric.cold_seed_rate_pct.now, 50)
  assert.equal(byMetric.cold_seed_rate_pct.delta, 25)
  assert.equal(second.nodes[0].runaways[1].why, 'long-gate')
  assert.match(readFileSync(s.out, 'utf8'), /runaways=2 \(Δprev \+1\)/)
})

test('missing logs, unreachable node, docker down, corrupt history: reported, never a crash', () => {
  const s = setup('echo "Cannot connect to the Docker daemon" >&2; exit 1')
  mkdirSync(join(s.root, 'runs'))
  writeFileSync(s.history, 'not json\n')
  const pool = JSON.stringify([
    { name: 'local' },
    { name: 'good', host: 'good' },
    { name: 'dead', host: 'dead' },
  ])
  const rec = run(s, [], { ...s.env, KOVO_COMPUTE_POOL: pool })

  assert.deepEqual(
    rec.nodes.map((n: { name: string; reachable: boolean }) => [n.name, n.reachable]),
    [
      ['local', true],
      ['good', true],
      ['dead', false],
    ],
  )
  assert.match(
    rec.nodes[2].error,
    /^ssh exit 255: ssh: connect to host dead port 22: Connection refused( \(stdin: .*\))?$/,
  )
  assert.match(
    readFileSync(join(s.root, 'ssh-calls'), 'utf8'),
    /-o ConnectTimeout=4 -o BatchMode=yes good sh -s/,
  )
  assert.equal(rec.nodes[0].docker.status, 'unavailable')
  assert.match(rec.nodes[0].docker.reason, /docker-exit 1: Cannot connect to the Docker daemon/)
  assert.equal(rec.logs.preEnqueue.checks, 0)
  assert.equal(rec.logs.preEnqueue.fullRate, null)
  assert.equal(rec.logs.typecheckSeed.coldRate, null)
  assert.ok(rec.warnings.some((w: string) => /^history .*:1: /.test(w)))
  assert.ok(rec.warnings.includes(`node dead: ${rec.nodes[2].error}`))
  const md = readFileSync(s.out, 'utf8')
  assert.match(md, /nodes_reachable=2\/3 unreachable=dead/)
  assert.match(md, /\| dead \| unreachable: ssh exit 255/)
  assert.equal(readFileSync(s.history, 'utf8').trim().split('\n').length, 2) // corrupt line kept, record appended
})
