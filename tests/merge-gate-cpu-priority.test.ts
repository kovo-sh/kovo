/**
 * GATE-CPU-PRIORITY: merge gates get the CPU first.
 *  - Load-aware merge-gate placement (scripts/lib/merge-gate-load-placement.mts via merge-batch pickSoloFanoutNodes /
 *    pickBisectNodes) over an injected probePool()-shaped state: an overloaded `local` is never a pad while an idle
 *    remote exists; all-overloaded picks only the least-loaded node (`only_option`).
 *  - `worker-gate.sh --preflight` re-execs under `nice -n 10` + `ionice -c 3` (real process, PATH shims); non-preflight
 *    runs and preflights nested inside a gate run (KOVO_GATE_PRIORITY_SET=1) keep the gate's priority.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  formatGatePlacementLine,
  loadPerCore,
  planGatePlacement,
} from '../scripts/lib/merge-gate-load-placement.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const GATE = realpathSync(join(REPO_ROOT, 'scripts', 'worker-gate.sh'))
const mb = await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'merge-batch.mjs')).href)

const GB = 1024 * 1024
const node = (name: string, extra: object = {}) => ({
  name,
  host: `${name}.internal`,
  online: true,
  nproc: 32,
  load1: 0,
  memTotalKb: 64 * GB,
  memAvailKb: 60 * GB,
  hasClaude: true,
  hasDocker: true,
  hasKvm: true,
  heavyProcs: { total: 0 },
  ...extra,
})
/** local at load per core 5 (160 runnable on 32 cores), as in the 2026-12-10 incident. */
const HOT_LOCAL = node('local', { local: true, interactive: true, load1: 160 })

function captureStderr<T>(fn: () => T): { value: T; lines: string[] } {
  const lines: string[] = []
  const write = process.stderr.write
  process.stderr.write = ((chunk: string | Uint8Array) => {
    lines.push(...String(chunk).split('\n').filter(Boolean))
    return true
  }) as typeof process.stderr.write
  try {
    return { value: fn(), lines }
  } finally {
    process.stderr.write = write
  }
}

describe('load-aware merge-gate placement', () => {
  test('local at load per core 5 with two idle remotes is never picked', () => {
    const nodes = [HOT_LOCAL, node('kovo-worker-1'), node('kovo-worker-2')]
    const { value, lines } = captureStderr(() => mb.pickSoloFanoutNodes({ nodes }))
    assert.deepEqual(value, ['kovo-worker-1', 'kovo-worker-2'])
    assert.deepEqual(mb.pickBisectNodes({ nodes }), ['kovo-worker-1', 'kovo-worker-2'])
    assert.ok(
      lines.includes(
        'merge-batch: GATE_PLACEMENT host=kovo-worker-1 load_per_core=0.00 reason=picked',
      ),
    )
    assert.ok(!lines.some(l => l.includes('host=local')), lines.join('\n'))
  })

  test('an overloaded local is not padded beside a single idle remote (bisect pins both halves to it)', () => {
    const nodes = [HOT_LOCAL, node('kovo-worker-1')]
    const { value, lines } = captureStderr(() => mb.pickSoloFanoutNodes({ nodes }))
    assert.deepEqual(value, ['kovo-worker-1'])
    assert.ok(
      lines.includes(
        'merge-batch: GATE_PLACEMENT host=local load_per_core=5.00 reason=skipped_overloaded',
      ),
    )
    assert.deepEqual(mb.pickBisectNodes({ nodes }), ['kovo-worker-1', 'kovo-worker-1'])
    // a local at or under one runnable task per core still pads, after the remote
    const calm = node('local', { local: true, interactive: true, load1: 32 })
    assert.deepEqual(mb.pickSoloFanoutNodes([calm, node('kovo-worker-1')]), [
      'kovo-worker-1',
      'local',
    ])
  })

  test('remotes rank by load per core, then free ratio', () => {
    const nodes = [
      HOT_LOCAL,
      node('kovo-worker-1', { load1: 12 }),
      node('kovo-worker-2', { load1: 3 }),
    ]
    assert.deepEqual(mb.pickSoloFanoutNodes({ nodes }), ['kovo-worker-2', 'kovo-worker-1'])
  })

  test('all overloaded: only the least-loaded node is picked, as only_option', () => {
    const plan = planGatePlacement([
      { name: 'kovo-worker-1', local: false, load1: 96, nproc: 32, freeRatio: 0 },
      { name: 'kovo-worker-2', local: false, load1: 64, nproc: 32, freeRatio: 0 },
      { name: 'local', local: true, load1: 160, nproc: 32, freeRatio: 0 },
    ])
    assert.deepEqual(plan.hosts, ['kovo-worker-2'])
    assert.deepEqual(plan.decisions.map(formatGatePlacementLine), [
      'GATE_PLACEMENT host=kovo-worker-2 load_per_core=2.00 reason=only_option',
      'GATE_PLACEMENT host=kovo-worker-1 load_per_core=3.00 reason=skipped_overloaded',
      'GATE_PLACEMENT host=local load_per_core=5.00 reason=skipped_overloaded',
    ])
    // the least-loaded local wins when everything is overloaded
    const onlyLocal = planGatePlacement([
      { name: 'kovo-worker-1', local: false, load1: 96, nproc: 32, freeRatio: 0 },
      { name: 'local', local: true, load1: 40, nproc: 32, freeRatio: 0 },
    ])
    assert.deepEqual(onlyLocal.hosts, ['local'])
  })

  test('missing load data fails closed (ranked last, never picked beside a fitting node)', () => {
    assert.equal(loadPerCore(undefined, 32), null)
    assert.equal(loadPerCore(4, 0), null)
    const plan = planGatePlacement([
      { name: 'local', local: true, load1: undefined, nproc: 32, freeRatio: 0 },
      { name: 'kovo-worker-1', local: false, load1: 4, nproc: 32, freeRatio: 0.5 },
    ])
    assert.deepEqual(plan.hosts, ['kovo-worker-1'])
    assert.equal(
      formatGatePlacementLine(plan.decisions[1]!),
      'GATE_PLACEMENT host=local load_per_core=unknown reason=skipped_overloaded',
    )
  })
})

/** PATH shims for nice / ionice that log their argv and exit 0 without running anything. */
function shimDir(t: TestContext, mode: 'log' | 'refuse') {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-gate-priority-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const log = join(dir, 'argv.log')
  writeFileSync(log, '')
  for (const tool of ['nice', 'ionice']) {
    const body = mode === 'log' ? `printf '%s\\n' "${tool} $*" >> "${log}"; exit 0` : 'exit 1'
    writeFileSync(join(dir, tool), `#!/bin/sh\n${body}\n`)
    chmodSync(join(dir, tool), 0o755)
  }
  return { dir, log }
}

function gate(args: string[], shims: { dir: string }, extra: Record<string, string> = {}) {
  const env: Record<string, string | undefined> = {
    ...process.env,
    PATH: `${shims.dir}:${process.env.PATH}`,
  }
  delete env.KOVO_GATE_PRIORITY_SET
  delete env.NODE_TEST_CONTEXT
  Object.assign(env, extra)
  return spawnSync('bash', [GATE, ...args], {
    cwd: REPO_ROOT,
    env,
    encoding: 'utf8',
    timeout: 20_000,
  })
}

describe('worker-gate.sh preflight priority', () => {
  test('--preflight re-execs itself under nice -n 10 + ionice -c 3 (real process)', t => {
    const shims = shimDir(t, 'log')
    const r = gate(['--preflight'], shims)
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stderr, /worker-gate: PREFLIGHT_PRIORITY nice=10 ionice=idle/)
    const calls = readFileSync(shims.log, 'utf8').trim().split('\n')
    assert.equal(
      calls.at(-1),
      `ionice -c 3 nice -n 10 env KOVO_GATE_PRIORITY_SET=1 bash ${GATE} --preflight`,
    )
  })

  test('--print-priority shows the re-exec argv; a refusing tool is skipped and named', t => {
    const ok = gate(['--preflight', '--print-priority'], shimDir(t, 'log'))
    assert.equal(ok.status, 0, ok.stderr)
    const [head, ...argv] = ok.stdout.trim().split('\n')
    assert.equal(head, 'PREFLIGHT_PRIORITY nice=10 ionice=idle')
    assert.deepEqual(argv, [
      'ionice',
      '-c',
      '3',
      'nice',
      '-n',
      '10',
      'env',
      'KOVO_GATE_PRIORITY_SET=1',
      'bash',
      GATE,
      '--preflight',
    ])
    const refused = gate(['--preflight', '--print-priority'], shimDir(t, 'refuse'))
    assert.equal(refused.status, 0, refused.stderr)
    assert.equal(
      refused.stdout.trim(),
      'PREFLIGHT_PRIORITY nice=skipped(nice unavailable) ionice=skipped(ionice unavailable)',
    )
  })

  test('a non-preflight gate stays at normal priority', t => {
    const shims = shimDir(t, 'log')
    const printed = gate(['--print-priority'], shims)
    assert.equal(printed.status, 0, printed.stderr)
    assert.equal(printed.stdout.trim(), 'PREFLIGHT_PRIORITY normal (not --preflight)')
    const listed = gate(['--print-static-checks'], shims)
    assert.equal(listed.status, 0, listed.stderr)
    assert.doesNotMatch(listed.stderr, /PREFLIGHT_PRIORITY/)
    assert.equal(readFileSync(shims.log, 'utf8'), '', 'nice / ionice never invoked')
  })

  test('a preflight nested inside a gate run inherits the gate priority (no second nice)', t => {
    const shims = shimDir(t, 'log')
    const r = gate(['--preflight', '--print-priority'], shims, { KOVO_GATE_PRIORITY_SET: '1' })
    assert.equal(r.status, 0, r.stderr)
    assert.equal(r.stdout.trim(), 'PREFLIGHT_PRIORITY inherited (KOVO_GATE_PRIORITY_SET=1)')
    assert.equal(readFileSync(shims.log, 'utf8'), '', 'nice / ionice never invoked')
  })
})
