import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'

import { C100_DELETE_SCHEDULE, classifyBacklogItemForC100 } from '../scripts/c100-delete-triage.mts'

const ROOT = join(import.meta.dirname, '..')
const BACKLOG_CLI = join(ROOT, 'scripts', 'coord-backlog.mts')
const TRIAGE_CLI = join(ROOT, 'scripts', 'c100-delete-triage.mts')

const run = (script: string, args: readonly string[], cwd: string) => {
  const r = spawnSync(process.execPath, [script, ...args], {
    cwd,
    encoding: 'utf8',
    timeout: 10_000,
  })
  return { code: r.status, stdout: r.stdout, stderr: r.stderr }
}

test('p0 on a delete-scheduled family oracle always dispatches now', () => {
  assert.deepEqual(
    classifyBacklogItemForC100({
      priority: 'p0',
      files: ['src/server/kernel/oracles/family-3.ts'],
      liveProdP0: false,
    }),
    { kind: 'dispatch_now', reason: 'live_p0_never_deferred' },
  )
  assert.deepEqual(
    classifyBacklogItemForC100({
      priority: 'p2',
      files: ['src/server/kernel/oracles/family-3.ts'],
      liveProdP0: true,
    }),
    { kind: 'dispatch_now', reason: 'live_p0_never_deferred' },
  )
})

test('p1 on a W3 invariants file defers to causal parity', () => {
  const t = classifyBacklogItemForC100({
    priority: 'p1',
    files: ['src/server/kernel/invariants/oracle-invariants-3.ts'],
    liveProdP0: false,
  })
  assert.equal(t.kind, 'defer_to_causal_parity')
  if (t.kind !== 'defer_to_causal_parity') return
  assert.equal(t.wave, 'w3')
  assert.deepEqual(t.matchedFiles, ['src/server/kernel/invariants/oracle-invariants-3.ts'])
  assert.ok(t.parityTarget.startsWith('src/server/kernel/causal/'))
})

test('multi-wave all-scheduled item defers to its last wave; stems match one directory level only', () => {
  const t = classifyBacklogItemForC100({
    priority: 'p2',
    files: [
      'src/server/kernel/oracles/flow-canary.ts',
      'src/server/kernel/oracles/tenancy-canary.ts',
    ],
    liveProdP0: false,
  })
  assert.equal(t.kind === 'defer_to_causal_parity' && t.wave, 'w2')
  for (const file of [
    'src/server/kernel/oracles/protocol-state.ts',
    'src/server/proof-kernel/index.ts',
    'src/server/v8-oracle-hydrate.ts',
    'src/server/kernel/support/hydrate-3.ts',
  ])
    assert.equal(
      classifyBacklogItemForC100({ priority: 'p1', files: [file], liveProdP0: false }).kind,
      'defer_to_causal_parity',
      file,
    )
  for (const file of [
    'src/server/kernel/oracles/tenancy-x/nested.ts',
    'src/server/kernel',
    'src/server/kernel/oracles',
    'src/server/kernel/oracles/family-3.mts',
  ])
    assert.equal(
      classifyBacklogItemForC100({ priority: 'p1', files: [file], liveProdP0: false }).kind,
      'dispatch_now',
      file,
    )
})

test('retained files (causal, boundary, evidence-view, finding-sink) dispatch now', () => {
  for (const file of [
    'src/server/kernel/causal/evaluator.ts',
    'src/server/boundary/auth/session-liveness.ts',
    'src/server/kernel/evidence-view/index.ts',
    'src/server/verify/finding-sink.ts',
  ])
    assert.deepEqual(
      classifyBacklogItemForC100({ priority: 'p1', files: [file], liveProdP0: false }),
      { kind: 'dispatch_now', reason: 'not_delete_scheduled' },
      file,
    )
})

test('mixed retained + delete-scheduled p1 fails closed to dispatch_now', () => {
  assert.deepEqual(
    classifyBacklogItemForC100({
      priority: 'p1',
      files: ['src/server/kernel/causal/evaluator.ts', 'src/server/kernel/oracles/family-3.ts'],
      liveProdP0: false,
    }),
    { kind: 'dispatch_now', reason: 'not_delete_scheduled' },
  )
  assert.deepEqual(classifyBacklogItemForC100({ priority: 'p1', files: [], liveProdP0: false }), {
    kind: 'dispatch_now',
    reason: 'not_delete_scheduled',
  })
})

test('coord-backlog next hides deferred items with a footer; triage-c100 groups by wave (real process)', () => {
  const dir = mkdtempSync(join(tmpdir(), 'c100-triage-'))
  try {
    const at = '2026-12-15T00:00:00.000Z'
    const item = (id: string, priority: string, files: string[], urgency = 'pull') => ({
      id,
      source: 'qa',
      track: 'systemic',
      priority,
      urgency,
      files,
      summary: `item ${id}`,
      status: 'open',
      createdAt: at,
      updatedAt: at,
    })
    const rows = [
      item('p0-family', 'p0', ['src/server/kernel/oracles/family-3.ts']),
      item('p1-invariants', 'p1', ['src/server/kernel/invariants/oracle-invariants-3.ts']),
      item('p1-flow', 'p1', ['src/server/kernel/oracles/flow-canary.ts']),
      item('p2-live', 'p2', ['src/server/kernel/oracles/tenancy-canary.ts'], 'interrupt'),
      item('p1-causal', 'p1', ['src/server/kernel/causal/evaluator.ts']),
    ]
    writeFileSync(join(dir, 'b.jsonl'), rows.map(r => JSON.stringify(r)).join('\n') + '\n')

    const next = run(BACKLOG_CLI, ['next', '--file', 'b.jsonl'], dir)
    assert.equal(next.code, 0, next.stderr)
    assert.match(next.stdout, /^p0-family /m)
    assert.match(next.stdout, /^p2-live /m)
    assert.match(next.stdout, /^p1-causal /m)
    assert.doesNotMatch(next.stdout, /p1-invariants|p1-flow/)
    assert.ok(
      next.stdout.endsWith(
        'Deferred to C100 causal parity: 2 item(s); pass --include-deferred to inspect\n',
      ),
    )

    const json = run(BACKLOG_CLI, ['next', '--file', 'b.jsonl', '--json'], dir)
    assert.equal(json.code, 0, json.stderr)
    assert.equal((JSON.parse(json.stdout) as unknown[]).length, 3)
    assert.match(json.stderr, /Deferred to C100 causal parity: 2 item\(s\)/)

    const all = run(BACKLOG_CLI, ['next', '--file', 'b.jsonl', '--include-deferred'], dir)
    assert.equal(all.code, 0, all.stderr)
    assert.match(all.stdout, /^p1-invariants /m)
    assert.doesNotMatch(all.stdout, /Deferred to C100/)

    const triage = run(BACKLOG_CLI, ['triage-c100', '--file', 'b.jsonl'], dir)
    assert.equal(triage.code, 0, triage.stderr)
    assert.match(triage.stdout, /5 open item\(s\)/)
    assert.match(
      triage.stdout,
      /dispatch_now: 3 \(live_p0_never_deferred=2, not_delete_scheduled=1\)/,
    )
    assert.match(
      triage.stdout,
      /defer_to_causal_parity w1 \(w1-taint-exec-oob-cutover\): 1\n {2}p1-flow /,
    )
    assert.match(
      triage.stdout,
      /defer_to_causal_parity w2 \(w2-authz-wire-witnesses-cutover\): 0\n/,
    )
    assert.match(
      triage.stdout,
      /defer_to_causal_parity w3 \(w3-receipt-monolith-purge\): 1\n {2}p1-invariants /,
    )
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('c100-delete-triage --check: passes on the repo, lists deleted entries on a sparse root (real process)', () => {
  const ok = run(TRIAGE_CLI, ['--check'], ROOT)
  assert.equal(ok.code, 0, ok.stdout + ok.stderr)
  const dir = mkdtempSync(join(tmpdir(), 'c100-check-'))
  try {
    mkdirSync(join(dir, 'src/server/kernel/oracles'), { recursive: true })
    writeFileSync(join(dir, 'src/server/kernel/oracles/flow-canary.ts'), '')
    const r = run(TRIAGE_CLI, ['--check', '--root', dir], ROOT)
    assert.equal(r.code, 1)
    assert.ok(r.stdout.includes(`${C100_DELETE_SCHEDULE.length - 1} schedule entr`), r.stdout)
    assert.match(r.stdout, /w3 {2}src\/server\/kernel\/oracles\/family-\*\.ts/)
    assert.doesNotMatch(r.stdout, /flow-canary/)
    assert.equal(run(TRIAGE_CLI, ['--bogus'], ROOT).code, 2)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
