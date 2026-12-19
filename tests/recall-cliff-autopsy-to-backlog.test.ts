/**
 * Real-process E2Es for `scripts/recall-cliff-autopsy-to-backlog.mts` (SPEED-PROCESS-NEXT: d). The real producer
 * (`scripts/recall-cliff-detector.mts`) writes the blind funnel snapshot and its `--enqueue-cliffs` coord-backlog rows
 * into a hermetic `KOVO_STATE_DIR`; the autopsy then upserts p0 briefs that the real `scripts/check-worker-brief.mjs`
 * CLI accepts, capped per cycle, idempotent across cycles, refusing kernel / human-gated leases and unblind modes.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { writeRecallCorpusManifest } from './helpers/recall-corpus-manifest.ts'

const REPO = fileURLToPath(new URL('..', import.meta.url))
const AUTOPSY = join(REPO, 'scripts', 'recall-cliff-autopsy-to-backlog.mts')
const DETECTOR = join(REPO, 'scripts', 'recall-cliff-detector.mts')
const BRIEF_LINT = join(REPO, 'scripts', 'check-worker-brief.mjs')
const BACKLOG_CLI = join(REPO, 'scripts', 'coord-backlog.mts')
const LEAKS = ['secret-dev', 'sealed-app-zeta', 'bench-run-', '/api/v1/orders']
const MODES = {
  rejected: 'right_oracle_rejected:missing_valid_control',
  unreachable: 'unreachable',
  neverRequested: 'never_requested',
}

function target(
  name: string,
  s: { ub: number; http2xx: number; rejects?: [string, number][]; sealed?: boolean },
) {
  return {
    target: name,
    pairRole: 'target',
    confirmed: 0,
    ubCeiling: s.ub,
    groundTruthCeiling: null,
    harvested2xxOps: s.http2xx,
    http2xx: s.http2xx,
    firstProve: null,
    stageRows: { verificationLeads: 0, kernelInputSnapshots: s.sealed ? 2 : 0 },
    top3Rejections: (s.rejects ?? []).map(([reasonCode, count]) => ({ reasonCode, count })),
    ...(s.sealed ? { heldOut: true, firewalled: true } : {}),
  }
}

/** Ranked cliffs: right_oracle_rejected:missing_valid_control 10, unreachable 6, never_requested 4 (+ a sealed cell). */
const DEATH_MAP = {
  schema: 'kovo.recall-death-map/v1',
  truncated: false,
  targets: [
    target('secret-dev-alpha', { ub: 10, http2xx: 50, rejects: [['missing_valid_control', 40]] }),
    target('secret-dev-beta', { ub: 6, http2xx: 0 }),
    target('secret-dev-gamma', { ub: 4, http2xx: 9 }),
    target('sealed-app-zeta', {
      ub: 7,
      http2xx: 9,
      rejects: [['sealed-app-zeta_leak', 3]],
      sealed: true,
    }),
  ],
}

type Row = {
  id: string
  priority: string
  ref?: string
  files: string[]
  briefPath?: string
  source: string
}
interface Report {
  snapshot: string
  queued: number
  outcomes: {
    kind: 'queued' | 'skipped'
    reason?: string
    mode: string | null
    signature: string | null
    itemId?: string
    action?: string
    briefPath?: string
    detail: string | null
  }[]
}

function sandbox(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'cliff-autopsy-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const state = join(dir, 'state')
  const env = { ...process.env, HOME: dir, KOVO_STATE_DIR: state }
  const manifest = writeRecallCorpusManifest(dir, {
    'secret-dev-alpha': 'train',
    'secret-dev-beta': 'train',
    'secret-dev-gamma': 'train',
  })
  const dm = join(dir, 'dm.json')
  writeFileSync(dm, JSON.stringify(DEATH_MAP))
  const node = (script: string, args: string[]) =>
    spawnSync(process.execPath, [script, ...args], { encoding: 'utf8', env, cwd: REPO })
  const detect = (...extra: string[]) => {
    const r = node(DETECTOR, ['--death-map', dm, '--corpus-manifest', manifest, ...extra])
    assert.equal(r.status, 0, r.stderr)
  }
  const autopsy = (...args: string[]) => {
    const r = node(AUTOPSY, [...args, '--json'])
    assertBlind(r.stdout + r.stderr)
    return {
      status: r.status,
      stderr: r.stderr,
      report: r.status === 2 ? null : (JSON.parse(r.stdout) as Report),
    }
  }
  const backlog = join(state, 'coord-backlog.jsonl')
  const rows = (): Row[] =>
    readFileSync(backlog, 'utf8')
      .trim()
      .split('\n')
      .map(l => JSON.parse(l) as Row)
  return {
    dir,
    state,
    node,
    detect,
    autopsy,
    backlog,
    rows,
    briefDir: join(dir, '.cache', 'kovo', 'auto-cliff-briefs'),
    stateFile: join(state, 'cliff-to-pr-state.json'),
    snapshot: join(state, 'recall-funnel-latest.json'),
  }
}

const assertBlind = (text: string) => {
  for (const leak of LEAKS) assert.ok(!text.includes(leak), `output leaked ${leak}`)
}
const mode600 = (p: string) => statSync(p).mode & 0o777
const outcomeBy = (r: Report, mode: string) => r.outcomes.find(o => o.mode === mode)

describe('recall-cliff-autopsy-to-backlog.mts real process', { concurrency: true }, () => {
  test('non-kernel cliffs become lint-clean p0 briefs, <= cap per cycle, idempotent across cycles', (t: TestContext) => {
    const s = sandbox(t)
    s.detect('--run-id', 'bench-run-1', '--enqueue-cliffs')
    const filed = s.rows()
    assert.equal(filed.length, 3)

    const preview = s.autopsy('--dry-run')
    assert.equal(preview.status, 0, preview.stderr)
    assert.equal(preview.report?.queued, 2)
    assert.ok(!existsSync(s.briefDir) && !existsSync(s.stateFile), 'dry-run writes nothing')
    assert.deepEqual(s.rows(), filed, 'dry-run leaves the backlog untouched')

    const first = s.autopsy()
    assert.equal(first.status, 0, first.stderr)
    const r1 = first.report!
    assert.equal(r1.snapshot, 'ok')
    assert.deepEqual(
      r1.outcomes.map(o => [o.kind, o.mode, o.reason ?? null]),
      [
        ['queued', MODES.rejected, null],
        ['queued', MODES.unreachable, null],
        ['skipped', MODES.neverRequested, 'cycle_cap'],
      ],
    )
    const after1 = s.rows()
    assert.equal(after1.length, 3, 'the detector rows converge; nothing is duplicated')
    for (const o of r1.outcomes.filter(x => x.kind === 'queued')) {
      const row = after1.find(r => r.id === o.itemId)
      assert.ok(row, `row ${o.itemId}`)
      assert.equal(row.priority, 'p0')
      assert.equal(row.briefPath, o.briefPath)
      assert.ok(['escalated', 'deduped'].includes(o.action ?? ''))
      const brief = o.briefPath ?? ''
      assert.equal(mode600(brief), 0o600)
      const text = readFileSync(brief, 'utf8')
      assertBlind(text)
      for (const f of row.files) assert.ok(text.includes(`- \`${f}\``), `brief leases ${f}`)
      const lint = s.node(BRIEF_LINT, [brief])
      assert.equal(lint.status, 0, `check-worker-brief rejected ${brief}: ${lint.stderr}`)
    }
    assert.equal(mode600(s.stateFile), 0o600)
    assertBlind(readFileSync(s.stateFile, 'utf8') + readFileSync(s.backlog, 'utf8'))

    const second = s.autopsy().report!
    assert.deepEqual(
      second.outcomes.map(o => [o.kind, o.mode, o.reason ?? null]),
      [
        ['skipped', MODES.rejected, 'duplicate_signature'],
        ['skipped', MODES.unreachable, 'duplicate_signature'],
        ['queued', MODES.neverRequested, null],
      ],
    )
    const nr = s.rows().find(r => r.ref === `recall-cliff:${MODES.neverRequested}`)
    assert.equal(
      filed.find(r => r.id === nr?.id)?.priority,
      'p1',
      'below the council share the detector files p1',
    )
    assert.equal(nr?.priority, 'p0', 'the autopsy escalates it to p0')
    s.detect('--run-id', 'bench-run-2', '--enqueue-cliffs')
    const settled = s.rows()
    const third = s.autopsy().report!
    assert.equal(third.queued, 0)
    assert.ok(third.outcomes.every(o => o.reason === 'duplicate_signature'))
    assert.deepEqual(s.rows(), settled, 'a settled cycle rewrites nothing')
    assert.equal(readdirSync(s.briefDir).length, 3)
  })

  test('kernel and human-gated leases are refused fail-closed (kernel_or_human_gate)', (t: TestContext) => {
    const s = sandbox(t)
    s.detect()
    const add = (mode: string, files: string) => {
      const r = s.node(BACKLOG_CLI, [
        'add',
        '--source',
        'recall-cliff-detector',
        '--track',
        'recall',
        '--priority',
        'p1',
        '--urgency',
        'pull',
        '--files',
        files,
        '--summary',
        `cliff ${mode}`,
        '--ref',
        `recall-cliff:${mode}`,
      ])
      assert.equal(r.status, 0, r.stderr)
    }
    add(MODES.rejected, 'src/server/kernel/oracle-core.ts')
    add(MODES.unreachable, 'src/server/proof-kernel/receipt.ts')
    add(
      MODES.neverRequested,
      'src/server/verify/coding-prove/prove-host.ts,src/server/oracle-invariants.ts,src/server/run-safety-budgets.ts',
    )
    const before = s.rows()
    const r = s.autopsy()
    assert.equal(r.status, 0, r.stderr)
    assert.equal(r.report?.queued, 0)
    assert.deepEqual(
      r.report?.outcomes.map(o => [o.mode, o.reason, o.detail]),
      [
        [MODES.rejected, 'kernel_or_human_gate', 'gated: src/server/kernel/oracle-core.ts'],
        [MODES.unreachable, 'kernel_or_human_gate', 'gated: src/server/proof-kernel/receipt.ts'],
        [
          MODES.neverRequested,
          'kernel_or_human_gate',
          'gated: src/server/oracle-invariants.ts,src/server/run-safety-budgets.ts',
        ],
      ],
    )
    assert.deepEqual(s.rows(), before, 'refused rows are neither escalated nor given a brief')
    assert.ok(!existsSync(s.briefDir) && !existsSync(s.stateFile))
  })

  test('unblind modes are refused unechoed; usage and a missing snapshot fail closed', (t: TestContext) => {
    const s = sandbox(t)
    assert.deepEqual(s.autopsy().report?.snapshot, 'absent')
    s.detect()
    const snap = JSON.parse(readFileSync(s.snapshot, 'utf8')) as { cliffs: { mode: string }[] }
    snap.cliffs[0]!.mode = 'right_oracle_rejected:guard_anchor_sealed-app-zeta'
    snap.cliffs[1]!.mode = 'unreachable:/api/v1/orders'
    const tampered = join(s.dir, 'tampered.json')
    writeFileSync(tampered, JSON.stringify(snap))
    const r = s.autopsy('--snapshot', tampered)
    assert.equal(r.status, 0, r.stderr)
    assert.deepEqual(
      r.report?.outcomes.map(o => [o.reason, o.mode, o.signature]),
      [
        ['unblind_mode', null, null],
        ['unblind_mode', null, null],
        ['no_detector_row', MODES.neverRequested, r.report?.outcomes[2]?.signature],
      ],
    )
    assert.ok(!existsSync(s.backlog))
    const bad = s.autopsy('--max-briefs-per-cycle', '0')
    assert.equal(bad.status, 2)
    assert.match(bad.stderr, /--max-briefs-per-cycle must be a positive integer/)
    writeFileSync(tampered, '{"schema":"nope"}')
    const broken = s.node(AUTOPSY, ['--snapshot', tampered])
    assert.equal(broken.status, 1)
    assert.match(broken.stderr, /snapshot unreadable/)
  })
})
