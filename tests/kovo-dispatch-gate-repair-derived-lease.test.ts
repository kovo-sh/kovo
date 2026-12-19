/**
 * An unleased branch (a hand-enqueued ticket) whose merge bounce the gate classifier calls `auto_repair` gets its
 * bounded round under a lease derived from its own branch diff (`REPAIR_LEASE_DERIVED`), instead of escalating
 * `unleased_branch`. A branch touching a kernel-fenced path still escalates. Real `runAutoRepair` ->
 * `unclassifiedBounceRepair` -> `renderBoundedRepairBrief` chain; the redispatch argv is captured.
 */
import { describe, it, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { unclassifiedBounceRepair } from '../scripts/lib/kovo-dispatch-gate-repair.mts'

type RunAutoRepair = (row: object, deps: Record<string, unknown>) => Promise<Record<string, any>>
const { runAutoRepair } = (await import(
  new URL('../scripts/lib/kovo-dispatch-dag.mjs', import.meta.url).href
)) as { runAutoRepair: RunAutoRepair }

const FAILING = 'tests/widget-shape.test.ts'
const GATE_LOG = [
  'GATE_FILE_MS tests/a.test.ts=12',
  'Fast-test summary (x): 9/10 files passed, 1 failed',
  `  FAIL ${FAILING} (1 unlisted / 0 listed)`,
  '    - [unlisted] shape keeps ids',
].join('\n')

function bouncedRow(t: TestContext) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-derived-repair-lease-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const logPath = join(dir, 'gate.log')
  writeFileSync(logPath, GATE_LOG)
  return {
    stream: 'hand-fix',
    mode: 'implement',
    model: 'opus',
    branch: 'agents/hand-fix',
    exit: 1,
    detail: 'merge-failed',
    merge: {
      exit: 1,
      status: 'GATE_FAILED',
      line: 'merge-train: GATE_FAILED agents/hand-fix',
      logPath,
    },
  }
}

async function repair(t: TestContext, files: readonly string[]) {
  const said: string[] = []
  const argv: unknown[][] = []
  await runAutoRepair(bouncedRow(t), {
    attempts: 1,
    rebase: async () => ({ ok: true, conflict: false, note: 'rebased onto main' }),
    remerge: async () => assert.fail('a bounded round redispatches, never re-merges'),
    redispatch: async (...args: unknown[]) => {
      argv.push(args)
      return { exit: 0, detail: 'merged' }
    },
    reformat: async () => null,
    kernelScope: { touchesKernel: false },
    branchFiles: () => ({ kind: 'known', files }),
    mainRedLocked: () => false,
    say: (l: string) => said.push(l),
  })
  return { said, argv }
}

describe('unleased bounded repair: lease derived from the branch diff', () => {
  it('a non-kernel unleased branch dispatches the bounded round under its derived lease', async t => {
    const files = ['src/widget/shape.ts', FAILING, 'scripts/kernel-manifest.json']
    const { said, argv } = await repair(t, files)
    assert.ok(
      said.includes('merge-train: REPAIR_LEASE_DERIVED branch=agents/hand-fix files=2'),
      said.join('\n'),
    )
    assert.ok(!said.some(l => l.includes('unleased_branch')), said.join('\n'))
    assert.equal(argv.length, 1, said.join('\n'))
    const [row, brief, attempt, tier] = argv[0] as [{ stream: string }, string, number, object]
    assert.equal(row.stream, 'hand-fix')
    assert.equal(attempt, 1)
    assert.deepEqual(tier, { model: 'opus', effort: null })
    assert.match(brief, /- `src\/widget\/shape\.ts`/)
    assert.match(brief, /- `tests\/widget-shape\.test\.ts`/)
    assert.doesNotMatch(
      brief,
      /kernel-manifest\.json/,
      'train-regenerated artifacts are never leased',
    )
  })

  it('an unleased branch touching src/server/kernel/** still escalates unleased_branch', async t => {
    const { said, argv } = await repair(t, ['src/server/kernel/x.ts', FAILING])
    assert.equal(argv.length, 0)
    assert.ok(!said.some(l => l.includes('REPAIR_LEASE_DERIVED')), said.join('\n'))
    assert.ok(
      said.some(l =>
        /AUTO_REPAIR_STOP job=hand-fix reason=unleased_branch .*src\/server\/kernel\/x\.ts/.test(l),
      ),
      said.join('\n'),
    )
  })

  it('an unreadable branch diff escalates (fail closed), a declared lease is never re-derived', t => {
    const { merge } = bouncedRow(t)
    const base = {
      stream: 'hand-fix',
      branch: 'agents/hand-fix',
      merge,
      isRedLock: false,
      touchesKernel: false,
      priorRepairRounds: 0,
      say: () => assert.fail('no derivation is logged'),
    }
    const unknown = unclassifiedBounceRepair({
      ...base,
      lease: null,
      branchFiles: () => ({ kind: 'unknown' }),
      say: () => {},
    })
    assert.equal(unknown.kind, 'escalate')
    assert.equal(unknown.kind === 'escalate' && unknown.reason, 'unleased_branch')
    const leased = unclassifiedBounceRepair({
      ...base,
      lease: ['src/a.ts'],
      branchFiles: () => assert.fail('a declared lease never reads the branch diff'),
    })
    assert.equal(leased.kind, 'bounded_repair')
  })
})
