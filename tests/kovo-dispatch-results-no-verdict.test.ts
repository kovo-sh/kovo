/**
 * QA 12c462955 (n6): a merge that named no verdict is `merge-unsettled`, never `merge-failed`, at EVERY dispatcher
 * merge site. The no-verdict check lives in the one detail helper (kovo-dispatch-results.mjs mergeFailureDetail),
 * which the DAG re-merge, the repair re-merge (kovo-dispatch.mjs train enqueue / runAutoRepair) and promote-main
 * all call; the merge child's own exit (75, a kill, a spawn failure) goes through merge-infra-verdict gateVerdict.
 * Real process: the real runMergeStream / runMergeStreamOffLoop spawn a `scripts/merge-stream.sh` stub in a temp root.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'

const lib = (f: string) => import(new URL(`../scripts/lib/${f}`, import.meta.url).href)
const results: unknown = await lib('kovo-dispatch-results.mjs')
const dag: unknown = await lib('kovo-dispatch-dag.mjs')

type MergeRow = { exit: number; status: string; line?: string }
const { mergeFailureDetail, runMergeStream } = results as {
  mergeFailureDetail: (m: Record<string, unknown>) => string
  runMergeStream: (b: string, o: { repoRoot: string; env: NodeJS.ProcessEnv }) => MergeRow
}
const { runMergeStreamOffLoop, waitRedMainThenRemerge } = dag as {
  runMergeStreamOffLoop: (
    b: string,
    o: {
      repoRoot: string
      env: NodeJS.ProcessEnv
      say: (s: string) => void
      abort: { children: Set<unknown> }
    },
  ) => Promise<MergeRow>
  waitRedMainThenRemerge: (
    row: Record<string, unknown>,
    deps: Record<string, unknown>,
  ) => Promise<{ detail: string | null; exit: number }>
}

/** Temp root whose `scripts/merge-stream.sh` is `body` (the wire boundary the dispatcher spawns). */
function stubRoot(t: TestContext, body: string): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-nv-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  mkdirSync(join(root, 'scripts'))
  writeFileSync(join(root, 'scripts', 'merge-stream.sh'), `#!/usr/bin/env bash\n${body}\n`)
  return root
}
const env = { ...process.env, KOVO_TMPDIR: tmpdir() }

describe('mergeFailureDetail: the one no-verdict helper', () => {
  test('no-verdict records and infra child exits are merge-unsettled; a named verdict is merge-failed', () => {
    const cases: Array<[Record<string, unknown>, string]> = [
      [{ exit: 75, status: 'GATE_UNAVAILABLE' }, 'merge-unsettled'],
      [{ exit: 1, status: 'LOCK_TIMEOUT' }, 'merge-unsettled'],
      [{ exit: 1, status: 'BASE_MOVED' }, 'merge-unsettled'],
      [{ exit: 137, status: 'UNRESOLVED' }, 'merge-unsettled'], // OOM-killed before emit_result
      [{ exit: 75, status: 'UNRESOLVED' }, 'merge-unsettled'],
      [{ exit: 124, status: 'GATE_FAILED' }, 'merge-unsettled'], // timeout kill: the label is not a verdict
      [{ status: 'GATE_FAILED' }, 'merge-failed'], // a record with no exit field: its status decides
      [{ exit: 1, status: 'GATE_FAILED' }, 'merge-failed'],
      [{ exit: 1, status: 'KERNEL_REVIEW_FAILED' }, 'merge-failed'],
      [{ exit: 1, status: 'CONFLICT' }, 'merge-failed'],
      [{ exit: 1, status: 'STILL_QUEUED' }, 'still-queued'],
    ]
    for (const [m, want] of cases) assert.equal(mergeFailureDetail(m), want, JSON.stringify(m))
  })
})

describe('real merge-stream child exits (promote-main / repair re-merge / DAG re-merge)', () => {
  test('runMergeStream (promote-main): an OOM-killed merge-stream is exit 137 -> merge-unsettled', t => {
    const m = runMergeStream('agents/x', { repoRoot: stubRoot(t, 'kill -9 $$'), env })
    assert.equal(m.exit, 137)
    assert.equal(mergeFailureDetail(m), 'merge-unsettled')
  })

  test('runMergeStream: GATE_UNAVAILABLE exit 75 is merge-unsettled; GATE_FAILED exit 1 stays merge-failed', t => {
    const unavailable = runMergeStream('agents/x', {
      repoRoot: stubRoot(
        t,
        `echo 'merge-stream: GATE_UNAVAILABLE — merged-tree gate named no verdict' >&2; exit 75`,
      ),
      env,
    })
    assert.equal(unavailable.status, 'GATE_UNAVAILABLE')
    assert.equal(mergeFailureDetail(unavailable), 'merge-unsettled')
    const failed = runMergeStream('agents/x', {
      repoRoot: stubRoot(
        t,
        `echo 'merge-stream: GATE_FAILED — merged-tree gate exited 1' >&2; exit 1`,
      ),
      env,
    })
    assert.equal(mergeFailureDetail(failed), 'merge-failed')
  })

  test('runMergeStreamOffLoop (DAG lander): a killed merge-stream is merge-unsettled', async t => {
    const m = await runMergeStreamOffLoop('agents/x', {
      repoRoot: stubRoot(t, 'kill -9 $$'),
      env,
      say: () => {},
      abort: { children: new Set() },
    })
    assert.equal(m.exit, 137)
    assert.equal(mergeFailureDetail(m), 'merge-unsettled')
  })

  test('red-main re-merge: a killed re-merge ends merge-unsettled, never merge-failed', async t => {
    const root = stubRoot(t, 'kill -9 $$')
    const row = { stream: 's', branch: 'agents/x', exit: 1, detail: 'blocked-red-main' }
    const out = await waitRedMainThenRemerge(row, {
      lockFile: join(root, 'no-such.lock'),
      waitSec: 0,
      remerge: (b: string) => runMergeStream(b, { repoRoot: root, env }),
      exists: () => false,
      sleep: async () => {},
    })
    assert.equal(out.exit, 137)
    assert.equal(out.detail, 'merge-unsettled')
  })
})
