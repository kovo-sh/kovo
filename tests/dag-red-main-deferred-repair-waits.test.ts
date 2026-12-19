/**
 * --dag: an auto-repair deferred on a red main keeps its dependents waiting.
 *
 * Failure class: `runAutoRepair` broke out of its loop on AUTO_REPAIR_DEFERRED_RED_MAIN and returned the row still
 * `merge-failed`, so the DAG node resolved `failed` and every dependent was DAG_SKIP-ed even though nothing was
 * wrong with the branch. A deferral is now its own row detail (`repair-deferred-red-main`) that runNode routes
 * through the bounded red-main wait + re-merge, exactly like `blocked-red-main`.
 * Hermetic: stubbed plan / merge / lock probes, zero LLM / network (<5s).
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

type Rec = Record<string, any>
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = async (rel: string) => (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as Rec
const dag = await load('scripts/lib/kovo-dispatch-dag.mjs')
const results = await load('scripts/lib/kovo-dispatch-results.mjs')
const cli = await load('scripts/kovo-dispatch.mjs')

const DEFERRED = 'repair-deferred-red-main'
const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-dag-deferred-repair-'))
  roots.push(d)
  return d
}

const bounced = (stream: string) => ({
  stream,
  branch: `agents/${stream}`,
  model: 'claude-opus-5-5',
  mode: 'implement',
  exit: 1,
  detail: results.MERGE_FAILED,
  merge: {
    exit: 1,
    line: 'pre-enqueue: FAIL reason=tsc',
    summary: 'error TS2322',
    preEnqueueReason: 'tsc',
  },
})

async function deferredRow(stream: string) {
  const fail = async () => {
    throw new Error('no repair step may start on a red main')
  }
  return dag.runAutoRepair(bounced(stream), {
    attempts: 2,
    mainRedLocked: () => true,
    kernelScope: { touchesKernel: false },
    rebase: fail,
    remerge: fail,
    redispatch: fail,
    reformat: fail,
  })
}

/** Two-node DAG `up -> down`; `up`'s executePlan returns the deferred repair row. `recheck`: the post-green check. */
async function runChain(
  lockClears: boolean,
  recheck: (row: Rec) => Promise<Rec> = async () => ({ kind: 'pass' }),
) {
  const nodes = dag.parseDagManifest(
    [
      { stream: 'up', promptFile: 'up.md' },
      { stream: 'down', promptFile: 'down.md', dependsOn: ['up'] },
    ],
    { baseDir: tmp(), normalizeJob: cli.normalizeJob },
  )
  const up = await deferredRow('up')
  const err = { text: '' }
  let lock = true
  const executed: string[] = []
  const remerged: string[] = []
  const rechecked: string[] = []
  let clock = 0
  const code = await dag.runDagDispatch(
    { dag: nodes, jobs: nodes.map((n: Rec) => n.job), autoMerge: true, redLockWaitSec: 5 },
    {
      planFor: (o: Rec) => ({
        repoRoot: tmp(),
        baseSha: 'b',
        jobs: [{ branch: `agents/${o.jobs[0].stream}` }],
      }),
      executePlan: async (_p: Rec, o: Rec) => {
        const stream = o.jobs[0].stream
        executed.push(stream)
        if (stream === 'up') return { exitCode: 1, rows: [up] }
        return {
          exitCode: 0,
          rows: [{ stream, branch: `agents/${stream}`, exit: 0, detail: null }],
        }
      },
      remerge: async (branch: string) => (remerged.push(branch), { exit: 0, line: 'MERGED' }),
      recheckDeferred: async (row: Rec) => (rechecked.push(row.branch), recheck(row)),
      redLockFile: join(tmp(), 'main-red.lock'),
      exists: () => lock,
      now: () => clock,
      sleep: async () => {
        clock += 1000
        if (lockClears) lock = false
      },
      redLockPollMs: 1,
      leaseTouchedFiles: () => [],
      poolOk: () => true,
      env: {},
      stdout: { write: () => true },
      stderr: { write: (c: string) => ((err.text += c), true) },
      signalTarget: {},
    },
  )
  return { code, err: err.text, executed, remerged, rechecked }
}

describe('runAutoRepair: a red-main deferral is a distinct outcome', () => {
  it('returns repair-deferred-red-main, never merge-failed, with no attempt spent', async () => {
    const out = await deferredRow('s')
    assert.equal(out.detail, DEFERRED)
    assert.notEqual(out.detail, results.MERGE_FAILED)
    assert.equal(out.exit, 1, 'a deferral never reports success')
    assert.equal(out.repaired, 0)
    assert.deepEqual(
      out.merge,
      bounced('s').merge,
      'the bounce evidence is kept for the post-green re-merge',
    )
  })
})

describe('--dag: dependents of a deferred repair wait for green', () => {
  it('the deferred node waits out main-red.lock, re-merges, and its dependent then runs', async () => {
    const r = await runChain(true)
    assert.match(r.err, /DAG_WAIT_RED_MAIN job=up/)
    assert.doesNotMatch(r.err, /DAG_SKIP id=down/)
    assert.deepEqual(
      r.rechecked,
      ['agents/up'],
      'the pre-enqueue check re-runs on the green main first',
    )
    assert.deepEqual(r.remerged, ['agents/up'])
    assert.deepEqual(r.executed, ['up', 'down'])
    assert.equal(r.code, 0)
  })

  it('a deferred branch still failing its pre-enqueue check on the green main is never enqueued', async () => {
    const failure = {
      ok: false,
      reason: 'tsc',
      detail: 'error TS2322',
      failedFiles: ['scripts/x.ts'],
      firstError: 'error TS2322',
      elapsedMs: 1,
      selected: 0,
      deferredBuild: 0,
      selection: 'graph',
    }
    for (const verdict of [
      { kind: 'fail', failure },
      { kind: 'unsettled', why: 'child crashed' },
    ]) {
      const r = await runChain(true, async () => verdict)
      assert.deepEqual(r.rechecked, ['agents/up'])
      assert.deepEqual(
        r.remerged,
        [],
        `${verdict.kind}: a known-red branch never enters the merge train`,
      )
      assert.match(r.err, /DAG_SKIP id=down reason=upstream-failed upstream=up/)
      assert.notEqual(r.code, 0)
    }
  })

  it('a red main that never clears fails the node only after the bounded wait', async () => {
    const r = await runChain(false)
    assert.match(r.err, /DAG_WAIT_RED_MAIN_TIMEOUT job=up/)
    assert.deepEqual(r.remerged, [], 'never re-merges onto a red main')
    assert.deepEqual(r.rechecked, [], 'no check runs while the lock is held')
    assert.match(r.err, /DAG_SKIP id=down reason=upstream-failed upstream=up/)
    assert.notEqual(r.code, 0)
  })
})
