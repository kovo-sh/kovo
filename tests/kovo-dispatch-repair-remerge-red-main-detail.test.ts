/**
 * kovo-dispatch --auto-repair: the repair re-merge classifies its bounce through the shared
 * `mergeFailureDetail` (kovo-dispatch-results.mjs), exactly like the first-attempt merge. A red main
 * (`blocked-red-main`) or a still-queued merge-train ticket (`still-queued`) during the repair re-merge is
 * never blamed on the branch as `merge-failed`, so `--dag` runNode reaches `waitRedMainThenRemerge`.
 * Hermetic: scripted merge-stream spawn + temp dirs, zero LLM / network (<5s).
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

const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-repair-red-main-'))
  roots.push(d)
  return d
}

const BASE_MOVED = 'merge-stream: BASE_MOVED agents/s — main advanced during the gate'
const RED_MAIN = 'merge-stream: BLOCKED_RED_MAIN agents/s — main-red.lock present'
const STILL_QUEUED = 'merge-stream: STILL_QUEUED agents/s ticket=queued'

/** Run the real repairMergeFailedRow on a base-moved bounce whose repair re-merge prints `remergeLine`. */
async function repairWith(remergeLine: string) {
  const dir = tmp()
  const say: string[] = []
  let dispatched = 0
  const plan = {
    repoRoot: dir,
    baseSha: 'a'.repeat(40),
    mergeLock: join(dir, 'kovo-dispatch-merge.lock'),
    timeoutSec: null,
    pool: 'local',
    jobs: [{ stream: 's', local: { worktree: join(dir, 'wt') } }],
  }
  const row = {
    stream: 's',
    branch: 'agents/s',
    model: 'claude-opus-5-5',
    mode: 'implement',
    exit: 1,
    detail: 'merge-failed',
    merge: { exit: 1, line: BASE_MOVED, summary: BASE_MOVED },
  }
  const out = await dag.repairMergeFailedRow(row, {
    plan,
    attempts: 2,
    env: { KOVO_TMPDIR: join(dir, 'kt'), KOVO_GATE_STATE_DIR: join(dir, 'gate') },
    say: (l: string) => say.push(l),
    git: () => ({ code: 0, stdout: 'f'.repeat(40) }),
    rebaseStream: () => ({ ok: true, conflict: false, note: 'rebased onto main' }),
    landingGate: { touchedFiles: () => [] },
    mergeDeps: {
      exists: () => true,
      spawn: () => ({ status: 1, stdout: `${remergeLine}\n`, stderr: '' }),
    },
    dispatchRepair: async () => {
      dispatched += 1
      return { rows: [{ stream: 's', exit: 1, detail: 'merge-failed', merge: null }] }
    },
  })
  return { row, out, say, dispatched }
}

describe('repair re-merge detail goes through mergeFailureDetail', () => {
  it('a red main during the repair re-merge -> blocked-red-main, no repair worker', async () => {
    const { out, dispatched } = await repairWith(RED_MAIN)
    assert.equal(out.exit, 1)
    assert.equal(out.detail, results.BLOCKED_RED_MAIN)
    assert.equal(out.detail, results.mergeFailureDetail(out.merge))
    assert.equal(dispatched, 0, 'a red main is never blamed on the branch')
  })

  it('a still-queued ticket during the repair re-merge -> still-queued, no repair worker', async () => {
    const { out, dispatched } = await repairWith(STILL_QUEUED)
    assert.equal(out.detail, results.STILL_QUEUED)
    assert.equal(dispatched, 0, 'a branch the queue still owns is never re-dispatched')
  })

  it('a genuine re-merge bounce keeps merge-failed', async () => {
    const { out } = await repairWith('merge-stream: GATE_FAILED agents/s — gate exited 1')
    assert.equal(out.detail, results.MERGE_FAILED)
  })

  it('--dag runNode waits out the red main the repair re-merge hit, then re-merges', async () => {
    const { row, out } = await repairWith(RED_MAIN)
    const repaired = { ...row, ...out }
    const nodes = dag.parseDagManifest([{ stream: 's', promptFile: 's.md' }], {
      baseDir: tmp(),
      normalizeJob: cli.normalizeJob,
    })
    const err = { text: '' }
    let lock = true
    const remerged: string[] = []
    const code = await dag.runDagDispatch(
      { dag: nodes, jobs: nodes.map((n: Rec) => n.job), autoMerge: true, redLockWaitSec: 5 },
      {
        planFor: () => ({ repoRoot: tmp(), baseSha: 'b', jobs: [{ branch: 'agents/s' }] }),
        executePlan: async () => ({ exitCode: 1, rows: [repaired] }),
        remerge: async (branch: string) => (remerged.push(branch), { exit: 0, line: 'MERGED' }),
        redLockFile: join(tmp(), 'main-red.lock'),
        exists: () => lock,
        sleep: async () => {
          lock = false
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
    assert.match(err.text, /DAG_WAIT_RED_MAIN job=s/)
    assert.deepEqual(remerged, ['agents/s'])
    assert.equal(code, 0)
  })
})
