/**
 * kovo-dispatch --auto-repair never starts a branch repair while main itself is red, even before anyone wrote
 * main-red.lock: a whole-tree pre-enqueue bounce (tsc / static ratchets / unwired) first probes main ALONE; when
 * main fails on its own the row is returned repair-deferred-red-main (AUTO_REPAIR_MAIN_RED_PROBE +
 * AUTO_REPAIR_DEFERRED_RED_MAIN) and no rebase / LLM repair worker starts. A branch-scoped bounce (conflict) never
 * probes. Hermetic: temp gate state dir with no lock, stubbed rebase / dispatch / probe, zero LLM / network (<1s).
 */
import { after, test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

type Rec = Record<string, any>
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = async (rel: string) => (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as Rec
const dag = await load('scripts/lib/kovo-dispatch-dag.mjs')
const results = await load('scripts/lib/kovo-dispatch-results.mjs')

const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))

const bounce = (preEnqueueReason: string) => ({
  stream: 's',
  branch: 'agents/s',
  model: 'claude-opus-5-5',
  mode: 'implement',
  exit: 1,
  detail: results.MERGE_FAILED,
  merge: {
    exit: 1,
    line: `pre-enqueue: FAIL reason=${preEnqueueReason} elapsed_ms=10`,
    summary: 'error TS2322: Type string is not assignable to type number',
    preEnqueueReason,
  },
})

async function repair(row: Rec, mainRed: boolean | 'default-probe') {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-main-alone-'))
  roots.push(dir)
  const gateDir = join(dir, 'gate')
  mkdirSync(gateDir) // no main-red.lock: CI / the next batch has not stamped it yet
  const said: string[] = []
  const calls: string[] = []
  const out = await dag.repairMergeFailedRow(row, {
    plan: {
      repoRoot: dir,
      baseSha: 'a'.repeat(40),
      mergeLock: join(dir, 'lock'),
      timeoutSec: null,
      pool: 'local',
      jobs: [{ stream: 's', local: { worktree: join(dir, 'wt') } }],
    },
    attempts: 2,
    env: { KOVO_TMPDIR: join(dir, 'kt'), KOVO_GATE_STATE_DIR: gateDir },
    say: (l: string) => said.push(l),
    // `default-probe`: the real probe, whose main never resolves here (unknown base state = red).
    git: () => (mainRed === 'default-probe' ? { code: 1, stdout: '' } : { code: 0, stdout: '' }),
    rebaseStream: () => (calls.push('rebase'), { ok: true, conflict: false, note: 'rebased' }),
    ...(mainRed === 'default-probe'
      ? {}
      : {
          mainHealth: async () => (
            calls.push('probe'),
            mainRed
              ? {
                  kind: 'red',
                  main: 'f'.repeat(40),
                  why: 'tsc: error TS2304 on main',
                  failedTests: [],
                }
              : { kind: 'green', main: 'f'.repeat(40) }
          ),
        }),
    landingGate: { touchedFiles: () => [] },
    mergeDeps: {},
    dispatchRepair: async () => (
      calls.push('dispatch'),
      { rows: [{ stream: 's', exit: 0, detail: null, merge: { exit: 0, line: 'ok' } }] }
    ),
  })
  return { out, said, calls }
}

test('main failing the tsc pre-enqueue check on its own: no repair, the row is deferred (never merge-failed)', async () => {
  const r = await repair(bounce('tsc'), true)
  assert.deepEqual(r.calls, ['probe'], 'no rebase and no repair worker while main is red')
  assert.equal(r.out.repaired, 0)
  assert.equal(r.out.detail, 'repair-deferred-red-main')
  assert.ok(
    r.said.some(l => /AUTO_REPAIR_MAIN_RED_PROBE job=s reason=tsc main=ffffffff/.test(l)),
    r.said.join('\n'),
  )
  assert.ok(
    r.said.some(l => l.includes('AUTO_REPAIR_DEFERRED_RED_MAIN job=s attempt=1')),
    r.said.join('\n'),
  )
})

test('main green on its own: the same bounce belongs to the branch and repairs', async () => {
  const r = await repair(bounce('static'), false)
  assert.deepEqual(r.calls, ['probe', 'rebase', 'dispatch'])
  assert.equal(r.out.exit, 0)
})

test('a branch-scoped bounce (merge conflict) never probes main', async () => {
  const r = await repair(bounce('conflict'), true)
  assert.ok(!r.calls.includes('probe'), r.calls.join(','))
})

test('the real probe fails closed: an unresolvable main is an unknown (red) base, never a repair', async () => {
  const r = await repair(bounce('unwired'), 'default-probe')
  assert.deepEqual(r.calls, [], r.said.join('\n'))
  assert.ok(
    r.said.some(l =>
      /AUTO_REPAIR_MAIN_RED_PROBE job=s reason=unwired main=- \(.*main unresolved\)/.test(l),
    ),
    r.said.join('\n'),
  )
})
