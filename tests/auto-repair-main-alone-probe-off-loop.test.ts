/**
 * Proof (P1 candidate 3): the auto-repair red-main hold (`repairMergeFailedRow` -> `mainRedOnItsOwn`) must run the
 * whole-tree main-alone probe OFF the dispatcher event loop, like the DAG wait (`probeMainAloneOffLoop`). Production
 * (`kovo-dispatch.mjs` repairRow) injects no `probeMainRed`, so the default probe runs. A git stub that holds the
 * `refs/heads/main` resolve for 600ms stands in for the minutes-long scratch-worktree typecheck; a 10ms heartbeat
 * (stand-in for pool-lease heartbeats / SIGTERM handling) must keep ticking. Hermetic: temp dirs, no lock, <2s.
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

const PROBE_HOLD_MS = 600
const holdSync = (ms: number) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms)

test('auto-repair main-alone probe keeps the dispatcher event loop responsive (heartbeats tick during the probe)', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-main-alone-offloop-'))
  roots.push(dir)
  const gateDir = join(dir, 'gate')
  mkdirSync(gateDir) // no main-red.lock: the whole-tree bounce goes to the main-alone probe
  const said: string[] = []
  const calls: string[] = []
  const row = {
    stream: 's',
    branch: 'agents/s',
    model: 'claude-opus-5-5',
    mode: 'implement',
    exit: 1,
    detail: results.MERGE_FAILED,
    merge: {
      exit: 1,
      line: 'pre-enqueue: FAIL reason=tsc elapsed_ms=10',
      summary: 'error TS2322: Type string is not assignable to type number',
      preEnqueueReason: 'tsc',
    },
  }
  // The main-alone probe's main resolve stands in for the long whole-tree check; main stays unresolved (fail closed).
  const git = (_cwd: string, args: string[]) => {
    if (args.some(a => a === 'refs/heads/main^{commit}')) {
      holdSync(PROBE_HOLD_MS)
      return { code: 1, stdout: '' }
    }
    return { code: 0, stdout: '' }
  }
  let last = Date.now()
  let maxGap = 0
  const beat = setInterval(() => {
    const now = Date.now()
    maxGap = Math.max(maxGap, now - last)
    last = now
  }, 10)
  let out: Rec
  try {
    await new Promise(r => setTimeout(r, 30)) // heartbeat armed before the repair starts
    last = Date.now()
    out = await dag.repairMergeFailedRow(row, {
      plan: {
        repoRoot: dir,
        baseSha: 'a'.repeat(40),
        mergeLock: join(dir, 'lock'),
        timeoutSec: null,
        pool: 'local',
        jobs: [{ stream: 's', local: { worktree: join(dir, 'wt') } }],
      },
      attempts: 1,
      env: { ...process.env, KOVO_TMPDIR: join(dir, 'kt'), KOVO_GATE_STATE_DIR: gateDir },
      say: (l: string) => said.push(l),
      git,
      rebaseStream: () => (calls.push('rebase'), { ok: true, conflict: false, note: 'rebased' }),
      landingGate: { touchedFiles: () => [] },
      mergeDeps: {},
      dispatchRepair: async () => (calls.push('dispatch'), { rows: [] }),
      // no probeMainRed: the production default probe, exactly as kovo-dispatch.mjs repairRow wires it
    })
    await new Promise(r => setTimeout(r, 30)) // one more timer turn so the heartbeat observes any stall
  } finally {
    clearInterval(beat)
  }
  // Clean-twin invariant (holds on HEAD too): an unresolved main is an unknown = red base -> deferred, no repair.
  assert.deepEqual(calls, [], said.join('\n'))
  assert.equal(out.detail, 'repair-deferred-red-main', said.join('\n'))
  // The candidate defect: the default probe runs synchronously, freezing timers for the whole probe.
  assert.ok(
    maxGap < PROBE_HOLD_MS / 2,
    `event loop frozen for ${maxGap}ms during the main-alone probe (heartbeats / SIGTERM stalled)`,
  )
})
