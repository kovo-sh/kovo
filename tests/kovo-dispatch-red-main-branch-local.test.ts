/**
 * main-red.lock defers only a bounce main can have caused; a deferred branch never enters the train still red.
 *
 * Failure class (6h15m lock, 2026-12-17): `deferAutoRepairOnRedMain` deferred EVERY auto-repair while the lock was
 * held, including branch-local static ratchets / trailer guards main cannot produce, and the DAG then re-merged the
 * still-failing branch into the red-locked train (96-152m queued, then GATE_FAILED on its own error).
 * Hermetic: temp lock files, stubbed probes / pre-enqueue runner, zero LLM / network (<5s).
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

type Rec = Record<string, any>
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const RED_MAIN = join(REPO_ROOT, 'scripts/lib/kovo-dispatch-red-main.mts')
const load = async (path: string) => (await import(pathToFileURL(path).href)) as Rec
const redMain = await load(RED_MAIN)
const recheckMod = await load(join(REPO_ROOT, 'scripts/lib/kovo-dispatch-red-main-recheck.mts'))
const results = await load(join(REPO_ROOT, 'scripts/lib/kovo-dispatch-results.mjs'))
const dag = await load(join(REPO_ROOT, 'scripts/lib/kovo-dispatch-dag.mjs'))

const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))
const lockWith = (body: string | null) => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-red-lock-local-'))
  roots.push(d)
  const file = join(d, 'main-red.lock')
  if (body !== null) writeFileSync(file, body)
  return file
}
const LOCK_BODY = 'source=merge_batch_main_red\nsha=abc\nfailed_tests=tests/main-broke.test.ts\n'

const bounce = (reason: string, failed: string[] = []) => ({
  exit: 1,
  line: `pre-enqueue: FAIL reason=${reason}`,
  summary: `static: ${reason}`,
  preEnqueueReason: reason,
  preEnqueueFailedFiles: failed,
})

/** deferAutoRepairOnRedMain over the production hold; `mainAlone` counts probe calls. */
function decide(
  merge: Rec,
  lockFile: string,
  opts: { mainAlone?: () => unknown; branch?: string[] } = {},
) {
  const said: string[] = []
  let probes = 0
  const hold = () =>
    redMain.redMainHold(merge, {
      stream: 's',
      lockFile,
      branchFiles: () => opts.branch ?? [],
      mainAlone: () => (probes++, (opts.mainAlone ?? (() => false))()),
      say: (l: string) => said.push(l),
    })
  const deferred = redMain.deferAutoRepairOnRedMain('s', 1, hold, (l: string) => said.push(l))
  return { deferred, said, probes: () => probes }
}

describe('Test 1: main-red.lock held + a branch-local failure repairs at once', () => {
  // bl-heuristic / handle-teardown / layer-boundaries all surface as the `static` pre-enqueue reason.
  it('a static ratchet (bl-heuristic, handle-teardown, layer-boundaries) main alone passes is never deferred', () => {
    const r = decide(bounce('static'), lockWith(LOCK_BODY))
    assert.equal(r.deferred, false)
    assert.equal(r.probes(), 1, 'the main-alone probe attributes the whole-tree check')
    assert.ok(
      r.said.some(l => /AUTO_REPAIR_RED_LOCK_BRANCH_LOCAL job=s reason=static/.test(l)),
      r.said.join('\n'),
    )
    assert.ok(!r.said.some(l => l.includes('AUTO_REPAIR_DEFERRED_RED_MAIN')))
  })

  for (const reason of [
    'verdict-flip',
    'fix-provenance',
    'contract-change',
    'conflict',
    'stale-revert',
  ]) {
    it(`${reason} (a property of the branch's own commits) is never deferred, with no probe`, () => {
      const r = decide(bounce(reason), lockWith(LOCK_BODY))
      assert.equal(r.deferred, false)
      assert.equal(r.probes(), 0)
    })
  }

  it('tsc errors in branch-modified files are branch-local without a probe', () => {
    const r = decide(bounce('tsc', ['scripts/x.ts']), lockWith(LOCK_BODY), {
      branch: ['scripts/x.ts'],
    })
    assert.equal(r.deferred, false)
    assert.equal(r.probes(), 0)
  })

  it('a whole-tree failure main ALONE also fails stays deferred (the probe trigger)', () => {
    const r = decide(bounce('static'), lockWith(LOCK_BODY), { mainAlone: () => 'probe' })
    assert.equal(r.deferred, true)
    assert.ok(
      r.said.some(l => /AUTO_REPAIR_DEFERRED_RED_MAIN job=s attempt=1 trigger=probe/.test(l)),
    )
  })

  it('a fast-test failure the lock does not name is the branch own', () => {
    const r = decide(bounce('fast-test', ['tests/mine.test.ts']), lockWith(LOCK_BODY))
    assert.equal(r.deferred, false)
  })
})

describe('Test 2: main-red.lock held + a failing test the lock names defers', () => {
  it('defers with trigger=lock', () => {
    const r = decide(bounce('fast-test', ['tests/main-broke.test.ts']), lockWith(LOCK_BODY))
    assert.equal(r.deferred, true)
    assert.ok(
      r.said.some(l => /AUTO_REPAIR_DEFERRED_RED_MAIN job=s attempt=1 trigger=lock/.test(l)),
    )
  })

  it('a lock naming no failing tests, or a merge-gate bounce, keeps the hold (unattributable = red)', () => {
    assert.equal(decide(bounce('fast-test', ['tests/a.test.ts']), lockWith('red\n')).deferred, true)
    assert.equal(decide({ exit: 1, line: 'GATE_FAILED' }, lockWith(LOCK_BODY)).deferred, true)
  })

  it('the post-green recheck never enqueues a branch still failing its pre-enqueue check', async () => {
    const said: string[] = []
    const row = { stream: 's', branch: 'agents/s', exit: 1, detail: 'repair-deferred-red-main' }
    const failure = {
      ok: false,
      reason: 'fast-test',
      detail: 'x',
      failedFiles: ['tests/a.test.ts'],
      firstError: 'e',
    }
    const stats = { elapsedMs: 1, selected: 1, deferredBuild: 0, selection: 'graph' }
    const deps = (pre: Rec) => ({
      repoRoot: REPO_ROOT,
      env: {},
      say: (l: string) => said.push(l),
      job: { local: { worktree: null } },
      postJobPool: null,
      noPreEnqueueCheck: false,
      probeMain: async () => ({ kind: 'green', main: 'm' }),
      abort: { children: new Set() },
      start: async () => ({ pre: { ...pre, ...stats } }),
    })
    const failed = await recheckMod.recheckDeferredBranch(row, deps(failure))
    assert.equal(failed.kind, 'fail')
    assert.deepEqual(failed.failure.failedFiles, ['tests/a.test.ts'])
    assert.deepEqual(await recheckMod.recheckDeferredBranch(row, deps({ ok: true, tsc: 'ok' })), {
      kind: 'pass',
    })
    const crashed = await recheckMod.recheckDeferredBranch(row, {
      ...deps({}),
      start: async () => {
        throw new Error('unresolvable head')
      },
    })
    assert.deepEqual(
      crashed,
      { kind: 'unsettled', why: 'unresolvable head' },
      'no verdict = not enqueued',
    )

    // The DAG wait turns a `fail` into the job-done merge-failed record (structured files) and never re-merges.
    const remerged: string[] = []
    const out = await dag.waitRedMainThenRemerge(row, {
      lockFile: '/nonexistent/main-red.lock',
      exists: () => false,
      remerge: async (b: string) => (remerged.push(b), { exit: 0 }),
      recheck: async () => failed,
      say: () => {},
    })
    assert.deepEqual(remerged, [])
    assert.equal(out.detail, results.MERGE_FAILED)
    assert.equal(out.merge.preEnqueueReason, 'fast-test')
    assert.deepEqual(out.merge.preEnqueueFailedFiles, ['tests/a.test.ts'])
  })
})

describe('Test 3: no main-red.lock -> the main-alone probe alone decides (unchanged)', () => {
  it('green main repairs; a red probe defers', () => {
    const lock = lockWith(null)
    const green = decide(bounce('static'), lock)
    assert.equal(green.deferred, false)
    assert.ok(!green.said.some(l => l.includes('BRANCH_LOCAL')), 'no lock: nothing to attribute')
    assert.equal(decide(bounce('static'), lock, { mainAlone: () => 'probe' }).deferred, true)
  })
})

describe('real process: runAutoRepair over a real main-red.lock', () => {
  it('a verdict-flip bounce repairs at once while a named failing test defers', () => {
    const lockFile = lockWith(LOCK_BODY)
    const script = `
      const dag = await import(${JSON.stringify(pathToFileURL(join(REPO_ROOT, 'scripts/lib/kovo-dispatch-dag.mjs')).href)})
      const rm = await import(${JSON.stringify(pathToFileURL(RED_MAIN).href)})
      const run = async (merge) => {
        const calls = []
        const row = { stream: 's', branch: 'agents/s', exit: 1, detail: 'merge-failed', merge }
        const out = await dag.runAutoRepair(row, { attempts: 1, kernelScope: { touchesKernel: false },
          rebase: async () => (calls.push('rebase'), { ok: true, conflict: false, note: 'rebased' }),
          remerge: async () => ({ exit: 0, detail: null }), reformat: async () => null,
          redispatch: async () => (calls.push('redispatch'), { exit: 0, detail: null, merge: { exit: 0 } }),
          say: l => console.log(l),
          mainRedLocked: cur => rm.redMainHold(cur.merge, { stream: 's', lockFile: process.env.LOCK,
            branchFiles: () => [], mainAlone: () => false, say: l => console.log(l) }) })
        console.log('RESULT reason=' + merge.preEnqueueReason + ' calls=' + calls.join(',') + ' detail=' + out.detail)
      }
      await run({ exit: 1, line: 'x', summary: 'x', preEnqueueReason: 'verdict-flip', preEnqueueFailedFiles: [] })
      await run({ exit: 1, line: 'x', summary: 'x', preEnqueueReason: 'fast-test',
        preEnqueueFailedFiles: ['tests/main-broke.test.ts'] })
    `
    const r = spawnSync(process.execPath, ['--input-type=module', '-e', script], {
      env: { ...process.env, LOCK: lockFile },
      encoding: 'utf8',
      timeout: 20_000,
    })
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /RESULT reason=verdict-flip calls=rebase,redispatch detail=null/)
    assert.match(r.stdout, /RESULT reason=fast-test calls= detail=repair-deferred-red-main/)
  })
})
