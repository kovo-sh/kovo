/**
 * QA 53303ca53 pins for the red-main deferral recheck (the host-deps off-pool gate lives in
 * tests/pre-enqueue-host-deps-autoheal.test.ts):
 *
 * - P1: a repair deferred by the lock-less main-alone probe is never rechecked (nor settled MERGE_FAILED) while main
 *   ALONE is still red: the wait polls until main is green, or returns the row unchanged at the deadline.
 * - P2: lock attribution reads the FULL failing-file / lock lists: a main-caused failure past index 12 still defers.
 * - P2: the recheck's pre-enqueue child sits in the DAG abort set for its whole life (a DAG abort group-kills it).
 * Hermetic: temp dirs, fake clocks, stubbed / real loopback children, zero LLM / network (<5s).
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import type { ChildProcess } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

type Rec = Record<string, any>
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = async (rel: string) => (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as Rec
const dag = await load('scripts/lib/kovo-dispatch-dag.mjs')
const redMain = await load('scripts/lib/kovo-dispatch-red-main.mts')
const recheckMod = await load('scripts/lib/kovo-dispatch-red-main-recheck.mts')
const results = await load('scripts/lib/kovo-dispatch-results.mjs')

const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-qa-53303-'))
  roots.push(d)
  return d
}

const deferredRow = () => ({
  stream: 's',
  branch: 'agents/s',
  exit: 1,
  detail: 'repair-deferred-red-main',
  merge: { exit: 1, preEnqueueReason: 'static', preEnqueueFailedFiles: [] },
})
const mainRed = { kind: 'main-red', main: 'abc', why: 'static: main broke' }

/** A fake clock advanced by every sleep; `recheck` answers from `verdicts` (the last one repeats). */
function waitOn(verdicts: Rec[], waitSec = 60) {
  let t = 0
  const said: string[] = []
  const remerged: string[] = []
  let rechecks = 0
  const deps = {
    lockFile: '/nonexistent/main-red.lock',
    waitSec,
    exists: () => false,
    now: () => t,
    sleep: async (ms: number) => void (t += ms),
    pollMs: 15_000,
    recheck: async () => verdicts[Math.min(rechecks++, verdicts.length - 1)],
    remerge: async (b: string) => (remerged.push(b), { exit: 0, line: 'landed' }),
    say: (l: string) => said.push(l),
  }
  return { deps, said, remerged, rechecks: () => rechecks }
}

describe('P1: a probe-deferred repair waits for a green main before its recheck', () => {
  it('main alone red -> keeps polling (no MERGE_FAILED); green -> rechecks and re-merges once', async () => {
    const w = waitOn([mainRed, mainRed, { kind: 'pass' }])
    const out = await dag.waitRedMainThenRemerge(deferredRow(), w.deps)
    assert.equal(w.rechecks(), 3)
    assert.deepEqual(w.remerged, ['agents/s'])
    assert.equal(out.exit, 0)
    assert.notEqual(out.detail, results.MERGE_FAILED)
  })

  it('main still red at the deadline -> the row comes back unchanged, never merge-failed or enqueued', async () => {
    const w = waitOn([mainRed], 60)
    const row = deferredRow()
    const out = await dag.waitRedMainThenRemerge(row, w.deps)
    assert.deepEqual(w.remerged, [])
    assert.equal(out.detail, 'repair-deferred-red-main')
    assert.deepEqual(out.merge, row.merge)
    assert.ok(w.said.some(l => /DAG_WAIT_RED_MAIN_TIMEOUT job=s .*main alone still red/.test(l)))
  })

  it('recheckDeferredBranch never starts the branch check on a red main; mainProbeBySha re-probes only on advance', async () => {
    let started = 0
    const deps = (probeMain: () => Promise<Rec>) => ({
      repoRoot: REPO_ROOT,
      env: {},
      say: () => {},
      job: null,
      postJobPool: null,
      noPreEnqueueCheck: false,
      probeMain,
      abort: { children: new Set() },
      start: async () => (started++, { pre: { ok: true } }),
    })
    const red = async () => ({ kind: 'red', main: 'abc', why: 'tsc: x' })
    const v = await recheckMod.recheckDeferredBranch(deferredRow(), deps(red))
    assert.deepEqual(v, { kind: 'main-red', main: 'abc', why: 'tsc: x' })
    assert.equal(started, 0)

    let sha = 'abc'
    let probes = 0
    const memo = recheckMod.mainProbeBySha(
      () => sha,
      async () => (
        probes++,
        sha === 'abc' ? { kind: 'red', main: sha, why: '' } : { kind: 'green', main: sha }
      ),
    )
    await memo()
    await memo()
    assert.equal(probes, 1, 'main unchanged since a red probe: no re-probe')
    sha = 'def'
    assert.equal((await memo()).kind, 'green')
    assert.equal(probes, 2)
    assert.deepEqual(await recheckMod.recheckDeferredBranch(deferredRow(), deps(memo)), {
      kind: 'pass',
    })
    assert.equal(started, 1)
  })
})

describe('P2: lock attribution reads the full failing-test lists', () => {
  it('a failing test named in the lock past index 12 still defers as main-caused', () => {
    const lockTests = Array.from({ length: 20 }, (_, i) => `tests/main-${i}.test.ts`)
    const dir = tmp()
    const lockFile = join(dir, 'main-red.lock')
    writeFileSync(lockFile, `source=merge_batch_main_red\nfailed_tests=${lockTests.join(',')}\n`)
    const own = Array.from({ length: 15 }, (_, i) => `tests/own-${i}.test.ts`)
    const merge = {
      exit: 1,
      preEnqueueReason: 'fast-test',
      preEnqueueFailedFiles: [...own, 'tests/main-17.test.ts'],
    }
    const said: string[] = []
    const hold = redMain.redMainHold(merge, {
      stream: 's',
      lockFile,
      branchFiles: () => [],
      mainAlone: () => false,
      say: (l: string) => said.push(l),
    })
    assert.equal(hold, 'lock')
    const branchLocal = redMain.redMainHold(
      { ...merge, preEnqueueFailedFiles: own },
      {
        stream: 's',
        lockFile,
        branchFiles: () => [],
        mainAlone: () => false,
        say: (l: string) => said.push(l),
      },
    )
    assert.equal(branchLocal, false)
    const line = said.find(l => l.includes('AUTO_REPAIR_RED_LOCK_BRANCH_LOCAL')) ?? ''
    assert.match(line, /\(\+3 more\) not named in main-red\.lock/, 'only the log text is shortened')
  })
})

describe('P2: the recheck child joins the DAG abort set', () => {
  /** The real production pre-enqueue child (repoRoot not a git repo); `onAdd` sees each abort-set registration. */
  const recheckReal = (
    abort: { children: Set<ChildProcess> },
    onAdd: (c: ChildProcess) => void,
  ) => {
    const add = abort.children.add.bind(abort.children)
    abort.children.add = (c: ChildProcess) => (add(c), onAdd(c), abort.children)
    const { NODE_TEST_CONTEXT: _c, ...env } = process.env
    return recheckMod.recheckDeferredBranch(deferredRow(), {
      repoRoot: tmp(),
      env,
      say: () => {},
      job: null,
      postJobPool: 'local',
      noPreEnqueueCheck: false,
      probeMain: async () => ({ kind: 'green', main: 'm' }),
      abort,
    })
  }

  it('real process: the DAG group kill of a registered check child ends it, then it is unregistered', async () => {
    const abort = { children: new Set<ChildProcess>() }
    const seen: ChildProcess[] = []
    const v = await recheckReal(abort, c => {
      seen.push(c)
      process.kill(-(c.pid as number), 'SIGTERM') // DAG_ABORT: killCmdGroup over abort.children
    })
    assert.equal(seen.length, 1, 'the check child joined the abort set while running')
    assert.equal(v.kind, 'unsettled')
    assert.match(v.why, /SIGTERM/, 'its own process group received the abort kill')
    assert.equal(abort.children.size, 0, 'unregistered on exit: zero orphans tracked')
  })

  it('real process: a check child that settles on its own unregisters too', async () => {
    const abort = { children: new Set<ChildProcess>() }
    const seen: ChildProcess[] = []
    const v = await recheckReal(abort, c => seen.push(c))
    assert.equal(v.kind, 'unsettled', 'not a git repo: an unresolvable head')
    assert.equal(seen.length, 1)
    assert.ok(seen[0]?.pid)
    assert.equal(abort.children.size, 0)
  })
})
