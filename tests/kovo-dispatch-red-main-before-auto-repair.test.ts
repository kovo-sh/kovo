/**
 * kovo-dispatch --auto-repair never starts an LLM repair while main is red.
 *
 * Failure class: `classifyMergeResult` returned the structured pre-enqueue verdict (always repairable for tsc /
 * fast-test / static / unwired) before the red-main hard stop, and neither the job-done pre-enqueue bounce nor
 * `runAutoRepair` read `main-red.lock`, so a red main started a repair worker on every finishing stream.
 * Hermetic: temp KOVO_GATE_STATE_DIR, stubbed rebase / merge / dispatch, zero LLM / network (<5s).
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

type Rec = Record<string, any>
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const DAG = join(REPO_ROOT, 'scripts/lib/kovo-dispatch-dag.mjs')
const load = async (path: string) => (await import(pathToFileURL(path).href)) as Rec
const dag = await load(DAG)
const results = await load(join(REPO_ROOT, 'scripts/lib/kovo-dispatch-results.mjs'))

const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-red-main-repair-'))
  roots.push(d)
  return d
}

/** A job-done pre-enqueue tsc bounce (the row `failPre` builds), optionally with extra structured merge fields. */
const preEnqueueRow = (
  summary = 'error TS2322: Type string is not assignable to type number',
  fields: Rec = {},
) => ({
  stream: 's',
  branch: 'agents/s',
  model: 'claude-opus-5-5',
  mode: 'implement',
  exit: 1,
  detail: results.MERGE_FAILED,
  merge: {
    exit: 1,
    line: 'pre-enqueue: FAIL reason=tsc elapsed_ms=10',
    summary,
    preEnqueueReason: 'tsc',
    ...fields,
  },
})

describe('red-main hard stop wins over the pre-enqueue verdict', () => {
  it('a pre-enqueue bounce carrying a structured red-main status is never repairable', () => {
    const merge = preEnqueueRow('error TS2322: x', { status: 'BLOCKED_RED_MAIN' }).merge
    assert.deepEqual(results.classifyMergeResult(merge, { touchesKernel: false }), {
      repairable: false,
      reason: 'red-main',
    })
    assert.equal(results.mergeFailureDetail(merge), results.BLOCKED_RED_MAIN)
  })

  it('red-main words in a pre-enqueue summary are text, never a red-main verdict', () => {
    const merge = preEnqueueRow(
      'not ok 1 - tests/x.test.ts > MAIN_RED locked red keeps the lock',
    ).merge
    assert.deepEqual(results.classifyMergeResult(merge, { touchesKernel: false }), {
      repairable: true,
      reason: 'tsc',
    })
    assert.equal(results.mergeFailureDetail(merge), results.MERGE_FAILED)
  })

  it('a plain pre-enqueue tsc bounce keeps its repairable structured verdict', () => {
    assert.deepEqual(results.classifyMergeResult(preEnqueueRow().merge, { touchesKernel: false }), {
      repairable: true,
      reason: 'tsc',
    })
  })
})

describe('runAutoRepair refuses to start while main-red.lock is held', () => {
  const deps = (locked: () => boolean, said: string[], calls: string[]) => ({
    attempts: 2,
    mainRedLocked: locked,
    kernelScope: { touchesKernel: false },
    say: (l: string) => said.push(l),
    rebase: async () => (
      calls.push('rebase'),
      { ok: true, conflict: false, note: 'rebased onto main' }
    ),
    remerge: async () => (calls.push('remerge'), { exit: 0, detail: null }),
    reformat: async () => (calls.push('reformat'), null),
    redispatch: async () => (
      calls.push('redispatch'),
      { exit: 0, detail: null, merge: { exit: 0 } }
    ),
  })

  it('defers with AUTO_REPAIR_DEFERRED_RED_MAIN: a distinct deferred row whose bounce stays repairable', async () => {
    const [said, calls]: string[][] = [[], []]
    const row = preEnqueueRow()
    const out = await dag.runAutoRepair(
      row,
      deps(() => true, said, calls),
    )
    assert.deepEqual(calls, [], 'no rebase, re-merge or LLM repair worker on a red main')
    assert.equal(out.repaired, 0)
    assert.equal(
      out.detail,
      'repair-deferred-red-main',
      'a deferral is never reported as merge-failed',
    )
    assert.deepEqual(out.merge, row.merge)
    assert.ok(
      said.some(l => /AUTO_REPAIR_DEFERRED_RED_MAIN job=s attempt=1\b/.test(l)),
      said.join('\n'),
    )
    assert.equal(results.classifyMergeResult(out.merge, { touchesKernel: false }).repairable, true)
  })

  it('main going red between attempts stops the next attempt', async () => {
    const [said, calls]: string[][] = [[], []]
    let red = false
    const d = deps(() => red, said, calls)
    d.redispatch = async () => {
      calls.push('redispatch')
      red = true
      return preEnqueueRow()
    }
    const out = await dag.runAutoRepair(preEnqueueRow(), d)
    assert.deepEqual(calls, ['rebase', 'redispatch'])
    assert.equal(out.repaired, 1)
    assert.ok(
      said.some(l => /AUTO_REPAIR_DEFERRED_RED_MAIN job=s attempt=2\b/.test(l)),
      said.join('\n'),
    )
  })
})

describe('repairMergeFailedRow reads main-red.lock from KOVO_GATE_STATE_DIR', () => {
  async function repair(gateDir: string, row: Rec = preEnqueueRow()) {
    const dir = tmp()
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
      attempts: 1,
      env: { KOVO_TMPDIR: join(dir, 'kt'), KOVO_GATE_STATE_DIR: gateDir },
      say: (l: string) => said.push(l),
      git: () => ({ code: 0, stdout: '' }),
      rebaseStream: () => (
        calls.push('rebase'),
        { ok: true, conflict: false, note: 'rebased onto main' }
      ),
      mainHealth: async () => ({ kind: 'green', main: 'f'.repeat(40) }), // main green on its own
      landingGate: { touchedFiles: () => [] },
      mergeDeps: {},
      dispatchRepair: async () => (
        calls.push('dispatch'),
        { rows: [{ stream: 's', exit: 0, detail: null, merge: { exit: 0, line: 'ok' } }] }
      ),
    })
    return { out, said, calls }
  }

  it('red lock naming the failing test -> deferred; cleared -> the same row repairs', async () => {
    const gateDir = join(tmp(), 'gate')
    mkdirSync(gateDir)
    const lock = join(gateDir, 'main-red.lock')
    writeFileSync(lock, 'red: worker-gate failed on main\nfailed_tests=tests/a.test.ts\n')
    const row = preEnqueueRow('not ok 1 - a', {
      line: 'pre-enqueue: FAIL reason=fast-test',
      preEnqueueReason: 'fast-test',
      preEnqueueFailedFiles: ['tests/a.test.ts'],
    })
    const red = await repair(gateDir, row)
    assert.deepEqual(red.calls, [])
    assert.equal(red.out.detail, 'repair-deferred-red-main')
    assert.ok(
      red.said.some(l => l.includes('AUTO_REPAIR_DEFERRED_RED_MAIN')),
      red.said.join('\n'),
    )

    rmSync(lock)
    const green = await repair(gateDir, row)
    assert.deepEqual(green.calls, ['rebase', 'dispatch'])
    assert.equal(green.out.exit, 0)
  })

  it('red lock + a tsc bounce main alone passes -> branch-local: repairs at once', async () => {
    const gateDir = join(tmp(), 'gate')
    mkdirSync(gateDir)
    writeFileSync(join(gateDir, 'main-red.lock'), 'red\nfailed_tests=tests/a.test.ts\n')
    const out = await repair(gateDir)
    assert.deepEqual(out.calls, ['rebase', 'dispatch'])
    assert.ok(out.said.some(l => l.includes('AUTO_REPAIR_RED_LOCK_BRANCH_LOCAL job=s reason=tsc')))
  })

  it('a real node process resolves the lock from its own env and defers', () => {
    const gateDir = join(tmp(), 'gate')
    mkdirSync(gateDir)
    writeFileSync(join(gateDir, 'main-red.lock'), 'red\n')
    const script = `
      import { existsSync } from 'node:fs'
      const dag = await import(${JSON.stringify(pathToFileURL(DAG).href)})
      const fail = () => { throw new Error('repair started on a red main') }
      const row = { stream: 's', branch: 'agents/s', exit: 1, detail: 'merge-failed',
        merge: { exit: 1, line: 'pre-enqueue: FAIL reason=tsc', summary: 'error TS1', preEnqueueReason: 'tsc' } }
      const out = await dag.runAutoRepair(row, { attempts: 1, rebase: fail, remerge: fail, redispatch: fail,
        reformat: fail, say: l => console.log(l),
        mainRedLocked: () => existsSync(dag.redLockPath(process.env)) })
      console.log('repaired=' + out.repaired + ' detail=' + out.detail)
    `
    const r = spawnSync(process.execPath, ['--input-type=module', '-e', script], {
      env: { ...process.env, KOVO_GATE_STATE_DIR: gateDir },
      encoding: 'utf8',
      timeout: 10_000,
    })
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /AUTO_REPAIR_DEFERRED_RED_MAIN job=s attempt=1/)
    assert.match(r.stdout, /repaired=0 detail=repair-deferred-red-main/)
  })
})
