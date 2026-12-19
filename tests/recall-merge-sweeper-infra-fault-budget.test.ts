/**
 * recall-merge-sweeper retry budget vs merge-batch infra-fault rows: a row tagged `outcome: 'infra_fault'`
 * (merge lock held by another lander, gate host exit 75, origin push fault) named no verdict, so — like
 * merge-train-queue verdictPatch (settleRow) — it must re-queue without spending a `sweepAttempts` slot.
 * Drives sweepOnce through the real defaultExecMergeBatch JSON parse path via a fake child process emitting the
 * merge-batch lock-unavailable summary. Clean twin: a plain GATE_UNAVAILABLE row (no infra_fault tag) still spends
 * the budget and leaves as merge_blocked / retry_budget_exhausted.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { EventEmitter } from 'node:events'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const sw = await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'recall-merge-sweeper.mjs')).href)
const { MAX_ATTEMPTS } = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')).href
)

type Item = Record<string, unknown>

function setup(t: TestContext, items: Item[]) {
  const scratch = join(REPO_ROOT, '.kovo', 'test-scratch')
  mkdirSync(scratch, { recursive: true })
  const dir = mkdtempSync(join(scratch, 'recall-sweeper-infra-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const stateDir = join(dir, 'state')
  mkdirSync(stateDir)
  const queue = join(dir, 'recall-queue.json')
  writeFileSync(queue, JSON.stringify({ items }))
  const read = () => (JSON.parse(readFileSync(queue, 'utf8')) as { items: Item[] }).items
  return { dir, stateDir, queue, read }
}

const fakeGit = {
  resolve: (_repo: string, ref: string) => ({ kind: 'ok', sha: `sha-${ref}` }),
  aheadCount: () => 1,
}

/** merge-batch `--json` stdout when the merge lock was never acquired (merge-batch.mjs runMergeBatch tail). */
function lockUnavailableJson(branches: string[], tagInfraFault: boolean) {
  const note =
    'merge lock not acquired (held by another lander); nothing gated, main not moved — re-run'
  return JSON.stringify({
    base: 'main',
    baseSha: 'main-tip',
    dryRun: false,
    gateCalls: 0,
    landings: 0,
    elapsedMs: 0,
    results: branches.map(branch => ({
      branch,
      status: 'GATE_UNAVAILABLE',
      sha: '',
      elapsedMs: 0,
      note,
      ...(tagInfraFault ? { outcome: 'infra_fault' } : {}),
    })),
    merged: [],
    failed: [],
  })
}

/** A spawn stand-in: emits `stdout` then closes with exit 0 (merge-batch exits 0 with a parsed summary). */
function fakeSpawn(stdout: string) {
  return () => {
    const child = Object.assign(new EventEmitter(), {
      stdout: new EventEmitter(),
      stderr: new EventEmitter(),
    })
    setImmediate(() => {
      child.stdout.emit('data', Buffer.from(stdout))
      child.emit('close', 0, null)
    })
    return child
  }
}

async function sweepRepeatedly(env: ReturnType<typeof setup>, tagInfraFault: boolean) {
  const actions: string[] = []
  for (let i = 0; i < MAX_ATTEMPTS + 1; i += 1) {
    const s = await sw.sweepOnce({
      queue: env.queue,
      stateDir: env.stateDir,
      repo: env.dir,
      gitOps: fakeGit,
      execMergeBatch: (a: { repo: string; branches: string[]; base: string }) =>
        sw.defaultExecMergeBatch({
          ...a,
          spawnFn: fakeSpawn(lockUnavailableJson(a.branches, tagInfraFault)),
        }),
    })
    actions.push(s.action)
  }
  return actions
}

describe('recall-merge-sweeper infra-fault retry budget', () => {
  test('infra_fault rows re-queue across MAX_ATTEMPTS+1 sweeps without spending the budget', async t => {
    const env = setup(t, [{ stream: 'lock-starved', status: 'ready_to_merge' }])
    const actions = await sweepRepeatedly(env, true)
    const [item] = env.read()
    assert.equal(
      item.status,
      'ready_to_merge',
      `infra_fault rows must never turn terminal; got ${item.status}/${String(item.blockReason)}`,
    )
    assert.deepEqual(actions, Array(MAX_ATTEMPTS + 1).fill('SWEPT'))
    assert.equal(item.blockReason, undefined)
    assert.equal(Number(item.sweepAttempts ?? 0), 0)
    assert.equal(item.lastSweepStatus, 'GATE_UNAVAILABLE')
  })

  test('clean twin: untagged GATE_UNAVAILABLE rows still exhaust the budget as merge_blocked', async t => {
    const env = setup(t, [{ stream: 'gate-flaky', status: 'ready_to_merge' }])
    await sweepRepeatedly(env, false)
    const [item] = env.read()
    assert.equal(item.status, 'merge_blocked')
    assert.equal(item.blockReason, sw.RETRY_BUDGET_EXHAUSTED)
    assert.equal(item.sweepAttempts, undefined)
  })
})
