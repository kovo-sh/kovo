/**
 * recall-merge-sweeper: a merge-batch run that names NO verdict (killed, crashed, unparsable summary) is a head infra
 * fault on every batched head, settled through the fault-kind table (merge-infra-verdict settleRow) and bounded by
 * RETRY_BUDGET (`infraFaults`). It used to return ERROR before charging anything (neither `sweepAttempts` nor
 * `infraFaults`), so a merge-batch that kept crashing re-batched the same items forever. Drives sweepOnce through the
 * real defaultExecMergeBatch over a real node child that SIGKILLs itself. Clean twin: one fault leaves the item
 * `ready_to_merge` with `infraFaults: 1` and no spent attempt.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { spawnDisposable } from './helpers/disposable.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const sw = await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'recall-merge-sweeper.mjs')).href)
const { RETRY_BUDGET } = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'merge-infra-verdict.mts')).href
)

type Item = Record<string, unknown>

function setup(t: TestContext) {
  const scratch = join(REPO_ROOT, '.kovo', 'test-scratch')
  mkdirSync(scratch, { recursive: true })
  const dir = mkdtempSync(join(scratch, 'recall-sweeper-no-verdict-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const stateDir = join(dir, 'state')
  mkdirSync(stateDir)
  const queue = join(dir, 'recall-queue.json')
  writeFileSync(queue, JSON.stringify({ items: [{ stream: 'a', status: 'ready_to_merge' }] }))
  const item = () => (JSON.parse(readFileSync(queue, 'utf8')) as { items: Item[] }).items[0] as Item
  return { dir, stateDir, queue, item }
}

const fakeGit = {
  resolve: (_repo: string, ref: string) => ({ kind: 'ok', sha: `sha-${ref}` }),
  aheadCount: () => 1,
}

describe('recall-merge-sweeper: a merge-batch with no verdict spends the head infra budget', () => {
  test('a merge-batch killed every sweep ends the item retry_budget_exhausted after RETRY_BUDGET', async t => {
    const env = setup(t)
    const killedChild = (bin: string, _args: string[], opts: object) =>
      spawnDisposable(t, bin, ['-e', `process.kill(process.pid, 'SIGKILL')`], opts).child
    const sweep = () =>
      sw.sweepOnce({
        queue: env.queue,
        stateDir: env.stateDir,
        repo: env.dir,
        gitOps: fakeGit,
        execMergeBatch: (a: Record<string, unknown>) =>
          sw.defaultExecMergeBatch({ ...a, spawnFn: killedChild }),
      })
    const first = await sweep()
    assert.equal(first.action, 'ERROR')
    assert.match(first.error, /merge-batch: killed by SIGKILL/)
    assert.deepEqual(
      [env.item().status, env.item().infraFaults, env.item().sweepAttempts ?? 0],
      ['ready_to_merge', 1, 0],
      'one fault: re-offered free, charged to the head infra budget',
    )
    for (let i = 1; i < RETRY_BUDGET; i += 1) await sweep()
    const it = env.item()
    assert.equal(it.status, 'merge_blocked')
    assert.equal(it.blockReason, sw.RETRY_BUDGET_EXHAUSTED)
    assert.match(
      String(it.note),
      new RegExp(`infra retry budget exhausted after ${RETRY_BUDGET} fault`),
    )
    const idle = await sweep()
    assert.equal(idle.action, 'IDLE', 'an exhausted item is never re-batched')
  })
})
