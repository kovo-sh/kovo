/** The stored states of a follow-up and of a lead's review: what each event makes of them, and that only their owner writes them. */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { storedFindingIdOf } from '../src/server/core/ids/finding-id.ts'
import { canonicalLeadOperationKey } from '../src/server/core/url/lead-operation-key.ts'
import { NoReview } from '../src/server/storage/lead-review-machine.ts'
import { NoStep, OnStep, UNANSWERED_BECAUSE } from '../src/server/storage/step-machine.ts'
import { Store } from '../src/server/store.ts'
import { placeRun } from './helpers/place-run.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'https://app.localhost'
const HINT = 'Follow up on the invoice export'

async function approvedRun(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-step-states-'))
  const store = new Store(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { runId } = await setupApprovedRun(store, { seeds: [ORIGIN], tier: 2 })
  const hint = (canUseModel = true) => {
    const before = new Set(store.listChainSteps(runId).map(s => s.id))
    const command = { requestId: randomUUID(), runId, action: 'inject_hint', hint: HINT } as const
    store.command(command, canUseModel)
    return store.listChainSteps(runId).find(s => !before.has(s.id))!.id
  }
  const status = (id: string) => store.listChainSteps(runId).find(s => s.id === id)?.status
  const replies = (id: string) =>
    store
      .runDetail(runId)
      .messages.filter(m => m.replyTo === id)
      .map(m => m.content)
  return { dir, store, runId, hint, status, replies }
}

const ownerOnly = (error: Error) =>
  /only the owner of this state/.test(`${error.message} ${String(error.cause)}`)

test('a follow-up that closes without the model tells the operator why', async t => {
  const { store, runId, hint, status, replies } = await approvedRun(t)
  const command = (
    rest: { action: 'cancel_step'; stepId: string } | { action: 'revise'; goal: string },
  ) => store.command({ requestId: randomUUID(), runId, ...rest })
  const canceled = hint()
  command({ action: 'cancel_step', stepId: canceled })
  command({ action: 'cancel_step', stepId: canceled }) // a second one changes nothing
  const revised = hint()
  command({ action: 'revise', goal: 'Another goal' })
  const revoked = hint()
  assert.ok(store.sendStep(revoked, OnStep.RevokeScope()).ok)
  const ended = hint()
  store.command({ requestId: randomUUID(), runId, action: 'stop' })
  assert.deepEqual(
    [canceled, revised, revoked, ended].map(id => [status(id), replies(id)]),
    [
      ['canceled', [UNANSWERED_BECAUSE.Cancel]],
      ['canceled', [UNANSWERED_BECAUSE.ReviseGoal]],
      ['tainted', [UNANSWERED_BECAUSE.RevokeScope]],
      ['canceled', [UNANSWERED_BECAUSE.RunEnded]],
    ],
  )
  assert.deepEqual(store.sendStep(ended, OnStep.Answer()), { ok: false, error: NoStep.Ended })
})

test('a follow-up that cannot reach the model is refused by name, and nothing is stored', async t => {
  const { store, runId, hint } = await approvedRun(t)
  const refused = (fn: () => unknown, message: string) => {
    const messages = store.runDetail(runId).messages.length
    assert.throws(fn, { message })
    assert.equal(store.listChainSteps(runId).length, 0)
    assert.equal(store.runDetail(runId).messages.length, messages)
  }
  refused(() => hint(false), NoStep.NoModel)
  placeRun(store, runId, { status: 'stopped' })
  refused(() => hint(), NoStep.RunEnded)
})

test('a follow-up waits through a pause and a restart', async t => {
  const { store, runId, hint, status, replies } = await approvedRun(t)
  const id = hint()
  store.command({ requestId: randomUUID(), runId, action: 'pause' })
  store.recover()
  assert.deepEqual([status(id), replies(id)], ['ready', []])
})

test('the end of a run and the end of its steps are stored together or not at all', async t => {
  const { store, runId, hint, status } = await approvedRun(t)
  const id = hint()
  assert.throws(
    () =>
      store.transaction(() => {
        store.setStatus(store.run(runId), 'stopped')
        assert.equal(status(id), 'canceled')
        throw new Error('power cut')
      }),
    /power cut/,
  )
  assert.deepEqual([store.run(runId).status, status(id)], ['running', 'ready'])
})

test('the steps of an older Kovo that nothing would run are canceled', async t => {
  const { dir, store, hint, runId } = await approvedRun(t)
  const words = ['pending', 'ready', 'running', 'blocked', 'turn_capped', 'complete', 'tainted']
  const ids = words.map(() => hint())
  store.close()
  const old = new DatabaseSync(join(dir, 'kovo.sqlite'))
  old.exec('ALTER TABLE chain_steps ADD COLUMN assigned_worker_id TEXT; PRAGMA user_version = 19')
  words.forEach((word, i) =>
    old.prepare('UPDATE chain_steps SET status = ? WHERE id = ?').run(word, ids[i]!),
  )
  old.close()
  const reopened = new Store(dir)
  t.after(() => reopened.close())
  const now = new Map(reopened.listChainSteps(runId).map(s => [s.id, s.status]))
  const expected = [...Array<string>(5).fill('canceled'), 'complete', 'tainted']
  assert.deepEqual(
    ids.map(id => now.get(id)),
    expected,
  )
})

test('the review of a lead: open, decided, replaced by a finding, and then closed', async t => {
  const { store, runId } = await approvedRun(t)
  const lead = (path: string) =>
    store.upsertVerificationLead({
      ...{ runId, origin: ORIGIN, method: 'GET', pathTemplate: path, operationKey: `GET ${path}` },
      ...{ vulnClass: 'bola', oracle: 'bola' },
    }).id
  const [a, b] = [lead('/a'), lead('/b')]
  const now = (id: string) => {
    const all = store.listVerificationLeadsForRun(runId, { includeSuperseded: true })
    const { operatorDisposition, operatorNote, supersededByFindingId } = all.find(l => l.id === id)!
    return [operatorDisposition, operatorNote, supersededByFindingId]
  }
  const replace = (path: string, by: string) =>
    store.supersedeVerificationLeadByOperation(
      runId,
      ORIGIN,
      canonicalLeadOperationKey('GET', path),
      storedFindingIdOf({ id: by }),
      () => true,
    )
  assert.deepEqual(now(a), ['open', null, null])
  store.setVerificationLeadDisposition(runId, a, 'reverify_requested', 'look again')
  assert.deepEqual(now(a), ['reverify_requested', 'look again', null])
  store.setVerificationLeadDisposition(runId, a, 'dismissed', 'known')
  assert.equal(replace('/a', 'f-1'), 1)
  assert.equal(replace('/a', 'f-2'), 0)
  assert.deepEqual(now(a), ['dismissed', 'known', 'f-1'], 'what the operator had said is kept')
  assert.throws(() => store.setVerificationLeadDisposition(runId, a, 'dismissed', 'late'), {
    message: NoReview.Replaced,
  })
  assert.deepEqual(now(a), ['dismissed', 'known', 'f-1'])
  assert.deepEqual(now(b), ['open', null, null])
})

test('only the owners write the states', async t => {
  const { store, runId, hint } = await approvedRun(t)
  hint()
  store.upsertVerificationLead({
    ...{ runId, origin: ORIGIN, method: 'GET', pathTemplate: '/a', operationKey: 'GET /a' },
    ...{ vulnClass: 'bola', oracle: 'bola' },
  })
  for (const sql of [
    "UPDATE chain_steps SET status = 'complete'",
    "UPDATE verification_leads SET operator_disposition = 'dismissed'",
    "UPDATE verification_leads SET superseded_by_finding_id = 'f-1'",
  ])
    assert.throws(() => store.client.exec(sql), ownerOnly, sql)
})
