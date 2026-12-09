import assert from 'node:assert/strict'
import test from 'node:test'
import { createWorkerSessionPoller } from '../src/components/run/views/worker-session-poll.ts'
import type { WorkerSessionPollState } from '../src/components/run/views/worker-session-poll.ts'

interface Pending {
  workerId: string
  resolve: (v: string) => void
  reject: (e: Error) => void
}

function harness() {
  const pending: Pending[] = []
  const states: WorkerSessionPollState<string>[] = []
  const read = (workerId: string) =>
    new Promise<string>((resolve, reject) => {
      pending.push({ workerId, resolve, reject })
    })
  const poller = createWorkerSessionPoller(
    read,
    s => states.push(s),
    () => 42,
  )
  const last = () => states[states.length - 1]!
  return { pending, states, poller, last }
}
const flush = () => new Promise<void>(r => setImmediate(r))
const key = (turnsUsed: number, workerId = 'w1', status = 'running') => ({
  workerId,
  turnsUsed,
  status,
})

test('rapid SSE ticks keep one read in flight and land it instead of cancelling', async () => {
  const h = harness()
  h.poller.request(key(1))
  for (let t = 2; t <= 10; t++) h.poller.request(key(t))
  assert.equal(h.pending.length, 1, 'only one read in flight')
  h.pending[0]!.resolve('turns<=1')
  await flush()
  assert.ok(
    h.states.some(s => s.data === 'turns<=1' && !s.loading),
    'the in-flight read is shown, not discarded',
  )
  assert.equal(h.pending.length, 2, 'exactly one queued follow-up read starts after it lands')
  assert.equal(h.last().data, 'turns<=1', 'the previous transcript stays visible while refreshing')
  assert.equal(h.last().loading, true)
  h.pending[1]!.resolve('turns<=10')
  await flush()
  assert.deepEqual(h.last(), { data: 'turns<=10', loading: false, updatedAt: 42 })
  assert.equal(h.pending.length, 2, 'no further reads without new ticks')
})

test('an unchanged worker key does not trigger a re-read; retry forces one', async () => {
  const h = harness()
  h.poller.request(key(3))
  h.pending[0]!.resolve('a')
  await flush()
  h.poller.request(key(3))
  assert.equal(h.pending.length, 1)
  h.poller.request(key(3), true)
  assert.equal(h.pending.length, 2)
})

test('a failed refresh keeps the last good transcript and flags the error', async () => {
  const h = harness()
  h.poller.request(key(1))
  h.pending[0]!.resolve('good')
  await flush()
  h.poller.request(key(2))
  h.pending[1]!.reject(new Error('boom'))
  await flush()
  assert.deepEqual(h.last(), { data: 'good', updatedAt: 42, loading: false, error: true })
  h.poller.request(key(3))
  h.pending[2]!.resolve('fresh')
  await flush()
  assert.equal(h.last().error, undefined, 'a later success clears the error')
})

test('switching workers drops the old transcript and ignores its late result', async () => {
  const h = harness()
  h.poller.request(key(1, 'w1'))
  h.pending[0]!.resolve('w1-data')
  await flush()
  h.poller.request(key(2, 'w1'))
  h.poller.request(key(5, 'w2'))
  assert.deepEqual(h.last(), { loading: true }, 'no cross-worker transcript is shown')
  assert.equal(h.pending.length, 3)
  h.pending[1]!.resolve('w1-late')
  await flush()
  assert.ok(!h.states.some(s => s.data === 'w1-late'), 'a stale worker read never lands')
  h.pending[2]!.resolve('w2-data')
  await flush()
  assert.equal(h.last().data, 'w2-data')
  assert.equal(h.last().loading, false)
})

test('dispose stops queued reads and ignores in-flight results', async () => {
  const h = harness()
  h.poller.request(key(1))
  h.poller.request(key(2))
  h.poller.dispose()
  const before = h.states.length
  h.pending[0]!.resolve('late')
  await flush()
  assert.equal(h.states.length, before)
  assert.equal(h.pending.length, 1, 'the queued read never starts')
  h.poller.request(key(3))
  assert.equal(h.pending.length, 1, 'requests after dispose are ignored')
})
