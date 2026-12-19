import assert from 'node:assert/strict'
import { test } from 'node:test'
import { PersonaSessionKeeper } from '../src/server/boundary/auth/session-liveness.ts'

const KEY = 'run\0alice'

/** A controllable refresh: resolves on `finish()`, or settles `aborted` once the flight signal fires. */
function gatedRefresh() {
  const seen: AbortSignal[] = []
  let finish: (value: string) => void = () => {}
  let runs = 0
  const run = (flightSignal: AbortSignal): Promise<string> => {
    runs += 1
    seen.push(flightSignal)
    return new Promise<string>((resolve, reject) => {
      finish = resolve
      flightSignal.addEventListener('abort', () => reject(new Error('flight aborted')), {
        once: true,
      })
    })
  }
  return { run, seen, finish: (v: string) => finish(v), runs: () => runs }
}

test('a starter abort detaches only the starter; the joiner receives the completed refresh', async () => {
  const keeper = new PersonaSessionKeeper({ now: () => 0 })
  const r = gatedRefresh()
  const a = new AbortController()
  const b = new AbortController()
  const starter = keeper.refresh(KEY, r.run, a.signal)
  const joiner = keeper.refresh(KEY, r.run, b.signal)
  assert.equal(keeper.gate(KEY, '/t', 'soft200').reason, 'joined_in_flight')
  a.abort(new Error('starter exchange aborted'))
  assert.deepEqual(await starter, { kind: 'aborted', joined: false })
  assert.equal(r.seen[0]!.aborted, false, 'the shared flight survives the starter abort')
  r.finish('fresh-session')
  assert.deepEqual(await joiner, { kind: 'settled', result: 'fresh-session', joined: true })
  assert.equal(r.runs(), 1)
  assert.deepEqual(
    { refreshes: keeper.stats().refreshes, joined: keeper.stats().joined },
    { refreshes: 1, joined: 1 },
  )
})

test('the underlying refresh aborts only once every caller detached', async () => {
  const keeper = new PersonaSessionKeeper({ now: () => 0 })
  const r = gatedRefresh()
  const a = new AbortController()
  const b = new AbortController()
  const starter = keeper.refresh(KEY, r.run, a.signal)
  const joiner = keeper.refresh(KEY, r.run, b.signal)
  a.abort()
  assert.equal(r.seen[0]!.aborted, false)
  b.abort()
  assert.deepEqual(await starter, { kind: 'aborted', joined: false })
  assert.deepEqual(await joiner, { kind: 'aborted', joined: true })
  assert.equal(r.seen[0]!.aborted, true, 'the last detaching caller aborts the flight')
})

test('a refresh after the flight settled starts a fresh flight', async () => {
  const keeper = new PersonaSessionKeeper({ now: () => 0 })
  const r = gatedRefresh()
  const first = keeper.refresh(KEY, r.run, undefined)
  r.finish('one')
  assert.deepEqual(await first, { kind: 'settled', result: 'one', joined: false })
  const second = keeper.refresh(KEY, r.run, undefined)
  r.finish('two')
  assert.deepEqual(await second, { kind: 'settled', result: 'two', joined: false })
  assert.equal(r.runs(), 2)
  assert.notEqual(r.seen[0], r.seen[1])
})

test('two keepers never join each other flight for the same persona key', async () => {
  const r1 = gatedRefresh()
  const r2 = gatedRefresh()
  const one = new PersonaSessionKeeper().refresh(KEY, r1.run, undefined)
  const two = new PersonaSessionKeeper().refresh(KEY, r2.run, undefined)
  r1.finish('k1')
  r2.finish('k2')
  assert.deepEqual(await Promise.all([one, two]), [
    { kind: 'settled', result: 'k1', joined: false },
    { kind: 'settled', result: 'k2', joined: false },
  ])
})
