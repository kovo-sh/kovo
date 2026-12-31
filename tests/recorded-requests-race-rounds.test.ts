/** The steps of a finding keep every lab copy of the last proof round: a race sends its requests at once on one, one by one on the next. */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  lastRoundOf as lastRound,
  type RecordedRequest,
} from '../src/server/app/export/reproduction/recorded-requests.ts'
import { requestStepsOf } from '../src/server/app/export/reproduction/request-steps.ts'
import { redactorOf } from '../src/server/app/export/reproduction/shown-text.ts'

const clean = redactorOf({ zdr: false, secrets: [] })
const lastRoundOf = (requests: readonly RecordedRequest[]) => lastRound(requests, clean.hides)

let clock = 0

/** One request on a lab copy; `together`: it starts while the one before it still runs. */
function sent(
  forkId: string,
  op: string,
  given: { status?: number; together?: boolean } = {},
): RecordedRequest {
  const [method = '', pathname = ''] = op.split(' ')
  const startedAt = given.together ? clock - 5 : clock + 1
  clock = startedAt + 10
  return {
    ...{ id: `x${clock}`, account: 'writer', method, origin: 'http://127.0.0.1:4310' },
    ...{ pathAndQuery: pathname, pathname, headers: {}, body: null, sent: [] },
    ...{ status: given.status ?? 200, location: null, mediaType: 'application/json' },
    ...{ answer: '{}', answerSha: 'sha', startedAt, endedAt: clock, forkId, isControl: false },
    productionOrigin: null,
  }
}

const SPEND = 'POST /wallet/spend'
const READ = 'GET /wallet'

const burst = (fork: string, statuses: readonly [number, number] = [200, 200]) => [
  sent(fork, READ),
  sent(fork, SPEND, { status: statuses[0] }),
  sent(fork, SPEND, { status: statuses[1], together: true }),
  sent(fork, READ),
]
const serial = (fork: string) => [
  sent(fork, READ),
  sent(fork, SPEND),
  sent(fork, SPEND, { status: 409 }),
  sent(fork, READ),
]
const forksOf = (requests: readonly RecordedRequest[]) => [...new Set(requests.map(r => r.forkId))]

test('a race keeps the simultaneous requests of its last round beside the serial control', () => {
  const round = lastRoundOf([...burst('a1'), ...serial('b1'), ...burst('a2'), ...serial('b2')])
  assert.deepEqual(forksOf(round), ['a2', 'b2'])
  const proof = { storesContent: false, computes: false }
  const texts = requestStepsOf(round, proof, clean).map(s => s.text)
  assert.ok(
    texts.some(t => t.includes('2 times, all at the same time')),
    texts.join('\n'),
  )
  assert.ok(
    texts.some(t => t.includes('2 times, one after the other')),
    texts.join('\n'),
  )
})

test('a race with a control in each order keeps all three copies, whichever simultaneous request won', () => {
  const round = lastRoundOf([
    ...[...burst('a1', [200, 409]), ...serial('b1'), ...serial('c1')],
    ...[...burst('a2', [409, 200]), ...serial('b2'), ...serial('c2')],
  ])
  assert.deepEqual(forksOf(round), ['a2', 'b2', 'c2'])
})

test('copies that do not repeat each other are all kept', () => {
  const once = [...burst('a1'), ...serial('b1')]
  assert.deepEqual(lastRoundOf(once), once)
  const uneven = [...once, ...serial('b2')]
  assert.deepEqual(lastRoundOf(uneven), uneven)
})

test('a proof with one copy per round is still reduced to its last round', () => {
  assert.deepEqual(forksOf(lastRoundOf([...serial('b1'), ...serial('b2')])), ['b2'])
})
