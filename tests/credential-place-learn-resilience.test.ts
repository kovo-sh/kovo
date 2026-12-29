/**
 * Requests that share one question to the app (`CredentialPlaces.learn`) share its answer, never each other's troubles: an
 * error or a cancellation stays with the request that asked, a hold never waits for a question asked outside it, and an
 * answer that is no verdict is not remembered.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  type AskerGone,
  type CredentialAnswer,
  CredentialPlaces,
  type CredentialRead,
  type LearnedPlace,
  learnPlace,
} from '../src/server/boundary/auth/credential-place.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import {
  isJarBudgetExhausted,
  JAR_BUDGET_EXHAUSTED,
} from '../src/server/boundary/transport/broker-jar-policy.ts'
import { BrokerDenied } from '../src/server/boundary/transport/broker-types.ts'

const RUN = 'run-learn'
const URL_A = new URL('https://app-a.test/admin/api/me')
const PERSONA = { id: 'p-ada', authKind: 'login' } as unknown as ResolvedPersona
const LEARNED: LearnedPlace = { kind: 'learned', place: 'cookie', answers: [] }

type Ask = () => Promise<LearnedPlace | AskerGone>

function pageOf() {
  const places = new CredentialPlaces()
  const learn = (ask: Ask, hold: string | null = null, deadline = new AbortController().signal) =>
    places.learn(
      { runKey: RUN, persona: PERSONA, url: URL_A },
      { credential: 'c1', hold },
      deadline,
      ask,
    )
  return { places, learn }
}
/** A question whose answer the test gives. */
function openQuestion() {
  const { promise, resolve, reject } = Promise.withResolvers<LearnedPlace | AskerGone>()
  return { ask: () => promise, resolve, reject }
}
const never: Ask = () => assert.fail('the app is not asked again')

/** An app that takes the cookie alone; `fails` answers in place of its first reads. */
function cookieApp(...fails: (CredentialRead | null)[]) {
  const reads: CredentialAnswer['sent'][] = []
  const ask: Ask = () =>
    learnPlace({ sent: 'both', status: 401 }, async sent => {
      reads.push(sent)
      if (fails.length > 0) return fails.shift()!
      return { status: sent === 'cookie' ? 200 : 401, expired: sent !== 'cookie' }
    })
  return { ask, reads }
}

test('a session limit met by the one that asks is its own error; those that wait keep their refusal', async () => {
  const { learn } = pageOf()
  const question = openQuestion()
  const first = learn(question.ask)
  const second = learn(never)
  question.reject(new BrokerDenied('no more sessions', JAR_BUDGET_EXHAUSTED))
  await assert.rejects(first, isJarBudgetExhausted)
  assert.deepEqual(await second, { kind: 'unanswered' })
  assert.deepEqual(await learn(async () => LEARNED), LEARNED, 'a later request asks')
})

test('when the one that asks is cancelled, one that waits asks and gets the answer', async () => {
  const { learn } = pageOf()
  const question = openQuestion()
  const first = learn(question.ask)
  const second = learn(async () => LEARNED)
  question.resolve({ kind: 'asker_gone' })
  assert.deepEqual(await first, { kind: 'unanswered' })
  assert.deepEqual(await second, LEARNED)
})

test('a request with a hold asks by itself while a question outside that hold is open', async () => {
  const { learn } = pageOf()
  const outside = openQuestion()
  const first = learn(outside.ask)
  const inside = openQuestion()
  const holder = learn(inside.ask, 'hold-2')
  const sibling = learn(never, 'hold-2')
  const later = learn(never)
  inside.resolve(LEARNED)
  // The first question is still open: none of these waited for it.
  assert.deepEqual(await Promise.all([holder, sibling, later]), [LEARNED, LEARNED, LEARNED])
  outside.resolve({ kind: 'asker_gone' })
  assert.deepEqual(await first, { kind: 'unanswered' })
  assert.deepEqual(await learn(never, 'hold-3'), LEARNED, 'an answer that is there serves a hold')
})

test('a question that ends after a newer one replaced it changes nothing that is known of the page', async () => {
  const token: LearnedPlace = { kind: 'learned', place: 'token', answers: [] }
  const ends: ((older: ReturnType<typeof openQuestion>) => void)[] = [
    older => older.resolve(LEARNED),
    older => older.resolve({ kind: 'asker_gone' }),
    older => older.reject(new Error('its own trouble')),
  ]
  for (const end of ends)
    for (const newerIsOpen of [false, true]) {
      const { places, learn } = pageOf()
      const known = () => places.at(RUN, PERSONA, 'GET', URL_A)
      const older = openQuestion()
      const first = learn(older.ask).catch(() => null)
      const newer = openQuestion()
      const holder = learn(newer.ask, 'hold-2')
      if (!newerIsOpen) {
        newer.resolve(token)
        await holder
      }
      const before = known()
      end(older)
      await first
      assert.deepEqual(known(), before)
      const later = learn(never)
      newer.resolve(token)
      assert.deepEqual(await Promise.all([holder, later]), [token, token])
      assert.deepEqual(known(), { place: 'token', from: 'app' })
    }
})

for (const [name, answer] of [
  ['no answer', null],
  ['a 408', { status: 408, expired: false }],
  ['a 429', { status: 429, expired: false }],
  ['a 503', { status: 503, expired: false }],
] as const)
  test(`${name} to the question is shared by those that wait, and the next request asks again`, async () => {
    const { places, learn } = pageOf()
    const app = cookieApp(answer)
    const [first, second] = await Promise.all([learn(app.ask), learn(never)])
    assert.equal(first.kind, 'undecided')
    assert.equal(second, first)
    const tried = places.answersAt(RUN, PERSONA, URL_A, 'c1').map(({ status }) => status)
    assert.deepEqual(tried, answer === null ? [401] : [401, answer.status], 'still told to a check')
    const again = await learn(app.ask)
    assert.equal(again.kind === 'learned' && again.place, 'cookie')
    assert.deepEqual(app.reads, ['cookie', 'cookie', 'nothing'])
    assert.equal(await learn(never), again)
  })

test('a failure of the signed-out read is no verdict either', async () => {
  const { learn } = pageOf()
  const app = cookieApp({ status: 200, expired: false }, { status: 503, expired: false })
  assert.equal((await learn(app.ask)).kind, 'undecided')
  assert.equal((await learn(app.ask)).kind, 'learned')
})

test('a page that refuses every credential, or is open to everyone, is asked about once', async () => {
  for (const status of [401, 200]) {
    const { learn } = pageOf()
    const ask: Ask = () =>
      learnPlace({ sent: 'both', status: 401 }, async () => ({ status, expired: status === 401 }))
    const first = await learn(ask)
    assert.equal(first.kind, 'undecided')
    assert.equal(await learn(never), first)
  }
})
