/**
 * Whose limit answered a retest's password guesses with a 429: the guessed account's, or one that leaves it open. Real: the
 * check and its message, the accounts of the project, and the broker that sends a retest's requests. The app is the only
 * stand-in (`helpers/verify-fix-scan.ts`).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { test } from 'node:test'
import { roundEphemeralJarSessionKey } from '../src/server/broker-session-isolation.ts'
import {
  signInLimitDoubtOf,
  type SentRequest,
} from '../src/server/verify/coding-prove/retest-sign-in-limit.ts'
import { retestReasonText } from '../src/server/verify/replay/retest-broker-request.ts'
import { EMAIL, PASSWORD, REQUEST_LIMIT, scanOf } from './helpers/verify-fix-scan.ts'

type Scan = Awaited<ReturnType<typeof scanOf>>

/** Guesses passwords of `EMAIL` until the app is past its limit, as a retest does, and asks whose limit it is. */
async function whoseLimit({ app, sendersOf }: Scan, finding: string) {
  const { send, personas, endSession } = sendersOf(finding).retest
  const session = `guesses:${randomUUID()}`
  const signIns: SentRequest[] = []
  for (const password of [
    'wrong-1',
    'wrong-2',
    'wrong-3',
    'wrong-4',
    'wrong-5',
    'wrong-6',
    PASSWORD,
  ]) {
    const req = {
      ...{ method: 'POST', url: `${app.origin}/login`, hopCustody: 'isolated_prove' as const },
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ email: EMAIL, password }).toString(),
      session: roundEphemeralJarSessionKey(session, 'closure'),
      round: { kind: 'round' as const, session },
      rawRateLimitProbe: true as const,
    }
    const { status } = await send('anonymous', req, AbortSignal.timeout(4_000))
    const exchangeId = `guess-${signIns.length}`
    signIns.push({ exchangeId, operation: 'POST /login', persona: 'anonymous', req, status })
  }
  assert.equal(signIns.at(-2)?.status, 429)
  app.hits.length = 0
  const limit = { signIns, send, personas, endSession, timeoutMs: undefined }
  const doubt = await signInLimitDoubtOf(limit)
  const answers = app.hits.filter(h => h.line.startsWith('POST')).map(h => h.line.slice(-3))
  return { doubt, answers, text: doubt && retestReasonText(`retest_limit_${doubt}`) }
}

test('only refused, taken, taken, refused shows a limit of the guessed account', async t => {
  const scan = await scanOf(t)
  // Any saved proof will do: the senders take only the address of the app from it.
  const finding = await scan.confirm(REQUEST_LIMIT)
  scan.app.state.isSignInLimited = true
  const ask = (by: typeof scan.app.state.signInLimit) => {
    scan.app.resetLimits()
    scan.app.state.signInLimit = by
    return whoseLimit(scan, finding)
  }
  const freed = await ask('address_frees_one_place')
  assert.deepEqual([freed.doubt, freed.answers], ['shared', ['429', '200', '429']])
  assert.match(freed.text ?? '', /a guess for another account/)
  const own = await ask('account')
  assert.deepEqual([own.doubt, own.answers], [null, ['429', '200', '200', '429']])
  assert.equal((await ask('address')).doubt, 'shared')
  assert.equal((await ask('cookie')).doubt, 'ends_with_session')
  assert.equal((await ask('address_until_next_account')).doubt, 'unclear')
  assert.equal((await ask('account_others_broken')).doubt, 'unclear')
})

/** What the project holds, and what the user reads. */
const NO_COMPARISON = {
  'one account of the sign-in': [{ hasOneSignIn: true }, 'no_second_account', /Add one/],
  'two accounts, and none has the guessed name': [
    { memberEmail: 'renamed@app-a.example' },
    'guessed_name_unknown',
    /no account of the project.*Adding another account does not help/,
  ],
} as const

for (const [name, [project, expected, message]] of Object.entries(NO_COMPARISON))
  test(`the project holds ${name}: the message says what is missing`, async t => {
    const scan = await scanOf(t, project)
    const finding = await scan.confirm(REQUEST_LIMIT)
    scan.app.state.isSignInLimited = true
    const { doubt, answers, text } = await whoseLimit(scan, finding)
    assert.deepEqual([doubt, answers], [expected, []])
    assert.match(text ?? '', message)
  })
