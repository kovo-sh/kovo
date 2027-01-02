/** What an open page's answers said of its cookies (`open-page-issued-cookies.ts`), whenever and in whatever order they came. */
import assert from 'node:assert/strict'
import { mock, test } from 'node:test'
import { OpenPageIssuedCookies } from '../src/server/boundary/auth/open-page-issued-cookies.ts'
import { CREDENTIAL_PROVENANCE_BUDGET } from '../src/server/core/budgets/run-safety-budgets-auth.ts'

const URL_OF_APP = 'https://app-a.test/renew'
const answer = (setCookie: string | Promise<string>) => ({
  ...{ request: () => ({ url: () => URL_OF_APP }), status: () => 200, headers: () => ({}) },
  allHeaders: async () => ({ 'set-cookie': await setCookie }),
})
const seen = (cookies: Awaited<ReturnType<OpenPageIssuedCookies['take']>>) =>
  cookies.map(({ name, value, issuedSameSite }) => [name, value, issuedSameSite])

test('the newest value of a cookie counts, also when the headers of an older answer are read later', async () => {
  const issued = new OpenPageIssuedCookies([])
  const slow = Promise.withResolvers<string>()
  issued.onResponse(answer(slow.promise))
  issued.onResponse(answer('sid=new; Path=/; SameSite=None; Secure\nother=o; Path=/'))
  const taken = issued.take(issued.mark())
  slow.resolve('sid=old; Path=/; SameSite=Lax')
  assert.deepEqual(seen(await taken), [
    ['sid', 'new', 'None'],
    ['other', 'o', 'omitted'],
  ])
  assert.deepEqual(await issued.take(issued.mark()), [], 'a reading carries it from then on')
})

test('one value issued in two ways keeps both, so nothing attests it', async () => {
  const issued = new OpenPageIssuedCookies([])
  for (const sameSite of ['', '; SameSite=Lax', '; SameSite=Lax'])
    issued.onResponse(answer(`sid=s; Path=/${sameSite}`))
  assert.deepEqual(seen(await issued.take(0)), [
    ['sid', 's', 'omitted'],
    ['sid', 's', 'Lax'],
  ])
})

test('what is answered after the cookies were read is kept for the next reading', async () => {
  const issued = new OpenPageIssuedCookies([])
  const mark = issued.mark()
  issued.onResponse(answer('sid=late; Path=/; SameSite=Strict'))
  await issued.take(mark)
  assert.deepEqual(seen(await issued.take(issued.mark())), [['sid', 'late', 'Strict']])
})

test('the answers of the sign-in count too: one may come after its cookies were read', async () => {
  const issued = new OpenPageIssuedCookies([
    {
      ...{ method: 'GET', url: URL_OF_APP, requestHeaders: {}, status: 200 },
      responseHeaders: { 'set-cookie': 'sid=second; Path=/; SameSite=None; Secure' },
      requestBody: { kind: 'empty' },
    },
  ])
  assert.deepEqual(seen(await issued.take(issued.mark())), [['sid', 'second', 'None']])
})

test('an answer whose headers never come holds up no reading for good, and an app cannot fill the record', async t => {
  mock.timers.enable({ apis: ['setTimeout'] })
  t.after(() => mock.timers.reset())
  const { maxExchanges, settleDeadlineMs } = CREDENTIAL_PROVENANCE_BUDGET
  const issued = new OpenPageIssuedCookies([])
  issued.onResponse(
    answer(Array.from({ length: maxExchanges + 1 }, (_, n) => `c${n}=v; Path=/`).join('\n')),
  )
  issued.onResponse(answer(new Promise<string>(() => {})))
  await new Promise(done => setImmediate(done))
  const taken = issued.take(issued.mark())
  mock.timers.tick(settleDeadlineMs)
  const names = (await taken).map(({ name }) => name)
  assert.equal(names.length, maxExchanges)
  assert.equal(names[0], 'c1', 'the oldest went')
})
