/**
 * What a sign-in browser of Kovo's may ask of the lab's Firestore (`lab-firestore-service.ts`), without a browser: the production
 * route and the judge of a sign-in page's requests, against the real sign-in service and Kovo's real Firestore server, in front of
 * a stand-in for Google's emulator. Whatever is refused is counted where it would have arrived. In a real browser:
 * `tests/ui/firestore-sign-in-pages.test.ts`. What it may change: `tests/firestore-own-record.test.ts`. The pages of a scan:
 * `tests/firestore-scan-pages.test.ts`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { SignInCustodyGate } from '../src/server/boundary/auth/form-login-write-guard.ts'
import {
  readSignInRequest,
  type SignInRequest,
} from '../src/server/boundary/auth/sign-in-write-surface.ts'
import {
  ListenChannel,
  readServerWords,
} from '../src/server/boundary/egress/lab-firestore-listening.ts'
import { askedAtFirestore } from '../src/server/boundary/egress/lab-firestore-service.ts'
import { asRawCallerHeaders } from '../src/server/core/http/header-planes.ts'
import { ADA, BOB } from './helpers/firebase-sign-in-lab.ts'
import {
  type Asked,
  bearer,
  changeWas,
  channel,
  DATABASE,
  DOCUMENTS,
  get,
  HOST,
  idIn,
  line,
  LISTEN,
  listens,
  NOTE,
  opens,
  ORIGIN,
  post,
  startLab,
  waits,
} from './helpers/firestore-asks.ts'

const { CALLS }: any = await import('../packages/cli/assets/lab-firestore/calls.mjs' as string)

describe("a sign-in browser at the lab's Firestore", () => {
  test('its token counts in the one place of each form, and without one the page is a visitor', async t => {
    const { browser, firestore } = await startLab(t)
    const { send, signIn } = browser()
    const batch = { documents: [NOTE] }
    const query = { structuredQuery: { from: [{ collectionId: 'kc_open' }] } }
    const count = { structuredAggregationQuery: { ...query, aggregations: [{ count: {} }] } }
    const reads = (headers: object): [string, Asked][] => [
      ['get', get(`${HOST}/v1/${NOTE}`, headers)],
      ['list', get(`${DOCUMENTS}/kc_open?pageSize=5`, headers)],
      ['runQuery', post(`${DOCUMENTS}:runQuery`, query, headers)],
      ['batchGet', post(`${DOCUMENTS}:batchGet`, batch, headers)],
      ['runAggregationQuery', post(`${DOCUMENTS}:runAggregationQuery`, count, headers)],
    ]
    const askedAs = async (asked: Asked): Promise<string> => {
      const { log } = firestore
      log.length = 0
      const { code, text } = await send(asked)
      assert.equal(code, 'answered', text)
      return /who=(\w+)/.exec(log.join())?.[1] ?? assert.fail(asked.url)
    }
    for (const [name, asked] of reads({})) assert.equal(await askedAs(asked), 'visitor', name)
    assert.equal(await askedAs(opens({})), 'visitor')
    const token = await signIn()
    for (const [name, asked] of reads(bearer(token)))
      assert.equal(await askedAs(asked), 'user', name)
    const first = 'X-Goog-Api-Client:gl-js/ fire/13.5.1\r\n'
    assert.equal(await askedAs(opens({ inForm: [first + line(token)] })), 'user')
    assert.equal(await askedAs(opens({ inAddress: [first + line(token)] })), 'user')

    const { text } = await send(get(`${HOST}/v1/${NOTE}`, bearer(token)))
    assert.equal(JSON.parse(text).fields.t.stringValue, 'Ada L.')
    const [last] = firestore.arrived.slice(-1)
    assert.equal(last?.headers.origin, ORIGIN.origin, 'a page reads no answer without it')
  })

  test('it listens by short answers through a channel of its own, whatever the page asks for', async t => {
    const { browser, arrived, put } = await startLab(t)
    const { send, signIn } = browser()
    const id = idIn((await send(opens({ inForm: [line(await signIn())] }))).text)
    const numbers = (text: string) =>
      [...text.matchAll(/\[(\d+),\[/g)].map(([, one]) => Number(one))
    let seen = 0
    const until = async (words: string): Promise<void> => {
      for (let heard = ''; !heard.includes(words);) {
        const { status, text } = await send(waits(id, seen))
        assert.equal(status, 200, text)
        heard += text
        seen = Math.max(seen, ...numbers(text))
      }
    }
    await until('Ada L.')
    const waiting = until('Ada Lovelace')
    await put('kc_notes/ada', { owner: { stringValue: 'ada' }, t: { stringValue: 'Ada Lovelace' } })
    await waiting
    const asked = arrived.filter(({ method }) => method === 'GET')
    assert.ok(asked.length >= 2)
    for (const { path } of asked) {
      const { searchParams } = new URL(path, HOST)
      assert.deepEqual([searchParams.getAll('CI'), searchParams.getAll('SID')], [['1'], [id]])
    }
    const more = { count: '1', ofs: '1', req0___data__: JSON.stringify({ removeTarget: 2 }) }
    const says = post(
      channel(id, { RID: '2', AID: String(seen) }),
      String(new URLSearchParams(more)),
    )
    assert.equal((await send(says)).status, 200)
    assert.equal((await send(post(channel(id, { RID: '3', TYPE: 'terminate' }), ''))).status, 200)
    assert.deepEqual((await send(waits(id, seen))).status, 400, 'the server let the channel go')
  })

  test('nothing else arrives there, each time with a reason that holds no secret', async t => {
    const { browser, arrived, rig } = await startLab(t)
    const { send, signIn } = browser()
    const token = await signIn()
    const id = idIn((await send(opens({ inForm: [line(token)] }))).text)
    // The same account in another browser, and another account.
    rig.pass(1)
    const others: string[] = []
    for (const { email, password } of [ADA, BOB])
      others.push((await rig.signIn(email, password)).body.idToken)
    assert.ok(!others.includes(token))
    const elsewhere = idIn((await browser().send(opens({}))).text)
    const NOT_GIVEN = /^the token in it was not an ID token that .* had given this browser$/
    const TWO = /^it had more than one token/
    const ELSEWHERE = /^it had a (?:password or a )?token outside the one place/
    const NOT_OPENED = /^it named a channel that this browser had not opened$/
    const OTHER =
      /^Kovo lets a page only read, listen and write the account's own record in Firestore during a sign-in, and this was /
    const refuses: [string, Asked, RegExp][] = []
    const add = (what: string, reason: RegExp, ...asked: Asked[]) =>
      asked.forEach((one, i) => refuses.push([`${what} ${i}`, one, reason]))

    for (const other of [...others, 'made-up', '', `${token}x`, `${token}, ${token}`])
      add(
        ...(['a token of somebody else', NOT_GIVEN] as const),
        opens({ inForm: [line(other)] }),
        opens({ inAddress: [line(other)] }),
        get(`${HOST}/v1/${NOTE}`, bearer(other)),
      )
    add(
      ...(['a spelling only some readers take', NOT_GIVEN] as const),
      opens({ inForm: [`Authorization :Bearer ${token}\r\n`] }),
      opens({ inForm: [`X-Other:a\nAuthorization:Bearer ${token}\r\n`] }),
      opens({ inAddress: [` authorization:Bearer ${others[0]}\r\n`] }),
      get(`${HOST}/v1/${NOTE}`, { authorization: token }),
      get(`${HOST}/v1/${NOTE}`, { authorization: 'Bearer owner' }),
    )
    for (const second of [token, others[0] ?? ''])
      add(
        ...(['a second token', TWO] as const),
        opens({ inForm: [line(token) + line(second)] }),
        opens({ inForm: [line(token), line(second)] }),
        opens({ inForm: [line(token)], inAddress: [line(second)] }),
        opens({ inForm: [line(token)], headers: bearer(second) }),
        opens({ inAddress: [line(token)], headers: bearer(second) }),
        get(
          `${HOST}/v1/${NOTE}?${new URLSearchParams({ $httpHeaders: line(second) })}`,
          bearer(token),
        ),
      )
    add(
      ...(['a token elsewhere', ELSEWHERE] as const),
      opens({ headers: bearer(token) }),
      opens({ inForm: [line(token)], query: { access_token: others[0] ?? '' } }),
      get(`${HOST}/v1/${NOTE}?$oauth_token=${token}`),
      get(`${HOST}/v1/${NOTE}?${new URLSearchParams({ $httpHeaders: line(token) })}`),
      opens({ inForm: [`X-Note:${token}\r\n`] }),
      opens({ message: listens({ labels: { a: token } }) }),
      { ...waits(id), headers: bearer(token) },
      waits(id, 0, { $httpHeaders: line(token) }),
      post(
        channel(id, { RID: '2' }),
        String(new URLSearchParams({ count: '0', headers: line(token) })),
      ),
    )
    const where = (value: string) => ({
      structuredQuery: {
        from: [{ collectionId: 'kc_open' }],
        where: {
          fieldFilter: { field: { fieldPath: 'a' }, op: 'EQUAL', value: { stringValue: value } },
        },
      },
    })
    const target = { parent: `${DATABASE}/documents`, ...where(ADA.password) }
    const filter = JSON.stringify({ database: DATABASE, addTarget: { targetId: 2, query: target } })
    const spelled = `\\u${ADA.password.charCodeAt(0).toString(16).padStart(4, '0')}${ADA.password.slice(1)}`
    add(
      ...(['the password', ELSEWHERE] as const),
      opens({ inForm: [line(token)], message: filter }),
      opens({ message: filter.replace(ADA.password, spelled) }),
      post(
        channel(id, { RID: '2' }),
        String(new URLSearchParams({ count: '1', ofs: '1', req0___data__: filter })),
      ),
      post(`${DOCUMENTS}:runQuery`, where(ADA.password), bearer(token)),
      post(
        `${DOCUMENTS}:runQuery`,
        JSON.stringify(where(ADA.password)).replace(ADA.password, spelled),
      ),
      get(`${DOCUMENTS}/kc_open/${ADA.password}`),
      get(
        `${DOCUMENTS}/kc_open/%${ADA.password.charCodeAt(0).toString(16)}${ADA.password.slice(1)}`,
      ),
      get(`${HOST}/v1/projects/${ADA.password}/databases/(default)/documents/kc_open/a`),
      get(`${DOCUMENTS}/kc_open/a`, { 'x-note': ADA.password }),
      opens({ inAddress: [`X-Note:${ADA.password}\r\n`] }),
      waits(id, 0, { zx: ADA.password }),
    )
    for (const foreign of [elsewhere, 'made-up'])
      add(
        ...(['a channel of another browser', NOT_OPENED] as const),
        waits(foreign),
        post(channel(foreign, { RID: '2' }), 'count=0&ofs=0'),
        post(channel(foreign, { RID: '3', TYPE: 'terminate' }), ''),
      )
    const writes = { writes: [{ delete: NOTE }] }
    const inForm = [line(token)]
    const later = (said: object) =>
      post(
        channel(id, { RID: '2' }),
        String(new URLSearchParams({ count: '0', req7___data__: JSON.stringify(said) })),
      )
    const foreignNote = `${DATABASE}/documents/kc_notes/bob`
    add(
      ...(['another change', changeWas(/was another change \(.+\)/)] as const),
      post(opens({}).url.replace('Listen', 'Write'), opens({ inForm }).body),
      opens({ inForm, message: listens({ writes: [] }) }),
      later(writes),
      ...['batchWrite', 'write', 'beginTransaction'].map(word =>
        post(`${DOCUMENTS}:${word}`, writes, bearer(token)),
      ),
      { ...get(`${HOST}/v1/${NOTE}`, bearer(token)), method: 'DELETE' },
    )
    add(
      ...(['a delete', changeWas(/would have deleted a document in kc_notes/)] as const),
      post(`${DOCUMENTS}:commit`, writes, bearer(token)),
    )
    add(
      ...([
        'another document',
        changeWas(/was for another document in kc_(?:open|notes)/),
      ] as const),
      post(`${DOCUMENTS}/kc_open`, { fields: {} }, bearer(token)),
      { ...post(`${HOST}/v1/${foreignNote}`, { fields: {} }, bearer(token)), method: 'PATCH' },
    )
    add('a channel for reading', NOT_OPENED, get(waits(id).url.replace('Listen', 'Write')))
    add(
      ...(['another call', OTHER] as const),
      ...['rollback', 'listCollectionIds', 'nothing'].map(word =>
        post(`${DOCUMENTS}:${word}`, {}, bearer(token)),
      ),
      ...['transaction', 'newTransaction', 'new_transaction'].map(word =>
        post(`${DOCUMENTS}:batchGet`, { documents: [NOTE], [word]: {} }, bearer(token)),
      ),
      get(`${HOST}/v1/${NOTE}?transaction=AA`),
      get(`${HOST}/v1/${NOTE}?newTransaction.readOnly.readTime=AA`),
      opens({ message: listens({ 'made-up': 1 }) }),
      opens({ message: listens({ streamToken: '' }) }),
      opens({ message: '[]' }),
      { ...waits(id), method: 'DELETE' },
      { ...get(channel(id, { TYPE: 'terminate' })), method: 'PUT' },
      get(`${HOST}/`),
      get(`${LISTEN}?VER=8&RID=rpc`),
      post(`${channel(id, { RID: '2' })}&SID=${elsewhere}`, 'count=0&ofs=0'),
      post(`${DOCUMENTS.replace('/v1/', '/v1beta1/')}:runQuery`, {}),
      post(`${DOCUMENTS}/kc_open/a%3Acommit`.replace('/kc_open/a', ''), writes),
      { ...opens({}), method: 'PUT' },
    )

    const before = arrived.length
    for (const [what, asked, reason] of refuses) {
      const { status, code, text } = await send(asked)
      assert.deepEqual([status, code], [0, 'sign_in_service_refused'], `${what}: ${text}`)
      assert.match(text, reason, what)
      assert.ok(![ADA.password, 'eyJ', 'made-up'].some(secret => text.includes(secret)), what)
    }
    assert.equal(arrived.length, before)
    t.diagnostic(`${refuses.length} requests refused`)

    for (const asked of [opens({}), opens({ inForm: [line(token)] }), get(`${HOST}/v1/${NOTE}`)])
      assert.match(
        (await browser({ kind: 'no_account' }).send(asked)).text,
        /^only a page that Kovo/,
      )
    assert.equal(arrived.length, before)
    // Nothing of that took anything away.
    assert.equal((await send(get(`${HOST}/v1/${NOTE}`, bearer(token)))).status, 200)
    assert.equal((await send(waits(id))).status, 200)
  })

  test('a page waits for a target until the server completes, refuses or loses it, by nothing but its word', async t => {
    const { send, signIn, listening } = (await startLab(t)).browser()
    const target = (id: number, path: string) => ({
      addTarget: { targetId: id, documents: { documents: [`${DATABASE}/documents/${path}`] } },
    })
    const message = (id: string, first: number, ...said: object[]) =>
      post(
        channel(id, { RID: '2', AID: '0' }),
        String(
          new URLSearchParams({
            ...{ count: String(said.length), ofs: String(first) },
            ...Object.fromEntries(said.map((one, i) => [`req${i}___data__`, JSON.stringify(one)])),
          }),
        ),
      )
    const id = idIn((await send(opens({ inForm: [line(await signIn())] }))).text)
    const wait = waits(id)
    const awaits = () => listening.awaitedBy('GET', wait.url)?.map(({ target }) => target)
    let seen = 0
    const hear = async (): Promise<void> => {
      const { text } = await send(waits(id, seen))
      seen = Math.max(seen, ...[...text.matchAll(/\[(\d+),\[/g)].map(([, one]) => Number(one)))
    }
    const settles = async (): Promise<void> => {
      while (awaits()?.length !== 0) await hear()
    }
    assert.deepEqual(awaits(), [2])
    assert.equal(listening.awaitedBy('POST', wait.url), null, 'only the request that waits')
    assert.equal(listening.awaitedBy('GET', `${HOST}/v1/${NOTE}`), null)
    await settles()
    // One is added to an open channel; the message comes twice, and counts once.
    const adds = message(id, 1, target(4, 'kc_open/a'))
    await send(adds)
    assert.deepEqual(awaits(), [4])
    await settles()
    await send(adds)
    assert.deepEqual(awaits(), [])
    // The rules refuse it: that is an answer.
    await send(message(id, 2, target(6, 'kc_secret/a')))
    assert.deepEqual(awaits(), [6])
    await settles()
    // Let go and asked for again at once, under its number: what is said of the first one completes no second one.
    await send(message(id, 3, { removeTarget: 4 }, target(4, 'kc_open/b')))
    assert.deepEqual(awaits(), [4])
    await settles()
    await send(message(id, 5, target(8, 'kc_open/c')))
    await send(post(channel(id, { RID: '3', TYPE: 'terminate' }), ''))
    assert.deepEqual([awaits(), listening.awaited()], [[], []], 'the channel ended')
  })

  test('a request that waits for news ends with the session', async t => {
    const { browser } = await startLab(t)
    const { send, end } = browser()
    const id = idIn((await send(opens({}))).text)
    let seen = 0
    // Until the server has nothing more to say.
    let answer = send(waits(id, seen))
    for (;;) {
      const heard = await Promise.race([
        answer,
        new Promise<null>(done => setTimeout(done, 300, null)),
      ])
      if (heard === null) break
      seen = Math.max(...[...heard.text.matchAll(/\[(\d+),/g)].map(([, one]) => Number(one)))
      answer = send(waits(id, seen))
    }
    end()
    assert.equal((await answer).code, 'aborted')
  })
})

test('what the server says of a target the page let go completes no later one with its number', () => {
  const channel = new ListenChannel()
  const piece = (...messages: [number, unknown][]) => {
    const text = JSON.stringify(messages.map(([number, said]) => [number, [said]]))
    return `${text.length}\n${text}`
  }
  const change = (type: string, targetIds?: number[], more = {}) => ({
    targetChange: { targetChangeType: type, ...(targetIds ? { targetIds } : {}), ...more },
  })
  const awaits = (...pieces: string[]) => {
    channel.hears(readServerWords(pieces.join('')))
    return channel.awaited().map(({ target }) => target)
  }
  const adds = (targetId: number) => ({ addTarget: { targetId } })
  const page = [adds(2), { removeTarget: 2 }, adds(2), adds(4)]
  channel.says(page.map((said, number) => ({ number, said, text: JSON.stringify(said) })))
  const cause = { cause: { code: 7 } }
  assert.deepEqual(awaits(piece([1, change('ADD', [2])], [2, change('CURRENT', [2])])), [2, 4])
  assert.deepEqual(awaits(piece([3, change('REMOVE', [2], cause)])), [2, 4])
  const letGo = piece([4, change('REMOVE', [2])])
  assert.deepEqual(awaits(letGo, letGo), [2, 4], 'told twice, it counts once')
  assert.deepEqual(awaits(piece([5, change('NO_CHANGE')], [6, change('CURRENT', [2])])), [4])
  assert.deepEqual(awaits(`99\n${letGo}`), [4], 'a cut piece says nothing')
  assert.deepEqual(awaits(piece([7, 'close'])), [])
})

test("every call of the lab's own table is a read, a change or another one, as the table says", () => {
  const places = { document: '/a/b', collection: '/a', database: '', parent: '' } as const
  for (const [name, call] of Object.entries<any>(CALLS)) {
    const place = places[call.place as keyof typeof places]
    const url = new URL(DOCUMENTS + place + (call.verb === null ? '' : `:${call.verb}`))
    const why = askedAtFirestore(call.method, url)
    // A page begins a transaction to save something in it.
    if (name === 'delete' || name === 'beginTransaction')
      assert.match(
        why.kind === 'refused' ? why.reason : '',
        changeWas(new RegExp(`was another change \\(${name}\\)`)),
      )
    else if (call.onlyAdministrator)
      assert.match(why.kind === 'refused' ? why.reason : '', new RegExp(`and this was ${name}$`))
    else assert.deepEqual(why, { kind: call.changes ? 'change' : 'read' }, name)
  }
})

test('a read passes in every phase of a sign-in, only from a script of the app, and nothing waits for it', async () => {
  const gate = new SignInCustodyGate({ allowLocalLab: true })
  let hops = 0
  const asks = async (
    { url, method, headers = {}, body }: Asked,
    target: SignInRequest['target'] = 'subresource',
  ) => {
    const ruling = await gate.onBeforeRequest(
      await readSignInRequest({
        ...{
          id: `hop-${++hops}`,
          method,
          url: new URL(url),
          target,
          destination: 'account_service',
        },
        headers: asRawCallerHeaders(headers),
        body: body === undefined ? { kind: 'none' } : { kind: 'bytes', bytes: Buffer.from(body) },
        sentBy: 'app_page',
        declaredHeaders: { operator: asRawCallerHeaders({}), lab: [] },
      }),
    )
    return ruling.kind === 'refuse' ? ruling : 'sent'
  }
  const change = post(`${DOCUMENTS}:commit`, { writes: [] })
  // None of them is ever answered here.
  const reads = async () => {
    const plain = get(`${HOST}/v1/${NOTE}`, bearer('t'))
    for (const asked of [opens({}), waits('its-id'), plain, post(`${DOCUMENTS}:runQuery`, {})]) {
      assert.equal(await asks(asked), 'sent')
      for (const target of ['page_navigation', 'foreign_navigation', 'foreign_script'] as const) {
        const ruled = await asks(asked, target)
        assert.ok(ruled !== 'sent' && ruled.reason.startsWith('no script of the app'), target)
      }
    }
    const signed = await asks(get(plain.url, { 'x-api-key': 'k' }))
    assert.ok(signed !== 'sent' && signed.reason.startsWith('it was signed with a credential'))
  }
  await reads()
  gate.beginAnonymous()
  await reads()
  const { over } = await gate.withSubmit(
    { kind: 'secret', typed: ADA.password, account: ADA.email },
    60_000,
    async step => {
      await reads()
      const ruled = await asks(change)
      assert.ok(ruled !== 'sent')
      assert.match(ruled.reason, changeWas(/the account had not signed in yet/))
      assert.equal(ruled.lostSignIn, ruled.reason)
      return step
    },
  )
  assert.ok(over.aborted, 'the step did not wait for their answers')
  await reads()
  gate.markSignedIn()
  await reads()
  const ruled = await asks(change)
  assert.ok(ruled !== 'sent' && ruled.lostSignIn === null)
  assert.match(ruled.reason, changeWas(/the sign-in was over/))
})
