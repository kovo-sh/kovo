/**
 * What a page may change in the lab's Firestore while Kovo signs an account in (`lab-firestore-changes.ts`): the account's own record.
 * Without a browser: the production route against the real sign-in service and Kovo's real Firestore server, in front of a stand-in for
 * Google's emulator. Whatever is refused is counted where it would have arrived. When the sign-in may change anything at all, judges
 * the gate in `tests/firestore-sign-in-rules.test.ts`; in a real browser: `tests/ui/firestore-sign-in-pages.test.ts`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { ADA, WEB_KEY } from './helpers/firebase-sign-in-lab.ts'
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
  NOTE,
  opens,
  post,
  startLab,
} from './helpers/firestore-asks.ts'

const WRITE = LISTEN.replace('Listen', 'Write')
const documentAt = (path: string): string => `${DATABASE}/documents/${path}`
const updates = (path: string, t = 'new') => ({
  update: { name: documentAt(path), fields: { t: { stringValue: t } } },
})
/** The first request of a channel for changes. It only greets. */
const opensWrite = (token: string, said: object = { database: DATABASE }): Asked => {
  const { url, body } = opens({ inForm: [line(token)], message: JSON.stringify(said) })
  return post(url.replace(LISTEN, WRITE), body)
}
const inWrite = (id: string, more: Record<string, string>) =>
  channel(id, more).replace(LISTEN, WRITE)
/** One message of the page in that channel. */
const says = (id: string, number: number, writes: unknown, more: object = {}): Asked => {
  const said = JSON.stringify({ streamToken: 'MA==', writes, ...more })
  const form = { count: '1', ofs: String(number), req0___data__: said }
  return post(inWrite(id, { RID: '2', AID: '0' }), String(new URLSearchParams(form)))
}
const leaves = (id: string): Asked => post(inWrite(id, { RID: '9', TYPE: 'terminate' }), '')

describe("a change of the account's own record during a sign-in", () => {
  test('leaves in each of the four forms, and the record is there', async t => {
    const { browser, firestore } = await startLab(t)
    const { send, signIn, endsChanges } = browser()
    const headers = bearer(await signIn())
    const now = () => firestore.emulator.fieldsOf('kc_signed/ada')?.t?.stringValue
    const fields = (t: string) => ({ fields: { t: { stringValue: t } } })
    const merges = { updateMask: { fieldPaths: ['t'] }, currentDocument: { exists: true } }
    const seen = [
      { fieldPath: 'seen', setToServerValue: 'REQUEST_TIME' },
      { fieldPath: 'n', increment: { integerValue: '1' } },
    ]
    const forms: [string, Asked][] = [
      ['created', post(`${DOCUMENTS}/kc_signed?documentId=ada`, fields('created'), headers)],
      [
        'patched',
        {
          ...post(`${DOCUMENTS}/kc_signed/ada?updateMask.fieldPaths=t`, fields('patched'), headers),
          method: 'PATCH',
        },
      ],
      [
        'committed',
        post(
          `${DOCUMENTS}:commit`,
          {
            writes: [
              { ...updates('kc_signed/ada', 'committed'), ...merges, updateTransforms: seen },
            ],
          },
          headers,
        ),
      ],
    ]
    for (const [name, asked] of forms) {
      const { status, text } = await send(asked)
      assert.equal(status, 200, text)
      assert.equal(now(), name)
    }
    // Below the record of the account, too, and a field may point at anybody's.
    const friend = { friend: { referenceValue: documentAt('kc_signed/bob') } }
    const visit = { update: { name: documentAt('kc_signed/ada/visits/1'), fields: friend } }
    const writes = [updates('kc_signed/ada', 'both'), visit]
    assert.equal((await send(post(`${DOCUMENTS}:commit`, { writes }, headers))).status, 200)
    assert.ok(firestore.emulator.fieldsOf('kc_signed/ada/visits/1'))

    const id = idIn((await send(opensWrite(headers.authorization.slice(7)))).text)
    assert.equal((await send(says(id, 1, [updates('kc_signed/ada', 'by channel')]))).status, 200)
    assert.equal(await endsChanges(), 'none')
    assert.equal(now(), 'by channel')
  })

  test('is the only one that arrives', async t => {
    const { browser, firestore, rig } = await startLab(t)
    const { arrived, emulator } = firestore
    const { send, signIn, endsChanges } = browser()
    const elsewhere = browser()
    // Before the password: as a visitor, and with a token of this account that another browser got.
    const others = await elsewhere.signIn()
    const own = [updates('kc_signed/ada')]
    const commits = (writes: unknown, token: string | null, more = {}) =>
      post(`${DOCUMENTS}:commit`, { writes, ...more }, token === null ? {} : bearer(token))
    const NOT_YET = changeWas(/the account had not signed in yet/)
    const NOT_GIVEN = /^the token in it was not an ID token that .* had given this browser$/
    const from = arrived.length
    const refuses = async (what: string, reason: RegExp, ...all: Asked[]): Promise<void> => {
      for (const [i, asked] of all.entries()) {
        const { status, text } = await send(asked)
        assert.equal(status, 0, `${what} ${i}`)
        assert.match(text, reason, `${what} ${i}`)
        assert.ok(![ADA.password, 'eyJ', 'new'].some(secret => text.includes(secret)), what)
      }
      assert.equal(arrived.length, from, what)
    }
    await refuses('a visitor', NOT_YET, commits(own, null))
    await refuses('a visitor, by channel', NOT_YET, post(`${WRITE}?VER=8&RID=1`, opens({}).body))
    await refuses('of another browser', NOT_GIVEN, commits(own, others), opensWrite(others))
    const token = await signIn()
    const renewed = `https://securetoken.googleapis.com/v1/token?key=${WEB_KEY}`
    rig.pass(1)
    const { refreshToken } = (await rig.signIn(ADA.email, ADA.password)).body
    const again = await elsewhere.send(
      post(renewed, { grant_type: 'refresh_token', refresh_token: refreshToken }),
    )
    assert.notEqual(again.code, 'answered', 'no browser renews what another one got')
    const { idToken } = (await rig.signIn(ADA.email, ADA.password)).body
    await refuses('of another browser', NOT_GIVEN, commits(own, idToken), opensWrite(idToken))

    const opening = await send(opensWrite(token))
    const id = idIn(opening.text)
    const begun = arrived.splice(from).length
    assert.equal(begun, 1)
    /** A batch in both of its forms. */
    const batch = (...writes: unknown[]) => [commits(writes, token), says(id, 1, writes)]
    const other = changeWas(/was for another document in kc_signed/)
    const unknown = changeWas(/was another change \(.+\)/)
    const named = {
      update: { name: documentAt('kc_signed/bob'), fields: { uid: { stringValue: 'ada' } } },
    }
    const patch = (path: string, body: object = { fields: {} }) => ({
      ...post(`${DOCUMENTS}/${path}`, body, bearer(token)),
      method: 'PATCH',
    })
    const creates = (address: string, body: object = { fields: {} }) =>
      post(`${DOCUMENTS}/${address}`, body, bearer(token))
    await refuses("Bob's record", other, ...batch(updates('kc_signed/bob')), patch('kc_signed/bob'))
    await refuses('Ada only in a field', other, ...batch(named))
    await refuses('one of them foreign', other, ...batch(...own, updates('kc_signed/bob')))
    await refuses(
      ...(['another way to name one', other] as const),
      ...batch({ transform: { document: documentAt('kc_signed/bob'), fieldTransforms: [] } }),
      ...batch({ verify: documentAt('kc_signed/bob') }),
      ...batch({ ...own[0], verify: documentAt('kc_signed/bob') }),
      ...batch(updates('kc_signed/ada2'), updates('kc_signed/Ada')),
      creates('kc_signed?documentId=bob'),
      creates('kc_signed'),
      creates('kc_signed?documentId=ada', { name: documentAt('kc_signed/bob'), fields: {} }),
      patch('kc_signed/ada', { name: documentAt('kc_signed/bob'), fields: {} }),
    )
    // Her id as the name of a collection makes nothing hers.
    const collection = changeWas(/was for another document in ada/)
    await refuses('a collection', collection, ...batch(updates('ada/bob')), patch('ada/bob'))
    const spelled = changeWas(/was for another document/)
    await refuses(
      ...(['a path in another spelling', spelled] as const),
      ...['kc_signed%2Fada/bob', 'kc_signed/ada%2F..%2Fbob', 'a%2Fada/ada'].map(path =>
        patch(path),
      ),
      ...batch(updates('kc_signed/ada/../bob')),
      ...batch(updates('kc_signed//ada/x')),
    )
    await refuses(
      ...(['a delete', changeWas(/would have deleted a document in kc_signed/)] as const),
      ...batch({ delete: documentAt('kc_signed/ada') }),
      ...batch(...own, { delete: documentAt('kc_signed/ada') }),
      ...batch({ ...own[0], delete: documentAt('kc_signed/ada') }),
    )
    await refuses(
      ...(['nothing Kovo can read', unknown] as const),
      ...batch({}),
      ...batch('kc_signed/ada'),
      ...batch({ update: { name: 'kc_signed/ada', fields: {} } }),
      ...batch({ update: { name: documentAt('kc_signed'), fields: {} } }),
      ...batch({ ...own[0], made_up: documentAt('kc_signed/bob') }),
      commits({ 0: own[0] }, token),
      says(id, 1, { 0: own[0] }),
      commits(own, token, { made_up: 1 }),
      says(id, 1, own, { made_up: 1 }),
      opensWrite(token, { database: DATABASE, writes: own }),
      creates('kc_signed?documentId=ada&documentId=bob'),
      creates('kc_signed?document_id=ada'),
      creates('kc_signed/ada'),
      patch('kc_signed/%'),
    )
    await refuses(
      ...([
        'a password or a token in a document',
        /^it had a password or a token outside/,
      ] as const),
      ...[ADA.password, token].flatMap(secret => batch(updates('kc_signed/ada', secret))),
    )
    // Where it stands in the path of a document, the refusal does not say it.
    await refuses('a password as a collection', spelled, ...batch(updates(`${ADA.password}/bob`)))

    // Its own one goes, until the sign-in is over.
    assert.equal((await send(commits(own, token))).status, 200)
    assert.equal(await endsChanges(), 'none')
    const all = arrived.length
    for (const asked of [
      commits(own, token),
      says(id, 1, own),
      opensWrite(token),
      patch('kc_signed/ada'),
    ])
      assert.match((await send(asked)).text, changeWas(/the sign-in was over/))
    assert.equal(arrived.length, all)
    assert.equal(
      (await send(get(`${HOST}/v1/${NOTE}`, bearer(token)))).status,
      200,
      'it still reads',
    )
    const made = emulator.received().filter(({ authorization }) => authorization !== 'Bearer owner')
    assert.equal(
      made.filter(({ method, path }) => method !== 'GET' || path.includes(':')).length,
      1,
    )
  })

  test('is waited for, also when the page is gone', async t => {
    const { browser, firestore } = await startLab(t)
    const { emulator, arrived } = firestore
    const now = () => emulator.fieldsOf('kc_signed/ada')?.t?.stringValue
    const begin = async () => {
      const one = browser()
      const token = await one.signIn()
      const id = idIn((await one.send(opensWrite(token))).text)
      return { ...one, token, id }
    }
    const MS = 400
    emulator.slow.changeMs = MS
    // The page said goodbye at once, as it does when it goes to another page.
    const first = await begin()
    await first.send(says(first.id, 1, [updates('kc_signed/ada', 'one')]))
    assert.deepEqual([now(), first.listening.awaited().length], [undefined, 2])
    const bye = first.send(leaves(first.id))
    assert.equal(await first.endsChanges(), 'none')
    assert.equal(now(), 'one')
    assert.equal((await bye).status, 200)
    const order = arrived.map(({ path }) => /TYPE=(\w+)/.exec(path)?.[1]).filter(Boolean)
    assert.deepEqual([...new Set(order)], ['xmlhttp', 'terminate'], 'nobody ended it before')
    // A plain call, whose page went away.
    const second = await begin()
    const writes = [updates('kc_signed/ada', 'two')]
    void second.send(post(`${DOCUMENTS}:commit`, { writes }, bearer(second.token)))
    assert.equal(await second.endsChanges(), 'none')
    assert.equal(now(), 'two')
    // The rules refuse it: that is an answer.
    const third = await begin()
    await third.send(says(third.id, 1, [updates('kc_notes/new/of/ada')]))
    assert.equal(await third.endsChanges(), 'none')
    // Its time is over before the answer is here.
    const fourth = await begin()
    await fourth.send(says(fourth.id, 1, [updates('kc_signed/ada', 'late')]))
    assert.equal(await fourth.endsChanges(MS / 8), 'under_way')
    fourth.end()
  })
})
