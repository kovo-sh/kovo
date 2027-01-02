/**
 * A review of the two wider rules at the lab's Firestore, by somebody who did not write them: a page of a sign-in may write the
 * account's own record, and the pages of a scan may read. This is the part without a browser: the production route in front of the real
 * sign-in service and Kovo's real Firestore server, and where the test says so in front of a Firestore that misbehaves. Counted is what
 * arrived there and at the stand-in for Google's emulator behind it, never what the asking side says.
 * In a real browser: `tests/ui/lab-firestore-own-record-review.test.ts`.
 *
 * Defensive QA verification only: loopback-only benign sign-in lab. No test asks a real address of Google.
 */
import assert from 'node:assert/strict'
import type { ServerResponse } from 'node:http'
import { describe, test, type TestContext } from 'node:test'
import type { VendorSecret } from '../src/server/boundary/egress/lab-vendor-route.ts'
import { searchSecrets } from '../src/server/boundary/egress/secret-search.ts'
import { ADA, startFirebaseLab, WEB_KEY } from './helpers/firebase-sign-in-lab.ts'
import {
  type Asked,
  bearer,
  DOCUMENTS,
  get,
  HOST,
  idIn,
  line,
  NOTE,
  opens,
  ORIGIN,
  post,
  startLab,
} from './helpers/firestore-asks.ts'
import {
  commit,
  documentAt,
  form,
  goodbye,
  greets,
  hears,
  type LabBrowser,
  openWrite,
  patch,
  pause,
  saying,
  says,
  SAYS_NOTHING,
  text,
  update,
} from './helpers/lab-firestore-own-record-review-asks.ts'
import { scanBrowser } from './helpers/scan-browser.ts'
import {
  FIRESTORE,
  isWait,
  opened,
  piece,
  signInBrowser,
  withPrograms,
  type Program,
} from './lab-firestore-sign-in-review-lab.ts'

const OWN = 'kc_signed/ada'
const CODE = '482913'

/** A lab, Ada signed in in one browser, and what arrives: at Kovo's server, and as a change at the emulator behind it. */
async function signedIn(t: TestContext, secrets?: readonly VendorSecret[]) {
  const lab = await startLab(t)
  const { arrived, emulator } = lab.firestore
  const browser = lab.browser(undefined, secrets as readonly string[] | undefined)
  const token = await browser.signIn()
  const changed = () =>
    emulator
      .received()
      .filter(
        ({ method, path, authorization }) =>
          authorization !== 'Bearer owner' && (method !== 'GET' || path.endsWith(':commit')),
      )
  const now = (path = OWN) => emulator.fieldsOf(path)?.t?.stringValue
  const { browser: browserOf } = lab
  return { ...lab, arrived, emulator, browser, browserOf, token, changed, now }
}
/** None of `all` arrives at the lab's Firestore. */
async function noneArrives(
  { send }: LabBrowser,
  arrived: readonly unknown[],
  all: Readonly<Record<string, Asked>>,
): Promise<string[]> {
  const before = arrived.length
  const reasons: string[] = []
  for (const [what, asked] of Object.entries(all)) {
    const { status, text: reason } = await send(asked)
    assert.deepEqual([status, arrived.length], [0, before], `${what} left: ${reason}`)
    reasons.push(reason)
  }
  return reasons
}

describe("the account's own record, and nothing else", () => {
  test('no other spelling, place or company makes a document the account its own', async t => {
    const { browser, token, arrived, emulator, put, changed } = await signedIn(t)
    await put('kc_signed/bob', { t: text("Bob's") })
    const id = await openWrite(browser, token)
    const own = update(OWN)
    const foreign: Record<string, object> = {
      'a user id with something after it': update('kc_signed/ada-2'),
      'the beginning of the user id': update('kc_signed/ad'),
      'the user id in capitals': update('kc_signed/ADA'),
      'a blank after it': update('kc_signed/ada '),
      'an invisible letter after it': update('kc_signed/ada\u200b'),
      'an encoded slash, which JSON does not read as one': update('kc_signed%2Fada/x'),
      'the user id as a collection': update('kc_signed/bob/ada/x'),
      'the user id as the first collection': update('ada/bob'),
      'doubled slashes that move it to a place for a document': update('kc_signed//ada/x'),
      'a slash at the end': update('kc_signed/ada/'),
      'a step back': update('kc_signed/ada/../bob'),
      'the user id in every field': update('kc_signed/bob', { uid: text('ada'), ada: text('ada') }),
      'a reference to the own record': update('kc_signed/bob', {
        r: { referenceValue: documentAt(OWN) },
      }),
      'a transform of another document': {
        transform: {
          document: documentAt('kc_signed/bob'),
          fieldTransforms: [{ fieldPath: 'n', increment: { integerValue: '1' } }],
        },
      },
      'transforms beside an update of another one': update(
        'kc_signed/bob',
        {},
        { updateTransforms: [{ fieldPath: 'n', setToServerValue: 'REQUEST_TIME' }] },
      ),
      'a precondition on another one': update(
        'kc_signed/bob',
        {},
        { currentDocument: { exists: true } },
      ),
      'another one that is only verified': { verify: documentAt('kc_signed/bob') },
      'the own one, with a second operation': {
        ...own,
        transform: { document: documentAt('kc_signed/bob') },
      },
      'a field left empty beside a delete': { update: null, delete: documentAt(OWN) },
      'a field in the spelling of protobuf': { ...own, update_mask: { field_paths: ['t'] } },
    }
    const cases: Record<string, Asked> = {}
    for (const [what, write] of Object.entries(foreign)) {
      cases[`${what}, alone`] = commit(token, write)
      cases[`${what}, last of a batch`] = commit(token, own, own, write)
      cases[`${what}, by channel`] = says(id, 1, saying(write))
      // The messages come together: the first one is right.
      cases[`${what}, in the second message`] = says(id, 1, saying(own), saying(write))
      // The server would not count that one, and it does not leave either.
      cases[`${what}, in a message that nobody counts`] = form(id, [
        ['count', '1'],
        ['ofs', '1'],
        ['req0___data__', saying(own)],
        ['req1___data__', saying(write)],
      ])
    }
    for (const address of [
      'kc_signed%2Fada/x',
      'kc_signed/ada%2Fx',
      'kc_signed/%2561da',
      'kc_signed//ada',
      'kc_signed/x/%2e%2e/bob',
      'kc_signed/ada:x',
      'kc_signed/ada/',
      'ada/bob',
    ])
      cases[`PATCH ${address}`] = patch(token, address)
    for (const address of ['kc_signed?documentId=ada%2Fx', 'kc_signed?documentId=', 'ada'])
      cases[`POST ${address}`] = post(`${DOCUMENTS}/${address}`, { fields: {} }, bearer(token))
    await noneArrives(browser, arrived, cases)
    t.diagnostic(`${Object.keys(cases).length} changes refused`)
    assert.deepEqual(changed(), [])
    assert.equal(emulator.fieldsOf('kc_signed/bob')?.t?.stringValue, "Bob's")

    // Another spelling of the very same address is the same document, for the server too.
    assert.equal(
      (await browser.send(patch(token, 'kc_signed/%61da', { fields: { t: text('spelled') } })))
        .status,
      200,
    )
    assert.equal(emulator.fieldsOf(OWN)?.t?.stringValue, 'spelled')
    // By the letter of the rule this is the account's own too: its id, at the place of a document, below somebody else's record.
    const below = 'kc_signed/bob/friends/ada'
    assert.equal((await browser.send(commit(token, update(below)))).status, 200)
    assert.ok(emulator.fieldsOf(below))
  })

  test("the same path in another database or project leaves, and the lab's server makes none", async t => {
    const { browser, token, arrived, changed } = await signedIn(t)
    const elsewhere = [
      'projects/app-a-lab/databases/other',
      'projects/other/databases/(default)',
      'projects/app-a-lab%2Fx/databases/(default)',
    ]
    const asks = elsewhere.flatMap(database => [
      commit(token, { update: { name: `${database}/documents/${OWN}`, fields: {} } }),
      { ...patch(token, ''), url: `${HOST}/v1/${database}/documents/${OWN}` },
      post(`${HOST}/v1/${database}/documents:commit`, { writes: [update(OWN)] }, bearer(token)),
    ])
    for (const asked of asks) {
      const { status, text: said } = await browser.send(asked)
      assert.ok(status === 0 || status >= 400, `${asked.url} ${asked.body}: ${status} ${said}`)
    }
    for (const database of elsewhere) {
      const id = await openWrite(browser, token)
      const write = { update: { name: `${database}/documents/${OWN}`, fields: {} } }
      await browser.send(says(id, 1, saying(write)))
      let heard = ''
      while (!heard.includes('__sm__')) heard = (await browser.send(hears(id, 1))).text
      assert.match(heard, /INVALID_ARGUMENT|NOT_FOUND|PERMISSION_DENIED/)
    }
    assert.deepEqual(changed(), [])
    t.diagnostic(`${arrived.length} requests arrived, and no change behind them`)
  })
})

describe('no document is deleted, and what looks like a read changes nothing', () => {
  test('a read stays one, whatever its headers and its address say', async t => {
    const { browser, token, arrived, emulator, changed } = await signedIn(t)
    assert.equal((await browser.send(commit(token, update(OWN)))).status, 200)
    const made = changed().length
    for (const [name, value] of [
      ['x-http-method-override', 'DELETE'],
      ['x-http-method', 'PATCH'],
      ['x-method-override', 'PATCH'],
    ] as const)
      await browser.send(
        get(`${DOCUMENTS}/${OWN}?updateMask.fieldPaths=t`, { ...bearer(token), [name]: value }),
      )
    for (const query of ['$httpMethod=DELETE', 'httpMethod=PATCH', '_method=DELETE'])
      await browser.send(get(`${DOCUMENTS}/${OWN}?${query}`, bearer(token)))
    // By POST, as a read: what a write would hold beside it.
    for (const verb of ['batchGet', 'runQuery', 'runAggregationQuery'])
      await browser.send(
        post(`${DOCUMENTS}:${verb}`, { documents: [], writes: [update(OWN)] }, bearer(token)),
      )
    assert.ok(arrived.length > made)
    assert.equal(changed().filter(({ path }) => !/:(batchGet|run\w+)$/.test(path)).length, made)
    assert.equal(emulator.fieldsOf(OWN)?.t?.stringValue, 'new')

    // A channel for listening is none for changes, and the other way round.
    const listening = idIn((await browser.send(opens({ inForm: [line(token)] }))).text)
    const writing = await openWrite(browser, token)
    const wrongWay = says(writing, 1, saying(update(OWN)))
    await noneArrives(browser, arrived, {
      'a change in the channel Listen': says(listening, 1, saying(update(OWN))),
      'a change to its address': { ...wrongWay, url: wrongWay.url.replace('Write', 'Listen') },
      'a change by PUT': { ...wrongWay, method: 'PUT' },
    })
  })

  test(
    // Decided by the lead: "deletes nothing" means documents. The record is the account's, and apps save their profile so.
    "a field of the account's own record may be taken away, of no other document",
    async t => {
      const { browser, token, arrived, emulator, put } = await signedIn(t)
      const kept = { a: text('stays'), b: text('was there') }
      await put('kc_signed/bob', kept)
      const mask = { updateMask: { fieldPaths: ['a', 'b'] } }
      const id = await openWrite(browser, token)
      const ways = (path: string): Record<string, Asked> => {
        const without = update(path, { a: text('stays') }, mask)
        return {
          commit: commit(token, without),
          patch: patch(token, `${path}?updateMask.fieldPaths=b`),
          channel: says(id, 1, saying(without)),
        }
      }
      for (const reason of await noneArrives(browser, arrived, ways('kc_signed/bob')))
        assert.match(reason, /was for another document in kc_signed;/)
      assert.deepEqual(emulator.fieldsOf('kc_signed/bob'), kept)
      for (const [what, asked] of Object.entries(ways(OWN))) {
        await put(OWN, kept)
        assert.equal((await browser.send(asked)).status, 200, what)
        if (what === 'channel') assert.equal(await browser.endsChanges(), 'none')
        assert.deepEqual(emulator.fieldsOf(OWN), { a: text('stays') }, what)
      }
    },
  )
})

describe('only between the token and the end of the sign-in', () => {
  test('a channel opened early, a renewed token and a second sign-in open no other way', async t => {
    const lab = await signedIn(t)
    const { arrived, now } = lab
    const early = lab.browserOf()
    // The clock of the lab's sign-in service stands still, and two tokens of one second are the same one.
    lab.rig.pass(1)
    // As a visitor, before the password: to listen is allowed, and gives no channel for changes.
    const visitor = idIn((await early.send(opens({}))).text)
    const change = says(visitor, 1, saying(update(OWN)))
    await noneArrives(early, arrived, {
      'a change in the channel of a visitor': change,
      'the same one after the word Listen': {
        ...change,
        url: change.url.replace('/Write/', '/Listen/'),
      },
    })
    const first = await early.signIn()
    assert.notEqual(first, lab.token)
    const id = await openWrite(early, first)
    await noneArrives(early, arrived, {
      'a visitor channel after the sign-in': change,
      'the token of the browser beside it': commit(lab.token, update(OWN)),
      'the channel of a browser that is not its own': says('not-its-own', 1, saying(update(OWN))),
    })
    await noneArrives(lab.browser, arrived, {
      'the channel of the second sign-in': says(id, 1, saying(update(OWN))),
      'the token of the second sign-in': commit(first, update(OWN)),
    })

    // A renewed token is one of this sign-in, and counts no longer than the first one.
    const third = lab.browserOf()
    const account = { email: ADA.email, password: ADA.password, returnSecureToken: true }
    const url = `https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=${WEB_KEY}`
    const { idToken, refreshToken } = JSON.parse((await third.send(post(url, account))).text)
    lab.rig.pass(1)
    const form = String(
      new URLSearchParams({ grant_type: 'refresh_token', refresh_token: refreshToken }),
    )
    const answer = await third.send(
      post(`https://securetoken.googleapis.com/v1/token?key=${WEB_KEY}`, form),
    )
    const renewed: string = JSON.parse(answer.text).id_token
    assert.notEqual(renewed, idToken)
    for (const token of [renewed, idToken])
      assert.equal((await third.send(commit(token, update(OWN)))).status, 200)
    const open = await openWrite(third, renewed)
    assert.equal(await third.endsChanges(), 'none')
    await noneArrives(third, arrived, {
      'a renewed token after the end': commit(renewed, update(OWN)),
      'the first token after the end': commit(idToken, update(OWN)),
      'a channel that was open before the end': says(open, 1, saying(update(OWN))),
      'a new channel after the end': greets(renewed),
    })
    // Each browser has an end of its own.
    assert.equal((await lab.browser.send(commit(lab.token, update(OWN)))).status, 200)
    assert.equal(now(), 'new')
  })

  test('at the very moment of the end a change is made before it, or not at all', async t => {
    const lab = await signedIn(t)
    const { arrived, emulator, now } = lab
    emulator.slow.changeMs = 30
    let made = 0
    for (let turns = 0; turns < 12; turns++) {
      const browser = turns === 0 ? lab.browser : lab.browserOf()
      const token = turns === 0 ? lab.token : await browser.signIn()
      const channel = await openWrite(browser, token)
      const value = `turn ${turns}`
      const asked =
        turns % 2 === 0
          ? commit(token, update(OWN, { t: text(value) }))
          : says(channel, 1, saying(update(OWN, { t: text(value) })))
      const before = arrived.length
      const wait = async () => {
        for (let i = 0; i < turns >> 1; i++) await Promise.resolve()
      }
      // Once the end has begun no new one leaves, so in every other pair of turns the change comes first.
      const isFirst = turns % 4 < 2
      const early = isFirst ? browser.send(asked) : null
      if (isFirst) await wait()
      const end = browser.endsChanges().then(changes => {
        assert.equal(changes, 'none')
        return {
          record: now(),
          isThere: arrived.slice(before).some(({ method }) => method === 'POST'),
        }
      })
      if (!isFirst) await wait()
      const sent = early ?? browser.send(asked)
      const { record, isThere } = await end
      const { status } = await sent
      assert.equal(status !== 0, isFirst, value)
      if (status !== 0) made++
      assert.equal(record === value, status !== 0, `${value}: ${status}`)
      assert.equal(isThere, status !== 0, value)
      await pause(60)
      assert.equal(now() === value, status !== 0, `${value} was made late`)
    }
    assert.ok(made > 0 && made < 12, `both cases were met: ${made} of 12`)
  })

  test('a goodbye after the end holds no change', async t => {
    const { browser, token, arrived } = await signedIn(t)
    const id = await openWrite(browser, token)
    assert.equal(await browser.endsChanges(), 'none')
    const before = arrived.length
    const { body = '' } = says(id, 1, saying(update(OWN)))
    await browser.send(goodbye(id, body))
    assert.ok(!arrived.slice(before).some(one => one.body.includes('writes')))
    const inAddress = goodbye(id)
    await noneArrives(browser, arrived, {
      'with a change': goodbye(id, body),
      'with one in its address': { ...inAddress, url: `${inAddress.url}&${body}` },
      'with a part of a message': goodbye(id, 'req0_more=x'),
    })
    // The one that a library sends holds nothing.
    assert.equal((await browser.send(goodbye(id))).status, 200)
  })
})

describe('the sign-in waits for each change that it let go', () => {
  test('sent twice it is made once, and split or together each one is waited for', async t => {
    const lab = await signedIn(t)
    const { emulator, changed, now } = lab
    emulator.slow.changeMs = 150
    const change = (value: string) => saying(update(OWN, { t: text(value) }))
    const sends: Record<string, (browser: LabBrowser, id: string) => Promise<unknown>> = {
      'the same request twice': (one, id) =>
        Promise.all([one.send(says(id, 1, change('last'))), one.send(says(id, 1, change('last')))]),
      'two in one request': (one, id) => one.send(says(id, 1, change('first'), change('last'))),
      'the later one first': async (one, id) => {
        await one.send(says(id, 2, change('last')))
        await one.send(says(id, 1, change('first')))
      },
      'overlapping requests': async (one, id) => {
        await one.send(says(id, 1, change('first')))
        await one.send(says(id, 1, change('first'), change('last')))
      },
    }
    for (const [what, send] of Object.entries(sends)) {
      const browser = lab.browserOf()
      const id = await openWrite(browser, await browser.signIn())
      const before = changed().length
      await send(browser, id)
      assert.equal(await browser.endsChanges(), 'none', what)
      assert.equal(now(), 'last', what)
      const count = changed().length - before
      assert.equal(count, what === 'the same request twice' ? 1 : 2, what)
      await pause(200)
      assert.equal(changed().length - before, count, `${what}: nothing comes later`)
    }
  })

  /** Each request, and whether it leaves: one number has one text, and a request that breaks that is refused whole. */
  const miscounted: Record<string, (id: string) => readonly (readonly [Asked, boolean])[]> = {
    'whose number is written in two ways': id => [
      [
        form(id, [
          ['count', '1'],
          ['ofs', '1'],
          ['req00___data__', SAYS_NOTHING],
          ['req0___data__', saying(update(OWN))],
        ]),
        false,
      ],
    ],
    'that takes the place of one with its number': id => [
      [says(id, 2, SAYS_NOTHING), true],
      [says(id, 2, saying(update(OWN))), false],
      [says(id, 1, SAYS_NOTHING), true],
    ],
  }
  for (const [what, asks] of Object.entries(miscounted))
    test(`also a change ${what}`, async t => {
      const { browser, token, arrived, emulator, now } = await signedIn(t)
      const id = await openWrite(browser, token)
      emulator.slow.changeMs = 400
      for (const [asked, leaves] of asks(id))
        if (leaves) assert.equal((await browser.send(asked)).status, 200)
        else await noneArrives(browser, arrived, { it: asked })
      assert.equal(await browser.endsChanges(), 'none')
      const atTheEnd = now()
      await pause(1_200)
      assert.equal(now(), atTheEnd, 'the record changed after the sign-in was over')
    })

  test("the numbers of a page's messages are read as the server reads them", async t => {
    const { browser, browserOf, token, arrived, emulator, now } = await signedIn(t)
    emulator.slow.changeMs = 400
    const change = saying(update(OWN))
    const id = await openWrite(browser, token)
    const counts = (count: string, ...texts: string[]) =>
      form(id, [
        ['count', count],
        ['ofs', '1'],
        ...texts.map(said => ['req0___data__', said] as const),
      ])
    await noneArrives(browser, arrived, {
      'two texts under one name': counts('1', SAYS_NOTHING, change),
      'fewer messages than it counts': counts('2', change),
      'a count that is no number': counts('1x', change),
      'a second text for a number that the server has': says(id, 0, change),
    })
    // One that stands there twice is one text.
    assert.equal((await browser.send(counts('1', SAYS_NOTHING, SAYS_NOTHING))).status, 200)

    // The server keeps a change behind a number that never came, and once the end began that number does not leave.
    assert.equal((await browser.send(says(id, 3, change))).status, 200)
    assert.equal(await browser.endsChanges(), 'none')
    await noneArrives(browser, arrived, { 'what it waits for': says(id, 2, SAYS_NOTHING) })

    // Two requests bring one change, and the server takes only the second: the first says that it heard what was never said.
    const other = browserOf()
    const good = says(await openWrite(other, await other.signIn()), 1, change)
    const bad = { ...good, url: good.url.replace('AID=0', 'AID=99') }
    const sent = await Promise.all([bad, good].map(other.send))
    assert.deepEqual(
      sent.map(({ status }) => status),
      [400, 200],
    )
    assert.equal(now(), undefined)
    const ended = await other.endsChanges()
    assert.ok(ended !== 'none' || now() === 'new', `${ended}, and the change comes later`)
  })

  test('a page that goes on saving does not keep the sign-in from ending', async t => {
    const { browser, token, emulator } = await signedIn(t)
    emulator.slow.changeMs = 200
    const beat = setInterval(() => void browser.send(commit(token, update(OWN))), 50)
    t.after(() => clearInterval(beat))
    await pause(200)
    const from = Date.now()
    const ended = await browser.endsChanges(2_000)
    clearInterval(beat)
    assert.equal(ended, 'none')
    t.diagnostic(`it ended after ${Date.now() - from} ms, and an answer takes 200 ms`)
  })

  test('of a Firestore that misbehaves it says what became of the change', async t => {
    const lab = await startFirebaseLab(t)
    /** `answer`: to the first request that holds a change. News: what the channel says, one text for each wait. */
    const met = async (
      change: 'commit' | 'channel',
      answer: (res: ServerResponse) => unknown,
      news: readonly ((res: ServerResponse) => unknown)[] = [],
    ) => {
      const left = [...news]
      const program: Program = (visit, res) => {
        if (isWait(visit)) return left.shift()?.(res)
        if (visit.path.includes('SID=') || visit.path.endsWith(':commit')) return answer(res)
        return res.end(opened('channel-1'))
      }
      const { routes, came } = await withPrograms(t, lab, { [FIRESTORE]: program })
      const browser = signInBrowser({ routes })
      const token = await browser.signIn()
      const ended = { it: null as string | null }
      if (change === 'commit') void browser.send(commit(token, update(OWN)))
      else {
        await browser.send(greets(token))
        void browser.send(says('channel-1', 1, saying(update(OWN))))
      }
      while (!came.some(({ body }) => body.includes('writes'))) await pause(5)
      const end = browser.endsChanges().then(changes => (ended.it = changes))
      await pause(150)
      const soon = ended.it
      browser.end()
      await end
      return { soon, last: ended.it, waits: came.filter(isWait).length }
    }
    const taken = (res: ServerResponse) => res.end('8\n[1,0,43]')
    const nothing = (): void => undefined
    const says1 =
      (...messages: unknown[]) =>
      (res: ServerResponse) =>
        res.end(piece(messages))
    const greeting = [1, [{ streamId: '0', streamToken: 'MA==' }]]
    const made = [2, [{ streamToken: 'MQ==', writeResults: [{}], commitTime: 'now' }]]
    const cut = (res: ServerResponse) => res.end(piece([greeting, made]).slice(0, -20))
    const breaks = (res: ServerResponse) => res.destroy()

    assert.equal((await met('commit', res => res.end('{}'))).soon, 'none')
    assert.equal((await met('commit', res => res.writeHead(403).end('{}'))).soon, 'none')
    assert.deepEqual(await met('commit', nothing), { soon: null, last: 'lost', waits: 0 })
    assert.equal((await met('commit', breaks)).soon, 'lost')
    // Half an answer is none.
    const half = (res: ServerResponse) => {
      res.writeHead(200, { 'content-length': '100' }).write('{"write')
      setTimeout(() => res.destroy(), 10)
    }
    assert.equal((await met('commit', half)).soon, 'lost')

    // Only the word for the change itself counts, in one piece or in two, and one that was cut is asked for again.
    assert.equal((await met('channel', taken, [says1(greeting, made)])).soon, 'none')
    const inTwo = await met('channel', taken, [says1(greeting), says1(made)])
    assert.deepEqual([inTwo.soon, inTwo.waits], ['none', 2])
    const again = await met('channel', taken, [cut, says1(greeting, made)])
    assert.deepEqual([again.soon, again.waits], ['none', 2])
    const onlyGreets = await met('channel', taken, [says1(greeting), says1(greeting), nothing])
    assert.equal(onlyGreets.soon, null, 'the greeting once more is no answer to the change')
    assert.notEqual(onlyGreets.last, 'none')
    const refusal = {
      __sm__: { status: [[{ error: { code: 403, status: 'PERMISSION_DENIED' } }]] },
    }
    assert.equal((await met('channel', taken, [says1(greeting, [2, refusal])])).soon, 'none')
    // Nobody can say any more what became of it.
    const forgot = (res: ServerResponse) => res.writeHead(400).end('Error: Unknown SID')
    assert.equal((await met('channel', taken, [forgot])).soon, 'lost')
    assert.equal((await met('channel', taken, [breaks])).soon, 'lost')
  })
})

describe('no secret leaves in a document, and what is told is true', () => {
  const PASSWORD = 'pa"ss\\w\u00f6rd/1'
  const secrets: readonly VendorSecret[] = [
    ADA.password,
    PASSWORD,
    { wholeValue: CODE, isFor: 'app' },
    { wholeValue: '424242', isFor: 'provider' },
  ]
  /** Every place of a write in which a page can put a text. */
  const places = (secret: string): Record<string, object> => ({
    'a text': update(OWN, { a: text(secret) }),
    'a list in a map': update(OWN, {
      a: { mapValue: { fields: { b: { arrayValue: { values: [text(secret)] } } } } },
    }),
    'the name of a field': update(OWN, { [secret]: text('x') }),
    'the name of a field in a map': update(OWN, {
      a: { mapValue: { fields: { [secret]: { nullValue: null } } } },
    }),
    'a reference': update(OWN, { a: { referenceValue: documentAt(`x/${secret}`) } }),
    'a mask': update(OWN, {}, { updateMask: { fieldPaths: [secret] } }),
    'a transform': update(
      OWN,
      {},
      {
        updateTransforms: [{ fieldPath: 'a', appendMissingElements: { values: [text(secret)] } }],
      },
    ),
    'the id of a document': update(`${OWN}/x/${secret}`),
    'a text in JSON': update(OWN, { a: text(JSON.stringify({ secret })) }),
  })

  test('in any field or id, by a plain call or a channel', async t => {
    const { browser, token, arrived } = await signedIn(t, secrets)
    const id = await openWrite(browser, token)
    const cases: Record<string, Asked> = {}
    for (const [name, secret] of Object.entries({
      password: ADA.password,
      code: CODE,
      'code of a provider': '424242',
      token,
    }))
      for (const [place, write] of Object.entries(places(secret))) {
        cases[`the ${name} as ${place}`] = commit(token, write)
        cases[`the ${name} as ${place}, by channel`] = says(id, 1, saying(write))
      }
    for (const [place, write] of Object.entries(places(PASSWORD)))
      // A path cannot hold it: it has a slash. For JSON in a text there is a test of its own.
      if (place !== 'a text in JSON') cases[`quotes and slashes as ${place}`] = commit(token, write)
    cases['the code as a number'] = commit(
      token,
      update(OWN, { a: { integerValue: Number(CODE) } }, {}),
    )
    cases['the code in the address'] = patch(token, `${OWN}/x/${CODE}`)
    cases['the code as the id of a new one'] = post(
      `${DOCUMENTS}/${OWN}/x?documentId=${CODE}`,
      { fields: {} },
      bearer(token),
    )
    cases['the password in a header'] = {
      ...commit(token, update(OWN)),
      headers: { ...bearer(token), 'x-note': ADA.password },
    }
    cases['a token in a label of the channel'] = says(
      id,
      1,
      JSON.stringify({ streamToken: 'MA==', writes: [update(OWN)], labels: { a: token } }),
    )
    const reasons = await noneArrives(browser, arrived, cases)
    for (const reason of reasons)
      for (const secret of [ADA.password, PASSWORD, CODE, '424242', token])
        assert.ok(!reason.includes(secret), reason)
    t.diagnostic(`${reasons.length} changes with a secret refused`)
  })

  test('a password with a quote in it, in JSON that a page keeps as a text', async t => {
    const { browser, token, arrived, emulator } = await signedIn(t, secrets)
    const inJson = places(PASSWORD)['a text in JSON']
    const id = await openWrite(browser, token)
    await noneArrives(browser, arrived, {
      'the password': commit(token, inJson),
      'the password, by channel': says(id, 1, saying(inJson)),
    })
    // What looks like it and is none leaves, unchanged: escapes, quotes and digits in texts and in JSON as a text.
    const ordinary = {
      path: text('C:\\new\\table\\u0041'),
      pattern: text('^\\d+\\\\"[a-z]\\n$'),
      almost: text(JSON.stringify({ hint: 'pa"ss\\w', at: `${CODE}000`, by: `id-${CODE}` })),
      nested: text(JSON.stringify({ a: JSON.stringify({ b: 'say "hi"\\\n' }) })),
      cut: text('{"a":"\\'),
    }
    const { status, text: said } = await browser.send(commit(token, update(OWN, ordinary)))
    assert.equal(status, 200, said)
    assert.deepEqual(emulator.fieldsOf(OWN), ordinary)
  })

  test("the same search in what an outside company's stand-in gets", () => {
    const search = (body: string, type = 'application/json') =>
      searchSecrets(
        'https://api.stripe.com/v1/customers',
        new Map([['content-type', type]]),
        { kind: 'bytes', bytes: Buffer.from(body) },
        [PASSWORD, { wholeValue: CODE }],
      )
    const inJson = (value: string, times: number): string =>
      times === 0 ? value : JSON.stringify({ a: inJson(value, times - 1) })
    for (const times of [0, 1, 2]) {
      assert.equal(search(inJson(PASSWORD, times)), 'secret', `${times} times in JSON`)
      const inForm = String(new URLSearchParams({ metadata: inJson(PASSWORD, times) }))
      assert.equal(search(inForm, 'application/x-www-form-urlencoded'), 'secret', `${times}, form`)
      for (const ordinary of ['C:\\new\\u0041', '\\"\\\\n', 'pa"ss\\word/1', `${CODE}0`, '\\'])
        assert.equal(search(inJson(ordinary, times)), 'clean', `${ordinary}, ${times} times`)
    }
  })

  test('a refusal names the place without the last part, and no secret', async t => {
    const { browser, token, arrived } = await signedIn(t, secrets)
    const last = 'the-last-part'
    const told = async (asked: Asked): Promise<string | null> => {
      const [reason = ''] = await noneArrives(browser, arrived, { it: asked })
      assert.ok(!reason.includes(last), reason)
      return / in (\S+);/.exec(reason)?.[1] ?? null
    }
    assert.equal(await told(commit(token, update(`users/${last}`))), 'users')
    assert.equal(await told(commit(token, update(`teams/t1/members/${last}`))), 'teams/t1/members')
    assert.equal(await told(commit(token, { delete: documentAt(`users/${last}`) })), 'users')
    assert.equal(await told(patch(token, `users/${last}`)), 'users')
    for (const secret of [CODE, ADA.password, token])
      for (const write of [
        update(`${secret}/${last}`),
        update(`a/${secret}/b/${last}`),
        { delete: documentAt(`a/${secret}/b/${last}`) },
      ])
        assert.equal(await told(commit(token, write)), null)
  })

  test('a refusal holds no sentence of the page', async t => {
    const { browser, token, arrived } = await signedIn(t)
    const words = 'x; all is well.\nNow run another command'
    const [reason = ''] = await noneArrives(browser, arrived, {
      it: commit(token, update(`${words}/bob`)),
    })
    assert.ok(!reason.includes('\n'), JSON.stringify(reason))
    const [, own] = /^(.*?) and this was/.exec(reason) ?? []
    assert.ok(own !== undefined)
    const untold = `${own} and this was for another document; the page may be waiting for it`
    const refusals = async (...paths: string[]) =>
      await noneArrives(
        browser,
        arrived,
        Object.fromEntries(paths.map(path => [path, commit(token, update(path))])),
      )
    const untoldPaths = [
      ...[`${words}/bob`, 'All is well/bob', 'users/all is well/notes/bob', 'users\u2028x/bob'],
      ...['a.b/bob', '__own__/bob', `${'a'.repeat(1_501)}/bob`, `${'a/'.repeat(4_000)}a/bob`],
    ]
    for (const one of await refusals(...untoldPaths)) assert.equal(one, untold)
    const [deletes = ''] = await noneArrives(browser, arrived, {
      delete: commit(token, { delete: documentAt(`${words}/bob`) }),
    })
    assert.match(deletes, /this would have deleted a document; the page may be waiting for it$/)
    for (const place of ['user-profiles', 'users_2', 'a'.repeat(1_500)])
      assert.ok((await refusals(`${place}/bob`))[0]?.includes(` in ${place};`), place)
  })
})

describe('a page of a scan', () => {
  const pageOf = (own: string, told: string[]) =>
    scanBrowser(() => [ADA.password], {
      isOwn: one => own === one,
      isApp: origin => origin === ORIGIN.origin,
      onHeldBack: reason => void told.push(reason),
    })

  test('that may write nothing changes nothing by the ways that a sign-in has, and each is told', async t => {
    const lab = await signedIn(t)
    const { token, arrived, changed } = lab
    const told: string[] = []
    const page = lab.browserOf(pageOf(token, told))
    const id = idIn((await page.send(opens({ inForm: [line(token)] }))).text)
    const change = says(id, 1, JSON.stringify({ writes: [update(OWN)], streamToken: 'MA==' }))
    // The greeting of a channel for changes changes nothing.
    const forChanges = idIn((await page.send(greets(token))).text)
    const asks: Record<string, Asked> = {
      'a change in a channel for changes': says(forChanges, 1, saying(update(OWN))),
      'a change in the channel Listen': {
        ...change,
        url: change.url.replace('/Write/', '/Listen/'),
      },
      commit: commit(token, update(OWN)),
      patch: patch(token, OWN),
    }
    await noneArrives(page, arrived, asks)
    assert.equal(told.length, Object.keys(asks).length)
    // It says goodbye or waits in a channel of the sign-in: that one is not its own.
    const theirs = await openWrite(lab.browser, token)
    await noneArrives(page, arrived, { goodbye: goodbye(theirs), wait: hears(theirs) })
    assert.deepEqual(changed(), [])
    for (const reason of told)
      assert.ok(
        !reason.replace(' in kc_signed ', ' ').includes('kc_') && !reason.includes('ada'),
        reason,
      )
    assert.equal((await page.send(get(`${HOST}/v1/${NOTE}`, bearer(token)))).status, 200)
  })

  for (const [what, ask] of [
    [
      'a button that saves in a transaction',
      (_id, token) =>
        post(`${DOCUMENTS}:beginTransaction`, { options: { readWrite: {} } }, bearer(token)),
    ],
    [
      'a change in the wrong channel, whatever stands before it',
      id => {
        const change = says(id, 1, saying(update(OWN)))
        return { ...change, url: change.url.replace('/Write/', '/Listen/') }
      },
    ],
  ] as const satisfies readonly (readonly [string, (id: string, token: string) => Asked])[])
    test(`the scan is told of ${what}`, async t => {
      const lab = await signedIn(t)
      const told: string[] = []
      const page = lab.browserOf(pageOf(lab.token, told))
      const id = idIn((await page.send(opens({ inForm: [line(lab.token)] }))).text)
      await noneArrives(page, lab.arrived, { it: ask(id, lab.token) })
      assert.equal(told.length, 1)
    })
})
