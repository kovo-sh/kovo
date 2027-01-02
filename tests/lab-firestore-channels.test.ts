/**
 * The two channels a page of `firebase/firestore` uses (`packages/cli/assets/lab-firestore/channels.mjs`), in front of a stand-in for
 * Google's emulator that has them too: who asks, how messages are cut on their way, what ends a target and what ends a channel. With the
 * real emulator, and with the unchanged library in Chromium: `tests/lab-firestore-docker.test.ts`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { connect } from 'node:tls'
import { test, type TestContext } from 'node:test'
import { performance } from 'node:perf_hooks'
import { startFakeEmulator } from './helpers/fake-firestore-emulator.ts'
import { FIRESTORE, PROJECT, startFirestoreLab } from './helpers/firestore-lab.ts'
import { askFirestore, differences } from './helpers/firestore-questions/index.ts'
import { sleep, type Json } from './helpers/firestore-questions/values.ts'
import { CHANNEL_QUESTIONS, withLooks } from './helpers/firestore-slice.ts'

const { createPieceReader, pieceOf, SIGN_OF_LIFE_MS }: any = await import(
  '../packages/cli/assets/lab-firestore/frames.mjs' as string
)

const RULES = readFileSync(new URL('./fixtures/firestore-questions.rules', import.meta.url), 'utf8')
const DATABASE = `projects/${PROJECT}/databases/(default)`
const nameOf = (path: string) => `${DATABASE}/documents/${path}`
const NO = 'Missing or insufficient permissions.'
/** Longer than the server takes to look again whether something has ended. */
const A_LOOK = 1100

const target = (path: string, targetId: number): Json => ({
  database: DATABASE,
  addTarget: { targetId, documents: { documents: [nameOf(path)] } },
})
const formOf = (first: number, messages: Json[]) => ({
  count: String(messages.length),
  ofs: String(first),
  ...Object.fromEntries(messages.map((one, i) => [`req${i}___data__`, JSON.stringify(one)])),
})

async function startLab(t: TestContext) {
  const emulator = await startFakeEmulator(t)
  const lab = await startFirestoreLab(t, { emulator: emulator.address, rules: RULES })
  const { ask } = lab
  const person = await lab.rig.person()
  const user = `Bearer ${person.idToken}`
  const administrator = `Bearer ${await lab.place.administrator()}`
  const put = async (path: string, fields: Json) => {
    const headers = { authorization: `Bearer ${await lab.place.administrator()}` }
    const more = { method: 'PATCH', headers, body: JSON.stringify({ fields }) }
    assert.equal((await ask(`/v1/${nameOf(path)}`, more)).status, 200)
  }
  await put('kc_open/a', { t: { stringValue: 'é😀' } })
  await put('kc_flagged/one', { a: { integerValue: '1' } })
  await put('kc_flags/door', { open: { booleanValue: true } })

  interface Opening {
    readonly lines?: string[]
    readonly inAddress?: string[]
    readonly headers?: object
    readonly query?: Record<string, string>
  }
  /** One channel of a page that listens by short answers, one request at a time. */
  async function open(kind: string, first: Json[], opening: Opening = {}) {
    const { lines = [], inAddress = [], headers = {}, query = {} } = opening
    const path = `/google.firestore.v1.Firestore/${kind}/channel`
    const address = (more: object) =>
      `${path}?${new URLSearchParams({ VER: '8', database: DATABASE, ...more })}`
    const block = (all: string[]) => all.map(line => `${line}\r\n`).join('')
    const post = (more: object, form: object, sent: object = {}) =>
      ask(address(more), {
        method: 'POST',
        headers: sent,
        body: String(new URLSearchParams(form as any)),
      })
    const about = inAddress.length === 0 ? {} : { $httpHeaders: block(inAddress) }
    const said = { ...(lines.length === 0 ? {} : { headers: block(lines) }), ...formOf(0, first) }
    const opened = await post({ RID: '1', CVER: '22', ...about, ...query }, said, headers)
    assert.equal(opened.status, 200, opened.text)
    let sid = ''
    createPieceReader((_: number, content: string[]) => (sid = content[1] ?? ''))(
      Buffer.from(opened.text),
    )
    let seen = 0
    const channel = {
      sid,
      address,
      events: [] as string[],
      raw: '',
      /** Listens until an event fits. */
      async until(fits: RegExp): Promise<string[]> {
        while (!channel.events.some(event => fits.test(event))) {
          const params = { SID: sid, RID: 'rpc', AID: String(seen), CI: '1', TYPE: 'xmlhttp' }
          const { status, text } = await ask(address(params))
          assert.equal(status, 200, `${text}, after ${channel.events.join('; ')}`)
          channel.raw += text
          createPieceReader((number: number, content: Json) => {
            assert.equal(number, ++seen, 'every message once and in order')
            channel.events.push(...told(content))
          })(Buffer.from(text))
        }
        return channel.events
      },
      /** The same, without what was heard before. */
      next(fits: RegExp): Promise<string[]> {
        channel.events.length = 0
        return channel.until(fits)
      },
      send: (number: number, ...messages: Json[]) =>
        post({ SID: sid, RID: '2', AID: String(seen) }, formOf(number, messages)),
      leave: () => post({ SID: sid, RID: '3', TYPE: 'terminate' }, {}),
    }
    return channel
  }
  return { ...lab, emulator, person, user, administrator, put, open }
}

/** What the library reads out of a message: an error only when the message itself is one, anything else only as the first of a list. */
function told(content: Json): string[] {
  if (!Array.isArray(content)) {
    const { error } = content.__sm__.status[0][0]
    return [`error ${error.status} ${error.message}`]
  }
  const [one] = content
  if (typeof one === 'string') return one === 'noop' ? [] : [one]
  const { targetChange, documentChange, streamToken, writeResults } = one
  if (targetChange) {
    const { targetChangeType, targetIds, cause } = targetChange
    // Only up to when everything it was told holds.
    if (targetChangeType === undefined) return []
    return [`${targetChangeType} ${targetIds}${cause ? ` ${cause.code} ${cause.message}` : ''}`]
  }
  if (documentChange) return [`document in ${documentChange.targetIds}`]
  if (streamToken) return [writeResults ? 'written' : 'ready']
  return Object.keys(one)
}
/** Waits for what happens by itself. */
async function happens(what: string, isSo: () => boolean) {
  for (let i = 0; i < 500; i++) {
    if (isSo()) return
    await sleep(10)
  }
  assert.fail(what)
}

test('a piece is read only when it is whole, wherever it is cut, and two may come at once', () => {
  const pieces = pieceOf(['[1,["é😀"]]', '[2,["noop"]]']) + pieceOf(['[3,[{"a":"\\n"}]]'])
  const bytes = Buffer.from(pieces)
  const whole = [
    [1, ['é😀']],
    [2, ['noop']],
    [3, [{ a: '\n' }]],
  ] as const
  const read = (...parts: Uint8Array[]) => {
    const got: unknown[] = []
    const take = createPieceReader((number: number, content: unknown) =>
      got.push([number, content]),
    )
    const counts = parts.map(part => (take(part), got.length))
    return { got, counts }
  }
  const endOfFirst = Buffer.byteLength(pieceOf(['[1,["é😀"]]', '[2,["noop"]]']))
  for (let cut = 0; cut <= bytes.length; cut++) {
    const { got, counts } = read(bytes.subarray(0, cut), bytes.subarray(cut))
    assert.deepEqual(got, whole)
    assert.equal(counts[0], cut < endOfFirst ? 0 : cut < bytes.length ? 2 : 3, `cut at ${cut}`)
  }
  assert.deepEqual(read(...[...bytes].map(byte => Buffer.of(byte))).got, whole)
  assert.throws(() => read(Buffer.from('Error: x\n[]')), SyntaxError)
})

test('a piece of 20 MB that comes in bits of 8 KB is read in a time that grows with its length alone', t => {
  const text = 'é'.repeat(10 * 2 ** 20)
  const bytes = Buffer.from(pieceOf([JSON.stringify([1, [text]])]))
  let got = ''
  const take = createPieceReader((_: number, [content]: string[]) => (got = content ?? ''))
  const from = performance.now()
  for (let at = 0; at < bytes.length; at += 8192) take(bytes.subarray(at, at + 8192))
  t.diagnostic(`${bytes.length} bytes in ${Math.round(performance.now() - from)} ms`)
  assert.ok(got === text)
})

test('the questions of the record that need no list get their recorded answers through a channel, and no token goes on', async t => {
  const { emulator, place, log } = await startLab(t)
  emulator.channels.cutUp()
  // A list, a batch that is refused as a whole and a condition on a change are for the real emulator.
  const forReal = [
    'J02',
    'J04',
    'J09',
    'J12',
    'J13',
    'J14',
    'J17',
    'J18',
    'J19',
    'K03',
    'K05',
    'K08',
  ]
  const isOfAnEnd = (id: string) => id.startsWith('X')
  const asked = CHANNEL_QUESTIONS.filter(id => !forReal.includes(id) && !isOfAnEnd(id))
  assert.equal(asked.length, 13 + 5 + 7 + 2 + 2)
  // How a page ends: these questions wait for what does not come, so they are asked meanwhile, in two labs of their own.
  const ends = CHANNEL_QUESTIONS.filter(isOfAnEnd)
  assert.equal(ends.length, 6)
  const [rows = [], ...ofEnds] = await Promise.all([
    askFirestore(withLooks(place), asked),
    ...[0, 1].map(async half => {
      const { place: other } = await startLab(t)
      return askFirestore(
        other,
        ends.filter((_, i) => i % 2 === half),
      )
    }),
  ])
  assert.deepEqual(differences([...rows, ...ofEnds.flat()]), [])
  const polled = rows.find(({ id }) => id === 'J23')?.answer.varies
  assert.deepEqual(polled, { severalAnswers: true })

  for (const { authorization = '' } of emulator.channels.received)
    assert.match(authorization, /^$|^Bearer [\w-]+\.[\w-]+\.$/)
  const told = log.join('\n')
  assert.ok(!/eyJ|@app-a\.test|kc_|Bearer/.test(told), 'the log has no token, address or document')
  await happens("the emulator's channels end with those of the pages", () => {
    return emulator.channels.open() === 0
  })
})

test('a token counts wherever the library puts it, once, and a line that is none makes a visitor', async t => {
  const { open, user, administrator, person, emulator } = await startLab(t)
  const line = `Authorization:${user}`
  const signedOut = `REMOVE 2 7 ${NO}`
  const [believed, refused] = [/^CURRENT 2$/, /^REMOVE 2 7 /]
  for (const [opening, heard] of [
    [{ lines: [line] }, believed],
    [{ lines: ['X-Goog-Api-Client:gl-js/', `aUTHORIZATION: ${user} `] }, believed],
    [{ inAddress: [line] }, believed],
    [{ headers: { authorization: user } }, believed],
    [{ lines: [`Authorization :${user}`] }, refused],
    [{ lines: ['Authorization :Bearer owner'] }, refused],
    [{ inAddress: [` Authorization:${user}`] }, refused],
    [{ lines: [`X-Other:a\nAuthorization:${user}`] }, refused],
    [{ lines: [line], query: { access_token: user.slice(7) } }, refused],
    [{ lines: [line], inAddress: [line] }, /^error UNAUTHENTICATED Request had invalid/],
    [{ lines: [line, line] }, /^error UNAUTHENTICATED Request had invalid/],
    [{ lines: [line], headers: { authorization: administrator } }, /^error UNAUTHENTICATED Req/],
    [{ lines: [`X:${user}`, 'authorization:Bearer owner'] }, /^error UNAUTHENTICATED Request/],
  ] as const) {
    const channel = await open('Listen', [target('kc_signed/x', 2)], opening as object)
    const events = await channel.until(/^CURRENT|^REMOVE|^close$/)
    const at = JSON.stringify(opening).replaceAll(person.idToken, '<token>')
    assert.ok(
      events.some(event => heard.test(event)),
      `${at}: ${events}`,
    )
    if (heard === refused) assert.ok(events.includes(signedOut), at)
    if (heard === believed) await channel.leave()
  }
  const asked = emulator.channels.received.map(({ authorization = '' }) => authorization)
  assert.deepEqual([...new Set(asked)].length, 2, 'the user and a visitor')
  assert.ok(!asked.some(one => one.includes(person.idToken) || one === 'Bearer owner'))
})

test('messages count once, whole and in their order, however they come', async t => {
  const { open, started, emulator, ask } = await startLab(t)
  const channel = await open('Listen', [target('kc_open/a', 2), target('kc_open/b', 4)])
  await channel.until(/^CURRENT 4$/)
  const numbers = () =>
    emulator.channels.received.map(
      ({ message }) => message.addTarget?.documents.documents[0].split('/').at(-1) ?? 'end',
    )
  assert.deepEqual(numbers(), ['a', 'b'], 'two messages in one request')

  // The fourth comes before the third, and the third twice.
  assert.equal((await channel.send(3, target('kc_open/d', 8))).status, 200)
  assert.equal((await channel.send(2, target('kc_open/c', 6))).status, 200)
  assert.equal((await channel.send(2, target('kc_open/c', 6))).status, 200)
  await channel.until(/^CURRENT 8$/)
  assert.deepEqual(numbers(), ['a', 'b', 'c', 'd'])

  /** The same kind of message, one byte at a time; `cut`: the connection ends before the last one. */
  const byBytes = (number: number, message: Json, isCut: boolean) =>
    new Promise<string>((done, fail) => {
      const body = String(new URLSearchParams(formOf(number, [message]) as any))
      const path = channel.address({ SID: channel.sid, RID: '9', AID: '0' })
      const head = `POST ${path} HTTP/1.1\r\nHost: ${FIRESTORE}\r\nConnection: close\r\nContent-Length: ${body.length}\r\n\r\n`
      const to = { host: '127.0.0.1', port: started.port, rejectUnauthorized: false }
      const socket = connect({ ...to, servername: FIRESTORE }, async () => {
        socket.setNoDelay(true).write(head)
        for (const byte of isCut ? body.slice(0, -1) : body) {
          socket.write(byte)
          await new Promise(next => setImmediate(next))
        }
        if (isCut) socket.destroy()
      })
      let text = ''
      socket.on('data', bytes => (text += String(bytes)))
      socket.on('close', () => done(text)).on('error', fail)
    })
  assert.equal(await byBytes(4, target('kc_open/cut', 10), true), '')
  assert.match(await byBytes(4, target('kc_open/e', 10), false), /^HTTP\/1\.1 200 /)
  await channel.until(/^CURRENT 10$/)
  assert.deepEqual(numbers(), ['a', 'b', 'c', 'd', 'e'])
  assert.match(channel.raw, /é😀/)

  // A name that nobody has, one of another kind, a mark beyond the end, and requests that are not whole.
  const get = (more: object) => ask(channel.address({ RID: 'rpc', AID: '0', ...more }))
  const unknown = await get({ SID: 'made-up' })
  assert.deepEqual([unknown.status, unknown.text], [400, 'Error: Unknown SID'])
  const { sid } = channel
  const elsewhere = channel.address({ SID: sid, RID: 'rpc', AID: '0' }).replace('Listen', 'Write')
  assert.equal((await ask(elsewhere)).status, 400)
  for (const AID of ['999', '-1', 'x']) assert.equal((await get({ SID: sid, AID })).status, 400)
  for (const body of ['', 'count=1&ofs=5', 'count=x&ofs=5&req0___data__={}'])
    for (const more of [{ SID: sid, AID: '0' }, {}]) {
      const answer = await ask(channel.address({ RID: '7', ...more }), { method: 'POST', body })
      assert.equal(answer.status, 400, body)
    }
  assert.equal((await ask(channel.address({ SID: sid }), { method: 'PUT' })).status, 404)
})

test('a refused target ends alone, and a change elsewhere ends only the one whose rule looks at it', async t => {
  const { open, user, administrator, put, emulator, log } = await startLab(t)
  const lines = [`Authorization:${user}`]
  const first = [target('kc_open/a', 2), target('kc_flagged/one', 4)]
  const page = await open('Listen', first, { lines })
  await page.until(/^CURRENT 4$/)
  const chief = await open('Listen', first, { lines: [`Authorization:${administrator}`] })
  await chief.until(/^CURRENT 4$/)

  const there = { ...target('kc_open/a', 6), database: DATABASE.replace(PROJECT, 'app-b') }
  const query = (structuredQuery: Json, parent = `${DATABASE}/documents`) => ({
    database: DATABASE,
    addTarget: { targetId: 6, query: { parent, structuredQuery } },
  })
  const elsewhere = '3 Cannot add a target for a different database.'
  const [from, id] = [[{ collectionId: 'kc_open' }], { fieldPath: '__name__' }]
  const value = { referenceValue: nameOf('kc_open/a').replace(PROJECT, 'app-b') }
  const where = { fieldFilter: { field: id, op: 'EQUAL', value } }
  const before = emulator.channels.received.length
  let number = 1
  for (const [message, words] of [
    [target('kc_notes/of-somebody', 6), `7 ${NO}`],
    [there, elsewhere],
    [query({ from }, `${DATABASE}/documents`.replace(PROJECT, 'app-b')), elsewhere],
    [query({ from }, nameOf('kc_open')), '3 Request contains an invalid argument.'],
    [query({ from, where }), `3 The request was for database '${DATABASE}' but was attempting`],
    [{ ...query({ from }), kovo: 1 }, '3 Invalid JSON payload received. Unknown name "kovo"'],
    [{ database: DATABASE, addTarget: { targetId: 6 } }, '3 Request contains an invalid arg'],
    [{ database: DATABASE, addTarget: { ...first[0].addTarget, targetId: 6, once: true } }, '12 '],
  ] as const) {
    await page.send((number += 1), message)
    const events = await page.next(/^REMOVE 6 /)
    assert.ok(events.at(-1)?.startsWith(`REMOVE 6 ${words}`), String(events))
  }
  assert.equal(emulator.channels.received.length, before + 1, 'only the first was for the emulator')

  await put('kc_flags/door', { open: { booleanValue: false } })
  assert.deepEqual(await page.next(/^REMOVE 4 /), [`REMOVE 4 7 ${NO}`])
  await put('kc_open/a', { t: { stringValue: 'later' } })
  await page.next(/^document in 2$/)
  // The page may let go of what is over, and use its number again.
  await page.send(10, { removeTarget: 4 }, target('kc_open/a', 4))
  await page.until(/^CURRENT 4$/)
  assert.deepEqual(
    page.events.filter(event => event.endsWith('4')),
    ['REMOVE 4', 'ADD 4', 'document in 4', 'CURRENT 4'],
  )
  await put('kc_flags/door', { open: { booleanValue: true } })
  await put('kc_flagged/one', { a: { integerValue: '2' } })
  await chief.next(/^document in 4$/)
  assert.ok(!chief.events.some(event => event.startsWith('REMOVE')), 'no rule holds for it')
  assert.ok(!(page.raw + log.join('\n')).includes('kc_secret'), 'no word of the rules goes on')
})

test('a channel ends with its page, with its token and with the emulator, and says why', async t => {
  const { open, user, rig, put, emulator, ask, log } = await startLab(t)
  const { channels } = emulator
  const lines = [`Authorization:${user}`]
  const known = async (page: { sid: string; address: (more: object) => string }) => {
    const params = { SID: page.sid, RID: '5', AID: '0' }
    const body = 'count=0&ofs=0'
    return (await ask(page.address(params), { method: 'POST', body })).status === 200
  }
  const listening = async (opening: object = {}) => {
    const page = await open('Listen', [target('kc_open/a', 2)], opening)
    await page.until(/^CURRENT 2$/)
    return page
  }
  const one = await listening()
  await one.leave()
  await happens('it ends at once', () => channels.open() === 0)
  assert.equal(await known(one), false)

  // A page that goes without a word: nothing is heard of it for as long as the protocol says.
  const gone = [await listening(), await listening({ lines })]
  rig.clock.at += SIGN_OF_LIFE_MS - 1000
  await sleep(A_LOOK)
  assert.equal(channels.open(), 2)
  rig.clock.at += 1000
  await happens('it ends then', () => channels.open() === 0)
  for (const page of gone) assert.equal(await known(page), false)

  // One that is there and hears nothing gets a sign of life in that time, and its answer ends.
  const quiet = await listening()
  const params = { SID: quiet.sid, RID: 'rpc', AID: '0', CI: '0', TYPE: 'xmlhttp' }
  const lasting = ask(quiet.address(params))
  await sleep(50)
  rig.clock.at += SIGN_OF_LIFE_MS
  assert.match((await lasting).text, /\["noop"\]\]\]$/)
  assert.equal(await known(quiet), true)

  // The end of a token, while nothing changes.
  const { exp } = JSON.parse(Buffer.from(user.split('.')[1] ?? '', 'base64url').toString())
  const words = 'error UNAUTHENTICATED Missing or invalid authentication.'
  const signedIn = await listening({ lines })
  const changing = await open('Write', [{ database: DATABASE }], { lines })
  await changing.until(/^ready$/)
  rig.clock.at = (exp + 5) * 1000
  const [heard, heardToo] = [signedIn, changing].map(page => page.until(/^close$/))
  await sleep(A_LOOK)
  assert.equal(signedIn.events.at(-1), 'CURRENT 2', 'plain calls still take it')
  rig.clock.at += 1000
  assert.deepEqual((await heard)?.slice(-2), [words, 'close'])
  assert.deepEqual(await heardToo, ['ready', words, 'close'])
  // No change is made with it either, however soon after its end.
  const late = await open('Write', [{ database: DATABASE }], { lines })
  const write = { update: { name: nameOf('kc_open/late'), fields: {} } }
  await late.send(1, { streamToken: 'MA==', writes: [write] })
  assert.deepEqual(await late.until(/^close$/), ['ready', words, 'close'])
  assert.ok(!JSON.stringify(emulator.received()).includes('kc_open/late'))

  // What the emulator says and Kovo does not know ends the channel, and nobody hears it.
  for (const content of [
    [{ targetChange: { targetChangeType: 'ADD', kc_secret: 1 } }],
    [{ error: { message: 'kc_secret', status: 'UNKNOWN' } }],
    ['close'],
  ]) {
    const page = await listening()
    channels.say(content)
    const events = await page.until(/^close$/)
    assert.deepEqual(events.slice(-2), ['error INTERNAL Internal error encountered.', 'close'])
    assert.ok(!(page.raw + log.join('\n')).includes('kc_secret'))
  }
  // A document that no target shows any longer: its name goes on, what it says does not.
  const page = await listening()
  const document = { name: nameOf('kc_open/a'), fields: { t: { stringValue: 'kc_secret' } } }
  channels.say([{ documentChange: { document, removedTargetIds: [1] } }])
  channels.say([{ documentChange: { document, targetIds: [99] } }])
  await put('kc_open/a', { t: { stringValue: 'later' } })
  assert.ok((await page.next(/^document in 2$/)).includes('documentRemove'))
  assert.ok(!page.raw.includes('kc_secret'))
})

test('a batch of changes is judged like a plain call, and a wrong one ends the channel', async t => {
  const { open, user, emulator } = await startLab(t)
  const lines = [`Authorization:${user}`]
  const write = { update: { name: nameOf('kc_open/w'), fields: {} } }
  const invalid = 'error INVALID_ARGUMENT'
  for (const [first, second, events] of [
    [{ database: DATABASE }, { writes: [write] }, ['ready', 'written']],
    [
      { database: DATABASE },
      { writes: [{ delete: 'kc_open/w' }] },
      ['ready', `${invalid} Request`],
    ],
    [
      { database: DATABASE },
      { writes: [write], transaction: 'AAE=' },
      ['ready', `${invalid} Inva`],
    ],
    [{ database: DATABASE.replace(PROJECT, 'app-b') }, {}, [`${invalid} The request was for`]],
    [{ database: DATABASE, writes: [write] }, {}, [`${invalid} Request contains`]],
  ] as const) {
    const before = emulator.received().length
    const page = await open('Write', [first, second], { lines })
    const last = events.at(-1) ?? ''
    const heard = await page.until(new RegExp(`^${last}`))
    assert.deepEqual(
      heard
        .filter(event => event !== 'close')
        .map((event, i) => event.startsWith(events[i] ?? '-')),
      events.map(() => true),
      heard.join('; '),
    )
    assert.equal(emulator.received().length - before, last === 'written' ? 1 : 0)
  }
})

test('a page over HTTP/2, as browsers come, hears of a change, and a change waits for a transaction to end', async t => {
  const { place, open, put, emulator, user } = await startLab(t)
  const session = place.connect()
  t.after(() => session.destroy())
  const base = `/google.firestore.v1.Firestore/Listen/channel?${new URLSearchParams({ VER: '8', database: DATABASE })}`
  const request = (path: string, headers: object = {}, body?: string) => {
    const stream = session.request({ ':path': base + path, ...headers }).setEncoding('utf8')
    stream.end(body)
    return stream
  }
  const post = async (headers: object) => {
    const body = String(new URLSearchParams(formOf(0, [target('kc_signed/a', 2)]) as any))
    let text = ''
    for await (const chunk of request('&RID=1', { ':method': 'POST', ...headers }, body))
      text += chunk
    return text
  }
  await put('kc_signed/a', { t: { stringValue: 'first' } })
  const opened = await post({ authorization: user })
  const sid = JSON.parse(opened.slice(opened.indexOf('\n')))[0][1][1]
  let heard = ''
  const lasting = request(`&RID=rpc&AID=0&CI=0&TYPE=xmlhttp&SID=${sid}`)
  lasting.on('data', chunk => (heard += chunk))
  await happens('it listens', () => heard.includes('CURRENT'))
  await put('kc_signed/a', { t: { stringValue: 'second' } })
  await happens('it hears of the change', () => heard.includes('"second"'))

  const page = await open('Write', [{ database: DATABASE }], { lines: [`Authorization:${user}`] })
  await page.until(/^ready$/)
  const before = emulator.received().length
  emulator.refuseNext(409, 'ABORTED', 'Transaction lock timeout.', 2)
  const write = { update: { name: nameOf('kc_open/held'), fields: {} } }
  await page.send(1, { streamToken: 'MA==', writes: [write] })
  assert.deepEqual(await page.until(/^(written|error)/), ['ready', 'written'])
  const commits = emulator.received().slice(before)
  assert.equal(commits.filter(({ path }) => path.endsWith(':commit')).length, 3)
})

test('what a page has handed over is made without it too, until a change is refused or its token runs out', async t => {
  const { open, user, rig, emulator, ask, log } = await startLab(t)
  const lines = [`Authorization:${user}`]
  const set = (path: string) => ({
    streamToken: 'MA==',
    writes: [{ update: { name: nameOf(path), fields: {} } }],
  })
  /** Hands over these changes in one request, while a transaction holds the first of them `times` times. */
  const handOver = async (paths: string[], times: number) => {
    const page = await open('Write', [{ database: DATABASE }], { lines })
    await page.until(/^ready$/)
    const before = emulator.received().length
    emulator.refuseNext(409, 'ABORTED', 'Transaction lock timeout.', times)
    assert.equal((await page.send(1, ...paths.map(set))).status, 200)
    /** The changes the emulator was asked for since. */
    const asked = () =>
      emulator
        .received()
        .slice(before)
        .map(({ body }) => body.writes[0].update.name.split('/').at(-1))
    return { page, asked }
  }
  const lineOf = (words: string) => () =>
    log.some(line => line.startsWith(`lab-firestore call="Write" who=user ${words}`))

  const refused = await handOver(['kc_open/a1', 'kc_notes/of-somebody', 'kc_open/a3'], 2)
  await refused.page.leave()
  await happens('the second is refused', lineOf('status=403 code=PERMISSION_DENIED'))
  await sleep(50)
  assert.deepEqual(refused.asked(), ['a1', 'a1', 'a1', 'of-somebody'])

  // A page that goes without a word, while its first change still waits.
  const gone = await handOver(['kc_open/b1', 'kc_open/b2'], Infinity)
  rig.clock.at += SIGN_OF_LIFE_MS
  const isKnown = async () => {
    const params = { SID: gone.page.sid, RID: '5', AID: '0' }
    const answer = await ask(gone.page.address(params), { method: 'POST', body: 'count=0&ofs=0' })
    return answer.status === 200
  }
  await sleep(A_LOOK)
  assert.equal(await isKnown(), false)
  emulator.refuseNext(409, 'ABORTED', 'Transaction lock timeout.')
  await happens('both are made', () => gone.asked().at(-1) === 'b2')

  const late = await handOver(['kc_open/c1', 'kc_open/c2'], Infinity)
  await late.page.leave()
  await happens('it is asked again', () => late.asked().length > 1)
  const { exp } = JSON.parse(Buffer.from(user.split('.')[1] ?? '', 'base64url').toString())
  rig.clock.at = (exp + 6) * 1000
  await happens('the token ends it', lineOf('status=401 code=UNAUTHENTICATED'))
  await sleep(150)
  const { length } = late.asked()
  emulator.refuseNext(409, 'ABORTED', 'Transaction lock timeout.')
  await sleep(150)
  assert.equal(late.asked().length, length, 'nobody asks for it any more')
  assert.ok(!late.asked().includes('c2'))
})

test('a question to the emulator that breaks off ends the channel and refuses no target', async t => {
  const { open, user, ask, administrator, emulator } = await startLab(t)
  const lines = [`Authorization:${user}`]
  const headers = { authorization: administrator }
  const change = { method: 'PATCH', headers, body: '{"fields":{}}' }
  for (const breakOff of [
    () => emulator.breakNext(2),
    () => emulator.refuseNext(500, 'INTERNAL', 'kc_secret', 2),
    () => emulator.refuseNext(400, 'INVALID_ARGUMENT', 'kc_secret', 2),
  ]) {
    const page = await open('Listen', [target('kc_flagged/one', 2)], { lines })
    await page.until(/^CURRENT 2$/)
    // The change itself, after which the server asks whether the target may still be seen, and that question.
    breakOff()
    assert.equal((await ask(`/v1/${nameOf('kc_open/a')}`, change)).status, 500)
    assert.deepEqual(await page.next(/^close$/), [
      'error INTERNAL Internal error encountered.',
      'close',
    ])
  }
  const again = await open('Listen', [target('kc_flagged/one', 2)], { lines })
  await again.until(/^CURRENT 2$/)
})

test('a page that reads slowly is waited for, also past its time, and the calls beside it go on', async t => {
  const { place, rig, emulator } = await startLab(t)
  const session = place.connect()
  t.after(() => session.destroy())
  const base = `/google.firestore.v1.Firestore/Listen/channel?${new URLSearchParams({ VER: '8', database: DATABASE })}`
  const read = async (path: string, more: object = {}, body?: string) => {
    const stream = session.request({ ':path': path, ...more }).setEncoding('utf8')
    stream.end(body)
    let text = ''
    for await (const chunk of stream) text += chunk
    return text
  }
  const body = String(new URLSearchParams(formOf(0, [target('kc_open/a', 2)]) as any))
  const opened = await read(`${base}&RID=1`, { ':method': 'POST' }, body)
  const sid = JSON.parse(opened.slice(opened.indexOf('\n')))[0][1][1]
  const events: string[] = []
  const texts: string[] = []
  let seen = 0
  const listen = () => {
    const take = createPieceReader((number: number, content: Json) => {
      assert.equal(number, ++seen, 'every message once and in order')
      events.push(...told(content))
      const text = content[0]?.documentChange?.document.fields.t.stringValue
      if (text !== undefined) texts.push(text.split(' ', 1)[0])
    })
    return session
      .request({ ':path': `${base}&RID=rpc&AID=${seen}&CI=0&TYPE=xmlhttp&SID=${sid}` })
      .on('data', take)
  }
  const slow = listen()
  await happens('it listens', () => events.includes('CURRENT 2'))
  texts.length = 0
  slow.pause()
  const times = 40
  for (let i = 0; i < times; i++) {
    const fields = { t: { stringValue: `${i} ${'x'.repeat(1_000_000)}` } }
    const document = { name: nameOf('kc_open/a'), fields }
    emulator.channels.say([{ documentChange: { document, targetIds: [1] } }])
  }
  await sleep(300)
  const waiting = emulator.channels.unsent()
  assert.ok(waiting > 30_000_000, `most of it stays at the emulator: ${waiting}`)
  rig.clock.at += 3 * SIGN_OF_LIFE_MS
  await sleep(A_LOOK)
  for (let i = 0; i < 20; i++) assert.match(await read(`/v1/${nameOf('kc_open/a')}`), /é😀/)
  assert.ok(texts.length < times)
  slow.resume()
  // Its time was over long ago, so it ends with what it is writing, and the page comes back for the rest.
  await new Promise(done => slow.once('end', done))
  listen()
  await happens('everything arrives', () => texts.length === times)
  assert.deepEqual(texts.map(Number), [...Array(times).keys()])
})

test('whoever names a channel that is not there hears it before the message has come', async t => {
  const { place } = await startLab(t)
  const session = place.connect()
  t.after(() => session.destroy())
  for (const kind of ['Listen', 'Write'])
    for (const [more, status] of [
      ['SID=made-up&AID=0', 400],
      ['SID=made-up&TYPE=terminate', 200],
    ] as const) {
      const stream = session.request({
        ...{ ':method': 'POST', ':path': `/google.firestore.v1.Firestore/${kind}/channel?${more}` },
        'content-length': String(100 * 2 ** 20),
      })
      stream.on('error', () => {})
      stream.write('count=1&')
      const got = await new Promise(done =>
        stream.on('response', headers => done(headers[':status'])),
      )
      stream.close()
      assert.equal(got, status, `${kind} ${more}`)
    }
})
