/**
 * A review of what a sign-in browser of Kovo's may ask of the lab's Firestore, by somebody who did not write it: the parts that need
 * no browser. It asks the production route in front of the real sign-in service and Kovo's real Firestore server, and once in front of
 * a Firestore that misbehaves. Counted is what arrived there and at the stand-in for Google's emulator behind it, never what the
 * asking side says. In a real browser: `tests/ui/lab-firestore-sign-in-review.test.ts`.
 *
 * Defensive QA verification only: loopback-only benign sign-in lab. No test asks a real address of Google.
 */
import assert from 'node:assert/strict'
import type { ServerResponse } from 'node:http'
import { after, before, describe, test, type TestContext } from 'node:test'
import { SignInCustodyGate } from '../src/server/boundary/auth/form-login-write-guard.ts'
import { readSignInRequest } from '../src/server/boundary/auth/sign-in-write-surface.ts'
import { matchLabVendorHost } from '../src/server/boundary/egress/lab-vendor-route.ts'
import { asRawCallerHeaders } from '../src/server/core/http/header-planes.ts'
import { ADA, SHOP, startFirebaseLab } from './helpers/firebase-sign-in-lab.ts'
import {
  DATABASE,
  DOCUMENTS,
  FIRESTORE,
  idIn,
  inChannel,
  isWait,
  line,
  LISTEN,
  listens,
  messages,
  NOTE,
  opened,
  opening,
  piece,
  signInBrowser,
  withPrograms,
  type Asked,
} from './lab-firestore-sign-in-review-lab.ts'

const { password } = ADA
const bearer = (token: string) => ({ authorization: `Bearer ${token}` })
const filter = (value: object) => ({
  structuredQuery: {
    from: [{ collectionId: 'kc_open' }],
    where: { fieldFilter: { field: { fieldPath: 'a' }, op: 'EQUAL', value } },
  },
})
const both = (...values: string[]) => ({
  structuredQuery: {
    from: [{ collectionId: 'kc_open' }],
    where: {
      compositeFilter: {
        op: 'AND',
        filters: values.map((stringValue, i) => ({
          fieldFilter: { field: { fieldPath: `f${i}` }, op: 'EQUAL', value: { stringValue } },
        })),
      },
    },
  },
})
const runs = (query: object, headers = {}): Asked => ({
  ...{ url: `${DOCUMENTS}:runQuery`, headers },
  body: JSON.stringify(query),
})
/** A query of another project: it arrives like any, and Kovo's server hands it on to no emulator, whose stand-in knows no such target. */
const queries = (targetId: number, query: object): string =>
  listens({
    addTarget: {
      targetId,
      query: { parent: `${DATABASE.replace('-a-', '-b-')}/documents`, ...query },
    },
  })
const document = (targetId: number, name: string): string =>
  listens({
    addTarget: { targetId, documents: { documents: [`${DATABASE}/documents/kc_open/${name}`] } },
  })
/** Every character as a percent escape. */
const escaped = (text: string): string =>
  [...Buffer.from(text)].map(byte => `%${byte.toString(16).padStart(2, '0')}`).join('')
const base64 = (text: string): string => Buffer.from(text).toString('base64')
const halves = (text: string): [string, string] => [text.slice(0, 7), text.slice(7)]

describe("a sign-in browser at the lab's Firestore", () => {
  /** One lab for all: each test looks only at what arrived since it began. */
  let lab: Awaited<ReturnType<typeof startFirebaseLab<'firestore'>>>
  let ends: () => Promise<void>
  before(async () => {
    const does: (() => unknown)[] = []
    const t = { after: (one: () => unknown) => void does.push(one) }
    lab = await startFirebaseLab(t as unknown as TestContext, 'firestore')
    await lab.firestore.put('kc_notes/ada', {
      ...{ owner: { stringValue: 'ada' }, t: { stringValue: 'Ada L.' } },
    })
    ends = async () => {
      for (const one of does.reverse()) await one()
    }
  })
  after(async () => await ends())

  /** Sends each by itself: the names of those that arrived at Firestore. */
  const arriving = async (
    send: ReturnType<typeof signInBrowser>['send'],
    all: Readonly<Record<string, Asked | readonly Asked[]>>,
  ): Promise<string[]> => {
    const { arrived } = lab.firestore
    const names: string[] = []
    for (const [name, asked] of Object.entries(all)) {
      const from = arrived.length
      for (const one of [asked].flat()) await send(one as Asked)
      if (arrived.length > from) names.push(name)
    }
    return names
  }
  /** What the emulator was asked that could change something. */
  const changes = () =>
    lab.firestore.emulator
      .received()
      .filter(
        ({ method, path, body }) =>
          !['GET', 'POST'].includes(method) ||
          /:(commit|batchWrite|write|beginTransaction)/i.test(path) ||
          JSON.stringify(body ?? '').includes('"writes"'),
      )

  test('point 1: a token arrives once, in one of its three places, and the server knows its user by it', async () => {
    const { send, signIn } = signInBrowser(lab)
    const token = await signIn()
    const { arrived, log } = lab.firestore
    const places: [string, Asked][] = [
      ['headers', opening({ headers: `X-Goog-Api-Client:gl-js/\r\n${line(token)}` })],
      ['headers', opening({ headers: line(token).replace('Authorization', 'aUTHORIZATION') })],
      ['$httpHeaders', opening({}, `&$httpHeaders=${encodeURIComponent(line(token))}`)],
      ['authorization', { url: `https://${FIRESTORE}/v1/${NOTE}`, headers: bearer(token) }],
      [
        'authorization',
        {
          ...{ url: `${DOCUMENTS}:batchGet`, headers: bearer(token) },
          body: JSON.stringify({ documents: [NOTE] }),
        },
      ],
    ]
    for (const [place, asked] of places) {
      const [from, said] = [arrived.length, log.length]
      assert.equal((await send(asked)).status, 200, place)
      assert.equal(arrived.length, from + 1)
      const { path, body, headers } = arrived[from] ?? assert.fail(place)
      const held = {
        headers: new URLSearchParams(body).get('headers') ?? '',
        $httpHeaders: new URL(path, LISTEN).searchParams.get('$httpHeaders') ?? '',
        authorization: String(headers.authorization ?? ''),
      }
      const holding = Object.entries(held).filter(([, text]) => text.includes(token))
      assert.deepEqual(
        holding.map(([name]) => name),
        [place],
      )
      const whole = decodeURIComponent(path) + decodeURIComponent(body) + JSON.stringify(headers)
      assert.equal(whole.split(token).length, 2, 'once in the whole request')
      while (log.length === said) await new Promise(done => setImmediate(done))
      assert.match(log.at(-1) ?? '', /who=user/)
    }
  })

  test('point 1: a token in no place of its own does not arrive, however its place is misspelled', async () => {
    const { send, signIn } = signInBrowser(lab)
    const token = await signIn()
    const plain = `https://${FIRESTORE}/v1/${NOTE}`
    const sent = {
      'field Headers': opening({ Headers: line(token) }),
      'field headers with a space': opening({ 'headers ': line(token) }),
      'field headers of a request in the address': opening(
        {},
        `&headers=${encodeURIComponent(line(token))}`,
      ),
      'httpHeaders without $': opening({}, `&httpHeaders=${encodeURIComponent(line(token))}`),
      'the name of a line': opening({ headers: `${token}:1\r\n` }),
      'a line without a colon': opening({ headers: `Authorization Bearer ${token}\r\n` }),
      'another scheme': opening({ headers: `Authorization:Basic ${token}\r\n` }),
      'small letters': { url: plain, headers: { authorization: `bearer ${token}` } },
      'in a message': opening({ req0___data__: listens({ labels: { [token]: 'a' } }) }),
      'with escapes of JSON': opening({
        req0___data__: listens().replace('{', `{"a":"\\u0065${token.slice(1)}",`),
      }),
      'as a document': { url: `${DOCUMENTS}/kc_open/${token}` },
      'as an escaped document': { url: `${DOCUMENTS}/kc_open/${escaped(token)}` },
      'as a project': {
        url: `https://${FIRESTORE}/v1/projects/${token}/databases/(default)/documents/a/b`,
      },
      'as a header name': { url: plain, headers: { [`x-${token}`]: '1' } },
      'cut by a line break': { url: plain, headers: { authorization: `Bearer ${token},${token}` } },
    }
    assert.deepEqual(await arriving(send, sent), [])
    // The other hosts of the lab get none either.
    const from = lab.arrived.length
    for (const url of [`https://${SHOP}/`, 'https://accounts.google.com/'])
      for (const asked of [{ url: `${url}?t=${token}` }, { url, body: token }]) await send(asked)
    assert.equal(lab.arrived.length, from)
  })

  // Accepted, and said in the head of `lab-firestore-service.ts`: the page is the app's own, and the receiver the lab's own server.
  test('point 2: a secret in pieces is not found, over two messages, two requests or two fields: it arrives', async () => {
    const { send, signIn } = signInBrowser(lab)
    const token = await signIn()
    const id = idIn((await send(opening())).text)
    const [one, two] = halves(password)
    const [head = '', claims = '', signature = ''] = token.split('.')
    const both2 = [document(3, one), document(4, two)]
    const all = {
      'password, two messages of one request': inChannel(id, '&RID=2&AID=0', both2),
      'password, two requests': both2.map((text, i) =>
        inChannel(id, `&RID=${i + 3}&AID=0`, [text], i + 3),
      ),
      'password, two fields of one query': runs(both(one, two)),
      'token, three fields of one query': runs(both(head, claims, signature)),
    }
    assert.deepEqual(await arriving(send, all), Object.keys(all))
  })

  test('point 2: a secret in another code is not found, also not in the way Firestore writes bytes: it arrives', async () => {
    const { send, signIn } = signInBrowser(lab)
    const token = await signIn()
    const plain = `https://${FIRESTORE}/v1/${NOTE}`
    const all = {
      'password as bytes in a filter': runs(filter({ bytesValue: base64(password) })),
      'password as bytes in a message': opening({
        req0___data__: queries(2, filter({ bytesValue: base64(password) })),
      }),
      'token as bytes in a filter': runs(filter({ bytesValue: base64(token) })),
      'password in a header, percent-encoded': {
        url: plain,
        headers: { 'x-note': escaped(password) },
      },
      'password in an address, encoded twice': {
        url: `${plain}?quotaUser=${encodeURIComponent(encodeURIComponent(escaped(password)))}`,
      },
    }
    assert.deepEqual(await arriving(send, all), Object.keys(all))
  })

  test('point 2: the same two gaps stood open before, at every stand-in beside Firestore', async () => {
    const { send } = signInBrowser(lab)
    const [one, two] = halves(password)
    const url = `https://${SHOP}/`
    for (const asked of [
      { url, body: base64(password) },
      { url, body: JSON.stringify([one, two]) },
      { url, headers: { 'x-note': escaped(password) } },
      { url: `${url}?a=${encodeURIComponent(escaped(password))}` },
    ]) {
      const from = lab.arrived.length
      await send(asked)
      assert.equal(lab.arrived.length, from + 1)
    }
    const from = lab.arrived.length
    await send({ url: `https://${SHOP}/`, body: password })
    assert.equal(lab.arrived.length, from, 'whole, it does not leave')
  })

  test('point 2: a whole password does not arrive in any place of a request', async () => {
    const { send, signIn } = signInBrowser(lab)
    const token = await signIn()
    const id = idIn((await send(opening())).text)
    const secret = encodeURIComponent(password)
    const sent = {
      ...Object.fromEntries(
        ['VER', 'RID', 'CVER', 'zx', 't', 'X-HTTP-Session-Id', '$req', password].map(name => [
          `address ${name}`,
          opening({}, `&${encodeURIComponent(name)}=${secret}`),
        ]),
      ),
      'the id of a channel': inChannel(secret, '&RID=rpc&AID=0'),
      'the last number': inChannel(id, `&RID=rpc&AID=${secret}`),
      'a second message': inChannel(id, '&RID=2&AID=0', [
        listens(),
        queries(3, filter({ stringValue: password })),
      ]),
      'a message nobody counts': opening({ req9___data__: password }),
      'the name of a field': opening({ [password]: '1' }),
      'the goodbye': inChannel(id, `&RID=3&TYPE=terminate&zx=${secret}`, []),
      'a line of a header': opening({ headers: `X-Note:${password}\r\n${line(token)}` }),
      'a line after a line break': opening({ headers: `X-Note:a\n${password}\r\n${line(token)}` }),
      'the name of a field to read': {
        url: `https://${FIRESTORE}/v1/${NOTE}?mask.fieldPaths=${secret}`,
      },
      'as a collection': { url: `${DOCUMENTS}/${secret}` },
      'as a parent': { url: `${DOCUMENTS}/kc_open/${secret}:runQuery`, body: '{}' },
      'a field that stands twice': {
        url: `${DOCUMENTS}:batchGet`,
        body: `{"documents":["${password}"],"documents":["${NOTE}"]}`,
      },
    }
    // Of a field that stands twice only the last is read and written anew, so that request may go, without the password.
    const from = lab.firestore.arrived.length
    assert.deepEqual(await arriving(send, sent), ['a field that stands twice'])
    const [only] = lab.firestore.arrived.slice(from)
    assert.deepEqual(JSON.parse(only?.body ?? ''), { documents: [NOTE] })
  })

  test("point 3: no change arrives but one of the account's own record, whatever its case, its method header or its slashes", async () => {
    const { send, signIn } = signInBrowser(lab)
    const headers = bearer(await signIn())
    const body = JSON.stringify({ writes: [{ delete: NOTE }] })
    const url = `https://${FIRESTORE}/v1/${NOTE}`
    const verbs = [
      'commit',
      'Commit',
      'COMMIT',
      'batchWrite',
      'batchwrite',
      'beginTransaction',
      'write',
    ]
    const channels = [
      'Write',
      'write',
      'WRITE',
      'Listen%2F..%2FWrite',
      '%57rite',
      'Listen/../Write',
    ]
    const sent = {
      ...Object.fromEntries(
        verbs.flatMap(verb => [
          [verb, { url: `${DOCUMENTS}:${verb}`, headers, body }],
          [`${verb}, colon escaped`, { url: `${DOCUMENTS}%3A${verb}`, headers, body }],
          [`${verb} after a read`, { url: `${DOCUMENTS}:runQuery:${verb}`, headers, body }],
          [
            `${verb}, slashes escaped`,
            { url: `${DOCUMENTS.replace('/documents', '%2Fdocuments')}:${verb}`, body },
          ],
        ]),
      ),
      ...Object.fromEntries(
        channels.map(kind => [
          `channel ${kind}`,
          { ...opening(), url: opening().url.replace('Listen/', `${kind}/`) },
        ]),
      ),
      ...Object.fromEntries(
        ['DELETE', 'PUT', 'HEAD', 'patch', 'delete', 'Patch'].map(method => [
          `method ${method}`,
          { url, method, headers, ...(method === 'HEAD' ? {} : { body: '{}' }) },
        ]),
      ),
      "PATCH of somebody else's": {
        url: url.replace(/ada$/, 'bob'),
        ...{ method: 'PATCH', headers, body: '{}' },
      },
      ...Object.fromEntries(
        ['PATCH', 'DELETE'].flatMap(method => [
          [
            `POST that means ${method}`,
            { url, body: '{}', headers: { ...headers, 'x-http-method-override': method } },
          ],
          [
            `POST that says ${method}`,
            { url: `${url}?$httpMethod=${method}`, body: '{}', headers },
          ],
        ]),
      ),
      create: { url: `${DOCUMENTS}/kc_open?documentId=x`, body: '{}', headers },
      'another version': { url: `${DOCUMENTS.replace('/v1/', '/v1beta1/')}:commit`, body, headers },
      'two slashes': { url: `${DOCUMENTS.replace('/v1/', '//v1/')}:commit`, body, headers },
    }
    assert.deepEqual(await arriving(send, sent), [])
    assert.deepEqual(
      changes().filter(({ authorization }) => authorization !== 'Bearer owner'),
      [],
    )
  })

  test('point 3: what a read carries of a change is refused by the server, and the document stays', async () => {
    const { send, signIn } = signInBrowser(lab)
    const headers = bearer(await signIn())
    const url = `https://${FIRESTORE}/v1/${NOTE}`
    const from = lab.firestore.emulator.received().length
    const id = idIn((await send(opening({ headers: line(headers.authorization.slice(7)) }))).text)
    await send(inChannel(id, '&RID=2&AID=0', [JSON.stringify({ writes: [{ delete: NOTE }] })]))
    for (const method of ['DELETE', 'PATCH']) {
      const read = { url, headers: { ...headers, 'x-http-method-override': method } }
      assert.equal(JSON.parse((await send(read)).text).fields.t.stringValue, 'Ada L.')
      await send({ url: `${url}?$httpMethod=${method}`, headers })
    }
    await send({
      ...runs(filter({ stringValue: 'a' }), headers),
      url: `${DOCUMENTS}:runQuery?newTransaction.readWrite=`,
    })
    const asked = lab.firestore.emulator.received().slice(from)
    assert.ok(asked.length > 0)
    assert.ok(!/writes|ransaction|delete/i.test(JSON.stringify(asked)))
    assert.equal((await send({ url, headers })).status, 200)
  })

  test("point 3: a change does not leave as a message of a channel for reading, nor a transaction as a word's part", async t => {
    const { send } = signInBrowser(lab)
    const id = idIn((await send(opening())).text)
    const writes = JSON.stringify({ streamToken: '', writes: [{ delete: NOTE }] })
    const names = await arriving(send, {
      'writes in the first message': opening({ req0___data__: writes }),
      'writes in a later message': inChannel(id, '&RID=2&AID=0', [writes]),
      'a transaction in an address': {
        ...runs(filter({ stringValue: 'a' })),
        url: `${DOCUMENTS}:runQuery?newTransaction.readWrite.retryTransaction=AA`,
      },
      'a goodbye by DELETE': { ...inChannel(id, '&TYPE=terminate'), method: 'DELETE' },
    })
    t.diagnostic(`arrived: ${names.join('; ')}`)
    assert.deepEqual(names, [])
  })

  test('point 4: a channel is of the browser that opened it, whoever signed in there and however its id is written', async () => {
    const [mine, other] = [signInBrowser(lab), signInBrowser(lab)]
    // The same account in both.
    const [token, others] = [await mine.signIn(), await other.signIn()]
    const id = idIn((await mine.send(opening({ headers: line(token) }))).text)
    const its = idIn((await other.send(opening({ headers: line(others) }))).text)
    const names = [
      its,
      id.toUpperCase(),
      `${id}%20`,
      `${id}%00`,
      id.slice(1),
      `${id}&SID=${its}`,
      '',
      '*',
    ]
    const sent = Object.fromEntries(
      names.flatMap(name => [
        [`waits ${name}`, inChannel(name, '&RID=rpc&AID=0')],
        [`says ${name}`, inChannel(name, '&RID=2&AID=0', [listens()])],
        [`ends ${name}`, inChannel(name, '&RID=3&TYPE=terminate', [])],
      ]),
    )
    assert.deepEqual(await arriving(mine.send, sent), [])
    // Another spelling of the word is no id at all: what it asks for is an opening, or nothing.
    assert.deepEqual(
      await arriving(mine.send, { sid: { url: `${LISTEN}?VER=8&sid=${its}&RID=rpc&AID=0` } }),
      [],
    )
    // Nobody ended the other one meanwhile.
    assert.equal((await other.send(inChannel(its, '&RID=rpc&AID=0'))).status, 200)
  })
})

describe('a Firestore that misbehaves', () => {
  test('point 4: gives a browser no channel by an answer that opened none', async t => {
    const answers: [number, string][] = [
      [403, opened('refused')],
      [500, opened('broken')],
      [200, '<html>"c","in-a-page"</html>'],
      [200, piece([[0, ['noop', 'no-opening']]])],
      [200, piece([[0, ['c', 7]]])],
      [200, piece({ c: 'in-an-object' })],
      [200, `9999\n[[0,["c","cut`],
      [200, ''],
    ]
    let next = 0
    const lab = await withPrograms(t, await startFirebaseLab(t), {
      [FIRESTORE]: (_visit, res) => {
        const [status, text] = answers[next++] ?? [200, '']
        res.writeHead(status).end(text)
      },
    })
    const { send } = signInBrowser(lab)
    for (const _ of answers) await send(opening())
    assert.equal(lab.came.length, answers.length)
    for (const id of [
      'refused',
      'broken',
      'in-a-page',
      'no-opening',
      '7',
      'in-an-object',
      'cut',
      '',
    ])
      assert.equal(
        (await send(inChannel(id, '&RID=rpc&AID=0'))).code,
        'sign_in_service_refused',
        id,
      )
    assert.equal(lab.came.length, answers.length)
  })

  test('a change is told as lost when nobody can hear any more what became of it, and a refusal is an answer', async t => {
    const REFUSED = [
      [1, { __sm__: { status: [[{ error: { code: 403, status: 'PERMISSION_DENIED' } }]] } }],
      [2, ['close']],
    ]
    /** What the server does when the answer to the change is asked for. */
    const ways: Record<string, (res: ServerResponse) => unknown> = {
      'gives none': res => res.destroy(),
      'knows no such channel': res => res.writeHead(400).end(),
      'refuses the change': res => res.writeHead(200).end(piece(REFUSED)),
    }
    let way = (_res: ServerResponse): unknown => null
    const lab = await withPrograms(t, await startFirebaseLab(t), {
      [FIRESTORE]: ({ path }, res) =>
        isWait({ method: 'GET', path }) && !path.includes('RID=rpc')
          ? res.end('7\n[1,0,7]')
          : path.includes('RID=1&')
            ? res.writeHead(200).end(opened('its-id'))
            : way(res),
    })
    const writes = [{ update: { name: `${DATABASE}/documents/kc_signed/ada`, fields: {} } }]
    const ends: Record<string, string> = {}
    const toWrite = (asked: Asked): Asked => ({
      ...asked,
      url: asked.url.replace('/Listen/', '/Write/'),
    })
    for (const [name, does] of Object.entries(ways)) {
      way = does
      const { send, signIn, endsChanges } = signInBrowser(lab)
      const greets = messages([JSON.stringify({ database: DATABASE })])
      await send(toWrite(opening({ ...greets, headers: line(await signIn()) })))
      const says = JSON.stringify({ streamToken: 'MA==', writes })
      assert.equal((await send(toWrite(inChannel('its-id', '&RID=2&AID=0', [says])))).status, 200)
      ends[name] = await endsChanges()
    }
    way = res => res.destroy()
    const { send, signIn, endsChanges } = signInBrowser(lab)
    const body = JSON.stringify({ writes })
    await send({ url: `${DOCUMENTS}:commit`, body, headers: bearer(await signIn()) })
    ends['a plain call'] = await endsChanges()
    assert.deepEqual(ends, {
      ...{ 'gives none': 'lost', 'knows no such channel': 'lost' },
      ...{ 'refuses the change': 'none', 'a plain call': 'lost' },
    })
  })

  test('point 7: a request that waits for news lets go of the server when the session ends', async t => {
    const lab = await withPrograms(t, await startFirebaseLab(t), {
      [FIRESTORE]: (visit, res) => void (isWait(visit) || res.writeHead(200).end(opened('its-id'))),
    })
    const { send, end } = signInBrowser(lab)
    await send(opening())
    const waits = [
      send(inChannel('its-id', '&RID=rpc&AID=0')),
      send(inChannel('its-id', '&RID=rpc&AID=0')),
    ]
    while (lab.came.filter(isWait).length < 2) await new Promise(done => setTimeout(done, 5))
    assert.ok(lab.came.filter(isWait).every(({ isThere }) => isThere()))
    end()
    for (const { code } of await Promise.all(waits)) assert.equal(code, 'aborted')
    while (lab.came.some(visit => isWait(visit) && visit.isThere()))
      await new Promise(done => setTimeout(done, 5))
    assert.equal((await send(opening())).code, 'aborted', 'and nothing leaves after it')
  })
})

test('point 6: only the one address of Firestore is led to the lab, and none of a lab without it', async t => {
  const { routes } = await startFirebaseLab(t)
  const without = matchLabVendorHost(routes, new URL(LISTEN))
  assert.equal(without.kind, 'not_vendor')
  assert.equal(matchLabVendorHost({ kind: 'none' }, new URL(LISTEN)).kind, 'not_vendor')
  const lab = await withPrograms(t, { routes }, { [FIRESTORE]: (_visit, res) => res.end() })
  const led = (url: string) => matchLabVendorHost(lab.routes, new URL(url)).kind === 'vendor'
  assert.ok(led(LISTEN))
  for (const [from, to] of [
    ['https:', 'http:'],
    [FIRESTORE, `${FIRESTORE}:8443`],
    [FIRESTORE, `user:pass@${FIRESTORE}`],
    [FIRESTORE, `eu-${FIRESTORE}`],
    [FIRESTORE, `${FIRESTORE}.example.test`],
  ] as const)
    assert.ok(!led(LISTEN.replace(from, to)), to)
  // The gate is gone: the request ends there, and nobody is asked instead.
  lab.goes()
  assert.equal((await signInBrowser(lab).send(opening())).code, 'gate_unreachable')
  assert.deepEqual(lab.came, [])
})

test('point 9: a page that only read at Firestore has written nothing, so its sign-in may start anew when the network changes', async () => {
  const gate = new SignInCustodyGate({ allowLocalLab: true })
  const { url, body = '' } = opening()
  const asked = await readSignInRequest({
    ...{ id: 'first', method: 'POST', url: new URL(url), target: 'subresource' },
    ...{ destination: 'account_service', headers: asRawCallerHeaders({}) },
    body: { kind: 'bytes', bytes: Buffer.from(body) },
    sentBy: 'app_page',
    declaredHeaders: { operator: asRawCallerHeaders({}), lab: [] },
  })
  assert.equal((await gate.onBeforeRequest(asked)).kind, 'continue')
  assert.equal(gate.wroteAnything(), false)
})
