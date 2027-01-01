/**
 * The lab's Firestore server (`packages/cli/assets/lab-firestore/`) in front of a small stand-in for Google's emulator: who asks, which
 * calls there are, what may stand in them, and in which words it refuses. On loopback, beside the lab's real sign-in service. With the
 * real emulator and all 239 questions: `tests/lab-firestore-docker.test.ts`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { request } from 'node:https'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { startFakeEmulator } from './helpers/fake-firestore-emulator.ts'
import { FIRESTORE, PROJECT, startFirestoreLab } from './helpers/firestore-lab.ts'
import { framed } from './helpers/firestore-questions/grpc.ts'
import { askFirestore, differences } from './helpers/firestore-questions/index.ts'
import {
  askMessages,
  MESSAGE_QUESTIONS,
  messageDifferences,
  PLAIN_QUESTIONS,
} from './helpers/firestore-slice.ts'
import { startForTest } from './helpers/spawn-async.ts'

const { TOKEN_ADDRESSES }: any = await import(
  '../packages/cli/assets/lab-firebase/administrator.mjs' as string
)
const { CALLS }: any = await import('../packages/cli/assets/lab-firestore/calls.mjs' as string)

const { messageBytes, readMessage }: any = await import(
  '../packages/cli/assets/lab-firestore/protobuf.mjs' as string
)

const { messagesOf }: any = await import('../packages/cli/assets/lab-firestore/grpc.mjs' as string)
const { REQUEST_BYTES }: any = await import(
  '../packages/cli/assets/lab-firestore/refusals.mjs' as string
)
const { writeTlsFiles }: any = await import('./helpers/lab-firebase-rig.mjs' as string)

const RULES = readFileSync(new URL('./fixtures/firestore-questions.rules', import.meta.url), 'utf8')
const DATABASE = `projects/${PROJECT}/databases/(default)`
const DOCUMENTS = `/v1/${DATABASE}/documents`
const nameOf = (path: string) => `${DATABASE}/documents/${path}`
const NO = 'Missing or insufficient permissions.'

async function startLab(t: TestContext, rules = RULES) {
  const emulator = await startFakeEmulator(t)
  const lab = await startFirestoreLab(t, { emulator: emulator.address, rules })
  const person = await lab.rig.person()
  const user = { authorization: `Bearer ${person.idToken}` }
  const administrator = { authorization: `Bearer ${await lab.place.administrator()}` }
  const post = (path: string, body: unknown, headers: object = administrator) =>
    lab.ask(DOCUMENTS + path, { method: 'POST', headers, body: JSON.stringify(body) })
  return { ...lab, emulator, person, user, administrator, post }
}
const errorIn = ({ body }: any) => (Array.isArray(body) ? body[0] : body)?.error

test('every token, name and broken request of the record gets its recorded answer, and no token goes on', async t => {
  const { emulator, place, plain, rig, log } = await startLab(t)
  const asked = PLAIN_QUESTIONS.filter(id => 'PQSU'.includes(id.charAt(0)))
  assert.equal(asked.length, 23 + 6 + 13 + 4)
  // At Google's address, and at the port for plain calls.
  for (const at of [place, plain]) assert.deepEqual(differences(await askFirestore(at, asked)), [])

  // Who asks is written anew for the emulator: nobody, `owner`, or a token without a signature.
  const seen = emulator.received()
  const forms = [/^$/, /^Bearer owner$/, /^Bearer [\w-]+\.[\w-]+\.$/]
  const used = seen.map(({ authorization = '' }) =>
    forms.findIndex(form => form.test(authorization)),
  )
  assert.deepEqual([...new Set(used)].sort(), [0, 1, 2])
  const said = JSON.stringify(emulator.all) + log.join('\n')
  assert.ok(!said.includes(await place.administrator()))
  const told = log.join('\n')
  assert.ok(!/eyJ|@app-a\.test|kc_|Bearer/.test(told), 'the log has no token, address or document')
  assert.ok(rig.log.length > 0)
})

test('the port for plain calls answers under any name, and has no channels and no gRPC', async t => {
  const { emulator, started, user, log, place } = await startLab(t)
  const origin = `http://127.0.0.1:${started.plainPort}`
  const path = `${DOCUMENTS}/kc_open/a`
  const read = await fetch(origin + path, { headers: user })
  assert.equal(read.status, 404, await read.text())
  assert.equal(emulator.received().length, 1, 'the judge let it through')
  const preflight = await fetch(origin + path, {
    ...{ method: 'OPTIONS', headers: { origin: 'http://app-a-web:3000' } },
  })
  assert.equal(preflight.headers.get('access-control-allow-origin'), 'http://app-a-web:3000')

  for (const [method, there, type] of [
    ['POST', '/google.firestore.v1.Firestore/Listen/channel?VER=8&RID=1', 'text/plain'],
    ['GET', '/google.firestore.v1.Firestore/Write/channel?VER=8&TYPE=xmlhttp', 'text/plain'],
    ['POST', '/google.firestore.v1.Firestore/GetDocument', 'application/grpc'],
    ['GET', '/', 'text/plain'],
  ] as const) {
    const headers = { ...user, 'content-type': type }
    const answer = await fetch(origin + there, { method, headers })
    assert.equal(answer.status, 404, there)
    assert.match(answer.headers.get('content-type') ?? '', /^text\/html/)
  }
  for (const wrong of [await place.administrator().then(t => `${t}x`), 'owner', 'a.b.c'])
    assert.equal(
      (await fetch(origin + path, { headers: { authorization: `Bearer ${wrong}` } })).status,
      401,
    )
  assert.equal(emulator.received().length, 1, 'and nothing after it')
  assert.ok(!/eyJ|Bearer/.test(log.join('\n')))

  await started.close()
  await assert.rejects(fetch(origin + path), 'both ports are closed with the server')
})

test('two tokens in one request are refused, wherever they stand', async t => {
  const { ask, emulator, user, administrator } = await startLab(t)
  const path = `${DOCUMENTS}/kc_open/a`
  const [one, two] = [user.authorization, administrator.authorization]
  for (const [headers, query, status] of [
    [{ authorization: [one, two] }, '', 401],
    [{ authorization: [two, one] }, '', 401],
    [{ authorization: [one, one] }, '', 401],
    [{ authorization: `${one}, ${two}` }, '', 401],
    [{ authorization: one }, `?access_token=${two.slice(7)}`, 403],
    [{ authorization: two }, `?access_token=${two.slice(7)}`, 403],
    [{ authorization: two }, '?$oauth_token=owner', 403],
  ] as const)
    assert.equal((await ask(path + query, { headers })).status, status, JSON.stringify(query))
  assert.deepEqual(emulator.received(), [])
})

test('an access token opens what its scopes say at both services, wherever it was given out', async t => {
  const { ask, rig, emulator } = await startLab(t)
  const named = (names: string) =>
    names.split(' ').map(name => `https://www.googleapis.com/auth/${name}`)
  const localId = (await rig.person()).localId
  assert.equal(TOKEN_ADDRESSES.length, 3)
  for (const [scopes, accounts, firestore] of [
    ['cloud-platform', 200, 200],
    ['datastore', 403, 200],
    ['identitytoolkit', 200, 403],
    ['firebase', 200, 403],
    ['identitytoolkit datastore', 200, 200],
    ['devstorage.read_only datastore', 403, 200],
  ] as const)
    for (const address of TOKEN_ADDRESSES) {
      const scope = named(scopes).join(' ')
      const { body } = await rig.accessToken({ scope }, undefined, address)
      const headers = { authorization: `Bearer ${body.access_token}` }
      const at = `${scopes} from ${address}`
      const answers = [
        [await rig.admin('accounts:lookup', { localId: [localId] }, headers), accounts],
        [await rig.admin('accounts:update', { localId, displayName: 'A' }, headers), accounts],
        [await rig.list({}, headers), accounts],
      ]
      emulator.answerNext(200, DOCUMENT)
      const before = emulator.received().length
      answers.push([await ask(`${DOCUMENTS}/kc_open/a`, { headers }), firestore])
      assert.equal(emulator.received().length - before, firestore === 200 ? 1 : 0, at)
      for (const [answer, status] of answers) {
        assert.equal(answer.status, status, at)
        if (status === 200) continue
        const { status: code, message } = answer.body.error
        assert.equal(code, 'PERMISSION_DENIED')
        assert.equal(message, 'Request had insufficient authentication scopes.')
      }
    }
  const none = await rig.accessToken({ scope: named('devstorage.read_only').join('') })
  assert.deepEqual([none.status, none.body.error], [400, 'invalid_scope'])
})

test('a run-out access token and a session cookie give nothing', async t => {
  const { ask, rig, user, emulator } = await startLab(t)
  const get = (token: string) =>
    ask(`${DOCUMENTS}/kc_open/a`, { headers: { authorization: `Bearer ${token}` } })
  const full = (await rig.accessToken()).body.access_token
  const { body } = await rig.admin('createSessionCookie', {
    idToken: user.authorization.slice(7),
    validDuration: 3600,
  })
  assert.equal((await get(body.sessionCookie)).status, 401)
  rig.pass(3601)
  assert.equal((await get(full)).status, 401)
  assert.deepEqual(emulator.received(), [])
})

/** Each call as it is asked, what the emulator answers, and what of it arrives there. */
const DOCUMENT = { name: nameOf('kc_open/a'), fields: { a: { integerValue: '1' } } }
const TIME = '2026-01-01T00:00:00.000001Z'
const QUERY = { from: [{ collectionId: 'kc_open' }], limit: 1 }
const COUNT = { aggregations: [{ alias: 'n', count: {} }], structuredQuery: QUERY }
const ROW = { result: { aggregateFields: { n: { integerValue: '1' } } }, readTime: TIME }
const EXAMPLES: Record<string, [method: string, path: string, body: unknown, answer: unknown]> = {
  get: ['GET', '/kc_open/a?mask.fieldPaths=a', undefined, DOCUMENT],
  list: ['GET', '/kc_open?pageSize=2', undefined, { documents: [DOCUMENT], nextPageToken: 'x' }],
  createDocument: ['POST', '/kc_open?documentId=a', { fields: DOCUMENT.fields }, DOCUMENT],
  patch: ['PATCH', '/kc_open/a?currentDocument.exists=true', { fields: {} }, DOCUMENT],
  delete: ['DELETE', '/kc_open/a', undefined, {}],
  runQuery: [
    ...(['POST', ':runQuery', { structuredQuery: QUERY }] as const),
    [{ document: DOCUMENT, readTime: TIME }],
  ],
  runAggregationQuery: [
    ...(['POST', ':runAggregationQuery', { structuredAggregationQuery: COUNT }] as const),
    [ROW],
  ],
  batchGet: ['POST', ':batchGet', { documents: [DOCUMENT.name] }, [{ found: DOCUMENT }]],
  commit: [
    ...(['POST', ':commit', { writes: [{ delete: DOCUMENT.name }] }] as const),
    { writeResults: [{}], commitTime: TIME },
  ],
  beginTransaction: ['POST', ':beginTransaction', { options: {} }, { transaction: 'AAE=' }],
  rollback: ['POST', ':rollback', { transaction: 'AAE=' }, {}],
  listCollectionIds: ['POST', '/kc_open/a:listCollectionIds', {}, { collectionIds: ['b'] }],
}

test('each call of the table reaches the emulator as it was meant, and three only from the administrator', async t => {
  const { ask, emulator, user, administrator } = await startLab(t)
  assert.deepEqual(Object.keys(EXAMPLES).sort(), Object.keys(CALLS).sort())
  const onlyAdministrator = []
  for (const [name, [method, path, body, answer]] of Object.entries(EXAMPLES)) {
    const more = { method, ...(body === undefined ? {} : { body: JSON.stringify(body) }) }
    for (const headers of [administrator, user]) {
      const before = emulator.received().length
      emulator.answerNext(200, answer)
      const { status, body: got } = await ask(DOCUMENTS + path, { ...more, headers })
      if (status === 403) {
        onlyAdministrator.push(name)
        assert.equal(emulator.received().length, before, `${name} did not arrive`)
        emulator.answerNext(200, answer)
        await ask(DOCUMENTS + path, { ...more, headers: administrator })
        continue
      }
      assert.deepEqual([status, got], [200, answer], name)
      const arrived = emulator.received().at(-1)
      assert.equal(arrived?.method, method)
      const encoded = `/v1/${DATABASE}/documents`
      assert.equal(decodeURIComponent(arrived?.path ?? ''), encoded + path)
      assert.deepEqual(arrived?.body, body ?? null)
    }
  }
  assert.deepEqual(onlyAdministrator, ['beginTransaction', 'rollback', 'listCollectionIds'])
})

test('a user gets no transaction by another way either', async t => {
  const { emulator, post, ask, user } = await startLab(t)
  const documents = [nameOf('kc_open/a')]
  for (const more of [
    { newTransaction: {} },
    { newTransaction: { readOnly: {} } },
    { transaction: 'AAE=' },
  ])
    for (const headers of [user, {}]) {
      for (const [path, body] of [
        [':batchGet', { documents }],
        [':runQuery', { structuredQuery: QUERY }],
        [':runAggregationQuery', { structuredAggregationQuery: COUNT }],
      ] as const)
        assert.equal((await post(path, { ...body, ...more }, headers)).status, 403, path)
    }
  assert.equal((await post(':commit', { writes: [], transaction: 'AAE=' }, user)).status, 403)
  const inAddress = `${DOCUMENTS}/kc_open/a?transaction=AAE%3D`
  assert.equal((await ask(inAddress, { headers: user })).status, 403)
  assert.deepEqual(emulator.received(), [])
})

test('what the API does not know, and what the lab does not have, never reaches the emulator', async t => {
  const { ask, emulator, post, administrator } = await startLab(t)
  const other = nameOf('kc_open/a')
  const elsewhere = [
    other.replace(PROJECT, 'another-project'),
    other.replace('(default)', 'other'),
    nameOf('kc_open'),
    nameOf('kc_open/..'),
    nameOf('kc_open//'),
    'kc_open/a',
  ]
  const value = (inner: object) => ({ writes: [{ update: { name: other, fields: { a: inner } } }] })
  const bad: [string, unknown, number, RegExp][] = [
    ...elsewhere.flatMap((name): [string, unknown, number, RegExp][] => [
      [':batchGet', { documents: [name] }, 400, /invalid argument/],
      [':commit', { writes: [{ delete: name }] }, 400, /invalid argument/],
      [':commit', { writes: [{ update: { name } }] }, 400, /invalid argument/],
      [':commit', { writes: [{ verify: name }] }, 400, /invalid argument/],
      [':commit', { writes: [{ transform: { document: name } }] }, 400, /invalid argument/],
    ]),
    [':commit', { writes: [{ kovo: 1 }] }, 400, /Unknown name "kovo" at 'writes\[0\]'/],
    [':commit', { writes: [{ delete: other, verify: other }] }, 400, /'operation' is already set/],
    [
      ':commit',
      value({ stringValue: 'a', booleanValue: true }),
      400,
      /'value_type' is already set/,
    ],
    [
      ':commit',
      value({ integerValue: '9223372036854775808' }),
      400,
      /integer_value' \(TYPE_INT64\)/,
    ],
    [':commit', value({ timestampValue: 'today' }), 400, /protobuf\.Timestamp/],
    [':commit', value({ kovoValue: 1 }), 400, /Unknown name "kovoValue"/],
    [':runQuery', { structuredQuery: { from: 'kc_open' } }, 400, /invalid argument/],
    [
      ':runQuery',
      { structuredQuery: { orderBy: [{ direction: 'UP' }] } },
      400,
      /Direction\), "UP"/,
    ],
    [':runQuery', { structuredQuery: QUERY, structured_query: QUERY }, 400, /invalid argument/],
    [
      ':runQuery',
      { structuredQuery: QUERY, readTime: TIME },
      501,
      /readTime is not supported in a Kovo/,
    ],
    [':runQuery', [], 400, /Root element must be a message/],
    ['/kc_open:runQuery', { structuredQuery: QUERY }, 400, /invalid argument/],
    ['/kc_open?documentId=a%2Fb', {}, 400, /invalid argument/],
  ]
  for (const [path, body, status, words] of bad) {
    const answer = await post(path, body)
    assert.equal(answer.status, status, `${path} ${JSON.stringify(body)}`)
    assert.match(errorIn(answer).message, words)
  }
  for (const [method, path, status] of [
    ['GET', '/kc_open/a%2Fb', 400],
    ['GET', '/kc_open/%2e%2e', 400],
    ['GET', '/kc_open/%zz', 400],
    ['GET', '/kc_open/a?fields=name', 501],
    ['GET', '/kc_open/a?alt=media', 501],
    ['GET', '/kc_open/a?mask.fieldPaths=a&%24alt=json&key=x&transaction=', 200],
    ['GET', '', 404],
    ['PUT', '/kc_open/a', 404],
    ['HEAD', '/kc_open/a', 404],
    ['DELETE', '/kc_open', 404],
    ['GET', ':runQuery', 404],
    ['POST', ':batchWrite', 404],
    ['POST', ':listen', 404],
    ['POST', ':executePipeline', 404],
    ['POST', '/kc_open/a', 404],
  ] as const) {
    emulator.answerNext(200, DOCUMENT)
    const { status: got } = await ask(DOCUMENTS + path, { method, headers: administrator })
    assert.equal(got, status, `${method} ${path}`)
  }
  const outside = [
    '/',
    `/v1beta1/${DATABASE}/documents/kc_open/a`,
    '/emulator/v1/projects/app-a-lab:securityRules',
    `/v1/projects/${PROJECT}/databases/(default)/collectionGroups`,
  ]
  for (const path of outside)
    assert.equal((await ask(path, { headers: administrator })).status, 404, path)
  const host = { ...administrator, host: 'www.googleapis.com' }
  assert.equal((await ask(`${DOCUMENTS}/kc_open/a`, { headers: host })).status, 404)
  assert.equal(emulator.received().length, 1, 'only the one that is fine')
})

test('what a message says beside its address is judged as at the real service, before the rules', async t => {
  const { emulator, place, post, ask, administrator, user } = await startLab(t)
  // The other four are for the emulator to judge.
  const asked = MESSAGE_QUESTIONS.filter(id => !['V36', 'V37', 'V38', 'V39'].includes(id))
  assert.equal(asked.length, 35 - 4)
  assert.deepEqual(messageDifferences(await askMessages(place, asked)), [])
  const patches = emulator.received().filter(({ method }) => method === 'PATCH')
  assert.ok(patches.length > 0)
  for (const { body } of patches) assert.deepEqual(Object.keys(body), ['fields'])

  const before = emulator.received().length
  const id = { fieldPath: '__name__' }
  const link = { fieldPath: 'link' }
  const there = {
    referenceValue: nameOf('kc_open/a').replace(PROJECT, 'another-project'),
  }
  const from = [{ collectionId: 'kc_open' }]
  const many = { arrayValue: { values: [{ referenceValue: nameOf('kc_open/a') }, there] } }
  const filter = (field: object, op: string, value: object) => ({
    fieldFilter: { value, op, field },
  })
  const both = {
    compositeFilter: { op: 'AND', filters: [filter(id, 'IN', many)] },
  }
  const orderBy = [{ field: link }, { field: id }]
  const [database, cursor] = [/^The request was for database '/, /^The cursor key is in a diff/]
  const [infinite, text] = [/exceeds the range of double\.$/, /\(TYPE_DOUBLE\), "-1e999"$/]
  const write = (inner: string) =>
    `{"writes":[{"update":{"name":"${DOCUMENT.name}","fields":{"a":${inner}}}}]}`
  const query = (structured: object) => [
    [':runQuery', JSON.stringify({ structuredQuery: structured })],
    [
      ':runAggregationQuery',
      JSON.stringify({
        structuredAggregationQuery: { ...COUNT, structuredQuery: structured },
      }),
    ],
  ]
  for (const [requests, words] of [
    [query({ from, where: filter(id, 'IN', many) }), database],
    [query({ from, where: both }), database],
    [query({ from, orderBy, endAt: { values: [there, there] } }), cursor],
    [query({ from: [{ collectionId: 'a/b' }] }), /^Collection id "a\/b" is invalid because it/],
    [[['/kc_open', '{"name":"x","fields":{}}']], /^document\.name must not be set$/],
    [[[':commit', write('{"doubleValue":-1e999}')]], infinite],
    [[[':commit', write('{"geoPointValue":{"latitude":1e999}}')]], infinite],
    [[[':commit', write('{"arrayValue":{"values":[{"doubleValue":"-1e999"}]}}')]], text],
  ] as const)
    for (const [path, body] of requests)
      for (const headers of [administrator, user, {}]) {
        const answer = await ask(DOCUMENTS + path, { method: 'POST', headers, body })
        assert.equal(answer.status, 400, `${path} ${body}`)
        assert.match(errorIn(answer).message, words)
      }
  assert.equal(emulator.received().length, before, 'none of them arrived')

  // A field may hold such a reference, so a query may ask for it.
  for (const structured of [
    { from, where: filter(link, 'EQUAL', there) },
    { from, orderBy, startAt: { values: [there, { referenceValue: nameOf('kc_open/a') }] } },
  ]) {
    emulator.answerNext(200, [])
    assert.equal((await post(':runQuery', { structuredQuery: structured })).status, 200)
  }
  const wrong = { method: 'PATCH', headers: administrator, body: '{"name":5}' }
  assert.equal((await ask(`${DOCUMENTS}/kc_open/a`, wrong)).status, 400)
  emulator.answerNext(200, DOCUMENT)
  assert.equal((await post('/kc_open', { name: '', fields: {} })).status, 200)
  assert.deepEqual(emulator.received().at(-1)?.body, { fields: {} })
})

test('who is refused by the headers hears it before the message has come, and a message that breaks off changes nothing', async t => {
  const { emulator, started, administrator, log } = await startLab(t)
  /**
   * Says that 200 MB follow, sends one byte of them, and waits for the answer or breaks off. The byte goes out in one write
   * with the headers, so the server closes with nothing unread: macOS drops an answer that had arrived when a reset follows.
   */
  const begin = (path: string, headers: object) => {
    const to = {
      host: '127.0.0.1',
      port: started.port,
      path,
      method: 'POST',
      agent: false,
    } as const
    const length = { 'content-length': String(200 * 2 ** 20) }
    const req = request({
      ...{ ...to, servername: FIRESTORE, rejectUnauthorized: false },
      headers: { host: FIRESTORE, ...length, ...headers },
    })
    req.on('error', () => {})
    req.write(' ')
    return req
  }
  const commit = `${DOCUMENTS}:commit`
  for (const [path, headers, status] of [
    [commit, { authorization: 'Bearer owner' }, 401],
    [`${commit}?access_token=x`, administrator, 403],
    [commit.replace(PROJECT, 'another-project'), administrator, 403],
    [commit.replace('(default)', 'other'), administrator, 404],
    [`${DOCUMENTS}:kovo`, administrator, 404],
    [commit, { ...administrator, host: 'www.googleapis.com' }, 404],
  ] as const) {
    const req = begin(path, headers)
    const got = await new Promise((done, fail) =>
      req.on('response', res => done(res.statusCode)).on('error', fail),
    )
    req.destroy()
    assert.equal(got, status, path)
  }
  const cut = begin(commit, administrator)
  await new Promise<void>(done => cut.write(' ', () => done()))
  cut.destroy()
  while (!log.some(line => line.includes('request broke off')))
    await new Promise(done => setImmediate(done))
  assert.deepEqual(emulator.received(), [])
})

test('no single request without a token holds up the calls beside it, and one without an end is cut off', async t => {
  const { place, ask, started, log, emulator } = await startLab(t)
  const session = place.connect()
  t.after(() => session.destroy())
  // Small calls that go on all the time.
  let isOver = false
  let slowest = 0
  let answered = 0
  const beside = (async () => {
    while (!isOver) {
      const from = performance.now()
      assert.equal((await ask(`${DOCUMENTS}/kc_open/none`)).status, 404)
      slowest = Math.max(slowest, performance.now() - from)
      answered++
    }
  })()
  const timed = async <T>(what: string, run: () => Promise<T>) => {
    const from = performance.now()
    const said = await run()
    t.diagnostic(`${what}: ${Math.round(performance.now() - from)} ms`)
    return said
  }
  /** `next`: what is sent each time the server has room, until the answer is whole; a `Buffer` is sent once. */
  const send = (path: string, next: Buffer | (() => Buffer)) =>
    new Promise<{ status: number; words: string; text: string; sent: number }>(done => {
      const stream = session.request({
        ...{ ':method': 'POST', ':path': path, te: 'trailers' },
        ...(path.endsWith('/Commit') ? { 'content-type': 'application/grpc' } : {}),
      })
      const said = { status: 0, words: '', text: '', sent: 0 }
      stream.on('response', headers => (said.status = headers[':status'] ?? 0))
      stream.on('trailers', headers => {
        said.status = Number(headers['grpc-status'])
        said.words = decodeURIComponent(String(headers['grpc-message']))
      })
      stream.on('data', piece => (said.text += String(piece))).on('error', () => {})
      stream.on('close', () => done(said))
      if (typeof next !== 'function') return void stream.end(next)
      const go = () => {
        while (!stream.destroyed && !stream.closed) {
          const piece = next()
          said.sent += piece.length
          if (!stream.write(piece)) return void stream.once('drain', go)
        }
      }
      go()
    })
  const GRPC = '/google.firestore.v1.Firestore/Commit'
  const CHANNEL = '/google.firestore.v1.Firestore/Listen/channel?VER=8'

  const zeros = await timed('700 KB of empty messages', () => send(GRPC, Buffer.alloc(700_000)))
  assert.deepEqual([zeros.status, zeros.words], [3, 'Request contains an invalid argument.'])
  const many = Array.from({ length: 40_000 }, (_, i) => `&req${i}___data__=%7B%7D`).join('')
  const form = (count: number) => Buffer.from(`count=${count}&ofs=0${many}`)
  assert.equal((await timed('40,000 messages', () => send(CHANNEL, form(40_000)))).status, 200)
  assert.equal((await send(CHANNEL, form(40_001))).status, 400, 'one is missing')
  assert.equal((await timed('a count', () => send(CHANNEL, form(999_999_999_999)))).status, 400)

  const words = 'Request payload size exceeds the limit: 18874368 bytes.'
  const spaces = Buffer.alloc(2 ** 16, ' ')
  const half = Buffer.from([0, 255, 255, 255, 255])
  for (const [path, first, status] of [
    [`${DOCUMENTS}:commit`, spaces, 400],
    [CHANNEL, spaces, 400],
    [GRPC, half, 3],
  ] as const) {
    let isFirst = true
    const next = () => {
      const piece = isFirst ? first : spaces
      isFirst = false
      return piece
    }
    const said = await timed(`without an end: ${path}`, () => send(path, next))
    assert.equal(said.status, status, path)
    assert.ok((said.words + said.text).includes(words), said.text)
    assert.ok(said.sent < 2 * REQUEST_BYTES, `${path}: ${said.sent}`)
  }
  // The same over HTTP/1.1, where the connection ends with it.
  await new Promise<void>((done, fail) => {
    const to = { host: '127.0.0.1', port: started.port, servername: FIRESTORE, agent: false }
    const more = { method: 'POST', path: `${DOCUMENTS}:commit`, headers: { host: FIRESTORE } }
    let status = 0
    const req = request({ ...to, ...more, rejectUnauthorized: false }, res => {
      status = res.statusCode ?? 0
      res.resume().on('error', () => {})
    })
    const go = () => {
      while (!req.destroyed) if (!req.write(spaces)) return void req.once('drain', go)
    }
    req.on('error', () => {})
    req.on('close', () => (status === 400 ? done() : fail(new Error(`status ${status}`))))
    go()
  })
  const limit = await send(`${DOCUMENTS}:commit`, Buffer.alloc(REQUEST_BYTES, ' '))
  assert.ok(!limit.text.includes(words), 'as large as Google takes')
  isOver = true
  await beside
  t.diagnostic(`${answered} small calls beside them, the slowest took ${Math.round(slowest)} ms`)
  assert.ok(!log.some(line => line.includes('failed')), log.join('\n'))
  assert.ok(emulator.received().every(({ method }) => method === 'GET'))
})

test('a gRPC message is copied only when it lies in more than one piece', async () => {
  const all = Buffer.concat(['one', '', 'three'].map(text => framed(Buffer.from(text))))
  const read = async (pieces: Buffer[]) => {
    const got: Buffer[] = []
    for await (const message of messagesOf(pieces)) got.push(message)
    return got
  }
  // `Buffer.from` of a text may share its memory with others, so the place in it counts too.
  const whole = await read([all])
  const places = whole.map(one => [one.buffer === all.buffer, one.byteOffset - all.byteOffset])
  assert.deepEqual(places, [
    [true, 5],
    [true, 13],
    [true, 18],
  ])
  for (let cut = 0; cut <= all.length; cut++) {
    const got = await read([all.subarray(0, cut), all.subarray(cut)])
    assert.deepEqual(got.map(String), ['one', '', 'three'], `cut at ${cut}`)
  }
  assert.deepEqual((await read([...all].map(byte => Buffer.of(byte)))).map(String), [
    ...['one', '', 'three'],
  ])
})

test('two answers of 24 MB wait for a reader that stops, and small calls on its connection go on', async t => {
  const { emulator, place, administrator } = await startLab(t)
  const session = place.connect()
  t.after(() => session.destroy())
  const [size, at] = [1_000_000, '2026-01-01T00:00:00.000001000Z']
  const documents = Array.from({ length: 24 }, (_, i) => ({
    ...{ name: nameOf(`kc_open/${i}`), createTime: at, updateTime: at },
    fields: { t: { stringValue: `ü${i} ${'x'.repeat(size)}` } },
  }))
  /** Asks for them all, and reads nothing of the answer yet. */
  const begin = async (more: object, message: string | Buffer | null, said: unknown) => {
    const before = emulator.received().length
    emulator.answerNext(200, said)
    const stream = session.request({ ...administrator, ...more })
    const headers = new Promise(done => stream.on('response', done))
    if (message === null) stream.end()
    else stream.end(message)
    await headers
    assert.equal(emulator.received().length, before + 1)
    return stream
  }
  const list = await begin({ ':path': `${DOCUMENTS}/kc_open` }, null, { documents })
  const query = {
    parent: nameOf('').slice(0, -1),
    structuredQuery: { from: [{ collectionId: 'a' }] },
  }
  const rows = documents.map(document => ({ document, readTime: at }))
  const asked = await begin(
    {
      ...{ ':method': 'POST', ':path': '/google.firestore.v1.Firestore/RunQuery' },
      ...{ 'content-type': 'application/grpc', te: 'trailers' },
    },
    framed(messageBytes('RunQueryRequest', query)),
    rows,
  )
  const small = async () => {
    const stream = session.request({ ...administrator, ':path': `${DOCUMENTS}/kc_open/none` })
    let status = 0
    stream.on('response', headers => (status = headers[':status'] ?? 0)).resume()
    await new Promise(done => stream.on('error', () => {}).on('close', done))
    return status
  }
  for (let i = 0; i < 10; i++)
    assert.deepEqual([...new Set(await Promise.all([small(), small(), small()]))], [404])
  const whole = async (stream: AsyncIterable<Buffer>) => {
    const parts = []
    for await (const part of stream) parts.push(part)
    return Buffer.concat(parts)
  }
  const [listed, answered] = await Promise.all([whole(list), whole(asked)])
  assert.ok(
    JSON.parse(listed.toString()).documents.every((one: any, i: number) => {
      return one.fields.t.stringValue === documents[i]?.fields.t.stringValue
    }),
  )
  const messages = []
  for (let from = 0; from < answered.length;) {
    const end = from + 5 + answered.readUInt32BE(from + 1)
    messages.push(readMessage('RunQueryResponse', answered.subarray(from + 5, end)))
    from = end
  }
  assert.deepEqual(JSON.parse(JSON.stringify(messages)), rows)
})

test('names and values arrive as they were sent, also those a JavaScript object treats specially', async t => {
  const { ask, emulator, post, administrator } = await startLab(t)
  for (const id of ['a b', 'ü😀', 'x"y', 'x:y', 'a%b', 'a+b', 'a?b#c', "it's"]) {
    emulator.answerNext(200, { ...DOCUMENT, name: nameOf(`kc_open/${id}`) })
    const path = `${DOCUMENTS}/kc_open/${encodeURIComponent(id)}`
    assert.equal((await ask(path, { headers: administrator })).body.name, nameOf(`kc_open/${id}`))
    const arrived = emulator.received().at(-1)?.path.split('/').at(-1) ?? ''
    assert.equal(decodeURIComponent(arrived), id)
  }
  const fields = `{"__proto__":{"stringValue":"p"},"constructor":{"nullValue":null},"n":{"doubleValue":"NaN"}}`
  const body = `{"writes":[{"update":{"name":${JSON.stringify(DOCUMENT.name)},"fields":${fields}},"update_mask":{"field_paths":["n"]}}]}`
  emulator.answerNext(200, {})
  await ask(`${DOCUMENTS}:commit`, { method: 'POST', headers: administrator, body })
  const [write] = emulator.received().at(-1)?.body.writes ?? []
  assert.equal(JSON.stringify(write.update.fields), fields)
  assert.deepEqual(write.updateMask, { fieldPaths: ['n'] })
  assert.equal((await post(':batchGet', { documents: [null] })).status, 400)

  // A server library that was told to prefer plain calls sends words as numbers.
  const numbered = (direction: number) => ({
    structuredQuery: { ...QUERY, orderBy: [{ field: { fieldPath: 'a' }, direction }] },
  })
  const asked = ':runQuery?$alt=json%3Benum-encoding=int'
  emulator.answerNext(200, [])
  assert.equal((await post(asked, numbered(2))).status, 200)
  assert.equal(emulator.received().at(-1)?.body.structuredQuery.orderBy[0].direction, 'DESCENDING')
  assert.equal((await post(asked, numbered(3))).status, 400)
})

test("the emulator's refusals come in the real service's words, and one nobody knows is a plain 500", async t => {
  const { emulator, post, ask, user, log } = await startLab(t)
  const [a, b, seven] = ['kc_open/a', 'kc_open/ü"', 'kc_open/__id7__'].map(nameOf) as [
    string,
    string,
    string,
  ]
  const commit = async (status: number, code: string, message: string) => {
    emulator.refuseNext(status, code, message)
    const writes = [a, b, seven].map(name => ({ delete: name }))
    // In a transaction: a change of its own waits while the emulator says ABORTED.
    const { status: got, body, text } = await post(':commit', { writes, transaction: 'AAE=' })
    assert.equal(got, body.error.code)
    return { said: `${got} ${body.error.status} ${body.error.message}`, text }
  }
  const missing = (element: string) =>
    `no entity to update: app: "dev~x"\npath <\n  Element {\n    type: "kc_open"\n    ${element}\n  }\n>\n`
  const taken = (path: string) =>
    `entity already exists: EntityRef[partitionRef=dev~x, path=${path}]`
  const lost = 'The referenced transaction has expired or is no longer valid.'
  const versions = 'the stored version (12) does not match the required base version (34)'
  for (const [status, code, message, words] of [
    [403, 'PERMISSION_DENIED', "\nfalse for 'get' @ L18", NO],
    [404, 'NOT_FOUND', missing('name: "a"'), `No document to update: ${a}`],
    [404, 'NOT_FOUND', missing('name: "\\374\\""'), `No document to update: ${b}`],
    [404, 'NOT_FOUND', missing('id: 7'), `No document to update: ${seven}`],
    [409, 'ALREADY_EXISTS', taken('/kc_open/ü"'), `Document already exists: ${b}`],
    [409, 'ALREADY_EXISTS', taken('/kc_open/7L'), `Document already exists: ${seven}`],
    [400, 'FAILED_PRECONDITION', versions, versions.replace(/ \(\d+\)/g, '')],
    [409, 'ABORTED', lost, lost],
    [
      409,
      'ABORTED',
      'Transaction lock timeout.',
      'Too much contention on these documents. Please try again.',
    ],
    [400, 'INVALID_ARGUMENT', 'Invalid transaction.', 'Invalid transaction.'],
  ] as const)
    assert.equal((await commit(status, code, message)).said, `${status} ${code} ${words}`)

  const secret = 'the rule of kc_secret says so'
  for (const [status, code, message] of [
    [400, 'INVALID_ARGUMENT', secret],
    [404, 'NOT_FOUND', missing(`name: "${secret}"`)],
    [409, 'ALREADY_EXISTS', taken(`/${secret}`)],
    [409, 'ABORTED', secret],
    [500, 'INTERNAL', secret],
    [418, secret, secret],
  ] as const) {
    const { said, text } = await commit(status, code, message)
    assert.equal(said, '500 INTERNAL Internal error encountered.')
    assert.ok(!text.includes('kc_secret'))
  }
  /** Answers that are none of the API's. */
  for (const [status, body] of [
    [200, { ...DOCUMENT, secret }],
    [200, { ...DOCUMENT, name: 'projects/x/databases/y/documents/a/b' }],
    [200, [DOCUMENT]],
    [200, null],
    [302, {}],
  ] as const) {
    emulator.answerNext(status, body)
    const { status: got, text } = await ask(`${DOCUMENTS}/kc_open/a`, { headers: user })
    assert.equal(got, 500, JSON.stringify(body))
    assert.ok(!text.includes('kc_secret'))
  }
  assert.ok(log.filter(line => line.includes('the emulator answered')).length >= 11)
  assert.ok(!log.join('\n').includes('kc_secret'))
})

test('a refusal of a call that answers with a list stands in a list, and a page of any origin may read it', async t => {
  const { post, ask } = await startLab(t)
  const origin = 'https://app-a.example.test'
  const body = { structuredQuery: QUERY, kovo: 1 }
  const { headers, body: said } = await post(':runQuery', body, { origin })
  assert.ok(Array.isArray(said) && said[0].error.code === 400)
  assert.equal(headers['access-control-allow-origin'], origin)
  const before = await ask(`${DOCUMENTS}/kc_open/a`, {
    method: 'OPTIONS',
    headers: { origin, 'access-control-request-method': 'PATCH' },
  })
  assert.equal(before.headers['access-control-allow-methods'], 'PATCH')
  const without = await ask(`${DOCUMENTS}/kc_open/a`)
  assert.equal(without.headers['access-control-allow-origin'], undefined)
})

test('the port stays shut until the rules are in force, and the server says when its emulator is gone', async t => {
  const emulator = await startFakeEmulator(t)
  emulator.onRules({
    status: 400,
    body: {
      error: { message: "Error compiling rules:\nL2:62 Missing 'if' before it.\nL3:1 Odd." },
    },
  })
  const wrong = await startFirestoreLab(t, { emulator: emulator.address, rules: 'x' })
  assert.deepEqual(wrong.started, { kind: 'rules_refused' })
  assert.deepEqual(wrong.log, [
    "lab-firestore rules refused: firestore.rules, line 2, column 62: Missing 'if' before it.; line 3, column 1: Odd.",
  ])

  const issue = { sourcePosition: { line: 3, column: 7 }, description: 'Invalid function name: x.' }
  emulator.onRules({ status: 200, body: { issues: [issue] } })
  const lab = await startFirestoreLab(t, { emulator: emulator.address, rules: RULES })
  assert.match(
    lab.log[0] ?? '',
    /rules warning: firestore\.rules, line 3, column 7: Invalid function/,
  )
  const put = emulator.all.filter(({ method }) => method === 'PUT').at(-1)
  assert.equal(put?.path, `/emulator/v1/projects/${PROJECT}:securityRules`)
  assert.equal(put?.body.rules.files[0].content, RULES)
  assert.equal(lab.lost(), 0)
  emulator.stop()
  while (lab.lost() === 0) await new Promise(done => setImmediate(done))
  assert.equal(wrong.lost(), 0)
})

test(
  'the program starts its server again after a crash, with the rules first, and ends with the emulator and with a stop',
  { skip: process.platform !== 'linux' && 'it finds the server by /proc' },
  async t => {
    const emulator = await startFakeEmulator(t)
    const { rig } = await startFirestoreLab(t, { emulator: emulator.address, rules: RULES })
    const dir = mkdtempSync(join(tmpdir(), 'kovo-lab-firestore-program-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const [rulesFile, settings] = [join(dir, 'app.rules'), join(dir, 'settings.json')]
    writeFileSync(rulesFile, RULES)
    const listen = { host: '127.0.0.1', port: 0, ...writeTlsFiles(dir) }
    const plain = { host: '127.0.0.1', port: 0 }
    const more = {
      rulesFile,
      rulesName: 'firestore.rules',
      emulator: emulator.address,
      listen,
      plain,
    }
    writeFileSync(settings, JSON.stringify({ project: PROJECT, keysDir: rig.dir, ...more }))
    const program = fileURLToPath(
      new URL('../packages/cli/assets/lab-firestore/server.mjs', import.meta.url),
    )
    const start = () => {
      const { child, output } = startForTest(t, process.execPath, [program, settings], {
        ...{ cwd: dir, env: process.env },
      })
      const ended = new Promise(done => child.once('close', (...how) => done(how)))
      const ports = () => [...output().matchAll(/ready on 127\.0\.0\.1:(\d+)/g)].map(([, p]) => p)
      return {
        ...{ child, output, ended },
        /** The port of the server that is the `n`th to be ready. */
        async ready(n: number) {
          while (ports().length < n) await new Promise(done => setTimeout(done, 10))
          return Number(ports()[n - 1])
        },
        server: () =>
          Number(readFileSync(`/proc/${child.pid}/task/${child.pid}/children`, 'utf8').trim()),
      }
    }
    const rulesPut = () => emulator.all.filter(({ method }) => method === 'PUT').length
    const first = start()
    const before = await first.ready(1).then(rulesPut)
    for (const n of [2, 3]) {
      process.kill(first.server(), 'SIGKILL')
      const port = await first.ready(n)
      assert.equal(rulesPut(), before + n - 1, 'its rules are in force before it listens')
      const { status } = await new Promise<any>((done, fail) => {
        const to = { host: '127.0.0.1', port, servername: FIRESTORE, rejectUnauthorized: false }
        const path = `${DOCUMENTS}/kc_open/none`
        const req = request({ ...to, path, agent: false, headers: { host: FIRESTORE } }, res =>
          done({ status: res.resume().statusCode }),
        )
        req.on('error', fail).end()
      })
      assert.equal(status, 404)
    }
    assert.equal(
      first.output().match(/the server crashed \(SIGKILL\), so it starts again/g)?.length,
      2,
    )
    first.child.kill('SIGTERM')
    assert.deepEqual(await first.ended, [0, null], 'a stop is no crash')

    const second = start()
    await second.ready(1)
    emulator.stop()
    assert.deepEqual(await second.ended, [1, null])
    assert.match(second.output(), /Google's emulator ended/)
    assert.doesNotMatch(second.output(), /starts again/)
  },
)
