/**
 * Google's libraries for servers in front of the lab's Firestore server: their calls in protocol buffers over HTTP/2 (`grpc.mjs`,
 * `protobuf.mjs`), the streams they listen and write through (`grpc-streams.mjs`), which the browser library sends too where it runs in
 * Node, the tokens they sign themselves, and a change that a transaction holds up. On loopback, with a small stand-in for
 * Google's emulator. With the real one and the unchanged libraries: `tests/lab-firestore-docker.test.ts`.
 */
import assert from 'node:assert/strict'
import { createPrivateKey } from 'node:crypto'
import { once } from 'node:events'
import { readFileSync } from 'node:fs'
import type { ClientHttp2Stream, IncomingHttpHeaders } from 'node:http2'
import { test, type TestContext } from 'node:test'
import { connect as connectTls } from 'node:tls'
import { startFakeEmulator } from './helpers/fake-firestore-emulator.ts'
import { FIRESTORE, PROJECT, startFirestoreLab } from './helpers/firestore-lab.ts'
import { askFirestore, differences } from './helpers/firestore-questions/index.ts'
import { sleep, type Json } from './helpers/firestore-questions/values.ts'
import { SERVER_QUESTIONS, withLooks } from './helpers/firestore-slice.ts'

const asset = (name: string): Promise<any> =>
  import(`../packages/cli/assets/lab-firestore/${name}` as string)
const { messageBytes, NUMBERS, readMessage } = await asset('protobuf.mjs')
const { MESSAGES, WORDS } = await asset('messages.mjs')
const { jwtOf }: any = await import('./helpers/lab-firebase-rig.mjs' as string)

const RULES = readFileSync(new URL('./fixtures/firestore-questions.rules', import.meta.url), 'utf8')
const DATABASE = `projects/${PROJECT}/databases/(default)`
const PARENT = `${DATABASE}/documents`
const NAME = `${PARENT}/kc_open/a`
const TIME = '2026-01-01T00:00:00.000001000Z'
const { messages: STREAMED_BY_GOOGLE } = JSON.parse(
  readFileSync(new URL('./fixtures/firestore-streams-by-google.json', import.meta.url), 'utf8'),
)
/** What was read, as ordinary objects. */
const plain = (value: unknown) => JSON.parse(JSON.stringify(value))

/** What Google's own encoder (`protobufjs`, with the descriptors of `@google-cloud/firestore` 9.4.1) makes of the two messages below. */
const COMMIT_BY_GOOGLE = [
  'CiZwcm9qZWN0cy9hcHAtYS1sYWIvZGF0YWJhc2VzLyhkZWZhdWx0KRKDAwrfAgo6cHJvamVjdHMvYXBwLWEtbGFiL2',
  'RhdGFiYXNlcy8oZGVmYXVsdCkvZG9jdW1lbnRzL2tjX29wZW4vYRIJCgNudWwSAlgAEgkKA3llcxICCAESCAoCbm8S',
  'AggAEhIKA2ludBILEP/////////v/wESEAoDZGJsEgkZAAAAAAAA4L8SEAoDbmFuEgkZAAAAAAAA+H8SGAoEdGltZR',
  'IQUg4I////////////ARCIJxIRCgR0ZXh0EgmKAQbDvPCfmIASCwoEbm9uZRIDigEAEgwKA3JhdxIFkgECAP8SPQoD',
  'cmVmEjYqNHByb2plY3RzL2FwcC1hLWxhYi9kYXRhYmFzZXMvKGRlZmF1bHQpL2RvY3VtZW50cy9hL2ISGwoDZ2VvEh',
  'RCEgkAAAAAAAD4PxEAAAAAAAAAwBISCgRsaXN0EgpKCAoCEAEKAkoAEhEKA21hcBIKMggKBgoAEgIIARoKCgNudWwK',
  'A3gueSICCAA6BgoCYXQQAToHCgFuGgIQAhJJEjpwcm9qZWN0cy9hcHAtYS1sYWIvZGF0YWJhc2VzLyhkZWZhdWx0KS',
  '9kb2N1bWVudHMva2Nfb3Blbi9iIgsSCQiA8tbKBhDoBxoCAQI=',
].join('')
const QUERY_BY_GOOGLE = [
  'CjBwcm9qZWN0cy9hcHAtYS1sYWIvZGF0YWJhc2VzLyhkZWZhdWx0KS9kb2N1bWVudHMSSwoFEgMSAW4SCxIHa2Nfb3',
  'BlbhgBGh4KHAgBEg0SCwoDEgFuEAMaAhABEgkaBwgFEgMSAW0iBwoDEgFuEAIqAggAMAI6BgoCEAUQATIFGgMKAQc=',
].join('')
const COMMIT = {
  database: DATABASE,
  writes: [
    {
      update: {
        name: NAME,
        fields: {
          nul: { nullValue: null },
          yes: { booleanValue: true },
          no: { booleanValue: false },
          int: { integerValue: '-9007199254740993' },
          dbl: { doubleValue: -0.5 },
          nan: { doubleValue: 'NaN' },
          time: { timestampValue: '1969-12-31T23:59:59.000005000Z' },
          text: { stringValue: 'ü😀' },
          none: { stringValue: '' },
          raw: { bytesValue: 'AP8=' },
          ref: { referenceValue: `${PARENT}/a/b` },
          geo: { geoPointValue: { latitude: 1.5, longitude: -2 } },
          list: { arrayValue: { values: [{ integerValue: '1' }, { arrayValue: {} }] } },
          map: { mapValue: { fields: { '': { booleanValue: true } } } },
        },
      },
      updateMask: { fieldPaths: ['nul', 'x.y'] },
      currentDocument: { exists: false },
      updateTransforms: [
        { fieldPath: 'at', setToServerValue: 'REQUEST_TIME' },
        { fieldPath: 'n', increment: { integerValue: '2' } },
      ],
    },
    { delete: `${PARENT}/kc_open/b`, currentDocument: { updateTime: TIME } },
  ],
  transaction: 'AQI=',
}
const field = (fieldPath: string) => ({ fieldPath })
const QUERY = {
  parent: PARENT,
  structuredQuery: {
    select: { fields: [field('n')] },
    from: [{ collectionId: 'kc_open', allDescendants: true }],
    where: {
      compositeFilter: {
        op: 'AND',
        filters: [
          { fieldFilter: { field: field('n'), op: 'GREATER_THAN', value: { integerValue: '1' } } },
          { unaryFilter: { op: 'IS_NOT_NULL', field: field('m') } },
        ],
      },
    },
    orderBy: [{ field: field('n'), direction: 'DESCENDING' }],
    limit: 0,
    offset: 2,
    startAt: { values: [{ integerValue: '5' }], before: true },
  },
  newTransaction: { readWrite: { retryTransaction: 'Bw==' } },
}

/** Some value of a kind. `deep`: how many messages may still stand in each other. */
function sample(kind: any, deep: number): unknown {
  if (kind.ignored) return sample(kind.ignored, deep)
  if (typeof kind === 'object')
    return 'list' in kind
      ? [sample(kind.list, deep), sample(kind.list, deep)]
      : { ü: sample(kind.map, deep), constructor: sample(kind.map, deep) }
  const plainOnes: Record<string, unknown> = {
    ...{ text: 'ü', flag: true, null: null, whole: '-9223372036854775808', small: -2147483648 },
    ...{ number: 'Infinity', time: '0001-01-01T00:00:00.999999999Z', bytes: 'AP8=' },
    ...{ document: NAME, collection: 'kc_open', targetDocument: NAME, targetParent: PARENT },
  }
  if (Object.hasOwn(plainOnes, kind)) return plainOnes[kind]
  if (Object.hasOwn(WORDS, kind)) return WORDS[kind].words.at(-1)
  return deep === 0 ? {} : (samples(kind, deep - 1)[0] ?? {})
}
/** For each field of a message one example that has it alone. */
const samples = (message: string, deep = 3): object[] =>
  Object.entries<any>(MESSAGES[message].fields)
    .filter(([name, kind]) => kind !== 'later' && name in NUMBERS[message])
    .map(([name, kind]) => ({ [name]: sample(kind, deep) }))

test("messages are read and written as Google's own encoder does, and every field comes back as it went", () => {
  for (const [name, bytes, message] of [
    ['CommitRequest', COMMIT_BY_GOOGLE, COMMIT],
    ['RunQueryRequest', QUERY_BY_GOOGLE, QUERY],
    ...STREAMED_BY_GOOGLE.map(({ name, bytes, message }: Json) => [name, bytes, message]),
  ]) {
    assert.deepEqual(plain(readMessage(name, Buffer.from(bytes, 'base64'))), message)
    // The order of the fields is each writer's own, and so is a zero that Google leaves out.
    assert.deepEqual(plain(readMessage(name, messageBytes(name, message))), message)
  }
  let fields = 0
  for (const message of Object.keys(NUMBERS).filter(name => name in MESSAGES)) {
    for (const one of [{}, ...samples(message)]) {
      assert.deepEqual(plain(readMessage(message, messageBytes(message, one))), one, message)
      fields++
    }
    const strange = Object.keys(NUMBERS[message]).filter(
      name => !(name in MESSAGES[message].fields),
    )
    // A number of a field that the plain calls do not know would lead nowhere.
    const inAddress = strange.filter(name => name === 'database' || name === 'parent')
    assert.deepEqual(strange, inAddress, message)
  }
  assert.ok(fields > 160, String(fields))
  // A list of numbers may also come with each of them as a field of its own.
  const apart = readMessage('TargetChange', Buffer.from([16, 2, 16, 172, 2]))
  assert.deepEqual(plain(apart), { targetIds: [2, 300] })
})

const framed = (message: Buffer) => {
  const head = Buffer.alloc(5)
  head.writeUInt32BE(message.length, 1)
  return Buffer.concat([head, message])
}
/** What comes back on a stream. */
const heard = (stream: ClientHttp2Stream) =>
  new Promise<{ status: number; words: string; messages: Buffer[] }>((done, fail) => {
    const parts: Buffer[] = []
    let end: IncomingHttpHeaders = {}
    stream.on('response', headers => (end = headers)).on('trailers', headers => (end = headers))
    stream.on('data', (piece: Buffer) => parts.push(piece)).on('error', fail)
    stream.on('close', () => {
      const all = Buffer.concat(parts)
      const messages: Buffer[] = []
      for (let at = 0; at < all.length; at += 5 + all.readUInt32BE(at + 1))
        messages.push(all.subarray(at + 5, at + 5 + all.readUInt32BE(at + 1)))
      const words = decodeURIComponent(String(end['grpc-message'] ?? ''))
      done({ status: Number(end['grpc-status']), words, messages })
    })
  })

/** The frames of HTTP/2 (RFC 9113 6), for a call that breaks off: Node's own client ends its message first. */
const FRAMES = { data: 0, headers: 1, reset: 3, settings: 4 }
function frame(type: number, flags: number, stream: number, body = Buffer.alloc(0)) {
  const head = Buffer.alloc(9)
  head.writeUIntBE(body.length, 0, 3)
  head[3] = type
  head[4] = flags
  head.writeUInt32BE(stream, 5)
  return Buffer.concat([head, body])
}
/** Headers as plain texts (RFC 7541 6.2.2), each with its length before it. */
function hpack(headers: Record<string, string>) {
  const text = (value: string) => {
    const length = [Math.min(value.length, 127)]
    for (
      let rest = value.length - 127;
      length[0] === 127 && rest >= 0;
      rest = rest > 127 ? rest >> 7 : -1
    )
      length.push(rest > 127 ? (rest & 127) | 128 : rest)
    return Buffer.concat([Buffer.from(length), Buffer.from(value)])
  }
  const fields = Object.entries(headers).map(([name, value]) => [
    Buffer.from([0]),
    text(name),
    text(value),
  ])
  return Buffer.concat(fields.flat())
}

async function startLab(t: TestContext) {
  const emulator = await startFakeEmulator(t)
  const lab = await startFirestoreLab(t, { emulator: emulator.address, rules: RULES })
  const authorization = `Bearer ${await lab.place.administrator()}`
  const connect = () => {
    const session = lab.place.connect().on('error', () => {})
    t.after(() => session.destroy())
    return session
  }
  const session = connect()
  const open = (method: string, headers: object = {}, on = session) =>
    on.request({
      ...{ ':method': 'POST', ':path': `/google.firestore.v1.Firestore/${method}` },
      ...{ 'content-type': 'application/grpc', te: 'trailers', authorization, ...headers },
    })
  /** A call with these bytes as its body; several come one after another. */
  const send = (method: string, ...pieces: Buffer[]) => {
    const stream = open(method)
    const answer = heard(stream)
    for (const piece of pieces) stream.write(piece)
    stream.end()
    return answer
  }
  const call = (method: string, message: string, asked: object) =>
    send(method, framed(messageBytes(message, asked)))
  return { ...lab, emulator, authorization, connect, open, send, call }
}

test('the recorded answers in the form of the libraries, and to the tokens they sign themselves', async t => {
  const { place, emulator, rig, ask, log } = await startLab(t)
  const asked = SERVER_QUESTIONS.filter(id => !id.startsWith('L'))
  assert.equal(asked.length, 8 + 10)
  assert.deepEqual(differences(await askFirestore(place, asked)), [])
  // Beside the record: which other tokens of the service account's key are taken.
  const { email } = place.serviceAccount
  const key = createPrivateKey(place.serviceAccount.key as string)
  const aud = 'https://firestore.googleapis.com/'
  const scope = 'https://www.googleapis.com/auth/datastore'
  const statusOf = async (claims: object, header: object = {}, from = 0) => {
    const iat = rig.seconds() + from
    const about = { iss: email, sub: email, iat, exp: iat + 3600, ...claims }
    const headers = { authorization: `Bearer ${jwtOf(header, about, key)}` }
    const { status, body } = await ask(`/v1/${PARENT}/kc_elsewhere/w`, { headers })
    return `${status} ${body.error?.message.slice(0, 32) ?? ''}`
  }
  const [good, bad, narrow] = [
    '200 ',
    '401 Request had invalid authenticati',
    '403 Request had insufficient authent',
  ]
  const received = emulator.received().length
  for (const [what, said, expected] of [
    ['without the name of the key, as firebase-admin signs', statusOf({ scope }), good],
    ['with the name of another key', statusOf({ scope }, { kid: 'x' }), bad],
    ['in the name of somebody else', statusOf({ scope, sub: 'ada@app-a.test' }), bad],
    ['from somebody else', statusOf({ scope, iss: 'ada@app-a.test' }), bad],
    ['5 seconds after its end', statusOf({ aud }, {}, -3605), good],
    ['6 seconds after its end', statusOf({ aud }, {}, -3606), bad],
    ['from tomorrow on', statusOf({ aud }, {}, 86_400), bad],
    ['without an end', statusOf({ aud, exp: undefined }), bad],
    ['with a scope for another service', statusOf({ scope: `${scope}.read` }), narrow],
    ['with both', statusOf({ aud, scope }), good],
    // Such a token goes to Google's address for access tokens, and may not open anything itself.
    ['with a scope and another address', statusOf({ aud: rig.account.token_uri, scope }), bad],
    [
      'a custom token for the sign-in of a user',
      statusOf({
        aud: 'https://identitytoolkit.googleapis.com/google.identity.identitytoolkit.v1.IdentityToolkit',
        uid: 'ada',
      }),
      bad,
    ],
  ] as const)
    assert.equal(await said, expected, what)
  assert.equal(emulator.received().length - received, 3)

  // The questions of a page that listens or changes something, without those that need a list or the emulator's own judge.
  const streamed = [
    ...['J01', 'J03', 'J05', 'J06', 'J07', 'J08', 'J10', 'J11', 'J15', 'J16'],
    ...['K01', 'K02', 'K04', 'K06', 'K07', 'U05', 'U06'],
  ]
  assert.deepEqual(differences(await askFirestore(withLooks(place), streamed, 'grpc')), [])
  assert.ok(!/eyJ|kc_|Bearer/.test(log.join('\n')))
})

const DOCUMENT = { name: NAME, fields: { a: { integerValue: '1' } }, createTime: TIME }
const BODY = { structuredQuery: { from: [{ collectionId: 'kc_open' }], limit: 1 } }
const COUNT = { structuredAggregationQuery: { ...BODY, aggregations: [{ count: {}, alias: 'n' }] } }
const BEGIN = { newTransaction: { readWrite: {} } }
const { database: _, ...CHANGES } = COMMIT
/** Each call: its message, the plain call the emulator hears, and what comes back; a list comes as one message each. */
const CALLS: {
  call: [string, string, object]
  hears: [string, unknown]
  says: [string, unknown]
}[] = [
  {
    call: ['GetDocument', 'GetRequest', { name: NAME, mask: { fieldPaths: ['a', 'b.c'] } }],
    hears: ['GET /kc_open/a?mask.fieldPaths=a&mask.fieldPaths=b.c', null],
    says: ['Document', DOCUMENT],
  },
  {
    call: ['GetDocument', 'GetRequest', { name: NAME, mask: {}, transaction: 'AAE=' }],
    hears: ['GET /kc_open/a?mask.fieldPaths=__name__&transaction=AAE=', null],
    says: ['Document', DOCUMENT],
  },
  {
    call: [
      'ListDocuments',
      'ListRequest',
      { parent: NAME, collectionId: 'b?c', pageSize: 5, showMissing: true },
    ],
    hears: ['GET /kc_open/a/b?c?pageSize=5&showMissing=true', null],
    says: ['ListDocumentsResponse', { documents: [DOCUMENT, DOCUMENT], nextPageToken: 'y' }],
  },
  {
    call: [
      'BatchGetDocuments',
      'BatchGetRequest',
      { database: DATABASE, documents: [NAME], ...BEGIN },
    ],
    hears: ['POST :batchGet', { documents: [NAME], ...BEGIN }],
    says: [
      'BatchGetResponse',
      [{ transaction: 'AAE=' }, { found: DOCUMENT, readTime: TIME }, { missing: NAME }],
    ],
  },
  {
    call: ['RunQuery', 'RunQueryRequest', { parent: NAME, ...BODY }],
    hears: ['POST /kc_open/a:runQuery', BODY],
    says: ['RunQueryResponse', [{ document: DOCUMENT }, { readTime: TIME, done: true }]],
  },
  {
    call: ['RunQuery', 'RunQueryRequest', { parent: PARENT, ...BODY }],
    hears: ['POST :runQuery', BODY],
    says: ['RunQueryResponse', []],
  },
  {
    call: ['RunAggregationQuery', 'RunAggregationQueryRequest', { parent: PARENT, ...COUNT }],
    hears: ['POST :runAggregationQuery', COUNT],
    says: [
      'RunAggregationQueryResponse',
      [{ result: { aggregateFields: { n: { integerValue: '3' } } } }],
    ],
  },
  {
    call: ['Commit', 'CommitRequest', COMMIT],
    hears: ['POST :commit', CHANGES],
    says: ['CommitResponse', { writeResults: [{ updateTime: TIME }, {}], commitTime: TIME }],
  },
  {
    call: [
      'BeginTransaction',
      'BeginTransactionRequest',
      { database: DATABASE, options: { readOnly: {} } },
    ],
    hears: ['POST :beginTransaction', { options: { readOnly: {} } }],
    says: ['BeginTransactionResponse', { transaction: 'AAE=' }],
  },
  {
    call: ['Rollback', 'RollbackRequest', { database: DATABASE, transaction: 'AAE=' }],
    hears: ['POST :rollback', { transaction: 'AAE=' }],
    says: ['Empty', {}],
  },
  {
    call: ['ListCollectionIds', 'ListCollectionIdsRequest', { parent: PARENT, pageSize: 9 }],
    hears: ['POST :listCollectionIds', { pageSize: 9 }],
    says: ['ListCollectionIdsResponse', { collectionIds: ['a', 'ü'] }],
  },
]

test('calls of the libraries: what arrives, what is refused, and what breaks off', async t => {
  const lab = await startLab(t)
  const { emulator, authorization, connect, open, send, call, log, place, started, rig } = lab
  const count = () => emulator.received().length

  await t.test('each call reaches the emulator as the plain call it stands for', async () => {
    for (const { call: asked, hears, says } of CALLS) {
      const [answer, said] = says
      emulator.answerNext(200, said)
      const { status, words, messages } = await call(...asked)
      assert.deepEqual([status, words], [0, ''], asked[0])
      const read = messages.map(one => plain(readMessage(answer, one)))
      assert.deepEqual(read, Array.isArray(said) ? said : [said], asked[0])
      const arrived = emulator.received().at(-1)
      const path = decodeURIComponent(arrived?.path ?? '').replace(`/v1/${PARENT}`, '')
      assert.deepEqual([`${arrived?.method} ${path}`, arrived?.body], hears)
    }
  })

  await t.test("a refusal has gRPC's number and the real service's words", async () => {
    const lost = 'The referenced transaction has expired or is no longer valid.'
    const versions = 'the stored version (12) does not match the required base version (34)'
    const missing = `no entity to update: app: "dev~x"\npath <\n  Element {\n    type: "kc_open"\n    name: "a"\n  }\n>\n`
    const taken = 'entity already exists: EntityRef[partitionRef=dev~x, path=/kc_open/a]'
    const asked = { database: DATABASE, writes: [{ delete: NAME }], transaction: 'AAE=' }
    for (const [http, code, said, status, words] of [
      [400, 'INVALID_ARGUMENT', 'Invalid transaction.', 3, 'Invalid transaction.'],
      [404, 'NOT_FOUND', missing, 5, `No document to update: ${NAME}`],
      [409, 'ALREADY_EXISTS', taken, 6, `Document already exists: ${NAME}`],
      [403, 'PERMISSION_DENIED', 'x', 7, 'Missing or insufficient permissions.'],
      [400, 'FAILED_PRECONDITION', versions, 9, versions.replace(/ \(\d+\)/g, '')],
      [409, 'ABORTED', lost, 10, lost],
      [500, 'INTERNAL', 'x', 13, 'Internal error encountered.'],
    ] as const) {
      emulator.refuseNext(http, code, said)
      assert.deepEqual(await call('Commit', 'CommitRequest', asked), {
        status,
        words,
        messages: [],
      })
    }
    const name = `${PARENT}/kc_open/50%ü\n`
    const { status, words } = await call('GetDocument', 'GetRequest', { name })
    assert.deepEqual([status, words], [5, `Document "${name}" not found.`])
  })

  await t.test(
    'what the table does not know, a name of another form and a broken message do not arrive',
    async () => {
      const before = count()
      const get = messageBytes('GetRequest', { name: NAME })
      const part = (number: number, content: string | Buffer) =>
        Buffer.concat([
          Buffer.from([number * 8 + 2, Buffer.byteLength(content)]),
          Buffer.from(content),
        ])
      const document = Buffer.concat([
        part(1, NAME),
        part(2, Buffer.concat([part(1, 'a'), part(2, part(14, ''))])),
      ])
      const commit = Buffer.concat([part(1, DATABASE), part(2, part(1, document))])
      for (const [what, method, message, status, words] of [
        [
          'an unknown field',
          'GetDocument',
          Buffer.concat([get, part(9, 'x')]),
          12,
          /field number 9 of GetRequest/,
        ],
        ['an unknown field inside', 'Commit', commit, 12, /field number 14 of Value/],
        [
          'a field the lab lacks',
          'GetDocument',
          Buffer.concat([get, part(5, '')]),
          12,
          /The field readTime/,
        ],
        ['a field twice', 'GetDocument', Buffer.concat([get, get]), 3, /invalid argument/],
        ['a number in place of a text', 'GetDocument', Buffer.from([8, 1]), 3, /invalid argument/],
        ['a length beyond the end', 'GetDocument', get.subarray(0, -1), 3, /invalid argument/],
        ['a number without an end', 'GetDocument', Buffer.from([255]), 3, /invalid argument/],
        ['no UTF-8', 'GetDocument', Buffer.from([10, 1, 255]), 3, /invalid argument/],
        ['nothing', 'GetDocument', Buffer.alloc(0), 3, /invalid argument/],
      ] as const) {
        const answer = await send(method, framed(message))
        assert.equal(answer.status, status, `${what}: ${answer.words}`)
        assert.match(answer.words, words, what)
      }
      for (const [method, message, asked, status] of [
        ['GetDocument', 'GetRequest', { name: `${PARENT}/kc_open` }, 3],
        ['GetDocument', 'GetRequest', { name: `${PARENT}/kc_open/..` }, 3],
        ['ListDocuments', 'ListRequest', { parent: PARENT, collectionId: 'a/b/c' }, 3],
        ['ListDocuments', 'ListRequest', { parent: PARENT }, 3],
        ['RunQuery', 'RunQueryRequest', { parent: DATABASE }, 3],
        ['Commit', 'CommitRequest', { database: PARENT }, 3],
        ['Commit', 'CommitRequest', {}, 3],
        ['Commit', 'CommitRequest', { database: DATABASE.replace('(default)', 'other') }, 5],
        ['Commit', 'CommitRequest', { database: DATABASE.replace(PROJECT, 'other') }, 7],
      ] as const)
        assert.equal((await call(method, message, asked)).status, status, JSON.stringify(asked))
      const compressed = Buffer.concat([Buffer.from([1]), framed(get).subarray(1)])
      for (const [what, body, status] of [
        ['a message cut short', framed(get).subarray(0, -1), 3],
        ['a head cut short', framed(get).subarray(0, 3), 3],
        ['two messages', Buffer.concat([framed(get), framed(get)]), 3],
        ['a compressed message', compressed, 12],
      ] as const)
        assert.equal((await send('GetDocument', body)).status, status, what)
      for (const method of ['BatchWrite', 'constructor']) {
        const { status, words } = await send(method)
        assert.deepEqual(
          [status, words],
          [12, `The call ${method} is not supported in a Kovo lab.`],
        )
        assert.ok(log.at(-1)?.includes(`call="${method}"`), String(log.at(-1)))
      }
      assert.equal(count(), before)
    },
  )

  await t.test(
    'a message in two pieces is one, and two calls on one connection do not mix',
    async () => {
      const [one, two] = ['one', 'two'].map(id =>
        framed(messageBytes('GetRequest', { name: `${PARENT}/kc_open/${id}` })),
      )
      const [first, second] = [open('GetDocument'), open('GetDocument')]
      const answers = [heard(first), heard(second)]
      first.write(one?.subarray(0, 3))
      second.write(two?.subarray(0, 40))
      second.end(two?.subarray(40))
      first.end(one?.subarray(3))
      const words = (await Promise.all(answers)).map(answer => answer.words)
      assert.deepEqual(
        words,
        ['one', 'two'].map(id => `Document "${PARENT}/kc_open/${id}" not found.`),
      )
    },
  )

  await t.test(
    'plain calls come over HTTP/2 too, and two tokens in one request are refused there as well',
    async () => {
      const get = (headers: object) =>
        new Promise(done => {
          const stream = open('', {
            ':method': 'GET',
            ':path': `/v1/${NAME}`,
            'content-type': 'a/b',
            ...headers,
          })
          stream.on('response', head => done(head[':status'])).resume()
        })
      emulator.answerNext(200, DOCUMENT)
      assert.equal(await get({}), 200)
      const before = count()
      const twice = connect().request([
        ':method',
        'GET',
        ':path',
        `/v1/${NAME}`,
        'authorization',
        authorization,
        'authorization',
        'Bearer x',
      ] as any)
      assert.equal(
        await new Promise(done => twice.on('response', head => done(head[':status']))),
        401,
      )
      assert.equal(count(), before)
    },
  )

  await t.test('whoever goes away in the middle of a message changes nothing', async () => {
    const before = count()
    const brokeOff = () => log.filter(line => line.includes('broke off')).length
    const inGrpc = {
      ...{ ':method': 'POST', ':path': '/google.firestore.v1.Firestore/Commit' },
      'content-type': 'application/grpc',
    }
    const patch = { ':method': 'PATCH', ':path': `/v1/${NAME}` }
    const place = { ':scheme': 'https', ':authority': FIRESTORE }
    for (const [headers, piece] of [
      [inGrpc, Buffer.alloc(3)],
      [patch, Buffer.from(' ')],
      [patch, null],
    ] as const)
      for (const how of ['the call', 'the connection']) {
        const already = brokeOff()
        const socket = connectTls({
          ...{ host: '127.0.0.1', port: started.port, servername: FIRESTORE },
          ...{ ALPNProtocols: ['h2'], rejectUnauthorized: false },
        })
        await once(socket.on('error', () => {}).resume(), 'secureConnect')
        const [CANCEL, NO_END] = [Buffer.from([0, 0, 0, 8]), 0]
        const pieces = [
          Buffer.from('PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'),
          frame(FRAMES.settings, NO_END, 0),
          frame(FRAMES.headers, 4, 1, hpack({ ...place, ...headers, authorization })),
          ...(piece === null ? [] : [frame(FRAMES.data, NO_END, 1, piece)]),
          ...(how === 'the call' ? [frame(FRAMES.reset, 0, 1, CANCEL)] : []),
        ]
        if (how === 'the call') socket.write(Buffer.concat(pieces))
        else socket.end(Buffer.concat(pieces))
        while (brokeOff() === already) await new Promise(done => setImmediate(done))
        socket.destroy()
      }
    assert.equal(count(), before)
  })

  await t.test(
    'a change waits as long as a transaction holds it up; one in a transaction goes back',
    async () => {
      const held = [409, 'ABORTED', 'Transaction lock timeout.'] as const
      const asked = { database: DATABASE, writes: [{ delete: NAME }] }
      let before = count()
      emulator.refuseNext(...held, 3)
      assert.equal((await call('Commit', 'CommitRequest', asked)).status, 0)
      assert.equal(count(), before + 4)

      before = count()
      emulator.refuseNext(...held)
      const lost = await call('Commit', 'CommitRequest', { ...asked, transaction: 'AAE=' })
      assert.deepEqual(
        [lost.status, lost.words],
        [10, 'Too much contention on these documents. Please try again.'],
      )
      assert.equal(count(), before + 1)

      // The same as a plain call; then its caller leaves, and nobody asks for it any more.
      emulator.refuseNext(...held, 2)
      const url = `https://firestore.googleapis.com/v1/${NAME}`
      const init = { method: 'PATCH', headers: { authorization }, body: '{"fields":{}}' }
      assert.equal((await place.fetch(url, init)).status, 200)
      emulator.refuseNext(...held, Infinity)
      before = count()
      const stream = open('Commit').on('error', () => {})
      stream.end(framed(messageBytes('CommitRequest', asked)))
      while (count() < before + 2) await new Promise(done => setImmediate(done))
      const lines = log.length
      stream.close(8)
      while (log.length === lines) await new Promise(done => setImmediate(done))
      emulator.answerNext(200, {})
    },
  )

  // From here on the streams, `Listen` and `Write`.
  const { channels } = emulator
  const inFrame = (message: string, said: object) => framed(messageBytes(message, said))
  const target = (id: string, targetId: number) =>
    inFrame('ListenRequest', {
      database: DATABASE,
      addTarget: { targetId, documents: { documents: [`${PARENT}/${id}`] } },
    })
  const until = async (what: string, isSo: () => boolean) => {
    for (let i = 0; !isSo(); i++) {
      if (i === 1000) assert.fail(what)
      await sleep(5)
    }
  }
  /** One of the two streams, and what is heard in it. */
  const openStream = (kind: 'Listen' | 'Write', headers: object = {}, on = connect()) => {
    const stream = open(kind, headers, on)
    const said: Json[] = []
    let rest = Buffer.alloc(0)
    stream.on('data', (piece: Buffer) => {
      rest = Buffer.concat([rest, piece])
      while (rest.length >= 5 && rest.length >= 5 + rest.readUInt32BE(1)) {
        const end = 5 + rest.readUInt32BE(1)
        said.push(plain(readMessage(`${kind}Response`, rest.subarray(5, end))))
        rest = rest.subarray(end)
      }
    })
    const ended = new Promise<[number, string]>(done =>
      stream
        .on('error', () => {})
        .on('trailers', end => {
          done([Number(end['grpc-status']), decodeURIComponent(String(end['grpc-message'] ?? ''))])
        }),
    )
    const texts = () =>
      said.flatMap(one => one.documentChange?.document.fields.t?.stringValue ?? [])
    const isCurrent = (id: number) =>
      said.some(
        ({ targetChange: one }) => one?.targetChangeType === 'CURRENT' && one.targetIds[0] === id,
      )
    return { stream, said, ended, texts, isCurrent }
  }
  const put = async (id: string, fields: object) => {
    const url = `https://${FIRESTORE}/v1/${PARENT}/${id}`
    const init = { method: 'PATCH', headers: { authorization }, body: JSON.stringify({ fields }) }
    assert.equal((await place.fetch(url, init)).status, 200)
  }
  const isQuiet = () => channels.open() === 0
  // The answer that the last case left for the next call.
  await put('kc_open/first', {})

  await t.test(
    'a message of a stream is whole wherever it is cut, and so is the answer',
    async () => {
      const listening = openStream('Listen')
      const [first, second] = [target('kc_open/cut', 1), target('kc_open/too', 300)]
      const all = Buffer.concat([first, second])
      for (const [from, to] of [
        [0, 3],
        [3, 60],
        [60, first.length + 2],
        [first.length + 2, all.length],
      ]) {
        listening.stream.write(all.subarray(from, to))
        await sleep(5)
      }
      await until(
        'both targets are there',
        () => listening.isCurrent(1) && listening.isCurrent(300),
      )

      const writing = openStream('Write')
      const batch = inFrame('WriteRequest', {
        streamToken: 'MA==',
        writes: [
          { update: { name: `${PARENT}/kc_open/cut`, fields: { t: { stringValue: 'ü😀' } } } },
        ],
      })
      writing.stream.write(inFrame('WriteRequest', { database: DATABASE }))
      writing.stream.write(batch.subarray(0, 30))
      await until('it is ready', () => writing.said.length === 1)
      await sleep(20)
      assert.equal(writing.said.length, 1, 'half a batch changes nothing')
      // Whoever has said everything still hears the answer to that.
      writing.stream.end(batch.subarray(30))
      assert.deepEqual(await writing.ended, [0, ''])
      assert.deepEqual(
        writing.said.map(one => [one.streamId, one.writeResults?.length]),
        [
          ['0', undefined],
          [undefined, 1],
        ],
      )
      await until('the other stream hears of it', () => listening.texts().includes('ü😀'))
      listening.stream.end()
      assert.deepEqual(await listening.ended, [0, ''])
      await until("the emulator's channel ends too", isQuiet)
    },
  )

  await t.test('what ends a stream is its status, and nothing of it arrives', async () => {
    const [before, asked] = [channels.received.length, count()]
    const of = (more: object) => ({
      addTarget: { targetId: 2, documents: { documents: [NAME] } },
      ...more,
    })
    const other = DATABASE.replace(PROJECT, 'app-b')
    const good = inFrame('ListenRequest', of({ database: DATABASE }))
    const wrong = 'Request contains an invalid argument.'
    const elsewhere = 'Permission denied on the service.'
    const lacks = (what: string) => `${what} is not supported in a Kovo lab.`
    const strange = Buffer.concat([good.subarray(5), Buffer.of(72, 1)])
    const change = { database: DATABASE, writes: [{ delete: NAME }] }
    for (const [what, kind, bytes, status, words] of [
      ['no database', 'Listen', inFrame('ListenRequest', of({})), 3, wrong],
      [
        'another project',
        'Listen',
        inFrame('ListenRequest', of({ database: other })),
        7,
        elsewhere,
      ],
      ['another project', 'Write', inFrame('WriteRequest', { database: other }), 7, elsewhere],
      ['nothing asked', 'Listen', inFrame('ListenRequest', { database: DATABASE }), 3, wrong],
      ['a change at once', 'Write', inFrame('WriteRequest', change), 3, wrong],
      [
        'a compressed message',
        'Listen',
        Buffer.concat([Buffer.of(1), good.subarray(1)]),
        12,
        lacks('A compressed message'),
      ],
      [
        'an unknown field',
        'Listen',
        framed(strange),
        12,
        lacks('The field number 9 of ListenRequest'),
      ],
      ['a message without its end', 'Listen', good.subarray(0, -1), 3, wrong],
    ] as const) {
      const { stream, ended, said } = openStream(kind)
      if (what === 'a message without its end') stream.end(bytes)
      else stream.write(bytes)
      assert.deepEqual(await ended, [status, words], what)
      assert.deepEqual(said, [], what)
      stream.close()
    }
    // Before it says a word.
    const stranger = openStream('Listen', { authorization: 'Bearer kovo-check' })
    const [status, words] = await stranger.ended
    assert.deepEqual([status, words.slice(0, 38)], [16, 'Request had invalid authentication cre'])
    assert.deepEqual([channels.received.length, count()], [before, asked])
  })

  await t.test(
    'rules do not count for the service account, and nobody asks again for it',
    async () => {
      await put('kc_flagged/one', { t: { stringValue: 'a' } })
      const listening = openStream('Listen')
      listening.stream.write(target('kc_flagged/one', 1))
      await until('it is there', () => listening.isCurrent(1))
      const before = count()
      await put('kc_flags/door', { open: { booleanValue: false } })
      await put('kc_flagged/one', { t: { stringValue: 'b' } })
      await until('it hears of the change', () => listening.texts().includes('b'))
      assert.equal(count() - before, 2, 'the two changes alone')
      listening.stream.close()
      await until('it ends', isQuiet)
    },
  )

  await t.test(
    'a reader that stops is waited for, and the others of its connection go on',
    async () => {
      const together = connect()
      const [slow, other] = [openStream('Listen', {}, together), openStream('Listen', {}, together)]
      slow.stream.write(target('kc_open/slow', 1))
      other.stream.write(target('kc_open/other', 1))
      await until('both listen', () => slow.isCurrent(1) && other.isCurrent(1))
      const [first] = channels.received.filter(({ message }) =>
        JSON.stringify(message).includes('kc_open/slow'),
      )
      assert.ok(first)
      slow.stream.pause()
      const [size, times] = [1_000_000, 40]
      for (let i = 0; i < times; i++)
        channels.say(
          [
            {
              documentChange: {
                document: {
                  ...DOCUMENT,
                  fields: { t: { stringValue: `${i} ${'x'.repeat(size)}` } },
                },
                targetIds: [1],
              },
            },
          ],
          first.sid,
        )
      await sleep(300)
      const waiting = channels.unsent()
      assert.ok(waiting > (size * times) / 2, `most of it stays at the emulator: ${waiting}`)
      await put('kc_open/other', { t: { stringValue: 'heard' } })
      await until('the other stream goes on', () => other.texts().includes('heard'))
      assert.ok(slow.texts().length < times)
      slow.stream.resume()
      await until('everything arrives', () => slow.texts().length === times)
      const numbers = slow.texts().map(text => Number(text.split(' ')[0]))
      assert.deepEqual(numbers, [...Array(times).keys()], 'once and in order')
      together.destroy()
      await until('a connection that ends takes both with it', isQuiet)
    },
  )

  await t.test('a stream that is cut off changes nothing and leaves nothing behind', async () => {
    const before = count()
    for (const how of ['the call', 'the connection']) {
      const session = connect()
      const [listening, writing] = [
        openStream('Listen', {}, session),
        openStream('Write', {}, session),
      ]
      listening.stream.write(target('kc_open/a', 1))
      writing.stream.write(inFrame('WriteRequest', { database: DATABASE }))
      await until('both are open', () => listening.isCurrent(1) && writing.said.length === 1)
      const batch = inFrame('WriteRequest', { streamToken: 'MA==', writes: [{ delete: NAME }] })
      writing.stream.write(batch.subarray(0, -1))
      await sleep(20)
      if (how === 'the call') for (const { stream } of [listening, writing]) stream.close(8)
      else session.destroy()
      await until(`${how} ends`, isQuiet)
    }
    assert.equal(count(), before)
  })

  await t.test('a stream ends with the token of the service account', async () => {
    const [listening, writing] = [openStream('Listen'), openStream('Write')]
    listening.stream.write(target('kc_open/a', 1))
    writing.stream.write(inFrame('WriteRequest', { database: DATABASE }))
    await until('both are open', () => listening.isCurrent(1) && writing.said.length === 1)
    rig.clock.at += 3600 * 1000
    for (const { ended } of [listening, writing]) {
      const [status, words] = await ended
      assert.deepEqual([status, words.slice(0, 38)], [16, 'Request had invalid authentication cre'])
    }
    await until('the emulator hears of it', isQuiet)
    assert.ok(!/eyJ|kc_|Bearer/.test(log.join('\n')))
  })
})
