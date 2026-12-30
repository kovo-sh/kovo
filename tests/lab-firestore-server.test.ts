/**
 * The lab's Firestore server (`packages/cli/assets/lab-firestore/`) in front of a small stand-in for Google's emulator: who asks, which
 * calls there are, what may stand in them, and in which words it refuses. On loopback, beside the lab's real sign-in service. With the
 * real emulator and all 239 questions: `tests/lab-firestore-docker.test.ts`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test, type TestContext } from 'node:test'
import { startFakeEmulator } from './helpers/fake-firestore-emulator.ts'
import { PROJECT, startFirestoreLab } from './helpers/firestore-lab.ts'
import { askFirestore, differences } from './helpers/firestore-questions/index.ts'
import { PLAIN_QUESTIONS } from './helpers/firestore-slice.ts'

const { CALLS }: any = await import('../packages/cli/assets/lab-firestore/calls.mjs' as string)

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
  const { emulator, place, rig, log } = await startLab(t)
  const asked = PLAIN_QUESTIONS.filter(id => 'PQSU'.includes(id.charAt(0)))
  assert.equal(asked.length, 23 + 6 + 13 + 4)
  const rows = await askFirestore(place, asked)
  assert.deepEqual(differences(rows), [])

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

test('an access token without the right scope, a run-out one, and a session cookie give nothing', async t => {
  const { ask, rig, user, emulator } = await startLab(t)
  const get = (token: string) =>
    ask(`${DOCUMENTS}/kc_open/a`, { headers: { authorization: `Bearer ${token}` } })
  const scope = 'https://www.googleapis.com/auth/identitytoolkit'
  const narrow = (await rig.accessToken({ scope })).body.access_token
  const refused = await get(narrow)
  assert.deepEqual([refused.status, refused.body.error.status], [403, 'PERMISSION_DENIED'])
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
    const { status: got, body, text } = await post(':commit', { writes }, user)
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
