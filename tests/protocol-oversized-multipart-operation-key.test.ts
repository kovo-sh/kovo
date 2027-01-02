/**
 * Proof (c60-2046d38526): a header-bounded multipart body over the IR parse bound (`MAX_JSON_PARSE_CHARS`) must not
 * collapse every GraphQL upload / no-JS Server Action form of an endpoint into one bare `POST /path` key. Its key holds
 * a digest of the operation its fields carry; everything else stays the REST request with an unread body it always was, so no kernel
 * rule reads an unrelated upload as an unread write. Small-body twins pin the current correct decoding.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { replayCase } from '../scripts/lib/tp-invariance-replay.mts'
import { createKernel } from '../src/server/kernel/index.ts'
import { graphqlPostStateEffect } from '../src/server/protocol/graphql-document-ops.ts'
import { mintOperationKey, splitOperationSuffix } from '../src/server/protocol/operation-key.ts'
import {
  decodeProtocolRequest,
  decodeRequestArgsMeta,
  MAX_JSON_PARSE_CHARS,
} from '../src/server/protocol/operation-ir.ts'

const ORIGIN = 'https://app-a.example.test'
const BOUNDARY = 'kovoOversizedBoundary7f31'
const HEADERS = { 'content-type': `multipart/form-data; boundary=${BOUNDARY}` }
const ACTION_ID = 'a1b2c3d4e5f60718293a4b5c6d7e8f9012345678'

type Part = readonly [name: string, value: string, filename?: string]

function multipartBody(parts: readonly Part[]): string {
  const framed = parts.map(([name, value, filename]) => {
    const disposition = filename
      ? `Content-Disposition: form-data; name="${name}"; filename="${filename}"\r\nContent-Type: image/png`
      : `Content-Disposition: form-data; name="${name}"`
    return `--${BOUNDARY}\r\n${disposition}\r\n\r\n${value}\r\n`
  })
  return `${framed.join('')}--${BOUNDARY}--\r\n`
}

const filePayload = (big: boolean): string =>
  'x'.repeat(big ? MAX_JSON_PARSE_CHARS + 300 * 1024 : 64)

function graphqlUpload(big: boolean, opName: string): string {
  const operations = JSON.stringify({
    operationName: opName,
    query: `mutation ${opName}($file: Upload!) { ${opName.toLowerCase()}(file: $file) { id } }`,
    variables: { file: null },
  })
  return multipartBody([
    ['operations', operations],
    ['map', JSON.stringify({ 0: ['variables.file'] })],
    ['0', filePayload(big), 'photo.png'],
  ])
}

function noJsAction(big: boolean): string {
  return multipartBody([
    [`$ACTION_ID_${ACTION_ID}`, ''],
    ['title', 'hello'],
    ['attachment', filePayload(big), 'photo.png'],
  ])
}

function decode(path: string, body: string) {
  const req = { origin: ORIGIN, method: 'POST', path, headers: HEADERS, body }
  const ir = decodeProtocolRequest(req)
  return { ir, decodeSucceeded: decodeRequestArgsMeta(req, ir).decodeSucceeded }
}

/** The key of an oversized upload: the digest of the operation it carries, which it never names. */
const carriedKey = (path: string, opId: string): string =>
  `POST ${path}#oversized_body:${createHash('sha256').update(opId, 'utf8').digest('hex')}`

/** The large upload is the exact REST request it always was, its args unread; only its key differs. */
function assertCarried({ ir, decodeSucceeded }: ReturnType<typeof decode>, key: string): void {
  assert.equal(ir.operationKey, key)
  assert.equal(mintOperationKey(ir), key)
  assert.equal(splitOperationSuffix(key).path, key.split('#')[0])
  assert.ok(splitOperationSuffix(key).opId.startsWith('oversized_body:'))
  assert.ok(ir.transport === 'rest')
  assert.equal(ir.opId, key.split('#')[0])
  assert.deepEqual(ir.fidelity, { kind: 'exact' })
  assert.deepEqual(ir.bodyRead, { kind: 'unread', reason: 'oversized' })
  assert.deepEqual(ir.args, {})
  assert.equal(decodeSucceeded, false)
}

test('clean twin: small GraphQL upload decodes as graphql with a per-operation key', () => {
  const { ir } = decode('/graphql', graphqlUpload(false, 'UploadAvatar'))
  assert.equal(ir.transport, 'graphql')
  assert.notEqual(
    ir.operationKey,
    decode('/graphql', graphqlUpload(false, 'UploadReceipt')).ir.operationKey,
  )
})

test('clean twin: small no-JS Server Action form decodes as next-action', () => {
  const { ir, decodeSucceeded } = decode('/page', noJsAction(false))
  assert.equal(ir.transport, 'next-action')
  assert.equal(decodeSucceeded, true)
})

test('two oversized GraphQL uploads never share one key, and neither credits its args', () => {
  for (const name of ['UploadAvatar', 'UploadReceipt'])
    assertCarried(
      decode('/graphql', graphqlUpload(true, name)),
      carriedKey('/graphql', `gql:mutation:${name.toLowerCase()}`),
    )
  const form = multipartBody([
    ['query', 'mutation { archive(id: "1") { id } }'],
    ['file', filePayload(true), 'photo.png'],
  ])
  assertCarried(decode('/graphql', form), carriedKey('/graphql', 'gql:mutation:archive'))
})

test('an `operations` part itself past the bound still names its operation; a REST one names none', () => {
  const upload = (operations: unknown) =>
    decode('/graphql', multipartBody([['operations', JSON.stringify(operations)]]))
  const note = filePayload(true)
  assertCarried(
    upload({
      query: 'mutation Save($note: String!) { save(note: $note) { id } }',
      variables: { note },
    }),
    carriedKey('/graphql', 'gql:mutation:save'),
  )
  for (const rest of [[{ note }], { query: 'a search term', note }, note])
    assert.equal(upload(rest).ir.operationKey, 'POST /graphql')
})

test('two oversized no-JS Server Action forms never share one key, and neither credits its args', () => {
  assertCarried(
    decode('/page', noJsAction(true)),
    carriedKey('/page', `next-action:${ACTION_ID}`),
  )
  const second = noJsAction(true).replace(ACTION_ID, ACTION_ID.replace('a1', 'b2'))
  assert.notEqual(
    decode('/page', second).ir.operationKey,
    decode('/page', noJsAction(true)).ir.operationKey,
  )
})

test('an oversized GraphQL mutation upload still writes; a read-only one is no proven write', () => {
  const effect = (parts: readonly Part[], path = '/graphql') =>
    graphqlPostStateEffect({
      path,
      headers: HEADERS,
      body: multipartBody([...parts, ['0', filePayload(true), 'photo.png']]),
    })
  const mutation = 'mutation { archive(id: "1") { id } }'
  const read = 'query { note(id: "1") { id } }'
  assert.equal(effect([['operations', JSON.stringify({ query: mutation })]]), 'write')
  assert.equal(effect([['query', mutation]]), 'write')
  assert.equal(effect([['operations', JSON.stringify({ query: read })]]), 'unknown')
  assert.equal(effect([['query', read]]), 'unknown')
  assert.equal(effect([['title', 'hello']], '/api/files'), 'write')
})

test('clean twin: a large plain REST upload stays its own REST operation, with its body args unread', () => {
  const body = multipartBody([
    ['title', 'hello'],
    ['attachment', filePayload(true), 'photo.png'],
  ])
  const { ir, decodeSucceeded } = decode('/api/files', body)
  assert.equal(ir.operationKey, 'POST /api/files')
  assert.deepEqual(ir.fidelity, { kind: 'exact' })
  assert.deepEqual(ir.args, {})
  assert.ok(ir.transport === 'rest')
  assert.deepEqual(ir.bodyRead, { kind: 'unread', reason: 'oversized' })
  assert.equal(decodeSucceeded, false)
})

// The independent kernel review's reproductions: real recorded pins, with one unrelated exchange swapped for an upload.
const corpus = (name: string) =>
  JSON.parse(readFileSync(new URL(`./parity/corpus/${name}.json`, import.meta.url), 'utf8'))
const file: Part = ['f', filePayload(true)]
const READ = '{wallet{storeCredit}}'
const READ_OPERATIONS: Part = ['operations', JSON.stringify({ query: READ })]

test('no false positive: reads beside an oversized form never confirm as a double redemption', () => {
  const url = `/graphql?query=${READ}`
  const persisted = JSON.stringify({ persistedQuery: { version: 1, sha256Hash: 'ab'.repeat(32) } })
  const cases: readonly (readonly [path: string, parts: readonly Part[]])[] = [
    [url, [['note', 'hi'], file]],
    [`/graphql?extensions=${persisted}`, [['note', 'hi'], file]],
    [`${url}&query={wallet{storeCredit,id}}`, [['note', 'hi'], file]],
    [url, [['operations', '[{"note":"hi"}]'], file]],
    [url, [READ_OPERATIONS, READ_OPERATIONS, file]],
    [url, [['operations', JSON.stringify([{ note: filePayload(true) }])]]],
    ['/graphql', [READ_OPERATIONS, file]],
    ['/graphql', [['query', READ], file]],
  ]
  for (const [path, parts] of cases) {
    const pin = corpus('r305-raw-graphql-label-url-read-serial-pair-fp')
    for (const e of pin.exchanges)
      if (e.pathAndQuery.startsWith('/graphql')) {
        e.pathAndQuery = path
        e.requestHeaders = HEADERS
        e.requestJson = multipartBody(parts)
      }
    assert.equal(replayCase(pin).confirmed, false, `${path} ${parts.map(([n]) => n).join()}`)
  }
})

const REST_OPERATIONS: Part = ['operations', JSON.stringify([{ n: filePayload(true) }])]
const UPLOADS: readonly (readonly [path: string, parts: readonly Part[]])[] = [
  ['/graphql', [['operations', '{"query":"mutation($f:Upload!){up(file:$f){id}}"}'], file]],
  ['/photos', [['$ACTION_ID_a1b2c3d4e5f60718', ''], file]],
  ['/api/photos', [['bio', ''], REST_OPERATIONS]],
]
const sealerPin = (name: string, id: string) =>
  corpus(name).causalSealerPins.find((pin: { id: string }) => pin.id === id).request
const confirms = (request: Parameters<ReturnType<typeof createKernel>['evaluateCausalProof']>[0]) =>
  createKernel().evaluateCausalProof(request).confirmed

test('TP: an unrelated oversized upload refused 400 never costs a forged-JWT or exported-artifact read', () => {
  for (const [path, parts] of UPLOADS) {
    const jwt = sealerPin(
      'r305-cc0405-d3-jwt-baseline-and-guest-boundary-fp',
      'r305-d3-noisy-guest-html-tp',
    )
    const refused = jwt.ledger.find(
      (x: { exchangeId: string }) => x.exchangeId === 'prior-400-retry',
    )
    refused.pathAndQuery = path
    refused.requestHeaders = { ...refused.requestHeaders, ...HEADERS }
    refused.requestBody = multipartBody(parts)
    assert.equal(confirms(jwt), true, `jwt ${path}`)

    const artifact = sealerPin('fn6-k5-causal-effects-spine-fp', 'c29-peer-template-tp')
    for (const x of artifact.ledger) x.seq *= 10
    const probe = artifact.ledger.find(
      (x: { exchangeId: string }) => x.exchangeId === artifact.probe,
    )
    artifact.ledger.push({
      origin: probe.origin,
      method: 'POST',
      pathAndQuery: path,
      requestHeaders: HEADERS,
      requestBody: multipartBody(parts),
      status: 400,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: '{"error":"bad_request"}',
      exchangeId: 'up',
      seq: probe.seq - 5,
    })
    artifact.ledger.sort((a: { seq: number }, b: { seq: number }) => a.seq - b.seq)
    assert.equal(confirms(artifact), true, `artifact ${path}`)
  }
})

test('TP: an ordinary REST upload with an oversized `operations` field keeps the finding around it', () => {
  const cases = [
    [
      'r305-qa-c60-dadd767f2b-temporal-revocation-f3b278bedd55-fp',
      'r305-c60-dadd-noisy-unrelated-redirects-tp',
      'ex-11',
    ],
    [
      'r305-qa-fp-c60-c1121130f6-603ad32a6a55-fp',
      'c1121130f6-owner-204-restore-noisy-tp',
      'owner-restore',
    ],
    ['r305-cmd-cal-unserved-50ea13f2bd36-fp', 'owner-calibrated-archive-tp', 'cal-create'],
    [
      'r305-dose-unrelated-number-4f39fec5cae2-fp',
      'dose-owner-debit-of-the-dose-tp',
      'later_action',
    ],
  ] as const
  // The first three keep a field of their own; the dose write keeps the fields it was recorded with.
  const fieldsOf = (id: string, body: string): readonly Part[] => {
    if (id === 'ex-11') return [['title', '100% done']]
    if (id === 'owner-restore') return [['code', '0']]
    if (id === 'cal-create') return [['title', 'calibration']]
    return Object.entries(JSON.parse(body)).map(([k, v]) => [k, String(v)] as const)
  }
  for (const [name, id, exchangeId] of cases) {
    const request = sealerPin(name, id)
    const e = request.ledger.find((x: { exchangeId: string }) => x.exchangeId === exchangeId)
    e.requestHeaders = { ...e.requestHeaders, ...HEADERS }
    e.requestBody = multipartBody([...fieldsOf(exchangeId, e.requestBody), REST_OPERATIONS])
    assert.equal(confirms(request), true, id)
  }
})
