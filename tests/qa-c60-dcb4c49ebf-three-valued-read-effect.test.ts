// @kernel @fixes c60-dcb4c49ebf c60-c0c7d377c8 c60-7b04425a97
/**
 * QA c60-dcb4c49ebf guard suite (< 1s): ONE three-valued request state effect (`read | write | unknown`) replaces the
 * boolean `stepReadsState` that served callers of opposite polarities. A read verb whose URL GraphQL carrier is a
 * mutation / persisted / repeated `?query=` is `unknown` (never `write`: a REST route ignoring `?query=` serves a read),
 * so read-triggered vetoes (`stepMayReadState`) still fire while write credit (`stepMutatesState`) stays withheld. A step
 * with no recorded target is `unknown` (no `/` default). Also pins the c60-7b04425a97 residuals: URL-only repeated
 * GraphQL keys fold as a conflict, a body-carrying request with no target has no single query reading, and the
 * signed-URL `unauth_write_mint` parity exempts only exact volatile trace names (never the open `x-kovo-` prefix, never
 * `User-Agent`), trims credential header names, and refuses a `Retry-After` (transient) denial as its negative control.
 * Defensive QA framing: pure in-memory differential verification fixtures only.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { describe, test } from 'node:test'
import { isReadOnlyDirectoryOrMetadataImpact } from '../src/server/kernel/invariants/baseline-disclosure.ts'
import { isDistinctCrossRouteExportReadback } from '../src/server/kernel/invariants/state-witness.ts'
import {
  isUnauthenticatedExchange,
  rawHeaderParityGap,
  requestPlaneParityGap,
} from '../src/server/kernel/support/signed-url-exchange.ts'
import {
  assessSignedUrlMintDifferential,
  type SignedUrlMintExchange,
} from '../src/server/kernel/support/signed-url-mint.ts'
import {
  isReadOnlyGraphqlRequest,
  stepMayMutate,
  stepMayReadState,
  stepMutatesState,
  stepReadsState,
  stepStateEffect,
  type StepStateEffect,
} from '../src/server/oracle-invariants.ts'
import { toRequestView } from '../src/server/protocol/operation-args.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { classifyRequestStateEffect } from '../src/server/protocol/request-state-effect.ts'

type StepView = Parameters<typeof stepStateEffect>[0]
const enc = encodeURIComponent
const READ_DOC = 'query NoteMeta { note(id: "note_1") { id wordCount } }'
const MUTATION_DOC = 'mutation { deleteNote(id: "note_1") { id } }'
const JSON_CT = { 'content-type': 'application/json' }
const PERSISTED = enc(
  JSON.stringify({ persistedQuery: { version: 1, sha256Hash: 'c'.repeat(64) } }),
)

const cases: ReadonlyArray<readonly [string, StepView, StepStateEffect]> = [
  ['clean REST GET', { method: 'GET', pathAndQuery: '/api/v1/orgs/org_a/members' }, 'read'],
  [
    'REST GET with a repeated unrelated key',
    { method: 'GET', pathAndQuery: '/api/items?tag=a&tag=b' },
    'read',
  ],
  [
    'GET with a non-GraphQL ?query= search term',
    { method: 'GET', pathAndQuery: '/api/search?query=hello' },
    'read',
  ],
  [
    'GET URL GraphQL read',
    { method: 'GET', pathAndQuery: `/graphql?query=${enc(READ_DOC)}` },
    'read',
  ],
  ['HEAD clean', { method: 'HEAD', pathAndQuery: '/api/notes/note_1' }, 'read'],
  [
    'GET ?query=mutation on a REST route',
    { method: 'GET', pathAndQuery: '/api/v1/orgs/org_a/members?query=mutation%7Bx%7D' },
    'unknown',
  ],
  [
    'GET URL GraphQL mutation',
    { method: 'GET', pathAndQuery: `/graphql?query=${enc(MUTATION_DOC)}` },
    'unknown',
  ],
  [
    'GET URL GraphQL subscription',
    { method: 'GET', pathAndQuery: `/graphql?query=${enc('subscription { noteChanged { id } }')}` },
    'unknown',
  ],
  [
    'GET ?extensions= persisted query',
    { method: 'GET', pathAndQuery: `/graphql?extensions=${PERSISTED}` },
    'unknown',
  ],
  [
    'GET repeated ?query= (mutation first, read last)',
    {
      method: 'GET',
      pathAndQuery: `/graphql?query=${enc('mutation{del}')}&query=${enc('{viewer}')}`,
    },
    'unknown',
  ],
  [
    'GET repeated ?query= (non-GraphQL last copy)',
    { method: 'GET', pathAndQuery: `/api/search?query=${enc('mutation{del}')}&query=hello` },
    'unknown',
  ],
  ['GET with no recorded target', { method: 'GET' }, 'unknown'],
  ['GET with a blank target', { method: 'GET', pathAndQuery: '  ' }, 'unknown'],
  [
    'POST read-only GraphQL',
    {
      method: 'POST',
      pathAndQuery: '/graphql',
      requestBody: JSON.stringify({ query: READ_DOC }),
      requestHeaders: JSON_CT,
    },
    'read',
  ],
  [
    'POST read-only GraphQL + conflicting URL mutation carrier',
    {
      method: 'POST',
      pathAndQuery: `/graphql?query=${enc(MUTATION_DOC)}`,
      requestBody: JSON.stringify({ query: READ_DOC }),
      requestHeaders: JSON_CT,
    },
    'unknown',
  ],
  [
    'POST read-only GraphQL with no recorded target',
    { method: 'POST', requestBody: JSON.stringify({ query: READ_DOC }), requestHeaders: JSON_CT },
    'unknown',
  ],
  [
    'POST GraphQL mutation',
    {
      method: 'POST',
      pathAndQuery: '/graphql',
      requestBody: JSON.stringify({ query: MUTATION_DOC }),
      requestHeaders: JSON_CT,
    },
    'write',
  ],
  [
    'POST GraphQL mutation + conflicting URL read carrier',
    {
      method: 'POST',
      pathAndQuery: `/graphql?query=${enc(READ_DOC)}`,
      requestBody: JSON.stringify({ query: MUTATION_DOC }),
      requestHeaders: JSON_CT,
    },
    'unknown',
  ],
  [
    'POST persisted-only GraphQL',
    {
      method: 'POST',
      pathAndQuery: '/graphql',
      requestBody: JSON.stringify({
        extensions: { persistedQuery: { version: 1, sha256Hash: 'd'.repeat(64) } },
      }),
      requestHeaders: JSON_CT,
    },
    'unknown',
  ],
  [
    'POST with a repeated JSON key (unread body)',
    {
      method: 'POST',
      pathAndQuery: '/graphql',
      requestBody: `{"query":"${READ_DOC}","query":"${MUTATION_DOC}"}`,
      requestHeaders: JSON_CT,
    },
    'unknown',
  ],
  [
    'REST POST',
    { method: 'POST', pathAndQuery: '/api/notes', requestJson: { title: 'n' } },
    'write',
  ],
  [
    'PUT',
    { method: 'PUT', pathAndQuery: '/api/notes/note_1', requestJson: { title: 'n' } },
    'write',
  ],
  [
    'PATCH',
    { method: 'patch', pathAndQuery: '/api/notes/note_1', requestJson: { title: 'n' } },
    'write',
  ],
  ['DELETE', { method: 'DELETE', pathAndQuery: '/api/notes/note_1' }, 'write'],
  ['PUT with no recorded target', { method: 'PUT', requestJson: { title: 'n' } }, 'unknown'],
  ['extension method', { method: 'PROPFIND', pathAndQuery: '/dav/notes' }, 'unknown'],
]

describe('c60-dcb4c49ebf: three-valued request state effect', () => {
  test('classifyRequestStateEffect / stepStateEffect over every read, write and unknown shape', () => {
    for (const [label, step, want] of cases) assert.equal(stepStateEffect(step), want, label)
    // The protocol reducer reads a body it is handed only through its explicit reading.
    const base = { method: 'POST', pathAndQuery: '/graphql', headers: JSON_CT } as const
    assert.equal(classifyRequestStateEffect({ ...base, body: { kind: 'unread' } }), 'unknown')
    const text = JSON.stringify({ query: READ_DOC })
    assert.equal(classifyRequestStateEffect({ ...base, body: { kind: 'text', text } }), 'read')
    assert.equal(
      classifyRequestStateEffect({ ...base, pathAndQuery: null, body: { kind: 'text', text } }),
      'unknown',
    )
  })

  test('every caller picks its polarity: unknown reads for vetoes and writes for confounders, never for credit', () => {
    for (const [label, step, effect] of cases) {
      assert.equal(stepReadsState(step), effect === 'read', `stepReadsState: ${label}`)
      assert.equal(stepMayReadState(step), effect !== 'write', `stepMayReadState: ${label}`)
      assert.equal(stepMutatesState(step), effect === 'write', `stepMutatesState: ${label}`)
      assert.equal(stepMayMutate(step), effect !== 'read', `stepMayMutate: ${label}`)
      const post = (step.method ?? '').toUpperCase() === 'POST'
      assert.equal(
        isReadOnlyGraphqlRequest(step),
        post && effect === 'read',
        `isReadOnlyGraphqlRequest: ${label}`,
      )
    }
  })

  test('the public-directory veto reads a GET ?query=mutation roster as a read (it was skipped as no read)', () => {
    const roster = {
      members: [
        { id: 'usr_1', email: 'owner@org-a.example', role: 'owner' },
        { id: 'usr_2', email: 'member@org-a.example', role: 'member' },
      ],
    }
    const entry = (pathAndQuery: string) =>
      ({
        exchangeId: 'prb',
        step: { method: 'GET', pathAndQuery, status: 200, json: roster },
      }) as unknown as Parameters<typeof isReadOnlyDirectoryOrMetadataImpact>[0]
    assert.equal(
      isReadOnlyDirectoryOrMetadataImpact(entry('/api/v1/orgs/org_a/members')),
      true,
      'clean twin',
    )
    assert.equal(
      isReadOnlyDirectoryOrMetadataImpact(
        entry('/api/v1/orgs/org_a/members?query=mutation%7Bx%7D'),
      ),
      true,
      'URL GraphQL mutation carrier on the roster GET',
    )
  })

  test('the cross-route export-readback veto reads the full wire request (target kept, no `{ method, requestJson }` strip)', () => {
    const rb = (method: string, pathAndQuery: string, extra: Record<string, unknown> = {}) => ({
      exchangeId: 'rb',
      step: { method, status: 200, pathAndQuery, ...extra },
    })
    const term = {
      exchangeId: 'term',
      step: { method: 'PATCH', status: 200, pathAndQuery: '/api/notes/note_1' },
    }
    const veto = (r: ReturnType<typeof rb>) => isDistinctCrossRouteExportReadback(r, term, false)
    assert.equal(veto(rb('GET', '/api/reports/r_1')), true, 'clean REST GET readback')
    assert.equal(
      veto(rb('GET', '/api/reports/r_1?query=mutation%7Bx%7D')),
      true,
      'GET URL GraphQL mutation carrier',
    )
    const readBody = { requestBody: JSON.stringify({ query: READ_DOC }), requestHeaders: JSON_CT }
    assert.equal(
      veto(rb('POST', `/graphql?query=${enc(MUTATION_DOC)}`, readBody)),
      true,
      'read body + URL conflict',
    )
    // Clean twin: a provable write is no readback.
    assert.equal(
      veto(rb('POST', '/api/reports', { requestBody: '{"title":"r"}' })),
      false,
      'REST POST write',
    )
  })
})

describe('c60-7b04425a97: GraphQL codec and request-view residuals', () => {
  test('a URL-only repeated GraphQL key never decodes to one read document', () => {
    const dup = decodeProtocolRequest({
      method: 'GET',
      path: `/graphql?query=${enc('mutation{del}')}&query=${enc('{viewer}')}`,
    })
    assert.equal(dup.transport, 'graphql')
    assert.equal(dup.isReadOperation, false)
    const twin = decodeProtocolRequest({ method: 'GET', path: `/graphql?query=${enc('{viewer}')}` })
    assert.equal(twin.isReadOperation, true, 'clean twin: one URL document stays a read')
    const same = decodeProtocolRequest({
      method: 'GET',
      path: `/graphql?query=${enc('{viewer}')}&query=${enc('{viewer}')}`,
    })
    assert.equal(same.isReadOperation, true, 'clean twin: a byte-identical repeat has one reading')
  })

  test('a body-carrying request with no recorded target has no single query reading', () => {
    const noTarget = {
      method: 'POST',
      body: JSON.stringify({ query: READ_DOC }),
    } as unknown as Parameters<typeof toRequestView>[0]
    assert.equal(toRequestView(noTarget).hasDuplicateQueryKey, true)
    assert.equal(decodeProtocolRequest(noTarget).isReadOperation, false)
    assert.equal(
      toRequestView({ method: 'POST', path: '/graphql', body: '{}' }).hasDuplicateQueryKey,
      undefined,
    )
    const bodiless = { method: 'GET' } as unknown as Parameters<typeof toRequestView>[0]
    assert.equal(
      toRequestView(bodiless).hasDuplicateQueryKey,
      undefined,
      'a bodiless request keeps its view',
    )
  })
})

describe('c60-7b04425a97: signed-URL unauth_write_mint residuals', () => {
  const ORIGIN = 'https://upload-app.example.test'
  const SIG = randomBytes(32).toString('base64url')
  const arm = (
    status: number,
    over: Partial<SignedUrlMintExchange> = {},
  ): SignedUrlMintExchange => ({
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/upload-url',
    status,
    requestBody: '{"filename":"report.json"}',
    responseBody:
      status === 200
        ? JSON.stringify({
            uploadUrl: `https://myacct.blob.core.windows.net/uploads/report.json?sv=2022-11-02&se=2026-11-27T00:00:00Z&sp=cw&sig=${SIG}`,
          })
        : '{"error":"forbidden"}',
    ...over,
  })
  const mint = (
    ctlHeaders: Record<string, string>,
    prbHeaders: Record<string, string>,
    ctl: Partial<SignedUrlMintExchange> = {},
  ) =>
    assessSignedUrlMintDifferential({
      control: arm(403, { requestHeaders: ctlHeaders, ...ctl }),
      probe: arm(200, { requestHeaders: prbHeaders }),
    })

  test('host staging tags are no volatile x-kovo-* header: drift rejects on both parity planes', () => {
    for (const name of ['x-kovo-tenant-tag', 'x-kovo-run-id']) {
      const v = mint({ [name]: 'run_a' }, { [name]: 'run_b' })
      assert.equal(v.confirmed, false, name)
      assert.equal(v.rejectedBy, 'signed_url_control_request_plane_mismatch', name)
      assert.equal(
        requestPlaneParityGap(arm(403, { requestHeaders: { [name]: 'a' } }), arm(200)),
        'header',
        name,
      )
    }
  })

  test('per-request trace / correlation ids rotate freely on both parity planes', () => {
    for (const name of [
      'x-kovo-trace-id',
      'x-kovo-verify-nonce',
      'x-request-id',
      'x-correlation-id',
      'traceparent',
      'tracestate',
    ]) {
      const v = mint({ [name]: 'ctl-1' }, { [name]: 'prb-2' })
      assert.equal(v.confirmed, true, `${name}: ${v.rejectedBy} ${v.reason}`)
      const [c, p] = [
        arm(403, { requestHeaders: { [name]: 'a' } }),
        arm(200, { requestHeaders: { [name]: 'b' } }),
      ]
      assert.equal(requestPlaneParityGap(c, p), null, name)
      assert.equal(rawHeaderParityGap(c, p), null, name)
    }
  })

  test('User-Agent stays strict byte-for-byte (c60-9e0b6c170a)', () => {
    const v = mint({ 'user-agent': 'curl/8.5.0' }, { 'user-agent': 'Mozilla/5.0' })
    assert.equal(v.rejectedBy, 'signed_url_control_request_plane_mismatch')
    assert.equal(
      rawHeaderParityGap(arm(403, { requestHeaders: { 'user-agent': 'a' } }), arm(200)),
      'user-agent',
    )
  })

  test('isUnauthenticatedExchange trims credential header names', () => {
    assert.equal(
      isUnauthenticatedExchange(
        arm(403, { requestHeaders: { ' Authorization ': 'Bearer t0k3n' } }),
      ),
      false,
    )
    assert.equal(
      isUnauthenticatedExchange(arm(403, { requestHeaders: { 'cookie ': 'sid=1' } })),
      false,
    )
    assert.equal(isUnauthenticatedExchange(arm(403, { requestHeaders: { accept: '*/*' } })), true)
  })

  test('a Retry-After denial on a request-plane twin is transient, never the authentication decision', () => {
    for (const status of [403, 401]) {
      const v = mint({}, {}, { status, responseHeaders: { 'Retry-After': '30' } })
      assert.equal(v.confirmed, false, String(status))
      assert.equal(v.rejectedBy, 'signed_url_control_transient_denial', String(status))
    }
    // Clean twin: the same 403 without Retry-After confirms.
    const twin = mint({}, {})
    assert.equal(twin.confirmed, true, `${twin.rejectedBy} ${twin.reason}`)
  })
})
