/**
 * QA systemic-81c76ac2f4 / infra-d5cbb28b7f: every non-kernel egress safety gate takes its "read-only GraphQL" verdict
 * from the ONE protocol codec over the whole request. A read-only body beside a conflicting URL `?query=` /
 * `?extensions=` / `?operationName=` carrier is a write at all five gates; the carrier-free twin stays a read. The
 * second half proves the static invariant rejects each body-only reader shape on its own.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import { createRepoContext, runInvariants } from '../scripts/check-repo-invariants.mts'
import { invariant } from '../scripts/static-invariants/no-body-only-protocol-readers.mts'
import { evaluateLeaseCarrierEligibility } from '../src/server/approval-lease-carriers.ts'
import { classifyBrowserHttpRequest } from '../src/server/boundary/browser/scoped-browser-request-policy.ts'
import { isGraphqlReadOnlyQuery } from '../src/server/boundary/transport/approval-judge-request-shape.ts'
import { classifyRequestMutation } from '../src/server/boundary/transport/request-admission-mutation.ts'
import { evaluateScopeRequest, type ScopePolicy } from '../src/server/core/scope/policy.ts'

const ORIGIN = 'https://app-a.example'
const JSON_TYPE = { 'content-type': 'application/json' }
const RAW_TYPE = { 'content-type': 'application/graphql' }
const READ_BODY = JSON.stringify({ query: '{viewer{id}}' })
// Named: the method-override scan refuses an unparseable `{`-leading body before any GraphQL reading.
const RAW_BODY = 'query V {viewer{id}}'
const confirmedGraphqlEndpoints = ['/graphql', '/api/gql']
const POLICY: ScopePolicy = {
  mode: 'prod_readonly',
  targetOrigins: [ORIGIN],
  confirmedGraphqlEndpoints,
}

interface Sent {
  readonly path: string
  readonly headers: Record<string, string>
  readonly body: string
}

/** Each gate's own answer to "does this POST pass as a read-only GraphQL query?". */
const GATES: Readonly<Record<string, (r: Sent) => boolean>> = {
  'prod_readonly scope policy': r => {
    const d = evaluateScopeRequest(POLICY, {
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: r.path,
      headers: r.headers,
      body: r.body,
    })
    assert.equal(d.reason === 'Verified read-only GraphQL query.', d.allowed)
    if (!d.allowed) assert.equal(d.code, 'readonly_environment')
    return d.allowed
  },
  'request admission': r => {
    const { kind } = classifyRequestMutation({
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: r.path,
      headers: r.headers,
      body: r.body,
      confirmedGraphqlEndpoints,
    })
    return kind === 'graphql_readonly_query'
  },
  'approval lease carriers': r => {
    const e = evaluateLeaseCarrierEligibility({
      scope: 'any',
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: r.path,
      headers: r.headers,
      body: r.body,
      confirmedGraphqlEndpoints,
    })
    if (!e.eligible) assert.equal(e.code, 'graphql_mutation')
    return e.eligible
  },
  'approval judge request shape': r =>
    isGraphqlReadOnlyQuery(r.path, r.body, r.headers, {
      confirmedEndpoints: confirmedGraphqlEndpoints,
      origin: ORIGIN,
      method: 'POST',
    }),
  'v6 browser scope policy': r => {
    const v = classifyBrowserHttpRequest({
      method: 'POST',
      url: `${ORIGIN}${r.path}`,
      headers: r.headers,
      body: r.body,
      tier: 1,
      canRead: o => o === ORIGIN,
      allowLocalLab: false,
      scopePolicy: POLICY,
    })
    return v.allowed
  },
}

const MUTATION = encodeURIComponent('mutation{deleteAll{id}}')
const PERSISTED = encodeURIComponent(
  JSON.stringify({ persistedQuery: { version: 1, sha256Hash: 'a'.repeat(64) } }),
)

const WRITES: Readonly<Record<string, Sent>> = {
  'URL ?query= mutation': {
    path: `/graphql?query=${MUTATION}`,
    headers: JSON_TYPE,
    body: READ_BODY,
  },
  'URL ?query= mutation on another confirmed mount': {
    path: `/api/gql?query=${MUTATION}`,
    headers: JSON_TYPE,
    body: READ_BODY,
  },
  'URL ?extensions= persisted query': {
    path: `/graphql?extensions=${PERSISTED}`,
    headers: JSON_TYPE,
    body: READ_BODY,
  },
  'URL ?operationName= the body does not select': {
    path: '/graphql?operationName=DeleteAll',
    headers: JSON_TYPE,
    body: READ_BODY,
  },
  'raw document beside a URL ?query= mutation': {
    path: `/graphql?query=${MUTATION}`,
    headers: RAW_TYPE,
    body: RAW_BODY,
  },
  'raw document beside a URL ?extensions= persisted query': {
    path: `/graphql?extensions=${PERSISTED}`,
    headers: RAW_TYPE,
    body: RAW_BODY,
  },
}
const READS: Readonly<Record<string, Sent>> = {
  'JSON envelope': { path: '/graphql', headers: JSON_TYPE, body: READ_BODY },
  'JSON envelope with an unrelated URL param': {
    path: '/graphql?trace=1',
    headers: JSON_TYPE,
    body: READ_BODY,
  },
  'raw document': { path: '/graphql', headers: RAW_TYPE, body: RAW_BODY },
}

describe('one full-request GraphQL read verdict at every egress gate', () => {
  for (const [gate, isRead] of Object.entries(GATES)) {
    for (const [name, sent] of Object.entries(WRITES))
      test(`${gate}: ${name} is never a read`, () => assert.equal(isRead(sent), false))
    for (const [name, sent] of Object.entries(READS))
      test(`${gate}: clean twin ${name} stays a read`, () => assert.equal(isRead(sent), true))
  }

  test('v6 browser scope policy reads the request headers, not only its body', () => {
    const isRead = GATES['v6 browser scope policy']!
    const sent = READS['JSON envelope']!
    for (const headers of [
      { ...JSON_TYPE, 'x-http-method-override': 'DELETE' },
      { 'content-type': 'text/plain' },
    ])
      assert.equal(isRead({ ...sent, headers }), false, JSON.stringify(headers))
  })
})

describe('no-body-only-protocol-readers rejects each body-only shape', () => {
  /** Violations of one extra source file in an otherwise clean fixture tree. */
  function violations(rel: string, text: string): readonly string[] {
    const root = mkdtempSync(join(tmpdir(), 'kovo-body-only-'))
    try {
      for (const [file, source] of Object.entries({ ...invariant.fixtures.clean, [rel]: text })) {
        mkdirSync(dirname(join(root, file)), { recursive: true })
        writeFileSync(join(root, file), source)
      }
      return runInvariants([invariant], createRepoContext(root)).rules[0]!.violations
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  }
  const FILE = 'src/server/verify/reader.ts'
  const IMPORT = "import { decodeProtocolRequest as d } from '../protocol/operation-ir.ts'\n"

  const REJECTED: ReadonlyArray<readonly [string, string, string]> = [
    ['?? fallback', 'url-plane-fallback', "decodeProtocolRequest({ path: s.p ?? '/', body })"],
    ['|| fallback', 'url-plane-fallback', "decodeProtocolRequest({ path: s.p || '/', body })"],
    ['?: fallback', 'url-plane-fallback', "decodeProtocolRequest({ path: s.p ? s.p : '/', body })"],
    ['bare pathname', 'query-dropped', 'decodeProtocolRequest({ path: s.url.pathname, body })'],
    [
      'pathname template',
      'query-dropped',
      'decodeProtocolRequest({ path: `${s.url.pathname}`, body })',
    ],
    ['whitespace before (', 'constant-url-plane', "decodeProtocolRequest ({ path: '/', body })"],
    ['aliased import', 'constant-url-plane', "d({ path: '/', body })"],
    [
      'no path beside a visible spread',
      'constant-url-plane',
      'd({ ...(s ? { headers: s } : {}), body })',
    ],
    [
      'hand-parsed body',
      'body-query-parse',
      'parseGraphqlExecutableDocument(JSON.parse(body).query, null)',
    ],
  ]
  for (const [name, shape, call] of REJECTED)
    test(`rejects ${name}`, () => {
      const found = violations(FILE, `${IMPORT}export const f = (s, body) => ${call}\n`)
      assert.equal(found.length, 1, found.join('\n'))
      assert.ok(found[0]!.startsWith(`${FILE}:2 ${shape}:`), found[0])
    })

  test('follows request objects and paths held in variables', () => {
    const src = `${IMPORT}export function f(s, body) {
  const path = s.p ?? '/'
  const req = { path, body }
  const { query } = JSON.parse(body)
  return [d(req), parseGraphqlExecutableDocument(query, null)]
}\n`
    const found = violations(FILE, src)
    assert.equal(found.length, 2, found.join('\n'))
    assert.match(found[0]!, /reader\.ts:6 url-plane-fallback/)
    assert.match(found[1]!, /reader\.ts:6 body-query-parse/)
  })

  test('accepts a whole URL plane held in variables', () => {
    const src = `${IMPORT}export function f(url, body) {
  const { pathname, search } = url
  const req = { path: pathname + search, body }
  return d(req)
}\n`
    assert.deepEqual(violations(FILE, src), [])
  })

  test('the JSON-RPC keep covers one call site, never the rest of its file', () => {
    const rel = 'src/server/boundary/transport/request-admission-mutation.ts'
    const kept = invariant.fixtures.clean[rel]!
    assert.deepEqual(violations(rel, kept), [])
    const second = violations(
      rel,
      `${kept}export const other = body => decodeProtocolRequest({ path: '/', body })\n`,
    )
    assert.equal(second.length, 1, second.join('\n'))
    assert.match(second[0]!, /:2 constant-url-plane/)
    assert.match(violations(rel, 'export {}\n').join(), /vanished; delete its KEPT entry/)
  })
})
