/**
 * Run-shared browser wire index (`/kovo-shared/wire-index.jsonl`) + `RuntimeBrowserExchange` request templates:
 * every captured WireTap frame becomes one append-only index line keyed by its codec-decoded `wireTemplateIdentity`
 * (Next-Action / GraphQL ops never collapse into a bare `POST /page`), every header survives with its scrubbed value
 * (tenant selectors like `x-team-id: 42` included) except credential-bearing names (`[redacted]`), and credential
 * headers / persona needles / key-named body secrets never reach disk.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import {
  openBrowserScratchVisit,
  WIRETAP_OPS_INDEXED_COUNTER,
  type WireIndexRecord,
} from '../src/server/boundary/browser/har-scratch-sink.ts'
import { createBrowserPort } from '../src/server/boundary/browser/port.ts'
import { bindScopedBrowserGrant } from '../src/server/boundary/browser/scoped-browser-grant.ts'
import type {
  BrowserVisitRequest,
  BrowserVisitResult,
} from '../src/server/boundary/browser/scoped-browser-types.ts'
import { wireFrameOperationOf } from '../src/server/boundary/browser/wire-frame-operation.ts'
import type { WireTapCapturedFrame } from '../src/server/boundary/browser/wire-tap.ts'
import {
  getPrincipalCustodyStore,
  mergeRunSecretsWithCustody,
} from '../src/server/boundary/custody/principal.ts'
import { personaSecrets } from '../src/server/boundary/custody/vault.ts'
import { wireTemplateIdentity as coverageWireTemplateIdentity } from '../src/server/core/coverage/obligation-priority.ts'
import { wireTemplateIdentity } from '../src/server/protocol/operation-key.ts'
import { redactExactValues } from '../src/server/redact.ts'
import { openPageBundleArchive } from '../src/server/verify/coding-prove/prove-shared-plane.ts'
import { CANONICAL_LOGIN } from '../src/server/broker-session-isolation.ts'
import { drivenLivePage, visitLivePage } from './helpers/captured-live-page.ts'
import { realGrant } from './helpers/real-grant.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'
import { QUIESCED_VISIT_OUTCOME } from './helpers/browser-visit-outcome.ts'

const APP = 'https://app.example'
const NEEDLE = 'kovo-persona-needle-51c0de'
const secrets = [{ value: NEEDLE, placeholder: '[redacted:persona]' }]
const scrub = (text: string) => redactExactValues(text, secrets)
const ACTION_A = '7f00aa11bb22cc33dd44ee55ff6677889900aabb'
const ACTION_B = '0011223344556677889900aabbccddeeff001122'
/** Raw values that must never be persisted (credential headers + key-named body secrets). */
const RAW_SECRETS = [
  NEEDLE,
  'csrf-raw-value-9q',
  'api-key-raw-value-3z',
  'hunter2-raw',
  'gql-token-raw-8w',
]

function frame(
  method: string,
  path: string,
  headers: Record<string, string>,
  body: string | null,
): WireTapCapturedFrame {
  const url = `${APP}${path}`
  const request = { origin: APP, method, url, headers: new Map(Object.entries(headers)), body }
  return {
    ...wireFrameOperationOf(request),
    method,
    url,
    origin: APP,
    resourceType: 'fetch',
    persona: 'owner',
    requestHeaders: new Map(Object.entries(headers)),
    requestBody: body,
    requestBodyTruncated: false,
    status: 200,
    mediaType: 'application/json',
    responseHeaders: new Map([['content-type', 'application/json']]),
    responseBody: '{}',
    responseBodyTruncated: false,
    frameworkRpc: method === 'POST',
    capturedAt: new Date().toISOString(),
  }
}

const nextAction = (id: string) =>
  frame(
    'POST',
    '/settings',
    {
      'next-action': id,
      'content-type': 'text/plain;charset=UTF-8',
      accept: 'text/x-component',
      cookie: `sid=${NEEDLE}`,
      authorization: `Bearer ${NEEDLE}`,
      'x-csrf-token': 'csrf-raw-value-9q',
      'x-api-key': 'api-key-raw-value-3z',
      'x-custom-trace': 'opaque',
      'x-team-id': '42',
      'x-forwarded-user': NEEDLE,
    },
    `["${NEEDLE}",{"password":"hunter2-raw"}]`,
  )
const graphql = frame(
  'POST',
  '/graphql',
  { 'content-type': 'application/json', 'apollo-require-preflight': 'true' },
  JSON.stringify({
    query: 'mutation DeleteUser($id: ID!) { deleteUser(id: $id) { id } }',
    operationName: 'DeleteUser',
    variables: { id: '42', apiToken: 'gql-token-raw-8w' },
  }),
)
const rest = frame('GET', '/api/items/123', { accept: 'application/json' }, null)

function readIndex(root: string): { raw: string; lines: WireIndexRecord[] } {
  const raw = readFileSync(join(root, 'shared', 'wire-index.jsonl'), 'utf8')
  const lines = raw
    .trimEnd()
    .split('\n')
    .map(l => JSON.parse(l) as WireIndexRecord)
  return { raw, lines }
}

describe('browser wire index: append-only shared JSONL of observed request templates', () => {
  test('Next-Action header + GraphQL operation body are indexed; credentials and raw secrets never persist', t => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-wire-index-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))
    const counters: string[] = []
    const target = {
      dir: join(root, 'browser'),
      containerDir: '/kovo-scratch/browser',
      shared: { dir: join(root, 'shared'), containerDir: '/kovo-shared' },
    }
    const visit = openBrowserScratchVisit(target, { scrub, onCounter: n => counters.push(n) })
    for (const f of [nextAction(ACTION_A), graphql, rest]) visit.onFrame(f)
    const summary = visit.close([])
    assert.equal(summary.wireIndex, '/kovo-shared/wire-index.jsonl')
    assert.equal(counters.filter(c => c === WIRETAP_OPS_INDEXED_COUNTER).length, 3)
    assert.equal(statSync(join(root, 'shared', 'wire-index.jsonl')).mode & 0o777, 0o644)

    const { raw, lines } = readIndex(root)
    for (const secret of RAW_SECRETS) assert.equal(raw.includes(secret), false, secret)
    assert.deepEqual(
      lines.map(l => [l.operationKey, l.transport, l.visit, l.line]),
      [
        [`POST /settings#next-action:${ACTION_A}`, 'next-action', summary.path, 1],
        ['POST /graphql#gql:mutation:deleteUser', 'graphql', summary.path, 2],
        ['GET /api/items/:id', 'rest', summary.path, 3],
      ],
    )
    const action = lines[0]!
    assert.deepEqual(action.requestHeaders, {
      'next-action': ACTION_A,
      'content-type': 'text/plain;charset=UTF-8',
      accept: 'text/x-component',
      cookie: '[redacted]',
      authorization: '[redacted]',
      'x-csrf-token': '[redacted]',
      'x-api-key': '[redacted]',
      'x-custom-trace': 'opaque',
      'x-team-id': '42',
      'x-forwarded-user': '[redacted:persona]',
    })
    assert.equal(action.requestBody?.preview, '["[redacted:persona]",{"password":"[redacted]"}]')
    const gql = lines[1]!
    assert.equal(gql.requestHeaders['apollo-require-preflight'], 'true')
    assert.equal(gql.requestBody?.mediaType, 'application/json')
    assert.match(gql.requestBody?.preview ?? '', /"operationName":"DeleteUser"/)
    assert.equal(gql.requestBody?.shape, '{"apiToken":string,"id":string}')
    assert.equal(lines[2]!.requestBody, undefined, 'bodiless requests carry no body template')

    // A second visit on the same scratch root appends (never truncates) the shared index.
    const again = openBrowserScratchVisit(target, { scrub })
    again.onFrame(rest)
    again.close([])
    assert.equal(readIndex(root).lines.length, 4)
  })
})

describe('browser exchanges carry the scrubbed request template', () => {
  test('two Server Actions on one URL keep distinct operation keys (FIFO) and the index path is returned', async t => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-wire-index-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))
    const frames = [nextAction(ACTION_A), nextAction(ACTION_B), graphql]
    const port = createBrowserPort({
      openBrowser: async () => ({
        browser: {
          openLivePage: drivenLivePage(async ({ capture }) => {
            assert.equal(capture.kind, 'scratch')
            if (capture.kind === 'scratch') for (const f of frames) capture.onCapturedFrame(f)
          }),
          visitPage: async (req: BrowserVisitRequest) => {
            for (const f of frames) req.onCapturedFrame?.(f)
            return {
              ...QUIESCED_VISIT_OUTCOME,
              status: 200,
              finalUrl: `${APP}/settings`,
              title: 't',
              domSnippet: 'd',
              xhrRequests: frames.map(f => ({
                method: f.method,
                url: f.url,
                origin: APP,
                resourceType: 'fetch',
                status: 200,
              })),
              consoleMessages: [],
              exchangeIds: [],
            } as unknown as BrowserVisitResult
          },
        },
        close: async () => undefined,
      }),
    })
    const { grant, run, assignmentId, personas, secrets } = realGrant(t, {
      environment: 'public',
      origins: [APP],
      personas: [{ handle: 'owner', authKind: 'bearer', secret: 'tokenOfOwner42' }],
    })
    // The app gave a session of the run a new cookie: a secret of the run that no account of it holds.
    const custody = getPrincipalCustodyStore(run.id)
    custody?.recordRotatedCloneCookies({
      ...{ assignmentId, personaHandle: 'owner', setCookieLines: [`sid=${NEEDLE}; Path=/`] },
    })
    mergeRunSecretsWithCustody(secrets, personaSecrets(personas), custody)
    const runtime = bindScopedBrowserGrant({ port, grant, allowedOrigins: [APP], maxConcurrent: 1 })
    const counters: string[] = []
    const scratch = {
      dir: join(root, 'browser'),
      containerDir: '/kovo-scratch/browser',
      shared: { dir: join(root, 'shared'), containerDir: '/kovo-shared' },
      bundles: openPageBundleArchive({
        shared: { dir: join(root, 'shared'), containerDir: '/kovo-shared' },
        scrub: t => t,
        onCounter: undefined,
      }),
      onCounter: (n: string) => void counters.push(n),
    }
    const result = await runtime.visitPage('owner', `${APP}/settings`, {
      signal: undefined,
      universe: CANONICAL_LOGIN,
      requestGuard: UNGUARDED_REQUESTS,
      scratch,
    })
    assert.equal(result.har?.wireIndex, '/kovo-shared/wire-index.jsonl')
    assert.deepEqual(
      result.exchanges.map(x => x.operationKey),
      [
        `POST /settings#next-action:${ACTION_A}`,
        `POST /settings#next-action:${ACTION_B}`,
        'POST /graphql#gql:mutation:deleteUser',
      ],
    )
    assert.equal(result.exchanges[1]!.requestHeaders?.['next-action'], ACTION_B)
    assert.equal(result.exchanges[1]!.requestHeaders?.cookie, '[redacted]')
    assert.equal(result.exchanges[1]!.requestHeaders?.['x-team-id'], '42')
    assert.equal(Object.isFrozen(result.exchanges[0]!.requestHeaders), true)
    const projected = JSON.stringify(result.exchanges)
    for (const secret of RAW_SECRETS) assert.equal(projected.includes(secret), false, secret)
    assert.equal(counters.filter(c => c === WIRETAP_OPS_INDEXED_COUNTER).length, 3)

    // An explore script's own live page appends the same scrubbed operations to the same shared index.
    const url = `${APP}/settings`
    await visitLivePage(runtime, 'owner', url, { kind: 'scratch', scratch })
    const { raw, lines } = readIndex(root)
    assert.equal(lines.length, 6)
    assert.deepEqual(
      lines.slice(3).map(l => l.operationKey),
      result.exchanges.map(x => x.operationKey),
    )
    assert.equal(lines[4]!.requestHeaders['next-action'], ACTION_B)
    assert.equal(lines[4]!.requestHeaders['cookie'], '[redacted]')
    assert.equal(lines[4]!.requestHeaders['x-team-id'], '42')
    for (const secret of RAW_SECRETS) assert.equal(raw.includes(secret), false, secret)
    assert.equal(counters.filter(c => c === WIRETAP_OPS_INDEXED_COUNTER).length, 6)
  })
})

describe('wireTemplateIdentity: one canonical protocol-layer owner', () => {
  test('the coverage re-export is the protocol helper; REST stays suffix-free, protocol ops split', () => {
    assert.equal(coverageWireTemplateIdentity, wireTemplateIdentity)
    assert.equal(
      wireTemplateIdentity({ method: 'get', pathTemplate: '/api/items' }),
      'GET /api/items',
    )
    assert.equal(
      wireTemplateIdentity({ method: 'post', pathTemplate: '/page', opId: 'next-action:abc' }),
      'POST /page#next-action:abc',
    )
    assert.equal(
      wireTemplateIdentity({ method: 'POST', pathTemplate: '/graphql#gql:query:viewer' }),
      'POST /graphql#gql:query:viewer',
    )
    assert.equal(
      wireTemplateIdentity({ method: 'GET', pathTemplate: '/page', opId: 'GET /page' }),
      'GET /page',
    )
    assert.throws(() => wireTemplateIdentity({ method: '', pathTemplate: '/x' }), TypeError)
  })
})
