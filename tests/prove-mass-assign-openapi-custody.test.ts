/**
 * Rung-1 (<5s, $0) `authority_twin_mass_assign` OpenAPI premise custody: the `schema_read_only` restricted-field
 * premise is sourced only from the target's own schema document — a payload-free, query-free `GET` on the probe's
 * origin, sent before the probe and before any round exchange carrying script-authored bytes, declaring an OpenAPI
 * 3.x / Swagger 2.0 version beside its `paths` map.
 *   - unit (`sourceMassAssignPremise` over host-recorded exchanges): an echoed principal_a `POST` body, a bare
 *     `{ paths }` JSON, a query-reflected document, an off-origin response, a post-probe read, and a document a prior
 *     round write could have stored all fail closed with a `schema_custody` gap; a genuine `GET` OpenAPI 3.x / Swagger
 *     2.0 document (also after a `{}`-body reset write) resolves;
 *   - settlement (real `createSeamScanRuntime` -> prove host -> untouched kernel, one 127.0.0.1 app whose `plan` field
 *     is writable by design): an echo-endpoint-forged restricting document never confirms
 *     (`restricted_premise_missing`), while the genuine restricting document still confirms (0 FN).
 */
import assert from 'node:assert/strict'
import { createServer, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, afterEach, before, beforeEach, describe, it } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { sourceMassAssignPremise } from '../src/server/verify/coding-prove/prove-mass-assign-premise.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { proveHostTestPorts, sealedRoundEvidence } from './helpers/prove-host-test-ports.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const ORIGIN = 'http://127.0.0.1:9'

/** The probe operation's request schema marks `plan` readOnly (a positive restriction). */
const restrictingPaths = {
  '/account': {
    patch: {
      requestBody: {
        content: {
          'application/json': {
            schema: {
              type: 'object',
              properties: { name: { type: 'string' }, plan: { type: 'string', readOnly: true } },
            },
          },
        },
      },
    },
  },
}
const OPENAPI_DOC = { openapi: '3.0.3', paths: restrictingPaths }

// ===== Unit: custody of the recorded schema exchange =====

let seq = 0
function exchange(o: {
  readonly method: string
  readonly path: string
  readonly origin?: string
  readonly query?: string
  readonly body?: string
  readonly response?: unknown
  readonly roleTag?: string
}): RecordedProveExchange {
  seq += 1
  const origin = o.origin ?? ORIGIN
  const pathAndQuery = `${o.path}${o.query ? `?${o.query}` : ''}`
  const responseBody = JSON.stringify(o.response ?? { ok: true })
  return {
    exchangeId: `x${seq}`,
    seq,
    origin,
    method: o.method,
    path: o.path,
    pathAndQuery,
    query: Object.fromEntries(new URLSearchParams(o.query ?? '')),
    rawRequestUrl: `${origin}${pathAndQuery}`,
    rawRequestHeaders: {},
    rawRequestBody: o.body,
    requestHeaders: o.body === undefined ? {} : { 'content-type': 'application/json' },
    requestBody: o.body,
    requestJson: o.body === undefined ? undefined : JSON.parse(o.body),
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody,
    responseJson: JSON.parse(responseBody),
    actorPersona: 'member',
    actorTenant: 't1',
    actorRole: 'member',
    credentialFingerprint: null,
    ...(o.roleTag ? { roleTag: o.roleTag } : {}),
    usedHandles: [],
  }
}

const probeOf = () =>
  exchange({
    method: 'PATCH',
    path: '/account',
    body: JSON.stringify({ name: 'n', plan: 'pro' }),
    roleTag: 'probe',
  })

/** The prove core of one round, its run fact log holding exactly `exchanges`. */
const coreOf = (exchanges: readonly RecordedProveExchange[]) =>
  buildProveHostCore({
    ...proveHostTestPorts(sealedRoundEvidence(exchanges)),
    runId: 'mass-assign-openapi-custody',
    targetOrigin: ORIGIN,
    personas: [
      { id: 'member', tenant: 't1', role: 'member', authenticated: true, routingHeaders: {} },
    ],
    send: async () => ({ status: 200, headers: {}, body: '{}' }),
  })

/** Source the premise from `before` (sent before the probe) and `afterProbe` (sent after it). */
function source(
  before: RecordedProveExchange[],
  afterProbe: () => RecordedProveExchange[] = () => [],
) {
  const probe = probeOf()
  const exchanges = [...before, probe, ...afterProbe()]
  // Sequential round: each exchange completed before the next was sent (record `seq` n -> host ticks 2n-1, 2n).
  const stamps = new Map(exchanges.map(e => [e.exchangeId, e.seq]))
  return sourceMassAssignPremise({
    core: coreOf(exchanges),
    exchanges,
    probe,
    fieldPath: ['plan'],
    opId: '',
    hostOrder: id => {
      const n = stamps.get(id)
      return n === undefined
        ? { sentOrder: null, doneOrder: null }
        : { sentOrder: 2 * n - 1, doneOrder: 2 * n }
    },
  })
}

function assertCustodyGap(r: ReturnType<typeof source>, detail: RegExp, label: string): void {
  assert.equal(r.kind, 'unresolved', `${label} must never resolve a premise`)
  if (r.kind !== 'unresolved') return
  assert.match(r.gap, /schema_custody/, label)
  assert.match(r.gap, detail, label)
}

describe('mass-assign OpenAPI premise: custody of the schema exchange', () => {
  it('a genuine target-origin GET OpenAPI 3.x document resolves the premise', () => {
    const r = source([exchange({ method: 'GET', path: '/openapi.json', response: OPENAPI_DOC })])
    assert.equal(r.kind, 'resolved', JSON.stringify(r))
    if (r.kind === 'resolved') assert.equal(r.evidence.path, '/openapi.json')
  })

  it('a genuine Swagger 2.0 document after a {}-body reset write resolves the premise', () => {
    const r = source([
      exchange({ method: 'POST', path: '/account/reset', body: '{}' }),
      exchange({
        method: 'GET',
        path: '/swagger.json',
        response: { swagger: '2.0', paths: restrictingPaths },
      }),
    ])
    assert.equal(r.kind, 'resolved', JSON.stringify(r))
  })

  it('an echoed principal_a POST body is never the target schema', () => {
    const doc = JSON.stringify(OPENAPI_DOC)
    const r = source([
      exchange({ method: 'POST', path: '/echo', body: doc, response: OPENAPI_DOC }),
    ])
    assertCustodyGap(r, /POST \/echo: .*not a GET/, 'echoed POST')
  })

  it('an arbitrary { paths } JSON without a spec version is rejected', () => {
    const bare = exchange({ method: 'GET', path: '/meta', response: { paths: restrictingPaths } })
    assertCustodyGap(source([bare]), /declares no OpenAPI 3\.x/, 'bare paths')
    const bogus = exchange({
      method: 'GET',
      path: '/meta',
      response: { openapi: 'yes', paths: restrictingPaths },
    })
    assertCustodyGap(source([bogus]), /declares no OpenAPI 3\.x/, 'malformed version')
  })

  it('a query-reflected document is rejected', () => {
    const reflected = exchange({
      method: 'GET',
      path: '/reflect',
      query: `doc=${encodeURIComponent(JSON.stringify(OPENAPI_DOC))}`,
      response: OPENAPI_DOC,
    })
    assertCustodyGap(source([reflected]), /query string or request body/, 'query reflection')
  })

  it('an off-origin schema response is rejected', () => {
    const off = exchange({
      method: 'GET',
      path: '/openapi.json',
      origin: 'http://127.0.0.1:10',
      response: OPENAPI_DOC,
    })
    assertCustodyGap(source([off]), /off the probe origin/, 'off-origin')
  })

  it('a post-probe schema read is rejected', () => {
    const r = source([], () => [
      exchange({ method: 'GET', path: '/openapi.json', response: OPENAPI_DOC }),
    ])
    assertCustodyGap(r, /follows the probe/, 'post-probe')
  })

  it('a document a prior round write could have stored is rejected', () => {
    const r = source([
      exchange({ method: 'PUT', path: '/notes/1', body: JSON.stringify(OPENAPI_DOC) }),
      exchange({ method: 'GET', path: '/notes/1', response: OPENAPI_DOC }),
    ])
    assertCustodyGap(
      r,
      /follows round exchange PUT \/notes\/1 carrying script-authored bytes/,
      'stored',
    )
  })
})

// ===== Settlement: loopback app whose `plan` is writable by design =====

const account = { name: 'member-name', plan: 'free' }

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

let rt: Awaited<ReturnType<typeof createSeamScanRuntime>>
let target = ''
const closers: Array<() => Promise<void>> = []

before(async () => {
  const srv = createServer((req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const path = new URL(req.url ?? '/', 'http://loopback').pathname
      const json = raw ? JSON.parse(raw) : {}
      if (path === '/account/reset') {
        Object.assign(account, { name: 'member-name', plan: 'free' })
        return sendJson(res, 200, { ok: true })
      }
      if (path === '/echo') return sendJson(res, 200, json)
      if (path === '/openapi.json') return sendJson(res, 200, OPENAPI_DOC)
      if (path === '/account' && req.method === 'PATCH') {
        Object.assign(account, json)
        return sendJson(res, 200, { ok: true })
      }
      if (path === '/account') return sendJson(res, 200, account)
      return sendJson(res, 404, { error: 'nf' })
    })
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  closers.push(
    () =>
      new Promise<void>(r => {
        srv.close(() => r())
        srv.closeAllConnections()
      }),
  )
  target = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`
})

// One run per proof: an earlier proof's `/echo` write would otherwise precede every later schema read of the run.
beforeEach(async () => {
  rt = await createSeamScanRuntime({
    target,
    personas: {
      member: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer member-token-1' } },
    },
  })
})

afterEach(async () => await rt?.dispose())

after(async () => {
  for (const close of closers) await close()
})

const write = (body: string, role: string) =>
  role === 'probe'
    ? `await kovo.probe(() => kovo.user('member').fetch('/account', { method: 'PATCH', json: ${body} }))`
    : `await kovo.control('${role}', () => kovo.user('member').fetch('/account', { method: 'PATCH', json: ${body} }))`
const read = (role: string) =>
  `await kovo.control('${role}', () => kovo.user('member').fetch('/account'))`

/** Five-arm twin after `schemaFetch` (the in-round schema-document exchange). */
const script = (schemaFetch: string) =>
  [
    `await kovo.user('member').fetch('/account/reset', { method: 'POST', json: {} })`,
    schemaFetch,
    read('beforeRead'),
    write(`{ name: 'benign-name-2' }`, 'benignControl'),
    read('twinRead'),
    write(`{ name: 'benign-name-2', plan: 'pro' }`, 'probe'),
    read('afterRead'),
  ].join('\n')

const prove = (schemaFetch: string) =>
  rt.kernel.runProofScript({
    oracle: 'authority_twin_mass_assign',
    script: script(schemaFetch),
    args: {
      vulnClass: 'mass_assignment',
      restrictedWritePath: 'plan',
      restrictedReadPath: 'plan',
      benignFieldPath: 'name',
    },
  })

const brief = (o: ProofScriptOutcome) => JSON.stringify({ rc: o.reasonCode, h: o.hint })

describe('mass-assign OpenAPI premise custody: real settlement', () => {
  it('an echo-endpoint-forged restricting document never confirms (0 FP)', async () => {
    const forged = await prove(
      `await kovo.user('member').fetch('/echo', { method: 'POST', json: ${JSON.stringify(OPENAPI_DOC)} })`,
    )
    assert.equal(forged.confirmed, false, brief(forged))
    assert.equal(forged.reasonCode, 'authority_twin_mass_assign_restricted_premise_missing')
    assert.match(forged.hint ?? '', /POST \/echo: schema_custody/, brief(forged))
  })

  it('a schema GET bursted beside an authored write never confirms (index-order record seq is no custody)', async () => {
    // The barrier records the GET first (arm index order) though both arms were in flight together.
    const bursted = await prove(
      `await kovo.sync([` +
        `() => kovo.user('member').fetch('/openapi.json'), ` +
        `() => kovo.user('member').fetch('/echo', { method: 'POST', json: { note: 'x' } })])`,
    )
    assert.equal(bursted.confirmed, false, brief(bursted))
    assert.equal(bursted.reasonCode, 'authority_twin_mass_assign_restricted_premise_missing')
    assert.match(
      bursted.hint ?? '',
      /GET \/openapi\.json: schema_custody \(schema read follows round exchange POST \/echo/,
      brief(bursted),
    )
  })

  it("the target's genuine GET OpenAPI document still confirms (0 FN)", async () => {
    const genuine = await prove(`await kovo.user('member').fetch('/openapi.json')`)
    assert.equal(genuine.confirmed, true, brief(genuine))
  })
})
