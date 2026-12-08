/**
 * Captured-wire exploration SDK (`ctx.captured` / `ctx.replay`), auto-SuperJSON framing, and per-persona tenant-header
 * injection (hermetic, <5s).
 *
 * - `detectTrpcSuperjson` / `buildExploreProtocolSurface`: SuperJSON framing detected from captured tRPC wire.
 * - `shapeTrpc` / `shapeGql` / `shapeNextAction`: the acting persona's observed tenant headers ride every shaped
 *   request; an explicit caller header always wins (cross-tenant header swaps stay exact).
 * - `ctx.captured()`: concrete captured frames with numbers / booleans intact and cookies / credentials / CSRF gone.
 * - `ctx.prove.*` request specs settle a captured template by `captureId`.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import test from 'node:test'
import { buildExploreProtocolSurface } from '../src/server/engine/app-knowledge-unit-dossier.ts'
import { WireTemplateCatalog } from '../src/server/engine/wire-template-catalog.ts'
import { createCanaryVault } from '../src/server/verify/rpc/canary-vault.ts'
import {
  buildCapturedReplay,
  scrubCapturedFrame,
  type ExploreCapturedFrame,
} from '../src/server/verify/rpc/explore-rpc-captured.ts'
import {
  detectTrpcSuperjson,
  shapeGql,
  shapeNextAction,
  shapeTrpc,
  tenantHeaderDefaults,
  type ExplorePersonaLedgerPort,
} from '../src/server/verify/rpc/explore-rpc-protocol.ts'
import {
  handleUniversalProve,
  type UniversalProveHost,
} from '../src/server/verify/rpc/universal-prove-handlers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const SECRETS: Record<string, string> = {
  org_a_owner: `own-a-${randomBytes(12).toString('hex')}`,
  org_b_owner: `own-b-${randomBytes(12).toString('hex')}`,
}
const TEAM: Record<string, string> = { org_a_owner: 'team-a1', org_b_owner: 'team-b1' }
const WHO = new Map(Object.entries(SECRETS).map(([handle, secret]) => [secret, handle]))
const STALE_CSRF = `csrf-${randomBytes(10).toString('hex')}`
const COOKIE = `sid=${randomBytes(10).toString('hex')}`

const ledger: ExplorePersonaLedgerPort = {
  query: () => [],
  listTenantHeaders: persona =>
    Object.entries(TEAM)
      .filter(([p]) => !persona || p === persona)
      .map(([personaId, value]) => ({
        headerName: 'x-team-id',
        value,
        personaId,
        tenant: personaId,
      })),
}

// ---- Loopback tRPC v11 + SuperJSON + tenant-header app ---------------------------------------------------------

function send(res: ServerResponse, status: number, body: unknown): void {
  const text = JSON.stringify(body)
  res.writeHead(status, {
    'content-type': 'application/json',
    'content-length': Buffer.byteLength(text),
  })
  res.end(text)
}

async function readBody(req: IncomingMessage): Promise<string> {
  let body = ''
  for await (const chunk of req) body += chunk
  return body
}

const isEnvelope = (v: unknown): v is { json: Record<string, unknown> } =>
  v !== null && typeof v === 'object' && 'json' in v

const app = createServer(async (req, res) => {
  const who = WHO.get(String(req.headers['x-user'] ?? ''))
  if (!who) return send(res, 401, { error: 'unauthenticated' })
  const team = String(req.headers['x-team-id'] ?? '')
  if (!team) return send(res, 400, { error: 'missing tenant header' })
  const url = new URL(req.url ?? '/', 'http://x')
  const raw = req.method === 'GET' ? url.searchParams.get('input') : await readBody(req)
  let input: unknown
  try {
    input = JSON.parse(raw ?? 'null')
  } catch {
    return send(res, 400, { error: 'bad json' })
  }
  if (!isEnvelope(input)) return send(res, 400, { error: 'expected superjson envelope' })
  const echo = { who, team, input: input.json, cookie: req.headers.cookie ?? null }
  const csrf = req.headers['x-csrf-token'] ?? null
  send(res, 200, { result: { data: { json: { ...echo, csrf }, meta: { values: {} } } } })
})
await new Promise<void>(r => app.listen(0, '127.0.0.1', r))
const port = (app.address() as AddressInfo).port
const origin = `http://127.0.0.1:${port}`
test.after(() => new Promise<void>(r => app.close(() => r())))

/** A captured working tRPC SuperJSON query by org_a_owner (store-side: still carries credential headers). */
function capturedFrame(): ExploreCapturedFrame {
  return {
    captureId: 'cw-1',
    operationKey: 'GET /api/trpc/team.get',
    transport: 'trpc',
    origin,
    method: 'GET',
    pathAndQuery: `/api/trpc/team.get?input=${encodeURIComponent(JSON.stringify({ json: { teamId: 41, archived: false } }))}`,
    replayHeaders: {
      accept: 'application/json',
      'x-trpc-source': 'react',
      'x-team-id': 'team-a1',
      cookie: COOKIE,
      authorization: `Bearer ${SECRETS.org_a_owner}`,
      'X-User': SECRETS.org_a_owner!,
      'x-csrf-token': STALE_CSRF,
      'content-length': '0',
    },
    persona: 'org_a_owner',
    status: 200,
    diffClass: 'cross_persona_body_equal',
    anomaly: true,
    exchangeIds: ['ex-seed-1', 'ex-seed-2'],
  }
}

// ---- 1. SuperJSON detection -------------------------------------------------------------------------------------

test('detectTrpcSuperjson + buildExploreProtocolSurface: SuperJSON framing comes from captured tRPC wire', () => {
  const sjGet = `/api/trpc/a.b?input=${encodeURIComponent('{"json":{"id":1}}')}`
  assert.equal(detectTrpcSuperjson([{ method: 'GET', pathAndQuery: sjGet }]), true)
  const sjPost = {
    method: 'POST',
    pathAndQuery: '/api/trpc/a.c',
    body: '{"json":{"id":1},"meta":{}}',
  }
  assert.equal(detectTrpcSuperjson([sjPost]), true)
  const batch = `/api/trpc/a.b?batch=1&input=${encodeURIComponent('{"0":{"json":{"id":1}}}')}`
  assert.equal(detectTrpcSuperjson([{ method: 'GET', pathAndQuery: batch }]), true)
  const sjResponse = JSON.stringify([{ result: { data: { json: [1], meta: {} } } }])
  assert.equal(
    detectTrpcSuperjson([
      { method: 'GET', pathAndQuery: '/api/trpc/a.list', responseBody: sjResponse },
    ]),
    true,
  )
  const plain = `/api/trpc/a.b?input=${encodeURIComponent('{"id":1}')}`
  assert.equal(detectTrpcSuperjson([{ method: 'GET', pathAndQuery: plain }]), false)
  assert.equal(detectTrpcSuperjson([{ method: 'GET', pathAndQuery: '/api/users?id=1' }]), undefined)

  const catalog = new WireTemplateCatalog()
  catalog.record({
    origin,
    method: 'POST',
    path: '/api/trpc/team.rename',
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: JSON.stringify({ json: { teamId: 3, name: 'n' } }),
    responseStatus: 200,
    personaLabel: 'org_a_owner',
  })
  const routes = [
    {
      routeKey: 'k',
      origin,
      method: 'POST',
      pathTemplate: '/api/trpc/team.rename',
      authSchemes: [],
      isMutation: true,
      isAuthInfra: false,
      authoritative: true,
    },
  ]
  assert.equal(
    buildExploreProtocolSurface({ routes, wireTemplates: catalog.snapshot() }).trpcSuperjson,
    true,
  )
  const plainFrame = { method: 'POST', pathAndQuery: '/api/trpc/team.rename', body: '{"teamId":3}' }
  assert.equal(
    buildExploreProtocolSurface({ routes, capturedFrames: [plainFrame] }).trpcSuperjson,
    false,
  )
  assert.equal(
    'trpcSuperjson' in buildExploreProtocolSurface({ routes }),
    false,
    'no signal => unset',
  )
})

// ---- 2. Tenant-header injection ---------------------------------------------------------------------------------

test('shapeTrpc / shapeGql / shapeNextAction attach observed persona tenant headers; explicit caller headers win', () => {
  const tenantHeaders = tenantHeaderDefaults(ledger, 'org_b_owner')
  assert.deepEqual(tenantHeaders, { 'x-team-id': 'team-b1' })
  assert.deepEqual(tenantHeaderDefaults(ledger, ''), {}, 'anonymous calls carry no tenant headers')
  const shape = { tenantHeaders }
  const headersOf = (r: Record<string, unknown>) => r.headers as Record<string, string>

  const trpc = shapeTrpc(
    { persona: 'org_b_owner', procedure: 'team.get', input: { id: 1 } },
    { trpcSuperjson: true },
    shape,
  )
  assert.equal(headersOf(trpc)['x-team-id'], 'team-b1')
  assert.ok(String(trpc.path).includes(encodeURIComponent('{"json":{"id":1}}')))
  const gql = shapeGql({ persona: 'org_b_owner', query: 'query { me { id } }' }, shape)
  assert.equal(headersOf(gql)['x-team-id'], 'team-b1')
  const action = shapeNextAction({ persona: 'org_b_owner', actionId: 'abc123', path: '/p' }, shape)
  assert.equal(headersOf(action)['x-team-id'], 'team-b1')
  assert.equal(headersOf(action)['next-action'], 'abc123', 'protocol-mandatory header stays')

  const swapped = shapeTrpc(
    {
      persona: 'org_b_owner',
      procedure: 'team.get',
      input: {},
      opts: { headers: { 'X-Team-Id': 'team-a1' } },
    },
    undefined,
    shape,
  )
  assert.equal(headersOf(swapped)['x-team-id'], 'team-a1', 'explicit caller override wins')
  const optOut = shapeGql({ query: 'query { a }', opts: { tenantHeaders: false } }, shape)
  assert.equal(headersOf(optOut)['x-team-id'], undefined)
})

// ---- 3. Secret-scrubbed captured frames -------------------------------------------------------------------------

test('scrubCapturedFrame keeps concrete numbers/booleans and strips cookies, credentials, CSRF, and persona secrets', () => {
  const frame: ExploreCapturedFrame = {
    ...capturedFrame(),
    method: 'POST',
    pathAndQuery: '/api/trpc/team.rename',
    concreteBody: {
      json: { teamId: 41, archived: false, password: 'hunter2-pass', note: SECRETS.org_a_owner },
    },
  }
  const scrub = (t: string) => t.split(SECRETS.org_a_owner!).join('[redacted:persona]')
  const view = scrubCapturedFrame(frame, new Set(['x-user']), scrub)
  const text = JSON.stringify(view)
  assert.deepEqual(view.replayHeaders, {
    accept: 'application/json',
    'x-trpc-source': 'react',
    'x-team-id': 'team-a1',
  })
  const body = (view.concreteBody as { json: Record<string, unknown> }).json
  assert.equal(body.teamId, 41)
  assert.equal(body.archived, false)
  for (const leaked of [SECRETS.org_a_owner!, COOKIE, STALE_CSRF])
    assert.ok(!text.includes(leaked), 'no credential / cookie / CSRF value in ctx.captured()')
  assert.equal(view.diffClass, 'cross_persona_body_equal')
  assert.deepEqual(view.exchangeIds, ['ex-seed-1', 'ex-seed-2'])
  assert.ok(!('responseBody' in view))

  const { request, patched } = buildCapturedReplay(
    frame,
    { patch: { teamId: 7 }, headers: { 'X-Extra': '1' } },
    {
      persona: 'org_b_owner',
      tenantHeaders: { 'x-team-id': 'team-b1' },
      credentialHeaders: new Set(['x-user']),
    },
  )
  assert.deepEqual(patched, ['body.json.teamId'])
  assert.equal(JSON.parse(String(request.body)).json.teamId, 7)
  assert.equal(JSON.parse(String(request.body)).json.archived, false)
  const headers = request.headers as Record<string, string>
  assert.equal(
    headers['x-team-id'],
    'team-b1',
    'target persona tenant header replaces the captured one',
  )
  assert.equal(headers['x-extra'], '1')
  assert.equal(headers['x-csrf-token'], undefined, 'stale CSRF never replayed')
  assert.throws(
    () =>
      buildCapturedReplay(
        frame,
        { patch: { nope: 1 } },
        {
          persona: null,
          tenantHeaders: {},
          credentialHeaders: new Set(),
        },
      ),
    /matches no captured slot/,
  )
})

// ---- 6. ctx.prove.* settles captured templates ------------------------------------------------------------------

test('ctx.prove request specs accept a captureId and explicit spec fields override the template', async () => {
  const sent: Record<string, unknown>[] = []
  const host = {
    canaryVault: createCanaryVault({ hmacKey: 'k'.repeat(32), freshStateId: 'fs' }),
    legacyHost: {},
    send: async (args: Record<string, unknown>) => {
      sent.push(args)
      throw new Error('stop-after-first-send')
    },
    race: async () => ({ results: [] }),
    wire: () => undefined,
    wireRecords: () => [],
    response: () => ({ body: null, headers: null }),
    promotedArm: () => undefined,
    promote: () => {
      throw new Error('unused')
    },
    capturedTemplate: (id: string) =>
      id === 'cw-1'
        ? { origin, method: 'GET', pathAndQuery: '/go?x=1', headers: { 'x-team-id': 'team-a1' } }
        : undefined,
    bump: () => {},
    scrubRecord: <T>(v: T) => v,
  } as unknown as UniversalProveHost
  await assert.rejects(
    handleUniversalProve(
      host,
      'prove.headerContract',
      {
        mode: 'open_redirect',
        persona: 'org_a_owner',
        captureId: 'cw-1',
        headers: { 'x-extra': '1' },
      },
      'nonce',
    ),
    /stop-after-first-send/,
  )
  assert.equal(sent[0]!.origin, origin)
  assert.equal(sent[0]!.method, 'GET')
  assert.ok(String(sent[0]!.path).startsWith('/go?x=1&next='))
  assert.deepEqual(sent[0]!.headers, { 'x-team-id': 'team-a1', 'x-extra': '1' })
  await assert.rejects(
    handleUniversalProve(
      host,
      'prove.headerContract',
      { mode: 'open_redirect', captureId: 'missing' },
      'n',
    ),
    /Unknown captured template/,
  )
})
