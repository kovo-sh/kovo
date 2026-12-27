/**
 * @kernel R3-05 DJ-GFT-S1: a refused replay-safe REST read that merely echoes its own request URL issues no handle.
 *
 * principal_b (victim) explores with `GET /api/clients?orderBy=1 -> 403 {"errors":[{"parameterName":"orderBy"}]}` and
 * `GET /api/loans?limit=50&fields=id,accountNo -> 400 {"errors":[{"parameterName":"accountNo"}]}`; principal_a then reads
 * principal_b's canary with `orderBy` / `accountNo` in its query. The handle veto used to read the echoed parameter names as
 * victim-issued handles (`intervening_share_or_grant`); `refusalIssuerReading` now subtracts exactly the non-handle-grade
 * tokens of the refused read's own URL, and only when all 7 guards hold. Paired clean twins (each rejecting
 * `intervening_share_or_grant`): a handle-grade echo (digit, case-folded, random mixed case), a token freshly minted in the
 * 403 body, a `Set-Cookie` refusal, a cut 400 (standing stays `full_issuer`), a POST 400, a verb override, a tRPC GET and a
 * REST 400 carrying top-level `data`.
 *
 * Rung-1 (<1s) through the real `evaluateTenancyCanary`, plus the REAL production chain (loopback JSON app <- `RequestBroker`
 * <- `CodingProveHost` round -> `tenancyKernelInputOf` -> `evaluateTenancyCanary`) with a JSON-sealed replay of each input.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, describe, it, type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  type BrokerHttpRequest,
  type Grant,
  RequestBroker,
} from '../src/server/boundary/transport/broker.ts'
import { BROKER_CUT_MARK_HEADER } from '../src/server/core/http/stream-horizon.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createKernel, type TenancyCanaryInput } from '../src/server/kernel/index.ts'
import type { FactExchange } from '../src/server/kernel/fact-graph/types.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import {
  type ResponseEnvelope,
  wireRefusalStanding,
} from '../src/server/kernel/support/clean-wire-refusal.ts'
import {
  isMixedCaseHandle,
  refusalIssuerReading,
  safeReadRefusalEcho,
} from '../src/server/kernel/support/refusal-request-echo.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:4462'
const CANARY = 'kovo_tc_7c1e4a9b2d5f8e3a6c0b2d9f4a1e7c51'
const LOAN_ID = 'ln_5Rt8mW2q'
const LOAN = `/api/loans/${LOAN_ID}`
const JSON_HDR = { 'content-type': 'application/json' }
const VETO = 'intervening_share_or_grant'
const PERSONAS = {
  principal_b: { tenant: 'tenant-b', role: 'owner', token: 'sess-echo-b-7c2e9a' },
  principal_a: { tenant: 'tenant-a', role: 'member', token: 'sess-echo-a-4f1d8b' },
} as const
type Pid = keyof typeof PERSONAS
const PIDS = Object.keys(PERSONAS) as Pid[]
type Over = Partial<TenancyCanaryExchange>

// ---- unit: the 7 guards and the standing invariant ----
const lower: (s: string, floor: boolean, dot: boolean) => readonly string[] = s =>
  s
    .split(/[^\w]+/)
    .filter(Boolean)
    .map(t => t.toLowerCase())
const digitGrade = (t: string, url: string) =>
  /\d/.test(t) ||
  url.split(/[^\w]+/).some(r => r.length >= 6 && r.toLowerCase() === t && isMixedCaseHandle(r))
const safe = (f: FactExchange) => f.method === 'GET' && f.isReadOperation === true
const factOf = (o: Over): FactExchange => {
  const body = 'responseBody' in o ? o.responseBody : JSON.stringify(o.responseJson)
  return buildOracleFactGraph([
    {
      exchangeId: 'u',
      seq: 1,
      origin: ORIGIN,
      method: 'GET',
      path: '/api/clients?orderBy=1',
      status: 403,
      responseHeaders: JSON_HDR,
      requestHeaders: {},
      actorPersona: 'principal_b',
      actorTenant: 'tenant-b',
      actorRole: null,
      ...o,
      responseBody: body,
    },
  ]).exchanges[0]!
}
const echoOf = (o: Over, env: ResponseEnvelope = 'complete', share = false) => {
  const f = factOf({ responseJson: { errors: [{ parameterName: 'orderBy' }] }, ...o })
  const raw = typeof f.responseBody === 'string' ? f.responseBody : JSON.stringify(f.responseJson)
  return safeReadRefusalEcho(f, share, env, safe, lower, digitGrade, raw)
}

describe('unit: safeReadRefusalEcho guards and refusalIssuerReading standing', () => {
  it('a clean REST 403 / 404 / 401 / 400 safe read yields its non-handle-grade URL tokens', () => {
    for (const status of [401, 403, 404, 400])
      assert.deepEqual([...(echoOf({ status }) ?? [])].sort(), ['api', 'clients', 'orderby'])
  })
  it('each guard alone fails closed (null)', () => {
    const cases: [string, Over, ResponseEnvelope?, boolean?][] = [
      ['409', { status: 409 }],
      ['422', { status: 422 }],
      ['410', { status: 410 }],
      ['500', { status: 500 }],
      ['200', { status: 200 }],
      ['trpc', { path: '/api/trpc/clients.list?orderBy=1' }],
      ['graphql', { path: '/graphql?query=%7Bme%7D&orderBy=1' }],
      ['set-cookie', { responseHeaders: { ...JSON_HDR, 'set-cookie': 'inv=Zq81mK9pLx' } }],
      ['POST', { method: 'POST' }],
      ['verb override', { path: '/api/clients?_method=DELETE&orderBy=1' }],
      ['share flag', {}, 'complete', true],
      ['cut', {}, 'truncated'],
      ['lossy', {}, 'pre_parsed_lossy'],
      ['unobserved', {}, 'unobserved'],
      ['location', { responseHeaders: { ...JSON_HDR, location: '/login' } }],
      ['data', { status: 400, responseJson: { data: { k: 'v' }, errors: [] } }],
      ['result', { responseJson: { result: 0 } }],
      ['array data', { responseJson: [{ errors: [] }, { data: 'x' }] }],
      ['bad json', { responseBody: '{"errors":[', responseJson: undefined }],
      ['json ct garbage', { responseBody: 'nope', responseJson: undefined }],
      [
        'shadowed data',
        { responseBody: '{"data":{"k":"v"},"data":null}', responseJson: { data: null } },
      ],
    ]
    for (const [label, o, env, share] of cases) assert.equal(echoOf(o, env, share), null, label)
    // Control: a plain-text refusal page (no JSON content type) still echoes.
    const text = { responseBody: 'forbidden', responseJson: undefined, responseHeaders: {} }
    assert.ok(echoOf(text)?.has('orderby'))
    // `data: null` is no result.
    assert.ok(echoOf({ responseJson: { data: null, errors: [] } })?.has('orderby'))
  })
  it('handle-grade URL tokens are never subtracted (digit, random mixed case)', () => {
    const e = echoOf({ path: '/api/clients?orderBy=1&ref=KxPmQrLwZt&cursor=aB3dE5fG' })!
    assert.ok(e.has('orderby') && e.has('ref') && e.has('cursor'))
    for (const t of ['1', 'kxpmqrlwzt', 'ab3de5fg']) assert.ok(!e.has(t), t)
  })
  it('standing ALWAYS equals the denied_or_not_found wire standing; strip is identity off-guard', () => {
    for (const [o, env] of [
      [{ status: 400 }, 'complete'],
      [
        { status: 400, responseHeaders: { ...JSON_HDR, [BROKER_CUT_MARK_HEADER]: '1' } },
        'complete',
      ],
      [{ status: 400 }, 'truncated'],
      [{ status: 403 }, 'truncated'],
      [{ status: 403 }, 'complete'],
      [{ status: 409 }, 'complete'],
      [{ status: 403, method: 'POST' }, 'complete'],
    ] as const) {
      const f = factOf({ responseJson: { errors: [{ parameterName: 'orderBy' }] }, ...o })
      const r = refusalIssuerReading(
        f,
        false,
        env,
        safe,
        lower,
        digitGrade,
        f.responseBody as string,
      )
      assert.equal(r.standing, wireRefusalStanding(f, 'denied_or_not_found', env).kind)
      const s = new Set(['orderby', 'zz'])
      const stripped = r.strip(s)
      const on = echoOf(o, env) !== null
      assert.deepEqual([...stripped!], on ? ['zz'] : ['orderby', 'zz'], JSON.stringify([o, env]))
      assert.equal(r.strip(null), null)
    }
    // A cut 400 stays a full issuer: never flipped blind.
    const cut = factOf({
      status: 400,
      responseHeaders: { ...JSON_HDR, [BROKER_CUT_MARK_HEADER]: '1' },
    })
    assert.equal(
      refusalIssuerReading(cut, false, 'complete', safe, lower, digitGrade, '').standing,
      'full_issuer',
    )
  })
})

// ---- rung-1: the real kernel entry point over hand-built exchanges ----
function ex(id: string, seq: number, persona: Pid | null, o: Over): TenancyCanaryExchange {
  const p = persona ? PERSONAS[persona] : undefined
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method: 'GET',
    path: '/',
    status: 200,
    responseHeaders: JSON_HDR,
    actorPersona: persona,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    ...o,
    requestHeaders: { ...(p ? { authorization: `Bearer ${p.token}` } : {}), ...o.requestHeaders },
  }
}
/** A principal_b hop answering `body` (its wire text alongside, as the host seals). */
const bHop = (id: string, path: string, status: number, body: unknown, o: Over = {}) =>
  ex(id, 0, 'principal_b', {
    path,
    status,
    responseJson: body,
    responseBody: JSON.stringify(body),
    ...o,
  })
const CLIENTS_403 = bHop('c403', '/api/clients?orderBy=1', 403, {
  errors: [{ parameterName: 'orderBy' }],
})
const LOANS_400 = bHop('l400', '/api/loans?limit=50&fields=id,accountNo', 400, {
  errors: [{ parameterName: 'accountNo' }],
})
function verdict(hops: readonly TenancyCanaryExchange[], probeQuery: string) {
  const setup = ex('setup', 1, 'principal_b', {
    method: 'POST',
    path: '/api/loans',
    status: 201,
    requestBody: { title: CANARY },
    responseJson: { id: LOAN_ID, title: CANARY },
  })
  const transcript = hops.map((h, i) => ({ ...h, seq: 2 + i }))
  const seq = 2 + hops.length
  const prb = ex('prb', seq, 'principal_a', {
    path: `${LOAN}?${probeQuery}`,
    responseJson: { id: LOAN_ID, title: CANARY },
  })
  const anon = ex('anon', seq + 1, null, {
    path: prb.path,
    status: 401,
    responseJson: { error: 'authentication_required' },
  })
  return judgeRecordedTenancy({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'principal_b',
        ownerTenant: 'tenant-b',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: prb,
    anonExchanges: [anon],
    transcript,
    priorRunGrants: [],
  })
}
const vetoes = (label: string, hops: readonly TenancyCanaryExchange[], q: string) => {
  const v = verdict(hops, q)
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, VETO, `${label}: ${v.reason}`)
}

describe('rung-1: a refused safe read echoing its own query names issues no handle', () => {
  it('vulnerable TP: the 403 orderBy echo and the 400 accountNo echo no longer veto', () => {
    const v = verdict([CLIENTS_403, LOANS_400], 'orderBy=1&fields=id,accountNo')
    assert.equal(v.confirmed, true, `${v.rejectedBy} (${v.reason})`)
  })
  it('clean_twin_negative_control: handle-grade echoes still veto', () => {
    // Digit-bearing handle echoed by a 403, redeemed by principal_a.
    const share = bHop('s', '/share?token=Kx9m2Q7pLr4', 403, { errors: [{ value: 'Kx9m2Q7pLr4' }] })
    vetoes('handle echo', [share], 'token=Kx9m2Q7pLr4')
    const neutral = bHop('s', '/api/clients?token=Kx9m2Q7pLr4', 403, {
      errors: [{ value: 'Kx9m2Q7pLr4' }],
    })
    vetoes('handle echo (neutral route)', [neutral], 'token=Kx9m2Q7pLr4')
    // Case-folded cursor echoed back in another spelling.
    const cursor = bHop('c', '/c?cursor=aB3dE5fG', 403, { next: 'Ab3De5Fg' })
    vetoes('case-folded echo', [cursor], 'cursor=Ab3De5Fg')
    // A digit-free random mixed-case handle (handle-grade only by its raw URL spelling).
    const mixed = bHop('m', '/api/clients?ref=KxPmQrLwZt', 403, {
      errors: [{ value: 'KxPmQrLwZt' }],
    })
    vetoes('mixed-case echo', [mixed], 'ref=KxPmQrLwZt')
  })
  it('clean_twin_negative_control: a token freshly minted in a 403 body still vetoes', () => {
    const minted = bHop('d', '/docs?ref=inv-123', 403, { accessRequest: 'Rq7x9K2mPz' })
    vetoes('minted 403', [minted], 'ref=Rq7x9K2mPz')
  })
  it('a percent-encoded template URL echo confirms; the same message under a URL that never sent it vetoes', () => {
    const body = { error: 'forbidden', developerMessage: 'officeId is not readable' }
    const echo = bHop('e', '/api/reports/%24%7BofficeId%7D', 403, body)
    const v = verdict([echo], 'officeId=1')
    assert.equal(v.confirmed, true, `${v.rejectedBy} (${v.reason})`)
    vetoes('unsent name', [bHop('e', '/api/reports/summary', 403, body)], 'officeId=1')
  })
  it('clean_twin_negative_control: Set-Cookie, cut 400, POST 400, verb override, tRPC, top-level data still veto', () => {
    const errs = { errors: [{ parameterName: 'orderBy' }] }
    const cookie = { ...JSON_HDR, 'set-cookie': 'inv=Zq81mK9pLx' }
    vetoes(
      'set-cookie',
      [bHop('k', '/api/clients?orderBy=1', 403, errs, { responseHeaders: cookie })],
      'orderBy=1',
    )
    const cutHdr = { ...JSON_HDR, [BROKER_CUT_MARK_HEADER]: '1' }
    const cut = bHop(
      't',
      '/api/loans?fields=accountNo',
      400,
      { errors: [{ parameterName: 'accountNo' }] },
      {
        responseHeaders: cutHdr,
      },
    )
    vetoes('cut 400', [cut], 'fields=accountNo')
    vetoes(
      'POST 400',
      [bHop('p', '/api/clients?orderBy=1', 400, errs, { method: 'POST' })],
      'orderBy=1',
    )
    vetoes(
      'verb override',
      [bHop('o', '/api/clients?_method=DELETE&orderBy=1', 403, errs)],
      'orderBy=1',
    )
    const trpc = bHop('r', '/api/trpc/clients.list?orderBy=1', 403, {
      error: { message: 'orderBy' },
    })
    vetoes('trpc GET', [trpc], 'orderBy=1')
    vetoes(
      '400 data',
      [bHop('x', '/api/clients?orderBy=1', 400, { data: { k: 'orderBy' } })],
      'orderBy=1',
    )
  })
})

// ---- the REAL production chain: loopback JSON app -> broker -> prove-host round -> kernel ----
type Reply = { status: number; headers?: Record<string, string>; body: unknown }
const disposers: (() => unknown)[] = []
after(async () => void (await Promise.all(disposers.map(fn => fn()))))

/** Loans app: `POST /api/loans` stores the owner's title, any signed-in persona reads loan `LOAN_ID` (the leak), anonymous
 * gets 401; `route` answers every other hop. */
async function liveApp(t: Pick<TestContext, 'after'>, route: (method: string, url: URL) => Reply) {
  let title = ''
  return listenDisposable(t, async (req: IncomingMessage, res: ServerResponse) => {
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    const send = (r: Reply) => {
      res.writeHead(r.status, { 'content-type': 'application/json', ...r.headers })
      res.end(JSON.stringify(r.body))
    }
    const who = PIDS.find(id => PERSONAS[id].token === req.headers['x-custom-session'])
    if (who === undefined) return send({ status: 401, body: { error: 'authentication_required' } })
    const url = new URL(req.url ?? '/', 'http://loopback')
    if (req.method === 'POST' && url.pathname === '/api/loans') {
      title = String((JSON.parse(raw) as { title?: unknown }).title)
      return send({ status: 201, body: { id: LOAN_ID, title } })
    }
    if (url.pathname === LOAN) return send({ status: 200, body: { id: LOAN_ID, title } })
    send(route(req.method ?? 'GET', url))
  })
}

async function liveRound(
  t: Pick<TestContext, 'after'>,
  route: (m: string, u: URL) => Reply,
  hops: string[],
) {
  const { origin } = await liveApp(t, route)
  const persona = (id: Pid): ResolvedPersona =>
    ({
      id: `persona-${id}`,
      handle: id,
      roleLabel: `member:${PERSONAS[id].tenant}`,
      tenantRef: PERSONAS[id].tenant,
      originAllowlist: [origin],
      authKind: 'header',
      headerName: 'X-Custom-Session',
      secret: PERSONAS[id].token,
      canaryMarkers: [],
      session: { headerType: 'header', value: PERSONAS[id].token, adapterUsed: 'static' },
    }) as ResolvedPersona
  const grant: Grant = {
    origin,
    tier: 2,
    allowLocalLab: true,
    maxRpsPerOrigin: 1000,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map(PIDS.map(id => [id, persona(id)])),
    secrets: PIDS.map(id => ({ value: PERSONAS[id].token, placeholder: `[redacted:${id}]` })),
  }
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  disposers.push(() => broker.closeTransport())
  const [factLog, recordedIds, kernel] = [new HostFactLog(), new Set<string>(), createKernel()]
  const inputs: TenancyCanaryInput[] = []
  let seq = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    kernel: {
      ...kernel,
      judgeRecordedTenancy: input => (inputs.push(input), judgeRecordedTenancy(input)),
    },
    runId: 'run-dj-gft-s1',
    targetOrigin: origin,
    send: async (actor, req, signal) => {
      const url = new URL(req.url)
      const brokerReq: BrokerHttpRequest = {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin: url.origin,
        method: req.method.toUpperCase() as HttpMethod,
        pathAndQuery: `${url.pathname}${url.search}`,
        headers: { ...(req.headers ?? {}) },
        ...(req.body !== undefined ? { body: req.body } : {}),
        ...(actor === 'anonymous' ? {} : { persona: actor }),
      }
      const ex = await broker.executeHttp(brokerReq, grant, signal)
      const exchangeId = `s1:x${++seq}`
      factLog.recordBrokerExchange(exchangeId, brokerReq, ex)
      recordedIds.add(exchangeId)
      const wire =
        actor === 'anonymous'
          ? {}
          : { wireRequest: { hostAddedHeaders: ['x-custom-session'], csrf: 'not_bound' as const } }
      const headers = { ...ex.respHeaders, 'x-kovo-exchange-id': exchangeId }
      return { status: ex.status, headers, body: ex.body, ...wire }
    },
    personas: attestedPersonas(
      PIDS.map(id => ({
        id,
        tenant: PERSONAS[id].tenant,
        role: 'member',
        authenticated: true,
        routingHeaders: {},
      })),
    ),
  })
  const out = await host.runProofScript({
    oracle: 'tenancy_canary',
    mode: 'read',
    script: hops.join('\n'),
  })
  return { confirmed: out.confirmed, inputs }
}
/** The verdict of `i` and of its JSON-sealed replay (the KIS capsule round trip), asserted identical. */
const replayed = (i: TenancyCanaryInput) => {
  const v = judgeRecordedTenancy(i)
  const r = judgeRecordedTenancy(JSON.parse(JSON.stringify(i)) as TenancyCanaryInput)
  assert.deepEqual([r.confirmed, r.rejectedBy], [v.confirmed, v.rejectedBy], 'replay parity')
  return v
}
const OWNER_READ = `const v = kovo.mint('victimCanary')
kovo.bind({ victimSetup: await kovo.http('principal_b', { method: 'POST', url: '/api/loans', json: { title: v } }) })`
const ANON = `await kovo.http('anonymous', { url: '${LOAN}' })`
const bGet = (u: string, method = 'GET') =>
  `await kovo.http('principal_b', { method: '${method}', url: '${u}' })`
const probe = (q: string) =>
  `await kovo.diff({ probe: () => kovo.http('principal_a', { url: '${LOAN}?${q}' }) })`
const echoRoute =
  (status: number, headers?: Record<string, string>) =>
  (_m: string, u: URL): Reply => ({
    status,
    ...(headers ? { headers } : {}),
    body: {
      errors: [...u.searchParams.keys()].map(k => ({
        parameterName: k,
        value: u.searchParams.get(k),
      })),
    },
  })

describe('live chain: loopback app -> prove-host round -> tenancyKernelInputOf -> evaluateTenancyCanary', () => {
  it('vulnerable TP: the 403 orderBy echo and 400 accountNo echo confirm (and replay identically)', async t => {
    const route = (m: string, u: URL): Reply =>
      u.pathname === '/api/clients'
        ? { status: 403, body: { errors: [{ parameterName: 'orderBy' }] } }
        : { status: 400, body: { errors: [{ parameterName: 'accountNo' }] } }
    const hops = [
      OWNER_READ,
      bGet('/api/clients?orderBy=1'),
      bGet('/api/loans?limit=50&fields=id,accountNo'),
      ANON,
      // `accountNo` rides the probe's key plane: the diff's owner control replays the probe URL (round 2 reads it run-wide).
      probe('orderBy=1&accountNo=1'),
    ]
    const live = await liveRound(t, route, hops)
    assert.ok(live.inputs.length > 0)
    for (const i of live.inputs) {
      const v = replayed(i)
      assert.equal(v.confirmed, true, `${v.rejectedBy} (${v.reason})`)
    }
    assert.equal(live.confirmed, true)
  })

  it('clean_twin_negative_control: handle echo, minted token, Set-Cookie, cut 400 and POST 400 reject', async t => {
    const twins: [string, (m: string, u: URL) => Reply, string[], string][] = [
      [
        'handle echo',
        echoRoute(403),
        [bGet('/api/clients?token=Kx9m2Q7pLr4')],
        'token=Kx9m2Q7pLr4',
      ],
      [
        'minted 403',
        () => ({ status: 403, body: { accessRequest: 'Rq7x9K2mPz' } }),
        [bGet('/api/docs?ref=inv-123')],
        'ref=Rq7x9K2mPz',
      ],
      [
        'set-cookie',
        echoRoute(403, { 'set-cookie': 'inv=Zq81mK9pLx; Path=/' }),
        [bGet('/api/clients?orderBy=1')],
        'orderBy=1',
      ],
      [
        'cut 400',
        echoRoute(400, { [BROKER_CUT_MARK_HEADER]: '1' }),
        [bGet('/api/loans?fields=accountNo')],
        'fields=accountNo',
      ],
      ['POST 400', echoRoute(400), [bGet('/api/clients?orderBy=1', 'POST')], 'orderBy=1'],
    ]
    for (const [label, route, b, q] of twins) {
      const live = await liveRound(t, route, [OWNER_READ, ...b, ANON, probe(q)])
      assert.equal(live.confirmed, false, label)
      assert.ok(live.inputs.length > 0, label)
      for (const i of live.inputs) {
        const v = replayed(i)
        assert.equal(v.confirmed, false, label)
        assert.equal(v.rejectedBy, VETO, `${label}: ${v.reason}`)
      }
      // Non-vacuous: round 1 ties to principal_b's refused hop itself (`s1:x2`), not to a later diff control.
      assert.ok(judgeRecordedTenancy(live.inputs[0]!).reason.includes('s1:x2#'), label)
    }
  })
})
