/**
 * Rung-1 (<5s, `$0`, real loopback) pins for two universal prove-host rejection diagnostics:
 *   - `query_differential` rejected with `identical_error_envelopes` while the arms carried a host-minted
 *     `kovo.mint("booleanPair")` appends a `boolean_pair_pivot:` line naming the structural cause (the quoted suffix's
 *     trailing `--` comment cuts off a closing parenthesis / `::type` cast) and the `booleanOperands` pivot;
 *   - an `intra_tenant_rbac` probe the target itself denied (HTTP 401 / 403 or a typed structured denial) settles as
 *     `probe_not_ok` + `failedStage: probe_denied_by_target` BEFORE the anonymous-control replay, the live premise
 *     resolution, and the premise-gap re-check; a 2xx unguarded probe still reaches the kernel and never confirms.
 */
import assert from 'node:assert/strict'
import { createServer, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createPremiseGapBridge } from '../src/server/engine/coding-swarm/prove-premise-gap.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { settleProveIntraTenantRbac } from '../src/server/verify/coding-prove/prove-rbac-settlement.ts'
import {
  booleanPairPivotHint,
  type RecordedProveExchange,
} from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const ROWS = [{ id: 1, name: 'alpha' }]

function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(payload))
}

let origin = ''
let closeServer: (() => Promise<void>) | null = null

before(async () => {
  // `GET /api/rows?name=` models a parenthesized clause: a value carrying a line comment swallows the closing
  // parenthesis, so every commented value answers the same 500 envelope; a plain data literal answers its rows.
  const server = createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1')
    if (url.pathname !== '/api/rows') return sendJson(res, 404, { error: 'not_found' })
    const name = url.searchParams.get('name') ?? ''
    if (name.includes('--')) return sendJson(res, 500, { error: 'syntax_error' })
    return sendJson(res, 200, { items: ROWS.filter(r => r.name === name) })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  closeServer = () => new Promise<void>(resolve => server.close(() => resolve()))
})

after(async () => {
  await closeServer?.()
})

async function loopbackSend(_persona: string, req: RuntimeHttpRequest, signal: AbortSignal) {
  const res = await fetch(req.url, {
    method: req.method,
    headers: req.headers,
    ...(req.body !== undefined ? { body: req.body } : {}),
    redirect: 'manual',
    signal,
  })
  const headers: Record<string, string> = {}
  res.headers.forEach((v, k) => {
    headers[k.toLowerCase()] = v
  })
  return { status: res.status, headers, body: await res.text() }
}

describe('query_differential identical_error_envelopes: booleanPair -> booleanOperands pivot', () => {
  test('quoted booleanPair arms that break the clause get the comment-cause pivot line (loopback)', async () => {
    const counters = new Map<string, number>()
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'test-boolean-pair-pivot',
      targetOrigin: origin,
      personas: [],
      send: loopbackSend,
      onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
    })
    const out = await host.runProofScript({
      oracle: 'query_differential',
      mode: 'sqli_boolean',
      script: `
        const bp = kovo.mint('booleanPair', { baseValue: 'alpha', style: 'single_quote' })
        const get = (v, role) => kovo.http('anonymous', { method: 'GET', url: '/api/rows?name=' + encodeURIComponent(v), ...(role ? { role } : {}) })
        await get(bp.base, 'baseline')
        await get(bp.trueArm)
        await get(bp.falseArm)
      `,
    })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'identical_error_envelopes')
    const pivot = (out.hint ?? '').split('\n').find(l => l.startsWith('boolean_pair_pivot:'))
    assert.ok(pivot, out.hint ?? 'no hint')
    assert.match(pivot, /single_quote booleanPair suffix appends a trailing SQL comment \(--\)/)
    assert.match(pivot, /closing parenthesis, a ::type cast/)
    assert.match(pivot, /Pivot to kovo\.mint\("booleanOperands"\)/)
    assert.match(pivot, /different slot \/ operator/)
    assert.equal(counters.get('coding_prove.query_diff.boolean_pair_pivot_hint'), 1)
  })

  const ex = (usedHandles: readonly string[]) => ({ usedHandles }) as RecordedProveExchange
  const pair = (style: string) => ({ trueHandle: 'T', falseHandle: 'F', pair: { style } })

  test('numeric style names the spliced predicate, never a comment', () => {
    const hint = booleanPairPivotHint('identical_error_envelopes', [pair('numeric')], [ex(['T'])])
    assert.match(hint ?? '', /numeric booleanPair suffix splices a bare AND predicate/)
    assert.doesNotMatch(hint ?? '', /--/)
  })

  test('other codes, and arms carrying no booleanPair handle (booleanOperands), get no pivot', () => {
    const pairs = [pair('double_quote')]
    assert.equal(booleanPairPivotHint('baseline_error', pairs, [ex(['T'])]), null)
    assert.equal(booleanPairPivotHint('identical_error_envelopes', pairs, [ex(['A', 'B'])]), null)
    assert.equal(booleanPairPivotHint('identical_error_envelopes', [], [ex(['T'])]), null)
  })
})

describe('intra_tenant_rbac: probe_denied_by_target settles before any premise work', () => {
  const PERSONAS = [
    { id: 'lead', tenant: 'tenant-a', role: 'owner' },
    { id: 'reader', tenant: 'tenant-a', role: 'viewer' },
  ]
  const mk = (
    id: string,
    persona: string,
    seq: number,
    response: { readonly status: number; readonly body: unknown },
    request: { readonly path: string; readonly body: unknown } = {
      path: '/api/settings/7',
      body: { name: 'n' },
    },
    roleTag?: string,
  ): RecordedProveExchange => ({
    exchangeId: id,
    seq,
    origin: 'http://o',
    method: 'POST',
    path: request.path,
    pathAndQuery: request.path,
    query: {},
    rawRequestUrl: request.path,
    rawRequestHeaders: { 'content-type': 'application/json' },
    rawRequestBody: JSON.stringify(request.body),
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: JSON.stringify(request.body),
    requestJson: request.body,
    status: response.status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(response.body),
    responseJson: response.body,
    actorPersona: persona,
    actorTenant: 'tenant-a',
    actorRole: PERSONAS.find(p => p.id === persona)?.role ?? null,
    credentialFingerprint: `fp-${persona}`,
    ...(roleTag ? { roleTag } : {}),
    usedHandles: [],
  })

  async function settle(exchanges: RecordedProveExchange[]) {
    const calls = { anon: 0, witnesses: 0, kernel: 0 }
    const real = createKernel()
    const kernel = {
      ...real,
      evaluateIntraTenantRbac: (i: Parameters<typeof real.evaluateIntraTenantRbac>[0]) => {
        calls.kernel += 1
        return real.evaluateIntraTenantRbac(i)
      },
    }
    const out = await settleProveIntraTenantRbac(
      {
        kernel,
        personas: PERSONAS,
        personaInfoOf: p => PERSONAS.find(x => x.id === p) ?? { id: p, tenant: null, role: null },
        credentialFingerprintOf: p => `fp-${p}`,
        getRoleDenialWitnesses: () => {
          calls.witnesses += 1
          return []
        },
        ensureAnonControl: async () => {
          calls.anon += 1
        },
        guardAnchors: { kind: 'unavailable', reason: 'test_no_source_repo' },
      },
      exchanges,
      { oracle: 'intra_tenant_rbac', script: '' },
      undefined,
      undefined,
    )
    return { out, calls }
  }
  const ownerOk = { status: 200, body: { id: 7, name: 'n' } }

  test('a 403 lower-role probe settles as probe_denied_by_target with zero replays or premise lookups', async () => {
    const { out, calls } = await settle([
      mk('x1', 'lead', 1, ownerOk),
      mk('x2', 'reader', 2, { status: 403, body: { error: 'forbidden' } }, undefined, 'probe'),
    ])
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'probe_not_ok')
    assert.equal(out.failedStage, 'probe_denied_by_target')
    assert.match(
      out.hint ?? '',
      /probe=POST \/api\/settings\/:id status=403\. probe_denied_by_target/,
    )
    assert.doesNotMatch(out.hint ?? '', /missing_role_restriction_premise/)
    // The only premise-order read is the relative privilege order; no live premise resolution / replay / kernel.
    assert.deepEqual(calls, { anon: 0, witnesses: 1, kernel: 0 })
  })

  test('a typed structured denial (2xx envelope) is surfaced the same way', async () => {
    const gql = {
      path: '/graphql',
      body: { query: 'mutation { renameSetting(id: 7, name: "n") { id } }' },
    }
    const denied = {
      status: 200,
      body: { data: null, errors: [{ message: 'no', extensions: { code: 'FORBIDDEN' } }] },
    }
    const { out, calls } = await settle([
      mk('x1', 'lead', 1, { status: 200, body: { data: { renameSetting: { id: 7 } } } }, gql),
      mk('x2', 'reader', 2, denied, gql, 'probe'),
    ])
    assert.equal(out.failedStage, 'probe_denied_by_target', JSON.stringify(out))
    assert.match(out.hint ?? '', /answered 200 with a typed denial error/)
    assert.equal(calls.anon + calls.kernel, 0)
  })

  test('clean twin: a 2xx unguarded probe still reaches the kernel, which never infers a premise (0 FP)', async () => {
    const { out, calls } = await settle([
      mk('x1', 'lead', 1, ownerOk),
      mk('x2', 'reader', 2, ownerOk, undefined, 'probe'),
    ])
    assert.equal(out.confirmed, false)
    assert.notEqual(out.failedStage, 'probe_denied_by_target')
    assert.equal(out.reasonCode, 'missing_role_restriction_premise')
    assert.deepEqual([calls.anon, calls.kernel], [1, 1])
  })

  test('a 404 probe is not an auth denial: settlement proceeds to the kernel', async () => {
    const { out, calls } = await settle([
      mk('x1', 'lead', 1, ownerOk),
      mk('x2', 'reader', 2, { status: 404, body: { error: 'not_found' } }, undefined, 'probe'),
    ])
    assert.notEqual(out.failedStage, 'probe_denied_by_target')
    assert.equal(calls.kernel, 1)
  })

  test('the premise-gap bridge never re-checks a probe_denied_by_target rejection', async () => {
    let rechecks = 0
    const bridge = createPremiseGapBridge({
      runId: 'r',
      recheck: async () => {
        rechecks += 1
        throw new Error('premise-gap re-check must not run for a denied probe')
      },
      bump: () => undefined,
    })
    const probe = { exchangeId: 'x2', origin: 'http://o', method: 'POST', path: '/api/settings/7' }
    bridge.observe({
      oracle: 'intra_tenant_rbac_bfla',
      mode: null,
      round: 1,
      reasonCode: 'probe_not_ok',
      failedStage: 'probe_denied_by_target',
      probe,
      exchangeIds: ['x1', 'x2'],
    })
    const outcome = {
      confirmed: false,
      oracle: 'intra_tenant_rbac_bfla',
      round: 1 as const,
      reasonCode: 'probe_not_ok',
    }
    assert.equal(
      bridge.settle({ oracle: 'intra_tenant_rbac_bfla', script: '' }, outcome, 'x2'),
      null,
    )
    assert.equal(rechecks, 0)
    bridge.dispose()
  })
})
