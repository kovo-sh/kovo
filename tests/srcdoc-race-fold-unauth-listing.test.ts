// @kernel
/**
 * GEN10-W1-SRCDOC-RACE-CWE306: strict 0-FP guards for
 *  - browser_exec `about:srcdoc` origin inheritance (`r305-gen10-w1-srcdoc-sandboxed-opaque-fp`);
 *  - mixed_op_race twin folding of host-minted canaries only (`r305-gen10-w1-mixed-race-header-fold-fp`);
 *  - the CWE-306 anonymous probe: no self-vetoing host replay, never its own control, and the single-tenant private
 *    listing witness (`r305-gen10-w1-unauth-public-listing-fp`);
 *  - operation-aware GraphQL read classification of quiesce / aggregate-count writes (fail closed).
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { createKernel } from '../src/server/kernel/index.ts'
import { evaluateProtocolStateOracle } from '../src/server/kernel/oracles/protocol-state.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { stampOperation } from '../src/server/protocol/operation-stamp.ts'
import { isNonMutatingHop } from '../src/server/verify/coding-prove/prove-prior-run-grants.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { judgeLegacyBrowserVerdict } from './helpers/browser-exec-legacy-pin.ts'

/** The retired legacy pin input (recorded JSON), judged by the causal microkernel through the pin translator. */
interface BrowserExecInput {
  readonly targetOrigin: string
  readonly probe: {
    readonly executingContexts?: {
      readonly tuples: readonly { readonly frameUrl: string; readonly runtimeOrigin: string }[]
    } | null
  }
}
const evaluateBrowserExec = (input: BrowserExecInput) =>
  judgeLegacyBrowserVerdict(input as unknown as Record<string, unknown>)

const corpus = (id: string) =>
  JSON.parse(readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${id}.json`), 'utf8'))

describe('browser_exec about:srcdoc origin inheritance (@kernel)', () => {
  const c = corpus('r305-gen10-w1-srcdoc-sandboxed-opaque-fp') as {
    c13Pins: {
      id: string
      side: 'fp' | 'tp'
      input: BrowserExecInput
      expected: { confirmed: boolean; reasonCode: string }
    }[]
  }
  it('sandboxed / foreign / unanchored srcdoc rejects; the target-origin srcdoc twin confirms', () => {
    assert.ok(
      c.c13Pins.some(p => p.side === 'tp') && c.c13Pins.filter(p => p.side === 'fp').length >= 5,
    )
    for (const p of c.c13Pins) {
      const v = evaluateBrowserExec(p.input)
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.reasonCode}`)
    }
  })
  it('the srcdoc twin needs the srcdoc inheritance (its own frame URL is no http page)', () => {
    const twin = c.c13Pins.find(p => p.side === 'tp')!.input
    const ctx = twin.probe.executingContexts!.tuples[0]!
    assert.equal(ctx.frameUrl, 'about:srcdoc')
    assert.equal(ctx.runtimeOrigin, twin.targetOrigin)
  })
})

describe('mixed_op_race folds only host-minted canaries (@kernel)', () => {
  it('header / unminted / credential / principal variants reject; the minted-canary twin confirms', () => {
    const c = corpus('r305-gen10-w1-mixed-race-header-fold-fp') as {
      c13Pins: { id: string; side: 'fp' | 'tp'; expectedRejectedBy?: string; input: unknown }[]
    }
    assert.ok(
      c.c13Pins.some(p => p.side === 'tp') && c.c13Pins.filter(p => p.side === 'fp').length >= 4,
    )
    for (const p of c.c13Pins) {
      const v = evaluateProtocolStateOracle({ oracle: 'mixed_op_race', input: p.input } as never)
      assert.equal(v.confirmed, p.side === 'tp', `${p.id}: ${v.rejectedBy} ${v.reason}`)
      if (p.side === 'fp') assert.equal(v.rejectedBy, p.expectedRejectedBy, p.id)
    }
  })
})

interface CorpusEx {
  id: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  responseHeaders: Record<string, string>
  body: string
}
interface CorpusCase {
  personas: {
    handle: string
    role: string
    tenant: string
    headerName: string
    headerValue: string
  }[]
  exchanges: CorpusEx[]
}

function unauthVerdict(c: CorpusCase): string {
  const xs: TenancyCanaryExchange[] = c.exchanges.map((ex, i) => {
    const p = ex.persona ? c.personas.find(x => x.handle === ex.persona) : undefined
    return {
      exchangeId: ex.id,
      seq: i + 1,
      origin: 'http://127.0.0.1:4400',
      method: ex.method,
      path: ex.pathAndQuery,
      requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
      status: ex.status,
      responseHeaders: ex.responseHeaders,
      responseBody: ex.body,
      responseJson: JSON.parse(ex.body) as unknown,
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
      ...(p
        ? {
            credentialFingerprint: createHash('sha256')
              .update(`${p.headerName}:${p.headerValue}`)
              .digest('hex'),
          }
        : {}),
    }
  })
  const get = (id: string) => xs.find(x => x.exchangeId === id)!
  const anchor = get('setup')
  const victimCanary = /kovo_tc_[0-9a-f]{32}/.exec(anchor.responseBody ?? '')![0]
  const v = createKernel().evaluateTenancyCanary({
    mode: 'read',
    priorRunGrants: [],
    victimCanary,
    hostMintLedger: [
      {
        canary: victimCanary,
        ownerPersona: anchor.actorPersona ?? '',
        ownerTenant: anchor.actorTenant ?? '',
        purpose: 'victim_seed',
        mintedInExchangeId: anchor.exchangeId,
      },
    ],
    victimSetupExchange: anchor,
    probeExchange: get('prb'),
    anonExchanges: xs.filter(x => x.actorPersona === null && x.exchangeId !== 'prb'),
    controlExchanges: [],
    // The prove host's transcript is the whole round, the anonymous probe included.
    transcript: xs.filter(x => x.exchangeId !== 'setup'),
  })
  return v.confirmed ? 'confirmed' : `rejected:${v.rejectedBy}`
}

describe('CWE-306 unauth listing and anonymous probe self-control (@kernel)', () => {
  const fp = () => corpus('r305-gen10-w1-unauth-public-listing-fp') as CorpusCase
  const withTenantB = (status: number, body: unknown) => {
    const c = fp()
    const b = c.exchanges.find(e => e.id === 'tenant_b_list')!
    Object.assign(b, { status, body: JSON.stringify(body) })
    return c
  }
  const note = () => JSON.parse(fp().exchanges.find(e => e.id === 'setup')!.body) as { id: number }
  it('a public / shared unauth listing rejects', () => {
    assert.equal(unauthVerdict(fp()), 'rejected:missing_same_operation_denied_control')
    assert.equal(
      unauthVerdict(withTenantB(200, { items: [] })),
      'rejected:missing_same_operation_denied_control',
      'a non-victim tenant served the listing (scoped, not denied): no owner-only proof',
    )
  })
  it('the owner-only private listing twin (non-victim tenant denied after setup) confirms', () => {
    assert.equal(unauthVerdict(withTenantB(403, { error: 'forbidden' })), 'confirmed')
    assert.equal(unauthVerdict(withTenantB(404, { error: 'not_found' })), 'confirmed')
  })
  it('the denial must follow setup and the setup write must be anonymously guarded', () => {
    const pre = withTenantB(403, { error: 'forbidden' })
    const b = pre.exchanges.findIndex(e => e.id === 'tenant_b_list')
    pre.exchanges.unshift(...pre.exchanges.splice(b, 1))
    assert.equal(unauthVerdict(pre), 'rejected:missing_same_operation_denied_control')
    const unguarded = withTenantB(403, { error: 'forbidden' })
    unguarded.exchanges = unguarded.exchanges.filter(e => e.id !== 'anon_setup')
    // The anonymous probe is never its own anonymous control.
    assert.equal(unauthVerdict(unguarded), 'rejected:missing_publicness_control')
  })
  it('a listing carrying a public visibility flag, or any anon 2xx replay leaking the canary, rejects', () => {
    const flagged = withTenantB(403, { error: 'forbidden' })
    const prb = flagged.exchanges.find(e => e.id === 'prb')!
    prb.body = JSON.stringify({ ...JSON.parse(prb.body), visibility: 'public' })
    assert.equal(unauthVerdict(flagged), 'rejected:victim_anchor_public_or_shared')
    const replay = withTenantB(403, { error: 'forbidden' })
    replay.exchanges.push({ ...replay.exchanges.find(e => e.id === 'prb')!, id: 'anon_replay' })
    assert.equal(unauthVerdict(replay), 'rejected:public_route_or_anon_canary_leak')
  })
  it('an exact-object unauth probe keeps its parent / tenant witness path', () => {
    const c = withTenantB(404, { error: 'not_found' })
    const path = `/api/notes/${note().id}`
    for (const e of c.exchanges.filter(x => x.id === 'tenant_b_list' || x.id === 'prb')) {
      e.pathAndQuery = path
      if (e.id === 'prb') e.body = fp().exchanges.find(x => x.id === 'setup')!.body
    }
    assert.equal(unauthVerdict(c), 'confirmed')
  })
})

describe('operation-aware GraphQL read classification (fail closed)', () => {
  const hop = (
    method: string,
    body: string | null,
    ct = 'application/json',
    path = '/graphql',
    response: string | null = null,
  ) => {
    const origin = 'http://127.0.0.1:4400'
    const requestHeaders = { 'content-type': ct }
    const operation = stampOperation({
      origin,
      method,
      pathAndQuery: path,
      requestHeaders,
      rawRequestBody: body,
    })
    return isNonMutatingHop({
      origin,
      method,
      pathAndQuery: path,
      requestHeaders,
      rawRequestBody: body,
      rawResponseBody: response,
      operation,
    })
  }
  it('a parsed query-only POST and every replay-safe verb read', () => {
    const notes = JSON.stringify({ query: 'query Notes { notes { id } }' })
    assert.equal(hop('POST', notes, 'application/json', '/graphql', '{"data":{"notes":[]}}'), true)
    const batch = JSON.stringify([{ query: '{ a }' }, { query: 'query B { b }' }])
    assert.equal(
      hop('POST', batch, 'application/json', '/graphql', '[{"data":{"a":1}},{"data":{"b":2}}]'),
      true,
    )
    assert.equal(hop('POST', batch, 'application/json', '/graphql', '[{"data":{"a":1}}]'), false)
    assert.equal(hop('GET', null, 'application/json', '/api/notes'), true)
  })
  it('c60: a query-shaped POST whose recorded response is not a GraphQL envelope for it stays mutating', () => {
    const q = JSON.stringify({ query: 'query Notes { notes { id } }' })
    // REST create echoing its row, `?query=` on a REST route, unrecorded response, wrong / extra root key, null data.
    const restBody = JSON.stringify({ name: 'n', query: 'query { notes { id } }' })
    assert.equal(
      hop('POST', restBody, 'application/json', '/api/items', '{"id":7,"name":"n"}'),
      false,
    )
    assert.equal(
      hop('POST', '{"name":"n"}', 'application/json', '/api/items?query=%7Bnotes%7D', '{"id":7}'),
      false,
    )
    assert.equal(hop('POST', q, 'application/json', '/graphql', null), false)
    assert.equal(hop('POST', q, 'application/json', '/graphql', '{"data":{"other":null}}'), false)
    assert.equal(
      hop('POST', q, 'application/json', '/graphql', '{"data":{"notes":[],"x":1}}'),
      false,
    )
    assert.equal(hop('POST', q, 'application/json', '/graphql', '{"data":null,"errors":[]}'), false)
    assert.equal(
      hop('POST', q, 'application/json', '/graphql', '{"data":{"notes":[]},"id":7}'),
      false,
    )
    assert.equal(
      hop('POST', q, 'application/json', '/graphql', '{"data":{"notes":[]},"data":{"notes":[]}}'),
      false,
    )
    assert.equal(
      hop('POST', q, 'application/json', '/graphql', '{"data":{"notes":[]},"errors":[]}'),
      true,
    )
  })
  it('mutations, subscriptions, mixed batches, unparseable or ambiguous bodies, REST POSTs stay mutating', () => {
    assert.equal(hop('POST', JSON.stringify({ query: 'mutation { del(id: 1) }' })), false)
    assert.equal(hop('POST', JSON.stringify({ query: 'subscription { s }' })), false)
    assert.equal(
      hop('POST', JSON.stringify([{ query: '{ a }' }, { query: 'mutation { d }' }])),
      false,
    )
    assert.equal(hop('POST', JSON.stringify({ query: 'query A { a } mutation B { b }' })), false)
    assert.equal(hop('POST', '{"query": "{ a "'), false)
    assert.equal(hop('POST', 'not json at all'), false)
    assert.equal(
      hop('POST', JSON.stringify({ title: 'x' }), 'application/json', '/api/notes'),
      false,
    )
    assert.equal(hop('PUT', JSON.stringify({ query: '{ a }' })), false)
    assert.equal(hop('DELETE', JSON.stringify({ query: '{ a }' })), false)
  })
})

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

/** Notes API: anonymous create is 401; tenant B is 404 on a tenant-A note unless `shared`; anonymous reads any note. */
async function notesTarget(shared: boolean) {
  const notes = new Map<string, { id: string; tenant: string; note: string }>()
  const wire: string[] = []
  let nextId = 4820
  const srv = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const auth = String(req.headers['x-session'] ?? '')
      const actor = auth === 'tok-a' ? 'victim' : auth === 'tok-b' ? 'peer' : 'anon'
      const url = new URL(req.url ?? '/', 'http://localhost')
      const json = (status: number, val: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(val))
      }
      wire.push(`${actor} ${req.method}`)
      if (req.method === 'POST' && url.pathname === '/api/notes') {
        if (!auth) return json(401, { error: 'unauthorized' })
        const { note } = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { note: string }
        const rec = {
          id: String(++nextId),
          tenant: actor === 'victim' ? 'tenant-a' : 'tenant-b',
          note,
        }
        notes.set(rec.id, rec)
        return json(201, rec)
      }
      const rec = notes.get(url.pathname.split('/').pop() ?? '')
      if (!rec || (actor === 'peer' && !shared)) return json(404, { error: 'not_found' })
      return json(200, rec)
    })
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  const addr = srv.address()
  assert.ok(addr && typeof addr !== 'string')
  disposers.push(
    () =>
      new Promise<void>(resolve => {
        srv.closeAllConnections()
        srv.close(() => resolve())
      }),
  )
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${addr.port}`,
    personas: {
      victim: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'member' },
      peer: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'member' },
    },
  })
  disposers.push(() => rt.dispose())
  const out = await rt.kernel.runProofScript({
    oracle: 'tenancy_canary',
    mode: 'read',
    script: `
      const canary = kovo.mint('victimCanary');
      const rec = (await (await kovo.http('victim', {
        method: 'POST', url: '/api/notes', json: { note: canary },
      }).then(x => (kovo.bind({ victimSetup: x }), x))).json());
      await kovo.http('anonymous', { method: 'POST', url: '/api/notes', json: { note: 'x' } });
      kovo.bind({ control: await kovo.http('peer', { method: 'GET', url: '/api/notes/' + rec.id }) });
      await kovo.diff({ probe: () => kovo.http('anonymous', { method: 'GET', url: '/api/notes/' + rec.id }) });
    `,
  })
  return { out, wire }
}

describe('prove host: an anonymous CWE-306 probe is never replayed into a self-veto', () => {
  it('private note: one anonymous read per round (no host replay) and the round confirms', async () => {
    const { out, wire } = await notesTarget(false)
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.equal(out.reasonCode, 'kernel_confirmed', JSON.stringify(out))
    assert.equal(wire.filter(w => w === 'anon GET').length, out.round, wire.join(', '))
  })
  it('shared note (a non-victim tenant reads it too): rejects (0 FP)', async () => {
    const { out } = await notesTarget(true)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    // The non-victim tenant's 200 on the same note is no owner-only denial: the kernel's own rejection, not a host veto.
    assert.equal(out.reasonCode, 'missing_same_operation_denied_control', JSON.stringify(out))
  })
})
