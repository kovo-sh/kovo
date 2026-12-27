// @kernel
/**
 * RSR-W1 #12b (`outsideGrantVetoes` run-wide arm; Rung-1, < 5s, defensive clean-twin QA): an earlier round's copy of
 * the settling owner setup POST never self-poisons the next round as an outside grant.
 *
 * Both rounds create their document in the owner's one shared workspace with the same body, which carries an own-tenant
 * members cap (`members: [{ tenantId: <owner tenant> }]`). The settling anchor's own copy is judged by the anchor
 * public/shared check (own-tenant caps scoped out), but round 1's copy is run-wide, so `isEffectiveGrant` read it as an
 * owner grant on the shared workspace prefix and `priorRunGrantVeto` rejected round 2 on a vulnerable target before the
 * causal path ran. `isPriorRoundSetupGrant` (`support/round-setup-grant.ts`) exempts exactly an owner
 * POST byte-identical to the settling setup but for its own host canary, sealed before the anchor, that is no grant once
 * own-tenant caps are scoped out.
 *
 * Rejecting clean twins pinned at strict 0% FP: a cross-principal members cap on the same route, a non-canary body
 * difference, an extra body key, another route, another query, another owner persona, an explicit grant flag, no host
 * order, and (real wire) a sibling worker's earlier same-route create seating the prober tenant in the workspace.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  createCodingProveHost,
  type CodingProveHostOptions,
} from '../src/server/verify/coding-prove/prove-host.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { corpusTenancyInput, loadInlineTenancyCorpus } from './helpers/ep-corpus-tenancy-input.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const TP = 'rsr12b-outside-grant-own-tenant-cap-setup-tp'
const FP = 'rsr12b-outside-grant-cross-principal-setup-fp'
const WS = 'ws_Rk7Tn2Qx9Lm4'
const DOCS = `/api/workspaces/${WS}/docs`
const C1 = 'kovo_tc_9a1e7c3b5d0f2a8e6c4b1d9f7a3e5c02'

const corpus = loadInlineTenancyCorpus()
const caseOf = (id: string) => corpus.find(c => c.id === id)!

describe('RSR-W1 #12b outside-grant parity corpus capsules (tenancy kernel end to end)', () => {
  for (const id of [TP, FP])
    it(`${id}: ${caseOf(id).expected.confirmed ? 'confirms' : 'rejects'}`, () => {
      const c = caseOf(id)
      const v = judgeRecordedTenancy(corpusTenancyInput(c))
      assert.equal(v.confirmed, c.expected.confirmed, `${v.rejectedBy}: ${v.reason}`)
      if (!c.expected.confirmed) assert.equal(v.rejectedBy, 'intervening_share_or_grant')
    })
})

describe('RSR-W1 #12b outside-grant rejecting clean twins (strict 0% FP)', () => {
  /** The recall twin with round 1's setup create rewritten by `edit`. */
  const vetoes = (label: string, edit: (x: TenancyCanaryExchange) => TenancyCanaryExchange) => {
    const input = corpusTenancyInput(caseOf(TP))
    const priorRunGrants = (input.priorRunGrants ?? []).map(x =>
      x.exchangeId === 'r_setup' ? edit(x) : x,
    )
    const v = judgeRecordedTenancy({ ...input, priorRunGrants })
    assert.equal(v.confirmed, false, label)
    assert.equal(v.rejectedBy, 'intervening_share_or_grant', `${label}: ${v.reason}`)
    assert.match(v.reason ?? '', /run-wide grant r_setup/, label)
  }
  const body = (b: unknown) => (x: TenancyCanaryExchange) => ({ ...x, requestBody: b })
  const cap = [{ tenantId: 'tenant-a' }]
  it('a body that differs beyond the canary slot vetoes', () => {
    vetoes('non-canary title', body({ title: 'first draft', members: cap }))
    vetoes('extra key', body({ title: C1, members: cap, note: 'x' }))
    vetoes('prober tenant cap', body({ title: C1, members: [{ tenantId: 'tenant-b' }] }))
    vetoes('mixed caps', body({ title: C1, members: [...cap, { tenantId: 'tenant-b' }] }))
  })
  it('another route, another query, another owner persona or an explicit grant flag vetoes', () => {
    vetoes('other route', x => ({ ...x, path: `/api/workspaces/${WS}/folders` }))
    vetoes('other query', x => ({ ...x, path: `${DOCS}?notify=all`, query: { notify: 'all' } }))
    vetoes('other persona', x => ({ ...x, actorPersona: 'admin_a' }))
    vetoes('explicit grant', x => ({ ...x, isShareOrGrantMutation: true }))
  })
  it('fails closed when host order cannot place the earlier create before the anchor', () => {
    vetoes('unordered', x => {
      const { sentOrder: _s, doneOrder: _d, ...rest } = x
      return { ...rest, seq: undefined }
    })
  })
})

// ---- real wire: loopback app <- real CodingProveHost (two rounds, one run fact log) ----
const TOKENS: Readonly<Record<string, string>> = { 'tok-a': 'owner_a', 'tok-b': 'owner_b' }
const PERSONAS: CodingProveHostOptions['personas'] = [
  { id: 'owner_a', tenant: 'tenant-a', role: 'owner', authenticated: true, routingHeaders: {} },
  { id: 'owner_b', tenant: 'tenant-b', role: 'owner', authenticated: true, routingHeaders: {} },
]
const tenantOf = (p: string) => PERSONAS.find(x => x.id === p)!.tenant

/** owner_b's workspace; a create's `members[].tenantId` seats that tenant; `clean` reads require membership. */
async function startApp(t: TestContext, mode: 'clean' | 'vulnerable'): Promise<string> {
  const members = new Set(['owner_b'])
  const docs = new Map<string, string>()
  let next = 0
  const app = (req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const send = (status: number, v: unknown) =>
        res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(v))
      const user = TOKENS[String(req.headers['x-api-token'] ?? '')]
      if (!user) return send(401, { error: 'unauthorized' })
      const path = new URL(req.url ?? '/', 'http://app').pathname
      const raw = chunks.length ? Buffer.concat(chunks).toString('utf8') : '{}'
      const b = JSON.parse(raw) as { title?: string; members?: { tenantId?: string }[] }
      if (req.method === 'POST' && path === DOCS) {
        if (!members.has(user)) return send(403, { error: 'forbidden' })
        for (const m of b.members ?? [])
          for (const p of PERSONAS) if (tenantOf(p.id) === m.tenantId) members.add(p.id)
        const id = `doc_${(++next).toString(36)}Qx7Lm${next % 10}Hz`
        docs.set(id, String(b.title))
        return send(201, { id, workspaceId: WS, title: docs.get(id) })
      }
      const id = path.startsWith(`${DOCS}/`) ? path.slice(DOCS.length + 1) : ''
      if (req.method === 'GET' && docs.has(id)) {
        if (mode === 'clean' && !members.has(user)) return send(404, { error: 'not_found' })
        return send(200, { id, workspaceId: WS, title: docs.get(id) })
      }
      return send(404, { error: 'not_found' })
    })
  }
  return (await listenDisposable(t, app, { host: '127.0.0.1' })).origin
}

/** Prove hosts sharing ONE run fact log through the production recording transport (sibling workers). */
function runHosts(origin: string) {
  const factLog = new HostFactLog()
  let seq = 0
  const send: CodingProveHostOptions['send'] = async (persona, req, signal) => {
    const token = Object.keys(TOKENS).find(t => TOKENS[t] === persona)
    const headers = { ...(req.headers ?? {}), ...(token ? { 'x-api-token': token } : {}) }
    const res = await fetch(req.url, {
      method: req.method,
      headers,
      ...(req.body !== undefined ? { body: req.body } : {}),
      redirect: 'manual',
      signal,
    })
    const body = await res.text()
    const responseHeaders = Object.fromEntries(res.headers.entries())
    const url = new URL(req.url)
    const exchangeId = `rsr12bog:x${++seq}`
    factLog.recordExchange({
      exchangeId,
      method: req.method.toUpperCase(),
      url: url.href,
      origin: url.origin,
      pathAndQuery: `${url.pathname}${url.search}`,
      status: res.status,
      requestHeaders: headers,
      rawRequestBody: req.body ?? null,
      responseHeaders,
      rawResponseBody: body,
      actor: persona === 'anonymous' ? null : persona,
      actorTenant: PERSONAS.find(p => p.id === persona)?.tenant ?? null,
    })
    return {
      status: res.status,
      headers: { ...responseHeaders, 'x-kovo-exchange-id': exchangeId },
      body,
    }
  }
  const host = () => {
    const recording = bindRecordedEvidence(factLog, send)
    return createCodingProveHost({
      ...proveHostTestPorts(recording.evidence),
      runId: 'run-rsr-w1-12b-outside-grant',
      targetOrigin: origin,
      send: recording.send,
      personas: attestedPersonas(PERSONAS),
    })
  }
  return { sibling: host(), prover: host() }
}

/** Every round creates its document with the owner tenant's own members cap. */
const PROOF = {
  oracle: 'tenancy_canary',
  mode: 'read',
  script: `
    const canary = kovo.mint('victimCanary');
    const created = await kovo.http('owner_b', {
      method: 'POST', url: '${DOCS}', json: { title: canary, members: [{ tenantId: 'tenant-b' }] },
    }); kovo.bind({ victimSetup: created });
    const doc = await created.json();
    kovo.bind({ control: await kovo.http('owner_b', { method: 'GET', url: '${DOCS}/' + doc.id }) });
    await kovo.diff({ probe: () => kovo.http('owner_a', { method: 'GET', url: '${DOCS}/' + doc.id }) });
  `,
}

describe('RSR-W1 #12b real wire: an own-tenant members cap on every round setup', () => {
  it('vulnerable twin confirms 2/2 (round 1 setup is no outside grant)', async t => {
    const { prover } = runHosts(await startApp(t, 'vulnerable'))
    const out = await prover.runProofScript(PROOF)
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })
  it('clean twin: a sibling worker seated the prober tenant via the same create route (0 FP)', async t => {
    const { sibling, prover } = runHosts(await startApp(t, 'clean'))
    const grant = await sibling.runExploreScript({
      script: `
        const r = await kovo.http('owner_b', {
          method: 'POST', url: '${DOCS}', json: { title: 'notes', members: [{ tenantId: 'tenant-a' }] },
        });
        return { status: r.status };
      `,
    })
    assert.equal(grant.ok, true, JSON.stringify(grant))
    const out = await prover.runProofScript(PROOF)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.match(
      `${out.reasonCode} ${out.hint ?? ''}`,
      /intervening_share_or_grant/,
      JSON.stringify(out),
    )
  })
})
