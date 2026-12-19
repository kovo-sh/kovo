// @kernel
/**
 * RSR-W1 #12b (Rung-1, < 5s, defensive clean-twin QA): an earlier round's same-case owner setup create never
 * self-poisons the next round.
 *
 * Both rounds create their document in the owner's one pre-existing workspace, so round 1's create sends the workspace
 * id the settling anchor also returns (it "acts on" the proof object) and mints the round-1 document id. Round 1's own
 * probe then presents that id. Slug ids defeat the fact graph's numeric operation templating, so that hop is no
 * `sameOperationAsProbe` prior-round probe and the strict `maySend` arm read it as the prober redeeming a handle the
 * owner write minted (`minted_value_redeemed_by_prober`): every multi-round proof in a shared container rejected.
 * `isPriorRoundSetupRead` (`support/prior-round-mint-slot.ts`) exempts exactly an earlier-round hop that mirrors the
 * probe's request target with only the minted slot swapped, addressing the object a same-route setup create surely
 * before the anchor minted at the settling create's response slot.
 *
 * Rejecting clean twins pinned at strict 0% FP: an unordered setup, a non-mirror action route, a value at another
 * response slot, another create route, a write hop beside a read probe, a hop sending a round-2-only value, an opaque
 * hop, a refused setup, a redeemed join code, and a sibling worker's earlier membership grant (real wire).
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, describe, it } from 'node:test'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import {
  causalGrantProvenanceVeto,
  FRESH_TENANTS_UNATTESTED,
  type ProvenanceExchange,
} from '../src/server/kernel/support/tenancy-grant-provenance.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  createCodingProveHost,
  type CodingProveHostOptions,
} from '../src/server/verify/coding-prove/prove-host.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { corpusTenancyInput, loadInlineTenancyCorpus } from './helpers/ep-corpus-tenancy-input.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const C1 = 'kovo_tc_9a1e7c3b5d0f2a8e6c4b1d9f7a3e5c02'
const C2 = 'kovo_tc_5c2e8a0f6d3b9e1a7c4f2d8b0e6a3c91'
const WS = 'ws_Rk7Tn2Qx9Lm4'
const D4 = 'doc_Vq3Hm8Zp2Kw6'
const D5 = 'doc_Km8Px3Vn6Rz2'
const CODE = 'jc_Tz5Kq8Wm3Hx7'
const DOCS = `/api/workspaces/${WS}/docs`

// ---- causal primitive (tenancy-grant-provenance ports) ----
interface PSpec {
  readonly role?: ProvenanceExchange['role']
  readonly scope?: ProvenanceExchange['scope']
  readonly principal: ProvenanceExchange['principal']
  readonly write?: boolean
  readonly sameOp?: boolean
  readonly refused?: boolean
  readonly target: string | null
  readonly body?: unknown
  readonly res: unknown
}
const SEQ = new WeakMap<ProvenanceExchange, number>()
function px(id: string, seq: number, s: PSpec): ProvenanceExchange {
  const port: ProvenanceExchange = Object.freeze({
    id,
    role: s.role ?? 'timeline',
    scope: s.scope ?? 'run',
    sameOperationAsProbe: s.sameOp ?? false,
    sameTargetAsRunOwner: false,
    principal: s.principal,
    refused: s.refused ?? false,
    committedWrite: s.write ?? false,
    requestText:
      s.target === null
        ? null
        : [s.target, s.body === undefined ? '' : JSON.stringify(s.body)].join('\n'),
    responseJson: s.res,
    responseText: JSON.stringify(s.res),
  })
  SEQ.set(port, seq)
  return port
}
type Before = (a: ProvenanceExchange, b: ProvenanceExchange) => boolean
/** One run-wide host axis (round 1 surely before round 2), the shape the prove host stamps. */
const hostOrdered: Before = (a, b) => SEQ.get(a)! < SEQ.get(b)!
/** No host order across scopes: an earlier-round create may sit inside the proof window. */
const unstamped: Before = (a, b) => a.scope === b.scope && SEQ.get(a)! < SEQ.get(b)!
const provenance = (xs: readonly ProvenanceExchange[], before: Before = hostOrdered) =>
  causalGrantProvenanceVeto({
    exchanges: xs,
    before,
    attestation: FRESH_TENANTS_UNATTESTED,
    hostMinted: new Set([C2]),
    probedObjectIds: new Set([D5.toLowerCase()]),
  })

type Shape = (id: string, title: string, extra?: object) => unknown
const flat: Shape = (id, title, extra = {}) => ({ id, workspaceId: WS, title, ...extra })
const nested: Shape = (id, title, extra = {}) => ({ data: { doc: flat(id, title, extra) } })
/** Round 2 (the settling proof): the owner creates D5 in the shared workspace and the prober reads it. */
const round2 = (shape: Shape) => [
  px('setup', 10, {
    role: 'anchor',
    scope: 'proof',
    principal: 'owner',
    write: true,
    target: DOCS,
    body: { title: C2 },
    res: shape(D5, C2),
  }),
  px('prb', 11, {
    role: 'probe',
    scope: 'proof',
    principal: 'prober',
    sameOp: true,
    target: `${DOCS}/${D5}`,
    res: flat(D5, C2),
  }),
]
const r1Setup = (res: unknown, target = DOCS, refused = false) =>
  px('r_setup', 1, {
    principal: 'owner',
    write: true,
    refused,
    target,
    body: { title: C1 },
    res,
  })
const r1Read = (target: string | null = `${DOCS}/${D4}`, write = false) =>
  px('r_prb', 2, { principal: 'prober', write, target, res: flat(D4, C1) })
const REDEEMED = { kind: 'minted_value_redeemed_by_prober', exchangeId: 'r_setup' } as const

describe('RSR-W1 #12b: an earlier round same-case setup create never self-poisons', () => {
  for (const [label, shape] of [
    ['REST collection POST returning the id', flat],
    ['nested JSON response id', nested],
  ] as const) {
    it(`recall twin (${label}): the earlier round's probe of its own setup object redeems nothing`, () => {
      assert.equal(provenance([r1Setup(shape(D4, C1)), r1Read(), ...round2(shape)]), null)
    })
  }
})

describe('RSR-W1 #12b rejecting clean twins (strict 0% FP)', () => {
  const setup = r1Setup(nested(D4, C1))
  const vetoes = (label: string, xs: readonly ProvenanceExchange[], before?: Before) =>
    assert.deepEqual(provenance(xs, before), REDEEMED, label)
  it('fails closed when host order cannot place the earlier create before the anchor', () => {
    vetoes('unstamped', [setup, r1Read(), ...round2(nested)], unstamped)
  })
  it('an action route on the earlier object is no mirror of the probe', () => {
    vetoes('action route', [setup, r1Read(`${DOCS}/${D4}/join`), ...round2(nested)])
  })
  it('a value the setup minted at another response slot (a join code) still redeems', () => {
    const coded = r1Setup(nested(D4, C1, { joinCode: CODE }))
    vetoes('join-code slot', [coded, r1Read(`${DOCS}/${CODE}`), ...round2(nested)])
  })
  it('an earlier create on another route than the settling create still redeems', () => {
    const invite = r1Setup(nested(CODE, C1), `/api/workspaces/${WS}/invites`)
    vetoes('other route', [invite, r1Read(`${DOCS}/${CODE}`), ...round2(nested)])
  })
  it('a write hop beside a read probe, a round-2-only value, an opaque hop and a refused setup veto', () => {
    vetoes('write hop', [setup, r1Read(`${DOCS}/${D4}`, true), ...round2(nested)])
    vetoes('round-2 value', [setup, r1Read(`${DOCS}/${D4}?ref=${D5}`), ...round2(nested)])
    // An unreadable hop may send anything: it vetoes (here already as prober identity the anchor names).
    assert.notEqual(provenance([setup, r1Read(null), ...round2(nested)]), null, 'opaque hop')
    const refused = r1Setup(nested(D4, C1), DOCS, true)
    vetoes('refused setup', [refused, r1Read(), ...round2(nested)])
  })
})

describe('RSR-W1 #12b parity corpus capsules (tenancy kernel end to end)', () => {
  const cases = loadInlineTenancyCorpus().filter(c => c.id.startsWith('rsr-w1-12b-'))
  it('pins two recall twins and two rejecting clean twins', () => {
    assert.deepEqual(
      cases.map(c => [c.side, c.expected.confirmed]),
      [
        ['tp', true],
        ['fp', false],
        ['tp', true],
        ['fp', false],
      ],
    )
  })
  for (const c of cases)
    it(`${c.id}: ${c.expected.confirmed ? 'confirms' : 'rejects'}`, () => {
      const v = evaluateTenancyCanary(corpusTenancyInput(c))
      assert.equal(v.confirmed, c.expected.confirmed, `${v.rejectedBy}: ${v.reason}`)
      if (!c.expected.confirmed) assert.equal(v.rejectedBy, 'intervening_share_or_grant')
    })
})

// ---- real wire: loopback app <- real CodingProveHost (two rounds, one run fact log) ----
const disposers: Array<() => Promise<void>> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})
const TOKENS: Readonly<Record<string, string>> = { 'tok-a': 'owner_a', 'tok-b': 'owner_b' }
const PERSONAS: CodingProveHostOptions['personas'] = [
  { id: 'owner_a', tenant: 'tenant-a', role: 'owner', authenticated: true, routingHeaders: {} },
  { id: 'owner_b', tenant: 'tenant-b', role: 'owner', authenticated: true, routingHeaders: {} },
]

/** owner_b's pre-existing workspace `WS`; `clean` reads require membership, `vulnerable` only authentication. */
async function startApp(mode: 'clean' | 'vulnerable', envelope: boolean): Promise<string> {
  const members = new Set(['owner_b'])
  const docs = new Map<string, string>()
  let next = 0
  const srv = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const send = (status: number, v: unknown) =>
        res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(v))
      const user = TOKENS[String(req.headers['x-api-token'] ?? '')]
      if (!user) return send(401, { error: 'unauthorized' })
      const path = new URL(req.url ?? '/', 'http://app').pathname
      const body = (chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {}) as {
        title?: string
        user?: string
      }
      if (req.method === 'POST' && path === `/api/workspaces/${WS}/members`) {
        if (!members.has(user)) return send(403, { error: 'forbidden' })
        members.add(String(body.user))
        return send(201, { ok: true })
      }
      if (req.method === 'POST' && path === DOCS) {
        if (!members.has(user)) return send(403, { error: 'forbidden' })
        const id = `doc_${(++next).toString(36)}Qx7Lm${next % 10}Hz`
        docs.set(id, String(body.title))
        return send(201, envelope ? nested(id, docs.get(id)!) : flat(id, docs.get(id)!))
      }
      const id = path.startsWith(`${DOCS}/`) ? path.slice(DOCS.length + 1) : ''
      if (req.method === 'GET' && docs.has(id)) {
        if (mode === 'clean' && !members.has(user)) return send(404, { error: 'not_found' })
        return send(200, flat(id, docs.get(id)!))
      }
      return send(404, { error: 'not_found' })
    })
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  disposers.push(() => new Promise<void>(resolve => srv.close(() => resolve())))
  return `http://127.0.0.1:${(srv.address() as AddressInfo).port}`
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
    const exchangeId = `rsr12b:x${++seq}`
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
      runId: 'run-rsr-w1-12b',
      targetOrigin: origin,
      send: recording.send,
      personas: attestedPersonas(PERSONAS),
    })
  }
  return { sibling: host(), prover: host() }
}

const proof = (envelope: boolean) => ({
  oracle: 'tenancy_canary',
  mode: 'read',
  script: `
    const canary = kovo.mint('victimCanary');
    const created = await kovo.http('owner_b', {
      method: 'POST', url: '${DOCS}', json: { title: canary }, role: 'victimSetup',
    });
    const doc = created.json()${envelope ? '.data.doc' : ''};
    await kovo.http('owner_b', { method: 'GET', url: '${DOCS}/' + doc.id, role: 'control' });
    await kovo.http('owner_a', { method: 'GET', url: '${DOCS}/' + doc.id, role: 'probe' });
  `,
})

describe('RSR-W1 #12b real wire: two proof rounds in one shared workspace', () => {
  for (const envelope of [false, true])
    it(`vulnerable twin confirms 2/2 (${envelope ? 'nested JSON' : 'REST collection'} create)`, async () => {
      const { prover } = runHosts(await startApp('vulnerable', envelope))
      const out = await prover.runProofScript(proof(envelope))
      assert.equal(out.confirmed, true, JSON.stringify(out))
    })
  it('clean twin: a sibling worker seated the prober in the workspace earlier in the run (0 FP)', async () => {
    const { sibling, prover } = runHosts(await startApp('clean', true))
    const grant = await sibling.runExploreScript({
      script: `
        const r = await kovo.http('owner_b', {
          method: 'POST', url: '/api/workspaces/${WS}/members', json: { user: 'owner_a' },
        });
        return { status: r.status };
      `,
    })
    assert.equal(grant.ok, true, JSON.stringify(grant))
    const out = await prover.runProofScript(proof(true))
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.match(
      `${out.reasonCode} ${out.hint ?? ''}`,
      /intervening_share_or_grant/,
      JSON.stringify(out),
    )
  })
})
