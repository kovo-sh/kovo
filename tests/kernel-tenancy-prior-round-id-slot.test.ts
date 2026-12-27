// @kernel
/**
 * TENANCY-PRIOR-ROUND-ID-SLOT (R3-05). Rung-1 (<3s, zero LLM) through the real `evaluateTenancyCanary` (victim
 * `principal_b` / tenant-b, prober `principal_a` / tenant-a) with non-decimal (UUID / ObjectId) object ids. An earlier round
 * minted victim object `X` and the prober read it through the probe's own operation; that earlier probe carried `X`,
 * which the victim's round-1 create issued, so it read as a redeemer and vetoed the fresh round on `V` as
 * `intervening_share_or_grant`. `priorRoundIdSlot` mirrors H2's `isPriorRoundProbe` exemption: only a run-wide hop on a
 * strictly earlier object id of `V`'s role is exempt. Every grant / share touching `V`, every in-round or post-anchor hop
 * and every hop the wire cannot prove distinct still vetoes.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { type TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4493'
const C1 = 'kovo_tc_9d4b7e2a6c1f8e3b5a0d7c9e2f4b6a81'
const C2 = 'kovo_tc_5e8a1c3f7b2d9e6a4c0f8b1d3e7a9c25'
const X = '3f2a9c1e-7b4d-4e8a-9c1f-2d3e4f5a6b7c'
const V = '9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d'
const S1 = 'shr9Xk2mQ7zLp4'
const JSON_HDR = { 'content-type': 'application/json' }
const PERSONAS = {
  principal_b: 'tenant-b',
  principal_a: 'tenant-a',
} as const
type Persona = keyof typeof PERSONAS
type Over = Partial<TenancyCanaryExchange>

function ex(id: string, fl: number, persona: Persona | null, o: Over): TenancyCanaryExchange {
  const json = o.responseJson
  return {
    exchangeId: id,
    seq: fl,
    factLogSeq: fl,
    origin: ORIGIN,
    method: 'GET',
    path: '/',
    status: 200,
    responseHeaders: JSON_HDR,
    credentialFingerprint: persona ? `fp_${persona}` : null,
    actorPersona: persona,
    actorTenant: persona ? PERSONAS[persona] : null,
    actorRole: persona ? 'user' : null,
    ...(json !== undefined ? { responseBody: JSON.stringify(json) } : {}),
    ...o,
    requestHeaders: {
      ...(persona ? { 'persona-vault': `pv_${persona}_4f1c9a2e` } : {}),
      ...o.requestHeaders,
    },
  }
}
const create = (id: string, fl: number, resp: object, o: Over = {}) =>
  ex(id, fl, 'principal_b', {
    method: 'POST',
    path: '/api/docs',
    requestHeaders: JSON_HDR,
    requestBody: JSON.stringify({ title: 'quarterly' }),
    responseJson: resp,
    ...o,
  })
/** Round 1: the victim mints `X`; the prober's same-operation probe reads it (the earlier round's cross-tenant probe). */
const r1Create = (resp: object = { id: X, note: C1 }, o: Over = {}) =>
  create('r1_create', 9, resp, o)
const r1Probe = (slot = X, resp: object = { id: X, note: C1 }, o: Over = {}, fl = 11) =>
  ex('r1_probe', fl, 'principal_a', { path: `/api/docs/${slot}`, responseJson: resp, ...o })

function verdict(
  prior: readonly TenancyCanaryExchange[],
  o: { anchor?: object; vid?: string; transcript?: readonly TenancyCanaryExchange[] } = {},
) {
  const vid = o.vid ?? V
  const obj = o.anchor ?? { id: vid, note: C2 }
  const path = `/api/docs/${vid}`
  const setup = create('setup', 20, obj)
  return judgeRecordedTenancy({
    mode: 'read',
    victimCanary: C2,
    hostMintLedger: [
      {
        canary: C1,
        ownerPersona: 'principal_b',
        ownerTenant: 'tenant-b',
        purpose: 'victim_seed',
        mintedInExchangeId: 'r1_create',
      },
      {
        canary: C2,
        ownerPersona: 'principal_b',
        ownerTenant: 'tenant-b',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    beforeReadExchange: setup,
    probeExchange: ex('prb', 22, 'principal_a', { path, responseJson: obj }),
    anonExchanges: [
      ex('anon', 23, null, { path, status: 401, responseJson: { error: 'unauthorized' } }),
    ],
    transcript: o.transcript ?? [],
    priorRunGrants: prior,
  })
}
type Verdict = ReturnType<typeof verdict>
const confirms = (label: string, v: Verdict) =>
  assert.equal(v.confirmed, true, `${label}: ${v.rejectedBy} (${v.reason})`)
/** `handle`: the veto must be the victim-issued handle veto (not another rejecter masking the pin). */
const vetoes = (label: string, v: Verdict, handle = false) => {
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'intervening_share_or_grant', `${label}: ${v.reason}`)
  if (handle) assert.ok(v.reason.includes('victim-issued handle'), `${label}: ${v.reason}`)
}

describe('a prior-round probe of a strictly earlier victim object is no grant (non-decimal ids)', () => {
  it('confirms: UUID ids, the earlier probe served its own earlier canary', () => {
    confirms('create only', verdict([r1Create()]))
    confirms('create + prior-round probe', verdict([r1Create(), r1Probe()]))
  })

  it('confirms: ObjectId-style hex ids keyed identically on the anchor, the mint and the hop', () => {
    const x = '65a1f2c3d4e5f60718293a4b',
      vid = '65a1f9e8d7c6b50413273c9d'
    const prior = [r1Create({ id: x, note: C1 }), r1Probe(x, { id: x, note: C1 })]
    confirms('objectid', verdict(prior, { vid, anchor: { id: vid, note: C2 } }))
  })
})

describe('grants touching the current object and unprovable hops still veto (0 FP)', () => {
  it('vetoes: a prior-round or in-round victim grant / share on the current object', () => {
    const share = (id: string, fl: number) =>
      ex(id, fl, 'principal_b', {
        method: 'POST',
        path: `/api/docs/${V}/share`,
        requestHeaders: JSON_HDR,
        requestBody: JSON.stringify({ email: 'principal_a@tenant-a.test', role: 'viewer' }),
        responseJson: { ok: true, grant: S1 },
        isShareOrGrantMutation: true,
      })
    vetoes('prior-round share on vid', verdict([r1Create(), r1Probe(), share('r1_share', 12)]))
    vetoes(
      'in-round share on vid',
      verdict([r1Create(), r1Probe()], { transcript: [share('r2_share', 21)] }),
    )
  })

  it('vetoes: the earlier hop touches the current object', () => {
    const named = { id: X, note: C1, related: V }
    vetoes('hop response names vid', verdict([r1Create(), r1Probe(X, named)]), true)
    const hdr = { requestHeaders: { 'x-ref': V } }
    vetoes('hop header names vid', verdict([r1Create(), r1Probe(X, { id: X, note: C1 }, hdr)]))
  })

  it('vetoes: an in-round or post-anchor prober read of the earlier object', () => {
    const inRound = ex('r2_read', 21, 'principal_a', {
      path: `/api/docs/${X}`,
      responseJson: { id: X, note: C1 },
    })
    vetoes('in-round read', verdict([r1Create()], { transcript: [inRound] }), true)
    vetoes('post-anchor run hop', verdict([r1Create(), r1Probe(X, undefined, {}, 21)]), true)
  })

  it('vetoes: a share token in the slot, or a handle not keyed like the victim id', () => {
    const minted = { id: X, note: C1, ref: S1 }
    const anchor = { id: V, note: C2, ref: 'shr4Lm8qZ2wPx7' }
    vetoes('share token slot', verdict([r1Create(minted), r1Probe(S1, minted)], { anchor }), true)
    const nested = { data: { id: X, note: C1 } }
    vetoes('nested mint', verdict([r1Create(nested), r1Probe(X, nested)]), true)
  })

  it('vetoes: the mint is a share / grant, carried the id, or a round victim hop carries it', () => {
    const flagged = r1Create(undefined, { isShareOrGrantMutation: true })
    vetoes('share-flagged mint', verdict([flagged, r1Probe()]))
    const carried = r1Create(undefined, { requestBody: JSON.stringify({ id: X, title: 'q' }) })
    vetoes('mint request carried x', verdict([carried, r1Probe()]), true)
    const list = ex('r2_list', 21, 'principal_b', {
      path: '/api/docs',
      responseJson: { items: [{ id: X }, { id: V }] },
    })
    vetoes('round victim list carries x', verdict([r1Create(), r1Probe()], { transcript: [list] }))
  })

  it('vetoes: the earlier id is not provably minted by an earlier victim write under the victim id key', () => {
    const keyedElsewhere = r1Create({ ref: X, note: C1 })
    vetoes('mint keys x elsewhere', verdict([keyedElsewhere, r1Probe()]), true)
    vetoes('hop keys x elsewhere', verdict([r1Create(), r1Probe(X, { ref: X, note: C1 })]), true)
    const late = create('r1_create2', 13, { id: X, note: C1 })
    vetoes('keyed mint after the hop', verdict([keyedElsewhere, r1Probe(), late]), true)
    const read = ex('r1_latest', 10, 'principal_b', {
      path: '/api/docs/latest',
      responseJson: { id: X, note: C1 },
    })
    vetoes('a victim read is no mint', verdict([keyedElsewhere, read, r1Probe()]), true)
    const clone = create('r1_clone', 10, { id: X, note: C1 }, { isShareOrGrantMutation: true })
    vetoes('a share-flagged keyed mint', verdict([keyedElsewhere, clone, r1Probe()]))
    vetoes('mint names vid', verdict([r1Create({ id: X, note: C1, next: V }), r1Probe()]))
  })
})
