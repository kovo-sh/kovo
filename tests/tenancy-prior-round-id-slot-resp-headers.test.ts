// @kernel
/**
 * TENANCY-PRIOR-ROUND-ID-SLOT response-header planes (R3-05 P0 fix-forward). Rung-1 (<3s, zero LLM) through the real
 * `evaluateTenancyCanary`. `priorRoundIdSlot` must read EVERY wire plane, response headers included: a mint whose
 * `Location` / `Link` names the current victim object `V`, a round victim hop whose response header names the earlier id
 * `X`, or a prior-round hop whose response header names `V` all touch the current object, so the exemption never applies.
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
const JSON_HDR = { 'content-type': 'application/json' }
const PERSONAS = { principal_b: 'tenant-b', principal_a: 'tenant-a' } as const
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
const withHdr = (h: Record<string, string>): Over => ({ responseHeaders: { ...JSON_HDR, ...h } })
const r1Create = (o: Over = {}) => create('r1_create', 9, { id: X, note: C1 }, o)
const r1Probe = (o: Over = {}) =>
  ex('r1_probe', 11, 'principal_a', {
    path: `/api/docs/${X}`,
    responseJson: { id: X, note: C1 },
    ...o,
  })

function verdict(
  prior: readonly TenancyCanaryExchange[],
  transcript: readonly TenancyCanaryExchange[] = [],
) {
  const obj = { id: V, note: C2 }
  const path = `/api/docs/${V}`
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
    transcript,
    priorRunGrants: prior,
  })
}
type Verdict = ReturnType<typeof verdict>
const confirms = (label: string, v: Verdict) =>
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.rejectedBy} (${v.reason})`)
const vetoes = (label: string, v: Verdict) => {
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.reason}`)
}

describe('prior-round id slot reads response-header planes (0 FP)', () => {
  it('clean twin confirms: the mint Location names only its own earlier id', () => {
    confirms(
      'own location',
      verdict([r1Create(withHdr({ location: `/api/docs/${X}` })), r1Probe()]),
    )
  })

  it('vetoes: the mint ties the current object only through a response header', () => {
    vetoes(
      'mint location vid',
      verdict([r1Create(withHdr({ location: `/api/docs/${V}` })), r1Probe()]),
    )
    const link = withHdr({ link: `</api/docs/${V}>; rel="related"` })
    vetoes('mint link vid', verdict([r1Create(link), r1Probe()]))
  })

  it('vetoes: a round victim hop names the earlier id only on a response header', () => {
    const list = ex('r2_list', 21, 'principal_b', {
      path: '/api/docs',
      responseJson: { items: [] },
      ...withHdr({ link: `</api/docs/${X}>; rel="up"` }),
    })
    vetoes('round link x', verdict([r1Create(), r1Probe()], [list]))
  })

  it('vetoes: the prior-round hop names the current object only on a response header', () => {
    const hop = r1Probe(withHdr({ 'content-location': `/api/docs/${V}` }))
    vetoes('hop content-location vid', verdict([r1Create(), hop]))
  })
})

/** Escaped spellings of an id: fully / separator-only percent-encoded, separator-only JSON unicode-escaped. */
const pctAll = (s: string) => [...s].map(c => `%${c.charCodeAt(0).toString(16)}`).join('')
const pctSep = (s: string) => s.replaceAll('-', '%2D')
const uniSep = (s: string) => s.replaceAll('-', '\\u002d')
/** A raw JSON object text whose `extra` member value is written verbatim (already escaped). */
const rawJson = (o: Record<string, string>, extraKey: string, extra: string) =>
  `${JSON.stringify(o).slice(0, -1)},${JSON.stringify(extraKey)}:"${extra}"}`

describe('prior-round id slot vetoes escaped spellings like raw ones (0 FP)', () => {
  it('clean twin confirms: the mint Location names its own earlier id percent-encoded', () => {
    confirms(
      'own pct location',
      verdict([r1Create(withHdr({ location: `/api/docs/${pctAll(X)}` })), r1Probe()]),
    )
  })

  it('vetoes: the mint body names the current object only JSON unicode-escaped', () => {
    const body = rawJson({ id: X, note: C1 }, 'related', uniSep(V))
    vetoes('mint body uni vid', verdict([r1Create({ responseBody: body }), r1Probe()]))
  })

  it('vetoes: the mint Location / Link names the current object percent-encoded', () => {
    for (const enc of [pctAll, pctSep]) {
      const loc = withHdr({ location: `/api/docs/${enc(V)}` })
      vetoes(`mint location ${enc.name}`, verdict([r1Create(loc), r1Probe()]))
      const link = withHdr({ link: `</api/docs/${enc(V)}>; rel="related"` })
      vetoes(`mint link ${enc.name}`, verdict([r1Create(link), r1Probe()]))
    }
  })

  it('vetoes: a round victim hop names the earlier id only escaped', () => {
    const list = (o: Over) =>
      ex('r2_list', 21, 'principal_b', { path: '/api/docs', responseJson: { items: [] }, ...o })
    for (const enc of [pctAll, pctSep]) {
      const hdr = withHdr({ link: `</api/docs/${enc(X)}>; rel="up"` })
      vetoes(`round link ${enc.name}`, verdict([r1Create(), r1Probe()], [list(hdr)]))
    }
    const body = { responseBody: rawJson({ kind: 'list' }, 'last', uniSep(X)) }
    vetoes('round body uni x', verdict([r1Create(), r1Probe()], [list(body)]))
  })
})
