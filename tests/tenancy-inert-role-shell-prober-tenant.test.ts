// @kernel
/**
 * Post-merge P0 `kernel-r305-kfix-a-prior-gra-80ba11db4665-p0-451b9658d4` (identity non-overlap, Rung-1, < 5s): an
 * owner-side `POST /roles` whose single plain-string value names the reader's own tenant seats that tenant, so the
 * inert-hop exemption must never clear it; the prior-grant veto (`intervening_share_or_grant`) stays. Post-merge P0
 * `178fad32d8` deleted the role-shell exemption: every share-path `POST` create vetoes, an unrelated name included.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { priorRunGrantVeto } from '../src/server/kernel/oracles/tenancy-prior-grant-scope.ts'
import type { OracleExchangeLike } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'

const ORIGIN = 'http://127.0.0.1:49517'
const JSON_HDR = { 'content-type': 'application/json' }
const CANARY = 'kovo_tc_3d9a1f7e2b6c4a8d0e5f1b7c9a2d4e6f'
const DOC = 'doc_Hn7VqKsYb'
const ownerA = { actorPersona: 'principal_a_owner', actorTenant: 'principal-a', actorRole: 'owner' }
const proberB = {
  actorPersona: 'principal_b_owner',
  actorTenant: 'principal-b',
  actorRole: 'owner',
}
type Who = typeof ownerA

function ex(id: string, who: Who, over: Partial<OracleExchangeLike>, body: unknown) {
  return {
    exchangeId: id,
    seq: 5,
    origin: ORIGIN,
    method: 'GET',
    path: '/',
    status: 200,
    ...who,
    requestHeaders: { ...JSON_HDR, authorization: `Bearer parity-irs-${who.actorPersona}` },
    responseHeaders: JSON_HDR,
    responseJson: body,
    responseBody: JSON.stringify(body),
    ...over,
  } satisfies OracleExchangeLike
}
const setup = () =>
  ex(
    'setup',
    ownerA,
    { method: 'POST', path: '/api/v1/docs', requestBody: { title: CANARY }, status: 201, seq: 1 },
    { id: DOC, title: CANARY },
  )
const probe = () =>
  ex('prb', proberB, { path: `/api/v1/docs/${DOC}`, seq: 12 }, { id: DOC, title: CANARY })
const roleCreate = (name: string) =>
  ex(
    'g_role',
    ownerA,
    { method: 'POST', path: '/api/v1/roles', requestBody: { name }, status: 201 },
    { id: 812, name },
  )
function vetoed(run: readonly OracleExchangeLike[]): boolean {
  const v = priorRunGrantVeto(
    { probeExchange: probe(), victimSetupExchange: setup(), priorRunGrants: run },
    { confirmed: true, evidence: {} },
    'principal-a',
  )
  return !v.confirmed && (v as { rejectedBy?: string }).rejectedBy === 'intervening_share_or_grant'
}

describe('a share-path POST create naming the reader (or anyone) is never an inert hop', () => {
  it('178fad32d8: an unrelated role name keeps the prior-grant veto too (fail closed)', () => {
    assert.equal(vetoed([roleCreate('auditor')]), true)
  })
  it('FP pin: a value equal to the reader tenant (any casing) keeps the prior-grant veto', () => {
    for (const name of ['principal-b', 'Principal-B'])
      assert.equal(vetoed([roleCreate(name)]), true, name)
  })
  it('FP pin: a value equal to the reader persona keeps the prior-grant veto', () => {
    assert.equal(vetoed([roleCreate('principal_b_owner')]), true)
  })
})
