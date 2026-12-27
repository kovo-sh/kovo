// @kernel
/**
 * Proof (P1 candidate 2, split-brain): a REST 2xx share write whose body carries the share record next to a refusal
 * error member (the QA-5A51-A "served refusal" shape) may have committed under the C47 admission rule
 * (`mutationMayHaveCommitted`), so the intervening-grant veto must still count it as an effective grant. Clean twins:
 * the same 2xx without the error member is a grant, and a wire 403 refusal is not.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { mutationMayHaveCommitted } from '../src/server/kernel/fact-graph/builder.ts'
import {
  oracleFactId,
  type OracleExchangeLike,
} from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { windowGrantVetoes } from '../src/server/kernel/support/tenancy-prior-grant-scope.ts'
import {
  buildOracleFactGraph,
  isEffectiveGrant,
} from '../src/server/kernel/support/share-grant-visibility.ts'

type Ex = OracleExchangeLike
const ORIGIN = 'http://127.0.0.1:49433'
const JSON_HDR = { 'content-type': 'application/json' }
const ownerA = { actorPersona: 'org_a_owner', actorTenant: 'org-a', actorRole: 'owner' } as const
const memberB = { actorPersona: 'org_b_member', actorTenant: 'org-b', actorRole: 'member' } as const
const ex = (id: string, seq: number, stamps: readonly [number, number], over: Partial<Ex>): Ex => ({
  exchangeId: id,
  seq,
  sentOrder: stamps[0],
  doneOrder: stamps[1],
  origin: ORIGIN,
  method: 'GET',
  path: '/',
  status: 200,
  actorPersona: null,
  actorTenant: null,
  responseHeaders: JSON_HDR,
  ...over,
})
const setup = ex('setup', 10, [1, 2], {
  ...ownerA,
  method: 'POST',
  path: '/api/docs',
  requestHeaders: JSON_HDR,
  requestBody: { title: 'Plan' },
  status: 201,
  responseJson: { id: 'doc_9', title: 'Plan' },
})
const probe = ex('prb', 30, [5, 6], {
  ...memberB,
  path: '/api/docs/doc_9',
  responseJson: { id: 'doc_9', title: 'Plan' },
})
const record = { id: 'sh_1', docId: 'doc_9', granteeId: 'user_b', role: 'viewer' }
const share = (status: number, responseJson: unknown): Ex =>
  ex('share', 20, [3, 4], {
    ...ownerA,
    method: 'POST',
    path: '/api/docs/doc_9/shares',
    requestHeaders: JSON_HDR,
    requestBody: { granteeId: 'user_b', role: 'viewer' },
    status,
    responseJson,
  })
const MIXED = share(200, { ...record, error: { code: 'FORBIDDEN' } })
const CLEAN = share(200, record)
const REFUSED = share(403, { error: { code: 'FORBIDDEN' } })
const factOf = (g: Ex) => buildOracleFactGraph([g]).exchangesById.get(oracleFactId(g))!
const vetoes = (g: Ex): boolean =>
  windowGrantVetoes(
    { probeExchange: probe, victimSetupExchange: setup, priorRunGrants: [] },
    g,
    factOf(g),
    { anchor: setup, end: probe },
    'org-a',
    true,
  )

describe('served-refusal 2xx share write: the grant veto agrees with the C47 commit reading', () => {
  it('clean twin: a plain 2xx share record is an effective, vetoing in-window grant', () => {
    assert.equal(isEffectiveGrant(factOf(CLEAN), CLEAN.isShareOrGrantMutation), true)
    assert.equal(vetoes(CLEAN), true)
  })
  it('clean twin: a wire 403 share refusal never committed and is no grant', () => {
    assert.equal(mutationMayHaveCommitted(factOf(REFUSED)), false)
    assert.equal(isEffectiveGrant(factOf(REFUSED), REFUSED.isShareOrGrantMutation), false)
  })
  it('a 2xx share record beside a FORBIDDEN member may have committed, so it stays an effective grant', () => {
    const f = factOf(MIXED)
    assert.equal(
      mutationMayHaveCommitted(f),
      true,
      'precondition: C47 reads the write as committed',
    )
    assert.equal(isEffectiveGrant(f, MIXED.isShareOrGrantMutation), true)
    assert.equal(vetoes(MIXED), true, 'the possibly-committed share must veto the probe window')
  })
})
