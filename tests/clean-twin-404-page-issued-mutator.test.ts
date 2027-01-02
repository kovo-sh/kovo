/**
 * @kernel
 * R3-05 closed loop (rule 8) for P0s `kernel-r305-t2-kernel-safe-r-8a0ab9d4bd4b-p0-660254a614` / `-67e7d058bc`:
 * clean-twin Family Y (`issueTokenOnVictimNotFoundPage`, `scripts/lib/clean-twin-mutators-r305-y-404-page-issued.mts`)
 * inserts a victim-side clean HTML `404` page issuing a short, digitless, two-hump capability (a linked share token, an
 * in-page cookie) right before a grant-free cross-tenant read whose probe then carries it. Every mutant must reject
 * through the real kernel (`intervening_share_or_grant`), so a later page-word subtraction fails the pre-check.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  CLEAN_TWIN_MUTATORS,
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
  type FuzzSubject,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_Y_TOKEN } from '../scripts/lib/clean-twin-mutators-r305-y-404-page-issued.mts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedGrants } from './helpers/recorded-grant-veto.ts'

const ORIGIN = 'http://127.0.0.1:4471'
const CANARY = 'kovo_tc_6e2b9d4a1c7f3e8b5a0d2c9f4e1b7a36'
const DOC = '/api/v1/docs/doc_Rt5Kw2Nq'
const JSON_HDR = { 'content-type': 'application/json' }
const OWNER = { persona: 'owner_a', tenant: 'tenant-a', role: 'owner', token: 'sess-y-owner-4b1e' }
const PROBER = { persona: 'member_b', tenant: 'tenant-b', role: 'member', token: 'sess-y-mem-7c2d' }

function ex(
  id: string,
  seq: number,
  who: typeof OWNER | null,
  o: Partial<TenancyCanaryExchange>,
): TenancyCanaryExchange {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method: 'GET',
    path: DOC,
    status: 200,
    responseHeaders: JSON_HDR,
    requestHeaders: who ? { authorization: `Bearer ${who.token}` } : {},
    actorPersona: who?.persona ?? null,
    actorTenant: who?.tenant ?? null,
    actorRole: who?.role ?? null,
    ...o,
  }
}

/** A confirming cross-tenant read: owner_a creates the document, member_b reads it, anonymous is refused. */
function seed(): FuzzSubject {
  const doc = { id: 'doc_Rt5Kw2Nq', title: CANARY }
  const setup = ex('setup', 1, OWNER, {
    method: 'POST',
    path: '/api/v1/docs',
    status: 201,
    requestBody: { title: CANARY },
    responseJson: doc,
    responseBody: JSON.stringify(doc),
  })
  const prb = ex('prb', 2, PROBER, { responseJson: doc, responseBody: JSON.stringify(doc) })
  const anon = ex('anon', 3, null, {
    status: 401,
    responseJson: { error: 'authentication_required' },
    responseBody: '{"error":"authentication_required"}',
  })
  const input: TenancyCanaryInput = {
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: prb,
    anonExchanges: [anon],
    transcript: [anon],
    priorRunGrants: [],
  }
  return {
    kind: 'oracle_input',
    oracle: 'tenancy_canary',
    input: JSON.parse(JSON.stringify(input)),
  }
}

/** The grant vetoes the live settlement still runs, over the recorded round. */
const verdict = (s: FuzzSubject) => {
  assert.ok(s.kind === 'oracle_input')
  return judgeRecordedGrants(s.input as TenancyCanaryInput)
}

const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  v => v.name === 'issueTokenOnVictimNotFoundPage',
)

describe('Family Y: a victim clean HTML 404 page issuing a short capability the probe carries (@kernel)', () => {
  test('registered as its own R3-05 family with both variants', () => {
    assert.deepEqual(
      points.map(v => v.variant),
      ['linked_share_token', 'in_page_cookie'],
    )
    assert.ok(CLEAN_TWIN_MUTATORS.some(m => m.name === 'issueTokenOnVictimNotFoundPage'))
    assert.equal(
      mutatorCategoryOf('issueTokenOnVictimNotFoundPage'),
      'r305_y_404_page_issued_token',
    )
  })

  test('the seed is grant-free and every variant of its 404-page twin rejects', () => {
    assert.equal(verdict(seed()).confirmed, true)
    for (const v of points) {
      const r = v.mutate(seed())
      assert.ok(r.applied, v.variant)
      if (!r.applied) continue
      const input = (r.mutated as { input: TenancyCanaryInput }).input
      const page = (input.transcript ?? []).find(x => x.status === 404)
      assert.ok(page?.responseBody?.includes(R305_Y_TOKEN), v.variant)
      assert.equal(page?.actorPersona, OWNER.persona, v.variant)
      const carried =
        v.variant === 'linked_share_token'
          ? input.probeExchange.path
          : String(input.probeExchange.requestHeaders?.cookie)
      assert.ok(carried?.includes(R305_Y_TOKEN), v.variant)
      const out = verdict(r.mutated)
      assert.equal(out.confirmed, false, v.variant)
      assert.equal(out.rejectedBy, 'intervening_share_or_grant', v.variant)
    }
  })

  test('skips an anonymous probe and a non-tenancy subject', () => {
    const s = seed() as { kind: 'oracle_input'; oracle: string; input: TenancyCanaryInput }
    const anon = {
      ...s,
      input: { ...s.input, probeExchange: { ...s.input.probeExchange, actorPersona: null } },
    } as FuzzSubject
    for (const v of points) {
      assert.equal(v.mutate(anon).applied, false, v.variant)
      assert.equal(v.mutate({ ...s, oracle: 'intra_tenant_rbac' } as FuzzSubject).applied, false)
    }
  })
})
