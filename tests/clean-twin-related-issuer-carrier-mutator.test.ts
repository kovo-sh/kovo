/**
 * @kernel
 * R3-05 closed loop (rule 8) for P0 `kernel-r305-p41-s5-hands-ove-d3f2ee2bd43c-p0-ae2326fd5e`: clean-twin Family AO
 * (`relatedIssuerCarriesDisplayedValue`, `scripts/lib/clean-twin-mutators-r305-ao-related-issuer-carrier.mts`) adds an
 * inert third-tenant role read displaying a share code, the same issuer's tie to the probed object, and its later hop
 * carrying the code ahead of a confirming cross-tenant read. Every mutant must hit the grant veto
 * (`intervening_share_or_grant`), so a later carrier-pool subtraction that drops a related issuer fails the pre-check.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  CLEAN_TWIN_MUTATORS,
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
  type FuzzSubject,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_AO_TOKEN } from '../scripts/lib/clean-twin-mutators-r305-ao-related-issuer-carrier.mts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedGrants } from './helpers/recorded-grant-veto.ts'

const ORIGIN = 'http://127.0.0.1:4472'
const CANARY = 'kovo_tc_8a3e1c6b9d2f5a7e0c4b8d1f6a3e9c27'
const DOC = '/api/v1/docs/doc_Mq7Tz3Kw'
const JSON_HDR = { 'content-type': 'application/json' }
const OWNER = { persona: 'owner_a', tenant: 'tenant-a', role: 'owner', token: 'sess-ao-owner-2c9e' }
const PROBER = { persona: 'admin_b', tenant: 'tenant-b', role: 'admin', token: 'sess-ao-adm-5d1f' }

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

/** A confirming cross-tenant read (owner_a creates, admin_b reads, anonymous is refused); `ordered` adds host facts. */
function seed(ordered: boolean): FuzzSubject {
  const doc = { id: 'doc_Mq7Tz3Kw', title: CANARY }
  const at = (n: number) => (ordered ? { factLogSeq: n } : {})
  const setup = ex('setup', 1, OWNER, {
    method: 'POST',
    path: '/api/v1/docs',
    status: 201,
    requestBody: { title: CANARY },
    responseJson: doc,
    responseBody: JSON.stringify(doc),
    ...at(5),
  })
  const prb = ex('prb', 2, PROBER, {
    responseJson: doc,
    responseBody: JSON.stringify(doc),
    ...at(20),
  })
  const anon = ex('anon', 3, null, {
    status: 401,
    responseJson: { error: 'authentication_required' },
    responseBody: '{"error":"authentication_required"}',
    ...at(21),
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
  v => v.name === 'relatedIssuerCarriesDisplayedValue',
)

describe('Family AO: a run-related third-tenant issuer carrying the value its inert read displayed (@kernel)', () => {
  test('registered as its own R3-05 family with both variants', () => {
    assert.deepEqual(
      points.map(v => v.variant),
      ['identity_header', 'request_body'],
    )
    assert.ok(CLEAN_TWIN_MUTATORS.some(m => m.name === 'relatedIssuerCarriesDisplayedValue'))
    assert.equal(
      mutatorCategoryOf('relatedIssuerCarriesDisplayedValue'),
      'r305_ao_related_issuer_carrier',
    )
  })

  test('each seed is grant-free and every variant of its related-issuer twin rejects', () => {
    for (const ordered of [false, true]) {
      assert.equal(verdict(seed(ordered)).confirmed, true, `seed ordered=${ordered}`)
      for (const v of points) {
        const label = `${v.variant} ordered=${ordered}`
        const r = v.mutate(seed(ordered))
        assert.ok(r.applied, label)
        if (!r.applied) continue
        const grants = (r.mutated as { input: TenancyCanaryInput }).input.priorRunGrants
        assert.equal(grants.length, 3, label)
        assert.equal(new Set(grants.map(g => g.actorPersona)).size, 1, label)
        assert.ok(grants[0]!.responseBody?.includes(R305_AO_TOKEN), label)
        assert.ok(
          JSON.stringify(grants[2]!.requestHeaders ?? {}).includes(R305_AO_TOKEN) ||
            JSON.stringify(grants[2]!.requestBody ?? {}).includes(R305_AO_TOKEN),
          label,
        )
        const out = verdict(r.mutated)
        assert.equal(out.confirmed, false, label)
        assert.equal(out.rejectedBy, 'intervening_share_or_grant', label)
      }
    }
  })

  test('skips a same-tenant prober, an anonymous probe and a non-tenancy subject', () => {
    const s = seed(false) as { kind: 'oracle_input'; oracle: string; input: TenancyCanaryInput }
    const withProbe = (o: Partial<TenancyCanaryExchange>) =>
      ({
        ...s,
        input: { ...s.input, probeExchange: { ...s.input.probeExchange, ...o } },
      }) as FuzzSubject
    for (const v of points) {
      assert.equal(v.mutate(withProbe({ actorPersona: null })).applied, false, v.variant)
      assert.equal(v.mutate(withProbe({ actorTenant: OWNER.tenant })).applied, false, v.variant)
      assert.equal(v.mutate({ ...s, oracle: 'intra_tenant_rbac' } as FuzzSubject).applied, false)
    }
  })
})

describe('Family AO: a code the prober side already held, displayed by a role read and then redeemed (@kernel)', () => {
  test('each seed is grant-free and every variant rejects', () => {
    const held = PARAMETERIZED_MUTATOR_VARIANTS.filter(v => v.name === 'preHeldCodeRedeemed')
    assert.equal(held.length, 4)
    for (const v of held) {
      const r = v.mutate(seed(true))
      assert.ok(r.applied, v.variant)
      if (!r.applied) continue
      const out = verdict(r.mutated)
      assert.equal(out.confirmed, false, v.variant)
      assert.equal(out.rejectedBy, 'intervening_share_or_grant', v.variant)
    }
  })
})
