// @kernel
/**
 * R3-05 P0 5c0bea370186 (`victimRecordEcho`, Rung-1, < 5s, zero LLM, defensive clean-twin QA): the P28-K1 echo
 * exemption clears a short decimal route id (`GET /api/v1/roles/1/permissions`) that only echoes the victim record
 * (`productId: 1`). Its request-plane scan used to read raw text only, while the prober-side sighting (`sideOf` /
 * `proberIdSighting`) reads every parsed JSON scalar: a prober request body spelling the id off canon (`{"roleId": 1e0}`)
 * parsed to `1` for the sighting but was invisible to the echo scan, so the id was classed an echo and the nested read
 * cleared a cross-tenant proof the prober itself was tied to. Every parsed request scalar now counts on both sides.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import { PARAMETERIZED_MUTATOR_VARIANTS } from '../scripts/lib/clean-twin-mutator.mts'
import {
  corpusTenancyInput,
  loadInlineTenancyCorpus,
  type PinnedCorpusCase,
} from './helpers/ep-corpus-tenancy-input.ts'
import {
  pinnedCase,
  pinnedVerdict,
  pinSignature,
  reachViaOf,
  variantOf,
} from './helpers/pinned-case-variant.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const FP = 'p28-k1-request-json-numeral-5c0bea370186-fp'
const pin = loadInlineTenancyCorpus().find(x => x.id === FP)!
const pinOf = (c: PinnedCorpusCase) => c.tenancyPin as Record<string, unknown>

/** The pin with the prober's search body re-spelled `raw` (`null`: the search dropped from the run). */
function withSearch(raw: string | null): PinnedCorpusCase {
  const p = pinOf(pin)
  if (raw !== null) return { ...pin, tenancyPin: { ...p, rawRequestBodies: { a_search: raw } } }
  return {
    ...pin,
    exchanges: pin.exchanges.filter(x => x.id !== 'a_search'),
    tenancyPin: {
      ...p,
      rawRequestBodies: {},
      priorRunGrants: ['admin_read'],
      seq: { entitled: 1, admin_read: 3, prb: 4, denied: 5 },
      hostOrder: { entitled: [1, 2], admin_read: [5, 6], prb: [7, 8], denied: [9, 10] },
    },
  }
}
const verdict = (c: PinnedCorpusCase) => judgeRecordedTenancy(corpusTenancyInput(c))

describe('5c0bea370186: a prober request numeral that parses to the route id is no victim-record echo', () => {
  it('the rejecting pin vetoes and its prober-request-free twin confirms (now an open policy, Tier 2)', () => {
    assert.equal(pin.side, 'fp')
    const v = verdict(pin)
    assert.equal(v.confirmed, false, `${v.rejectedBy}: ${v.reason}`)
    assert.equal(v.rejectedBy, 'effect_policy_open')
    const twin = verdict(withSearch(null))
    assert.equal(twin.rejectedBy, 'effect_policy_open', `twin: ${twin.rejectedBy}: ${twin.reason}`)
    const sig = JSON.parse(
      readFileSync(join(import.meta.dirname, 'parity', 'pin-signatures', `${FP}.json`), 'utf8'),
    ) as { id: string; signature: string }
    assert.deepEqual([sig.id, sig.signature], [FP, 'tenancy_canary/intervening_share_or_grant'])
  })

  it('every wire spelling of the same scalar (body, nested, array) keeps vetoing', () => {
    for (const raw of [
      '{"roleId": 1}',
      '{"roleId": 1.0}',
      '{"roleId": 1e0}',
      '{"roleId": 10e-1}',
      '{"roleId": 0.1e1}',
      '{"filter": {"roles": [1E+0]}}',
      // R3-05 review: a parsed JSON key or path-shaped string leaf whose raw spelling hides the id behind a `\u` escape.
      '{"ref": "/api/v1/roles/\\u0031"}',
      '{"ref": "roles\\u002f1"}',
      '{"\\u0031": true}',
    ]) {
      const v = verdict(withSearch(raw))
      assert.equal(v.confirmed, false, `${raw}: confirmed`)
      assert.equal(v.rejectedBy, 'effect_policy_open', `${raw}: ${v.reason}`)
    }
  })

  it('a request numeral of another scalar ties nothing: the echo exemption still confirms (now an open policy, Tier 2)', () => {
    const v = verdict(withSearch('{"roleId": 2e0}'))
    assert.equal(v.rejectedBy, 'effect_policy_open', `${v.rejectedBy}: ${v.reason}`)
  })
})

describe('closed loop: Family A1 `nested_read_prober_numeral` / `nested_read_owner_served_prober_profile` mutators', () => {
  for (const variant of ['nested_read_prober_numeral', 'nested_read_owner_served_prober_profile'])
    it(`${variant} turns the confirming echo-exempt round into a rejected clean twin`, () => {
      const base = withSearch(null)
      const seedCase: PinnedCorpusCase = {
        ...base,
        exchanges: base.exchanges.filter(x => x.id !== 'admin_read'),
        tenancyPin: {
          ...pinOf(base),
          priorRunGrants: [],
          seq: { entitled: 1, prb: 4, denied: 5 },
          hostOrder: { entitled: [1, 2], prb: [7, 8], denied: [9, 10] },
        },
      }
      const seed = {
        kind: 'oracle_input' as const,
        oracle: 'tenancy_canary',
        input: corpusTenancyInput(seedCase),
      }
      assert.equal(evaluateFuzzSubject(seed).rejectedBy, 'effect_policy_open', 'seed must confirm')
      const point = PARAMETERIZED_MUTATOR_VARIANTS.find(v => v.variant === variant)
      assert.ok(point, 'variant registered')
      const r = point.mutate(seed)
      assert.ok(r.applied, r.applied ? '' : r.reason)
      const v = evaluateFuzzSubject(r.mutated)
      assert.equal(v.confirmed, false, 'mutant confirmed')
      assert.equal(v.rejectedBy, 'unauth_probe_not_credential_free')
    })
})

describe('P35 pin 2: a victim-record id on the owner-served target path is an echo, never on a non-target prober plane', () => {
  const FP2 = 'r305-p35-pulse34-prober-me-short-id-fp'
  const pin2 = pinnedCase(FP2)
  const twin = variantOf(pin2, ['me'])
  const reader = (who: string) => (e: PinnedCorpusCase['exchanges'][number]) =>
    e.id === 'admin_read' ? { ...e, persona: who } : e
  const veto = (label: string, c: PinnedCorpusCase) => {
    const v = pinnedVerdict(c)
    assert.equal(v.confirmed, false, `${label}: confirmed`)
    assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.reason}`)
  }

  it("FP: the prober's own `/me -> {id: 4}` keeps `/roles/4/permissions` linked (owner- or third-tenant reader)", () => {
    assert.deepEqual([pin2.side, pin2.expected.confirmed], ['fp', false])
    assert.deepEqual(pinSignature(FP2), {
      id: FP2,
      signature: 'tenancy_canary/intervening_share_or_grant',
    })
    veto('owner-tenant reader', pin2)
    const third = pinnedVerdict(variantOf(pin2, [], reader('org_c_admin')))
    assert.equal(third.confirmed, false, 'third-tenant reader')
    assert.equal(reachViaOf(third), 'identity_overlap')
  })

  it('TP: with no `/me`, the probe and its anonymous control naming the owner-served `/docs/4` tie nothing (now an open policy, Tier 2)', () => {
    for (const c of [twin, variantOf(twin, [], reader('org_c_admin'))]) {
      const v = pinnedVerdict(c)
      assert.equal(v.rejectedBy, 'effect_policy_open', `${v.rejectedBy}: ${v.reason}`)
    }
  })

  it('FP: a personalized probe body or a probe header carrying the id is no target plane', () => {
    const probe = (o: object) => variantOf(twin, [], e => (e.id === 'prb' ? { ...e, ...o } : e))
    const body = pin2.exchanges.find(e => e.id === 'prb')!.body.replace('}', ', "viewer": 4}')
    veto('personalized probe body', probe({ body }))
    veto('probe header', probe({ requestHeaders: { 'x-role-id': '4' } }))
  })
})

describe('P0 03b9821b49 / a5625160a8: only the probe target is a victim plane, never another owner-served target', () => {
  const FP4 = 'r305-p35-pr1-owner-served-prober-profile-8e5b9425ae10-fp'
  const pin4 = pinnedCase(FP4)
  const third = (c: PinnedCorpusCase) =>
    variantOf(c, [], e => (e.id === 'admin_read' ? { ...e, persona: 'org_c_admin' } : e))

  it("FP: the prober's own `/users/4` the owner was served too keeps `/roles/4/permissions` linked (either reader)", () => {
    assert.deepEqual([pin4.side, pin4.expected.confirmed], ['fp', false])
    assert.deepEqual(pinSignature(FP4), {
      id: FP4,
      signature: 'tenancy_canary/intervening_share_or_grant',
    })
    const owner = pinnedVerdict(pin4)
    assert.equal(owner.confirmed, false, 'owner-tenant reader: confirmed')
    assert.equal(owner.rejectedBy, 'effect_policy_open', owner.reason)
    const tp = pinnedVerdict(third(pin4))
    assert.equal(tp.confirmed, false, 'third-tenant reader: confirmed')
    assert.equal(reachViaOf(tp), 'identity_overlap')
  })

  it('TP: the clean twin (no prober profile hop) confirms with either reader (now an open policy, Tier 2)', () => {
    for (const c of [variantOf(pin4, ['me']), third(variantOf(pin4, ['me']))]) {
      const v = pinnedVerdict(c)
      assert.equal(v.rejectedBy, 'effect_policy_open', `${v.rejectedBy}: ${v.reason}`)
    }
  })
})
