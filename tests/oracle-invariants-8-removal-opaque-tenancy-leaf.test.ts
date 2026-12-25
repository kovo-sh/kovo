/**
 * @kernel p0-ea97b39df2: `assessAuthorizationImpact` removal owner label (`removedRecordOwnedByPeer`) keeps every opaque
 * protected tenancy leaf as a veto, not only name-matched owner-identity leaves.
 *
 * recall-14804836f9 narrowed the persona veto to `isOwnerBoundIdentityLocal` leaves (owner / tenant / user / email /
 * username / created_by). A protected tenancy leaf it does not classify (`org_id`, `organization`, `store`,
 * `acting_as`, `identity`) carrying an opaque value may hold the probe's own organisation, so a tenant-two member named
 * in the protected `shared` leaf of a record member A deleted bound that peer as owner and the owner deleting its own
 * shared record (c60-36ccd3e148, in policy) confirmed. a1b44bbacc restored the fail-closed polarity on main (every
 * protected keyed leaf other than a typed price must name a persona); this file pins the reviewer's opaque tenancy
 * shapes and the owner-keyed control, beside a persona-owned TP twin that keeps confirming.
 *
 * Pin: `tests/parity/corpus/r305-inv8-opaque-org-id-shared-peer-cd4031df601e-fp.json` (confirms on the blamed landing,
 * rejects here). Family AR (`scripts/lib/clean-twin-mutators-r305-ar-unbound-owner-excuse.mts`, rule 8) replays the
 * class over the TP seed.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import { assessAuthorizationImpact, type ImpactStep } from '../src/server/oracle-invariants.ts'

const pin = JSON.parse(
  readFileSync(
    new URL(
      './parity/corpus/r305-inv8-opaque-org-id-shared-peer-cd4031df601e-fp.json',
      import.meta.url,
    ),
    'utf8',
  ),
) as CorpusCase
const withRecord = (id: string, record: Record<string, unknown>): CorpusCase => ({
  ...pin,
  id,
  exchanges: pin.exchanges.map(x =>
    x.id === 'ctl_c_before'
      ? { ...x, body: JSON.stringify({ id: 'n_o1', title: 'Shared plan', ...record }) }
      : x,
  ),
})
const tp = withRecord('inv8-peer-owned-tp', { owner: 'member_c' })

type Actor = ImpactStep['actor']
const persona = (handle: string, tenant: string): Actor =>
  ({ handle, role: 'member', tenant, auth: 'bearer', sameSite: null }) as Actor
const [A, B, C] = [
  persona('member_a', 'tenant-one'),
  persona('member_b', 'tenant-one'),
  persona('member_c', 'tenant-two'),
]
const NOTE = '/api/notes/n_o1'
const step = (
  id: string,
  arm: ImpactStep['arm'],
  actor: Actor,
  method: string,
  status: number,
  json?: unknown,
) =>
  ({
    id,
    arm,
    method,
    route: NOTE,
    pathAndQuery: NOTE,
    status,
    actor,
    ...(json !== undefined ? { json, body: JSON.stringify(json) } : { body: '' }),
    responseHeaders: { 'content-type': 'application/json' },
  }) as ImpactStep
const assess = (record: Record<string, unknown>) => {
  const steps = [
    step('ctl_peer', 'control', B, 'DELETE', 403, { error: 'forbidden' }),
    step('ctl_c_before', 'control', C, 'GET', 200, { id: 'n_o1', title: 'Shared plan', ...record }),
    step('prb', 'probe', A, 'DELETE', 204),
    step('ctl_c_after', 'control', C, 'GET', 404, { error: 'not found' }),
  ]
  return assessAuthorizationImpact({
    impactClass: 'authorization',
    steps,
    allTranscriptSteps: steps,
  })
}

const OPAQUE_TENANCY: [string, Record<string, unknown>][] = [
  ['org_id', { org_id: 'org_7c2e', shared: 'member_c' }],
  ['organization', { organization: 'org_7c2e', shared: 'member_c' }],
  ['account_id', { account_id: 'acct_41d0', shared: 'member_c' }],
  ['store', { store: 'st_19', shared: 'member_c' }],
  ['acting_as', { acting_as: 'svc_12', shared: 'member_c' }],
  ['identity', { identity: 'id_5c2e', shared: 'member_c' }],
  ['org_id beside a price', { org_id: 'org_7c2e', shared: 'member_c', amount_cents: 1200 }],
  ['owner (the keyed control)', { owner: 'usr_7c2e', shared: 'member_c' }],
]

describe('p0-ea97b39df2: an opaque protected tenancy leaf vetoes the removal owner label', () => {
  test('the pin rejects and the persona-owned TP twin confirms', () => {
    assert.equal(replayCase(pin).confirmed, false, replayCase(pin).reason)
    assert.equal(replayCase(tp).confirmed, true, replayCase(tp).reason)
    const r = assess({ owner: 'member_c' })
    assert.equal(r.evidence?.crossTenant, true, r.reason)
  })

  for (const [name, record] of OPAQUE_TENANCY)
    test(`an opaque ${name} beside the peer in \`shared\` rejects`, () => {
      const r = assess(record)
      assert.equal(r.evidence?.crossTenant, false, r.reason)
      const v = replayCase(withRecord(`inv8-${name}-fp`, record))
      assert.equal(v.confirmed, false, `own shared record confirmed: ${v.reason}`)
    })
})

describe('p0-ea97b39df2 Family AR (opaqueTenancyLeafBesideShare)', () => {
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    p =>
      mutatorCategoryOf(p.name) === 'r305_ar_unbound_owner_excuse' &&
      p.name === 'opaqueTenancyLeafBesideShare',
  )
  const subject = (input: CorpusCase) =>
    ({ kind: 'oracle_input', oracle: 'proof_receipt', input }) as const

  test('every variant registers', () => {
    assert.deepEqual(
      points.map(p => p.variant),
      ['org_id', 'acting_as'],
    )
  })
  for (const p of points)
    test(`${p.variant}: the mutant of the confirming TP rejects`, () => {
      const r = p.mutate(subject(tp))
      assert.ok(r.applied, r.applied ? '' : r.reason)
      const mutated = (r.mutated as { readonly input: CorpusCase }).input
      const v = replayCase(mutated)
      assert.equal(v.confirmed, false, v.reason)
      assert.equal(p.mutate(r.mutated).applied, false)
    })
})
