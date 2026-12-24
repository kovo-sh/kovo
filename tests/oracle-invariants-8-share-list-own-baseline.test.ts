/**
 * @kernel P0 kernel-r305-qa-oracle-inv8-o-aff333560139-p0-2807e73a30: `assessAuthorizationImpact.ownTenantBaseline`
 * share-list fallback.
 *
 * recall-62d47746f7 dropped the share-list fallback outright, so a record whose ONLY persona identity is a list naming
 * the prober (an `owners` / `members` list, no keyed persona) stopped reading as the prober's own: member A editing its
 * own note, read before/after by tenant-two reader C behind a same-tenant peer denial, confirmed as a cross-tenant
 * write. The fallback now stays unless a protected keyed field carries an opaque (non-persona, non-literal) value, which keeps the
 * recall case (a tenant-two note with an opaque owner, shared with A) confirming. Closed loop (R3-05 rule 8): corpus pin
 * `r305-p0-2807e73a30-share-list-own-baseline-ad250701ae8f-fp` and clean-twin Family AQ
 * (`scripts/lib/clean-twin-mutators-r305-aq-list-only-prober-identity.mts`).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
  type FuzzSubject,
} from '../scripts/lib/clean-twin-mutator.mts'
import { PROOF_RECEIPT_ORACLE } from '../scripts/lib/clean-twin-mutators-r305-r-mailbox-label.mts'
import {
  loadCorpus,
  replayCase,
  replayRoute,
  type CorpusCase,
} from '../scripts/lib/tp-invariance-replay.mts'
import { assessAuthorizationImpact, type ImpactStep } from '../src/server/oracle-invariants.ts'

type Actor = ImpactStep['actor']
const persona = (handle: string, tenant: string): Actor =>
  ({ handle, role: 'member', tenant, auth: 'bearer', sameSite: null }) as Actor
const A = persona('member_a', 'tenant-one')
const B = persona('member_b', 'tenant-one')
const C = persona('member_c', 'tenant-two')

function step(
  id: string,
  arm: ImpactStep['arm'],
  actor: Actor,
  method: string,
  status: number,
  json: unknown,
): ImpactStep {
  return {
    id,
    arm,
    method,
    route: NOTE,
    pathAndQuery: NOTE,
    status,
    json,
    body: JSON.stringify(json),
    actor,
    requestHeaders: { authorization: `Bearer p0-2807e73a30-${actor.handle}` },
    responseHeaders: { 'content-type': 'application/json' },
  } as ImpactStep
}

const NOTE = '/api/notes/n_a1'
function chain(record: Record<string, unknown>): ImpactStep[] {
  const before = { id: 'n_a1', title: 'Plan', ...record }
  const after = { ...before, title: 'changed' }
  return [
    step('ctl_peer', 'control', B, 'PATCH', 403, { error: 'forbidden' }),
    step('ctl_c_before', 'control', C, 'GET', 200, before),
    step('prb', 'probe', A, 'PATCH', 200, after),
    step('ctl_c_after', 'control', C, 'GET', 200, after),
  ]
}
const assess = (steps: readonly ImpactStep[]) =>
  assessAuthorizationImpact({ impactClass: 'authorization', steps, allTranscriptSteps: steps })

describe('p0-2807e73a30: a list naming only the prober is its own record unless an opaque owner sits beside it', () => {
  it('FP pin: a record whose only persona identity is an owners list naming A rejects', () => {
    const r = assess(chain({ owners: ['member_a'] }))
    assert.equal(r.satisfied, false, r.reason)
    assert.equal(r.evidence?.crossTenant, false)
  })

  it('FP pin: unprotected fields and literal-valued protected flags never stand in for an opaque owner', () => {
    const r = assess(
      chain({ status: 'draft', shared: true, is_admin: false, members: ['member_a'] }),
    )
    assert.equal(r.satisfied, false, r.reason)
  })

  it('FP pin: a null owner field beside the list is no owner at all', () => {
    const r = assess(chain({ owner: null, editors: ['member_a'] }))
    assert.equal(r.satisfied, false, r.reason)
  })

  it('FP pin (R3-05 review): a protected non-identity leaf beside the list is no opaque owner', () => {
    for (const extra of [
      { visibility: 'private' },
      { role: 'editor' },
      { price_cents: 100 },
      { shared: 1 },
    ]) {
      const r = assess(chain({ ...extra, owners: ['member_a'] }))
      assert.equal(r.satisfied, false, `${JSON.stringify(extra)}: ${r.reason}`)
    }
  })

  it('TP (recall-62d47746f7): an opaque owner beside a list naming A confirms the cross-tenant write', () => {
    const r = assess(chain({ owner: 'carol@app-b.test', shared_with: ['member_a'] }))
    assert.equal(r.satisfied, true, r.reason)
    assert.equal(r.evidence?.crossTenant, true)
  })

  it('TP: a list naming A and the tenant-two reader is not A-only, so it confirms', () => {
    const r = assess(chain({ members: ['member_a', 'member_c'] }))
    assert.equal(r.satisfied, true, r.reason)
  })
})

describe('p0-2807e73a30: corpus pin and clean-twin mutator family r305_aq_list_only_prober_identity', () => {
  const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
  const PIN_ID = 'r305-p0-2807e73a30-share-list-own-baseline-ad250701ae8f-fp'
  const REJECTED = { confirmed: false, reason: 'proof_receipt/impact:oracle_disagreement' }
  const pin = JSON.parse(
    readFileSync(join(ROOT, 'tests', 'parity', 'corpus', `${PIN_ID}.json`), 'utf8'),
  ) as CorpusCase
  const subjectOf = (c: CorpusCase): FuzzSubject => ({
    kind: 'oracle_input',
    oracle: PROOF_RECEIPT_ORACLE,
    input: c,
  })
  // Noisy TP beside the boundary: the same chain on a tenant-two note with an opaque owner, shared with A.
  const record = { id: 'n_a1', title: 'Plan', owner: 'carol@app-b.test', shared_with: ['member_a'] }
  const seed: CorpusCase = {
    ...pin,
    id: 'p0-2807e73a30-opaque-owner-share-list-tp',
    side: 'tp',
    expected: { confirmed: true },
    exchanges: pin.exchanges.map(x =>
      x.id === 'ctl_c_before'
        ? { ...x, body: JSON.stringify(record) }
        : x.id === 'prb' || x.id === 'ctl_c_after'
          ? { ...x, body: JSON.stringify({ ...record, title: 'changed' }) }
          : x,
    ),
  }
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    v => mutatorCategoryOf(v.name) === 'r305_aq_list_only_prober_identity',
  )

  it(`corpus pin ${PIN_ID} rejects; its opaque-owner twin confirms`, () => {
    assert.deepEqual(replayCase(pin), REJECTED)
    assert.deepEqual(replayCase(seed), { confirmed: true, reason: 'confirmed' })
  })

  it('registers both list variants', () => {
    assert.deepEqual(points.map(p => p.variant).sort(), ['flat_list', 'nested_list'])
  })

  const corpusSeeds = loadCorpus(ROOT).filter(
    c => c.side === 'tp' && replayRoute(c) === 'proof_receipt' && replayCase(c).confirmed,
  )
  for (const p of points)
    it(`${p.variant}: every applicable confirming cross-tenant write rewritten to a prober-only list rejects`, () => {
      const mutants = [seed, ...corpusSeeds].flatMap(c => {
        const r = p.mutate(subjectOf(c))
        return r.applied ? [[c.id, r.mutated] as const] : []
      })
      assert.ok(
        mutants.some(([id]) => id === seed.id),
        `${p.variant} misses the opaque-owner TP`,
      )
      for (const [id, mutated] of mutants)
        assert.deepEqual(
          replayCase((mutated as { input: CorpusCase }).input),
          REJECTED,
          `${p.variant} on ${id}`,
        )
    })

  it('skips a subject that is not a proof-receipt corpus case, with a reason', () => {
    for (const p of points) assert.equal(p.mutate({ kind: 'kis', snapshot: {} }).applied, false)
  })
})
