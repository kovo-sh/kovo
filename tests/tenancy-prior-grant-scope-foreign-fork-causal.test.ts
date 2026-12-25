// @kernel
/**
 * R3-05 P0 kernel-r305-p48-k-foreign-fo-5c45a14a5d9b-p0-e9d2c041a6: a grant that only changed state on a foreign lab
 * fork was dropped from the causal provenance scan as well as the state-grant scan. A value it showed principal_a still
 * travels: a principal_b create on another fork that addresses the record to it authorizes the read. Real
 * `evaluateTenancyCanary`, no network.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import type { FuzzSubject } from '../scripts/lib/clean-twin-subject.mts'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type { HostUniverseStamp } from '../src/server/kernel/support/tenancy-foreign-fork.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import {
  pinnedCase,
  pinnedVerdict,
  pinSignature,
  variantOf,
} from './helpers/pinned-case-variant.ts'
import { mapTenancyExchanges } from './helpers/tenancy-exchange-map.ts'

const PIN = 'r305-foreign-fork-prober-address-76ec363e13b5-fp'
const SHARE = 'prober_share'

/** `c` with the prober's share write on fork A and every other hop on fork B. */
const forked = (c: PinnedCorpusCase): TenancyCanaryInput =>
  mapTenancyExchanges(corpusTenancyInput(c), (x): TenancyCanaryExchange & HostUniverseStamp => ({
    ...x,
    stateUniverse: { kind: 'fork', forkId: x.exchangeId === SHARE ? 'fork-a' : 'fork-b' },
  }))
/** The pin whose principal_b create addresses the record to nobody. */
const unaddressed = (): PinnedCorpusCase =>
  variantOf(pinnedCase(PIN), [], e => {
    if (e.id !== 'setup') return e
    const { recipient: _r, ...requestJson } = e.requestJson as Record<string, unknown>
    return { ...e, requestJson }
  })

describe('a foreign-fork prober grant stays in the causal scan', () => {
  it('the pin rejects with its signed signature', () => {
    const v = pinnedVerdict(pinnedCase(PIN))
    assert.equal(v.confirmed, false)
    assert.equal(`tenancy_canary/${v.rejectedBy}`, pinSignature(PIN).signature)
  })
  it('FP: an address shown on fork A that the fork B anchor names vetoes', () => {
    const v = evaluateTenancyCanary(forked(pinnedCase(PIN)))
    assert.equal(v.confirmed, false)
    assert.match(v.reason, /causal grant provenance prober_identity_in_anchor/)
  })
  it('TP: the same fork A write whose address reaches no fork B hop still confirms', () => {
    const v = evaluateTenancyCanary(forked(unaddressed()))
    assert.equal(v.confirmed, true, v.reason)
  })
})

describe('clean-twin Family BC', () => {
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    p => mutatorCategoryOf(p.name) === 'r305_bc_foreign_fork_prober_address',
  )
  const subject = (): FuzzSubject => {
    const { runGrantCustody: _custody, ...input } = corpusTenancyInput(
      variantOf(unaddressed(), [SHARE]),
    )
    return { kind: 'oracle_input', oracle: 'tenancy_canary', input: structuredClone(input) }
  }
  const verdict = (s: FuzzSubject) => {
    assert.ok(s.kind === 'oracle_input')
    return evaluateTenancyCanary(s.input as TenancyCanaryInput)
  }
  it('the seed confirms and every variant rejects', () => {
    assert.equal(verdict(subject()).confirmed, true)
    assert.deepEqual(
      points.map(p => p.variant),
      ['grant_write', 'hashed_upload'],
    )
    for (const p of points) {
      const r = p.mutate(subject())
      assert.ok(r.applied, `${p.variant}: ${r.applied ? '' : r.reason}`)
      const v = verdict(r.mutated)
      assert.equal(v.confirmed, false, `${p.variant} must reject`)
      assert.match(v.reason, /prober_identity_in_anchor/, p.variant ?? '')
    }
  })
  it('skips a subject that is no read-mode tenancy input', () => {
    for (const oracle of ['intra_tenant_rbac', 'tenancy_canary'] as const)
      assert.equal(points[0]!.mutate({ kind: 'oracle_input', oracle, input: {} }).applied, false)
  })
})
