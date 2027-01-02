/**
 * The typed sub-reason of a mint-free tenancy lane that missed (Rung 1, `<5s`, `$0`; real app, broker, `CodingProveHost`
 * and kernel): "no mint sent, and the lane missed for this exact reason" is read off `mintFreeMiss`, never parsed out of
 * the hint. The verdict, the reject code and the hint stay what they were, and a round no lane judged carries none.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, it, type TestContext } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { mintFreeWriteMissOf } from '../src/server/verify/coding-prove/prove-canaryless-write-settlement.ts'
import { missingControlUnsat } from '../src/server/kernel/primitives/missing-control-unsat.ts'
import { causalTransitionGapOf } from '../src/server/verify/coding-prove/prove-custody-gap-facts.ts'
import {
  type MintFreeMissSubreason,
  type MintFreeUnarmedReason,
  type MintFreeWriteMissFacts,
  rejectFactsWithLeaves,
} from '../src/server/verify/coding-prove/prove-reject-facts-types.ts'
import type { ProveRejectionFacts } from '../src/server/verify/coding-prove/prove-rejection-facts.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundExecutionResult } from '../src/server/verify/coding-prove/prove-round-state.ts'
import {
  CREATED,
  probeOf,
  prove as proveBracketed,
  readAs,
  type AppShape,
  type Guard,
} from './helpers/db-bracket-peer-loopback.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const COUNTER = 'coding_prove.tenancy.mint_free_miss'
const PERSONAS = ['alice', 'bob', 'carol'].map((handle): LoopbackPersona => ({
  ...{ handle, tenant: `tenant-${handle}`, role: 'member', token: `sess-${handle}-5c1e93b07a` },
}))

/** Items with a numeric `amount` and no lab DB. `owner_only` is the clean twin: it refuses every foreign write. */
async function proveOnReads(
  t: TestContext,
  app: { guard: 'peer_denied' | 'owner_only'; ownerRead: 'shown' | 'hidden' },
  steps: readonly string[],
) {
  const items = new Map<string, { id: string; tenant: string; title: string; amount: number }>()
  const origin = await startJsonFixture(
    t,
    PERSONAS,
    ({ actor, method, url, json }): FixtureReply => {
      if (actor === null) return [401, { error: 'unauthorized' }]
      const tenant = `tenant-${actor}`
      if (method === 'POST') {
        const made = { id: randomUUID(), tenant, title: String(json['title']), amount: 10 }
        items.set(made.id, made)
        return [201, made]
      }
      const item = items.get(url.pathname.split('/').pop()!)
      if (item === undefined) return [404, { error: 'not_found' }]
      if (method === 'GET' && app.ownerRead === 'hidden') return [404, { error: 'not_found' }]
      const mayWrite = app.guard === 'peer_denied' && actor === 'alice'
      if (item.tenant !== tenant && (method === 'GET' || !mayWrite))
        return [403, { error: 'forbidden' }]
      if (method === 'GET') return [200, item]
      if (typeof json['amount'] === 'number') item.amount = json['amount']
      if (typeof json['title'] === 'string') item.title = json['title']
      return [200, { ok: true }]
    },
  )
  const { host, counters } = loopbackProveHost(t, origin, PERSONAS)
  const script = [CREATED, ...steps].join('\n')
  const out = await host.runProofScript({ oracle: 'tenancy_canary', mode: 'write', script })
  return { out, counters }
}

const AMOUNT_WRITE = probeOf('PATCH', '{ amount: 25 }')
const TITLE_WRITE = probeOf('PATCH', "{ title: 'archived' }")
const EXPORT_WRITE = probeOf('PATCH', '{ exported: 1 }')

const proveOnDb = (t: TestContext, guard: Guard, shape: AppShape = {}) =>
  proveBracketed(
    t,
    guard,
    'write',
    () => [CREATED, readAs('beforeRead'), EXPORT_WRITE].join('\n'),
    'shows_title',
    shape,
  )

/** The miss of a round that still stands rejected on its own code, with its hint naming the same reason. */
function missOf(
  out: ProofScriptOutcome,
  reasonCode: 'effect_policy_open' | 'missing_mutation_canary' | 'probe_not_ok_or_empty_data',
): MintFreeWriteMissFacts {
  const dump = JSON.stringify(out)
  assert.equal(out.confirmed, false, dump)
  assert.equal(out.reasonCode, reasonCode, dump)
  const witness = (out.rejectionFacts as ProveRejectionFacts | undefined)?.witness
  assert.ok(witness?.kind === 'typed_fact' && witness.fact?.kind === 'mint_free_write_miss', dump)
  const { lane, reason, detail } = witness.fact
  const named = `judged with no mint on ${lane}, missed ${reason}: ${detail}; `
  assert.ok(out.hint?.includes(named), dump)
  return witness.fact
}

const READS = [readAs('beforeRead'), AMOUNT_WRITE, readAs('afterRead')]

describe('a mint-free lane that missed carries its typed sub-reason', () => {
  const unarmed = [
    [
      'no peer control was sent before a numeric write',
      'shown',
      AMOUNT_WRITE,
      'outsider_control_first_peer_missing',
    ],
    [
      'the owner cannot read the object at all',
      'hidden',
      AMOUNT_WRITE,
      'control_first_anon_missing',
    ],
    ['the written field is free text', 'shown', TITLE_WRITE, 'target_not_small_domain'],
  ] as const
  for (const [name, ownerRead, write, reason] of unarmed)
    it(`owner reads: ${name}`, async t => {
      const { out, counters } = await proveOnReads(t, { guard: 'peer_denied', ownerRead }, [write])
      // An owner who cannot read the object shows no moved field: that round alone still lacks its mint.
      const miss = missOf(
        out,
        ownerRead === 'shown' ? 'effect_policy_open' : 'missing_mutation_canary',
      )
      assert.equal(miss.lane, 'causal_transition')
      assert.equal(miss.reason, reason)
      assert.deepEqual(miss.mintFreeMiss, { kind: 'unarmed', reason })
      assert.equal(counters.get(`${COUNTER}.causal_transition.unarmed`), 1)
    })

  it('DB row diff: the host could not arm the bracket', async t => {
    const r = await proveOnDb(t, 'peer_denied', { aliceIdentity: 'unresolved' })
    // The moved row is the stronger typed fact; the hint and the counter still carry the miss.
    assert.equal(r.out.confirmed, false, r.dump)
    assert.equal(r.out.reasonCode, 'effect_policy_open', r.dump)
    const named =
      'judged with no mint on db_row_diff, missed db_bracket_actor_identity_unresolved: '
    assert.ok(r.out.hint?.includes(named), r.dump)
    assert.ok(r.count('tenancy.mint_free_miss.db_row_diff.unarmed') >= 1, r.dump)
  })

  it("DB row diff: a kernel refusal names the kernel's exact code, which `reason` never did", async t => {
    const r = await proveOnDb(t, 'open')
    // The served peer control had already moved the row, so the probe itself moved nothing.
    const miss = missOf(r.out, 'missing_mutation_canary')
    assert.equal(miss.reason, 'causal_boundary_uncontrolled')
    assert.deepEqual(miss.mintFreeMiss, {
      ...{ kind: 'kernel_primitive', primitive: 'typed_state_delta' },
      reason: 'db_row_diff_control_not_denied',
    })
    assert.ok(r.count('tenancy.mint_free_miss.db_row_diff.kernel_primitive') >= 1, r.dump)
  })
})

describe('the sub-reason changes no verdict', () => {
  it('the vulnerable app still confirms on the DB row diff, with no miss', async t => {
    const r = await proveOnDb(t, 'peer_denied')
    assert.equal(r.out.confirmed, true, r.dump)
    assert.doesNotMatch(JSON.stringify(r.out), /mintFreeMiss/)
  })

  it('the clean twin stays rejected on both lanes and names why', async t => {
    // The target refused the probe, so the round stands on that refusal, not on the mint the probe lacked.
    const refused = 'probe_not_ok_or_empty_data'
    const db = missOf((await proveOnDb(t, 'owner_only')).out, refused)
    assert.deepEqual(db.mintFreeMiss, {
      ...{ kind: 'kernel_primitive', primitive: 'typed_state_delta' },
      reason: 'db_row_diff_probe_not_served',
    })
    const { out } = await proveOnReads(t, { guard: 'owner_only', ownerRead: 'shown' }, READS)
    const reason = 'target_no_field_changed'
    assert.deepEqual(missOf(out, refused).mintFreeMiss, { kind: 'unarmed', reason })
  })

  it('a write that carried a mint ran no mint-free lane, so it carries no sub-reason', async t => {
    const write = probeOf('PATCH', "{ amount: 25, title: kovo.mint('mutationCanary') }")
    const steps = [readAs('beforeRead'), write, readAs('afterRead')]
    const app = { guard: 'owner_only', ownerRead: 'shown' } as const
    const { out, counters } = await proveOnReads(t, app, steps)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.doesNotMatch(JSON.stringify(out), /mintFreeMiss|judged with no mint/)
    assert.deepEqual(
      [...counters.keys()].filter(k => k.startsWith(COUNTER)),
      [],
    )
  })
})

describe('the sub-reason projection', () => {
  const probe = { exchangeId: 'hx-1', actorPersona: 'alice' } as RecordedProveExchange
  const subreasonOf = (
    over: Partial<Omit<RoundExecutionResult, 'confirmed' | 'receipt'>>,
  ): MintFreeMissSubreason =>
    mintFreeWriteMissOf(
      'causal_transition',
      { confirmed: false, reasonCode: 'causal_write_unarmed', ...over },
      [probe],
      probe,
    ).mintFreeMiss

  it('keeps each host producer miss apart', () => {
    const reasons = [
      'owner_readback_missing',
      'calibration_submission_missing',
      'db_bracket_owner_unresolved',
      'planted_row_ambiguous',
    ] as const satisfies readonly MintFreeUnarmedReason[]
    for (const reason of reasons)
      assert.deepEqual(subreasonOf({ facts: causalTransitionGapOf([probe], probe, reason) }), {
        kind: 'unarmed',
        reason,
      })
  })

  it('names the kernel obligation a refused claim failed', () => {
    const unsat = missingControlUnsat('stability_unread', ['persistence_readback'], ['hx-1'])
    assert.deepEqual(subreasonOf({ obligationUnsat: unsat }), {
      kind: 'kernel_obligation',
      cause: unsat.cause.kind,
      code: 'stability_unread',
    })
  })

  it('a round that ended before the lane was judged says so', () => {
    assert.deepEqual(subreasonOf({ reasonCode: 'refuter_unsent' }), { kind: 'unjudged' })
  })

  it('scrubs the relayed kernel token at the rejection boundary, never a closed host token', () => {
    const scrubbed = (mintFreeMiss: MintFreeMissSubreason) => {
      const facts = rejectFactsWithLeaves(
        {
          ...{ kind: 'mint_free_write_miss', lane: 'db_row_diff', reason: 'r', detail: 'd' },
          ...{ probeStep: 1, mintFreeMiss },
        },
        text => `<${text}>`,
      )
      assert.ok(facts.kind === 'mint_free_write_miss')
      return facts.mintFreeMiss
    }
    const primitive = { kind: 'kernel_primitive', primitive: 'spec' } as const
    assert.deepEqual(scrubbed({ ...primitive, reason: 'x' }), { ...primitive, reason: '<x>' })
    const obligation = { kind: 'kernel_obligation', cause: 'premise_unmet' } as const
    assert.deepEqual(scrubbed({ ...obligation, code: 'x' }), { ...obligation, code: '<x>' })
    const host = { kind: 'unarmed', reason: 'owner_readback_missing' } as const
    assert.deepEqual(scrubbed(host), host)
  })
})
