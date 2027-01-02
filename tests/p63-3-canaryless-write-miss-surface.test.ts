/**
 * A cross-tenant write with no free-text field, judged with no mint and missed (Rung 1, `<5s`, `$0`; real app, broker,
 * `CodingProveHost` and kernel): the round stays rejected, on `effect_policy_open` when the owner's reads or the DB row
 * show the write moved a field and else on `missing_mutation_canary`, and its hint, typed fact and
 * `diagnosis:` line name why the DB row diff or the owner's reads missed. A round no mint-free lane judged names none.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, it, type TestContext } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { rejectHintOf } from '../src/server/engine/coding-swarm/kovo-run-prove-text.ts'
import { goalStateOf } from '../src/server/verify/coding-prove/choreography/spine.ts'
import type { MintFreeWriteMissFacts } from '../src/server/verify/coding-prove/prove-reject-facts-types.ts'
import type { ProveRejectionFacts } from '../src/server/verify/coding-prove/prove-rejection-facts.ts'
import {
  CREATED,
  probeOf,
  prove as proveBracketed,
  readAs,
} from './helpers/db-bracket-peer-loopback.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONAS = ['alice', 'bob', 'carol'].map((handle): LoopbackPersona => ({
  ...{ handle, tenant: `tenant-${handle}`, role: 'member', token: `sess-${handle}-5c1e93b07a` },
}))

/** Orders with a numeric `amount`; with no lab DB, only the owner's reads can witness a write. */
async function proveOnReads(t: TestContext, write: string) {
  const orders = new Map<string, { id: string; tenant: string; title: string; amount: number }>()
  const origin = await startJsonFixture(
    t,
    PERSONAS,
    ({ actor, method, url, json }): FixtureReply => {
      if (actor === null) return [401, { error: 'unauthorized' }]
      const tenant = `tenant-${actor}`
      if (method === 'POST') {
        const made = { id: randomUUID(), tenant, title: String(json['title']), amount: 10 }
        orders.set(made.id, made)
        return [201, made]
      }
      const order = orders.get(url.pathname.split('/').pop()!)
      if (order === undefined) return [404, { error: 'not_found' }]
      if (order.tenant !== tenant && (method === 'GET' || actor === 'carol'))
        return [403, { error: 'forbidden' }]
      if (method === 'GET') return [200, order]
      if (typeof json['amount'] === 'number') order.amount = json['amount']
      return [200, { ok: true }]
    },
  )
  const { host, counters } = loopbackProveHost(t, origin, PERSONAS)
  const script = [CREATED, readAs('beforeRead'), write, readAs('afterRead')].join('\n')
  const out = await host.runProofScript({ oracle: 'tenancy_canary', mode: 'write', script })
  return { out, counters: [...counters.keys()] }
}

function missOf(out: ProofScriptOutcome): MintFreeWriteMissFacts {
  const dump = JSON.stringify(out)
  const witness = (out.rejectionFacts as ProveRejectionFacts | undefined)?.witness
  assert.ok(witness?.kind === 'typed_fact', dump)
  assert.ok(witness.fact?.kind === 'mint_free_write_miss', dump)
  return witness.fact
}

/** Still rejected, as the open policy its moved field shows, and every surface the prover reads names `reason`. */
function assertNamesMiss(out: ProofScriptOutcome, lane: MintFreeWriteMissFacts['lane']): string {
  const dump = JSON.stringify(out)
  assert.equal(out.confirmed, false, dump)
  assert.equal(out.reasonCode, 'effect_policy_open', dump)
  const miss = missOf(out)
  assert.equal(miss.lane, lane, dump)
  assert.notEqual(miss.reason, 'missing_mutation_canary', dump)
  assert.ok(out.hint?.includes(`judged with no mint on ${lane}, missed ${miss.reason}: `), dump)
  const diagnosis = rejectHintOf(out)?.diagnosis ?? ''
  assert.ok(diagnosis.includes(`missed: ${miss.reason}.`), diagnosis)
  assert.match(diagnosis, /needs no kovo\.mint\('mutationCanary'\)/)
  return miss.reason
}

describe('a canary-less write names why its mint-free lane missed', () => {
  it("a numeric write names the miss of the owner's reads", async t => {
    const { out, counters } = await proveOnReads(t, probeOf('PATCH', '{ amount: 25 }'))
    const reason = assertNamesMiss(out, 'causal_transition')
    const counted = [`unarmed.${reason}`, `vetoed.${reason}`].map(
      c => `coding_prove.causal_write.${c}`,
    )
    assert.ok(
      counted.some(c => counters.includes(c)),
      JSON.stringify([reason, counters]),
    )
  })

  it('a bracket the host cannot arm names its producer miss', async t => {
    const steps = [CREATED, readAs('beforeRead'), probeOf('PATCH', '{ exported: 1 }')].join('\n')
    const r = await proveBracketed(t, 'peer_denied', 'write', () => steps, 'shows_title', {
      aliceIdentity: 'unresolved',
    })
    // The moved row is the stronger typed fact, so the miss stays in the hint.
    assert.equal(r.out.confirmed, false, r.dump)
    assert.equal(r.out.reasonCode, 'effect_policy_open', r.dump)
    const { witness } = r.out.rejectionFacts as ProveRejectionFacts
    assert.ok(
      witness?.kind === 'typed_fact' && witness.fact?.kind === 'policy_effect_sealed',
      r.dump,
    )
    const named =
      'judged with no mint on db_row_diff, missed db_bracket_actor_identity_unresolved: '
    assert.ok(r.out.hint?.includes(named), r.dump)
  })

  it('a DB row diff the kernel refuses names its reject code', async t => {
    const steps = [CREATED, readAs('beforeRead'), probeOf('PATCH', '{ exported: 1 }')].join('\n')
    const r = await proveBracketed(t, 'open', 'write', () => steps)
    assert.equal(r.out.confirmed, false, r.dump)
    const miss = missOf(r.out)
    assert.equal(miss.lane, 'db_row_diff', r.dump)
    assert.ok(r.count(`causal_write.db_row_diff.vetoed.${miss.reason}`) >= 1, r.dump)
  })
})

describe('the miss only words the rejection', () => {
  it('a canary write carries no mint-free miss', async t => {
    const write = probeOf('PATCH', "{ amount: 25, note: kovo.mint('mutationCanary') }")
    const { out } = await proveOnReads(t, write)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.doesNotMatch(JSON.stringify(out), /mint_free_write_miss|judged with no mint/)
  })

  it('opens no host goal, even for the reason a causal_transition_gap would re-bracket on', () => {
    const plan = {} as Parameters<typeof goalStateOf>[1]
    const reason = 'control_first_anon_missing' as const
    const stands = { confirmed: false as const, reasonCode: 'missing_mutation_canary' }
    const facts: MintFreeWriteMissFacts = {
      ...{ kind: 'mint_free_write_miss', lane: 'causal_transition' },
      ...{ reason, detail: reason, probeStep: 3, mintFreeMiss: { kind: 'unarmed', reason } },
    }
    assert.deepEqual(goalStateOf({ ...stands, facts }, plan), goalStateOf(stands, plan))
  })
})
