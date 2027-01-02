/**
 * One settling access-control verdict closes `authz` on its operation (Rung 1, `$0`, no internal mocks): another persona or a
 * second served id answered `2xx` there never lists it as unproved again, and stays visible as a raw fact. Anything short of a
 * settling verdict keeps it open. Real tap projection, surface ledger, adapter and run counter; `frontier-convergence-invariant`
 * drives the same rule with verdicts of the real prover.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { ProofSettlementState } from '../src/server/core/coverage/surface-ledger-types.ts'
import { recordFrontierConvergence } from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { accessFactsOn, unjudgedPersonasOn } from './helpers/open-rows.ts'
import { tappedHop } from './helpers/route-hops.ts'

const ORIGIN = 'http://app-a.test'
const PATH = '/api/items'
const IDS = ['order', 'warehouse']
const PROBE = 'probe-1'

const SEALED: ProofSettlementState = {
  ...{ kind: 'policy_sealed', outcome: 'open', rounds: [['own', PROBE]] },
  sealed: { kind: 'named', claims: ['intra_tenant_rbac'] },
}
const SETTLING = [
  ['policy_sealed', SEALED, 'effect_policy_open'],
  ['confirmed', { kind: 'confirmed', receiptId: 'rc' }, 'confirmed'],
  ['refuted', { kind: 'kernel_judged', outcome: 'enforced_control' }, 'public_operation_veto'],
] as const satisfies readonly (readonly [string, ProofSettlementState, string])[]

function surface(servedIdParams: readonly string[] = []) {
  const ledger = new RunSurfaceLedger()
  const personas = ['ada', 'bob'].map(id => ({ id, authenticated: true, tenant: null, role: null }))
  const adapter = new RunSurfaceAdapter({
    ...{ target: ORIGIN, ledger, personas, counter: () => {}, onAnomaly: () => {} },
  })
  const query = servedIdParams.map(name => `${name}=7`).join('&')
  for (const { id: persona } of personas)
    adapter.recordHop(
      tappedHop({
        ...{ url: `${ORIGIN}${PATH}?${query}`, method: 'GET', persona, status: 200 },
        ...{ exchangeId: `x-${persona}`, servedIdParamsOf: () => servedIdParams },
      }),
    )
  return {
    ledger,
    /** A round of `ada` that varied the first served id, where there is one. */
    judge: (verdict: ProofSettlementState, reasonCode: string) => {
      const params = servedIdParams.slice(0, 1).map(name => ({ plane: 'query', name }) as const)
      const out = ledger.recordProve({
        ...{ origin: ORIGIN, method: 'GET', path: PATH, oracle: 'intra_tenant_rbac' },
        ...{ persona: 'ada', verdict, reasonCode, attestedOwners: [] },
        ...{ wireObservedServedIdParams: servedIdParams },
        probedInput: params.length === 0 ? { kind: 'unattributed' } : { kind: 'params', params },
      })
      assert.equal(out.kind, 'recorded')
    },
    read: () => {
      const { open } = adapter.tally()
      const [row] = open
      assert.ok(row !== undefined && open.length === 1)
      const op = `GET ${row.pathTemplate}`
      return {
        isOwed: row.outstandingProofFamilies.includes('authz'),
        unjudged: unjudgedPersonasOn(open, op),
        facts: accessFactsOn(open, op),
        answering: row.answeringPersonas,
      }
    },
    sealedStillOpen: () => {
      const recorded: number[] = []
      recordFrontierConvergence({ surfaceLedger: ledger, personas }, (_, n) => recorded.push(n))
      return recorded
    },
  }
}

const answering = { ada: [200], bob: [200] }
const OWED = { isOwed: true, unjudged: ['ada', 'bob'], facts: [], answering }

describe('one settling verdict closes authz on its operation', () => {
  for (const [name, verdict, reasonCode] of SETTLING) {
    it(`${name}: a peer answered 2xx stays a fact, never owed`, () => {
      const s = surface()
      assert.deepEqual(s.read(), OWED)
      s.judge(verdict, reasonCode)
      const facts = ['bob:unjudged']
      assert.deepEqual(s.read(), { isOwed: false, unjudged: [], facts, answering })
      assert.deepEqual(s.sealedStillOpen(), [0])
    })

    it(`${name}: a second served id stays a fact, never owed`, () => {
      const s = surface(IDS)
      assert.deepEqual(s.read(), OWED)
      s.judge(verdict, reasonCode)
      const facts = ['ada:unjudged', 'bob:unjudged']
      assert.deepEqual(s.read(), { isOwed: false, unjudged: [], facts, answering })
      assert.deepEqual(s.sealedStillOpen(), [0])
    })
  }
})

describe('anything less keeps authz open', () => {
  for (const [name, verdict, reasonCode] of [
    ['a defect of the attempt', { kind: 'kernel_judged', outcome: 'open' }, 'wrong_oracle'],
    ['an unarmed host', { kind: 'host_unarmed', outcome: 'open' }, 'effect_policy_open'],
  ] as const)
    it(name, () => {
      const s = surface()
      s.judge(verdict, reasonCode)
      assert.deepEqual(s.read(), OWED)
    })

  it('a seal the policy review dropped', () => {
    const s = surface()
    s.judge(SEALED, 'effect_policy_open')
    assert.equal(s.read().isOwed, false)
    const dropped = { probeExchangeId: PROBE, changedBy: [], announce: () => ({ seq: 1 }) }
    assert.equal(s.ledger.recordDroppedProof(dropped), true)
    assert.deepEqual(s.read(), OWED)
    assert.deepEqual(s.sealedStillOpen(), [0])
  })
})
