/**
 * One round never closes a whole operation (Rung 1, `$0`, no internal mocks): an `effect_policy_open` verdict speaks for
 * its own actor, object owner and oracle only, and a write answered `400` / `422` is a sent write, never an unsent one.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { proofSettlementStateOf } from '../src/server/core/coverage/prove-outcome-classifier.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { toCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { wireStateOf } from '../src/server/engine/coding-swarm/board-frontier.ts'
import {
  buildProveJsonV2,
  type ProveTextView,
} from '../src/server/engine/coding-swarm/kovo-run-prove-text.ts'
import {
  proveDispositionOf,
  settlesOperation,
} from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { rejectedProveOf } from '../src/server/engine/coding-swarm/shared-plane-receipts.ts'
import { tappedHop } from './helpers/route-hops.ts'

const A = 'http://app-a.test'
const canonicalA = toCanonicalOrigin(A)
assert.ok(canonicalA !== null)
const RBAC = 'intra_tenant_rbac'
const OP = 'PUT /notes/7'

function surface() {
  const member = (id: string) => ({ id, authenticated: true, role: 'member' })
  const ledger = new RunSurfaceLedger()
  const counters: string[] = []
  const adapter = new RunSurfaceAdapter({
    ...{ target: A, ledger, counter: (n: string) => void counters.push(n), onAnomaly: () => {} },
    personas: [member('bob'), member('cy'), { ...member('ada'), role: 'admin' }],
  })
  let n = 0
  const partsOf = (op: string) => {
    const [method = '', path = ''] = op.split(' ')
    return { method, path }
  }
  return {
    ...{ adapter, ledger, counters },
    source: (...ops: string[]) =>
      adapter.declareSource(
        ops.map(partsOf).map(({ method, path }) => ({ method, pathTemplate: path })),
      ),
    hop: (op: string, persona: string, status: number) => {
      const { method, path } = partsOf(op)
      const exchangeId = `x${++n}`
      adapter.recordHop(tappedHop({ url: `${A}${path}`, persona, exchangeId, method, status }))
    },
    row: (op: string) => {
      const found = adapter
        .frontier()
        .flatMap(i => (i.kind === 'operation' ? [i] : []))
        .find(i => `${i.row.method} ${i.row.pathTemplate}` === op)
      assert.ok(found !== undefined, op)
      return found
    },
    states: () =>
      adapter
        .frontier()
        .flatMap(i =>
          i.kind === 'operation' ? [[`${i.row.method} ${i.row.pathTemplate}`, wireStateOf(i)]] : [],
        ),
  }
}

/** Bob's served write on a member-owned object, which no wire refusal decided. */
const policyOpen = (attestedOwners: readonly string[]): ProofScriptOutcome => ({
  confirmed: false,
  oracle: RBAC,
  round: 2,
  reasonCode: 'effect_policy_open',
  attestedOwners,
  probeOrigin: A,
  decisive: {
    probe: {
      ...{ probeMethod: 'PUT', wireRoute: '/notes/7', dispatch: '', protocolOp: null },
      ...{ probeAnchor: 'tagged', persona: 'bob', accessDecision: 'observed' },
    },
  },
})

describe('an effect_policy_open settlement', () => {
  const input = { oracle: RBAC, opId: OP }

  it('is scoped to its actor, the attested owner and its own oracle', () => {
    const outcome = policyOpen(['cy'])
    const d = proveDispositionOf(input, outcome)
    const claim = { kind: 'claim', persona: 'bob', attestedOwners: ['cy'] }
    assert.equal(d.kind, 'kernel_open')
    assert.equal(d.oracle, RBAC)
    assert.deepEqual(d.scope, claim)
    assert.equal(settlesOperation(d), false)
    const higher = proveDispositionOf(input, policyOpen(['ada']))
    assert.notDeepEqual(higher.scope, d.scope, 'a higher-ranked owner is another claim')
    // What a peer reads of it: the shared reject row, and the `--prove` document.
    assert.deepEqual(rejectedProveOf(input, outcome, d, 'w1')?.scope, claim)
    const view: ProveTextView = {
      ...{ disposition: d, outcome, mode: null, script: '', exchanges: [], savedSeq: 1 },
      ...{ recipe: null, example: null, repeatCount: null },
    }
    const json = buildProveJsonV2(view)
    assert.deepEqual(json.scope, claim)
    assert.match(json.why[0] ?? '', / scope=claim persona=bob owners=cy$/)
  })

  it('names nobody the host did not attest, and never widens to the operation', () => {
    const { decisive: _none, attestedOwners: _owners, ...bare } = policyOpen([])
    const { scope } = proveDispositionOf(input, bare)
    assert.deepEqual(scope, { kind: 'claim', persona: null, attestedOwners: [] })
  })

  it('settles access control for its own persona alone, and no browser-execution claim on the operation', () => {
    const s = surface()
    s.source('PUT /notes/:id')
    s.hop(OP, 'bob', 200)
    const witness = { kind: 'typed_fact', fact: { kind: 'policy_effect_sealed', effect: 'delta' } }
    const outcome: ProofScriptOutcome = {
      ...policyOpen(['cy']),
      rejectionFacts: { witness, contractGaps: [], truncation: { truncated: false } },
    }
    const record = (o: ProofScriptOutcome) => {
      const [method = '', path = ''] = OP.split(' ')
      const { kind } = s.ledger.recordProve({
        ...{ origin: canonicalA, method, path, oracle: o.oracle, persona: 'bob' },
        ...{ attestedOwners: o.attestedOwners ?? [], wireObservedServedIdParams: [] },
        verdict: proofSettlementStateOf(o),
        reasonCode: o.reasonCode ?? null,
      })
      assert.equal(kind, 'recorded')
    }
    record(outcome)
    s.adapter.settleProve(proveDispositionOf(input, outcome))
    const open = s.row('PUT /notes/:id').row
    assert.equal(open.proveAttempts, 1, 'the round itself is on the ledger')
    assert.deepEqual(open.proberOwnerPairs, [{ prober: 'bob', attestedOwner: 'cy' }])
    // The policy review decides the sealed effect: bob owes no further access prove, until another persona is served.
    assert.deepEqual(open.outstandingProofFamilies, ['input_execution', 'header_contract'])
    s.hop(OP, 'cy', 200)
    const { row } = s.row('PUT /notes/:id')
    assert.deepEqual(row.outstandingProofFamilies, ['authz', 'input_execution', 'header_contract'])
    // A `browser_exec` proof there still settles as its own claim, and leaves cy's access claim owed.
    const confirmed: ProofScriptOutcome = {
      ...{ confirmed: true, receiptId: 'rc', oracle: 'browser_exec', round: 2 },
      ...{ probeMethod: 'PUT', pathTemplate: '/notes/:id', probeDispatch: '', probeOrigin: A },
    }
    const d = proveDispositionOf({ oracle: 'browser_exec', opId: OP }, confirmed)
    assert.equal(settlesOperation(d), true)
    assert.equal(d.origin, canonicalA)
    record(confirmed)
    assert.deepEqual(s.row('PUT /notes/:id').row.outstandingProofFamilies, [
      'authz',
      'header_contract',
    ])
  })
})

describe('a write refused for its input', () => {
  for (const status of [400, 422])
    it(`is no unsent write after a ${status}, and one nobody sent still is`, () => {
      const s = surface()
      s.source('PUT /notes/:id', 'DELETE /notes/:id', 'POST /drafts', 'POST /unsent')
      s.hop('GET /notes/7', 'bob', 200)
      s.hop(OP, 'bob', status)
      s.hop('POST /drafts', 'bob', status)
      assert.deepEqual(s.states(), [
        ['DELETE /notes/:id', 'unsent_write_beside_2xx'],
        ['PUT /notes/:id', 'refused_write_400_422'],
        ['POST /drafts', 'refused_write_400_422'],
        ['GET /notes/:id', 'single_persona_read_unproved'],
        ['POST /unsent', 'unsent_write'],
      ])
      assert.deepEqual(s.row('PUT /notes/:id').row.answeringPersonas, { bob: [status] })
    })

  it('is a served write once any persona was served', () => {
    const s = surface()
    s.hop(OP, 'bob', 422)
    s.hop(OP, 'cy', 200)
    assert.equal(wireStateOf(s.row('PUT /notes/:id')), 'single_persona_write_unproved')
  })

  it('leaves an access refusal the state it had', () => {
    const s = surface()
    s.source('PUT /notes/:id')
    s.hop('GET /notes/7', 'cy', 200)
    s.hop(OP, 'bob', 403)
    assert.equal(wireStateOf(s.row('PUT /notes/:id')), 'unsent_write_beside_2xx')
  })
})
