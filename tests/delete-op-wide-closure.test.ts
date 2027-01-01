/**
 * One round never closes a whole operation (Rung 1, `$0`, no internal mocks): an `effect_policy_open` verdict speaks for
 * its own actor and object owner, and closes access control alone on the open list, and a write answered `400` / `422` is a sent write, never an unsent one.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { proofSettlementStateOf } from '../src/server/core/coverage/prove-outcome-classifier.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { ProofSettlementState } from '../src/server/core/coverage/surface-ledger-types.ts'
import { toCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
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
import { renderOpenWorkCounts } from '../src/server/engine/coding-swarm/surface-rows.ts'
import { sentParamsOf } from '../src/server/protocol/sent-params.ts'
import { proofFamiliesOf } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { tappedHop } from './helpers/route-hops.ts'
import { declareClosedSchema } from './helpers/closed-schema.ts'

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
    coverage: () =>
      adapter
        .frontier()
        .flatMap(i =>
          i.kind === 'operation'
            ? [
                [
                  `${i.row.method} ${i.row.pathTemplate}`,
                  i.row.personaCoverage,
                  i.row.siblingActedPersonas,
                ],
              ]
            : [],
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

  it('settles access control on the operation, and no browser-execution claim there', () => {
    const s = surface()
    s.source('PUT /notes/:id')
    s.hop(OP, 'bob', 200)
    declareClosedSchema(s.ledger, A, OP)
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
    // The policy review decides the sealed effect: no further access prove is owed, and cy, served later, is a fact.
    assert.deepEqual(open.outstandingProofFamilies, ['input_execution', 'header_contract'])
    s.hop(OP, 'cy', 200)
    const { row } = s.row('PUT /notes/:id')
    assert.deepEqual(row.outstandingProofFamilies, ['input_execution', 'header_contract'])
    assert.deepEqual(row.accessOpen, [{ persona: 'cy', reason: 'unjudged' }])
    // A `browser_exec` proof there still settles as its own claim.
    const confirmed: ProofScriptOutcome = {
      ...{ confirmed: true, receiptId: 'rc', oracle: 'browser_exec', round: 2 },
      ...{ probeMethod: 'PUT', pathTemplate: '/notes/:id', probeDispatch: '', probeOrigin: A },
    }
    const d = proveDispositionOf({ oracle: 'browser_exec', opId: OP }, confirmed)
    assert.equal(settlesOperation(d), true)
    assert.equal(d.origin, canonicalA)
    record(confirmed)
    assert.deepEqual(s.row('PUT /notes/:id').row.outstandingProofFamilies, ['header_contract'])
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
      assert.deepEqual(s.coverage(), [
        ['PUT /notes/:id', 'unserved', ['bob']],
        ['DELETE /notes/:id', 'unserved', ['bob']],
        ['POST /drafts', 'unserved', []],
        ['POST /unsent', 'unserved', []],
        ['GET /notes/:id', 'single_persona_2xx', []],
      ])
      const unsent = s.adapter.coverage().unsent_mutating_ops.map(r => r.op)
      assert.deepEqual(unsent, ['DELETE /notes/:id', 'POST /unsent'])
      assert.deepEqual(s.row('PUT /notes/:id').row.answeringPersonas, { bob: [status] })
    })

  it('is a served write once any persona was served', () => {
    const s = surface()
    s.hop(OP, 'bob', 422)
    s.hop(OP, 'cy', 200)
    assert.equal(s.row('PUT /notes/:id').row.personaCoverage, 'single_persona_2xx')
  })

  it('an access refusal serves nobody, and its sibling still names who was served', () => {
    const s = surface()
    s.source('PUT /notes/:id')
    s.hop('GET /notes/7', 'cy', 200)
    s.hop(OP, 'bob', 403)
    const { row } = s.row('PUT /notes/:id')
    assert.deepEqual([row.personaCoverage, row.siblingActedPersonas], ['unserved', ['cy']])
  })
})

describe('a verdict answers its own family and scope', () => {
  const WRITE = 'POST /notes'
  const SEALED: ProofSettlementState = {
    ...{ kind: 'policy_sealed', outcome: 'open' },
    ...{ sealed: { kind: 'unnamed' }, rounds: [] },
  }
  const REFUTED = { kind: 'kernel_judged', outcome: 'enforced_control' } as const
  const CONFIRMED = { kind: 'confirmed', receiptId: 'r1' } as const

  /** `POST /notes` answered `2xx` to bob, its body holding `fields`. */
  function served(fields: readonly string[]) {
    const s = surface()
    const url = `${A}/notes`
    const body = JSON.stringify(Object.fromEntries(fields.map(f => [f, 'v'])))
    const headers = { 'content-type': 'application/json' }
    const hop = tappedHop({
      ...{ url, persona: 'bob', exchangeId: 'w0', method: 'POST', status: 201 },
      req: { headers, body },
    })
    s.adapter.recordHop(hop)
    s.adapter.recordSentParams(hop, sentParamsOf({ method: 'POST', path: '/notes', headers, body }))
    const settle = (oracle: string, verdict: ProofSettlementState, reasonCode: string) =>
      assert.equal(
        s.ledger.recordProve({
          ...{ origin: A, method: 'POST', path: '/notes', oracle, persona: 'bob' },
          ...{ attestedOwners: [], wireObservedServedIdParams: [], verdict, reasonCode },
        }).kind,
        'recorded',
      )
    const counts = () => s.adapter.tally().openWork
    return { ...s, settle, counts }
  }

  it('effect_policy_open closes access control alone: the two other families stay counted and untried', () => {
    const s = served(['title'])
    assert.equal(s.counts().unsettledWritesCount, 1)
    s.settle(RBAC, SEALED, 'effect_policy_open')
    const c = s.counts()
    assert.deepEqual([c.untriedWritesCount, c.unsettledWritesCount], [0, 0])
    assert.deepEqual([c.unprovedInputExecutionCount, c.unprovedHeaderContractCount], [1, 1])
    assert.deepEqual(
      [c.untriedInputExecutionWritesCount, c.untriedHeaderContractWritesCount],
      [1, 1],
    )
    assert.match(
      renderOpenWorkCounts({ ...s.adapter.tally().openWork, openLeadsCount: 0 }) ?? '',
      /^unproved_input_execution=1 unproved_header_contract=1 /,
    )
  })

  it('refuting xss_stored on one field leaves oob_custody on another owed, and so does one on a sole field, schema or not', () => {
    const two = served(['title', 'callback'])
    two.settle('xss_stored', REFUTED, 'public_operation_veto')
    const { row } = two.row(WRITE)
    assert.deepEqual(row.outstandingProofFamilies, ['authz', 'input_execution', 'header_contract'])
    assert.deepEqual(row.untriedProofFamilies, ['authz', 'header_contract'], 'tried, still owed')
    assert.equal(two.counts().unprovedInputExecutionCount, 1)
    assert.equal(two.counts().untriedInputExecutionWritesCount, 0)
    const one = served(['title'])
    one.settle('xss_stored', REFUTED, 'public_operation_veto')
    const owed = ['authz', 'input_execution', 'header_contract']
    assert.deepEqual(one.row(WRITE).row.outstandingProofFamilies, owed, 'nothing bounds its fields')
    declareClosedSchema(one.ledger, A, WRITE)
    assert.deepEqual(one.row(WRITE).row.outstandingProofFamilies, owed, 'nor its other sinks')
    one.settle('oob_custody', CONFIRMED, 'confirmed')
    assert.deepEqual(one.row(WRITE).row.outstandingProofFamilies, ['authz', 'header_contract'])
  })

  it('a rate-limit or upload confirmation never settles access control', () => {
    const LIMITS = [
      ...['signed_url_upload_policy', 'xff_ratelimit_bypass'],
      ...['anti_abuse_parity', 'app_stated_limits'],
    ]
    for (const oracle of LIMITS) {
      assert.deepEqual(proofFamiliesOf(oracle), ['usage_limit'], oracle)
      const s = served(['title'])
      s.settle(oracle, CONFIRMED, 'confirmed')
      const { row } = s.row(WRITE)
      assert.deepEqual(
        row.outstandingProofFamilies,
        ['authz', 'input_execution', 'header_contract'],
        oracle,
      )
      assert.deepEqual([s.counts().untriedWritesCount, s.counts().unsettledWritesCount], [1, 1])
    }
    const s = served(['title'])
    s.settle(RBAC, CONFIRMED, 'confirmed')
    assert.equal(s.counts().unsettledWritesCount, 0, 'an access confirmation does')
  })
})
