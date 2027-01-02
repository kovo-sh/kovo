/**
 * Rung-1 (<5s, $0, no network): a rejected `kovo-run --prove` carries the versioned `ProveRejectionDiff` v1 on stdout:
 *   - the kernel's typed obligation UNSAT diff becomes `witness.kind: 'obligation'` with its citations resolved to
 *     1-based round steps, its causal primitive miss `witness.kind: 'primitive'`, a settlement's typed facts `typed_fact`, an open registry slot `contract_slot`, else
 *     `null` (no structured witness); no next-move `category` exists anywhere in the document;
 *   - `contractGaps` are closed id / enum tuples (a faulted round opens none: its witness is `round_fault`);
 *   - `repeatCount` counts every identical rejection from the first one (no threshold);
 *   - a target-derived leaf past the registered console line ceiling reports `{ truncated: true, ceiling, bytes }`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { KovoRunRecipeCards } from '../src/server/engine/coding-swarm/kovo-run-prove-render.ts'
import { renderProveRun } from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import { PROVE_SCRIPT_IO_BUDGETS } from '../src/server/verify/coding-prove/prove-io-budgets.ts'
import {
  rejectedProofOutcome,
  type RecordedProveExchange,
  type RejectedRoundResult,
} from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  contractGapsOf,
  ProveRejectRepeatCounter,
  rejectionFactsOf,
  type ContractSlotsView,
} from '../src/server/verify/coding-prove/prove-rejection-facts.ts'
import { proveReq } from './helpers/prove-render-req.ts'

const exchange = (over: Partial<RecordedProveExchange>): RecordedProveExchange => ({
  exchangeId: 'hx-0',
  seq: 0,
  origin: 'http://127.0.0.1:9',
  method: 'GET',
  path: '/',
  pathAndQuery: '/',
  query: {},
  rawRequestUrl: '/',
  rawRequestHeaders: {},
  rawRequestBody: undefined,
  requestHeaders: {},
  requestBody: undefined,
  requestJson: undefined,
  status: 200,
  responseHeaders: {},
  responseBody: '',
  responseJson: undefined,
  actorPersona: 'alice',
  actorTenant: 'tenant-a',
  actorRole: null,
  credentialFingerprint: 'fp-alice',
  usedHandles: [],
  ...over,
})

const NO_SLOTS: ContractSlotsView = {
  unresolvedModes: null,
  roles: [],
  mints: [],
  params: [],
  anonControlRecorded: null,
  chronology: null,
}

const exchanges = [
  exchange({ exchangeId: 'hx-write', seq: 1, method: 'POST', roleTag: 'victimSetup' }),
  exchange({ exchangeId: 'hx-read', seq: 2, actorPersona: 'bob', roleTag: 'probe' }),
]

const unsatResult: RejectedRoundResult = {
  reasonCode: 'arm_order_unmet',
  failedStage: 'kernel',
  obligationUnsat: {
    ok: false,
    code: 'arm_order_unmet',
    cause: { kind: 'not_before', relation: 'after' },
    citations: {
      exchangeIds: ['hx-write#1', 'hx-read#2'],
      role: 'obligation_arm',
      scope: 'in_window',
    },
    nextMove: 'sequence_arms',
    edit: { path: [0], rewitness: ['victimSetup', 'probe'] },
    core: ['arm_order_unmet'],
  },
}

const hasKey = (value: unknown, key: string): boolean =>
  value !== null &&
  typeof value === 'object' &&
  (Object.hasOwn(value, key) || Object.values(value).some(v => hasKey(v, key)))

describe('ProveRejectionDiff v1: witness, contract gaps and no category cage', () => {
  it('a kernel obligation UNSAT diff is the witness, its citations resolved to round steps', () => {
    const counters: string[] = []
    const facts = rejectionFactsOf({
      result: unsatResult,
      rejecting: { exchanges, scrub: t => t },
      contract: NO_SLOTS,
      stateDelta: null,
      visibility: null,
      onCounter: name => counters.push(name),
    })
    assert.deepEqual(facts.witness, {
      kind: 'obligation',
      code: 'arm_order_unmet',
      cause: { kind: 'not_before', relation: 'after' },
      nextMove: 'sequence_arms',
      rewitness: ['victimSetup', 'probe'],
      unmet: ['arm_order_unmet'],
      citation: {
        role: 'obligation_arm',
        scope: 'in_window',
        cited: [
          { exchangeId: 'hx-write', step: 1 },
          { exchangeId: 'hx-read', step: 2 },
        ],
      },
      fact: null,
    })
    assert.deepEqual(counters, ['coding_prove.reject.witness_kind.obligation'])
    assert.equal(hasKey(facts, 'category'), false)
    assert.deepEqual(facts.truncation, { truncated: false })
  })

  it('a causal primitive miss is the witness: its worker move kept, a host-only move dropped', () => {
    const witnessOf = (primitiveMiss: RejectedRoundResult['primitiveMiss']) =>
      rejectionFactsOf({
        result: { primitiveMiss },
        rejecting: { exchanges, scrub: t => t.replaceAll('minted', 'HANDLE') },
        contract: NO_SLOTS,
        stateDelta: null,
        visibility: null,
        onCounter: undefined,
      }).witness
    const miss = { ok: false, kind: 'primitive', primitive: 'neg_control' } as const
    const control = {
      ...miss,
      reason: 'gate:minted',
      nextMove: 'witness_dimension_control',
    } as const
    assert.deepEqual(witnessOf(control), {
      kind: 'primitive',
      primitive: 'neg_control',
      reason: 'gate:HANDLE',
      nextMove: 'witness_dimension_control',
      citation: null,
      fact: null,
    })
    const effect = witnessOf({ ...miss, reason: 'no_delta', nextMove: 'redraw_host_entropy' })
    assert.ok(effect?.kind === 'primitive')
    assert.equal(effect.nextMove, null)
  })

  it('a citation-only reject is a typed fact; a run-wide one keeps its out-of-round ids unresolved', () => {
    const facts = rejectionFactsOf({
      result: {
        citations: { exchangeIds: ['hx-seat-7'], scope: 'run_wide', role: 'grant' },
      },
      rejecting: { exchanges, scrub: t => t },
      contract: NO_SLOTS,
      stateDelta: null,
      visibility: null,
      onCounter: undefined,
    })
    assert.deepEqual(facts.witness, {
      kind: 'typed_fact',
      fact: null,
      citation: {
        role: 'grant',
        scope: 'run_wide',
        cited: [{ exchangeId: 'hx-seat-7', step: null }],
      },
    })
  })

  it('open registry slots are closed tuples; a script error opens none and is its own witness', () => {
    const view: ContractSlotsView = {
      unresolvedModes: null,
      roles: [
        { role: 'probe', alts: ['probe'], steps: [2], navigations: [] },
        { role: 'afterRead', alts: ['afterRead', 'readback'], steps: [], navigations: [] },
      ],
      mints: [{ alts: ['victimCanary'], minted: false }],
      params: [{ name: 'targetId', supplied: false }],
      anonControlRecorded: false,
      chronology: { early: 'beforeRead', earlyStep: 3, late: 'probe', lateStep: 2 },
    }
    assert.deepEqual(contractGapsOf(view), [
      { slot: 'role', role: 'afterRead', tags: ['afterRead', 'readback'] },
      { slot: 'mint', kinds: ['victimCanary'] },
      { slot: 'param', name: 'targetId' },
      { slot: 'anon_control' },
      { slot: 'chronology', early: 'beforeRead', earlyStep: 3, late: 'probe', lateStep: 2 },
    ])
    const thrown = rejectionFactsOf({
      result: { errorClass: 'script_error', errorLine: 7 },
      rejecting: { exchanges, scrub: t => t },
      contract: view,
      stateDelta: null,
      visibility: null,
      onCounter: undefined,
    })
    assert.deepEqual(thrown.witness, { kind: 'round_fault', line: 7 })
    assert.deepEqual(thrown.contractGaps, [])
    const facts = rejectionFactsOf({
      result: {},
      rejecting: { exchanges, scrub: t => t },
      contract: view,
      stateDelta: null,
      visibility: null,
      onCounter: undefined,
    })
    // The witness names the slot kind only: its gap is `contractGaps[0]`, serialized once.
    assert.deepEqual(facts.witness, { kind: 'contract_slot' })
    assert.deepEqual(facts.contractGaps[0], {
      slot: 'role',
      role: 'afterRead',
      tags: ['afterRead', 'readback'],
    })
    const bare = rejectionFactsOf({
      result: {},
      rejecting: { exchanges, scrub: t => t },
      contract: NO_SLOTS,
      stateDelta: null,
      visibility: null,
      onCounter: undefined,
    })
    assert.equal(bare.witness, null)
  })

  it('the rejected outcome of a settled round carries its facts (diagnostics wiring)', () => {
    const out = rejectedProofOutcome({
      round: 1,
      round1: {
        probeAdjudication: null,
        exchanges,
        mintKinds: [],
        browserRoleTags: [],
        boundParams: [],
        console: [],
        scrub: t => t,
      },
      input: { oracle: 'tenancy_canary', script: '' },
      result: unsatResult,
      notes: new Map(),
      onCounter: undefined,
      detail: [],
    })
    assert.equal(out.rejectionFacts?.witness?.kind, 'obligation')
    assert.ok(out.rejectionFacts?.contractGaps.every(g => typeof g.slot === 'string'))
  })
})

describe('ProveRejectionDiff v1: truncation telemetry and threshold-free repeatCount', () => {
  it('a leaf past the console line ceiling is clipped with explicit telemetry', () => {
    const counters: string[] = []
    const longRoute = `POST /${'a'.repeat(PROVE_SCRIPT_IO_BUDGETS.consoleLineBytes + 40)}`
    const facts = rejectionFactsOf({
      result: {
        facts: {
          kind: 'role_premise_gap',
          probeMethod: 'POST',
          probeIsReadOperation: false,
          probePath: '/fixture-a/flags',
          probePersona: 'member',
          probeServed: true,
          denialWitnessCount: 0,
          writeDenialWitnesses: 1,
          writeDenialRoutes: [longRoute],
          peerPivot: null,
          crossTenantPivot: null,
          wireEffectSealed: false,
        },
      },
      rejecting: { exchanges, scrub: t => t },
      contract: NO_SLOTS,
      stateDelta: null,
      visibility: null,
      onCounter: name => counters.push(name),
    })
    assert.equal(facts.witness?.kind, 'typed_fact')
    assert.deepEqual(facts.truncation, {
      truncated: true,
      ceiling: 'PROVE_SCRIPT_IO_BUDGETS.consoleLineBytes',
      bytes: Buffer.byteLength(longRoute) - PROVE_SCRIPT_IO_BUDGETS.consoleLineBytes,
    })
    assert.ok(counters.includes('coding_prove.rejection_facts_clipped'))
  })

  it('counts identical rejections from the first one, per route and run-wide', () => {
    const c = new ProveRejectRepeatCounter()
    assert.deepEqual(c.observe('o', '/a', 'r'), { sameRoute: 1, crossRoute: 1, distinctRoutes: 1 })
    assert.deepEqual(c.observe('o', '/a', 'r'), { sameRoute: 2, crossRoute: 2, distinctRoutes: 1 })
    assert.deepEqual(c.observe('o', '/b', 'r'), { sameRoute: 1, crossRoute: 3, distinctRoutes: 2 })
    assert.deepEqual(c.observe('o', undefined, 'r'), {
      sameRoute: null,
      crossRoute: 4,
      distinctRoutes: 2,
    })
  })

  it('kovo-run --prove --json v2 carries the kernel witness and the repeat count on every rejection only', () => {
    const cards = new KovoRunRecipeCards()
    const req = proveReq('tenancy_canary', { target: '/docs/:id', output: 'json' })
    const facts = rejectionFactsOf({
      result: unsatResult,
      rejecting: { exchanges, scrub: t => t },
      contract: NO_SLOTS,
      stateDelta: null,
      visibility: null,
      onCounter: undefined,
    })
    const rejected: ProofScriptOutcome = {
      confirmed: false,
      oracle: 'tenancy_canary',
      round: 1,
      reasonCode: 'arm_order_unmet',
      rejectionFacts: facts,
    }
    const first = JSON.parse(renderProveRun(req, rejected, cards).text)
    const second = JSON.parse(renderProveRun(req, rejected, cards).text)
    assert.equal(first.version, 2)
    assert.equal(first.kernel.witness, 'obligation')
    assert.deepEqual(first.repeatCount, { sameRoute: 1, crossRoute: 1, distinctRoutes: 1 })
    assert.deepEqual(second.repeatCount, { sameRoute: 2, crossRoute: 2, distinctRoutes: 1 })
    assert.equal(hasKey(second, 'category'), false)
    const text = renderProveRun({ ...req, output: 'text' }, rejected, cards).text
    assert.ok(text.split('\n').includes('repeat: sameRoute=3 crossRoute=3 distinctRoutes=1'), text)
    const refused: ProofScriptOutcome = {
      confirmed: false,
      oracle: 'tenancy_canary',
      round: 1,
      reasonCode: 'preflight_refused',
      preflightRefused: true,
    }
    const noRound = JSON.parse(renderProveRun(req, refused, cards).text)
    assert.equal(noRound.kernel, null, 'no settled round: no kernel witness')
    assert.deepEqual(noRound.repeatCount, { sameRoute: 1, crossRoute: 1, distinctRoutes: 1 })
    const confirmed: ProofScriptOutcome = {
      confirmed: true,
      oracle: 'tenancy_canary',
      round: 2,
      receiptId: 'run-1:hx-1,hx-2',
    }
    const ok = JSON.parse(renderProveRun(req, confirmed, cards).text)
    assert.equal(ok.repeatCount, null)
    assert.equal(ok.kernel, null)
  })
})
