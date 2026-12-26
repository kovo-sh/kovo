/**
 * Type-safety wave A5 (rung 1, < 5s, no mocked Kovo seam): RBAC, replay and coverage outcomes name each absence on its
 * own arm. An unreadable premise fact never retires an obligation, a cut transcript never reads as "this principal has
 * no self read", a capsule tag outside the kernel union is refused while every union arm replays, and a ledger row's
 * host-ms stamps never mix with round ticks.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import {
  classifyProveOutcome,
  proveGapKindOf,
  REASON_CLASS,
  rolePremiseGapKeptOpen,
  type ProveOutcomeEvidence,
} from '../src/server/core/coverage/prove-outcome-classifier.ts'
import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel, type CausalProofRequest } from '../src/server/kernel/index.ts'
import { FRESH_TENANTS_UNATTESTED } from '../src/server/kernel/support/tenancy-grant-provenance.ts'
import { ensureMemberAlive } from '../src/server/verify/coding-prove/choreography/families/rbac-witnesses.choreography.ts'
import { newRoleWitnessAttempts } from '../src/server/verify/coding-prove/choreography/role-witness-attempts.ts'
import {
  blindExecWatchDue,
  hostMsLedger,
} from '../src/server/verify/coding-prove/prove-causal-blind-exec-producer.ts'
import type {
  ProveRoleWitnessPort,
  SameOriginTranscript,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import {
  dominancePairScopeOf,
  roleWitnessCloses,
} from '../src/server/verify/coding-prove/prove-rbac-premise-query.ts'
import { selfReadOf } from '../src/server/verify/coding-prove/prove-rbac-replay-peers.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import { readKernelInputSnapshot } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { isKisCausalCapsule } from '../src/server/verify/replay/kis-causal-capsule.ts'
import { captureCausalProofSnapshot } from '../src/server/verify/replay/kis-extended-capsules.ts'
import { KIS_INLINE_ONLY } from '../src/server/verify/replay/kis-v3-store-codec.ts'
import { causalRound } from './helpers/blind-exec-causal-round.ts'

const ORIGIN = 'https://app.example.test'

describe('coverage: every reason class and premise reading settles on its own arm', () => {
  const SETTLES = {
    enforced_control: 'enforced_control',
    probe_refusal: 'enforced_control',
    not_applicable: 'not_applicable',
    blocked_missing_prereq: 'blocked_missing_prereq',
    transient_error: 'transient_error',
    open: 'open',
    host_unarmed: 'open',
  } as const

  test('each code of the closed table settles exactly as its class', () => {
    for (const [reasonCode, cls] of Object.entries(REASON_CLASS)) {
      // A bare role-premise miss attaches no checked evidence: the premise reading below owns it.
      const want = reasonCode === 'missing_role_restriction_premise' ? 'open' : SETTLES[cls]
      assert.equal(classifyProveOutcome({ confirmed: false, reasonCode }), want, reasonCode)
    }
  })

  const miss = (fact?: unknown): ProveOutcomeEvidence => {
    const witness = { kind: 'premise', fact }
    return {
      confirmed: false,
      reasonCode: 'missing_role_restriction_premise',
      ...(fact === undefined ? {} : { rejectionFacts: { witness } }),
    }
  }
  const counted = (denialWitnessCount: unknown) => ({
    kind: 'role_premise_gap',
    denialWitnessCount,
  })

  test('a checked restriction retires the obligation; an unchecked or unreadable one keeps it open', () => {
    assert.equal(classifyProveOutcome(miss(counted(2))), 'not_applicable')
    for (const unattached of [miss(), miss({ kind: 'other_fact' })])
      assert.equal(classifyProveOutcome(unattached), 'open')
    for (const count of [0, undefined, '2', Number.NaN, -1, 1.5]) {
      const ev = miss(counted(count))
      assert.equal(classifyProveOutcome(ev), 'open', String(count))
      assert.equal(rolePremiseGapKeptOpen(ev), true, String(count))
      assert.equal(proveGapKindOf(ev), 'kernel_open', String(count))
    }
  })
})

describe('RBAC producers: a cut transcript is not an absent self read', () => {
  const served: RecordedRequestExchange = {
    exchangeId: 'me',
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/api/me',
    persona: 'member',
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"email":"member@example.test"}',
    timestampMs: 1,
  }
  const complete = (exchanges: readonly RecordedRequestExchange[]): SameOriginTranscript => ({
    kind: 'complete',
    exchanges,
    backfilled: new Set(),
  })
  const ledger = (transcript: SameOriginTranscript, target: string | null = null) =>
    ({
      kind: 'bound',
      witnesses: () => [],
      aliveProbeTarget: () => target,
      sameOriginExchanges: () => transcript,
      dispatchOrderOf: () => null,
      attempts: newRoleWitnessAttempts(),
    }) satisfies ProveRoleWitnessPort

  test('the self read is found, not recorded, or unknown', () => {
    const kindOf = (t: SameOriginTranscript, target?: string) =>
      selfReadOf(ledger(t, target), 'member', ORIGIN).kind
    assert.equal(kindOf(complete([served])), 'found')
    assert.equal(kindOf(complete([])), 'none_recorded')
    assert.equal(kindOf({ kind: 'truncated' }), 'transcript_truncated')
    assert.equal(kindOf({ kind: 'truncated' }, '/api/me'), 'found', 'the ledger names the target')
  })

  test('the alive read names the cut transcript and sends nothing', async () => {
    const sent: string[] = []
    const alive = (transcript: SameOriginTranscript) =>
      ensureMemberAlive({
        roleWitnessPort: ledger(transcript),
        credKey: 'member',
        origin: ORIGIN,
        budget: { timeoutMs: 1_000 },
        send: async req => {
          sent.push(req.pathAndQuery)
          return served
        },
      })
    const cut = await alive({ kind: 'truncated' })
    assert.deepEqual(cut, { kind: 'unavailable', reason: 'alive_transcript_truncated' })
    const none = await alive(complete([]))
    assert.deepEqual(none, { kind: 'unavailable', reason: 'no_alive_probe_target' })
    assert.deepEqual(sent, [])
    assert.equal((await alive(complete([served]))).kind, 'alive')
    assert.deepEqual(sent, ['/api/me'])
  })

  test('only a missing dominance pair has a candidate scope', () => {
    assert.equal(dominancePairScopeOf('no_denial_witnesses'), 'any_template')
    assert.equal(dominancePairScopeOf('sibling_path_not_prefix'), 'ancestor_prefix')
    assert.equal(dominancePairScopeOf('missing_actor_subject'), null)
    assert.equal(dominancePairScopeOf('soft_denial_single_operation'), null)
    assert.equal(dominancePairScopeOf(null), null)
    assert.equal(roleWitnessCloses('read_premise_no_same_handler_denial'), true)
  })
})

describe('host clocks: a host-ms ledger row is never a round-tick row', () => {
  const row: RawFactExchangeInput = {
    exchangeId: 'probe',
    seq: 1,
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/reports',
    status: 200,
    responseHeaders: {},
    responseBody: '',
    sentOrder: 3,
    doneOrder: 4,
  }

  test('re-stamping replaces both ticks, or clears them without a host window', () => {
    const stampsOf = (rows: ReturnType<typeof hostMsLedger>) =>
      rows.map(r => [r.sentOrder, r.doneOrder, r.startedAtMs, r.endedAtMs])
    const windowed = { kind: 'windowed', startedAtMs: 200, endedAtMs: 210, durationMs: 10 } as const
    const unwindowed = { kind: 'unwindowed', reason: 'end_unstamped' } as const
    assert.deepEqual(stampsOf(hostMsLedger([row], () => windowed)), [[200, 210, 200, 210]])
    assert.deepEqual(stampsOf(hostMsLedger([row], () => unwindowed)), [[null, null, null, null]])
    assert.deepEqual(stampsOf(hostMsLedger([row], () => undefined)), [[null, null, null, null]])
  })

  test('a tick-stamped row does not type-check as the host-ms ledger', () => {
    const { pair, listings } = causalRound()
    // @ts-expect-error a round-tick row carries no host-ms stamps
    assert.deepEqual(blindExecWatchDue([row], pair, listings), { kind: 'untimed' })
  })
})

describe('KIS causal capsules: every kernel arm replays, an unknown tag is refused', () => {
  interface Pin {
    readonly personas: readonly {
      readonly handle: string
      readonly headerName: string
      readonly headerValue: string
    }[]
    readonly exchanges: readonly {
      readonly id: string
      readonly method: string
      readonly pathAndQuery: string
      readonly persona: string | null
      readonly status: number
      readonly responseHeaders: Record<string, string>
      readonly body: string
      readonly requestJson?: unknown
    }[]
    readonly rehomePin: { readonly move: Record<string, unknown> }
  }
  const pin = JSON.parse(
    readFileSync(
      new URL('./parity/corpus/r305-causal-collection-birth-fp.json', import.meta.url),
      'utf8',
    ),
  ) as Pin
  const auth = new Map(pin.personas.map(p => [p.handle, { [p.headerName]: p.headerValue }]))
  const ledger = pin.exchanges.map((x, i): RawFactExchangeInput => {
    const body = x.requestJson === undefined ? null : JSON.stringify(x.requestJson)
    return {
      origin: ORIGIN,
      exchangeId: x.id,
      seq: i + 1,
      method: x.method,
      pathAndQuery: x.pathAndQuery,
      requestHeaders: {
        accept: 'application/json',
        ...(body === null ? {} : { 'content-type': 'application/json' }),
        ...auth.get(x.persona ?? ''),
      },
      ...(body === null ? {} : { requestBody: body }),
      status: x.status,
      responseHeaders: x.responseHeaders,
      responseBody: x.body,
    }
  })
  const id = [{ kind: 'key', key: 'id' }]
  const request = (move: Record<string, unknown>): CausalProofRequest =>
    ({
      family: 'small_domain_transition',
      ledger,
      premises: [],
      probe: 'pr',
      crossTenant: {
        victimTenancy: 'cross_tenant',
        runWide: { priorRunExchanges: [], freshTenant: FRESH_TENANTS_UNATTESTED },
      },
      effect: {
        kind: 'small_domain_transition',
        create: 'pc',
        entityPath: id,
        target: { kind: 'rehome', move },
        ownerBefore: 'ob',
        stability: { kind: 're_read', arm: 'rr' },
        ownerAfter: 'oa',
        probeField: { kind: 'none' },
        anonControl: 'ac',
        outsiderControl: 'oc',
        outsiderTenancy: 'cross_tenant',
        otherWrites: [],
      },
    }) as unknown as CausalProofRequest
  const { move } = pin.rehomePin

  test('a rejected collection_birth round reads back and replays as the same reject', () => {
    const kernel = createKernel()
    const intruded = { ...(move.originQuiesce as object), foreignMutationsInWindow: 1 }
    for (const originQuiesce of [
      move.originQuiesce,
      intruded,
      { kind: 'unquiesced', reason: 'drain' },
    ]) {
      const req = request({ ...move, originQuiesce })
      const live = kernel.evaluateCausalProof(req)
      assert.equal(live.confirmed, false)
      const snapshot = captureCausalProofSnapshot(req, live)
      const read = readKernelInputSnapshot(JSON.stringify(snapshot), KIS_INLINE_ONLY)
      assert.ok(read.ok, JSON.stringify(read))
      const replayed = evaluateSnapshot(read.snapshot)
      assert.equal(replayed?.confirmed, false)
      assert.equal(replayed?.reasonCode, snapshot.verdict.reasonCode)
    }
  })

  test('an arm that is missing, malformed or outside the union refuses the whole capsule', () => {
    assert.equal(isKisCausalCapsule(request(move)), true)
    const { listingReRead: _dropped, ...unread } = move
    for (const bad of [
      unread,
      { ...move, kind: 'collection_swap' },
      { ...move, kind: 'toString' },
      { ...move, kind: undefined },
      { ...move, originQuiesce: { kind: 'broker_origin_quiesced' } },
      { ...move, originQuiesce: undefined },
    ])
      assert.equal(isKisCausalCapsule(request(bad)), false, JSON.stringify(bad))
    assert.equal(isKisCausalCapsule({ ...request(move), family: 'unrecognized' }), false)
  })
})
