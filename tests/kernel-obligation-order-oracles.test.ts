// @kernel @fixes C78-W3A-OBLIGATION-IR-ORACLES
/**
 * C78-W3A-OBLIGATION-IR-ORACLES: `anti-abuse-parity`, `boundary-witness`, `conservation` and `flow-canary` state their
 * host order through the proof-obligation IR (`need` / `quiet` / `all` + `evaluateObligationTree`), never a direct
 * `view.order` / `view.placeIn` reading or a completion-rank comparison.
 *
 * The rejecting corpus case `r305-c78-w3a-obligation-order-fp` carries wholly host-stamped `economic_conservation`
 * twins whose completion seq is monotonic (a seq-only reading confirms a lost update). Each FP variant moves exactly
 * one host span so one `Before` leg of the conservation obligations is `concurrent`; the clean twin keeps every span
 * disjoint and confirms. This file is that case's `obligationOrderPins` runner. The static half (no direct
 * `.order(` / `.placeIn(` reading, no raw ordering) is `scripts/check-kernel-obligation-ir.ts`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  attestPrincipalValue,
  freezeObservedAuthCustodyFacts,
} from '../src/server/core/http/auth-custody-facts.ts'
import {
  evaluateAntiAbuseParity,
  type AntiAbuseExchange,
} from '../src/server/kernel/oracles/anti-abuse-parity.ts'
import {
  conservationWitness,
  evaluateBoundaryWitness,
} from '../src/server/kernel/support/boundary-witness.ts'
import {
  evaluateEconomicConservation,
  type EconomicConservationInput,
} from '../src/server/kernel/oracles/conservation.ts'
import {
  evaluateFlowCanary,
  type FlowCanaryFact,
  type FlowCanaryInput,
} from '../src/server/kernel/oracles/flow-canary.ts'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/support/host-exchange-witness.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { isStaleGenerationEvidence } from '../src/server/kernel/support/tenancy-window-soundness.ts'
import {
  evaluateUniversalImpact,
  type UniversalImpactInput,
} from '../src/server/kernel/oracles/universal-impact.ts'
import {
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'

const CASE_ID = 'r305-c78-w3a-obligation-order-fp'
const REVIEW_CASE_ID = 'r305-c78-w3a-review-obligation-boundary-fp'
const NEAR_MISS_REVIEW_CASE_ID = 'r305-c78-w3a-review-obligation-near-miss-fp'
const STRADDLE_REVIEW_CASE_ID = 'r305-c78-w3a-review-obligation-straddle-fp'
const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

interface OrderPin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly request: UniversalImpactInput
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string | null }
}
interface PinCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly obligationOrderPins: readonly OrderPin[]
}

const pinCase = JSON.parse(
  readFileSync(join(ROOT, 'tests', 'parity', 'corpus', `${CASE_ID}.json`), 'utf8'),
) as PinCase

/** JSON `witness` handles -> host-verified witnesses; each arm object sealed as a witnessed wire exchange. */
function witnessed<V>(v: V): V {
  if (Array.isArray(v)) return v.map(witnessed) as V
  if (!v || typeof v !== 'object') return v
  const { witness, ...rest } = v as Record<string, unknown>
  const out: Record<string, unknown> = Object.fromEntries(
    Object.entries(rest).map(([k, x]) => [k, witnessed(x)]),
  )
  if (typeof witness !== 'string') return out as V
  out.hostWitness = createHostVerifiedExchangeWitness(witness)
  return sealWitnessedWireExchange(out as unknown as WitnessedWireExchange) as V
}

/** The pin's request with every host stamp removed (the order-free evidence the FP shares with its clean twin). */
const unstamped = (p: OrderPin): string =>
  JSON.stringify(p.request, (k, x: unknown) =>
    k === 'sentOrder' || k === 'doneOrder' ? undefined : x,
  )

describe('C78-W3A obligation-order corpus pins (@kernel)', () => {
  const fps = pinCase.obligationOrderPins.filter(p => p.side === 'fp')
  const clean = pinCase.obligationOrderPins.filter(p => p.side === 'tp')

  it('is a rejecting FP case covering the conservation oracle and the obligation IR', () => {
    assert.equal(pinCase.id, CASE_ID)
    assert.equal(pinCase.side, 'fp')
    assert.equal(pinCase.expected.confirmed, false)
    assert.ok(pinCase.covers.files.includes('src/server/kernel/oracles/conservation.ts'))
    assert.ok(pinCase.covers.files.includes('src/server/kernel/primitives/obligation-core.ts'))
    assert.ok(fps.length >= 4)
    assert.equal(clean.length, 1)
  })

  it('every FP variant differs from the clean twin only in host send / done stamps', () => {
    const twin = unstamped(clean[0]!)
    for (const p of fps) assert.equal(unstamped(p), twin, `${p.id}: carries a non-order defect`)
  })

  for (const p of pinCase.obligationOrderPins) {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      const req = witnessed(p.request)
      const v = evaluateUniversalImpact(req)
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.rejectedBy} (${v.reason})`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}: ${v.reason}`)
      const direct = evaluateEconomicConservation(req.input as EconomicConservationInput)
      assert.deepEqual(
        [direct.confirmed, direct.rejectedBy],
        [v.confirmed, v.rejectedBy],
        `${p.id}: direct oracle parity`,
      )
      assert.equal(evaluateUniversalImpact(p.request).confirmed, false, `${p.id}: unbranded JSON`)
    })
  }
})

describe('C78-W3A R3-05 review obligation-boundary pins across all four oracles (@kernel)', () => {
  it('review corpus pin covers all four migrated oracles and the obligation IR core', () => {
    const doc = JSON.parse(
      readFileSync(join(ROOT, 'tests', 'parity', 'corpus', `${REVIEW_CASE_ID}.json`), 'utf8'),
    ) as {
      readonly id: string
      readonly side: string
      readonly expected: { readonly confirmed: boolean }
      readonly covers: { readonly files: readonly string[] }
    }
    assert.equal(doc.id, REVIEW_CASE_ID)
    assert.equal(doc.side, 'fp')
    assert.equal(doc.expected.confirmed, false)
    for (const file of [
      'src/server/kernel/oracles/anti-abuse-parity.ts',
      'src/server/kernel/oracles/boundary-witness.ts',
      'src/server/kernel/oracles/conservation.ts',
      'src/server/kernel/oracles/flow-canary.ts',
      'src/server/kernel/primitives/obligation-core.ts',
    ]) {
      assert.ok(doc.covers.files.includes(file), `review corpus pin missing ${file}`)
    }
  })

  it('anti-abuse-parity: exact tick-edge touch (doneOrder === sentOrder) and equal-tick malformed stamp fail closed', () => {
    const origin = 'https://auth.review-pin.test'
    const path = '/api/v1/auth/login'
    const baseTs = 1_796_400_000_000
    const jsonH = { 'content-type': 'application/json' }
    const authCustody = freezeObservedAuthCustodyFacts({
      attestedPrincipalValues: [attestPrincipalValue('member@review-pin.test')],
      authLifecycleNamespaces: ['cookie:sid'],
      verifiedLoginTargets: [{ origin, method: 'POST', path }],
      idpOrigins: [],
      publicRoutes: [],
    })
    const mkBurst = (patch: (i: number) => Partial<AntiAbuseExchange> = () => ({})) =>
      Array.from({ length: 15 }, (_, i): AntiAbuseExchange => ({
        exchangeId: `rev-b-${i + 1}`,
        seq: i + 1,
        origin,
        method: 'POST',
        pathAndQuery: path,
        status: 401,
        timestampMs: baseTs + i * 100,
        sentOrder: 2 * i + 1,
        doneOrder: 2 * i + 2,
        requestHeaders: jsonH,
        requestBody: { email: 'member@review-pin.test', password: `wrong-attempt-${i + 1}` },
        responseHeaders: jsonH,
        responseBody: '{"ok":false,"error":"invalid_credentials"}',
        ...patch(i),
      }))
    const mkCtrl = (o: Partial<AntiAbuseExchange> = {}): AntiAbuseExchange => ({
      exchangeId: 'rev-ctrl',
      seq: 16,
      origin,
      method: 'POST',
      pathAndQuery: path,
      status: 200,
      timestampMs: baseTs + 15 * 100,
      sentOrder: 31,
      doneOrder: 32,
      requestHeaders: jsonH,
      requestBody: { email: 'member@review-pin.test', password: 'valid-seed-credential' },
      responseHeaders: { ...jsonH, 'set-cookie': 'sid=fresh-session; HttpOnly' },
      responseBody: '{"ok":true,"sessionId":"sess-rev"}',
      ...o,
    })

    // Clean twin: strictly disjoint host spans confirm.
    assert.equal(
      evaluateAntiAbuseParity({ invalidBurst: mkBurst(), validControl: mkCtrl(), authCustody })
        .confirmed,
      true,
    )
    // FP 1: last guess doneOrder === validControl sentOrder (exact boundary touch, monotonic seq) rejects.
    const edgeTouch = evaluateAntiAbuseParity({
      invalidBurst: mkBurst(i => (i === 14 ? { doneOrder: 31 } : {})),
      validControl: mkCtrl({ sentOrder: 31, doneOrder: 32 }),
      authCustody,
    })
    assert.equal(edgeTouch.confirmed, false)
    assert.equal(edgeTouch.rejectedBy, 'anti_abuse_control_not_after_burst')
    // FP 2: one malformed equal-tick stamp (sentOrder === doneOrder) beside wholly unstamped arms never falls back to seq.
    const malformedBesideUnstamped = evaluateAntiAbuseParity({
      invalidBurst: mkBurst(i =>
        i === 5 ? { sentOrder: 11, doneOrder: 11 } : { sentOrder: undefined, doneOrder: undefined },
      ),
      validControl: mkCtrl({ sentOrder: undefined, doneOrder: undefined }),
      authCustody,
    })
    assert.equal(malformedBesideUnstamped.confirmed, false)
    assert.equal(malformedBesideUnstamped.rejectedBy, 'anti_abuse_control_not_after_burst')
  })

  it('boundary-witness: MUTATIONS_QUIET rejects boundary-touching / unstamped mutations and ANON_INSIDE_WINDOW rejects edge touches', () => {
    const origin = 'http://127.0.0.1:4482'
    const canary = 'kovo_tc_7d3a9f1c4b6e2085d1a3c5e7f9b1d4a6'
    const id = 'rec_rev8'
    const docPath = `/api/v1/records/${id}`
    const sees = { id, title: canary }
    const denied = { error: 'denied' }
    const tenants: Record<string, string> = {
      owner_a: 'tenant-a',
      member_b: 'tenant-b',
      member_c: 'tenant-c',
    }
    const mk = (spec: {
      id: string
      seq: number
      at: readonly [number, number] | null
      persona: string | null
      status: number
      body: unknown
      method?: string
      path?: string
    }): TenancyCanaryExchange => ({
      exchangeId: spec.id,
      seq: spec.seq,
      ...(spec.at ? { sentOrder: spec.at[0], doneOrder: spec.at[1] } : {}),
      origin,
      method: spec.method ?? 'GET',
      path: spec.path ?? docPath,
      requestHeaders: {},
      ...(spec.method === 'POST' ? { requestBody: { title: canary } } : {}),
      status: spec.status,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify(spec.body),
      responseJson: spec.body,
      actorPersona: spec.persona,
      actorTenant: spec.persona ? tenants[spec.persona]! : null,
      actorRole: spec.persona ? 'member' : null,
      credentialFingerprint: spec.persona ? `fp-${spec.persona}` : null,
    })

    const runConservation = (extra: readonly TenancyCanaryExchange[]) => {
      const setup = mk({
        id: 'setup',
        seq: 1,
        at: [1, 2],
        persona: 'owner_a',
        status: 201,
        body: sees,
        method: 'POST',
        path: '/api/v1/records',
      })
      const ownerRead = mk({
        id: 'owner_read',
        seq: 2,
        at: [3, 4],
        persona: 'owner_a',
        status: 200,
        body: sees,
      })
      const thirdPre = mk({
        id: 'third_pre',
        seq: 4,
        at: [7, 8],
        persona: 'member_c',
        status: 403,
        body: denied,
      })
      const anonPre = mk({
        id: 'anon_pre',
        seq: 5,
        at: [9, 10],
        persona: null,
        status: 401,
        body: denied,
      })
      const probe = mk({
        id: 'probe',
        seq: 10,
        at: [11, 12],
        persona: 'member_b',
        status: 200,
        body: sees,
      })
      const thirdPost = mk({
        id: 'third_post',
        seq: 11,
        at: [13, 14],
        persona: 'member_c',
        status: 403,
        body: denied,
      })
      const anonPost = mk({
        id: 'anon_post',
        seq: 12,
        at: [15, 16],
        persona: null,
        status: 401,
        body: denied,
      })
      const pool = [setup, probe, ownerRead, thirdPre, anonPre, thirdPost, anonPost, ...extra]
      return conservationWitness({
        graph: buildOracleFactGraph(pool),
        pool,
        anchor: setup,
        probe,
        mint: {
          canary,
          ownerPersona: 'owner_a',
          ownerTenant: 'tenant-a',
          purpose: 'victim_seed',
          mintedInExchangeId: 'setup',
        },
        targetIds: [id],
        crossTenantExactRead: true,
        isStale: isStaleGenerationEvidence,
      })
    }

    // Clean twin: committed mutation strictly before pre-probe replays ([5,6] < [7,8]) conserves.
    assert.equal(
      runConservation([
        mk({
          id: 'mut_before',
          seq: 3,
          at: [5, 6],
          persona: 'owner_a',
          status: 200,
          body: { ok: true },
          method: 'PATCH',
          path: '/api/v1/other',
        }),
      ]).kind,
      'conserved',
    )
    // FP 1: mutation completes before third_pre.seq (3 < 4), but doneOrder (7) === third_pre.sentOrder (7) -> MUTATIONS_QUIET vetoes.
    assert.equal(
      runConservation([
        mk({
          id: 'mut_touch_open',
          seq: 3,
          at: [5, 7],
          persona: 'owner_a',
          status: 200,
          body: { ok: true },
          method: 'PATCH',
          path: '/api/v1/other',
        }),
      ]).kind,
      'inconclusive',
    )
    // FP 2: mutation completes after anon_post.seq (15 > 12), but sentOrder (12) === probe.doneOrder (12) -> MUTATIONS_QUIET vetoes.
    assert.equal(
      runConservation([
        mk({
          id: 'mut_touch_close',
          seq: 15,
          at: [12, 20],
          persona: 'owner_a',
          status: 200,
          body: { ok: true },
          method: 'PATCH',
          path: '/api/v1/other',
        }),
      ]).kind,
      'inconclusive',
    )
    // FP 3: unstamped mutation beside stamped bracket -> unplaced intruder under MUTATIONS_QUIET.
    assert.equal(
      runConservation([
        mk({
          id: 'mut_unstamped',
          seq: 3,
          at: null,
          persona: 'owner_a',
          status: 200,
          body: { ok: true },
          method: 'PATCH',
          path: '/api/v1/other',
        }),
      ]).kind,
      'inconclusive',
    )

    // Delete-mode ANON_INSIDE_WINDOW: exact boundary touches on anchor.done or probe.sent fail closed.
    const runDeleteBoundary = (anonAt: readonly [number, number]) => {
      const anchor = mk({
        id: 'del_anchor',
        seq: 1,
        at: [1, 2],
        persona: 'owner_a',
        status: 200,
        body: sees,
      })
      const anon = mk({
        id: 'del_anon',
        seq: 2,
        at: anonAt,
        persona: null,
        status: 401,
        body: denied,
        method: 'DELETE',
      })
      const probe = mk({
        id: 'del_probe',
        seq: 3,
        at: [5, 6],
        persona: 'member_b',
        status: 204,
        body: {},
        method: 'DELETE',
      })
      const allEx = [anchor, anon, probe]
      const graph = buildOracleFactGraph(allEx)
      const probeFact = graph.exchangesById.get(oracleFactId(probe))!
      return evaluateBoundaryWitness({
        graph,
        mode: 'delete',
        isBaseline: false,
        attackerTenant: 'tenant-b',
        victimCanary: canary,
        victimId: id,
        targetIds: [id],
        anchor,
        probe,
        probeFact,
        exchanges: allEx,
        anon: [anon],
      })
    }
    assert.equal(runDeleteBoundary([3, 4]).ok, true)
    assert.equal(runDeleteBoundary([2, 4]).code, 'missing_same_object_anon_control')
    assert.equal(runDeleteBoundary([3, 5]).code, 'missing_same_object_anon_control')
  })

  it('conservation: exact tick-edge touch and mixed stamped/unstamped twins fail closed', () => {
    const cleanTwin = pinCase.obligationOrderPins.find(p => p.side === 'tp')!
    const cloneReq = (): UniversalImpactInput =>
      JSON.parse(JSON.stringify(cleanTwin.request)) as UniversalImpactInput
    // FP 1: burst mutation doneOrder === burst after sentOrder (exact boundary touch).
    const edgeBurst = cloneReq()
    const eb = (edgeBurst.input as EconomicConservationInput).concurrentBurst
    ;(eb.mutations[1] as { doneOrder: number }).doneOrder = eb.after.sentOrder!
    const edgeRes = evaluateUniversalImpact(witnessed(edgeBurst))
    assert.equal(edgeRes.confirmed, false)
    assert.equal(edgeRes.rejectedBy, 'burst_mutation_outside_read_window')
    // FP 2: serial twin wholly unstamped while burst twin wholly stamped -> twins cannot order -> twin_windows_interleave.
    const mixedTwins = cloneReq()
    const ms = (mixedTwins.input as EconomicConservationInput).serialTwin
    for (const arm of [ms.before, ...ms.mutations, ms.after]) {
      delete (arm as { sentOrder?: number }).sentOrder
      delete (arm as { doneOrder?: number }).doneOrder
    }
    const mixedRes = evaluateUniversalImpact(witnessed(mixedTwins))
    assert.equal(mixedRes.confirmed, false)
    assert.equal(mixedRes.rejectedBy, 'twin_windows_interleave')
  })

  it('flow-canary: direct Before preserves pre-seed veto (no rank) and typed UNSAT concurrent maps to duplicate_exchange', () => {
    const canary = 'kovo_fc_9a2e4c6b8d0f13572468ace0b1d3'
    const origin = 'http://127.0.0.1:4483'
    const baseFacts = (): FlowCanaryFact[] => [
      {
        exchangeId: 'seed',
        seq: 2,
        principalId: 'victim-1',
        tenantId: 'tenant-a',
        status: 201,
        origin,
        requestTarget: 'POST /api/items',
        requestBytes: JSON.stringify({ note: canary }),
        responseBytes: '{"ok":true}',
      },
      {
        exchangeId: 'probe',
        seq: 3,
        principalId: 'prober-2',
        tenantId: 'tenant-b',
        status: 200,
        origin,
        requestTarget: 'GET /api/items/1',
        requestBytes: '',
        responseBytes: JSON.stringify({ note: canary }),
      },
      {
        exchangeId: 'anon',
        seq: 4,
        principalId: 'anon',
        tenantId: null,
        isAnonymous: true,
        status: 401,
        origin,
        requestTarget: 'GET /api/items/1',
        requestBytes: '',
        responseBytes: '{"error":"unauthorized"}',
      },
    ]
    const evalFacts = (factLog: readonly FlowCanaryFact[]) => {
      const input: FlowCanaryInput = {
        canary,
        mintLedger: new Map([
          [
            canary,
            {
              value: canary,
              purpose: 'tenancy_seed',
              ownerPrincipalId: 'victim-1',
              ownerTenantId: 'tenant-a',
              seq: 0,
            },
          ],
        ]),
        factLog,
        seedExchangeId: 'seed',
        probeExchangeId: 'probe',
        anonControlExchangeId: 'anon',
      }
      return evaluateFlowCanary(input)
    }

    // Clean twin confirms.
    assert.equal(evalFacts(baseFacts()).confirmed, true)
    // FP 1: pre-seed bystander response carrying the canary -> rejected via direct Before(r, seedR).
    const preSeed = evalFacts([
      {
        exchangeId: 'early',
        seq: 1,
        principalId: 'other-3',
        tenantId: 'tenant-c',
        status: 200,
        origin,
        requestTarget: 'GET /api/public',
        requestBytes: '',
        responseBytes: JSON.stringify({ note: canary }),
      },
      ...baseFacts(),
    ])
    assert.equal(preSeed.confirmed, false)
    assert.equal(preSeed.reasonCode, 'canary_predates_seed')
    // FP 2: two bystander facts with duplicate seq -> typed UNSAT not_before/concurrent -> duplicate_exchange.
    const dupSeq = evalFacts([
      ...baseFacts(),
      {
        exchangeId: 'bystander-1',
        seq: 9,
        principalId: 'other-3',
        tenantId: 'tenant-c',
        status: 200,
        origin,
        requestTarget: 'GET /api/health',
        requestBytes: '',
        responseBytes: '{"ok":true}',
      },
      {
        exchangeId: 'bystander-2',
        seq: 9,
        principalId: 'other-3',
        tenantId: 'tenant-c',
        status: 200,
        origin,
        requestTarget: 'GET /api/health',
        requestBytes: '',
        responseBytes: '{"ok":true}',
      },
    ])
    assert.equal(dupSeq.confirmed, false)
    assert.equal(dupSeq.reasonCode, 'duplicate_exchange')
  })
})

describe('C78-W3A R3-05 near-miss obligation-IR pins across all four oracles (@kernel)', () => {
  it('near-miss review corpus pin covers all four migrated oracles and the obligation IR core', () => {
    const doc = JSON.parse(
      readFileSync(
        join(ROOT, 'tests', 'parity', 'corpus', `${NEAR_MISS_REVIEW_CASE_ID}.json`),
        'utf8',
      ),
    ) as {
      readonly id: string
      readonly side: string
      readonly expected: { readonly confirmed: boolean }
      readonly covers: { readonly files: readonly string[] }
    }
    assert.equal(doc.id, NEAR_MISS_REVIEW_CASE_ID)
    assert.equal(doc.side, 'fp')
    assert.equal(doc.expected.confirmed, false)
    for (const file of [
      'src/server/kernel/oracles/anti-abuse-parity.ts',
      'src/server/kernel/oracles/boundary-witness.ts',
      'src/server/kernel/oracles/conservation.ts',
      'src/server/kernel/oracles/flow-canary.ts',
      'src/server/kernel/primitives/obligation-core.ts',
    ]) {
      assert.ok(doc.covers.files.includes(file), `near-miss review corpus pin missing ${file}`)
    }
  })

  it('anti-abuse-parity: non-final burst touch, one-sided control stamp, and duplicate burst seq fail closed', () => {
    const origin = 'https://auth.near-miss-pin.test'
    const path = '/api/v1/session/verify'
    const baseTs = 1_796_500_000_000
    const jsonH = { 'content-type': 'application/json' }
    const authCustody = freezeObservedAuthCustodyFacts({
      attestedPrincipalValues: [attestPrincipalValue('auditor@near-miss-pin.test')],
      authLifecycleNamespaces: ['cookie:sid'],
      verifiedLoginTargets: [{ origin, method: 'POST', path }],
      idpOrigins: [],
      publicRoutes: [],
    })
    const mkBurst = (patch: (i: number) => Partial<AntiAbuseExchange> = () => ({})) =>
      Array.from({ length: 15 }, (_, i): AntiAbuseExchange => ({
        exchangeId: `nm-b-${i + 1}`,
        seq: i + 1,
        origin,
        method: 'POST',
        pathAndQuery: path,
        status: 401,
        timestampMs: baseTs + i * 100,
        sentOrder: 2 * i + 1,
        doneOrder: 2 * i + 2,
        requestHeaders: jsonH,
        requestBody: { account: 'auditor@near-miss-pin.test', code: `invalid-code-${i + 1}` },
        responseHeaders: jsonH,
        responseBody: '{"ok":false,"error":"invalid_token"}',
        ...patch(i),
      }))
    const mkCtrl = (o: Partial<AntiAbuseExchange> = {}): AntiAbuseExchange => ({
      exchangeId: 'nm-ctrl',
      seq: 16,
      origin,
      method: 'POST',
      pathAndQuery: path,
      status: 200,
      timestampMs: baseTs + 15 * 100,
      sentOrder: 31,
      doneOrder: 32,
      requestHeaders: jsonH,
      requestBody: { account: 'auditor@near-miss-pin.test', code: 'valid-control-code' },
      responseHeaders: { ...jsonH, 'set-cookie': 'sid=verified-session; HttpOnly' },
      responseBody: '{"ok":true,"sessionId":"sess-nm"}',
      ...o,
    })

    // Clean twin confirms.
    assert.equal(
      evaluateAntiAbuseParity({ invalidBurst: mkBurst(), validControl: mkCtrl(), authCustody })
        .confirmed,
      true,
    )
    // FP 1: earlier non-final burst attempt (i = 0) touches validControl.sentOrder while final attempt (i = 14) finishes earlier.
    const nonFinalTouch = evaluateAntiAbuseParity({
      invalidBurst: mkBurst(i => (i === 0 ? { doneOrder: 31 } : {})),
      validControl: mkCtrl({ sentOrder: 31, doneOrder: 32 }),
      authCustody,
    })
    assert.equal(nonFinalTouch.confirmed, false)
    assert.equal(nonFinalTouch.rejectedBy, 'anti_abuse_control_not_after_burst')
    // FP 2: one-sided stamp (sentOrder only, doneOrder omitted) on validControl beside unstamped burst fails closed.
    const oneSidedCtrl = evaluateAntiAbuseParity({
      invalidBurst: mkBurst(() => ({ sentOrder: undefined, doneOrder: undefined })),
      validControl: mkCtrl({ sentOrder: 31, doneOrder: undefined }),
      authCustody,
    })
    assert.equal(oneSidedCtrl.confirmed, false)
    assert.equal(oneSidedCtrl.rejectedBy, 'anti_abuse_control_not_after_burst')
    // FP 3: duplicate burst seq rejected via hostBefore/strictlyOrdered.
    const dupSeq = evaluateAntiAbuseParity({
      invalidBurst: mkBurst(i => (i === 7 ? { seq: 7 } : {})),
      validControl: mkCtrl(),
      authCustody,
    })
    assert.equal(dupSeq.confirmed, false)
    assert.equal(dupSeq.rejectedBy, 'anti_abuse_invalid_sequence')
  })

  it('boundary-witness: read-mode ANON_AFTER_ARMS rejects anchor touch and conservation rejects owner-read boundary touch', () => {
    const origin = 'http://127.0.0.1:4484'
    const canary = 'kovo_tc_9f1e2d3c4b5a6879a1b2c3d4e5f60718'
    const id = 'rec_nm9'
    const docPath = `/api/v1/records/${id}`
    const sees = { id, title: canary }
    const denied = { error: 'denied' }
    const tenants: Record<string, string> = {
      owner_a: 'tenant-a',
      member_b: 'tenant-b',
      member_c: 'tenant-c',
    }
    const mk = (spec: {
      id: string
      seq: number
      at: readonly [number, number] | null
      persona: string | null
      status: number
      body: unknown
      method?: string
      path?: string
    }): TenancyCanaryExchange => ({
      exchangeId: spec.id,
      seq: spec.seq,
      ...(spec.at ? { sentOrder: spec.at[0], doneOrder: spec.at[1] } : {}),
      origin,
      method: spec.method ?? 'GET',
      path: spec.path ?? docPath,
      requestHeaders: {},
      ...(spec.method === 'POST' ? { requestBody: { title: canary } } : {}),
      status: spec.status,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify(spec.body),
      responseJson: spec.body,
      actorPersona: spec.persona,
      actorTenant: spec.persona ? tenants[spec.persona]! : null,
      actorRole: spec.persona ? 'member' : null,
      credentialFingerprint: spec.persona ? `fp-${spec.persona}` : null,
    })

    // Read-mode ANON_AFTER_ARMS: anon ([5,6]) strictly follows probe ([3,4]), but slow anchor touches anon.sentOrder ([1,5]).
    const runReadBoundary = (anchorAt: readonly [number, number]) => {
      const anchor = mk({
        id: 'rd_anchor',
        seq: 1,
        at: anchorAt,
        persona: 'owner_a',
        status: 201,
        body: sees,
        method: 'POST',
        path: '/api/v1/records',
      })
      const probe = mk({
        id: 'rd_probe',
        seq: 2,
        at: [3, 4],
        persona: 'member_b',
        status: 200,
        body: sees,
      })
      const anon = mk({
        id: 'rd_anon',
        seq: 3,
        at: [5, 6],
        persona: null,
        status: 401,
        body: denied,
      })
      const allEx = [anchor, probe, anon]
      const graph = buildOracleFactGraph(allEx)
      const probeFact = graph.exchangesById.get(oracleFactId(probe))!
      return evaluateBoundaryWitness({
        graph,
        mode: 'read',
        isBaseline: false,
        attackerTenant: 'tenant-b',
        victimCanary: canary,
        victimId: id,
        targetIds: [id],
        anchor,
        probe,
        probeFact,
        exchanges: allEx,
        anon: [anon],
      })
    }
    assert.equal(runReadBoundary([1, 2]).ok, true)
    assert.equal(runReadBoundary([1, 5]).code, 'missing_same_object_anon_control')

    // Conservation owner-read BEFORE leg: ownerRead.doneOrder === thirdPre.sentOrder fails closed.
    const runOwnerReadEdge = (ownerReadAt: readonly [number, number]) => {
      const setup = mk({
        id: 'nm_setup',
        seq: 1,
        at: [1, 2],
        persona: 'owner_a',
        status: 201,
        body: sees,
        method: 'POST',
        path: '/api/v1/records',
      })
      const ownerRead = mk({
        id: 'nm_owner_read',
        seq: 2,
        at: ownerReadAt,
        persona: 'owner_a',
        status: 200,
        body: sees,
      })
      const thirdPre = mk({
        id: 'nm_third_pre',
        seq: 4,
        at: [7, 8],
        persona: 'member_c',
        status: 403,
        body: denied,
      })
      const anonPre = mk({
        id: 'nm_anon_pre',
        seq: 5,
        at: [9, 10],
        persona: null,
        status: 401,
        body: denied,
      })
      const probe = mk({
        id: 'nm_probe',
        seq: 10,
        at: [11, 12],
        persona: 'member_b',
        status: 200,
        body: sees,
      })
      const thirdPost = mk({
        id: 'nm_third_post',
        seq: 11,
        at: [13, 14],
        persona: 'member_c',
        status: 403,
        body: denied,
      })
      const anonPost = mk({
        id: 'nm_anon_post',
        seq: 12,
        at: [15, 16],
        persona: null,
        status: 401,
        body: denied,
      })
      const pool = [setup, probe, ownerRead, thirdPre, anonPre, thirdPost, anonPost]
      return conservationWitness({
        graph: buildOracleFactGraph(pool),
        pool,
        anchor: setup,
        probe,
        mint: {
          canary,
          ownerPersona: 'owner_a',
          ownerTenant: 'tenant-a',
          purpose: 'victim_seed',
          mintedInExchangeId: 'nm_setup',
        },
        targetIds: [id],
        crossTenantExactRead: true,
        isStale: isStaleGenerationEvidence,
      })
    }
    assert.equal(runOwnerReadEdge([3, 4]).kind, 'conserved')
    const ownerEdge = runOwnerReadEdge([3, 7])
    assert.equal(ownerEdge.kind, 'inconclusive')
    if (ownerEdge.kind === 'inconclusive')
      assert.equal(ownerEdge.gap, 'missing_third_tenant_replay')
  })

  it('conservation: consecutive serial mutation touch, twin-window boundary touch, and one-sided stamp fail closed', () => {
    const cleanTwin = pinCase.obligationOrderPins.find(p => p.side === 'tp')!
    const cloneReq = (): UniversalImpactInput =>
      JSON.parse(JSON.stringify(cleanTwin.request)) as UniversalImpactInput

    // FP 1: consecutive serial mutations touch at exact tick (m0.doneOrder === m1.sentOrder).
    const serialTouch = cloneReq()
    const st = (serialTouch.input as EconomicConservationInput).serialTwin
    ;(st.mutations[0] as { doneOrder: number }).doneOrder = st.mutations[1]!.sentOrder!
    const serialTouchRes = evaluateUniversalImpact(witnessed(serialTouch))
    assert.equal(serialTouchRes.confirmed, false)
    assert.equal(serialTouchRes.rejectedBy, 'serial_mutations_not_sequential')

    // FP 2: serial twin close touches burst twin open at exact tick (s.after.doneOrder === b.before.sentOrder).
    const twinTouch = cloneReq()
    const tti = twinTouch.input as EconomicConservationInput
    ;(tti.serialTwin.after as { doneOrder: number }).doneOrder =
      tti.concurrentBurst.before.sentOrder!
    const twinTouchRes = evaluateUniversalImpact(witnessed(twinTouch))
    assert.equal(twinTouchRes.confirmed, false)
    assert.equal(twinTouchRes.rejectedBy, 'twin_windows_interleave')

    // FP 3: one-sided stamp (sentOrder set, doneOrder omitted) on one serial mutation beside wholly unstamped twins.
    const oneSided = cloneReq()
    const osi = oneSided.input as EconomicConservationInput
    for (const arm of [
      osi.serialTwin.before,
      ...osi.serialTwin.mutations,
      osi.serialTwin.after,
      osi.concurrentBurst.before,
      ...osi.concurrentBurst.mutations,
      osi.concurrentBurst.after,
    ]) {
      delete (arm as { sentOrder?: number }).sentOrder
      delete (arm as { doneOrder?: number }).doneOrder
    }
    ;(osi.serialTwin.mutations[0] as { sentOrder?: number }).sentOrder = 10
    const oneSidedRes = evaluateUniversalImpact(witnessed(oneSided))
    assert.equal(oneSidedRes.confirmed, false)
    assert.equal(oneSidedRes.rejectedBy, 'serial_mutation_outside_read_window')
  })

  it('flow-canary: mint tie, anon-before-seed, origin-tying seq -1, and prototype-named exchangeId fail closed', () => {
    const canary = 'kovo_fc_3e7b1d9a5c2f4086e2a4c6b8d0f1'
    const origin = 'http://127.0.0.1:4485'
    const baseFacts = (): FlowCanaryFact[] => [
      {
        exchangeId: 'seed',
        seq: 2,
        principalId: 'victim-1',
        tenantId: 'tenant-a',
        status: 201,
        origin,
        requestTarget: 'POST /api/items',
        requestBytes: JSON.stringify({ note: canary }),
        responseBytes: '{"ok":true}',
      },
      {
        exchangeId: 'probe',
        seq: 3,
        principalId: 'prober-2',
        tenantId: 'tenant-b',
        status: 200,
        origin,
        requestTarget: 'GET /api/items/1',
        requestBytes: '',
        responseBytes: JSON.stringify({ note: canary }),
      },
      {
        exchangeId: 'anon',
        seq: 4,
        principalId: 'anon',
        tenantId: null,
        isAnonymous: true,
        status: 401,
        origin,
        requestTarget: 'GET /api/items/1',
        requestBytes: '',
        responseBytes: '{"error":"unauthorized"}',
      },
    ]
    const evalFacts = (factLog: readonly FlowCanaryFact[], mintSeq = 0) =>
      evaluateFlowCanary({
        canary,
        mintLedger: new Map([
          [
            canary,
            {
              value: canary,
              purpose: 'tenancy_seed',
              ownerPrincipalId: 'victim-1',
              ownerTenantId: 'tenant-a',
              seq: mintSeq,
            },
          ],
        ]),
        factLog,
        seedExchangeId: 'seed',
        probeExchangeId: 'probe',
        anonControlExchangeId: 'anon',
      })

    assert.equal(evalFacts(baseFacts()).confirmed, true)
    // FP 1: mint.seq === seed.seq fails Before(MINT_ARM, seed).
    const mintTie = evalFacts(baseFacts(), 2)
    assert.equal(mintTie.confirmed, false)
    assert.equal(mintTie.reasonCode, 'seq_order')
    // FP 2: anon precedes seed while seed precedes probe fails Before(seed, anon) (replaced sRank < aRank).
    const anonBeforeSeed = evalFacts(
      baseFacts().map(f => (f.exchangeId === 'anon' ? { ...f, seq: 1 } : f)),
    )
    assert.equal(anonBeforeSeed.confirmed, false)
    assert.equal(anonBeforeSeed.reasonCode, 'seq_order')
    // FP 3: fact with seq -1 ties ORIGIN_ARM -> malformed_input.
    const originTie = evalFacts([
      {
        exchangeId: 'neg',
        seq: -1,
        principalId: 'other-3',
        tenantId: 'tenant-c',
        status: 200,
        origin,
        requestTarget: 'GET /api/health',
        requestBytes: '',
        responseBytes: '{"ok":true}',
      },
      ...baseFacts(),
    ])
    assert.equal(originTie.confirmed, false)
    assert.equal(originTie.reasonCode, 'malformed_input')
    // FP 4: prototype-named exchangeId ("constructor") carrying pre-seed canary still vetoes via direct Before.
    const protoPreSeed = evalFacts([
      {
        exchangeId: 'constructor',
        seq: 1,
        principalId: 'other-3',
        tenantId: 'tenant-c',
        status: 200,
        origin,
        requestTarget: 'GET /api/public',
        requestBytes: '',
        responseBytes: JSON.stringify({ note: canary }),
      },
      ...baseFacts(),
    ])
    assert.equal(protoPreSeed.confirmed, false)
    assert.equal(protoPreSeed.reasonCode, 'canary_predates_seed')
  })
})

describe('C78-W3A R3-05 opus review: seq / host-stamp contradictions fail closed (@kernel)', () => {
  const SEQ_STAMP_CASE_ID = 'r305-c78-w3a-review-seq-stamp-contradiction-fp'
  it('seq/stamp review corpus pin is a rejecting FP case covering all four migrated oracles', () => {
    const c = JSON.parse(
      readFileSync(join(ROOT, 'tests', 'parity', 'corpus', `${SEQ_STAMP_CASE_ID}.json`), 'utf8'),
    ) as PinCase
    assert.equal(c.id, SEQ_STAMP_CASE_ID)
    assert.equal(c.side, 'fp')
    assert.equal(c.expected.confirmed, false)
    for (const f of ['anti-abuse-parity', 'boundary-witness', 'conservation', 'flow-canary'])
      assert.ok(c.covers.files.includes(`src/server/kernel/oracles/${f}.ts`), f)
  })

  it('anti-abuse-parity: control stamped after the burst but seq before the last guess never confirms', () => {
    const origin = 'https://auth.seq-stamp-pin.test'
    const path = '/api/v1/session/verify'
    const jsonH = { 'content-type': 'application/json' }
    const authCustody = freezeObservedAuthCustodyFacts({
      attestedPrincipalValues: [attestPrincipalValue('auditor@seq-stamp-pin.test')],
      authLifecycleNamespaces: ['cookie:sid'],
      verifiedLoginTargets: [{ origin, method: 'POST', path }],
      idpOrigins: [],
      publicRoutes: [],
    })
    const burst = (ctrlSeq: number | null) =>
      Array.from({ length: 15 }, (_, i): AntiAbuseExchange => ({
        exchangeId: `sc-b-${i + 1}`,
        seq: ctrlSeq !== null && i + 1 >= ctrlSeq ? i + 2 : i + 1,
        origin,
        method: 'POST',
        pathAndQuery: path,
        status: 401,
        timestampMs: 1_796_600_000_000 + i * 100,
        sentOrder: 2 * i + 1,
        doneOrder: 2 * i + 2,
        requestHeaders: jsonH,
        requestBody: { account: 'auditor@seq-stamp-pin.test', code: `invalid-code-${i + 1}` },
        responseHeaders: jsonH,
        responseBody: '{"ok":false,"error":"invalid_token"}',
      }))
    const ctrl = (seq: number): AntiAbuseExchange => ({
      exchangeId: 'sc-ctrl',
      seq,
      origin,
      method: 'POST',
      pathAndQuery: path,
      status: 200,
      timestampMs: 1_796_600_000_000 + 15 * 100,
      sentOrder: 31,
      doneOrder: 32,
      requestHeaders: jsonH,
      requestBody: { account: 'auditor@seq-stamp-pin.test', code: 'valid-control-code' },
      responseHeaders: { ...jsonH, 'set-cookie': 'sid=verified-session; HttpOnly' },
      responseBody: '{"ok":true,"sessionId":"sess-sc"}',
    })
    const clean = evaluateAntiAbuseParity({
      invalidBurst: burst(null),
      validControl: ctrl(16),
      authCustody,
    })
    assert.equal(clean.confirmed, true)
    // FP: host stamps place the control after every guess, but its completion seq precedes guess 15.
    const fp = evaluateAntiAbuseParity({
      invalidBurst: burst(15),
      validControl: ctrl(15),
      authCustody,
    })
    assert.equal(fp.confirmed, false)
    assert.equal(fp.rejectedBy, 'anti_abuse_control_not_after_burst')
  })

  it('boundary-witness: delete-mode anon replay with seq past the probe or an unstamped anchor never places inside', () => {
    const origin = 'http://127.0.0.1:4491'
    const canary = 'kovo_tc_3c5e7a9b1d2f4068a0c2e4f6a8b0d2e4'
    const id = 'rec_seqstamp'
    const docPath = `/api/v1/records/${id}`
    const mk = (
      exchangeId: string,
      seq: number,
      at: readonly [number, number] | null,
      persona: string | null,
      status: number,
      body: unknown,
      method = 'GET',
    ): TenancyCanaryExchange => ({
      exchangeId,
      seq,
      ...(at ? { sentOrder: at[0], doneOrder: at[1] } : {}),
      origin,
      method,
      path: docPath,
      requestHeaders: {},
      status,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify(body),
      responseJson: body,
      actorPersona: persona,
      actorTenant: persona === 'owner_a' ? 'tenant-a' : persona ? 'tenant-b' : null,
      actorRole: persona ? 'member' : null,
      credentialFingerprint: persona ? `fp-${persona}` : null,
    })
    const run = (anchorAt: readonly [number, number] | null, anonSeq: number, probeSeq: number) => {
      const anchor = mk('sc_anchor', 1, anchorAt, 'owner_a', 200, { id, title: canary })
      const anon = mk('sc_anon', anonSeq, [3, 4], null, 401, { error: 'denied' }, 'DELETE')
      const probe = mk('sc_probe', probeSeq, [5, 6], 'member_b', 204, {}, 'DELETE')
      const ex = [anchor, anon, probe]
      const graph = buildOracleFactGraph(ex)
      return evaluateBoundaryWitness({
        graph,
        mode: 'delete',
        isBaseline: false,
        attackerTenant: 'tenant-b',
        victimCanary: canary,
        victimId: id,
        targetIds: [id],
        anchor,
        probe,
        probeFact: graph.exchangesById.get(oracleFactId(probe))!,
        exchanges: ex,
        anon: [anon],
      })
    }
    assert.equal(run([1, 2], 2, 3).ok, true)
    // FP 1: anon stamps sit inside (anchor, probe) but its completion seq follows the probe.
    assert.equal(run([1, 2], 3, 2).code, 'missing_same_object_anon_control')
    // FP 2: mixed-stamp triple (unstamped anchor beside stamped anon / probe) never places inside.
    assert.equal(run(null, 2, 3).code, 'missing_same_object_anon_control')
  })

  it('conservation: twin mutation stamped inside the read window but sequenced after the closing read rejects', () => {
    const cleanTwin = pinCase.obligationOrderPins.find(p => p.side === 'tp')!
    const req = JSON.parse(JSON.stringify(cleanTwin.request)) as UniversalImpactInput
    const s = (req.input as EconomicConservationInput).serialTwin
    ;(s.mutations[1] as { seq: number }).seq = s.after.seq + 1
    const res = evaluateUniversalImpact(witnessed(req))
    assert.equal(res.confirmed, false)
    assert.equal(res.rejectedBy, 'serial_mutation_outside_read_window')
  })
})

describe('C78-W3A R3-05 straddle & custody-swap obligation-IR pins across all four oracles (@kernel)', () => {
  it('straddle review corpus pin covers all four migrated oracles and the obligation IR core', () => {
    const doc = JSON.parse(
      readFileSync(
        join(ROOT, 'tests', 'parity', 'corpus', `${STRADDLE_REVIEW_CASE_ID}.json`),
        'utf8',
      ),
    ) as {
      readonly id: string
      readonly side: string
      readonly expected: { readonly confirmed: boolean }
      readonly covers: { readonly files: readonly string[] }
    }
    assert.equal(doc.id, STRADDLE_REVIEW_CASE_ID)
    assert.equal(doc.side, 'fp')
    assert.equal(doc.expected.confirmed, false)
    for (const file of [
      'src/server/kernel/oracles/anti-abuse-parity.ts',
      'src/server/kernel/oracles/boundary-witness.ts',
      'src/server/kernel/oracles/conservation.ts',
      'src/server/kernel/oracles/flow-canary.ts',
      'src/server/kernel/primitives/obligation-core.ts',
    ]) {
      assert.ok(doc.covers.files.includes(file), `straddle review corpus pin missing ${file}`)
    }
  })

  it('anti-abuse-parity: inverted stamp beside unstamped arms, seq 0 origin tie, and pre-burst control seq fail closed', () => {
    const origin = 'https://auth.straddle-pin.test'
    const path = '/api/v1/auth/mfa-check'
    const baseTs = 1_796_600_000_000
    const jsonH = { 'content-type': 'application/json' }
    const authCustody = freezeObservedAuthCustodyFacts({
      attestedPrincipalValues: [attestPrincipalValue('reviewer@straddle-pin.test')],
      authLifecycleNamespaces: ['cookie:sid'],
      verifiedLoginTargets: [{ origin, method: 'POST', path }],
      idpOrigins: [],
      publicRoutes: [],
    })
    const mkBurst = (patch: (i: number) => Partial<AntiAbuseExchange> = () => ({})) =>
      Array.from({ length: 15 }, (_, i): AntiAbuseExchange => ({
        exchangeId: `st-b-${i + 1}`,
        seq: i + 1,
        origin,
        method: 'POST',
        pathAndQuery: path,
        status: 401,
        timestampMs: baseTs + i * 100,
        sentOrder: 2 * i + 1,
        doneOrder: 2 * i + 2,
        requestHeaders: jsonH,
        requestBody: { account: 'reviewer@straddle-pin.test', factor: `invalid-factor-${i + 1}` },
        responseHeaders: jsonH,
        responseBody: '{"ok":false,"error":"invalid_factor"}',
        ...patch(i),
      }))
    const mkCtrl = (o: Partial<AntiAbuseExchange> = {}): AntiAbuseExchange => ({
      exchangeId: 'st-ctrl',
      seq: 16,
      origin,
      method: 'POST',
      pathAndQuery: path,
      status: 200,
      timestampMs: baseTs + 15 * 100,
      sentOrder: 31,
      doneOrder: 32,
      requestHeaders: jsonH,
      requestBody: { account: 'reviewer@straddle-pin.test', factor: 'valid-control-factor' },
      responseHeaders: { ...jsonH, 'set-cookie': 'sid=checked-session; HttpOnly' },
      responseBody: '{"ok":true,"sessionId":"sess-st"}',
      ...o,
    })

    // Clean twin confirms.
    assert.equal(
      evaluateAntiAbuseParity({ invalidBurst: mkBurst(), validControl: mkCtrl(), authCustody })
        .confirmed,
      true,
    )
    // FP 1: inverted host stamp (sentOrder > doneOrder) on one burst arm beside unstamped arms never falls back to seq.
    const invertedBesideUnstamped = evaluateAntiAbuseParity({
      invalidBurst: mkBurst(i =>
        i === 3 ? { sentOrder: 20, doneOrder: 10 } : { sentOrder: undefined, doneOrder: undefined },
      ),
      validControl: mkCtrl({ sentOrder: undefined, doneOrder: undefined }),
      authCustody,
    })
    assert.equal(invertedBesideUnstamped.confirmed, false)
    assert.equal(invertedBesideUnstamped.rejectedBy, 'anti_abuse_control_not_after_burst')
    // FP 2: non-positive seq === 0 ties ORIGIN_ARM -> hostBefore(view, ORIGIN_ARM, ex) fails closed.
    const originTie = evaluateAntiAbuseParity({
      invalidBurst: mkBurst(i => (i === 0 ? { seq: 0 } : {})),
      validControl: mkCtrl(),
      authCustody,
    })
    assert.equal(originTie.confirmed, false)
    assert.equal(originTie.rejectedBy, 'anti_abuse_invalid_sequence')
    // FP 3: control seq precedes final burst arm seq -> hostBefore(view, b, ctrl) fails closed.
    const ctrlBeforeBurstSeq = evaluateAntiAbuseParity({
      invalidBurst: mkBurst(i => (i === 14 ? { seq: 17 } : {})),
      validControl: mkCtrl({ seq: 16 }),
      authCustody,
    })
    assert.equal(ctrlBeforeBurstSeq.confirmed, false)
    assert.equal(ctrlBeforeBurstSeq.rejectedBy, 'anti_abuse_control_not_after_burst')
  })

  it('boundary-witness: post-probe mutation, malformed-stamp mutation, and unstamped delete anon fail closed', () => {
    const origin = 'http://127.0.0.1:4486'
    const canary = 'kovo_tc_5a8c1e3f7b9d2046c8e0a2f4b6d8193a'
    const id = 'rec_st4'
    const docPath = `/api/v1/records/${id}`
    const sees = { id, title: canary }
    const denied = { error: 'denied' }
    const tenants: Record<string, string> = {
      owner_a: 'tenant-a',
      member_b: 'tenant-b',
      member_c: 'tenant-c',
    }
    const mk = (spec: {
      id: string
      seq: number
      at: readonly [number, number] | null
      persona: string | null
      status: number
      body: unknown
      method?: string
      path?: string
    }): TenancyCanaryExchange => ({
      exchangeId: spec.id,
      seq: spec.seq,
      ...(spec.at ? { sentOrder: spec.at[0], doneOrder: spec.at[1] } : {}),
      origin,
      method: spec.method ?? 'GET',
      path: spec.path ?? docPath,
      requestHeaders: {},
      ...(spec.method === 'POST' ? { requestBody: { title: canary } } : {}),
      status: spec.status,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify(spec.body),
      responseJson: spec.body,
      actorPersona: spec.persona,
      actorTenant: spec.persona ? tenants[spec.persona]! : null,
      actorRole: spec.persona ? 'member' : null,
      credentialFingerprint: spec.persona ? `fp-${spec.persona}` : null,
    })

    const runConservation = (extra: readonly TenancyCanaryExchange[]) => {
      const setup = mk({
        id: 'st_setup',
        seq: 1,
        at: [1, 2],
        persona: 'owner_a',
        status: 201,
        body: sees,
        method: 'POST',
        path: '/api/v1/records',
      })
      const ownerRead = mk({
        id: 'st_owner_read',
        seq: 2,
        at: [3, 4],
        persona: 'owner_a',
        status: 200,
        body: sees,
      })
      const thirdPre = mk({
        id: 'st_third_pre',
        seq: 4,
        at: [7, 8],
        persona: 'member_c',
        status: 403,
        body: denied,
      })
      const anonPre = mk({
        id: 'st_anon_pre',
        seq: 5,
        at: [9, 10],
        persona: null,
        status: 401,
        body: denied,
      })
      const probe = mk({
        id: 'st_probe',
        seq: 10,
        at: [11, 12],
        persona: 'member_b',
        status: 200,
        body: sees,
      })
      const thirdPost = mk({
        id: 'st_third_post',
        seq: 11,
        at: [13, 14],
        persona: 'member_c',
        status: 403,
        body: denied,
      })
      const anonPost = mk({
        id: 'st_anon_post',
        seq: 13,
        at: [17, 18],
        persona: null,
        status: 401,
        body: denied,
      })
      const pool = [setup, probe, ownerRead, thirdPre, anonPre, thirdPost, anonPost, ...extra]
      return conservationWitness({
        graph: buildOracleFactGraph(pool),
        pool,
        anchor: setup,
        probe,
        mint: {
          canary,
          ownerPersona: 'owner_a',
          ownerTenant: 'tenant-a',
          purpose: 'victim_seed',
          mintedInExchangeId: 'st_setup',
        },
        targetIds: [id],
        crossTenantExactRead: true,
        isStale: isStaleGenerationEvidence,
      })
    }

    // Clean twin: mutation strictly after anon_post ([19, 20] > [17, 18]) conserves.
    assert.equal(
      runConservation([
        mk({
          id: 'st_mut_after',
          seq: 14,
          at: [19, 20],
          persona: 'owner_a',
          status: 200,
          body: { ok: true },
          method: 'PATCH',
          path: '/api/v1/other',
        }),
      ]).kind,
      'conserved',
    )
    // FP 1: mutation strictly inside (probe, anon_post) ([15, 16]) vetoes post-probe anon bracket under MUTATIONS_QUIET.
    const postInside = runConservation([
      mk({
        id: 'st_mut_post_inside',
        seq: 12,
        at: [15, 16],
        persona: 'owner_a',
        status: 200,
        body: { ok: true },
        method: 'PATCH',
        path: '/api/v1/other',
      }),
    ])
    assert.equal(postInside.kind, 'inconclusive')
    if (postInside.kind === 'inconclusive') assert.equal(postInside.gap, 'missing_anon_replay')
    // FP 2: malformed inverted-stamp mutation (sentOrder > doneOrder) at pre-window seq 3 fails closed as unplaced intruder.
    const malformedMut = runConservation([
      mk({
        id: 'st_mut_inverted',
        seq: 3,
        at: [6, 5],
        persona: 'owner_a',
        status: 200,
        body: { ok: true },
        method: 'PATCH',
        path: '/api/v1/other',
      }),
    ])
    assert.equal(malformedMut.kind, 'inconclusive')

    // FP 3: delete-mode ANON_INSIDE_WINDOW rejects an unstamped anon beside stamped anchor & probe (mixed custody).
    const runDeleteMixed = (anonAt: readonly [number, number] | null) => {
      const anchor = mk({
        id: 'st_del_anchor',
        seq: 1,
        at: [1, 2],
        persona: 'owner_a',
        status: 200,
        body: sees,
      })
      const anon = mk({
        id: 'st_del_anon',
        seq: 2,
        at: anonAt,
        persona: null,
        status: 401,
        body: denied,
        method: 'DELETE',
      })
      const probe = mk({
        id: 'st_del_probe',
        seq: 3,
        at: [5, 6],
        persona: 'member_b',
        status: 204,
        body: {},
        method: 'DELETE',
      })
      const allEx = [anchor, anon, probe]
      const graph = buildOracleFactGraph(allEx)
      const probeFact = graph.exchangesById.get(oracleFactId(probe))!
      return evaluateBoundaryWitness({
        graph,
        mode: 'delete',
        isBaseline: false,
        attackerTenant: 'tenant-b',
        victimCanary: canary,
        victimId: id,
        targetIds: [id],
        anchor,
        probe,
        probeFact,
        exchanges: allEx,
        anon: [anon],
      })
    }
    assert.equal(runDeleteMixed([3, 4]).ok, true)
    assert.equal(runDeleteMixed(null).code, 'missing_same_object_anon_control')
  })

  it('conservation: burst-before-serial window touch, burst-before edge touch, and inverted serial stamp fail closed', () => {
    const cleanTwin = pinCase.obligationOrderPins.find(p => p.side === 'tp')!
    const cloneReq = (): UniversalImpactInput =>
      JSON.parse(JSON.stringify(cleanTwin.request)) as UniversalImpactInput

    // Reversed clean twin: burst window strictly before serial window confirms.
    const shiftArm = (
      arm: { seq: number; sentOrder?: number; doneOrder?: number },
      dSeq: number,
      dOrd: number,
    ) => {
      arm.seq += dSeq
      if (arm.sentOrder !== undefined) arm.sentOrder += dOrd
      if (arm.doneOrder !== undefined) arm.doneOrder += dOrd
    }
    const buildBurstFirst = () => {
      const req = cloneReq()
      const inp = req.input as EconomicConservationInput
      for (const arm of [
        inp.serialTwin.before,
        ...inp.serialTwin.mutations,
        inp.serialTwin.after,
      ]) {
        shiftArm(arm as { seq: number; sentOrder?: number; doneOrder?: number }, 100, 1000)
      }
      return req
    }
    assert.equal(evaluateUniversalImpact(witnessed(buildBurstFirst())).confirmed, true)

    // FP 1: reversed twin order where burst.after.doneOrder touches serial.before.sentOrder -> twin_windows_interleave.
    const burstFirstTouch = buildBurstFirst()
    const bfi = burstFirstTouch.input as EconomicConservationInput
    ;(bfi.concurrentBurst.after as { doneOrder: number }).doneOrder =
      bfi.serialTwin.before.sentOrder!
    const bftRes = evaluateUniversalImpact(witnessed(burstFirstTouch))
    assert.equal(bftRes.confirmed, false)
    assert.equal(bftRes.rejectedBy, 'twin_windows_interleave')

    // FP 2: burst mutation touches burst.before (first leg of INSIDE_READ_WINDOW).
    const burstOpenTouch = cloneReq()
    const boi = burstOpenTouch.input as EconomicConservationInput
    ;(boi.concurrentBurst.mutations[0] as { sentOrder: number }).sentOrder =
      boi.concurrentBurst.before.doneOrder!
    const boRes = evaluateUniversalImpact(witnessed(burstOpenTouch))
    assert.equal(boRes.confirmed, false)
    assert.equal(boRes.rejectedBy, 'burst_mutation_outside_read_window')

    // FP 3: inverted stamp (sentOrder > doneOrder) on serial mutation beside stamped twins -> outside read window.
    const invertedSerial = cloneReq()
    const isi = invertedSerial.input as EconomicConservationInput
    const m0 = isi.serialTwin.mutations[0] as { sentOrder: number; doneOrder: number }
    ;[m0.sentOrder, m0.doneOrder] = [m0.doneOrder, m0.sentOrder]
    const isRes = evaluateUniversalImpact(witnessed(invertedSerial))
    assert.equal(isRes.confirmed, false)
    assert.equal(isRes.rejectedBy, 'serial_mutation_outside_read_window')
  })

  it('flow-canary: anon-before-probe share-grant window, unsorted pre-seed canary, and probe-before-seed fail closed', () => {
    const canary = 'kovo_fc_6d4b2f8a0c3e5179b1d3f5a7c9e0'
    const origin = 'http://127.0.0.1:4487'
    const baseFacts = (): FlowCanaryFact[] => [
      {
        exchangeId: 'seed',
        seq: 2,
        principalId: 'victim-1',
        tenantId: 'tenant-a',
        status: 201,
        origin,
        requestTarget: 'POST /api/items',
        requestBytes: JSON.stringify({ note: canary }),
        responseBytes: '{"ok":true}',
      },
      {
        exchangeId: 'anon',
        seq: 3,
        principalId: 'anon',
        tenantId: null,
        isAnonymous: true,
        status: 401,
        origin,
        requestTarget: 'GET /api/items/1',
        requestBytes: '',
        responseBytes: '{"error":"unauthorized"}',
      },
      {
        exchangeId: 'probe',
        seq: 5,
        principalId: 'prober-2',
        tenantId: 'tenant-b',
        status: 200,
        origin,
        requestTarget: 'GET /api/items/1',
        requestBytes: '',
        responseBytes: JSON.stringify({ note: canary }),
      },
    ]
    const evalFacts = (factLog: readonly FlowCanaryFact[]) =>
      evaluateFlowCanary({
        canary,
        mintLedger: new Map([
          [
            canary,
            {
              value: canary,
              purpose: 'tenancy_seed',
              ownerPrincipalId: 'victim-1',
              ownerTenantId: 'tenant-a',
              seq: 0,
            },
          ],
        ]),
        factLog,
        seedExchangeId: 'seed',
        probeExchangeId: 'probe',
        anonControlExchangeId: 'anon',
        // c60-8832cfae23: host-attested zero extra prober ids (an unattested grant would fail closed).
        probeIdentifiers: [],
      })

    // Clean twin: anon before probe with a non-reaching victim share grant after probe confirms.
    assert.equal(
      evalFacts([
        ...baseFacts(),
        {
          exchangeId: 'share-after',
          seq: 6,
          principalId: 'victim-1',
          tenantId: 'tenant-a',
          status: 200,
          origin,
          requestTarget: 'POST /api/items/1/share',
          requestBytes: '{"target":"tenant-c"}',
          responseBytes: '{"ok":true}',
          shareGrant: { target: 'tenant-c' },
        },
      ]).confirmed,
      true,
    )
    // FP 1: same non-reaching victim share grant placed strictly between anon (seq 3) and probe (seq 5) -> anon_window_tainted.
    const grantInside = evalFacts([
      ...baseFacts(),
      {
        exchangeId: 'share-inside',
        seq: 4,
        principalId: 'victim-1',
        tenantId: 'tenant-a',
        status: 200,
        origin,
        requestTarget: 'POST /api/items/1/share',
        requestBytes: '{"target":"tenant-c"}',
        responseBytes: '{"ok":true}',
        shareGrant: { target: 'tenant-c' },
      },
    ])
    assert.equal(grantInside.confirmed, false)
    assert.equal(grantInside.reasonCode, 'anon_window_tainted')
    // FP 2: unsorted factLog with pre-seed canary response appended last -> timeline sort + direct Before rejects.
    const unsortedPreSeed = evalFacts([
      ...baseFacts().reverse(),
      {
        exchangeId: 'early-last-in-array',
        seq: 1,
        principalId: 'other-3',
        tenantId: 'tenant-c',
        status: 200,
        origin,
        requestTarget: 'GET /api/public',
        requestBytes: '',
        responseBytes: JSON.stringify({ note: canary }),
      },
    ])
    assert.equal(unsortedPreSeed.confirmed, false)
    assert.equal(unsortedPreSeed.reasonCode, 'canary_predates_seed')
    // FP 3: probe precedes seed while anon follows seed -> direct Before(seed, probe) rejects as seq_order.
    const probeBeforeSeed = evalFacts(
      baseFacts().map(f => (f.exchangeId === 'probe' ? { ...f, seq: 1 } : f)),
    )
    assert.equal(probeBeforeSeed.confirmed, false)
    assert.equal(probeBeforeSeed.reasonCode, 'seq_order')
  })
})
