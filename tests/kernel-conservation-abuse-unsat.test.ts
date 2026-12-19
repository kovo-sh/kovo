// @kernel
/**
 * C85-W1-K3B: `economic_conservation`, `anti_abuse_parity`, `blind_exec_sentinel` and BoundaryWitness E1 carry the
 * frozen `ObligationUnsat` diff of the one sealed obligation that gates a host-order reject. Verdict-neutral: every
 * `confirmed` / reject code is unchanged; the diff rides along only where one obligation is the gate, never on a
 * confirm, a disjunctive order gate, or a non-order reject.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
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
  assessBlindExecSentinel,
  type BlindExecInput,
} from '../src/server/kernel/oracles/blind-exec-sentinel.ts'
import { evaluateBoundaryWitness } from '../src/server/kernel/oracles/boundary-witness.ts'
import {
  evaluateEconomicConservation,
  type EconomicConservationInput,
} from '../src/server/kernel/oracles/conservation.ts'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/oracles/sca-corroborated-cve.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { buildOracleFactGraph } from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import {
  evaluateUniversalImpact,
  type UniversalImpactInput,
} from '../src/server/kernel/oracles/universal-impact.ts'
import {
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'

const CORPUS = join(dirname(fileURLToPath(import.meta.url)), 'parity', 'corpus')

/** A `before`-leaf UNSAT diff: frozen, `not_before` (or the shared `arm_unsealed`) with its derived move and role. */
function assertBeforeUnsat(
  unsat: unknown,
  code: string,
  label: string,
): asserts unsat is { readonly citations: { readonly exchangeIds: readonly string[] } } {
  assert.ok(unsat && typeof unsat === 'object', `${label}: unsat attached`)
  const u = unsat as Record<string, unknown> & {
    cause: { kind: string }
    citations: { exchangeIds: readonly string[]; role: string; scope: string }
    core: readonly string[]
  }
  assert.equal(u.ok, false, label)
  assert.equal(u.code, code, label)
  assert.ok(u.core.includes(code), `${label}: core lists the first unmet leaf`)
  assert.ok(['not_before', 'arm_unsealed'].includes(u.cause.kind), `${label}: ${u.cause.kind}`)
  assert.equal(
    u.nextMove,
    u.cause.kind === 'not_before' ? 'sequence_arms' : 'cite_sealed_arm',
    label,
  )
  assert.equal(u.citations.role, 'obligation_arm', label)
  assert.equal(u.citations.scope, 'in_window', label)
  assert.ok(Object.isFrozen(u) && Object.isFrozen(u.citations) && Object.isFrozen(u.core), label)
}

describe('economic_conservation carries the gating obligation diff (@kernel)', () => {
  interface OrderPin {
    readonly id: string
    readonly side: 'fp' | 'tp'
    readonly request: UniversalImpactInput
    readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string | null }
  }
  const pins = (
    JSON.parse(readFileSync(join(CORPUS, 'r305-c78-w3a-obligation-order-fp.json'), 'utf8')) as {
      obligationOrderPins: readonly OrderPin[]
    }
  ).obligationOrderPins
  /** JSON `witness` handles -> host-verified witnesses; each arm object sealed as a witnessed wire exchange. */
  const witnessed = <V>(v: V): V => {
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
  const UNSAT_CODE: Readonly<Record<string, string>> = {
    'burst-mutation-straddles-after-read': 'mutation_not_before_read',
    'serial-mutation-straddles-before-read': 'mutation_not_after_read',
    'serial-mutations-overlap': 'conservation_arm_not_before',
  }

  for (const p of pins) {
    it(`${p.side.toUpperCase()} ${p.id}: verdict unchanged, diff only on a one-obligation gate`, () => {
      const req = witnessed(p.request)
      const v = evaluateEconomicConservation(req.input as EconomicConservationInput)
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.rejectedBy}`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, p.id)
      const code = UNSAT_CODE[p.id]
      if (code === undefined) {
        // Clean twin confirms; the disjunctive twin-window gate names no single unmet leaf.
        assert.equal('unsat' in v, false, `${p.id}: no diff`)
      } else {
        assertBeforeUnsat(v.unsat, code, p.id)
        assert.ok(v.unsat.citations.exchangeIds.length > 0, `${p.id}: cites its arms`)
      }
      // The universal-impact front door returns the same verdict object (diff included).
      const front = evaluateUniversalImpact(req) as typeof v
      assert.deepEqual(front.unsat, v.unsat, `${p.id}: front-door parity`)
    })
  }
})

describe('anti_abuse_parity carries the gating Before diff (@kernel)', () => {
  const origin = 'https://auth.unsat-pin.test'
  const path = '/api/v1/auth/login'
  const baseTs = 1_796_400_000_000
  const jsonH = { 'content-type': 'application/json' }
  const authCustody = freezeObservedAuthCustodyFacts({
    attestedPrincipalValues: [attestPrincipalValue('member@unsat-pin.test')],
    authLifecycleNamespaces: ['cookie:sid'],
    verifiedLoginTargets: [{ origin, method: 'POST', path }],
    idpOrigins: [],
    publicRoutes: [],
  })
  const mkBurst = (patch: (i: number) => Partial<AntiAbuseExchange> = () => ({})) =>
    Array.from({ length: 15 }, (_, i): AntiAbuseExchange => ({
      exchangeId: `unsat-b-${i + 1}`,
      seq: i + 1,
      origin,
      method: 'POST',
      pathAndQuery: path,
      status: 401,
      timestampMs: baseTs + i * 100,
      sentOrder: 2 * i + 1,
      doneOrder: 2 * i + 2,
      requestHeaders: jsonH,
      requestBody: { email: 'member@unsat-pin.test', password: `wrong-attempt-${i + 1}` },
      responseHeaders: jsonH,
      responseBody: '{"ok":false,"error":"invalid_credentials"}',
      ...patch(i),
    }))
  const mkCtrl = (o: Partial<AntiAbuseExchange> = {}): AntiAbuseExchange => ({
    exchangeId: 'unsat-ctrl',
    seq: 16,
    origin,
    method: 'POST',
    pathAndQuery: path,
    status: 200,
    timestampMs: baseTs + 15 * 100,
    sentOrder: 31,
    doneOrder: 32,
    requestHeaders: jsonH,
    requestBody: { email: 'member@unsat-pin.test', password: 'valid-seed-credential' },
    responseHeaders: { ...jsonH, 'set-cookie': 'sid=fresh-session; HttpOnly' },
    responseBody: '{"ok":true,"sessionId":"sess-unsat"}',
    ...o,
  })

  it('a confirm and a non-order reject carry no diff', () => {
    const clean = evaluateAntiAbuseParity({
      invalidBurst: mkBurst(),
      validControl: mkCtrl(),
      authCustody,
    })
    assert.equal(clean.confirmed, true)
    assert.equal('unsat' in clean, false)
    const unbound = evaluateAntiAbuseParity({
      invalidBurst: mkBurst(),
      validControl: mkCtrl(),
      authCustody: null,
    })
    assert.equal(unbound.rejectedBy, 'anti_abuse_custody_unbound')
    assert.equal('unsat' in unbound, false)
  })

  it('a control straddling the last guess rejects unchanged with the Before diff citing both arms', () => {
    const v = evaluateAntiAbuseParity({
      invalidBurst: mkBurst(i => (i === 14 ? { doneOrder: 31 } : {})),
      validControl: mkCtrl({ sentOrder: 31, doneOrder: 32 }),
      authCustody,
    })
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'anti_abuse_control_not_after_burst')
    assertBeforeUnsat(v.unsat, 'anti_abuse_arm_not_before', 'straddle')
    assert.deepEqual([...v.unsat.citations.exchangeIds].sort(), ['unsat-b-15', 'unsat-ctrl'])
    assert.ok(Object.isFrozen(v))
  })

  it('a control sequenced before a guess rejects unchanged with the Before diff', () => {
    const v = evaluateAntiAbuseParity({
      invalidBurst: mkBurst(i => (i === 14 ? { seq: 17, sentOrder: 33, doneOrder: 34 } : {})),
      validControl: mkCtrl(),
      authCustody,
    })
    assert.equal(v.rejectedBy, 'anti_abuse_control_not_after_burst')
    assertBeforeUnsat(v.unsat, 'anti_abuse_arm_not_before', 'pre-burst control')
    assert.ok(v.unsat.citations.exchangeIds.includes('unsat-ctrl'))
  })
})

describe('blind_exec_sentinel out-of-order rejects always carry the diff (@kernel)', () => {
  const ORIGIN = 'http://blind-exec.unsat.test'
  const LITERAL = 'kovo-inert-58213'
  const A = ['1473920117', '1902837465'] as const
  const B = ['1286540093', '2034718829'] as const
  const exprOf = (o: readonly string[]): string => `{{${o[0]}*${o[1]}}}`
  const ex = (
    exchangeId: string,
    seq: number,
    template: string,
    path = '/api/reports/preview',
  ) => ({
    exchangeId,
    seq,
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: path,
    status: 200,
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: JSON.stringify({ template, out: 'kovo-drop.txt' }),
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"queued":true}',
  })
  const round = (patch: (i: Record<string, any>) => void): BlindExecInput => {
    const input: Record<string, any> = {
      mount: { kind: 'writable' },
      envSecret: { kind: 'none' },
      before: { seq: 1, entries: [] },
      control: {
        literal: LITERAL,
        exchange: ex('control', 2, LITERAL),
        after: { seq: 3, entries: [] },
      },
      pairs: [
        {
          operands: [...A],
          expr: exprOf(A),
          probe: ex('probe-a', 4, exprOf(A)),
          afterProbe: { seq: 5, entries: [] },
        },
        {
          operands: [...B],
          expr: exprOf(B),
          probe: ex('probe-b', 6, exprOf(B)),
          afterProbe: { seq: 7, entries: [] },
        },
      ],
    }
    patch(input)
    return input as BlindExecInput
  }

  it('a swapped probe and a tied listing reject unchanged with the first unmet Before leg', () => {
    for (const [label, patch] of [
      ['swapped probe', (i: Record<string, any>) => (i.pairs[0].probe.seq = 8)],
      ['tied listing', (i: Record<string, any>) => (i.control.after.seq = 2)],
    ] as const) {
      const v = assessBlindExecSentinel(round(patch))
      assert.equal(v.confirmed, false, label)
      assert.equal(v.confirmed === false && v.reasonCode, 'blind_exec_out_of_order', label)
      assert.ok(!v.confirmed && 'unsat' in v, label)
      assertBeforeUnsat(v.unsat, 'blind_exec_arm_not_before', label)
      assert.equal(v.unsat.citations.exchangeIds.length, 2, `${label}: one leg, two arms`)
    }
  })

  it('a non-order reject carries no diff', () => {
    const v = assessBlindExecSentinel(
      round(i => (i.control.exchange = ex('control', 2, LITERAL, '/api/settings'))),
    )
    assert.equal(!v.confirmed && v.reasonCode, 'blind_exec_operation_unbound')
    assert.equal('unsat' in v, false)
  })
})

describe('BoundaryWitness E1 carries the window diff only when every candidate missed it (@kernel)', () => {
  const origin = 'http://127.0.0.1:4491'
  const canary = 'kovo_tc_3c5e7a9b1d2f4068a0c2e4f6a8b0d2e4'
  const id = 'rec_unsatpin'
  const mk = (
    exchangeId: string,
    seq: number,
    at: readonly [number, number],
    persona: string | null,
    status: number,
    body: unknown,
    method = 'DELETE',
    target = id,
  ): TenancyCanaryExchange => ({
    exchangeId,
    seq,
    sentOrder: at[0],
    doneOrder: at[1],
    origin,
    method,
    path: `/api/v1/records/${target}`,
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
  const run = (anon: readonly TenancyCanaryExchange[]) => {
    const anchor = mk('u_anchor', 1, [1, 2], 'owner_a', 200, { id, title: canary }, 'GET')
    const probe = mk('u_probe', 10, [19, 20], 'member_b', 204, {})
    const ex = [anchor, ...anon, probe]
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
      anon,
    })
  }
  const denied = { error: 'denied' }

  it('a placed denied control passes with no diff; no candidate rejects with no diff', () => {
    assert.deepEqual(run([mk('u_anon', 5, [9, 10], null, 401, denied)]), {
      ok: true,
      code: null,
      exchangeId: 'u_anon',
    })
    assert.deepEqual(run([]), {
      ok: false,
      code: 'missing_same_object_anon_control',
      exchangeId: null,
    })
  })

  it('a control sent after the probe rejects unchanged with the first window diff', () => {
    const v = run([
      mk('u_late', 11, [21, 22], null, 401, denied),
      mk('u_later', 12, [23, 24], null, 401, denied),
    ])
    assert.equal(v.ok, false)
    assert.equal(v.code, 'missing_same_object_anon_control')
    assert.equal(v.exchangeId, null)
    assertBeforeUnsat(v.unsat, 'anon_control_not_before_probe', 'late control')
    assert.deepEqual([...v.unsat.citations.exchangeIds].sort(), ['u_late#11', 'u_probe#10'])
  })

  it('R3-05: a placed denied control with an empty exchange id stays a miss with no diff', () => {
    assert.deepEqual(run([mk('', 5, [9, 10], null, 401, denied)]), {
      ok: false,
      code: 'missing_same_object_anon_control',
      exchangeId: null,
    })
  })

  it('a candidate past its window that fails on denial leaves the miss with no diff', () => {
    const v = run([
      mk('u_late', 11, [21, 22], null, 401, denied),
      mk('u_open', 5, [9, 10], null, 200, { id }),
    ])
    assert.equal(v.code, 'missing_same_object_anon_control')
    assert.equal('unsat' in v, false)
  })
})
