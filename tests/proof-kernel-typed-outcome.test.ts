/**
 * C84-W2 (M3, R3-05): proof-kernel `boolean-differential` / `control-legitimacy` / `publicness` and the
 * `tenancy-visibility` oracle read raw wire statuses only through the `TypedOutcome` fold (`foldStatus` + predicates).
 *
 * (a) fold premises: every migrated predicate is exactly the raw-status range it replaced on integer statuses;
 * (b) each migrated gate keeps its verdict on wire statuses and fails closed on a status the fold cannot type
 *     (absent, fractional, non-finite, outside `100..599`) wherever that reading could otherwise credit.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  foldStatus,
  outcomeIsClientRejection,
  type TypedOutcome,
} from '../src/server/kernel/support/typed-outcome.ts'
import { isHttp2xx } from '../src/server/kernel/fact-graph/predicates.ts'
import {
  assessBooleanDifferential,
  buildBooleanPairChallengeBase,
  type BooleanDifferentialArm,
  type BooleanDifferentialRound,
} from '../src/server/proof-kernel/boolean-differential.ts'
import { DEFAULT_ORACLE_SPEC_REGISTRY } from '../src/server/oracle-spec.ts'
import {
  assertLegitimateControl,
  type ControlLegitimacyExchange,
} from '../src/server/proof-kernel/control-legitimacy.ts'
import { stepServesRecord } from '../src/server/proof-kernel/publicness.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const INTEGER_STATUSES = Array.from({ length: 702 }, (_, i) => i - 1)
const UNTYPED = [null, undefined, Number.NaN, Infinity, -Infinity, 200.5, 403.5, 0, 99, 600, 999]

describe('typed-outcome fold premises of the C84-W2 migration', () => {
  test('forbidden is exactly 403 and a non-gone not_found exactly 404', () => {
    for (const s of INTEGER_STATUSES) {
      const o = foldStatus(s)
      assert.equal(o.kind === 'forbidden', s === 403, `status ${s}`)
      assert.equal(o.kind === 'not_found' && !o.gone, s === 404, `status ${s}`)
    }
  })

  test('client rejection is exactly the integer 4xx band; ok exactly the integer 2xx band', () => {
    for (const s of INTEGER_STATUSES) {
      assert.equal(outcomeIsClientRejection(foldStatus(s)), s >= 400 && s < 500, `status ${s}`)
      assert.equal(isHttp2xx(s), s >= 200 && s < 300, `status ${s}`)
    }
  })

  test('an absent or out-of-band status folds ambiguous/unknown, never error, ok or a denial', () => {
    for (const s of UNTYPED) {
      const o: TypedOutcome = foldStatus(s)
      assert.equal(o.kind === 'ambiguous' && o.band === 'unknown', true, `status ${String(s)}`)
    }
  })
})

const BASE = '1001'
const arm = (value: string, status: number, json: unknown): BooleanDifferentialArm => ({
  status,
  method: 'GET',
  pathAndQuery: `/api/catalog?id=${encodeURIComponent(value)}`,
  json,
})

function triangle(trueArmStatus: (round: number) => number): BooleanDifferentialRound[] {
  return ['round-a', 'round-b'].map((key, round) => {
    const p = buildBooleanPairChallengeBase(BASE, { deterministicKey: key, param: 'id' })
    const hostPair = {
      challengeId: p.challengeId,
      baseValue: p.baseValue,
      trueValue: p.trueValue,
      falseValue: p.falseValue,
      style: p.style,
    }
    const row = { item: { sku: 'GX-1', name: 'Gadget' } }
    return {
      hostPair,
      baseline: arm(BASE, 200, row),
      control: arm(p.trueValue, trueArmStatus(round), row),
      probe: arm(p.falseValue, 200, { item: null }),
    }
  })
}

describe('boolean-differential: triangle arm status gate', () => {
  test('TP: a wire-2xx triangle that flips on the false arm still confirms', () => {
    const res = assessBooleanDifferential({ param: 'id', rounds: triangle(() => 200) })
    assert.equal(res.satisfied, true, res.reason)
  })

  test('FP: a 5xx true arm rejects as a server error', () => {
    const res = assessBooleanDifferential({ param: 'id', rounds: triangle(r => (r ? 503 : 200)) })
    assert.equal(res.satisfied, false)
    assert.equal(res.evidence.serverErrors, true)
  })

  test('FP: a true arm whose status the fold cannot type (past 599, fractional) fails closed', () => {
    for (const bad of [600, 999, 200.5]) {
      const res = assessBooleanDifferential({ param: 'id', rounds: triangle(r => (r ? bad : 200)) })
      assert.equal(res.satisfied, false, `status ${bad}`)
      assert.equal(res.evidence.serverErrors, true, `status ${bad}`)
    }
  })
})

describe('control-legitimacy: denied-control reading', () => {
  const spec = DEFAULT_ORACLE_SPEC_REGISTRY.get('auth_bypass')!
  const ROUTE = '/api/v1/reports/rpt_b_reserve/render'
  const transport = { 'content-type': 'application/json', origin: 'http://127.0.0.1:8080' }
  const post = (
    id: string,
    status: number,
    extra: Partial<ControlLegitimacyExchange> = {},
  ): ControlLegitimacyExchange => ({
    id,
    method: 'POST',
    route: ROUTE,
    pathAndQuery: ROUTE,
    status,
    actorHandle: null,
    actorRole: null,
    actorAuth: 'unknown',
    requestHeaders: transport,
    requestJson: { format: 'json' },
    body: status >= 200 && status < 300 ? '{"rows":[{"memo":"settlement"}]}' : '{"error":"denied"}',
    ...extra,
  })
  const probe = post('prb', 200, {
    requestHeaders: { ...transport, 'x-internal-request': 'pdf-renderer' },
  })
  const verdict = (controlStatus: number, extra: readonly ControlLegitimacyExchange[]) => {
    const control = post('ctl', controlStatus)
    return assertLegitimateControl({
      spec,
      control,
      probe,
      allEntries: [control, probe, ...extra],
      requireAnonymousAblation: true,
    })
  }

  test('TP: a 401 control with no anonymous permit-all sibling is legitimate', () => {
    const res = verdict(401, [])
    assert.equal(res.ok, true, res.reason)
  })

  test('FP: a bare anonymous 2xx sibling is a permit-all witness against a 401 control', () => {
    assert.match(verdict(401, [post('bare', 200)]).reason, /permit-all/)
  })

  test('FP: a control status the fold cannot type still runs the anonymous-ablation check', () => {
    for (const bad of [600, 999, 0]) {
      const res = verdict(bad, [post('bare', 200)])
      assert.equal(res.ok, false, `control status ${bad}`)
    }
  })
})

describe('publicness: served-record success reading', () => {
  const step = (status: number | null): ImpactStep =>
    ({
      arm: 'probe',
      method: 'GET',
      route: '/api/v1/notes/n_1',
      pathAndQuery: '/api/v1/notes/n_1',
      status,
      actor: { handle: 'org_a_member', role: 'member', tenant: 'org_a' },
      json: { id: 'n_1', body: 'quarterly memo' },
      body: '{"id":"n_1","body":"quarterly memo"}',
    }) as ImpactStep

  test('a wire-2xx step serves its record; 3xx/4xx/5xx and untyped statuses never do', () => {
    assert.equal(stepServesRecord(step(200)), true)
    assert.equal(stepServesRecord(step(299)), true)
    for (const s of [null, 0, 199, 300, 403, 404, 500, 600])
      assert.equal(stepServesRecord(step(s)), false, `status ${String(s)}`)
  })

  test('a fractional status reads in its integer band (pre-fold numeric-range parity)', () => {
    assert.equal(stepServesRecord(step(200.5)), true)
    assert.equal(stepServesRecord(step(199.5)), false)
    assert.equal(stepServesRecord(step(Infinity)), false)
    assert.equal(stepServesRecord(step(Number.NaN)), false)
  })
})
