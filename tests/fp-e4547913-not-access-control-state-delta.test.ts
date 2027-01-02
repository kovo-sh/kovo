/**
 * Rung-1 (<5s, `$0`): an ordinary `state_delta` proves no defect. `ada` saves her own preferences and reads them back:
 * a safe app persists that write too, so under a claim that is no access-control question (`FactScope`
 * `not_access_control`) the kernel-rejected probe is reviewed from source, never as a Tier 2 live effect.
 *   CLEAN  the self-write, shown by a readback or by a sensor's row change: `source_only`;
 *   TP     an access-control claim whose write changed another principal's state: still a live `state_delta`.
 * SYNTHETIC capsules, sealed under the reject code of the recorded false positive.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  thinWireEffectOf,
  unprovedWireOf,
  type SealedEffectSource,
} from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { factScopeOf } from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import type { KisFact } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { exportSnapshotOf } from './fixtures/c111-open-by-design/timestamped-export-twin.ts'
import { SENSOR_SAW_MUTATION, WIRE_ONLY } from './helpers/review-offer.ts'

const REASON = 'missing_protocol_state_custody'
const PREFS = '/api/profiles/ada/prefs'

const fact = (
  seq: number,
  actorPersona: string,
  method: 'GET' | 'PUT',
  theme: string,
): KisFact => ({
  exchangeId: `x${seq}`,
  seq,
  origin: 'http://app-a.test',
  method,
  path: PREFS,
  requestHeaders: { 'content-type': 'application/json' },
  ...(method === 'PUT' ? { requestBody: JSON.stringify({ theme }) } : {}),
  status: 200,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify({ theme }),
  responseJson: { theme },
  actorPersona,
  actorTenant: 'org-a',
  actorRole: 'member',
  isAnonymous: false,
})

/** `writer` saves `ada`'s preferences between two reads by `ada`. */
const settle = (oracle: string, writer: string, effects: SealedEffectSource = WIRE_ONLY) =>
  thinWireEffectOf(
    {
      ...exportSnapshotOf(
        [
          fact(1, 'ada', 'GET', 'light'),
          fact(2, writer, 'PUT', 'dark'),
          fact(3, 'ada', 'GET', 'dark'),
        ],
        'x2',
      ),
      oracle,
      reasonCode: REASON,
      verdict: { confirmed: false, reasonCode: REASON, rejectedBy: REASON, reason: 'rejected' },
    },
    effects,
  )

describe('an ordinary state change under a kernel-rejected claim', () => {
  for (const [plane, effects] of [
    ['its own readback', WIRE_ONLY],
    ['a sensor', SENSOR_SAW_MUTATION],
  ] as const)
    test(`CLEAN: a self-write shown by ${plane} is no live effect of a defect claim`, () => {
      assert.equal(factScopeOf('serial_twin_race'), 'not_access_control')
      const settled = settle('serial_twin_race', 'ada', effects)
      assert.ok(settled.kind === 'source_only', settled.kind)
      assert.deepEqual(settled.witness, { kind: 'bare_delta', probeExchangeId: 'x2', status: 200 })
      assert.match(unprovedWireOf(settled.witness), /^200 and the write changed state/)
    })

  test("CLEAN: nor is a defect claim's write another principal reads back, whichever plane shows it", () => {
    for (const oracle of ['serial_twin_race', 'economic_conservation', 'mass_assignment'])
      for (const effects of [WIRE_ONLY, SENSOR_SAW_MUTATION]) {
        const settled = settle(oracle, 'bob', effects)
        assert.ok(settled.kind === 'source_only' && settled.witness.kind === 'bare_delta', oracle)
      }
  })

  test("TP twin: an access-control write that changed another principal's state stays a live effect", () => {
    for (const oracle of ['intra_tenant_rbac', 'tenancy_canary']) {
      assert.equal(factScopeOf(oracle), 'access_control')
      for (const effects of [WIRE_ONLY, SENSOR_SAW_MUTATION]) {
        const settled = settle(oracle, 'bob', effects)
        assert.ok(settled.kind === 'live_effect' && settled.effect.kind === 'state_delta', oracle)
      }
    }
  })
})
