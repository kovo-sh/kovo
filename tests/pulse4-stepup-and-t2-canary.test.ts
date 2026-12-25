/**
 * PULSE4-P0 Rung-1 (<5s, `$0`, no network, no LLM):
 *   1. a `factor_removal` round whose `wrongFactor` refusal is on ANOTHER operation than the probe is named with the
 *      cross-op guard hint (`CROSS_OP_FACTOR_GUARD_GAP`, its two legal proofs), never the factor-twin hint; any other
 *      effect keeps `STEP_UP_FACTOR_TWIN_GAP`; the hint and the `step_up_bypass` mode card list every legal `effect`;
 *   2. the Tier 2 case file keeps a canary-bearing non-empty 2xx probe body beside an empty (`[]` / `{}`) control: a
 *      host-minted canary under a credential-shaped key stays verbatim, and a `''` raw text never hides recorded JSON.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { STEP_UP_FACTOR_TWIN_GAP } from '../src/server/verify/inline/step-up-factor-twin.ts'
import {
  contractOf,
  CROSS_OP_FACTOR_GUARD_GAP,
  STEP_UP_EFFECT_VALUES,
} from '../src/server/verify/coding-prove/prove-protocol-state-contracts.ts'
import {
  shapeStepUp,
  type StepUpSettlementParams,
} from '../src/server/verify/coding-prove/prove-protocol-step-up-settlement.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import {
  defenseCaseDocOf,
  projectDefenseCaseFile,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import type {
  KernelInputSnapshotV1,
  KisCanary,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { strippedSnapshotRow } from './helpers/review-lead-premise-fixture.ts'

// ---------------------------------------------------------------- 1. step-up cross-op wrongFactor routing

interface Arm {
  readonly role: string
  readonly method: string
  readonly path: string
  readonly jar: string
  readonly status: number
  readonly body?: string
}

function recorded(arms: readonly Arm[]): RecordedProveExchange[] {
  return arms.map((a, i) => {
    const headers: Record<string, string> = a.jar === 'anonymous' ? {} : { cookie: `sid=${a.jar}` }
    return {
      exchangeId: `p4-ex-${i + 1}`,
      seq: i + 1,
      origin: 'http://127.0.0.1:4300',
      method: a.method,
      path: a.path,
      pathAndQuery: a.path,
      query: {},
      rawRequestHeaders: headers,
      rawRequestBody: a.body,
      requestHeaders: headers,
      status: a.status,
      actorPersona: a.jar,
      roleTag: a.role,
    } as unknown as RecordedProveExchange
  })
}

/** A sealed fact log over the recorded round: every exchange has its own host row. */
const coreOf = (exchanges: readonly RecordedProveExchange[]): ProveHostCore =>
  ({
    evidence: {
      kind: 'recorded',
      factLog: {
        getExchange: (id: string) => {
          const ex = exchanges.find(e => e.exchangeId === id)
          return ex === undefined
            ? undefined
            : {
                exchangeId: id,
                method: ex.method,
                pathAndQuery: ex.pathAndQuery,
                requestHeaders: ex.requestHeaders,
                rawRequestBody: ex.rawRequestBody,
                status: ex.status,
              }
        },
      },
    },
    personaMap: new Map(),
    attestedCredentials: new Map(),
  }) as unknown as ProveHostCore

/** wrongFactor refused on the session-verify op; the factorless probe removes the factor on another op. */
const CROSS_OP_ROUND: readonly Arm[] = [
  {
    role: 'wrongFactor',
    method: 'POST',
    path: '/session/verify',
    jar: 'alice',
    status: 403,
    body: '{"otp":"000000"}',
  },
  { role: 'unauthControl', method: 'DELETE', path: '/factors/1', jar: 'anonymous', status: 401 },
  { role: 'beforeRead', method: 'GET', path: '/factors', jar: 'alice', status: 200 },
  { role: 'probe', method: 'DELETE', path: '/factors/1', jar: 'alice', status: 204 },
  { role: 'afterRead', method: 'GET', path: '/factors', jar: 'alice', status: 200 },
]

function shapeRound(effect: string) {
  const exchanges = recorded(CROSS_OP_ROUND)
  const state = { round: 1, exchanges, canaries: [], seq: 100 } as unknown as RoundState
  const params: StepUpSettlementParams = {
    effect,
    statePath: () => ['factors'],
    identityPath: () => [],
    contract: contractOf('step_up_bypass'),
    receiptOf: role => exchanges.find(e => e.roleTag === role),
    malformed: (_subGap, message) => {
      throw new Error(message)
    },
  }
  const out = shapeStepUp(coreOf(exchanges), state, params)
  assert.ok(
    out !== null && 'gap' in out,
    `a named gap, never a kernel request: ${JSON.stringify(out)}`,
  )
  return out as Extract<NonNullable<typeof out>, { gap: string }>
}

describe('PULSE4 step_up_bypass: cross-op wrongFactor routing', () => {
  it("effect 'factor_removal' with a cross-op wrongFactor names CROSS_OP_FACTOR_GUARD_GAP", () => {
    const out = shapeRound('factor_removal')
    assert.equal(out.gap, CROSS_OP_FACTOR_GUARD_GAP)
    assert.notEqual(out.gap, STEP_UP_FACTOR_TWIN_GAP)
    assert.equal(out.reasonCode, 'missing_protocol_state_custody')
    assert.deepEqual(out.subGap, {
      gap: 'arm_target_mismatch',
      role: 'wrongFactor',
      expected: 'DELETE /factors/:id',
      observed: 'POST /session/verify',
    })
  })

  it('any other in-session effect keeps the factor-twin hint (no jar consequence to name)', () => {
    const out = shapeRound('resource_deletion')
    assert.equal(out.gap, STEP_UP_FACTOR_TWIN_GAP)
    assert.equal(out.subGap?.gap, 'arm_target_mismatch')
  })

  it('the cross-op hint and the step_up_bypass mode card list every legal effect value', () => {
    const effectParam = contractOf('step_up_bypass').requiredParams.find(p => p.name === 'effect')
    assert.ok(effectParam, 'step_up_bypass declares an effect param')
    for (const effect of STEP_UP_EFFECT_VALUES) {
      assert.ok(CROSS_OP_FACTOR_GUARD_GAP.includes(effect), `hint lists ${effect}`)
      assert.ok(effectParam.summary.includes(effect), `mode card lists ${effect}`)
    }
  })
})

// ---------------------------------------------------------------- 2. Tier 2 canary-bearing probe retention

const CANARY = 'kovo_mc_5e1d9a7c3b2f4e6081a9c7d5'

function canarySnapshot(probeBody: {
  readonly responseBody?: string
  readonly responseJson?: unknown
}) {
  const base = JSON.parse(strippedSnapshotRow().snapshotJson) as KernelInputSnapshotV1
  const deniedId = base.claims.anonControls[0]!
  const canary = {
    value: CANARY,
    purpose: 'mutationCanary',
    ownerPersona: 'owner_a',
    ownerTenant: 'tenant-a',
    mintedInExchangeId: null,
    mintedSeq: null,
  } as KisCanary
  return {
    ...base,
    canaries: [canary],
    facts: base.facts.map(f => {
      if (f.exchangeId === base.claims.probe) {
        const { responseBody: _b, responseJson: _j, ...rest } = f
        return { ...rest, status: 200, ...probeBody }
      }
      // The control is an empty 2xx collection: nothing in it may stand in for the probe's body.
      if (f.exchangeId === deniedId)
        return { ...f, status: 200, responseBody: '[]', responseJson: [] }
      return f
    }),
  } as KernelInputSnapshotV1
}

const caseFileOf = (snapshot: KernelInputSnapshotV1): string =>
  projectDefenseCaseFile(
    defenseCaseDocOf({
      lead: { method: 'post', pathTemplate: '/api/orgs/{id}/api-keys/rotate' },
      snapshot,
      secrets: [],
      draw: hostDrawOf({ kind: 'seeded', seed: 7 }),
      observedDenials: [],
    }),
  )

const probeBodyLine = (text: string): string => {
  const lines = text.split('\n')
  const at = lines.findIndex(l => l.includes('slot=probe'))
  assert.ok(at >= 0, text)
  const line = lines[at + 2] ?? ''
  assert.ok(line.trim().startsWith('response: '), text)
  return line
}

// Built at runtime so provider secret scanners never see a live-key-shaped literal in source.
const LIVE_KEY_SHAPED = ['sk', 'live', '9f8e7d6c5b4a3f2e1d0c9b8a'].join('_')

describe('PULSE4 Tier 2 case file: canary-bearing probe beside an empty control', () => {
  it('keeps a host-minted canary verbatim under a credential-shaped key in the probe body', () => {
    const body = JSON.stringify({ apiKey: CANARY, label: 'rotated' })
    const text = caseFileOf(canarySnapshot({ responseBody: body, responseJson: JSON.parse(body) }))
    assert.ok(probeBodyLine(text).includes(CANARY), probeBodyLine(text))
    assert.ok(text.includes('response: "[]"'), 'the empty control body is projected beside it')
  })

  it('a non-canary value under the same key still redacts (shielding is canary-exact)', () => {
    const body = JSON.stringify({ apiKey: LIVE_KEY_SHAPED, label: 'rotated' })
    const line = probeBodyLine(caseFileOf(canarySnapshot({ responseBody: body })))
    assert.ok(!line.includes(LIVE_KEY_SHAPED), line)
  })

  it("a '' raw probe text never hides its recorded JSON body", () => {
    const json = { keys: [{ id: 'k1', label: CANARY }] }
    const line = probeBodyLine(caseFileOf(canarySnapshot({ responseBody: '', responseJson: json })))
    assert.ok(line.includes(CANARY), line)
    assert.ok(!line.includes('(none recorded)'), line)
  })
})
