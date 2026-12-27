// @kernel
/**
 * R3-05 review P0 (RSR-W1 #12b, Rung-1, < 5s, defensive clean-twin QA): `isPriorRoundSetupRead` exempts an earlier
 * round's hop only when it mirrors the settling probe's request target with ONLY the minted slot swapped. Every segment
 * before the slot (the shared container) must be byte-identical to the probe's, not merely the same route template.
 *
 * Rejecting bypass: an earlier-round owner create in a SIBLING container (`/workspaces/<ws2>/docs`) that sends the proof
 * container id in its body (so it acts on the anchor) mints a handle the prober then opens in that sibling container. It
 * must still veto as `minted_value_redeemed_by_prober` (kernel: `intervening_share_or_grant`). Its recall twin (both
 * rounds in the one shared container) stays exempt.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  causalGrantProvenanceVeto,
  FRESH_TENANTS_UNATTESTED,
  type ProvenanceExchange,
} from '../src/server/kernel/support/tenancy-grant-provenance.ts'
import { corpusTenancyInput, loadInlineTenancyCorpus } from './helpers/ep-corpus-tenancy-input.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const C1 = 'kovo_tc_9a1e7c3b5d0f2a8e6c4b1d9f7a3e5c02'
const C2 = 'kovo_tc_5c2e8a0f6d3b9e1a7c4f2d8b0e6a3c91'
const WS = 'ws_Rk7Tn2Qx9Lm4'
/** A sibling container id of the same template (`sameTemplateSeg` holds for WS / WS2). */
const WS2 = 'ws_Pm3Hv8Kz5Tn9'
const D4 = 'doc_Vq3Hm8Zp2Kw6'
const D5 = 'doc_Km8Px3Vn6Rz2'
const docs = (ws: string) => `/api/workspaces/${ws}/docs`

interface PSpec {
  readonly role?: ProvenanceExchange['role']
  readonly scope?: ProvenanceExchange['scope']
  readonly principal: ProvenanceExchange['principal']
  readonly write?: boolean
  readonly sameOp?: boolean
  readonly target: string
  readonly body?: unknown
  readonly res: unknown
}
const SEQ = new WeakMap<ProvenanceExchange, number>()
function px(id: string, seq: number, s: PSpec): ProvenanceExchange {
  const port: ProvenanceExchange = Object.freeze({
    id,
    role: s.role ?? 'timeline',
    scope: s.scope ?? 'run',
    sameOperationAsProbe: s.sameOp ?? false,
    sameTargetAsRunOwner: false,
    principal: s.principal,
    refused: false,
    committedWrite: s.write ?? false,
    requestText: [s.target, s.body === undefined ? '' : JSON.stringify(s.body)].join('\n'),
    responseJson: s.res,
    responseText: JSON.stringify(s.res),
  })
  SEQ.set(port, seq)
  return port
}
const provenance = (xs: readonly ProvenanceExchange[]) =>
  causalGrantProvenanceVeto({
    exchanges: xs,
    before: (a, b) => SEQ.get(a)! < SEQ.get(b)!,
    attestation: FRESH_TENANTS_UNATTESTED,
    hostMinted: new Set([C2]),
    probedObjectIds: new Set([D5.toLowerCase()]),
  })

const doc = (id: string, ws: string, title: string) => ({
  data: { doc: { id, workspaceId: ws, title } },
})
const round2 = [
  px('setup', 10, {
    role: 'anchor',
    scope: 'proof',
    principal: 'owner',
    write: true,
    target: docs(WS),
    body: { title: C2 },
    res: doc(D5, WS, C2),
  }),
  px('prb', 11, {
    role: 'probe',
    scope: 'proof',
    principal: 'prober',
    sameOp: true,
    target: `${docs(WS)}/${D5}`,
    res: { id: D5, workspaceId: WS, title: C2 },
  }),
]
/** Round 1: an owner create in container `ws` that names the proof container in its body, then the prober's read. */
const round1 = (ws: string) => [
  px('r_setup', 1, {
    principal: 'owner',
    write: true,
    target: docs(ws),
    body: { title: C1, linkedWorkspaceId: WS },
    res: doc(D4, ws, C1),
  }),
  px('r_prb', 2, { principal: 'prober', target: `${docs(ws)}/${D4}`, res: { id: D4, title: C1 } }),
]

describe('R3-05 P0: isPriorRoundSetupRead requires the container prefix byte-identical to the probe', () => {
  it('rejecting bypass: a sibling-container setup acting on the anchor still redeems (0 FP)', () => {
    assert.deepEqual(provenance([...round1(WS2), ...round2]), {
      kind: 'minted_value_redeemed_by_prober',
      exchangeId: 'r_setup',
    })
  })
  it('recall twin: the same setup in the one shared container stays exempt', () => {
    assert.equal(provenance([...round1(WS), ...round2]), null)
  })
})

describe('R3-05 P0 parity capsule (tenancy kernel end to end)', () => {
  const cases = loadInlineTenancyCorpus().filter(c => c.id.endsWith('-18acb426dcdc-fp'))
  it('pins the sibling-container rejecting capsule', () => {
    assert.deepEqual(
      cases.map(c => c.id),
      ['r305-rsr-w1-12b-sibling-container-setup-18acb426dcdc-fp'],
    )
  })
  for (const c of cases)
    it(`${c.id}: rejects`, () => {
      const v = judgeRecordedTenancy(corpusTenancyInput(c))
      assert.equal(v.confirmed, false, `${v.rejectedBy}: ${v.reason}`)
      assert.equal(v.rejectedBy, 'intervening_share_or_grant')
    })
})
