/**
 * Composite patch-retest verdicts branch on typed failure stages and host-custody codes, never on the
 * verifier's English `reason`; Gate-6 baseline paths use structural grammar + probe-arm custody.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import type {
  CompositeProofReceipt,
  CompositeReceiptVerification,
  HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import {
  createRetestTranscript,
  verdictFromReplayVerification,
  type CompositeDag,
  type RetestEmitters,
} from '../src/server/remediation/patch-workflow-composite-hops.ts'
import {
  attestHostTerminalOracle,
  classifyTerminalEvidenceCustody,
} from '../src/server/remediation/patch-workflow-persist.ts'
import { synthesizeFromDeclarativeSpec } from '../src/server/remediation/patch-workflow-baseline.ts'

const ORIGIN = 'http://127.0.0.1:4010'

function receipt(): CompositeProofReceipt {
  return {
    chainId: 'chain-a',
    terminalVulnClass: 'idor',
    replayMode: 'fresh_clean_replay',
    hops: [
      {
        hopId: 'hop_1',
        surface: 'http',
        target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/items/2' },
        exchangeIds: ['ex-ctrl', 'ex-probe'],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'reads another tenant object',
        producedCapabilities: [],
        consumedCapabilities: [],
      },
    ],
    causalEdges: [],
    terminalImpact: {
      terminalHopId: 'hop_1',
      claimedImpact: 'reads another tenant object',
      summary: 'reads another tenant object',
      terminalExchangeId: 'ex-probe',
      preChainControlExchangeIds: [],
      postChainReadbackExchangeIds: [],
    },
  } as unknown as CompositeProofReceipt
}

function entry(exchangeId: string, arm: 'control' | 'probe', status: number): HostTranscriptEntry {
  return {
    exchangeId,
    actorPersona: arm === 'control' ? 'alice' : 'bob',
    step: { arm, method: 'GET', status, pathAndQuery: '/api/items/2' },
  } as unknown as HostTranscriptEntry
}

function verification(
  reason: string,
  rejectedBy = 'terminal_impact_unproven',
): CompositeReceiptVerification {
  return {
    confirmed: false,
    chainId: 'chain-a',
    terminalVulnClass: 'idor',
    replayMode: 'fresh_clean_replay',
    modeBVerified: false,
    hopCount: 1,
    verifiedEdges: [],
    reason,
    failedStage: 'terminal_impact',
    ...(rejectedBy ? { rejectedBy } : {}),
  } as CompositeReceiptVerification
}

const emitters: RetestEmitters = {
  emit: (verdict, summary) => ({ verdict, summary }) as never,
  emitFixedOrFailClosed: summary => ({ verdict: 'fixed', summary }) as never,
}

function verdictFor(
  v: CompositeReceiptVerification,
  entries: HostTranscriptEntry[],
  r: CompositeProofReceipt = receipt(),
  topoOrder: string[] = ['hop_1'],
): string {
  const st = createRetestTranscript()
  st.allEntries.push(...entries)
  const dag = { topoOrder, hopsById: new Map() } as unknown as CompositeDag
  const out = verdictFromReplayVerification({
    receipt: r,
    replayedReceipt: r,
    verification: v,
    dag,
    st,
    usesBrokerRunner: true,
    emitters,
  })
  return (out as unknown as { verdict: string }).verdict
}

// Prose that used to be grepped (and its rewordings) must not be the deciding signal either way.
const PROSE = [
  'terminal exchange absent from host transcript',
  'the terminal response could not be located in the replay log',
  'unbuildable: requires browser trace evidence',
  'oracle declined: canary not echoed',
  '',
]

describe('composite retest verdict uses typed stage + custody, not reason prose', () => {
  it('missing terminal custody stays inconclusive under every reworded reason', () => {
    for (const reason of PROSE) {
      assert.equal(
        verdictFor(verification(reason), [entry('ex-ctrl', 'control', 403)]),
        'inconclusive',
      )
    }
  })

  it('complete custody maps a terminal_impact failure to the fixed gate regardless of wording', () => {
    const entries = [entry('ex-ctrl', 'control', 403), entry('ex-probe', 'probe', 403)]
    for (const reason of PROSE) assert.equal(verdictFor(verification(reason), entries), 'fixed')
  })

  it('an untyped (stage-less) unconfirmed verification fails closed', () => {
    const v = { ...verification('Fixed looking reason'), failedStage: undefined }
    const entries = [entry('ex-ctrl', 'control', 403), entry('ex-probe', 'probe', 403)]
    assert.equal(verdictFor(v, entries), 'inconclusive')
  })

  it('classifies each custody gap with a typed code', () => {
    const r = receipt()
    const tx = { entries: [] as HostTranscriptEntry[], oobEvents: [], browserTraces: [] }
    assert.equal(classifyTerminalEvidenceCustody(r, tx).code, 'terminal_exchange_absent')
    tx.entries = [entry('ex-probe', 'probe', 200)]
    assert.deepEqual(classifyTerminalEvidenceCustody(r, tx), {
      code: 'cited_exchange_absent',
      missingIds: ['ex-ctrl'],
    })
    const noStatus = { ...entry('ex-probe', 'probe', 0), step: { arm: 'probe', method: 'GET' } }
    tx.entries = [entry('ex-ctrl', 'control', 403), noStatus as unknown as HostTranscriptEntry]
    assert.equal(classifyTerminalEvidenceCustody(r, tx).code, 'terminal_exchange_unanswered')
    const withOob = receipt()
    withOob.hops[0]!.oobEventIds.push('oob-1')
    tx.entries = [entry('ex-ctrl', 'control', 403), entry('ex-probe', 'probe', 200)]
    assert.equal(classifyTerminalEvidenceCustody(withOob, tx).code, 'cited_oob_event_absent')
    assert.equal(classifyTerminalEvidenceCustody(r, tx).code, 'custody_complete')
  })
})

function spec(
  controlPath: string,
  probePath = '/api/items/9',
  probePersona = 'alice',
): DeclarativeReplaySpec {
  return {
    version: 1,
    kind: 'http_chain',
    origin: ORIGIN,
    title: 'baseline',
    steps: [
      {
        id: 'c1',
        role: 'control',
        request: { origin: ORIGIN, method: 'GET', pathAndQuery: controlPath, persona: 'alice' },
      },
      {
        id: 'p1',
        role: 'probe',
        request: { origin: ORIGIN, method: 'GET', pathAndQuery: probePath, persona: probePersona },
      },
    ],
  } as unknown as DeclarativeReplaySpec
}

describe('terminal_impact failures fail closed unless the host oracle saw non-reproduction (R6)', () => {
  const healthy = () => [entry('ex-ctrl', 'control', 403), entry('ex-probe', 'probe', 403)]

  it('structural, unbuildable and unmapped rejections never map to fixed under complete custody', () => {
    for (const code of [
      'terminal_exchange_invalid',
      'terminal_impact_summary_missing',
      'terminal_proof_class_mismatch',
      'embedded_receipt_unbound',
      'terminal_class_unmapped',
      'some_future_rejection_code',
      '',
    ]) {
      assert.equal(
        verdictFor(verification('impact gone', code), healthy()),
        'inconclusive',
        String(code),
      )
    }
    for (const failureCode of [
      'receipt_unbuildable',
      'composite_stage_rejected',
      'oracle_disagreement',
    ]) {
      const v = {
        ...verification('impact gone', 'embedded_receipt_rejected'),
        terminalVerification: { confirmed: false, failureCode },
      } as unknown as CompositeReceiptVerification
      assert.equal(verdictFor(v, healthy()), 'inconclusive', failureCode)
    }
  })

  const typed = (code: string, failureCode: string, r = receipt()) => {
    r.terminalImpact.proofReceipt = { vulnClass: 'idor' } as never
    const v = {
      ...verification('x', code),
      terminalVerification: { confirmed: false, failureCode },
    } as unknown as CompositeReceiptVerification
    return verdictFor(v, healthy(), r)
  }

  it('host-oracle non-reproduction codes reach the fixed gate', () => {
    assert.equal(verdictFor(verification('x', 'terminal_impact_unproven'), healthy()), 'fixed')
    assert.equal(typed('embedded_receipt_rejected', 'remediation_access_denied'), 'fixed')
    assert.equal(typed('v8_oracle_idor', 'remediation_mutation_idempotent'), 'fixed')
  })

  it('P0: untyped embedded/v8 oracle rejections fail closed regardless of reason prose', () => {
    for (const code of [
      'embedded_receipt_rejected',
      'v8_oracle_idor',
      'v8_oracle_dual_tenant_abac',
    ]) {
      for (const reason of PROSE) {
        assert.equal(verdictFor(verification(reason, code), healthy()), 'inconclusive', code)
        const v = {
          ...verification(reason, code),
          missingEvidence: [reason.split(': ').at(-1) ?? reason],
        } as CompositeReceiptVerification
        assert.equal(verdictFor(v, healthy()), 'inconclusive', `${code} echo`)
      }
    }
  })

  it('P0: an embedded rejection that may come from a non-terminal hop receipt fails closed', () => {
    const r = receipt()
    r.hops.unshift({ ...r.hops[0]!, hopId: 'hop_0', proofReceipt: { vulnClass: 'idor' } } as never)
    assert.equal(typed('embedded_receipt_rejected', 'remediation_access_denied', r), 'inconclusive')
    const noTerminalReceipt = {
      ...verification('x', 'embedded_receipt_rejected'),
      terminalVerification: { confirmed: false, failureCode: 'remediation_access_denied' },
    } as unknown as CompositeReceiptVerification
    assert.equal(verdictFor(noTerminalReceipt, healthy()), 'inconclusive')
  })

  it('a rejection naming missing control/precondition evidence fails closed; a bare unproven hint does not', () => {
    const named = (code: string, reason: string, missingEvidence: string[]) =>
      ({ ...verification(reason, code), missingEvidence }) as CompositeReceiptVerification
    const demands = [
      named('terminal_impact_unproven', 'x', ['clean_denied_control_401_403_404', 'HINT']),
      named('v8_oracle_dual_tenant_abac', 'v8_oracle_failed (dual_tenant_abac): d', [
        'terminalImpact.oracleInput',
      ]),
      named('v8_oracle_family_missing', 'x', ['oracle_family']),
    ]
    for (const v of demands)
      assert.equal(verdictFor(v, healthy()), 'inconclusive', String(v.rejectedBy))
    for (const reason of PROSE) {
      const v = named('terminal_impact_unproven', reason, ['HINT'])
      assert.equal(verdictFor(v, healthy()), 'fixed', reason)
    }
  })

  it('a code-less rejection is fixed-eligible only when the host terminal oracle attested it', () => {
    const untyped = verification('Settlement invariant preserved.', '')
    const noOracle = attestHostTerminalOracle(undefined)
    assert.equal(verdictFor(noOracle.tag(untyped), healthy()), 'inconclusive')
    const oracle = attestHostTerminalOracle({
      verifyTerminalImpact: () => ({ confirmed: false, reason: 'invariant preserved' }),
    })
    assert.equal(
      verdictFor(oracle.tag(untyped), healthy()),
      'inconclusive',
      'oracle not yet invoked',
    )
    oracle.options!.verifyTerminalImpact!(receipt(), { entries: [] } as never)
    assert.equal(verdictFor(oracle.tag(untyped), healthy()), 'fixed')
    const confirming = attestHostTerminalOracle({
      verifyTerminalImpact: () => ({ confirmed: true, reason: 'impact' }),
    })
    confirming.options!.verifyTerminalImpact!(receipt(), { entries: [] } as never)
    assert.equal(verdictFor(confirming.tag(untyped), healthy()), 'inconclusive')
  })

  it('malformed terminal hop evidence fails closed', () => {
    const outside = receipt()
    outside.terminalImpact.terminalExchangeId = 'ex-elsewhere'
    const elsewhere = [...healthy(), entry('ex-elsewhere', 'probe', 403)]
    assert.equal(verdictFor(verification('x'), elsewhere, outside), 'inconclusive')
    const ctrlTerm = receipt()
    ctrlTerm.terminalImpact.terminalExchangeId = 'ex-ctrl'
    assert.equal(verdictFor(verification('x'), healthy(), ctrlTerm), 'inconclusive')
    const dup = receipt()
    dup.hops.push({ ...dup.hops[0]! })
    assert.equal(verdictFor(verification('x'), healthy(), dup), 'inconclusive')
    assert.equal(verdictFor(verification('x'), healthy(), receipt(), ['hop_0']), 'inconclusive')
  })
})

describe('gate-6 baseline path: structural grammar + control-arm custody', () => {
  it('accepts a plain control-arm read', () => {
    assert.equal(
      synthesizeFromDeclarativeSpec(spec('/api/items/1?view=full'))?.pathAndQuery,
      '/api/items/1?view=full',
    )
  })

  it('rejects quote, whitespace, template and dot-segment shapes (raw or percent-encoded)', () => {
    for (const p of [
      "/a?id=1'",
      '/a?id=1%27',
      '/a?q=a%20b',
      '/{{x}}',
      '/a/../b',
      '/a/%2e%2e/b',
      '/a?q=%ZZ',
    ]) {
      assert.equal(synthesizeFromDeclarativeSpec(spec(p)), null, p)
    }
  })

  it('rejects a control candidate that replays the probe-arm request (same persona)', () => {
    assert.equal(synthesizeFromDeclarativeSpec(spec('/api/items/9', '/api/items/9')), null)
  })

  it('keeps a same-path control arm that differs from the probe by persona', () => {
    const c = synthesizeFromDeclarativeSpec(spec('/api/items/9', '/api/items/9', 'bob'))
    assert.equal(c?.persona, 'alice')
  })
})
