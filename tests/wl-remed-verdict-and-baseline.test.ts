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
import { classifyTerminalEvidenceCustody } from '../src/server/remediation/patch-workflow-persist.ts'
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

function verification(reason: string): CompositeReceiptVerification {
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
  } as CompositeReceiptVerification
}

const emitters: RetestEmitters = {
  emit: (verdict, summary) => ({ verdict, summary }) as never,
  emitFixedOrFailClosed: summary => ({ verdict: 'fixed', summary }) as never,
}

function verdictFor(v: CompositeReceiptVerification, entries: HostTranscriptEntry[]): string {
  const st = createRetestTranscript()
  st.allEntries.push(...entries)
  const r = receipt()
  const dag = { topoOrder: ['hop_1'], hopsById: new Map() } as unknown as CompositeDag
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
    assert.equal(classifyTerminalEvidenceCustody(r, tx).code, 'terminal_probe_unanswered')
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
