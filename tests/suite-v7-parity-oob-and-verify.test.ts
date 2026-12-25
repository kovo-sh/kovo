
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  defaultHostMintedOracle,
  type ImpactStep,
  receiptRuleFor,
  type ReceiptTranscriptEntry,
  type ScriptProofExchange,
  verifyReceipt,
} from '../src/server/proof-receipt.ts'
import { buildAgentScriptReceipt } from './helpers/agent-script-receipt.ts'
import { agentProofAttribution } from '../src/server/verify/inline/exec-verify-finding-identity.ts'

describe('v7-cut3b-parity', () => {
  /**
   * v7 Cut 3b parity — `status_differential`: the paired status-boolean triangle (benign 2xx
   * baseline, 2xx tautology, <500 contradiction) with a contrast check. A single malformed
   * 200 -> 500 is rejected, exactly like the legacy status-divergence branch.
   */

  const ORIGIN = 'https://app.example.invalid'

  function step(partial: Partial<ImpactStep> & Pick<ImpactStep, 'id' | 'arm' | 'method' | 'status'>): ImpactStep {
    return {
      id: partial.id,
      arm: partial.arm,
      method: partial.method,
      status: partial.status,
      actor: {
        handle: partial.actor?.handle ?? 'anon',
        role: partial.actor?.role ?? null,
        tenant: partial.actor?.tenant ?? null,
        auth: partial.actor?.auth ?? 'unknown',
        sameSite: null,
      },
      ...(partial.route !== undefined ? { route: partial.route } : {}),
      ...(partial.pathAndQuery !== undefined ? { pathAndQuery: partial.pathAndQuery } : {}),
      ...(partial.json !== undefined ? { json: partial.json } : {}),
      ...(partial.body !== undefined ? { body: partial.body } : {}),
      ...(partial.requestJson !== undefined ? { requestJson: partial.requestJson } : {}),
      ...(partial.requestHeaders !== undefined ? { requestHeaders: partial.requestHeaders } : {}),
      ...(partial.evidenceRole !== undefined ? { evidenceRole: partial.evidenceRole } : {}),
    }
  }

  function entry(exchangeId: string, s: ImpactStep, extra: Partial<ReceiptTranscriptEntry> = {}): ReceiptTranscriptEntry {
    return { exchangeId, step: s, ...extra }
  }

  function statusTriangle(options: {
    rounds?: number
    contradictionStatus?: number
    benignStatus?: number
    tautologyStatus?: number
    dropBenign?: boolean
    ids?: string[]
    /** Re-cite ONE host-minted pair in every round (no predicate re-instantiation). */
    sharedPair?: boolean
  } = {}): { entries: ReceiptTranscriptEntry[]; exchangeIds: string[]; runId: string } {
    const rounds = options.rounds ?? 2
    const ids = options.ids ?? Array.from({ length: rounds * 3 }, (_, index) => `sd-${index + 1}`)
    const entries: ReceiptTranscriptEntry[] = []
    const exchangeIds: string[] = []
    const runId = 'run-v7-cut3b-status'
    const binding = { runId, origin: ORIGIN, method: 'GET', route: '/api/search', param: 'q' }
    const mint = () => defaultHostMintedOracle.mintBooleanPair('widget', { param: 'q', style: 'single_quote', binding })
    const shared = options.sharedPair ? mint() : null
    for (let round = 0; round < rounds; round += 1) {
      const pair = shared ?? mint()
      const arms: Array<{ spec: Parameters<typeof step>[0]; pairArm: 'baseline' | 'true' | 'false' }> = [
        {
          pairArm: 'baseline',
          spec: {
            id: `b${round}`, arm: 'control', method: 'GET', status: options.benignStatus ?? 200,
            route: '/api/search',
            pathAndQuery: `/api/search?q=${encodeURIComponent(pair.baseValue)}&k${round}=${round}`,
            body: JSON.stringify({ rows: [{ id: 1 }], message: 'ok' }),
            evidenceRole: 'benign_baseline',
          },
        },
        {
          pairArm: 'true',
          spec: {
            id: `t${round}`, arm: 'probe', method: 'GET', status: options.tautologyStatus ?? 200,
            route: '/api/search',
            pathAndQuery: `/api/search?q=${encodeURIComponent(pair.trueValue)}&k${round}=${round}`,
            body: options.tautologyStatus && options.tautologyStatus >= 400
              ? '{"error":"invalid query"}'
              : JSON.stringify({ rows: [{ id: 1 }], message: 'ok' }),
            evidenceRole: 'tautology',
          },
        },
        {
          pairArm: 'false',
          spec: {
            id: `c${round}`, arm: 'probe', method: 'GET', status: options.contradictionStatus ?? 404,
            route: '/api/search',
            pathAndQuery: `/api/search?q=${encodeURIComponent(pair.falseValue)}&k${round}=${round}`,
            body: '{"error":"not_found"}',
            evidenceRole: 'contradiction',
          },
        },
      ]
      for (const { spec, pairArm } of arms) {
        if (options.dropBenign && spec.evidenceRole === 'benign_baseline') continue
        const id = ids[exchangeIds.length]!
        exchangeIds.push(id)
        entries.push(entry(id, step(spec), { hostBooleanPair: defaultHostMintedOracle.stampBooleanPairArm(pair, pairArm, { origin: ORIGIN, method: 'GET', route: '/api/search', param: 'q', exchangeId: id }) }))
      }
    }
    return { entries, exchangeIds, runId }
  }

  function statusReceipt(exchangeIds: readonly string[], vulnClass = 'sqli_status') {
    return {
      vulnClass,
      target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/search', param: 'q' },
      exchangeIds: [...exchangeIds],
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: 'the tautology predicate kept the benign status while the contradiction predicate failed',
    }
  }

  test('status_differential confirms the benign/tautology/contradiction triangle across rounds', () => {
    assert.equal(receiptRuleFor('sqli_status').rule, 'status_differential')
    const triangle = statusTriangle()
    const result = verifyReceipt(statusReceipt(triangle.exchangeIds), { runId: triangle.runId, entries: triangle.entries }, { runId: triangle.runId })
    assert.equal(result.confirmed, true, result.reason)
    assert.equal(result.rule, 'status_differential')
    assert.match(result.reason, /benign baseline/)
  })

  test('status_differential rejects a single malformed 200 -> 500', () => {
    const single = statusTriangle({ rounds: 1, contradictionStatus: 500 })
    const result = verifyReceipt(statusReceipt(single.exchangeIds), { runId: single.runId, entries: single.entries }, { runId: single.runId })
    assert.equal(result.confirmed, false)
    assert.match(result.reason, /500|contradiction|2xx baseline|complete/i)
  })

  test('status_differential rejects a triangle with no benign baseline', () => {
    const triangle = statusTriangle({ dropBenign: true })
    const result = verifyReceipt(statusReceipt(triangle.exchangeIds), { runId: triangle.runId, entries: triangle.entries }, { runId: triangle.runId })
    assert.equal(result.confirmed, false)
  })

  test('status_differential rejects a 5xx contradiction from one round (single pair, re-cited)', () => {
    const triangle = statusTriangle({ contradictionStatus: 500, sharedPair: true })
    const transcript = { runId: triangle.runId, entries: triangle.entries }
    const result = verifyReceipt(statusReceipt(triangle.exchangeIds), transcript, { runId: triangle.runId })
    assert.equal(result.confirmed, false)
    assert.match(result.reason, /round 1 was rejected/)
  })

  test('status_differential confirms a 500 contradiction across independent re-instantiated rounds (Shape #7)', () => {
    const triangle = statusTriangle({ contradictionStatus: 500 })
    const transcript = { runId: triangle.runId, entries: triangle.entries }
    const result = verifyReceipt(statusReceipt(triangle.exchangeIds), transcript, { runId: triangle.runId })
    assert.equal(result.confirmed, true, result.reason)
  })

  test('status_differential rejects an unstable tautology/contradiction status pair', () => {
    const first = statusTriangle({ rounds: 1 })
    const second = statusTriangle({ rounds: 1, contradictionStatus: 403, ids: ['x2', 'x3', 'x4'] })
    const entries = [...first.entries, ...second.entries]
    const result = verifyReceipt(statusReceipt([...first.exchangeIds, ...second.exchangeIds]), { runId: first.runId, entries }, { runId: first.runId })
    assert.equal(result.confirmed, false)
    assert.match(result.reason, /unstable/i)
  })

  test('status_differential is not selectable by the structural sqli class', () => {
    assert.equal(receiptRuleFor('sqli').rule, 'boolean')
    assert.equal(receiptRuleFor('sqli_status').rule, 'status_differential')
  })
})

describe('v7-kovo-verify-default', () => {
  /**
   * v7 kovo-verify-default — verifies the live `kovo_verify` proof path: ProofReceipt claims,
   * inline TS script execution through `verifyScript` (fail-closed diagnostics), VerifyRpcServer
   * staging modes, and floor-confirmed route handoff into the World Graph snapshot and
   * assignment brief.
   */

  process.env.KOVO_ALLOW_LOCAL_LAB = '1'

  const ORIGIN = 'https://app.example.invalid'

  test('kovo_verify ProofReceipt cleanly supports BOLA (CWE-639) boundary claims and SSTI (CWE-1336) evaluated expressions with anti-reflection', () => {
    // 1. BOLA via ctx.prove_access_boundary (`kind: 'boundary'`)
    const bolaExchanges: ScriptProofExchange[] = [
      // QA 4c9322568 n13: the disclosed tenant must belong to a recorded principal (key names alone never prove it).
      {
        exchangeId: 'ex-anc', method: 'GET', pathAndQuery: '/api/v1/me', origin: ORIGIN,
        status: 200, personaHandle: 'owner-a', actorRoleLabel: 'owner (tenant-a)', body: '{"handle":"owner-a"}',
      },
      {
        exchangeId: 'ex-ctl', method: 'GET', pathAndQuery: '/api/v1/invoices/101', origin: ORIGIN,
        status: 403, personaHandle: 'anonymous', actorRoleLabel: 'anonymous', body: '{"error":"forbidden"}',
      },
      {
        exchangeId: 'ex-prb', method: 'GET', pathAndQuery: '/api/v1/invoices/101', origin: ORIGIN,
        status: 200, personaHandle: 'member_b', actorRoleLabel: 'member (tenant-b)',
        body: '{"id":"inv-101","owner_id":"owner-a","tenant_id":"tenant-a","email":"alice@tenant-a.example","total":4900}',
      },
    ]
    const bolaBuilt = buildAgentScriptReceipt({
      origin: ORIGIN,
      title: 'Cross-tenant invoice BOLA read',
      exchanges: bolaExchanges,
      claims: [{ kind: 'boundary', boundaryClass: 'access', controlExchangeId: 'ex-ctl', probeExchangeId: 'ex-prb', expectControlDenied: true }],
    })
    assert.ok(bolaBuilt, 'boundary claim must build a BOLA ProofReceipt')
    assert.equal(bolaBuilt.receipt.vulnClass, 'bola')
    assert.equal(agentProofAttribution(bolaBuilt.receipt.vulnClass).cwe, 'CWE-639')
    // Boundary claims cite one control: cite the recorded tenant-a principal as a second (non-denied) control arm.
    const bolaArms = new Map([...bolaBuilt.armOverrides, ['ex-anc', 'control' as const]])
    const bolaVerdict = verifyReceipt(
      { ...bolaBuilt.receipt, exchangeIds: ['ex-anc', ...bolaBuilt.receipt.exchangeIds] },
      bolaBuilt.factLog.toReceiptTranscript({ armOverrides: bolaArms }),
    )
    assert.equal(bolaVerdict.confirmed, true, bolaVerdict.reason)

    // 2. SSTI via R2-C-6 host-minted evaluated expression (`kind: 'host_evaluated_expression'`)
    const sstiRunId = 'run-v7-kovo-verify-ssti'
    const sstiChallenge = defaultHostMintedOracle.mintExpressionChallenge('ssti', '*', {
      runId: sstiRunId, origin: ORIGIN, method: 'GET', route: '/api/v1/reports/render', param: 'tpl', armRole: 'probe', exchangeId: 'ex-p',
    })
    // BH2-01: kernel `compute_expr` parity needs a SECOND independent host-minted challenge (distinct output).
    const sstiChallenge2 = defaultHostMintedOracle.mintExpressionChallenge('ssti', '*', {
      runId: sstiRunId, origin: ORIGIN, method: 'GET', route: '/api/v1/reports/render', param: 'tpl', armRole: 'probe', exchangeId: 'ex-p2',
    })
    const sstiProbe = (id: string, ch: typeof sstiChallenge): ScriptProofExchange => ({
      exchangeId: id, method: 'GET', origin: ORIGIN,
      pathAndQuery: `/api/v1/reports/render?tpl=${encodeURIComponent(`{{${ch.expressionSyntax}}}`)}`,
      status: 200, body: `<h1>${ch.expectedOutput}</h1>`, hostExpressionChallenge: ch,
    })
    const sstiExchanges: ScriptProofExchange[] = [
      {
        exchangeId: 'ex-c', method: 'GET', pathAndQuery: '/api/v1/reports/render?tpl=hello', origin: ORIGIN,
        status: 200, body: '<h1>hello</h1>',
      },
      sstiProbe('ex-p', sstiChallenge),
      sstiProbe('ex-p2', sstiChallenge2),
    ]
    const sstiBuilt = buildAgentScriptReceipt({
      origin: ORIGIN,
      runId: sstiRunId,
      title: 'Report SSTI template evaluation',
      exchanges: sstiExchanges,
      claims: [
        {
          kind: 'host_evaluated_expression',
          controlIds: ['ex-c'],
          probeIds: ['ex-p', 'ex-p2'],
          hostMintedChallengeIds: [sstiChallenge.challengeId, sstiChallenge2.challengeId],
        },
      ],
    })
    assert.ok(sstiBuilt, 'host-minted evaluated-expression claim must build an SSTI ProofReceipt')
    assert.equal(sstiBuilt.receipt.vulnClass, 'ssti')
    assert.equal(agentProofAttribution(sstiBuilt.receipt.vulnClass).cwe, 'CWE-1336')
    const sstiVerdict = verifyReceipt(sstiBuilt.receipt, sstiBuilt.transcript, { runId: sstiRunId })
    assert.equal(sstiVerdict.confirmed, true, sstiVerdict.reason)
    // BH2-01: ONE solved challenge is `single_challenge_only` (kernel), never a host_evaluated_expression confirmation.
    const singleBuilt = buildAgentScriptReceipt({
      origin: ORIGIN, runId: sstiRunId, title: 'Single-challenge SSTI', exchanges: sstiExchanges.slice(0, 2),
      claims: [{
        kind: 'host_evaluated_expression', controlIds: ['ex-c'], probeIds: ['ex-p'], hostMintedChallengeIds: [sstiChallenge.challengeId],
      }],
    })
    assert.ok(singleBuilt)
    assert.equal(verifyReceipt(singleBuilt.receipt, singleBuilt.transcript, { runId: sstiRunId }).confirmed, false)

    // 3. Anti-reflection: raw reflection where the request itself contained expectedOutput MUST fail closed,
    // and plain `body_contains` pairs downgrade to unconfirmed leads (return null).
    const reflectedExchanges: ScriptProofExchange[] = [
      sstiExchanges[0]!,
      {
        exchangeId: 'ex-p', method: 'GET', pathAndQuery: `/api/v1/reports/render?tpl=${sstiChallenge.expectedOutput}`, origin: ORIGIN,
        status: 200, body: `<h1>${sstiChallenge.expectedOutput}</h1>`,
      },
    ]
    const reflectedBuilt = buildAgentScriptReceipt({
      origin: ORIGIN,
      title: 'Reflected echo is not SSTI',
      exchanges: reflectedExchanges,
      claims: [
        {
          kind: 'host_evaluated_expression',
          controlIds: ['ex-c'],
          probeIds: ['ex-p'],
          hostMintedChallengeIds: [sstiChallenge.challengeId],
        },
      ],
    })
    assert.ok(reflectedBuilt)
    const reflectedVerdict = verifyReceipt(reflectedBuilt.receipt, reflectedBuilt.transcript)
    assert.equal(reflectedVerdict.confirmed, false, 'raw reflection must fail closed')

    const plainBodyContainsBuilt = buildAgentScriptReceipt({
      origin: ORIGIN,
      title: 'Plain body_contains marker is a lead only',
      exchanges: sstiExchanges,
      claims: [
        { kind: 'body_contains', exchangeId: 'ex-c', text: sstiChallenge.expectedOutput, absent: true },
        { kind: 'body_contains', exchangeId: 'ex-p', text: sstiChallenge.expectedOutput, absent: false, message: 'ssti' },
      ],
    })
    assert.equal(plainBodyContainsBuilt, null, 'plain body_contains pair must downgrade to unconfirmed lead')
  })
})
