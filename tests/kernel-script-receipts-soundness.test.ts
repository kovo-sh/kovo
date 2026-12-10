// @kernel @fixes R3-05
/**
 * Script-replay & composite-script receipt soundness (BL-AUDIT-KERNEL P1):
 *   1. `evaluateScriptReplayVerdict` never confirms an attempt that carries a validator rejection
 *      (`rejectedBy !== null`) or the shared unhandled-5xx marker, even when `oraclePassed` is true.
 *   2. The 5xx exemption for injection-class `body_contains` claims resolves the class through the canonical
 *      taxonomy (`lookupVulnTaxonomy`), never a substring match over the raw label.
 *   3. Double-replay composite agreement rejects two empty terminal endpoints (`'' === ''`).
 *   4. The composite clean-session gate and the verify runner share one unhandled-5xx marker.
 *   5. Checkpoint repair-hint previews stay bounded and report their overflow.
 * Every rejecting case is pinned next to its clean twin (0 FP).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  compositeProofsAgreeAcrossAttempts,
  evaluateCompositeScriptVerdict,
  type V8CompositeProofBundle,
} from '../src/server/kernel/receipts/composite-script.ts'
import {
  collectInjectionCitedExchangeIds,
  evaluateScriptReplayVerdict,
  findUnhandledServerError5xx,
  formatCheckpointNextStepHint,
  SERVER_ERROR_MISSING_EVIDENCE,
  SERVER_ERROR_REJECTED_BY,
  type ScriptReplayAttemptOutcome,
  type ScriptReplayVerdictPorts,
  type VerifyAttemptReport,
  type VerifyVerdict,
} from '../src/server/kernel/receipts/script-replay.ts'

const PORTS: ScriptReplayVerdictPorts = { redact: text => text, stderrPreview: raw => raw.trim() }

function report(overrides: Partial<VerifyAttemptReport> = {}): VerifyAttemptReport {
  return {
    attempt: 1,
    nonce: 'nonce-attempt-1',
    exitCode: 0,
    durationMs: 5,
    oraclePassed: true,
    failures: [],
    claimCount: 1,
    exchangeCount: 2,
    transcriptDigest: 'digest',
    signaturesValid: true,
    causal: [],
    title: 'Cross-tenant invoice read',
    nonceMismatch: false,
    rejectedBy: null,
    missingEvidence: [],
    transcriptSummary: [],
    ...overrides,
  }
}

function outcome(overrides: Partial<VerifyAttemptReport> = {}): ScriptReplayAttemptOutcome {
  return { report: report(overrides), fingerprints: ['fp-a'] }
}

function replay(
  first: ScriptReplayAttemptOutcome,
  second: ScriptReplayAttemptOutcome | null = null,
  doubleReplay = false,
): VerifyVerdict {
  return evaluateScriptReplayVerdict(
    { first, second, doubleReplay, aliasHits: [], usageHint: 'usage-hint' },
    PORTS,
  )
}

test('script replay: a validator rejection or 5xx marker on an oracle-passing attempt never confirms', () => {
  assert.equal(replay(outcome()).confirmed, true, 'clean twin confirms')
  const rejecting: Array<[string, Partial<VerifyAttemptReport>]> = [
    ['rejectedBy set', { rejectedBy: 'oracle' }],
    ['server_error rejector', { rejectedBy: SERVER_ERROR_REJECTED_BY }],
    ['5xx marker only', { missingEvidence: [SERVER_ERROR_MISSING_EVIDENCE] }],
    ['malformed missingEvidence', { missingEvidence: undefined as unknown as string[] }],
  ]
  for (const [label, overrides] of rejecting) {
    const v = replay(outcome(overrides))
    assert.equal(v.confirmed, false, `${label} must fail closed`)
    assert.equal(v.reason, 'oracle_failed', label)
  }
  const flagged = replay(outcome({ rejectedBy: 'terminal_impact_unproven' }))
  assert.equal(
    flagged.rejectedBy,
    'terminal_impact_unproven',
    'the rejecting validator is surfaced for repair',
  )
})

test('script replay: double replay fails closed when only the second attempt carries a rejection', () => {
  const second = (overrides: Partial<VerifyAttemptReport> = {}) =>
    outcome({ attempt: 2, nonce: 'nonce-attempt-2', ...overrides })
  assert.equal(replay(outcome(), second(), true).confirmed, true, 'clean twin confirms')
  const marked = replay(
    outcome(),
    second({ missingEvidence: [SERVER_ERROR_MISSING_EVIDENCE] }),
    true,
  )
  assert.equal(marked.confirmed, false)
  assert.equal(marked.reason, 'oracle_failed')
  assert.equal(replay(outcome(), second({ rejectedBy: 'claims' }), true).confirmed, false)
})

test('5xx exemption: body_contains claims resolve injection classes through the canonical taxonomy', () => {
  type Claims = Parameters<typeof collectInjectionCitedExchangeIds>[0]
  const cite = (vulnClass: unknown) =>
    [{ kind: 'body_contains', vulnClass, exchangeId: 'ex_err' }] as unknown as Claims
  for (const registered of ['sqli', 'sql_injection', 'nosqli', 'command_injection', 'injection']) {
    assert.deepEqual(
      [...collectInjectionCitedExchangeIds(cite(registered))],
      ['ex_err'],
      registered,
    )
  }
  // Unregistered labels that merely contain the substring, or non-injection taxonomy classes, never exempt.
  for (const label of [
    'uninjected_header',
    'mysql_banner',
    'injection_free_read',
    'xss',
    'bola',
    '',
    null,
  ]) {
    assert.equal(collectInjectionCitedExchangeIds(cite(label)).size, 0, String(label))
  }
  const transcript = {
    list: () => [{ exchangeId: 'ex_err', op: 'http', response: { status: 500 } }],
  } as unknown as Parameters<typeof findUnhandledServerError5xx>[0]
  assert.equal(
    findUnhandledServerError5xx(transcript, cite('sqli')),
    null,
    'registered class twin exempts',
  )
  assert.equal(findUnhandledServerError5xx(transcript, cite('mysql_banner'))?.exchangeId, 'ex_err')
  // R3-05: taxonomy resolution must stay a subset of main — injection-input classes without error-based
  // evidence (parser/smuggling, xxe, deserialization, prototype pollution) or alias-only labels never exempt.
  for (const label of [
    'request_smuggling',
    'cache_poisoning',
    'xxe',
    'deserialization',
    'prototype_pollution',
    'rce',
    'timing',
  ]) {
    assert.equal(collectInjectionCitedExchangeIds(cite(label)).size, 0, label)
    assert.equal(findUnhandledServerError5xx(transcript, cite(label))?.exchangeId, 'ex_err', label)
  }
})

function bundle(chainId: string, terminalEndpoint: string | null): V8CompositeProofBundle {
  return {
    receipt: {
      chainId,
      terminalVulnClass: 'bola',
      hops: [
        { hopId: 'h1', entityId: null },
        { hopId: 'h2', entityId: '42' },
      ],
      terminalImpact: { terminalHopId: 'h2', oracleFamily: 'cross_tenant_read' },
    },
    verification: {
      confirmed: true,
      hopCount: 2,
      terminalEndpoint,
      terminalOracleFamily: 'cross_tenant_read',
      verifiedEdges: [{}],
    },
    hopActors: {},
  } as unknown as V8CompositeProofBundle
}

function relayed(attempts: Array<Partial<VerifyAttemptReport>>): VerifyVerdict {
  return {
    confirmed: false,
    reason: 'claims_missing',
    detail: 'relayed',
    attempts: attempts.map((o, i) =>
      report({ attempt: (i + 1) as 1 | 2, nonce: `n${i + 1}`, rejectedBy: 'claims', ...o }),
    ),
    disagreements: [],
    claimTitle: null,
    rejectedBy: 'claims',
    missingEvidence: ['valid_proof_document'],
    transcriptSummary: [],
  }
}

test('composite agreement: two empty terminal endpoints never agree under double replay', () => {
  const routed = bundle('C1', '/api/v1/orders/42')
  assert.equal(compositeProofsAgreeAcrossAttempts(routed, bundle('C1', '/api/v1/orders/42')), true)
  for (const empty of ['', '   ', null]) {
    assert.equal(
      compositeProofsAgreeAcrossAttempts(bundle('C1', empty), bundle('C1', empty)),
      false,
    )
    assert.equal(compositeProofsAgreeAcrossAttempts(routed, bundle('C1', empty)), false)
  }
  const input = { verdict: relayed([{}, {}]), doubleReplay: true, claimTitle: null }
  const twin = evaluateCompositeScriptVerdict({
    ...input,
    firstComposites: [routed],
    secondComposites: [bundle('C1', '/api/v1/orders/42')],
  })
  assert.equal(twin?.kind, 'confirmed', 'clean twin with a resolvable terminal endpoint confirms')
  const blank = evaluateCompositeScriptVerdict({
    ...input,
    firstComposites: [bundle('C1', '')],
    secondComposites: [bundle('C1', '')],
  })
  assert.equal(blank?.kind, 'chain_disagreement')
  assert.equal(blank?.verdict.confirmed, false)
  assert.equal(blank?.verdict.reason, 'transcript_mismatch')
})

test('composite clean-session gate honours the shared unhandled-5xx marker and rejector', () => {
  assert.equal(SERVER_ERROR_MISSING_EVIDENCE, 'non_5xx_clean_response')
  const run = (o: Partial<VerifyAttemptReport>) =>
    evaluateCompositeScriptVerdict({
      verdict: relayed([o]),
      doubleReplay: false,
      firstComposites: [bundle('C1', '/api/v1/orders/42')],
      secondComposites: undefined,
      claimTitle: null,
    })
  assert.equal(run({})?.kind, 'confirmed', 'clean twin confirms')
  assert.equal(run({ missingEvidence: ['oracle', SERVER_ERROR_MISSING_EVIDENCE] }), null)
  assert.equal(run({ rejectedBy: SERVER_ERROR_REJECTED_BY }), null)
})

test('checkpoint repair hint previews a bounded handle list and reports the overflow', () => {
  const handles = Array.from({ length: 11 }, (_, i) => `cap_${i}`)
  const hint = formatCheckpointNextStepHint({
    hasCheckpointOps: true,
    sealedHandles: handles,
    cryptoOpCount: 0,
    asyncPollCount: 0,
    httpShapes: [],
  })
  assert.ok(hint.includes('cap_7'))
  assert.equal(hint.includes('cap_8'), false)
  assert.ok(hint.includes('(+3 more)'))
  const merged = replay({
    report: report({
      claimCount: 0,
      rejectedBy: 'checkpoint',
      missingEvidence: ['composite_receipt'],
    }),
    fingerprints: [],
    checkpointOps: {
      hasCheckpointOps: true,
      sealedHandles: [],
      cryptoOpCount: 1,
      asyncPollCount: 0,
      httpShapes: Array.from({ length: 9 }, (_, i) => `GET /s${i} -> 200`),
    },
  })
  assert.equal(merged.reason, 'checkpoint_only')
  assert.ok(merged.detail.includes('/s5 '))
  assert.equal(merged.detail.includes('/s6 '), false)
})
