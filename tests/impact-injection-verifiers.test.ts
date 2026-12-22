/**
 * @kernel Oracle Shape #6 (R3-05): `impact:injection` receipts (`sqli_error`, `command_injection`, `ssti`, ...) confirm
 * through the host-attested single-hop arms their typed construct family admits — the host-minted boolean triangle
 * (sqli) and the host-minted timing challenge (construct family must equal the label's). A K4 OOB callback is SSRF
 * evidence and never relabels as an injection. A bare 5xx, an error-body divergence, a missing benign control, or a
 * benign control that reproduces the witness never confirms (0% FP).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import {
  HostMintedOracle,
  defaultHostMintedOracle,
  verifyReceipt,
  type ProofReceipt,
  type ReceiptTranscript,
  type ReceiptTranscriptEntry,
} from '../src/server/proof-receipt.ts'
import { buildProofReceipt } from './helpers/proof-receipt-fixture.ts'
import { buildAgentScriptReceipt } from './helpers/agent-script-receipt.ts'

const ORIGIN = 'https://app.example.invalid'
const RUN_ID = 'run-oracle-shape-6-injection'

function step(
  id: string,
  arm: ImpactStep['arm'],
  method: string,
  pathAndQuery: string,
  status: number,
  extra: Partial<ImpactStep> = {},
): ImpactStep {
  return {
    id,
    arm,
    method,
    route: pathAndQuery.split('?')[0]!,
    pathAndQuery,
    status,
    actor: { handle: 'alice', role: 'member', tenant: 'acme', auth: 'bearer', sameSite: null },
    ...extra,
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Boolean arm: host-minted boolean triangle under an `impact:injection` sqli label.
// ---------------------------------------------------------------------------------------------------------------

const BOOL_ROUTE = '/api/v1/session'
const BOOL_PARAM = 'body:login'

function booleanTriangleReceipt(opts: { falseArmMatchesTrue: boolean }) {
  const log = new HostFactLog({ runId: RUN_ID })
  const ids = {
    baselineIds: [] as string[],
    controlIds: [] as string[],
    variantIds: [] as string[],
  }
  let seq = 1
  for (let round = 1; round <= 2; round += 1) {
    const pair = defaultHostMintedOracle.mintBooleanPair('kovo', {
      style: 'numeric',
      binding: {
        runId: RUN_ID,
        origin: ORIGIN,
        method: 'POST',
        route: BOOL_ROUTE,
        param: BOOL_PARAM,
      },
    })
    const arms = [
      ['baseline', 'setup', `b${round}`, { account: { id: 4, name: 'carol' } }],
      ['true', 'control', `t${round}`, { account: { id: 4, name: 'carol' } }],
      [
        'false',
        'probe',
        `f${round}`,
        opts.falseArmMatchesTrue ? { account: { id: 4, name: 'carol' } } : { account: null },
      ],
    ] as const
    for (const [pairArm, arm, exchangeId, responseJson] of arms) {
      const stamp = defaultHostMintedOracle.stampBooleanPairArm(pair, pairArm, {
        origin: ORIGIN,
        method: 'POST',
        route: BOOL_ROUTE,
        param: BOOL_PARAM,
        exchangeId,
      })
      log.recordExchange({
        seq: seq++,
        exchangeId,
        method: 'POST',
        origin: ORIGIN,
        pathAndQuery: BOOL_ROUTE,
        status: 200,
        actor: 'attacker',
        requestHeaders: { 'content-type': 'application/json' },
        rawRequestBody: JSON.stringify({ login: stamp.mintedValue }),
        rawResponseBody: JSON.stringify(responseJson),
        hostBooleanPair: stamp,
        arm,
      })
    }
    ids.baselineIds.push(`b${round}`)
    ids.controlIds.push(`t${round}`)
    ids.variantIds.push(`f${round}`)
  }
  const built = buildAgentScriptReceipt({
    origin: ORIGIN,
    runId: RUN_ID,
    title: 'Boolean predicate differential',
    factLog: log,
    exchanges: [],
    claims: [{ kind: 'structural_diff', ...ids }],
  })
  assert.ok(built, 'the host boolean triangle must assemble a receipt')
  return built
}

describe('impact:injection boolean arm', () => {
  test('sqli-family label confirms through the host-minted boolean triangle with a benign baseline', () => {
    const built = booleanTriangleReceipt({ falseArmMatchesTrue: false })
    const v = verifyReceipt({ ...built.receipt, vulnClass: 'sqli_error' }, built.transcript, {
      runId: RUN_ID,
    })
    assert.equal(v.confirmed, true, v.reason)
    assert.equal(v.rule, 'impact')
    assert.equal(v.vulnClass, 'sqli_error')
    assert.equal(v.evidence?.injectionArm, 'boolean')
    assert.equal(v.evidence?.injectionFamily, 'sqli')
  })

  test('clean twin (false arm reproduces the benign baseline) rejects', () => {
    const built = booleanTriangleReceipt({ falseArmMatchesTrue: true })
    const v = verifyReceipt({ ...built.receipt, vulnClass: 'sqli_error' }, built.transcript, {
      runId: RUN_ID,
    })
    assert.equal(v.confirmed, false)
  })

  test('a boolean triangle never confirms a non-sqli injection family or an untyped label', () => {
    const built = booleanTriangleReceipt({ falseArmMatchesTrue: false })
    for (const vulnClass of ['command_injection', 'ssti', 'path_traversal', 'injection']) {
      const v = verifyReceipt({ ...built.receipt, vulnClass }, built.transcript, { runId: RUN_ID })
      assert.equal(v.confirmed, false, vulnClass)
    }
  })
})

// ---------------------------------------------------------------------------------------------------------------
// Timing arm: host-minted delay challenge with interleaved zero-delay benign controls.
// ---------------------------------------------------------------------------------------------------------------

function timingCase(controlMs: number) {
  const oracle = new HostMintedOracle()
  const route = '/api/tools/lookup'
  const challenge = oracle.mintTimingChallenge('cmdi', 2_000, undefined, {
    runId: RUN_ID,
    origin: ORIGIN,
    method: 'GET',
    route,
    param: 'host',
  })
  const entries: ReceiptTranscriptEntry[] = []
  for (let i = 0; i < 5; i += 1) {
    for (const [arm, token, ms] of [
      ['control', challenge.controlToken, controlMs],
      ['probe', challenge.delayToken, 2_150],
    ] as const) {
      const exchangeId = `${arm[0]}${i}`
      const pathAndQuery = `${route}?host=${encodeURIComponent(token)}&v=1`
      entries.push({
        exchangeId,
        seq: entries.length,
        origin: ORIGIN,
        sessionId: 'sess-1',
        consumedCapabilities: ['cap:hop_1:a'],
        durationMs: ms,
        hostTimingChallenge: oracle.stampTimingChallengeArm(challenge, arm, { exchangeId }),
        step: step(exchangeId, arm, 'GET', pathAndQuery, 200),
      })
    }
  }
  const receipt = (vulnClass: string): ProofReceipt =>
    buildProofReceipt({
      vulnClass,
      target: {
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery: `${route}?host=${encodeURIComponent(challenge.delayToken)}&v=1`,
        param: 'host',
      },
      exchangeIds: entries.map(entry => entry.exchangeId),
      claimedDelta: 'Host-minted delay separated the probe arms from the zero-delay controls.',
    })
  const transcript: ReceiptTranscript = { runId: RUN_ID, hostTimingChallenge: challenge, entries }
  const verify = (vulnClass: string) =>
    verifyReceipt(receipt(vulnClass), transcript, { hostMintedOracle: oracle, runId: RUN_ID })
  return { verify }
}

describe('impact:injection timing arm', () => {
  test('command-execution label confirms on a matching host construct family with fast benign controls', () => {
    const v = timingCase(30).verify('command_injection')
    assert.equal(v.confirmed, true, v.reason)
    assert.equal(v.vulnClass, 'command_injection')
    assert.equal(v.evidence?.injectionArm, 'timing')
    assert.equal(v.evidence?.constructFamily, 'cmdi')
  })

  test('benign controls as slow as the probe (witness reproduced on the control) reject', () => {
    assert.equal(timingCase(2_150).verify('command_injection').confirmed, false)
  })

  test('construct-family laundering (cmdi challenge under an sqli or ssti label) rejects', () => {
    const { verify } = timingCase(30)
    for (const vulnClass of ['sqli_error', 'ssti', 'path_traversal', 'injection']) {
      assert.equal(verify(vulnClass).confirmed, false, vulnClass)
    }
  })
})

// ---------------------------------------------------------------------------------------------------------------
// OOB is not an injection arm: K4 callbacks are SSRF-boundary evidence and must never relabel as an injection.
// ---------------------------------------------------------------------------------------------------------------

describe('impact:injection never borrows an OOB callback', () => {
  const route = '/api/diagnostics/resolve'
  const canary = 'kovo-canary-6a6b6c6d6e6f70717273747576'
  const entry = (exchangeId: string, arm: 'control' | 'probe', value: string, seq: number) => ({
    exchangeId,
    op: 'http' as const,
    seq,
    startedAt: 1_000 + seq * 10,
    endedAt: 1_005 + seq * 10,
    origin: ORIGIN,
    carrierText: `POST ${route}\n{"target":"${value}"}`,
    step: step(exchangeId, arm, 'POST', route, 200, {
      requestJson: { target: value },
      body: '{"queued":true}',
    }),
  })
  const transcript: ReceiptTranscript = {
    entries: [
      entry('ctl', 'control', 'example.org', 1),
      entry('prb', 'probe', `${canary}.relay.invalid`, 2),
    ],
    oobEvents: [
      {
        id: 'evt-1',
        token: canary,
        targetOrigin: ORIGIN,
        delivered: true,
        receivedAtMs: 1_200,
        custodyBoundary: { tier: 'response_secret_readback', probeExchangeId: 'prb' },
      },
    ],
  }
  const receipt = (vulnClass: string): ProofReceipt => ({
    vulnClass,
    target: { origin: ORIGIN, method: 'POST', pathAndQuery: route },
    exchangeIds: ['ctl', 'prb'],
    oobEventIds: ['evt-1'],
    browserTraceIds: [],
    claimedDelta: 'The injected value triggered a host-observed callback.',
  })

  test('the K4-bound callback confirms only under its own oob-rule label', () => {
    const v = verifyReceipt(receipt('ssrf'), transcript)
    assert.equal(v.confirmed, true, v.reason)
    assert.equal(v.rule, 'oob')
  })

  test('the same callback with a clean benign control never confirms an injection label', () => {
    for (const vulnClass of [
      'command_injection',
      'sqli_error',
      'ssti',
      'path_traversal',
      'injection',
    ])
      assert.equal(verifyReceipt(receipt(vulnClass), transcript).confirmed, false, vulnClass)
  })
})

// ---------------------------------------------------------------------------------------------------------------
// Bare status / error divergence: never an injection witness.
// ---------------------------------------------------------------------------------------------------------------

describe('impact:injection bare status and error divergence', () => {
  const route = '/api/reports'
  const transcript = (controlStatus: number, controlBody: string, probeBody: string) => ({
    entries: [
      {
        exchangeId: 'ctl',
        origin: ORIGIN,
        step: step('ctl', 'control', 'GET', `${route}?filter=recent`, controlStatus, {
          body: controlBody,
        }),
      },
      {
        exchangeId: 'prb',
        origin: ORIGIN,
        step: step('prb', 'probe', 'GET', `${route}?filter=recent%27`, 500, { body: probeBody }),
      },
    ],
  })
  const receipt = (vulnClass: string): ProofReceipt =>
    buildProofReceipt({
      vulnClass,
      target: { origin: ORIGIN, method: 'GET', pathAndQuery: `${route}?filter=recent%27` },
      exchangeIds: ['ctl', 'prb'],
      claimedDelta: 'The probe arm returned a server error.',
    })

  test('a bare 500 against a benign 200 control rejects for every injection family', () => {
    const t = transcript(200, '{"items":[]}', '{"error":"Internal Server Error"}')
    for (const vulnClass of ['sqli_error', 'command_injection', 'ssti', 'path_traversal'])
      assert.equal(verifyReceipt(receipt(vulnClass), t).confirmed, false, vulnClass)
  })

  test('an error-body fingerprint on the probe (no host-minted arm) still rejects', () => {
    const t = transcript(200, '{"items":[]}', '{"error":"syntax error at or near position 14"}')
    assert.equal(verifyReceipt(receipt('sqli_error'), t).confirmed, false)
  })

  test('the identical error on the benign control rejects', () => {
    const err = '{"error":"Internal Server Error"}'
    assert.equal(verifyReceipt(receipt('sqli_error'), transcript(500, err, err)).confirmed, false)
  })
})
