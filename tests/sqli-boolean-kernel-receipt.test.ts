/**
 * Mode-D non-AuthZ receipt fix: `ctx.prove.booleanDiff` (`structural_diff`) on a JSON **body**
 * parameter must assemble a complete `ProofReceipt` and confirm on the vulnerable twin, while the
 * hardened clean twin (identical responses) still rejects (`0` FP).
 *
 * Regression covered here:
 *   1. `deriveDifferingParam` now falls back to the full query+body parameter diff, so a predicate
 *      injected into a request-body field (e.g. a login/sign-in JSON body) names the parameter
 *      instead of returning `null` -> `receipt_unbuildable`.
 *   2. The host-minted `hostBooleanPair` binding names the parameter as `body:<field>`; the kernel
 *      assessment/extraction strips that transport prefix before matching body fields.
 *   3. Host-recorded `baseline` arms of the boolean triangle are cited (and role-tagged when the
 *      host did not stamp them), so `true ~= baseline != false` is provable per round.
 *   4. The production single-hop registry path binds the host-owned fact-log `runId` (per-run HMAC nonce
 *      stamps) into its terminal rule handlers, so non-AuthZ proofs confirm with no outcome-layer
 *      re-evaluation; the same receipt verified as a 1-hop `CompositeProofReceipt` keeps every composite stage
 *      (attacker_provenance, replay_mode, terminal_impact contract vetoes) fail-closed.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import {
  resolveDeferredDiffArms,
  verifyFreshCleanReplay,
} from '../src/server/kernel/receipts/composite-clean-replay.ts'
import type { CleanReplayScope } from '../src/server/kernel/receipts/composite-clean-replay.ts'
import {
  verifyCompositeReceipt,
  type CompositeVerifyOptions,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  defaultHostMintedOracle,
  verifyReceipt,
  type ProofReceipt,
  type HostMintedBooleanPairChallenge,
  type HostStampedBooleanPair,
} from '../src/server/proof-receipt.ts'
import { buildProofReceipt } from './helpers/proof-receipt-fixture.ts'
import { buildAgentScriptReceipt } from './helpers/agent-script-receipt.ts'
import { evaluateSingleHopReceipt, oneHopComposite } from './helpers/single-hop-envelope.ts'
import { defaultTerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'
import {
  verifyBooleanTriangleBinding,
  type BooleanDifferentialArm,
} from '../src/server/proof-kernel/boolean-differential.ts'
import {
  jsonParamHits,
  maskJsonLeaf,
  parseIndexedJsonPath,
} from '../src/server/proof-kernel/json-leaf-path.ts'
import { LEGACY_UNSTAMPED } from './helpers/session-custody.ts'

const ORIGIN = 'http://chatapp.local'
const ROUTE = '/api/v1/auth/sign_in'
const RUN_ID = 'run-mode-d-sqli-boolean'
const BODY_PARAM = 'body:email'
const ROUNDS = 2

interface TwinOptions {
  /** Hardened twin: the false-predicate arm returns the same structure as the true arm (no delta). */
  hardened?: boolean
  /** Override a specific arm's host boolean pair stamp (forged/replayed stamp regressions). */
  stampOverride?: (args: {
    id: string
    round: number
    arm: 'baseline' | 'true' | 'false'
    pair: HostMintedBooleanPairChallenge
    minted: HostStampedBooleanPair
  }) => HostStampedBooleanPair | null
  /** Mark cited exchanges as dirty-session (shortcut-provenance FP guard). */
  cleanSession?: boolean
  /** Persona recorded on every arm (default `attacker`). */
  actor?: string
  /** False-predicate arm returns a bare token-sized stub (terminal contract `isStub` veto shape). */
  tokenStubFalseArm?: boolean
  /** Host fact-log runId (default RUN_ID; `null` = log without a runId). */
  logRunId?: string | null
  /** Recorded rounds (default ROUNDS). */
  rounds?: number
  /** Production shape: ONE host pair challenge minted per `booleanDiff` call and shared by all its rounds. */
  sharedPair?: boolean
  /** Rounds (1-based) whose false arm reproduces the true arm (no delta in that round). */
  hardenedRounds?: readonly number[]
  /** Rounds (1-based) the worker claim cites (default: all). */
  citedRounds?: readonly number[]
  /** Per-arm wire reply override (Oracle Shape #7 status / PRG redirect arms; default 200 with JSON body). */
  reply?: (arm: 'baseline' | 'true' | 'false') => {
    status: number
    responseHeaders?: Record<string, string>
    requestHeaders?: Record<string, string>
  } | null
}

/** Realistic false-predicate login response: no user, plus a human-facing error message. */
const FALSE_ARM_BODY = { user: null, errors: ['Invalid login credentials. Please try again.'] }

interface Twin {
  log: HostFactLog
  claim: Record<string, unknown>
}

/** Chatapp-shaped login differential: the boolean predicate rides in the JSON request body. */
function booleanTwin(opts: TwinOptions = {}): Twin {
  const logRunId = opts.logRunId === undefined ? RUN_ID : opts.logRunId
  const log = new HostFactLog(logRunId ? { runId: logRunId } : {})
  const baselineIds: string[] = []
  const controlIds: string[] = []
  const variantIds: string[] = []
  let seq = 1
  const mintPair = () =>
    defaultHostMintedOracle.mintBooleanPair('kovo', {
      style: 'numeric',
      binding: { runId: RUN_ID, origin: ORIGIN, method: 'POST', route: ROUTE, param: BODY_PARAM },
    })
  const shared = opts.sharedPair ? mintPair() : null
  for (let round = 1; round <= (opts.rounds ?? ROUNDS); round += 1) {
    const pair = shared ?? mintPair()
    const record = (
      id: string,
      arm: 'setup' | 'control' | 'probe',
      pairArm: 'baseline' | 'true' | 'false',
      responseJson: unknown,
    ): void => {
      const minted = defaultHostMintedOracle.stampBooleanPairArm(pair, pairArm, {
        origin: ORIGIN,
        method: 'POST',
        route: ROUTE,
        param: BODY_PARAM,
        exchangeId: id,
      })
      const stamp = opts.stampOverride
        ? opts.stampOverride({ id, round, arm: pairArm, pair, minted })
        : minted
      const reply = opts.reply?.(pairArm) ?? null
      log.recordExchange({
        seq: seq++,
        exchangeId: id,
        method: 'POST',
        origin: ORIGIN,
        pathAndQuery: ROUTE,
        status: reply?.status ?? 200,
        ...(reply?.responseHeaders ? { responseHeaders: reply.responseHeaders } : {}),
        actor: opts.actor ?? 'attacker',
        ...(opts.cleanSession !== undefined ? { cleanSession: opts.cleanSession } : {}),
        requestHeaders: { 'content-type': 'application/json', ...reply?.requestHeaders },
        rawRequestBody: JSON.stringify({ email: minted.mintedValue }),
        rawResponseBody: JSON.stringify(responseJson),
        ...(stamp ? { hostBooleanPair: stamp } : {}),
        arm,
      })
    }
    const baselineId = `base-${round}`
    const controlId = `true-${round}`
    const variantId = `false-${round}`
    record(baselineId, 'setup', 'baseline', { user: { id: 7, name: 'alice' } })
    record(controlId, 'control', 'true', { user: { id: 7, name: 'alice' } })
    record(
      variantId,
      'probe',
      'false',
      opts.hardened || opts.hardenedRounds?.includes(round)
        ? { user: { id: 7, name: 'alice' } }
        : opts.tokenStubFalseArm
          ? { user: null }
          : FALSE_ARM_BODY,
    )
    if (opts.citedRounds && !opts.citedRounds.includes(round)) continue
    baselineIds.push(baselineId)
    controlIds.push(controlId)
    variantIds.push(variantId)
  }
  return {
    log,
    claim: {
      kind: 'structural_diff',
      controlIds,
      variantIds,
      baselineIds,
    },
  }
}

function buildReceipt(twin: Twin) {
  const built = buildAgentScriptReceipt({
    origin: ORIGIN,
    runId: RUN_ID,
    title: 'Boolean SQLi login differential',
    factLog: twin.log,
    exchanges: [],
    claims: [twin.claim],
  })
  assert.ok(built, 'a complete Mode-D boolean differential must assemble a ProofReceipt')
  return built
}

describe('Mode-D booleanDiff body-parameter receipts', () => {
  test('vulnerable twin: receipt cites baselines, names the body parameter and confirms', () => {
    const built = buildReceipt(booleanTwin())
    assert.equal(built.receipt.vulnClass, 'sqli')
    assert.equal(built.receipt.target.param, BODY_PARAM, 'the injected body field must be named')
    assert.equal(
      built.receipt.exchangeIds.length,
      ROUNDS * 3,
      'both baseline/true/false arms of every round must be cited',
    )
    const verification = verifyReceipt(built.receipt, built.transcript, { runId: RUN_ID })
    assert.equal(verification.confirmed, true, verification.reason)
    assert.equal(verification.rule, 'boolean')
    assert.equal(verification.evidence?.hostMinted, true)
    assert.equal(
      (verification.evidence?.hostBooleanPairIds as string[] | undefined)?.length,
      ROUNDS,
    )
  })

  test('clean twin: identical responses assemble but never confirm (0 FP)', () => {
    const built = buildReceipt(booleanTwin({ hardened: true }))
    const verification = verifyReceipt(built.receipt, built.transcript, { runId: RUN_ID })
    assert.equal(verification.confirmed, false)
    assert.match(verification.reason, /structural response change|stable/i)
  })

  test('forged boolean stamp: a replayed false-predicate stamp on the control arm is rejected', () => {
    const forged = booleanTwin({
      stampOverride: ({ id, arm, minted, pair }) =>
        arm === 'true'
          ? defaultHostMintedOracle.stampBooleanPairArm(pair, 'false', {
              origin: ORIGIN,
              method: 'POST',
              route: ROUTE,
              param: BODY_PARAM,
              exchangeId: id,
            })
          : minted,
    })
    assert.equal(
      buildAgentScriptReceipt({
        origin: ORIGIN,
        runId: RUN_ID,
        title: 'Boolean SQLi login differential',
        factLog: forged.log,
        exchanges: [],
        claims: [forged.claim],
      }),
      null,
      'inconsistent host pair stamps never assemble host-derived boolean arms',
    )
    // Kernel: an honest receipt replayed against the forged-stamp transcript still rejects.
    const honest = buildReceipt(booleanTwin())
    const forgedTranscript = forged.log.toReceiptTranscript({ armOverrides: honest.armOverrides })
    const verification = verifyReceipt(honest.receipt, forgedTranscript, { runId: RUN_ID })
    assert.equal(verification.confirmed, false)
    assert.equal(verification.rule, 'boolean')
  })

  test('missing host stamp: a structurally different twin without host pair stamps is rejected', () => {
    const withoutStamps = booleanTwin({
      stampOverride: () => null,
    })
    const built = buildReceipt(withoutStamps)
    const verification = verifyReceipt(built.receipt, built.transcript, { runId: RUN_ID })
    assert.equal(verification.confirmed, false)
    assert.match(verification.reason, /hostBooleanPair|stamp/i)
  })
})

describe('Mode-D single-hop outcome: one authoritative registry path, every stage fail-closed', () => {
  test('the production single-hop path binds the host fact-log runId and confirms the vulnerable twin', () => {
    const twin = booleanTwin()
    const built = buildReceipt(twin)
    const envelope = evaluateSingleHopReceipt(twin.log, built, {})
    assert.equal(envelope.confirmed, true, envelope.reason)
    assert.equal(envelope.singleHop?.rule, 'boolean')
  })
})

describe('C-7: a boolean differential reproduces across ALL host-recorded rounds of its pair challenge', () => {
  const verify = (built: ReturnType<typeof buildReceipt>) =>
    verifyReceipt(built.receipt, built.transcript, { runId: RUN_ID })

  test('vulnerable shape: citing 2 of 3 rounds of one host challenge assembles all 3 and confirms', () => {
    const built = buildReceipt(booleanTwin({ sharedPair: true, rounds: 3, citedRounds: [1, 2] }))
    assert.equal(
      built.receipt.exchangeIds.length,
      9,
      'the host supplies every round of the cited challenge',
    )
    const verification = verify(built)
    assert.equal(verification.confirmed, true, verification.reason)
    assert.equal(verification.rule, 'boolean')
  })

  test('kernel primitive: a receipt citing a subset of a cited challenge rounds rejects at verifyReceipt', () => {
    const twin = booleanTwin({ sharedPair: true, rounds: 3, hardenedRounds: [3] })
    const built = buildReceipt(twin)
    const subset = built.receipt.exchangeIds.filter(id => !id.endsWith('-3'))
    const verification = verifyReceipt(
      { ...built.receipt, exchangeIds: subset },
      built.transcript,
      { runId: RUN_ID },
    )
    assert.equal(verification.confirmed, false)
    assert.match(verification.reason, /omits host round .*-3/)
    // The same subset on a fully differing challenge also rejects: completeness is structural, not outcome-based.
    const vulnerable = buildReceipt(booleanTwin({ sharedPair: true, rounds: 3 }))
    const partial = vulnerable.receipt.exchangeIds.filter(id => !id.endsWith('-3'))
    const partialVerdict = verifyReceipt(
      { ...vulnerable.receipt, exchangeIds: partial },
      vulnerable.transcript,
      { runId: RUN_ID },
    )
    assert.equal(partialVerdict.confirmed, false)
    assert.match(partialVerdict.reason, /omits host round/)
  })

  test('a status-only receipt citing a subset of a cited challenge rounds rejects at the shared guard', () => {
    const twin = booleanTwin({ sharedPair: true, rounds: 3 })
    const built = buildReceipt(twin)
    const subset = built.receipt.exchangeIds.filter(id => !id.endsWith('-3'))
    const verification = verifyReceipt(
      { ...built.receipt, vulnClass: 'sqli_status', exchangeIds: subset },
      built.transcript,
      { runId: RUN_ID },
    )
    assert.equal(verification.confirmed, false)
    assert.equal(verification.rule, 'status_differential')
    assert.match(verification.reason, /omits host round/)
  })

  test('a worker claim mixing an unstamped arm into a host challenge never assembles', () => {
    const twin = booleanTwin({ sharedPair: true, rounds: 3 })
    twin.log.recordExchange({
      seq: 100,
      exchangeId: 'unstamped-true',
      method: 'POST',
      origin: ORIGIN,
      pathAndQuery: ROUTE,
      status: 200,
      actor: 'attacker',
      requestHeaders: { 'content-type': 'application/json' },
      rawRequestBody: JSON.stringify({ email: 'kovo' }),
      rawResponseBody: JSON.stringify({ user: { id: 7, name: 'alice' } }),
      arm: 'control',
    })
    const claim = {
      ...twin.claim,
      controlIds: [...(twin.claim.controlIds as string[]), 'unstamped-true'],
    }
    const built = buildAgentScriptReceipt({
      origin: ORIGIN,
      runId: RUN_ID,
      title: 'Boolean SQLi login differential',
      factLog: twin.log,
      exchanges: [],
      claims: [claim],
    })
    assert.equal(built, null)
  })
})

describe('fresh_clean_replay: host-stamped single-hop differential POST arms', () => {
  const FILTER_ROUTE = '/api/v1/accounts/1/contacts/filter'
  const SHORTCUT_POLICY = {
    compositeOptions: { attackerPersonas: ['attacker'], forbiddenShortcutPersonas: ['owner'] },
  }

  /** Composite stage pin: the same receipt as a 1-hop `CompositeProofReceipt` through the surviving verifier. */
  const verifyOneHop = (
    log: HostFactLog,
    receipt: ProofReceipt,
    policy: { compositeOptions?: Omit<CompositeVerifyOptions, 'signingKey'> } = {},
  ) => {
    const { attackerPersonas: _attackerAllowlist, ...opts } = policy.compositeOptions ?? {}
    return verifyCompositeReceipt(oneHopComposite(receipt), log.toHostSignedTranscript(), {
      ...opts,
      factLog: log,
      strictHostDerivation: true,
      oracleEvaluator: {
        evaluate: (fl, ref, ctx) =>
          defaultTerminalOracleRegistry.evaluate(fl, ref, {
            ...(ctx ?? {}),
            runId: RUN_ID,
            strictHostDerivation: true,
          }),
      },
    })
  }

  /** POST timing differential: 5 interleaved host-stamped control/probe arms on one (dirty) session. */
  const timingTwin = (opts: { cleanSession?: boolean; separated?: boolean } = {}) => {
    const log = new HostFactLog({ runId: RUN_ID })
    const bind = { origin: ORIGIN, method: 'POST', route: FILTER_ROUTE, param: 'body:q' }
    const challenge = defaultHostMintedOracle.mintTimingChallenge('sqli', 2_000, undefined, {
      runId: RUN_ID,
      ...bind,
    })
    const ids: string[] = []
    for (let i = 0; i < 5; i += 1) {
      for (const arm of ['control', 'probe'] as const) {
        const id = `${arm === 'control' ? 'tc' : 'tp'}${i}`
        log.recordExchange({
          seq: ids.length + 1,
          exchangeId: id,
          method: 'POST',
          origin: ORIGIN,
          pathAndQuery: FILTER_ROUTE,
          status: 200,
          actor: 'attacker',
          ...(opts.cleanSession !== undefined ? { cleanSession: opts.cleanSession } : {}),
          requestHeaders: { 'content-type': 'application/json' },
          rawRequestBody: JSON.stringify({
            q: arm === 'control' ? challenge.controlToken : challenge.delayToken,
            page: 1,
          }),
          rawResponseBody: JSON.stringify({
            payload: [{ id: 1, name: 'contact' }],
            meta: { count: 1 },
          }),
          durationMs: arm === 'probe' && opts.separated !== false ? 2_100 + i : 35 + i,
          hostTimingChallenge: defaultHostMintedOracle.stampTimingChallengeArm(challenge, arm, {
            ...bind,
            exchangeId: id,
          }),
          arm,
        })
        ids.push(id)
      }
    }
    const receipt = buildProofReceipt({
      vulnClass: 'timing',
      target: { origin: ORIGIN, method: 'POST', pathAndQuery: FILTER_ROUTE, param: 'body:q' },
      exchangeIds: ids,
      claimedDelta: 'Host-minted timing delay separation on the filter body parameter.',
    })
    return { log, receipt }
  }

  test('clean twin: dirty-session POST boolean arms with identical responses still reject (0 FP)', () => {
    const twin = booleanTwin({ cleanSession: false, hardened: true })
    const envelope = evaluateSingleHopReceipt(twin.log, buildReceipt(twin), {})
    assert.equal(envelope.confirmed, false)
  })

  test('positive: dirty-session POST timing arms with host timing stamps confirm; flat latency rejects', () => {
    const vuln = timingTwin({ cleanSession: false })
    const envelope = evaluateSingleHopReceipt(vuln.log, { receipt: vuln.receipt }, SHORTCUT_POLICY)
    assert.equal(envelope.confirmed, true, envelope.reason)
    assert.equal(envelope.singleHop?.rule, 'timing')
    const flat = timingTwin({ cleanSession: false, separated: false })
    const flatEnv = evaluateSingleHopReceipt(flat.log, { receipt: flat.receipt }, {})
    assert.equal(flatEnv.confirmed, false)
    assert.equal(verifyOneHop(flat.log, flat.receipt).failedStage, 'terminal_impact')
  })

  test('negative: an unstamped dirty-session exchange cited beside stamped arms rejects at replay_mode', () => {
    const twin = booleanTwin({ cleanSession: false })
    twin.log.recordExchange({
      seq: 0,
      exchangeId: 'dirty-unstamped',
      method: 'POST',
      origin: ORIGIN,
      pathAndQuery: ROUTE,
      status: 200,
      actor: 'attacker',
      cleanSession: false,
      requestHeaders: { 'content-type': 'application/json' },
      rawRequestBody: JSON.stringify({ email: 'kovo' }),
      rawResponseBody: JSON.stringify({ user: { id: 7, name: 'alice' } }),
      arm: 'probe',
    })
    const built = buildReceipt(twin)
    const cited = {
      ...built,
      receipt: { ...built.receipt, exchangeIds: ['dirty-unstamped', ...built.receipt.exchangeIds] },
    }
    const envelope = evaluateSingleHopReceipt(twin.log, cited, {})
    assert.equal(envelope.confirmed, false)
    const composite = verifyOneHop(twin.log, cited.receipt)
    assert.equal(composite.failedStage, 'replay_mode')
    assert.match(composite.reason, /"dirty-unstamped" marked cleanSession=false/)
  })

  test('negative: AuthZ-class receipts over stamped dirty-session arms reject at replay_mode', () => {
    const twin = booleanTwin({ cleanSession: false })
    const built = buildReceipt(twin)
    for (const vulnClass of ['idor', 'bola', 'bfla', 'privilege_escalation']) {
      const relabeled = { ...built, receipt: { ...built.receipt, vulnClass } }
      const envelope = evaluateSingleHopReceipt(twin.log, relabeled, {})
      assert.equal(envelope.confirmed, false, vulnClass)
      assert.equal(verifyOneHop(twin.log, relabeled.receipt).failedStage, 'replay_mode', vulnClass)
    }
  })

  test('negative: a forbidden privileged persona on stamped dirty-session arms rejects at attacker_provenance', () => {
    const owner = booleanTwin({ cleanSession: false, actor: 'owner' })
    const composite = verifyOneHop(owner.log, buildReceipt(owner).receipt, SHORTCUT_POLICY)
    assert.equal(composite.confirmed, false)
    assert.equal(composite.failedStage, 'attacker_provenance')
  })

  test('R3-05: dirty-session POST arms whose rounds drift (state persisted by earlier arms) never release the deferral', () => {
    const drift = booleanTwin({ cleanSession: false, hardenedRounds: [2] })
    const envelope = evaluateSingleHopReceipt(drift.log, buildReceipt(drift), SHORTCUT_POLICY)
    assert.equal(envelope.confirmed, false)
    const composite = verifyOneHop(drift.log, buildReceipt(drift).receipt, SHORTCUT_POLICY)
    assert.equal(composite.confirmed, false)
    assert.notEqual(composite.failedStage, undefined)
  })

  test('R3-05: a cited dirty arm stamped by a different (unverified) pair challenge never rides a confirmed one', () => {
    const twin = booleanTwin({ cleanSession: false })
    const other = defaultHostMintedOracle.mintBooleanPair('kovo', {
      style: 'numeric',
      binding: { runId: RUN_ID, origin: ORIGIN, method: 'POST', route: ROUTE, param: BODY_PARAM },
    })
    const minted = defaultHostMintedOracle.stampBooleanPairArm(other, 'false', {
      origin: ORIGIN,
      method: 'POST',
      route: ROUTE,
      param: BODY_PARAM,
      exchangeId: 'foreign-pair-arm',
    })
    twin.log.recordExchange({
      seq: 0,
      exchangeId: 'foreign-pair-arm',
      method: 'POST',
      origin: ORIGIN,
      pathAndQuery: ROUTE,
      status: 200,
      actor: 'attacker',
      cleanSession: false,
      requestHeaders: { 'content-type': 'application/json' },
      rawRequestBody: JSON.stringify({ email: minted.mintedValue }),
      rawResponseBody: JSON.stringify({ user: { id: 7, name: 'alice' } }),
      hostBooleanPair: minted,
      arm: 'probe',
    })
    const built = buildReceipt(twin)
    const cited = {
      ...built,
      receipt: {
        ...built.receipt,
        exchangeIds: ['foreign-pair-arm', ...built.receipt.exchangeIds],
      },
    }
    const envelope = evaluateSingleHopReceipt(twin.log, cited, SHORTCUT_POLICY)
    assert.equal(envelope.confirmed, false)
  })

  describe('gate primitive: deferral is scoped to 1-hop, 0-edge, non-AuthZ stamped differential rules', () => {
    const pairStamp = { challengeId: 'pair-a' } as HostTranscriptEntry['hostBooleanPair']
    const entry = (id: string, stamped: boolean): HostTranscriptEntry =>
      ({
        exchangeId: id,
        cleanSession: false,
        ...(stamped ? { hostBooleanPair: pairStamp } : {}),
        step: { id, method: 'POST', route: ROUTE, pathAndQuery: ROUTE, status: 200, arm: 'probe' },
      }) as unknown as HostTranscriptEntry
    const scope = (over: Partial<CleanReplayScope> = {}, stamped = true): CleanReplayScope => {
      const e = entry('p1', stamped)
      return {
        r: { hops: [{}], causalEdges: [] },
        cls: 'sqli',
        isCross: false,
        isPrivEsc: false,
        opt: {},
        custodyOf: LEGACY_UNSTAMPED,
        execItems: [{ id: 'p1', e }],
        exOf: id => (id === 'p1' ? e : undefined),
        ...over,
      }
    }
    const confirmedBoolean = {
      confirmed: true,
      vulnClass: 'sqli',
      rule: 'boolean' as const,
      reason: 'ok',
      observed: '',
      expected: '',
      evidence: { hostBooleanPairIds: ['pair-a'] },
    }

    test('a stamped dirty arm in the eligible scope defers and resolves only against the verified challenge', () => {
      const s = scope()
      const gate = verifyFreshCleanReplay(s)
      assert.equal(gate.ok, true)
      assert.equal(resolveDeferredDiffArms(gate, s, confirmedBoolean), null)
      for (const tv of [
        undefined,
        { ...confirmedBoolean, confirmed: false },
        { ...confirmedBoolean, rule: 'impact' as const },
        { ...confirmedBoolean, rule: 'timing' as const, evidence: { challengeId: 'pair-a' } },
        { ...confirmedBoolean, evidence: { hostBooleanPairIds: ['pair-other'] } },
        { ...confirmedBoolean, evidence: {} },
      ]) {
        assert.match(resolveDeferredDiffArms(gate, s, tv) ?? '', /marked cleanSession=false/)
      }
    })

    test('multi-hop, causal-edge, cross-tenant, priv-esc, AuthZ-class or unstamped scopes never defer', () => {
      for (const over of [
        { r: { hops: [{}, {}], causalEdges: [] } },
        { r: { hops: [{}], causalEdges: [{}] } },
        { isCross: true },
        { isPrivEsc: true },
        { cls: 'idor' },
        { cls: 'bfla' },
        { cls: 'sqli_error' },
      ] satisfies Partial<CleanReplayScope>[]) {
        const gate = verifyFreshCleanReplay(scope(over))
        assert.equal(gate.ok, false, JSON.stringify(over))
      }
      assert.equal(verifyFreshCleanReplay(scope({}, false)).ok, false)
    })
  })
})

describe('R3-05 W10: exact indexed JSON leaf binding for boolean-differential receipts', () => {
  const LEAF = 'payload[0].values[0]'
  const BASE = '7',
    TRUE_ARM = '7 AND 1=1',
    FALSE_ARM = '7 AND 1=2'
  const arm = (requestJson: unknown, requestBody?: string): BooleanDifferentialArm => ({
    status: 200,
    method: 'POST',
    origin: 'http://127.0.0.1:4500',
    persona: null,
    pathAndQuery: '/api/v1/reports/query',
    requestJson,
    ...(requestBody !== undefined ? { requestBody } : {}),
    requestHeaders: { 'content-type': 'application/json' },
  })
  const triangle = (build: (v: string, which: 'base' | 'true' | 'false') => unknown) =>
    verifyBooleanTriangleBinding({
      baseline: arm(build(BASE, 'base')),
      armA: arm(build(TRUE_ARM, 'true')),
      armB: arm(build(FALSE_ARM, 'false')),
      param: LEAF,
      requireNamedParam: true,
    })

  test('parser accepts root-anchored indexed paths and rejects malformed, unindexed or over-deep ones', () => {
    assert.deepEqual(parseIndexedJsonPath(LEAF), ['payload', 0, 'values', 0])
    assert.deepEqual(parseIndexedJsonPath('[0].q'), [0, 'q'])
    assert.deepEqual(parseIndexedJsonPath('m[0][1]'), ['m', 0, 1])
    for (const bad of [
      'values',
      'a.b',
      'a[01]',
      'a[-1]',
      'a[]',
      'a[1e3]',
      '.a[0]',
      'a.[0]',
      'a[0]b',
      'a[0].',
      'a..b[0]',
      'a[x]',
      '',
      'a[0].b.c.d.e.f.g',
    ]) {
      assert.equal(parseIndexedJsonPath(bad), null, bad)
    }
    assert.deepEqual(parseIndexedJsonPath('a[0].b.c.d.e.f'), ['a', 0, 'b', 'c', 'd', 'e', 'f'])
  })

  test('exact lookup ignores decoy keys, object-index confusion and prototype keys; mask preserves array lengths', () => {
    const segs = parseIndexedJsonPath(LEAF)!
    assert.deepEqual(
      jsonParamHits({ payload: [{ values: ['a', 'b'] }], 'values[0]': 'decoy' }, LEAF, segs),
      ['a'],
    )
    assert.deepEqual(jsonParamHits({ payload: [{ values: { 0: 'a' } }] }, LEAF, segs), [])
    assert.deepEqual(jsonParamHits({ payload: [{ values: [] }] }, LEAF, segs), [])
    assert.equal(jsonParamHits({ payload: [{ values: [{ nested: 1 }] }] }, LEAF, segs), null)
    assert.deepEqual(
      jsonParamHits(
        JSON.parse('{"__proto__":[{"x":1}]}'),
        '__proto__[0].x',
        parseIndexedJsonPath('__proto__[0].x'),
      ),
      ['1'],
    )
    assert.deepEqual(
      jsonParamHits({}, 'constructor[0]', parseIndexedJsonPath('constructor[0]')),
      [],
    )
    assert.deepEqual(maskJsonLeaf({ payload: [{ values: ['a', 'b'] }], k: 1 }, segs, '*'), {
      payload: [{ values: ['*', 'b'] }],
      k: 1,
    })
    // Legacy (unindexed) params keep the key-name walk.
    assert.deepEqual(jsonParamHits({ user: { email: 'x' } }, 'user.email', null), ['x'])
  })

  test('a single injected array-element leaf binds all three arms', () => {
    const res = triangle(v => ({ payload: [{ field: 'id', values: [v] }], limit: 10 }))
    assert.equal(res.ok, true, res.reason)
    assert.equal(res.baseValue, BASE)
  })

  test('bypass variants reject at the binding gate (decoy key, index shift, length smuggle, sibling, object index)', () => {
    const cases: Array<
      [string, 'shape' | 'base_binding', (v: string, w: 'base' | 'true' | 'false') => unknown]
    > = [
      ['decoy key', 'shape', v => ({ payload: [{ values: [BASE] }], 'values[0]': v })],
      ['index shift', 'shape', v => ({ payload: [{ values: [BASE, v] }] })],
      [
        'length smuggle',
        'shape',
        (v, w) => ({ payload: [{ values: w === 'true' ? [v, BASE] : [v] }] }),
      ],
      ['sibling element', 'shape', v => ({ payload: [{ values: [v] }, { values: [v] }] })],
      ['object index', 'shape', v => ({ payload: [{ values: { 0: v } }] })],
    ]
    for (const [name, code, build] of cases) {
      const res = triangle(build)
      assert.equal(res.ok, false, name)
      assert.equal(res.code, code, `${name}: ${res.reason}`)
    }
  })

  test('raw body and structured requestJson must agree on the exact leaf', () => {
    const json = (v: string) => ({ payload: [{ values: [v] }] })
    const res = verifyBooleanTriangleBinding({
      baseline: arm(json(BASE), JSON.stringify(json(BASE))),
      armA: arm(json(TRUE_ARM), JSON.stringify(json(BASE))),
      armB: arm(json(FALSE_ARM), JSON.stringify(json(FALSE_ARM))),
      param: LEAF,
      requireNamedParam: true,
    })
    assert.equal(res.ok, false)
  })
})

describe('Oracle Shape #7 through the status_differential receipt (pmr-5e9d59a51bc7)', () => {
  const statusVerify = (twin: Twin) => {
    const built = buildReceipt(twin)
    return verifyReceipt({ ...built.receipt, vulnClass: 'sqli_status' }, built.transcript, {
      runId: RUN_ID,
    })
  }
  const serverError = (arm: 'baseline' | 'true' | 'false') =>
    arm === 'false' ? { status: 500 } : null
  const prg = (arm: 'baseline' | 'true' | 'false') =>
    arm === 'true'
      ? { status: 302, responseHeaders: { location: `${ORIGIN}/app/dashboard` } }
      : null

  test('200/200/500 across two host-minted re-instantiated rounds confirms as server_error', () => {
    const verification = statusVerify(booleanTwin({ reply: serverError }))
    assert.equal(verification.rule, 'status_differential')
    assert.equal(verification.confirmed, true, verification.reason)
    assert.deepEqual(verification.evidence?.statuses, [
      { benign: 200, tautology: 200, contradiction: 500 },
      { benign: 200, tautology: 200, contradiction: 500 },
    ])
  })

  test('same-origin 302 tautology vs. reproduced benign 200 across two rounds confirms as redirect_tautology', () => {
    const verification = statusVerify(booleanTwin({ reply: prg }))
    assert.equal(verification.rule, 'status_differential')
    assert.equal(verification.confirmed, true, verification.reason)
    assert.deepEqual(verification.evidence?.statuses, [
      { benign: 200, tautology: 302, contradiction: 200 },
      { benign: 200, tautology: 302, contradiction: 200 },
    ])
  })

  test('a 500 or PRG round re-cited under ONE host pair (no re-instantiation) still rejects (0 FP)', () => {
    for (const reply of [serverError, prg]) {
      const verification = statusVerify(booleanTwin({ reply, sharedPair: true }))
      assert.equal(verification.rule, 'status_differential')
      assert.equal(verification.confirmed, false)
      assert.match(verification.reason, /Status differential round 1 was rejected/)
    }
  })

  test('a cross-origin PRG hop or a 400 validator contradiction never confirms (0 FP)', () => {
    const crossOrigin = (arm: 'baseline' | 'true' | 'false') =>
      arm === 'true'
        ? { status: 302, responseHeaders: { location: 'https://elsewhere.example.test/x' } }
        : null
    const validator = (arm: 'baseline' | 'true' | 'false') =>
      arm === 'false' ? { status: 400 } : null
    for (const reply of [crossOrigin, validator])
      assert.equal(statusVerify(booleanTwin({ reply })).confirmed, false)
  })

  test('R3-05 review: a correlation header on the contradiction arm alone never confirms a 500 (0 FP)', () => {
    const header = (arms: readonly string[]) => (arm: 'baseline' | 'true' | 'false') => ({
      status: arm === 'false' ? 500 : 200,
      ...(arms.includes(arm) ? { requestHeaders: { 'x-request-id': 'req-fixed-0001' } } : {}),
    })
    assert.equal(statusVerify(booleanTwin({ reply: header(['false']) })).confirmed, false)
    const same = statusVerify(booleanTwin({ reply: header(['baseline', 'true', 'false']) }))
    assert.equal(same.confirmed, true, same.reason)
  })

  test('R3-05 review2: a PRG tautology with case-variant duplicate Location keys never confirms (0 FP)', () => {
    const location = {
      location: `${ORIGIN}/app/dashboard`,
      Location: 'https://elsewhere.example.test/x',
    }
    const reply = (arm: 'baseline' | 'true' | 'false') =>
      arm === 'true' ? { status: 302, responseHeaders: location } : null
    assert.equal(statusVerify(booleanTwin({ reply })).confirmed, false)
  })

  test('R3-05 review3: whitespace-variant duplicate Location key or comma-folded Location never confirms (0 FP)', () => {
    const headerCases: ReadonlyArray<Record<string, string>> = [
      { location: `${ORIGIN}/app/dashboard`, ' Location': 'https://elsewhere.example.test/x' },
      { location: `${ORIGIN}/app/dashboard, https://elsewhere.example.test/x` },
    ]
    for (const responseHeaders of headerCases) {
      const reply = (arm: 'baseline' | 'true' | 'false') =>
        arm === 'true' ? { status: 302, responseHeaders } : null
      assert.equal(statusVerify(booleanTwin({ reply })).confirmed, false)
    }
  })

  test('R3-05 review3: whitespace-variant duplicate request header order, diverging tautology 2xx, off-origin, and carrier body mismatch never confirm (0 FP)', () => {
    const wsHeader = (arm: 'baseline' | 'true' | 'false') => ({
      status: arm === 'false' ? 500 : 200,
      requestHeaders:
        arm === 'false'
          ? { ' x-request-id': 'req-overlong-00000000000000000000', 'x-request-id': 'req-short' }
          : { 'x-request-id': 'req-short', ' x-request-id': 'req-overlong-00000000000000000000' },
    })
    assert.equal(statusVerify(booleanTwin({ reply: wsHeader })).confirmed, false)

    const divergingTautology = (arm: 'baseline' | 'true' | 'false') => ({
      status: arm === 'baseline' ? 200 : arm === 'true' ? 204 : 500,
    })
    assert.equal(statusVerify(booleanTwin({ reply: divergingTautology })).confirmed, false)

    // Off-origin receipt target must reject even when both rounds are host-stamped on another origin.
    const twin = booleanTwin({ reply: serverError })
    const built = buildReceipt(twin)
    const offOrigin = verifyReceipt(
      {
        ...built.receipt,
        vulnClass: 'sqli_status',
        target: { ...built.receipt.target, origin: 'http://other-target.local' },
      },
      built.transcript,
      { runId: RUN_ID },
    )
    assert.equal(offOrigin.confirmed, false)
    assert.match(offOrigin.reason, /origin does not match/)

    // Contradicting wire body in carrierText on the contradiction arms must fail closed.
    const wireLog = new HostFactLog({ runId: RUN_ID })
    const wireIds: string[] = []
    let wireSeq = 1
    for (let r = 1; r <= 2; r += 1) {
      const pair = defaultHostMintedOracle.mintBooleanPair('42', {
        param: 'id',
        style: 'numeric',
        binding: {
          runId: RUN_ID,
          origin: ORIGIN,
          method: 'POST',
          route: '/api/items',
          param: 'id',
        },
      })
      for (const [arm, pairArm] of [
        ['control', 'baseline'],
        ['probe', 'true'],
        ['probe', 'false'],
      ] as const) {
        const id = `w-${pairArm[0]}${r}`
        const stamp = defaultHostMintedOracle.stampBooleanPairArm(pair, pairArm, {
          origin: ORIGIN,
          method: 'POST',
          route: '/api/items',
          param: 'id',
          exchangeId: id,
        })
        wireLog.recordExchange({
          seq: wireSeq++,
          exchangeId: id,
          method: 'POST',
          origin: ORIGIN,
          pathAndQuery: `/api/items?id=${encodeURIComponent(stamp.mintedValue)}`,
          status: pairArm === 'false' ? 500 : 200,
          requestHeaders: { 'content-type': 'application/json' },
          responseHeaders: { 'content-type': 'application/json' },
          rawResponseBody: '{"id":42}',
          hostBooleanPair: stamp,
          arm,
        })
        wireIds.push(id)
      }
    }
    const wireTranscript = wireLog.toReceiptTranscript()
    for (const e of wireTranscript.entries ?? []) {
      const body = e.exchangeId.startsWith('w-f') ? '{"mode":"crash"}' : '{"mode":"safe"}'
      e.carrierText = `POST ${e.step.pathAndQuery}\ncontent-type: application/json\n${body}`
    }
    const carrierRes = verifyReceipt(
      {
        vulnClass: 'sqli_status',
        target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/items?id=42', param: 'id' },
        exchangeIds: wireIds,
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'Carrier-only body divergence on contradiction arm must fail closed.',
      },
      wireTranscript,
      { runId: RUN_ID },
    )
    assert.equal(carrierRes.confirmed, false)
  })

  test('R3-05 review4: duplicate exchangeIds, cross-round method/path/style mismatch, and actor metadata divergence never confirm (0 FP)', () => {
    // 1. Citing one POST lookup_denial round twice must fail closed (never fabricate 2 rounds via cloned wire steps).
    const dupLog = new HostFactLog({ runId: RUN_ID })
    const dupPair = defaultHostMintedOracle.mintBooleanPair('42', {
      param: 'id',
      style: 'numeric',
      binding: { runId: RUN_ID, origin: ORIGIN, method: 'POST', route: '/api/items', param: 'id' },
    })
    let seq = 1
    for (const [id, pairArm, arm, status] of [
      ['d-b1', 'baseline', 'control', 200],
      ['d-t1', 'true', 'probe', 200],
      ['d-f1', 'false', 'probe', 404],
    ] as const) {
      const stamp = defaultHostMintedOracle.stampBooleanPairArm(dupPair, pairArm, {
        origin: ORIGIN,
        method: 'POST',
        route: '/api/items',
        param: 'id',
        exchangeId: id,
      })
      dupLog.recordExchange({
        seq: seq++,
        exchangeId: id,
        method: 'POST',
        origin: ORIGIN,
        pathAndQuery: '/api/items',
        status,
        requestHeaders: { 'content-type': 'application/json' },
        rawRequestBody: JSON.stringify({ id: stamp.mintedValue }),
        responseHeaders: { 'content-type': 'application/json' },
        rawResponseBody: status === 200 ? '{"id":42}' : '{"error":"not found"}',
        hostBooleanPair: stamp,
        arm,
      })
    }
    const dupRes = verifyReceipt(
      {
        vulnClass: 'sqli_status',
        target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/items', param: 'id' },
        exchangeIds: ['d-b1', 'd-t1', 'd-f1', 'd-b1', 'd-t1', 'd-f1'],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta:
          'Duplicate exchange IDs citing one lookup_denial round twice must fail closed.',
      },
      dupLog.toReceiptTranscript(),
      { runId: RUN_ID },
    )
    assert.equal(dupRes.confirmed, false)
    assert.match(dupRes.reason, /duplicate exchange IDs/)

    // 2. Cross-round HTTP method, concrete path, or predicate style mismatch must fail closed on Shape #7.
    for (const [r2Method, r2Route, r2Style] of [
      ['POST', '/api/items/1001', 'numeric'],
      ['GET', '/api/items/2002', 'numeric'],
      ['GET', '/api/items/1001', 'single_quote'],
    ] as const) {
      const log = new HostFactLog({ runId: RUN_ID })
      const p1 = defaultHostMintedOracle.mintBooleanPair('42', {
        param: 'id',
        style: 'numeric',
        binding: {
          runId: RUN_ID,
          origin: ORIGIN,
          method: 'GET',
          route: '/api/items/1001',
          param: 'id',
        },
      })
      const p2 = defaultHostMintedOracle.mintBooleanPair('42', {
        param: 'id',
        style: r2Style,
        binding: {
          runId: RUN_ID,
          origin: ORIGIN,
          method: r2Method,
          route: r2Route,
          param: 'id',
        },
      })
      const ids: string[] = []
      let s = 1
      for (const [round, pair, method, route] of [
        [1, p1, 'GET', '/api/items/1001'],
        [2, p2, r2Method, r2Route],
      ] as const) {
        for (const [pfx, pairArm, arm, status] of [
          ['b', 'baseline', 'control', 200],
          ['t', 'true', 'probe', 200],
          ['f', 'false', 'probe', 500],
        ] as const) {
          const id = `cm-${pfx}${round}`
          const stamp = defaultHostMintedOracle.stampBooleanPairArm(pair, pairArm, {
            origin: ORIGIN,
            method,
            route,
            param: 'id',
            exchangeId: id,
          })
          log.recordExchange({
            seq: s++,
            exchangeId: id,
            method,
            origin: ORIGIN,
            pathAndQuery: `${route}?id=${encodeURIComponent(stamp.mintedValue)}`,
            status,
            requestHeaders: { 'content-type': 'application/json' },
            responseHeaders: { 'content-type': 'application/json' },
            rawResponseBody: status === 200 ? '{"id":42}' : '{"error":"boom"}',
            hostBooleanPair: stamp,
            arm,
          })
          ids.push(id)
        }
      }
      const res = verifyReceipt(
        {
          vulnClass: 'sqli_status',
          target: {
            origin: ORIGIN,
            method: 'GET',
            pathAndQuery: '/api/items/1001?id=42',
            param: 'id',
          },
          exchangeIds: ids,
          oobEventIds: [],
          browserTraceIds: [],
          claimedDelta: `Cross-round mismatch (${r2Method} ${r2Route} ${r2Style}) must fail closed.`,
        },
        log.toReceiptTranscript(),
        { runId: RUN_ID },
      )
      assert.equal(res.confirmed, false, `${r2Method} ${r2Route} ${r2Style}`)
    }

    // 3. Within-round actor role/tenant/auth divergence on Shape #7 must fail closed in samePlane.
    const actorLog = new HostFactLog({ runId: RUN_ID })
    const actorIds: string[] = []
    let aSeq = 1
    for (const round of [1, 2]) {
      const pair = defaultHostMintedOracle.mintBooleanPair('42', {
        param: 'id',
        style: 'numeric',
        binding: { runId: RUN_ID, origin: ORIGIN, method: 'GET', route: '/api/items', param: 'id' },
      })
      for (const [pfx, pairArm, arm, status] of [
        ['b', 'baseline', 'control', 200],
        ['t', 'true', 'probe', 200],
        ['f', 'false', 'probe', 500],
      ] as const) {
        const id = `ac-${pfx}${round}`
        const stamp = defaultHostMintedOracle.stampBooleanPairArm(pair, pairArm, {
          origin: ORIGIN,
          method: 'GET',
          route: '/api/items',
          param: 'id',
          exchangeId: id,
        })
        actorLog.recordExchange({
          seq: aSeq++,
          exchangeId: id,
          method: 'GET',
          origin: ORIGIN,
          pathAndQuery: `/api/items?id=${encodeURIComponent(stamp.mintedValue)}`,
          status,
          actor: 'alice',
          actorRole: pairArm === 'false' ? 'viewer' : 'admin',
          actorTenant: pairArm === 'false' ? 'tenant-b' : 'tenant-a',
          ambientAuth: pairArm === 'false' ? 'unknown' : 'cookie',
          requestHeaders: { 'content-type': 'application/json' },
          responseHeaders: { 'content-type': 'application/json' },
          rawResponseBody: status === 200 ? '{"id":42}' : '{"error":"boom"}',
          hostBooleanPair: stamp,
          arm,
        })
        actorIds.push(id)
      }
    }
    const actorRes = verifyReceipt(
      {
        vulnClass: 'sqli_status',
        target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/items?id=42', param: 'id' },
        exchangeIds: actorIds,
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'Within-round actor role/tenant/auth divergence must fail closed.',
      },
      actorLog.toReceiptTranscript(),
      { runId: RUN_ID },
    )
    assert.equal(actorRes.confirmed, false)
  })

  test('a gateway 503 contradiction never reaches the kernel as a Shape #7 round (0 FP)', () => {
    const verification = statusVerify(
      booleanTwin({ reply: arm => (arm === 'false' ? { status: 503 } : null) }),
    )
    assert.equal(verification.confirmed, false)
  })
})

describe('R3-05 review: boolean rule duplicate citations, off-origin binding, and extra host-stamped arms (0 FP)', () => {
  test('duplicate exchange IDs citing a single boolean round twice fail closed', () => {
    const oneRound = booleanTwin({ rounds: 1 })
    const transcript = oneRound.log.toReceiptTranscript()
    const baseReceipt = buildProofReceipt({
      vulnClass: 'sqli',
      target: { origin: ORIGIN, method: 'POST', pathAndQuery: ROUTE, param: BODY_PARAM },
      exchangeIds: ['base-1', 'true-1', 'false-1', 'base-1', 'true-1', 'false-1'],
      claimedDelta: 'Duplicate exchange IDs citing one boolean round twice must fail closed.',
    })
    const dupAll = verifyReceipt(baseReceipt, transcript, { runId: RUN_ID })
    assert.equal(dupAll.confirmed, false)
    assert.equal(dupAll.rule, 'boolean')
    assert.match(dupAll.reason, /duplicate exchange IDs/i)

    const dupPairsOnly = verifyReceipt(
      {
        ...baseReceipt,
        exchangeIds: ['base-1', 'true-1', 'false-1', 'true-1', 'false-1'],
      },
      transcript,
      { runId: RUN_ID },
    )
    assert.equal(dupPairsOnly.confirmed, false)
    assert.equal(dupPairsOnly.rule, 'boolean')
    assert.match(dupPairsOnly.reason, /duplicate exchange IDs/i)
  })

  test('off-origin cited exchanges fail closed on the boolean rule even with valid foreign host stamps', () => {
    const built = buildReceipt(booleanTwin())
    const offOrigin = verifyReceipt(
      {
        ...built.receipt,
        target: { ...built.receipt.target, origin: 'http://other-target.local' },
      },
      built.transcript,
      { runId: RUN_ID },
    )
    assert.equal(offOrigin.confirmed, false)
    assert.equal(offOrigin.rule, 'boolean')
    assert.match(offOrigin.reason, /origin does not match/i)
  })

  test('extra cited host-stamped counter-evidence arms or baselines are never silently dropped', () => {
    const twin = booleanTwin({ sharedPair: true, rounds: 3, hardenedRounds: [3] })
    const built = buildReceipt(twin)
    // Retag round 3's true/false arms as 'setup' so they remain cited (clearing uncitedBooleanPairRound)
    // without joining controls/probes; verifyBooleanRule must still reject instead of dropping them.
    const retaggedEntries = (built.transcript.entries ?? []).map(e =>
      e.exchangeId === 'true-3' || e.exchangeId === 'false-3'
        ? { ...e, step: { ...e.step, arm: 'setup' as const } }
        : e,
    )
    const dropped = verifyReceipt(
      built.receipt,
      { ...built.transcript, entries: retaggedEntries },
      { runId: RUN_ID },
    )
    assert.equal(dropped.confirmed, false)
    assert.equal(dropped.rule, 'boolean')
    assert.match(dropped.reason, /participate in a verified round/i)
  })
})
