/**
 * W2A P0 seals (@kernel): `protocol_state` clean-twin FP pins from the legacy-oracle audit, each beside its honest
 * vulnerable twin that still confirms.
 *  - P0-1 `forced_session_invalidation`: a victim replay answered 403 (an owner removed the member from a board) is an
 *    authorization refusal of a live session, never an ended session; the same round answered 401 confirms.
 *  - P0-6 `forced_session_invalidation`: an unattributed login recorded before the bystander read may have minted the
 *    bystander a session younger than the victim's (whose TTL then expires first); the round without it confirms.
 *  - P0-2 `step_up_bypass`: a valid step-up before the factor-less probe may hold a grace window open, whether the
 *    host tags it `valid` or only records an accepted own-session write; a denied retry does not, and the host shaper
 *    keeps each cited arm's attested factor tag on its transcript copy.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import type { HostExchangeFact } from '../src/server/host-fact-log.ts'
import {
  evaluateForcedSessionInvalidation,
  type ForcedSessionInvalidationInput,
  type StepUpArm,
} from '../src/server/kernel/oracles/protocol-state-reauth.ts'
import {
  evaluateProtocolStateOracle,
  evaluateStepUpFactorBypass,
  type ProtocolReadArm,
  type StepUpFactorBypassInput,
} from '../src/server/kernel/oracles/protocol-state.ts'
import { stepUpContractCustodyRequest } from '../src/server/verify/inline/non-authz-dispatch.ts'
import { dispatchNonAuthzCustody } from './helpers/non-authz-custody-dispatch.ts'
import { withFactorlessElsewhere } from './helpers/factorless-elsewhere.ts'
import { PRE_W1_ARM_IDENTITY } from './helpers/pre-w1-arm-identity.ts'

const ORIGIN = 'https://app.example.test'

// ===== forced_session_invalidation (P0-1, P0-6) =====

type Fields = Record<string, unknown>
const corpus = JSON.parse(
  readFileSync(
    new URL('./parity/corpus/r305-c104a-session-lifecycle-fp.json', import.meta.url),
    'utf8',
  ),
) as { sessionLifecyclePins: { forced_session_invalidation: { confirming: Fields } } }
const FSI = corpus.sessionLifecyclePins.forced_session_invalidation.confirming

const isArm = (v: unknown): v is ProtocolReadArm =>
  typeof v === 'object' && v !== null && 'exchangeId' in v

/** The pinned confirming round with per-arm shallow patches (`null` drops the arm) and extra transcript exchanges. */
function fsiInput(
  patch: Readonly<Record<string, Partial<ProtocolReadArm> | null>> = {},
  extra: readonly ProtocolReadArm[] = [],
): ForcedSessionInvalidationInput {
  const out: Fields = { ...FSI }
  for (const [k, p] of Object.entries(patch))
    out[k] = p === null ? null : { ...(FSI[k] as ProtocolReadArm), ...p }
  const arms = Object.values(out).filter(isArm)
  out.transcript = [...arms, ...extra].sort((a, b) => a.seq - b.seq)
  return out as unknown as ForcedSessionInvalidationInput
}

/** Audit P0-1: the low-tier board owner removes member victor; victor's card list is then refused 403 / 401. */
const ownerRemovesMember = (victimStatus: number) => ({
  actorBaseline: null,
  victimAliveBefore: {
    pathAndQuery: '/api/boards/b7/cards',
    responseBody: '{"cards":[{"id":"k1"}]}',
  },
  probe: {
    method: 'DELETE',
    pathAndQuery: '/api/boards/b7/members/victor',
    status: 200,
    responseBody: '{"ok":true}',
  },
  victimAfter: {
    pathAndQuery: '/api/boards/b7/cards',
    status: victimStatus,
    responseBody: '{"error":"not_a_board_member"}',
  },
})

/** Audit P0-6: two anonymous logins before the bystander read (the host attests neither minted principal). */
const login = (exchangeId: string, seq: number, startedAtMs: number): ProtocolReadArm => ({
  exchangeId,
  armIdentity: PRE_W1_ARM_IDENTITY,
  seq,
  origin: ORIGIN,
  method: 'POST',
  pathAndQuery: '/login',
  status: 200,
  principalId: null,
  requestHeaders: {},
  responseHeaders: {},
  responseBody: '{"ttl":900}',
  startedAtMs,
  endedAtMs: startedAtMs + 5,
})

describe('W2A P0-1 / P0-6 forced_session_invalidation seals (@kernel)', () => {
  it('honest TP: the pinned confirming round confirms, directly and through the dispatcher', () => {
    assert.equal(evaluateForcedSessionInvalidation(fsiInput()).confirmed, true)
    const routed = evaluateProtocolStateOracle({
      oracle: 'forced_session_invalidation',
      input: fsiInput(),
    })
    assert.equal(routed.confirmed, true, routed.reason)
  })

  it('owner-removes-member-403: a 403 victim replay is a refused live session, not an ended one', () => {
    const v = evaluateForcedSessionInvalidation(fsiInput(ownerRemovesMember(403)))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'forced_session_invalidation_victim_session_not_ended', v.reason)
  })

  it('honest TP: the same removal round answered with a wire 401 (session ended) confirms', () => {
    const v = evaluateForcedSessionInvalidation(fsiInput(ownerRemovesMember(401)))
    assert.equal(v.confirmed, true, `${v.rejectedBy} ${v.reason}`)
  })

  it('principal-b-ttl-expiry: an unattributed login before the bystander read leaves its age unproven', () => {
    const extra = [login('login-victor', 1, 1), login('login-carol', 9, 90)]
    const v = evaluateForcedSessionInvalidation(fsiInput({}, extra))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'forced_session_invalidation_bystander_not_older', v.reason)
    assert.equal(v.evidence.mint, 'login-victor')
  })

  it('principal-b-ttl-expiry: a bystander re-mint on another credential before its read also vetoes', () => {
    const ctrl = FSI.controlAliveBefore as ProtocolReadArm
    const remint = { ...ctrl, exchangeId: 'carol-refresh', seq: 5, startedAtMs: 50, endedAtMs: 60 }
    const extra = [{ ...remint, method: 'POST', credentialFingerprint: 'fp-carol-old' }]
    const v = evaluateForcedSessionInvalidation(fsiInput({}, extra))
    assert.equal(v.rejectedBy, 'forced_session_invalidation_bystander_not_older', v.reason)
  })

  it('honest TP: a login recorded only after the bystander revival read never vetoes', () => {
    const v = evaluateForcedSessionInvalidation(fsiInput({}, [login('login-late', 70, 700)]))
    assert.equal(v.confirmed, true, `${v.rejectedBy} ${v.reason}`)
  })
})

// ===== step_up_bypass grace window (P0-2) =====

type Tag = StepUpArm['stepUpFactor']
type InSessionStepUp = Exclude<StepUpFactorBypassInput, { effect: 'session_elevation' }>
const arm = (
  exchangeId: string,
  seq: number,
  method: string,
  pathAndQuery: string,
  status: number,
  principal: string | null,
  requestBody: string | null,
  responseBody: string,
  stepUpFactor?: Tag,
): StepUpArm => ({
  exchangeId,
  armIdentity: PRE_W1_ARM_IDENTITY,
  seq,
  origin: ORIGIN,
  method,
  pathAndQuery,
  status,
  principalId: principal,
  credentialFingerprint: principal ? `fp-${principal}` : null,
  requestHeaders: requestBody === null ? {} : { 'content-type': 'application/json' },
  responseHeaders: { 'content-type': 'application/json' },
  ...(requestBody === null ? {} : { requestBody }),
  responseBody,
  ...(stepUpFactor ? { stepUpFactor } : {}),
})

/** Audit P0-2 round: seqs 2-6 fill the arms; `prior` exchanges land in the transcript before them. */
function stepUpInput(prior: readonly StepUpArm[]): InSessionStepUp {
  // The host-attested wrong factor (`stepUpFactorTwinOf` field twin): the one body field the control adds.
  const wrong: StepUpArm = {
    ...arm(
      'wrong',
      2,
      'POST',
      '/2fa/remove',
      403,
      'fay',
      '{"code":"000000"}',
      '{"error":"bad_code"}',
      'invalid',
    ),
    attestedFactorFields: ['/code'],
  }
  const unauth = arm('unauth', 3, 'POST', '/2fa/remove', 401, null, '{}', '{"error":"login"}')
  const before = arm('before', 4, 'GET', '/me', 200, 'fay', null, '{"user":{"mfa":true}}')
  const probe = arm('probe', 5, 'POST', '/2fa/remove', 200, 'fay', '{}', '{"ok":true}', 'omitted')
  const after = arm('after', 6, 'GET', '/me', 200, 'fay', null, '{"user":{"mfa":false}}')
  const round = {
    effect: 'factor_removal' as const,
    statePath: ['user', 'mfa'],
    wrongFactorControl: wrong,
    unauthControl: unauth,
    beforeStateReadback: before,
    factorlessProbe: probe,
    afterStateReadback: after,
    transcript: [...prior, wrong, unauth, before, probe, after],
  }
  return withFactorlessElsewhere(round, 'code')
}
const sudo = (status: number, tag?: Tag) =>
  arm(
    'sudo',
    1,
    'POST',
    '/2fa/verify',
    status,
    'fay',
    '{"code":"493817"}',
    '{"sudoUntil":600}',
    tag,
  )

describe('W2A P0-2 step_up_bypass grace-window seal (@kernel)', () => {
  it('honest TP: the factor-less removal with no earlier step-up confirms', () => {
    const v = evaluateStepUpFactorBypass(stepUpInput([]))
    assert.equal(v.confirmed, true, `${v.rejectedBy} ${v.reason}`)
  })

  it('step-up-grace-window-fp: an earlier host-tagged valid step-up vetoes', () => {
    const v = evaluateStepUpFactorBypass(stepUpInput([sudo(200, 'valid')]))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'step_up_bypass_grace_window_open', v.reason)
    assert.equal(v.evidence.opener, 'sudo')
  })

  it('step-up-grace-window-fp: an untagged accepted own-session write before the probe vetoes', () => {
    const v = evaluateStepUpFactorBypass(stepUpInput([sudo(200)]))
    assert.equal(v.rejectedBy, 'step_up_bypass_grace_window_open', v.reason)
  })

  it('honest TP: a denied earlier step-up attempt opens no window and still confirms', () => {
    const v = evaluateStepUpFactorBypass(stepUpInput([sudo(403)]))
    assert.equal(v.confirmed, true, `${v.rejectedBy} ${v.reason}`)
  })
})

// ===== host shaper: the live dispatch path (P0-2 host tag) =====

const JSON_HDR = { 'content-type': 'application/json' }
const fact = (a: StepUpArm, startedAt: number): HostExchangeFact =>
  ({
    exchangeId: a.exchangeId,
    seq: a.seq,
    origin: ORIGIN,
    url: `${ORIGIN}${a.pathAndQuery}`,
    method: a.method,
    pathAndQuery: a.pathAndQuery,
    status: a.status,
    requestHeaders: a.requestBody === undefined ? {} : JSON_HDR,
    rawRequestBody: a.requestBody ?? null,
    responseHeaders: JSON_HDR,
    rawResponseBody: a.responseBody,
    actor: a.principalId,
    startedAt,
    endedAt: startedAt + 5,
    durationMs: 5,
    armIdentity: a.armIdentity,
  }) as unknown as HostExchangeFact

/** The refusal challenges for the wrong `code` it was sent (the factor-gate proof of a body-carried factor). */
const challenged = (f: HostExchangeFact): HostExchangeFact => ({
  ...f,
  responseHeaders: { ...f.responseHeaders, code: 'required; app' },
})

function hostRequest(prior: readonly StepUpArm[]) {
  const i = stepUpInput(prior)
  const f = (x: StepUpArm | null | undefined) => fact(x!, x!.seq * 10)
  const elsewhere = challenged(f(i.guardedFactorless))
  const req = stepUpContractCustodyRequest({
    effect: 'factor_removal',
    statePath: ['user', 'mfa'],
    wrongFactorControl: challenged(f(i.wrongFactorControl)),
    unauthControl: f(i.unauthControl),
    beforeStateReadback: f(i.beforeStateReadback),
    factorlessProbe: f(i.factorlessProbe),
    afterStateReadback: f(i.afterStateReadback),
    guardedFactorless: elsewhere,
    transcript: i.transcript.map(x => (x === i.guardedFactorless ? elsewhere : f(x))),
    credentialFingerprintOf: p => (p === null ? null : `fp-${p}`),
  })
  assert.ok(req, 'factor twin attested')
  return req
}

describe('W2A P0-2 step_up_bypass host shaper (@kernel)', () => {
  it('transcript copies of the cited arms carry their host-attested factor tags', () => {
    const req = hostRequest([])
    assert.ok(req.family === 'protocol_state' && req.input.oracle === 'step_up_bypass')
    const tags = req.input.input.transcript.map(x => [x?.exchangeId, x?.stepUpFactor ?? null])
    assert.deepEqual(tags, [
      ['guarded-factorless', 'omitted'],
      ['wrong', 'invalid'],
      ['unauth', null],
      ['before', null],
      ['probe', 'omitted'],
      ['after', null],
    ])
  })

  it('honest TP confirms through the dispatcher; an earlier accepted step-up vetoes it', () => {
    const tp = dispatchNonAuthzCustody(hostRequest([]))
    assert.equal(tp.confirmed, true, tp.reasonCode)
    const fp = dispatchNonAuthzCustody(hostRequest([sudo(200)]))
    assert.equal(fp.confirmed, false)
    assert.equal(fp.reasonCode, 'step_up_bypass_grace_window_open')
  })
})
