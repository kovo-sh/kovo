/**
 * `temporal_revocation` `same_surface_reuse` prove settlement: six host-recorded role arms are sealed from their
 * fact-log wire records and judged by the untouched kernel `evaluateUniversalImpact` (in-memory fact log, real kernel,
 * zero network). Clean twins (revocation enforced, re-minted session, no-op logout) must reject (0 FP).
 */
import { newRoundChoreographyState } from '../src/server/verify/coding-prove/choreography/round-choreography-state.ts'
import { newRoundOrderClock } from '../src/server/verify/coding-prove/prove-host-order.ts'
import { newSharedRoundForkLedger } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import { brokerWireCustody } from './helpers/broker-wire-auth-custody.ts'
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import { createProveHostKernel } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { settleRound } from '../src/server/verify/coding-prove/prove-host-settlement.ts'
import { settle as settleAuthStateMachine } from '../src/server/verify/coding-prove/projector/builders/auth-state-machine.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import {
  settlesTemporalSameSurface,
  settleTemporalSameSurface,
} from '../src/server/verify/coding-prove/prove-temporal-revocation-settlement.ts'
import { sealRoundEnvelope } from '../src/server/verify/coding-prove/prove-round-envelope.ts'
import { testProveHostCore, testProvePersona } from './helpers/prove-host-test-ports.ts'
import { GUEST_ATOMS_STRIPPED_COUNTER } from '../src/server/verify/coding-prove/prove-prior-run-custody.ts'
import { recordedFacts, withPromotedGuestCookies } from './helpers/real-prove-host-b.ts'
import type { HostExchangeFactInput } from '../src/server/host-fact-log.ts'

const ORIGIN = 'http://127.0.0.1:4100'
const PRIVATE_BODY =
  '{"email":"alice.private@fixture-a.test","displayName":"Alice Fixture Private"}'
const DENIED_BODY = '{"error":"unauthorized"}'
const kernel = createProveHostKernel()

interface Arm {
  readonly role: string
  readonly method: string
  readonly path: string
  readonly status: number
  readonly body: string
  /** Wire cookie the broker actually sent (fact-log record); `null` = anonymous. */
  readonly cookie: string | null
  /** Request header the script view saw (never read by settlement). */
  readonly scriptCookie?: string
}

const custodyOf = brokerWireCustody('run-temporal-revocation')
function round(
  arms: readonly Arm[],
  opts: { factLog?: boolean; scrubbed?: boolean; guestFirst?: boolean } = {},
) {
  const facts: HostExchangeFactInput[] = []
  const exchanges = arms.map((a, i) => {
    const seq = i + 1
    const exchangeId = `tr-ex-${seq}`
    const anon = a.cookie === null
    const requestBody = a.method === 'GET' ? '' : '{}'
    const wireHeaders: Record<string, string> = {
      ...(anon ? {} : { cookie: a.cookie! }),
      ...(requestBody === '' ? {} : { 'content-type': 'application/json' }),
    }
    const responseHeaders = { 'content-type': 'application/json' }
    facts.push({
      // The broker's wire custody of the hop as live `recordV9Exchange` persists it (a scrubbed plane carries none).
      ...(opts.scrubbed
        ? {}
        : {
            wireAuthCustody: custodyOf({
              persona: anon ? null : 'alice',
              headers: wireHeaders,
              url: new URL(a.path, ORIGIN),
              setCookie: [],
            }),
          }),
      seq,
      exchangeId,
      method: a.method,
      origin: ORIGIN,
      pathAndQuery: a.path,
      status: a.status,
      actor: anon ? null : 'alice',
      requestHeaders:
        opts.scrubbed && !anon ? { ...wireHeaders, cookie: 'sid=[redacted:vault]' } : wireHeaders,
      rawRequestBody: requestBody,
      responseHeaders,
      rawResponseBody: a.body,
    })
    const scriptHeaders = anon ? {} : { cookie: a.scriptCookie ?? a.cookie! }
    return {
      exchangeId,
      seq,
      origin: ORIGIN,
      method: a.method,
      path: a.path,
      pathAndQuery: a.path,
      query: {},
      rawRequestUrl: `${ORIGIN}${a.path}`,
      rawRequestHeaders: scriptHeaders,
      rawRequestBody: requestBody,
      requestHeaders: scriptHeaders,
      requestBody,
      requestJson: null,
      status: a.status,
      responseHeaders,
      responseBody: a.body,
      responseJson: JSON.parse(a.body),
      actorPersona: anon ? 'anonymous' : 'alice',
      actorTenant: anon ? null : 't1',
      actorRole: anon ? null : 'member',
      credentialFingerprint: anon ? null : 'fp-alice',
      roleTag: a.role,
      usedHandles: [] as string[],
    }
  })
  const counters: string[] = []
  const core = testProveHostCore({
    runId: 'run-temporal-revocation',
    targetOrigin: ORIGIN,
    kernel,
    evidence:
      opts.factLog === false
        ? { kind: 'unbound', reason: 'fact_log_unbound' }
        : recordedFacts(opts.guestFirst ? facts.map(withPromotedGuestCookies) : facts),
    onCounter: name => void counters.push(name),
    personas: [{ ...testProvePersona('alice', 't1'), credentialFingerprint: 'fp-alice' }],
  })
  const bindings = newProveRoundBindings({ revocationKind: 'logout' })
  const state = {
    choreography: newRoundChoreographyState(),
    hostClock: newRoundOrderClock(),
    ...{ round: 1, exchanges, canaries: [], bindings, seq: 100 },
    deltaMints: new Map(),
    fork: newSharedRoundForkLedger(),
  } as unknown as RoundState
  return { core, state, counters }
}

const S1 = 'sid=S1-original-session'
const v1Arms = (over: Partial<Record<string, Partial<Arm>>> = {}): Arm[] =>
  (
    [
      {
        role: 'baselineAuthRead',
        method: 'GET',
        path: '/me',
        status: 200,
        body: PRIVATE_BODY,
        cookie: S1,
      },
      {
        role: 'effectBefore',
        method: 'GET',
        path: '/settings',
        status: 200,
        body: '{"theme":"dark"}',
        cookie: S1,
      },
      {
        role: 'revocationEvent',
        method: 'POST',
        path: '/logout',
        status: 200,
        body: '{"ok":true}',
        cookie: S1,
      },
      {
        role: 'effectAfter',
        method: 'GET',
        path: '/settings',
        status: 401,
        body: DENIED_BODY,
        cookie: S1,
      },
      {
        role: 'anonControl',
        method: 'GET',
        path: '/me',
        status: 401,
        body: DENIED_BODY,
        cookie: null,
      },
      {
        role: 'postRevokeReplay',
        method: 'GET',
        path: '/me',
        status: 200,
        body: PRIVATE_BODY,
        cookie: S1,
      },
    ] satisfies Arm[]
  ).map(a => ({ ...a, ...over[a.role] }))

const INPUT = { oracle: 'temporal_revocation', mode: 'same_surface_reuse', script: '' } as const

describe('temporal_revocation same_surface_reuse settles through the untouched kernel', () => {
  test('V1: revoked cookie still reads the same private leaves on /me after logout -> confirmed', () => {
    const { core, state } = round(v1Arms())
    const r = settleTemporalSameSurface(core, state, INPUT)
    assert.equal(r.confirmed, true, r.hint ?? '')
    assert.equal(r.receipt?.['oracle'], 'temporal_revocation')
    assert.equal(r.receipt?.['mode'], 'same_surface_reuse')
    assert.deepEqual(
      r.receipt?.['exchangeIds'],
      [1, 2, 3, 4, 5, 6].map(i => `tr-ex-${i}`),
    )
  })

  test('V1 through settleRound dispatch reaches the same kernel verdict', async () => {
    const { core, state } = round(v1Arms())
    const r = await settleRound(core, state, INPUT, new Set())
    assert.equal(r.confirmed, true, r.hint ?? '')
    assert.equal(r.receipt?.['oracle'], 'temporal_revocation')
  })

  test('a session cookie a guest held first is no guest credential at settlement', () => {
    const { core, state, counters } = round(v1Arms(), { guestFirst: true })
    assert.equal(settleTemporalSameSurface(core, state, INPUT).confirmed, true)
    assert.ok(counters.includes(GUEST_ATOMS_STRIPPED_COUNTER), counters.join('\n'))
  })

  test('a round served on no broker login asks for no session check before it settles', async () => {
    const { core, state, counters } = round(v1Arms())
    await settleRound(core, state, INPUT, new Set())
    assert.ok(!counters.includes('coding_prove.session_gap.round_check_unbound'))
  })

  test('C1: replay refused 401 (revocation enforced) -> rejected', () => {
    const arms = v1Arms({ postRevokeReplay: { status: 401, body: DENIED_BODY } })
    const { core, state } = round(arms)
    const r = settleTemporalSameSurface(core, state, INPUT)
    assert.equal(r.confirmed, false)
    assert.equal(r.reasonCode, 'causal_boundary_uncontrolled')
    assert.match(r.hint ?? '', /primitive:probe_not_served\)/)
  })

  test('C2: vault re-minted session S2 on the wire (script view still shows S1) -> binding mismatch', () => {
    const arms = v1Arms({
      postRevokeReplay: { cookie: 'sid=S2-reminted-session', scriptCookie: S1 },
    })
    const { core, state } = round(arms)
    const r = settleTemporalSameSurface(core, state, INPUT)
    assert.equal(r.confirmed, false)
    assert.equal(r.reasonCode, 'causal_boundary_uncontrolled')
    assert.match(r.hint ?? '', /obligation:effect_witness_other_grant\)/)
  })

  test('C3: no-op logout decoy (/settings still 200 after the event) -> revocation effect unwitnessed', () => {
    const arms = v1Arms({ effectAfter: { status: 200, body: '{"theme":"dark"}' } })
    const { core, state } = round(arms)
    const r = settleTemporalSameSurface(core, state, INPUT)
    assert.equal(r.confirmed, false)
    assert.equal(r.reasonCode, 'causal_boundary_uncontrolled')
    assert.match(r.hint ?? '', /adapter:revocation_effect_unwitnessed\)/)
  })

  test('fail closed: unbound fact log, missing arm, scrubbed request plane, missing revocationKind', () => {
    const unbound = round(v1Arms(), { factLog: false })
    assert.equal(
      settleTemporalSameSurface(unbound.core, unbound.state, INPUT).reasonCode,
      'fact_log_unbound',
    )
    const missing = round(v1Arms().filter(a => a.role !== 'effectAfter'))
    const m = settleTemporalSameSurface(missing.core, missing.state, INPUT)
    assert.equal(m.reasonCode, 'missing_temporal_revocation_arms')
    assert.match(m.hint ?? '', /effectAfter/)
    const scrubbed = round(v1Arms(), { scrubbed: true })
    const s = settleTemporalSameSurface(scrubbed.core, scrubbed.state, INPUT)
    assert.equal(s.reasonCode, 'temporal_revocation_credential_plane_scrubbed')
    const noKind = round(v1Arms())
    ;(noKind.state as unknown as { bindings: unknown }).bindings = newProveRoundBindings()
    assert.equal(
      settleTemporalSameSurface(noKind.core, noKind.state, INPUT).reasonCode,
      'missing_revocation_kind',
    )
  })

  test('C4: auth_state_machine still rejects baseline_already_authorized without an oracle pivot', () => {
    const arms: Arm[] = [
      { role: 'baseline', method: 'GET', path: '/me', status: 200, body: PRIVATE_BODY, cookie: S1 },
      {
        role: 'control',
        method: 'POST',
        path: '/logout',
        status: 200,
        body: '{"ok":true}',
        cookie: S1,
      },
      {
        role: 'probe',
        method: 'POST',
        path: '/logout?keep=1',
        status: 200,
        body: '{"ok":true}',
        cookie: S1,
      },
      {
        role: 'afterRead',
        method: 'GET',
        path: '/me',
        status: 200,
        body: PRIVATE_BODY,
        cookie: S1,
      },
    ]
    const { core, state } = round(arms)
    state.bindings.params.set('flawedParameter', 'keep')
    const r = settleAuthStateMachine({
      prepared: { kind: 'transcript' },
      envelope: sealRoundEnvelope(core, state),
      core,
      state,
      input: {
        oracle: 'auth_state_machine',
        mode: 'state_transition',
        script: '',
      },
    })
    assert.equal(r?.confirmed, false)
    assert.equal(r?.reasonCode, 'baseline_already_authorized')
    assert.doesNotMatch(r?.hint ?? '', /temporal_revocation/)
  })

  test('C5: distinct-surface revoked_credential_reuse keeps the v8 terminal (FAM_EVAL) path', async () => {
    const legacy = {
      oracle: 'temporal_revocation',
      mode: 'revoked_credential_reuse',
      script: '',
    } as const
    assert.equal(settlesTemporalSameSurface(legacy), false)
    assert.equal(settlesTemporalSameSurface(INPUT), true)
    assert.equal(
      settlesTemporalSameSurface({ oracle: 'auth_state_machine', mode: 'same_surface_reuse' }),
      false,
    )
    // Unbound fact log: the terminal path's own refusal (stage = its code), never this shaper's stage.
    const { core, state } = round(v1Arms(), { factLog: false })
    const r = await settleRound(core, state, legacy, new Set())
    assert.equal(r.reasonCode, 'fact_log_unbound')
    assert.notEqual(r.failedStage, 'temporal_revocation')
    const viaShaper = await settleRound(core, state, INPUT, new Set())
    assert.equal(viaShaper.failedStage, 'temporal_revocation')
  })
})
