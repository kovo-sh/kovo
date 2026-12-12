/**
 * `kovo-run --prove anti_abuse_parity` host settlement (<1s, $0): the registry route dispatches through the real
 * `settleRound` into the untouched kernel `evaluateAntiAbuseParity`, fed only from a real `HostFactLog`
 * (host seq, timing window, wire bodies, bound auth custody). A no-lockout login confirms; its clean twins
 * (429 throttle after a few guesses, a locked account, a counter reset slipped into the window) reject (0 FP).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  attestPrincipalValue,
  freezeObservedAuthCustodyFacts,
} from '../src/server/core/http/auth-custody-facts.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { ORACLE_SPEC_REGISTRY } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { createProveHostKernel } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { settleRound } from '../src/server/verify/coding-prove/prove-host-settlement.ts'
import { resolveOracleRoute } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'

const ORIGIN = 'http://127.0.0.1:4307'
const LOGIN = '/api/session'
const PRINCIPAL = 'member@fixture-a.test'
const JSON_HDRS = { 'content-type': 'application/json' }
const DENIED = '{"error":"invalid_credentials"}'
const T0 = 1_797_000_000_000

interface Hop {
  readonly role?: 'invalidGuess' | 'validControl'
  readonly password: string
  readonly status: number
  readonly responseHeaders?: Readonly<Record<string, string>>
  readonly response: string
  /** Sandbox-visible status; defaults to the wire status (a divergent value proves the fact log wins). */
  readonly scriptStatus?: number
}

const guess = (i: number, status = 401, extra: Record<string, string> = {}): Hop => ({
  role: 'invalidGuess',
  password: `wrong-guess-${i}`,
  status,
  responseHeaders: { ...JSON_HDRS, ...extra },
  response: status === 401 ? DENIED : '{"error":"slow_down"}',
})
const CONTROL: Hop = {
  role: 'validControl',
  password: 'fixture-seed-credential',
  status: 200,
  responseHeaders: { ...JSON_HDRS, 'set-cookie': 'sid=fresh-session-4307; Path=/; HttpOnly' },
  response: '{"user":{"id":7}}',
}
const BURST = Array.from({ length: 15 }, (_, i) => guess(i))

function custody() {
  return freezeObservedAuthCustodyFacts({
    verifiedLoginTargets: [{ origin: ORIGIN, method: 'POST', path: LOGIN }],
    idpOrigins: [],
    attestedPrincipalValues: [attestPrincipalValue(PRINCIPAL)],
    authLifecycleNamespaces: ['cookie:sid'],
    publicRoutes: [],
  })
}

function round(hops: readonly Hop[], opts: { bound?: boolean } = {}) {
  const factLog = new HostFactLog({ authCustodyFacts: custody() })
  const exchanges = hops.map((h, i) => {
    const seq = i + 1
    const exchangeId = `aap-ex-${seq}`
    const body = JSON.stringify({ email: PRINCIPAL, password: h.password })
    const responseHeaders = h.responseHeaders ?? JSON_HDRS
    factLog.recordExchange({
      seq,
      exchangeId,
      method: 'POST',
      origin: ORIGIN,
      pathAndQuery: LOGIN,
      status: h.status,
      requestHeaders: JSON_HDRS,
      rawRequestBody: body,
      responseHeaders,
      rawResponseBody: h.response,
      startedAt: T0 + i * 100,
      endedAt: T0 + i * 100 + 20,
    })
    return {
      exchangeId,
      seq,
      origin: ORIGIN,
      method: 'POST',
      path: LOGIN,
      pathAndQuery: LOGIN,
      query: {},
      requestHeaders: JSON_HDRS,
      requestBody: body,
      requestJson: JSON.parse(body),
      status: h.scriptStatus ?? h.status,
      responseHeaders,
      responseBody: h.response,
      responseJson: JSON.parse(h.response),
      actorPersona: 'anonymous',
      actorTenant: null,
      actorRole: null,
      credentialFingerprint: null,
      ...(h.role ? { roleTag: h.role } : {}),
      usedHandles: [] as string[],
    }
  })
  const core = {
    runId: 'run-anti-abuse-parity',
    targetOrigin: ORIGIN,
    kernel: createProveHostKernel(),
    evidence:
      opts.bound === false
        ? { kind: 'unbound', reason: 'no_recording_transport' }
        : { kind: 'recorded', factLog, recordedIds: new Set(exchanges.map(e => e.exchangeId)) },
    personaMap: new Map(),
    onCounter: undefined,
  } as unknown as ProveHostCore
  const bindings = newProveRoundBindings({})
  const state = { round: 1, exchanges, canaries: [], bindings, seq: 100 } as unknown as RoundState
  return { core, state }
}

const settle = (hops: readonly Hop[], opts: { bound?: boolean } = {}) => {
  const { core, state } = round(hops, opts)
  return settleRound(
    core,
    state,
    { oracle: 'anti_abuse_parity', mode: 'credential_burst', script: '' },
    new Set(),
  )
}

describe('anti_abuse_parity prove route -> host settlement -> untouched kernel', () => {
  test('registry route settles through the missing_authentication kind with one credential_burst mode', () => {
    const route = resolveOracleRoute('anti_abuse_parity')
    assert.ok(route)
    assert.equal(route.settlement, 'missing_authentication')
    const spec = ORACLE_SPEC_REGISTRY.find(s => s.canonicalName === 'anti_abuse_parity')
    assert.ok(spec && spec.kind === 'route')
    assert.deepEqual(
      spec.modes.map(m => [m.mode, m.requiredRoles]),
      [['credential_burst', ['invalidGuess', 'validControl']]],
    )
    assert.equal(resolveOracleRoute('missing_authentication')?.canonical, 'missing_authentication')
  })

  test('vulnerable: 15 uniform 401 guesses then a fresh-session valid login -> confirmed by the kernel', async () => {
    const r = await settle([...BURST, CONTROL])
    assert.equal(r.confirmed, true, JSON.stringify(r))
    assert.equal(r.receipt?.['oracle'], 'anti_abuse_parity')
    const ev = r.receipt?.['evidence'] as Record<string, unknown>
    assert.equal(ev['distinctInvalidCount'], 15)
    assert.equal(ev['validControlExchangeId'], 'aap-ex-16')
  })

  test('clean twin: the limiter answers 429 + Retry-After mid-burst -> rejected (0 FP)', async () => {
    const throttled = BURST.map((h, i) => (i < 5 ? h : guess(i, 429, { 'retry-after': '60' })))
    const r = await settle([...throttled, CONTROL])
    assert.equal(r.confirmed, false)
    assert.equal(r.reasonCode, 'anti_abuse_throttled_429', JSON.stringify(r))
  })

  test('clean twin: the account locks, so the valid control is refused -> rejected (0 FP)', async () => {
    const locked = {
      ...CONTROL,
      status: 423,
      responseHeaders: JSON_HDRS,
      response: '{"error":"locked"}',
    }
    const r = await settle([...BURST, locked])
    assert.equal(r.confirmed, false)
    assert.equal(r.reasonCode, 'anti_abuse_valid_control_failed', JSON.stringify(r))
  })

  test('the sandbox view never decides: a script-visible 401 over a wire 429 still rejects', async () => {
    const masked = BURST.map((h, i) => (i < 5 ? h : { ...guess(i, 429), scriptStatus: 401 }))
    const r = await settle([...masked, CONTROL])
    assert.equal(r.confirmed, false)
    assert.equal(r.reasonCode, 'anti_abuse_throttled_429', JSON.stringify(r))
  })

  test('an untagged valid login inside the burst window (counter reset) fails closed', async () => {
    const reset: Hop = { ...CONTROL, role: undefined }
    const r = await settle([...BURST.slice(0, 8), reset, ...BURST.slice(8), CONTROL])
    assert.equal(r.confirmed, false)
    assert.equal(r.reasonCode, 'foreign_exchange_in_burst_window', JSON.stringify(r))
  })

  test('missing control, a short burst, or an unbound fact log never confirm', async () => {
    assert.equal((await settle(BURST)).reasonCode, 'missing_valid_control')
    assert.equal((await settle([...BURST, CONTROL, CONTROL])).reasonCode, 'ambiguous_valid_control')
    const short = await settle([...BURST.slice(0, 6), CONTROL])
    assert.equal(short.reasonCode, 'anti_abuse_insufficient_invalid_burst', JSON.stringify(short))
    assert.equal(
      (await settle([...BURST, CONTROL], { bound: false })).reasonCode,
      'fact_log_unbound',
    )
  })
})
