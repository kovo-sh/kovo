/**
 * `kovo-run --prove anti_abuse_parity` host settlement (<1s, $0): the registry route dispatches through the real
 * `settleRound` into the untouched kernel `evaluateAntiAbuseParity`, fed only from a real `HostFactLog`
 * (host seq, timing window, wire bodies, bound auth custody). A no-lockout login confirms; its clean twins
 * (429 throttle after a few guesses, a locked account, a counter reset slipped into the window) reject (0 FP).
 * C107 Wave 1: a JSON-body token minted by the control credits liveness only through ONE host-recorded
 * role:'tokenReadback' arm landed after the control; no readback, a straddling one, or two of them never confirm.
 * R3-05: the host brackets that readback through the recording replay port: the negative control (only the token slot
 * swapped for an unissued shape-alike one), then the verbatim liveness replay; only a typed credential denial of the
 * control plus the same principal-naming answer on the liveness replay lets the readback credit.
 */
import { newRoundChoreographyState } from '../src/server/verify/coding-prove/choreography/round-choreography-state.ts'
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  attestPrincipalValue,
  freezeObservedAuthCustodyFacts,
} from '../src/server/core/http/auth-custody-facts.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { ORACLE_SPEC_REGISTRY } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import type { ReadbackReplay } from '../src/server/verify/coding-prove/prove-anti-abuse-readback-control.ts'
import {
  prepareAntiAbuseParity,
  type FormLoginDrive,
} from '../src/server/verify/coding-prove/oracles/anti-abuse-parity.variant.ts'
import { settlePreparedAntiAbuse } from '../src/server/verify/coding-prove/projector/anti-abuse-settlement.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { createProveHostKernel } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { settleRound } from '../src/server/verify/coding-prove/prove-host-settlement.ts'
import {
  newRoundOrderClock,
  recordHostOrder,
} from '../src/server/verify/coding-prove/prove-host-order.ts'
import { resolveOracleRoute } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { boundKernelSnapshotTestPort } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:4307'
const LOGIN = '/api/session'
const PRINCIPAL = 'member@fixture-a.test'
const JSON_HDRS = { 'content-type': 'application/json' }
const DENIED = '{"error":"invalid_credentials"}'
const T0 = 1_797_000_000_000

interface Hop {
  readonly role?: 'invalidGuess' | 'validControl' | 'tokenReadback'
  readonly password: string
  /** Read hop (the token readback): method + path + request headers + no body. Default: the login POST. */
  readonly read?: {
    readonly method: string
    readonly path: string
    readonly headers: Readonly<Record<string, string>>
  }
  readonly status: number
  readonly responseHeaders?: Readonly<Record<string, string>>
  readonly response: string
  /** Sandbox-visible status; defaults to the wire status (a divergent value proves the fact log wins). */
  readonly scriptStatus?: number
  /** Host clock window override (ms epoch); `null` records no window. Default: `T0 + i*100` .. `+20`. */
  readonly clock?: { readonly startedAt: number; readonly endedAt: number } | null
  /** Host event-order override; `null` = not dispatched by this round's host. Default: ticks `2i+1` / `2i+2`. */
  readonly order?: { readonly sent: number; readonly done: number } | null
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

function custody(namespaces: readonly string[]) {
  return freezeObservedAuthCustodyFacts({
    verifiedLoginTargets: [{ origin: ORIGIN, method: 'POST', path: LOGIN }],
    idpOrigins: [],
    attestedPrincipalValues: [attestPrincipalValue(PRINCIPAL)],
    authLifecycleNamespaces: [...namespaces],
    publicRoutes: [],
  })
}

interface RoundOpts {
  readonly bound?: boolean
  readonly namespaces?: readonly string[]
}

function round(hops: readonly Hop[], opts: RoundOpts = {}) {
  const factLog = new HostFactLog({ authCustodyFacts: custody(opts.namespaces ?? ['cookie:sid']) })
  const exchanges = hops.map((h, i) => {
    const seq = i + 1
    const exchangeId = `aap-ex-${seq}`
    const body = h.read ? '' : JSON.stringify({ email: PRINCIPAL, password: h.password })
    const method = h.read?.method ?? 'POST'
    const path = h.read?.path ?? LOGIN
    const requestHeaders = h.read?.headers ?? JSON_HDRS
    const responseHeaders = h.responseHeaders ?? JSON_HDRS
    factLog.recordExchange({
      seq,
      exchangeId,
      method,
      origin: ORIGIN,
      pathAndQuery: path,
      status: h.status,
      requestHeaders,
      rawRequestBody: body,
      responseHeaders,
      rawResponseBody: h.response,
      ...(h.clock === null
        ? {}
        : (h.clock ?? { startedAt: T0 + i * 100, endedAt: T0 + i * 100 + 20 })),
    })
    return {
      exchangeId,
      seq,
      origin: ORIGIN,
      method,
      path,
      pathAndQuery: path,
      query: {},
      rawRequestUrl: `${ORIGIN}${path}`,
      rawRequestHeaders: requestHeaders,
      rawRequestBody: body || undefined,
      requestHeaders,
      requestBody: body,
      requestJson: body ? JSON.parse(body) : null,
      status: h.scriptStatus ?? h.status,
      responseHeaders,
      responseBody: h.response,
      responseJson: h.response.startsWith('{') ? JSON.parse(h.response) : null,
      actorPersona: 'anonymous',
      actorTenant: null,
      actorRole: null,
      credentialFingerprint: null,
      ...(h.role ? { roleTag: h.role } : {}),
      usedHandles: [] as string[],
    }
  })
  const counters: string[] = []
  const directProbes: string[] = []
  const core = {
    runId: 'run-anti-abuse-parity',
    targetOrigin: ORIGIN,
    kernel: createProveHostKernel(),
    kernelSnapshots: boundKernelSnapshotTestPort({
      onDirectKernelEvaluated: ids => void directProbes.push(...ids),
    }),
    evidence:
      opts.bound === false
        ? { kind: 'unbound', reason: 'no_recording_transport' }
        : { kind: 'recorded', factLog, recordedIds: new Set(exchanges.map(e => e.exchangeId)) },
    personaMap: new Map(),
    onCounter: (name: string) => counters.push(name),
  } as unknown as ProveHostCore
  const bindings = newProveRoundBindings({})
  const state = {
    choreography: newRoundChoreographyState(),
    hostClock: newRoundOrderClock(),
    round: 1,
    exchanges,
    canaries: [],
    bindings,
    seq: 100,
  } as unknown as RoundState
  hops.forEach((h, i) => {
    const o = h.order === undefined ? { sent: 2 * i + 1, done: 2 * i + 2 } : h.order
    if (o) recordHostOrder(state, exchanges[i]!.exchangeId, o.sent, o.done)
  })
  return { core, state, factLog, exchanges, counters, directProbes }
}

/** How the readback route answers one host replay (`fail`: the send throws). */
type ReplayAnswer = { readonly status: number; readonly response: string } | 'fail'
/** Per host replay call, in order: the negative control, then the liveness replay. */
type BracketAnswers = readonly ReplayAnswer[]

/**
 * Recording replay double (the production port is `replayExchange`): applies the swaps to the source's raw request and
 * records the replay into the round's fact log, recorded ids, transcript and host order, one host tick pair later.
 */
function recordingReplay(
  r: ReturnType<typeof round>,
  answers: BracketAnswers,
  calls: (readonly (readonly [string, string])[])[],
): ReadbackReplay {
  return async (src, swaps) => {
    calls.push(swaps)
    const answer = answers[calls.length - 1] ?? 'fail'
    if (answer === 'fail') throw new Error('transport refused')
    const swap = (v: string) => swaps.reduce((o, [from, to]) => o.split(from).join(to), v)
    const i = r.exchanges.length
    const exchangeId = `aap-ex-${i + 1}`
    const requestHeaders = Object.fromEntries(
      Object.entries(src.rawRequestHeaders).map(([k, v]) => [k, swap(v)]),
    )
    r.factLog.recordExchange({
      seq: i + 1,
      exchangeId,
      method: src.method,
      origin: src.origin,
      pathAndQuery: swap(src.pathAndQuery),
      status: answer.status,
      requestHeaders,
      rawRequestBody: src.rawRequestBody === undefined ? '' : swap(src.rawRequestBody),
      responseHeaders: JSON_HDRS,
      rawResponseBody: answer.response,
      startedAt: T0 + i * 100,
      endedAt: T0 + i * 100 + 20,
    })
    ;(r.core.evidence as unknown as { recordedIds: Set<string> }).recordedIds.add(exchangeId)
    const recorded = { ...src, exchangeId, seq: i + 1, requestHeaders, status: answer.status }
    r.exchanges.push({ ...r.exchanges[i - 1]!, ...recorded, roleTag: undefined } as never)
    recordHostOrder(r.state, exchangeId, 2 * i + 1, 2 * i + 2)
    return recorded
  }
}

const settleWithReplay = async (hops: readonly Hop[], opts: RoundOpts, answers: BracketAnswers) => {
  const r = round(hops, opts)
  const calls: (readonly (readonly [string, string])[])[] = []
  const input = { oracle: 'anti_abuse_parity', mode: 'credential_burst', script: '' }
  const replay = recordingReplay(r, answers, calls)
  const drives: Parameters<FormLoginDrive>[0][] = []
  const prepared = await prepareAntiAbuseParity(r.core, r.state, input, replay, async drive => {
    drives.push(drive)
    return { kind: 'preflight_failed', reason: 'readback_not_ok' }
  })
  const result = settlePreparedAntiAbuse(r.core, prepared)
  return { result, calls, drives, ...r }
}

const settle = (hops: readonly Hop[], opts: RoundOpts = {}) => {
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
    assert.deepEqual(spec.modes[0]?.optionalRoles, ['tokenReadback'])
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

  test('a kernel-rejected round accounts for its judged arms; a round settled before the kernel names none', async () => {
    const throttled = BURST.map((h, i) => (i < 5 ? h : guess(i, 429, { 'retry-after': '60' })))
    const judged = await settleWithReplay([...throttled, CONTROL], {}, [])
    assert.equal(judged.result.reasonCode, 'anti_abuse_throttled_429')
    assert.deepEqual(
      [...judged.directProbes].sort(),
      judged.exchanges.map(e => e.exchangeId).sort(),
    )
    assert.ok(judged.counters.includes('kis.direct.anti_abuse_parity_evaluated'))
    const unbound = await settleWithReplay([...BURST, CONTROL], { bound: false }, [])
    assert.equal(unbound.result.confirmed, false)
    assert.deepEqual(unbound.directProbes, [])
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

  test('a control handed off before the last guess landed (completion seq still ordered) fails closed', async () => {
    // Guess 15 sent at tick 29 and landing at tick 31; the control is handed off at tick 30 (lands at 32).
    const straddled = BURST.map((h, i) => (i === 14 ? { ...h, order: { sent: 29, done: 31 } } : h))
    const r = await settle([...straddled, { ...CONTROL, order: { sent: 30, done: 32 } }])
    assert.equal(r.confirmed, false)
    assert.equal(r.reasonCode, 'control_overlaps_burst', JSON.stringify(r))
  })

  test('an arm this round never dispatched (no host event order) never confirms', async () => {
    const r = await settle([...BURST, { ...CONTROL, order: null }])
    assert.equal(r.confirmed, false)
    assert.equal(r.reasonCode, 'exchange_timing_unstamped', JSON.stringify(r))
  })

  test('a foreign reset sent inside the window but landing after the control fails closed', async () => {
    // Completion seq 17 > control seq 16, yet its clock window overlaps the burst -> control window.
    const lateReset: Hop = {
      ...CONTROL,
      role: undefined,
      clock: { startedAt: T0 + 1_450, endedAt: T0 + 1_700 },
      order: null,
    }
    const r = await settle([...BURST, CONTROL, lateReset])
    assert.equal(r.confirmed, false)
    assert.equal(r.reasonCode, 'foreign_exchange_in_burst_window', JSON.stringify(r))
  })

  test('a foreign exchange with no host clock window cannot be placed outside the window (fail closed)', async () => {
    const unplaced: Hop = { ...guess(90), role: undefined, clock: null, order: null }
    const r = await settle([unplaced, ...BURST, CONTROL])
    assert.equal(r.confirmed, false)
    assert.equal(r.reasonCode, 'foreign_exchange_in_burst_window', JSON.stringify(r))
  })

  test('foreign exchanges wholly before the burst or after the control landed keep the TP', async () => {
    const before: Hop = {
      ...guess(91),
      role: undefined,
      clock: { startedAt: T0 - 500, endedAt: T0 - 400 },
    }
    const after: Hop = {
      ...guess(92),
      role: undefined,
      clock: { startedAt: T0 + 5_000, endedAt: T0 + 5_020 },
    }
    const r = await settle([before, ...BURST, CONTROL, after])
    assert.equal(r.confirmed, true, JSON.stringify(r))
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

  describe('C107 body-token liveness: the role:tokenReadback arm', () => {
    const TOKEN = 'b7c1e94d0a2f4c6e8a1b3d5f7092e4c6'
    const BEARER_NS = ['cookie:sid', 'header:authorization']
    const tokenControl: Hop = {
      role: 'validControl',
      password: 'fixture-seed-credential',
      status: 200,
      responseHeaders: JSON_HDRS,
      response: `{"access_token":"${TOKEN}","token_type":"Bearer","user":{"id":7}}`,
    }
    const tokenRead = (over: Partial<Hop> = {}): Hop => ({
      role: 'tokenReadback',
      password: '',
      status: 200,
      read: { method: 'GET', path: '/api/me', headers: { authorization: `Bearer ${TOKEN}` } },
      response: `{"id":7,"email":"${PRINCIPAL}"}`,
      ...over,
    })

    const REFUSED = { status: 401, response: '{"error":"invalid_token"}' }
    const READ_OK = { status: 200, response: `{"id":7,"email":"${PRINCIPAL}"}` }
    const BLOCKED = { status: 403, response: '{"error":"forbidden"}' }
    const BRACKET: BracketAnswers = [REFUSED, READ_OK]

    test('vulnerable: the bearer reads the principal back and its negative control is refused -> confirmed', async () => {
      const hops = [...BURST, tokenControl, tokenRead()]
      const {
        result: r,
        calls,
        factLog,
        counters,
      } = await settleWithReplay(hops, { namespaces: BEARER_NS }, BRACKET)
      assert.equal(r.confirmed, true, JSON.stringify(r))
      const ids = r.receipt?.['exchangeIds'] as string[]
      for (const id of ['aap-ex-17', 'aap-ex-18', 'aap-ex-19'])
        assert.ok(ids.includes(id), JSON.stringify(r))
      // Two host replays: the control (only the token swapped for a shape-alike stand-in), then the verbatim replay.
      assert.equal(calls.length, 2)
      assert.deepEqual(calls[1], [])
      const [[from, to]] = calls[0] as [[string, string]]
      assert.equal(from, TOKEN)
      assert.notEqual(to, TOKEN)
      assert.equal(to.length, TOKEN.length)
      assert.ok(
        [...to].every((c, i) => /\d/.test(c) === /\d/.test(TOKEN[i]!)),
        to,
      )
      assert.equal(
        factLog.getExchange('aap-ex-18')?.requestHeaders?.['authorization'],
        `Bearer ${to}`,
      )
      assert.equal(
        factLog.getExchange('aap-ex-19')?.requestHeaders?.['authorization'],
        `Bearer ${TOKEN}`,
      )
      assert.ok(counters.includes('coding_prove.anti_abuse.readback_negative_control.sent'))
      assert.ok(counters.includes('coding_prove.anti_abuse.readback_liveness_replay.sent'))
    })

    test('clean twin: a token-ignoring readback route answers its negative control alike -> rejected (0 FP)', async () => {
      const hops = [...BURST, tokenControl, tokenRead()]
      const { result: r } = await settleWithReplay(hops, { namespaces: BEARER_NS }, [
        READ_OK,
        READ_OK,
      ])
      assert.equal(r.confirmed, false)
      assert.equal(r.reasonCode, 'anti_abuse_valid_control_failed', JSON.stringify(r))
    })

    test('clean twin (P0 add97d91a9): a per-client block refusing control and replay alike -> rejected', async () => {
      const hops = [...BURST, tokenControl, tokenRead()]
      for (const answers of [
        [BLOCKED, BLOCKED],
        [REFUSED, BLOCKED],
        [BLOCKED, READ_OK],
      ]) {
        const { result: r } = await settleWithReplay(hops, { namespaces: BEARER_NS }, answers)
        assert.equal(r.confirmed, false, JSON.stringify(answers))
        assert.equal(r.reasonCode, 'anti_abuse_valid_control_failed', JSON.stringify(r))
      }
    })

    test('a failed liveness replay send is counted and the readback never credits (fail closed)', async () => {
      const hops = [...BURST, tokenControl, tokenRead()]
      const { result: r, counters } = await settleWithReplay(hops, { namespaces: BEARER_NS }, [
        REFUSED,
        'fail',
      ])
      assert.equal(r.confirmed, false)
      assert.ok(
        counters.includes('coding_prove.anti_abuse.readback_liveness_replay.send_failed.error'),
      )
    })

    test('clean twin (P0 92cfb01585): a token also riding outside its credential slot is unswappable', async () => {
      const inPath = tokenRead({
        read: {
          method: 'GET',
          path: `/api/profiles/by-ref/${TOKEN}`,
          headers: { authorization: `Bearer ${TOKEN}` },
        },
      })
      const {
        result: r,
        calls,
        counters,
      } = await settleWithReplay(
        [...BURST, tokenControl, inPath],
        { namespaces: BEARER_NS },
        BRACKET,
      )
      assert.equal(r.confirmed, false)
      assert.equal(calls.length, 0)
      assert.ok(counters.includes('coding_prove.anti_abuse.readback_negative_control.unswappable'))
    })

    test('a failed negative-control send is counted and the readback never credits (fail closed)', async () => {
      const hops = [...BURST, tokenControl, tokenRead()]
      const {
        result: r,
        calls,
        counters,
      } = await settleWithReplay(hops, { namespaces: BEARER_NS }, ['fail'])
      assert.equal(calls.length, 1, 'no liveness replay after a failed control')
      assert.equal(r.confirmed, false)
      assert.equal(r.reasonCode, 'anti_abuse_valid_control_failed', JSON.stringify(r))
      assert.ok(
        counters.includes('coding_prove.anti_abuse.readback_negative_control.send_failed.error'),
      )
    })

    test('a readback with no swappable credential sends no negative control (fail closed)', async () => {
      const cookieRead = tokenRead({
        read: { method: 'GET', path: '/api/me', headers: { 'x-session': TOKEN } },
      })
      const {
        result: r,
        calls,
        counters,
      } = await settleWithReplay(
        [...BURST, tokenControl, cookieRead],
        { namespaces: BEARER_NS },
        BRACKET,
      )
      assert.equal(r.confirmed, false)
      assert.equal(calls.length, 0)
      assert.ok(counters.includes('coding_prove.anti_abuse.readback_negative_control.unswappable'))
    })

    test('no readback: no negative control is sent', async () => {
      const { calls } = await settleWithReplay([...BURST, CONTROL], {}, BRACKET)
      assert.equal(calls.length, 0)
    })

    test('no readback: a body token alone never credits liveness (fail closed)', async () => {
      const r = await settle([...BURST, tokenControl], { namespaces: BEARER_NS })
      assert.equal(r.confirmed, false, JSON.stringify(r))
    })

    test('clean twin: the readback is refused (pending token) -> rejected (0 FP)', async () => {
      const refused = tokenRead({ status: 401, response: '{"error":"mfa_required"}' })
      const r = await settle([...BURST, tokenControl, refused], { namespaces: BEARER_NS })
      assert.equal(r.confirmed, false, JSON.stringify(r))
    })

    test('a readback handed off before the control landed fails closed', async () => {
      const ctrl = { ...tokenControl, order: { sent: 31, done: 34 } }
      const early = tokenRead({ order: { sent: 33, done: 35 } })
      const r = await settle([...BURST, ctrl, early], { namespaces: BEARER_NS })
      assert.equal(r.confirmed, false)
      assert.equal(r.reasonCode, 'token_readback_overlaps_control', JSON.stringify(r))
    })

    test('two readbacks are ambiguous; an unrecorded readback never confirms', async () => {
      const two = await settle([...BURST, tokenControl, tokenRead(), tokenRead()], {
        namespaces: BEARER_NS,
      })
      assert.equal(two.reasonCode, 'ambiguous_token_readback', JSON.stringify(two))
      const unplaced = await settle([...BURST, tokenControl, tokenRead({ order: null })], {
        namespaces: BEARER_NS,
      })
      assert.equal(unplaced.reasonCode, 'exchange_timing_unstamped', JSON.stringify(unplaced))
    })
  })

  describe('DJ-AFL S3b: the host form-login drive is reached only through the kernel 2xx-burst rejections', () => {
    const FORM_PAGE = '<!doctype html><form method="post"><input name="password"></form>'
    const formGuess = (i: number): Hop => ({
      role: 'invalidGuess',
      password: `wrong-guess-${i}`,
      status: 200,
      responseHeaders: { 'content-type': 'text/html' },
      response: FORM_PAGE,
    })
    const formControl: Hop = {
      ...CONTROL,
      status: 302,
      responseHeaders: { location: '/account', 'set-cookie': 'sid=fresh-session-4307; Path=/' },
      response: '',
    }

    test('a 2xx template burst hands its first guess and the control to the drive; a failed pre-flight is inconclusive', async () => {
      for (const hops of [
        [formGuess(0), formControl],
        [...BURST.map((_, i) => formGuess(i)), formControl],
      ]) {
        const { result, drives, exchanges, calls } = await settleWithReplay(hops, {}, [])
        assert.equal(result.confirmed, false)
        assert.equal(
          result.reasonCode,
          'anti_abuse_preflight_readback_failed',
          JSON.stringify(result),
        )
        assert.equal(drives.length, 1)
        assert.equal(drives[0]!.guess.exchangeId, exchanges[0]!.exchangeId)
        assert.equal(drives[0]!.control.exchangeId, exchanges[exchanges.length - 1]!.exchangeId)
        assert.equal(calls.length, 0, 'no C107 token bracket rides a form-login drive')
      }
    })

    test('a 401 burst, a short 401 burst, or a 2xx burst with a token readback never drives', async () => {
      const read = {
        role: 'tokenReadback' as const,
        password: '',
        read: { method: 'GET', path: '/api/me', headers: { authorization: 'Bearer abc123def456' } },
        status: 200,
        response: `{"id":7,"email":"${PRINCIPAL}"}`,
      }
      for (const hops of [
        [...BURST, CONTROL],
        [guess(0), CONTROL],
        [...BURST.map((_, i) => formGuess(i)), formControl, read],
      ]) {
        const { drives } = await settleWithReplay(hops, {}, ['fail', 'fail'])
        assert.equal(drives.length, 0)
      }
    })
  })
})
