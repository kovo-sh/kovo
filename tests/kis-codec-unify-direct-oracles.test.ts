/**
 * The kernel oracles a custody builder calls directly seal a replayable capsule (<5s, `$0`, no model, no target): what
 * `evaluateSnapshot` reads back of a persisted `protocol_state`, `auth_state_machine`, `browser_csrf` or `terminal`
 * capsule is the verdict the live kernel gave, twice over, and no credential of the round is in the persisted text.
 *   - builders: the real `auth_state_machine` and `terminal` builders hand their round to the capsule tap, never to the
 *     codec-less one, confirmed and rejected (`protocol_state` and `browser_csrf` rounds run over a live target in
 *     `coding-prove/kis-direct-seal.test.ts` and `cross-site-plumbing.test.ts`);
 *   - a live single-hop state-machine round is sealed under the claim it makes, beside the token its probe was issued;
 *   - codec: one recorded corpus input per oracle and reject code of `protocol_state` and `browser_csrf`;
 *   - a capsule redaction would change the verdict of is filed by id alone, and counted;
 *   - a capsule missing any recorded arm is refused.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  createKernel,
  evaluateBrowserCsrf,
  evaluateProtocolStateOracle,
} from '../src/server/kernel/index.ts'
import type { BrowserCsrfInput } from '../src/server/kernel/oracles/browser-csrf.ts'
import type { ProtocolStateOracleRequest } from '../src/server/kernel/oracles/protocol-state.ts'
import { newRoundChoreographyState } from '../src/server/verify/coding-prove/choreography/round-choreography-state.ts'
import { settle as settleAuthStateMachine } from '../src/server/verify/coding-prove/projector/builders/auth-state-machine.ts'
import { settle as settleTerminal } from '../src/server/verify/coding-prove/projector/builders/terminal.ts'
import { captureRecordedRound } from '../src/server/verify/coding-prove/projector/recorded-round-capture.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  newRoundOrderClock,
  recordHostOrder,
} from '../src/server/verify/coding-prove/prove-host-order.ts'
import { sealRoundEnvelope } from '../src/server/verify/coding-prove/prove-round-envelope.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { protocolStateOutcomeOf } from '../src/server/verify/inline/non-authz-dispatch.ts'
import {
  inlineKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisKernelResult,
  readKernelInputSnapshot,
  sanitizeKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { evaluateSnapshot } from '../src/server/verify/replay/kis-evaluate-snapshot.ts'
import {
  browserCsrfCallOf,
  browserCsrfResultOf,
  type KisRecordedCallCapsule,
  protocolStateCallOf,
  protocolStateResultOf,
  replayRecordedCall,
} from '../src/server/verify/replay/kis-recorded-call-capsules.ts'
import { brokerArmIdentityOf } from './helpers/broker-arm-identity.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import { boundKernelSnapshotTestPort, testProveHostCore } from './helpers/prove-host-test-ports.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'
import { startJsonFixture } from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:4183'
const SESSION = 'member-strong-session-token-3a91f0c2'
const kernel = createKernel()

/** The persisted text of a capsule, as the store holds it. */
const persisted = (s: KernelInputSnapshotV1): string =>
  JSON.stringify(inlineKernelInputSnapshot(sanitizeKernelInputSnapshot(s)))

/** Two independent reads of one persisted capsule replay to the verdict the live kernel gave. */
function assertReplays(live: KernelInputSnapshotV1): string {
  const json = persisted(live)
  const replays = [json, json].map(text => {
    const read = parseKernelInputSnapshot(text)
    assert.ok(read, 'the persisted capsule reads back')
    return evaluateSnapshot(read)
  })
  assert.deepEqual(replays[0], replays[1])
  assert.equal(replays[0]?.confirmed, live.verdict.confirmed)
  assert.equal(replays[0]?.reasonCode, live.verdict.reasonCode)
  return json
}

// ---- builders ----

interface Hop {
  readonly role: string
  readonly method: 'GET' | 'POST'
  readonly path: string
  readonly body?: object
  readonly status: number
  readonly response: object
}

/** One recorded round over a real, signing fact log; what its builder hands each capsule tap. */
function recordedRound(hops: readonly Hop[], params: Readonly<Record<string, string>> = {}) {
  const factLog = new HostFactLog({ runId: 'run-a', signingKey: 'k'.repeat(64) })
  const auth = { authorization: `Bearer ${SESSION}` }
  const json = { 'content-type': 'application/json' }
  const exchanges = hops.map((h, i) => {
    const [seq, exchangeId] = [i + 1, `ex-${i + 1}`]
    const requestBody = h.body === undefined ? '' : JSON.stringify(h.body)
    const requestHeaders = h.body === undefined ? auth : { ...auth, ...json }
    const responseBody = JSON.stringify(h.response)
    const wire = { exchangeId, seq, origin: ORIGIN, method: h.method, pathAndQuery: h.path }
    factLog.recordExchange({
      ...{ ...wire, status: h.status, requestHeaders, responseHeaders: json },
      ...{ rawRequestBody: requestBody || null, rawResponseBody: responseBody },
      ...{ actor: 'member', actorTenant: 't1', actorRole: 'member', cleanSession: true },
      ...{ timestampMs: seq * 1_000, startedAt: seq * 1_000, endedAt: seq * 1_000 + 10 },
    })
    return {
      ...{ ...wire, path: h.path, query: {}, status: h.status, roleTag: h.role },
      ...{ rawRequestUrl: `${ORIGIN}${h.path}`, rawRequestHeaders: requestHeaders },
      ...{ rawRequestBody: requestBody, requestHeaders, requestBody, requestJson: h.body ?? null },
      ...{ responseHeaders: json, responseBody, responseJson: h.response },
      ...{ actorPersona: 'member', actorTenant: 't1', actorRole: 'member' },
      ...{ credentialFingerprint: 'fp-member', usedHandles: [] as string[] },
    }
  })
  const captured: KernelInputSnapshotV1[] = []
  const codecless: string[] = []
  const counters: string[] = []
  const core: ProveHostCore = testProveHostCore({
    runId: 'run-a',
    targetOrigin: ORIGIN,
    kernelSnapshots: boundKernelSnapshotTestPort({
      onProjectorSettled: s => void captured.push(s),
      onDirectKernelEvaluated: ids => void codecless.push(...ids),
    }),
    onCounter: name => void counters.push(name),
    evidence: { kind: 'recorded', factLog, recordedIds: new Set(exchanges.map(e => e.exchangeId)) },
  })
  const bindings = newProveRoundBindings({})
  for (const [k, v] of Object.entries(params)) bindings.params.set(k, v)
  const state = {
    ...{ choreography: newRoundChoreographyState(), hostClock: newRoundOrderClock(), round: 1 },
    ...{ exchanges, canaries: [], bindings, seq: 100, phases: [], postReads: [] },
  } as unknown as RoundState
  exchanges.forEach((e, i) => recordHostOrder(state, e.exchangeId, i * 20, i * 20 + 10))
  return { core, state, captured, codecless, counters }
}

const upgrade = (body: object, status: number, response: object) =>
  ({ method: 'POST', path: '/account/upgrade', body, status, response }) as const
const vault = (role: string, open: boolean): Hop => ({
  ...{ role, method: 'GET', path: '/admin/vault', status: open ? 200 : 403 },
  response: open ? { vault: 'restricted-ledger', entries: ['r1', 'r2'] } : { error: 'forbidden' },
})
const elevation = (open: boolean): readonly Hop[] => [
  vault('baseline', false),
  { role: 'control', ...upgrade({ plan: 'starter' }, 403, { error: 'elevation_denied' }) },
  { role: 'probe', ...upgrade({ plan: 'starter', grantAdmin: true }, 200, { updated: true }) },
  vault('afterRead', open),
]
const order = (role: string, response: object): Hop => ({
  ...{ role, method: 'GET', path: '/orders/42', status: 200, response },
})
const checkout = (charged: number): readonly Hop[] => [
  order('baselineReadback', { id: 42, subtotal: 100, status: 'pending' }),
  {
    ...{ role: 'probe', method: 'POST', path: '/orders/42/checkout', status: 200 },
    ...{ body: { coupon: 'SAVE20' }, response: { id: 42, status: 'paid' } },
  },
  order('finalReadback', { amount_paid: charged, subtotal: 100, total: 100, status: 'paid' }),
]

const BUILDERS = [
  {
    family: 'auth_state_machine',
    params: { flawedParameter: 'grantAdmin' },
    hops: { confirmed: elevation(true), rejected: elevation(false) },
    settle: (r: ReturnType<typeof recordedRound>) =>
      settleAuthStateMachine({
        ...{ core: r.core, state: r.state, envelope: sealRoundEnvelope(r.core, r.state) },
        prepared: { kind: 'transcript' },
        input: { oracle: 'auth_state_machine', mode: 'state_transition', script: '' },
      }),
  },
  {
    family: 'terminal',
    params: {},
    hops: { confirmed: checkout(50), rejected: checkout(100) },
    settle: (r: ReturnType<typeof recordedRound>) =>
      settleTerminal({
        ...{ core: r.core, state: r.state, envelope: sealRoundEnvelope(r.core, r.state) },
        prepared: { kind: 'terminal_receipt' },
        input: { oracle: 'economic_conservation', script: '' },
      }),
  },
] as const

describe('a custody builder seals the kernel call it made', () => {
  for (const { family, params, hops, settle } of BUILDERS)
    for (const outcome of ['confirmed', 'rejected'] as const)
      it(`${family}: a ${outcome} round replays from its capsule`, () => {
        const round = recordedRound(hops[outcome], params)
        const out = settle(round)
        assert.equal(out?.confirmed, outcome === 'confirmed', JSON.stringify(out))
        assert.deepEqual(round.codecless, [])
        assert.equal(round.captured.length, 1)
        assert.ok(round.counters.includes(`kis.projector.${family}_captured`))
        const [live] = round.captured
        assert.equal(live!.outcome, outcome)
        // The round's own wire rides beside the kernel input: its review reads it there.
        assert.equal(live!.facts.length, hops[outcome].length)
        assert.ok(live!.facts.some(f => f.exchangeId === live!.claims.probe))
        const json = assertReplays(live!)
        assert.equal(json.includes(SESSION), false, 'no plaintext credential is persisted')
      })
})

describe('a directly judged round keeps what its review reads', () => {
  it('a single-hop state-machine round claims auth_bypass and keeps the token its probe was issued', async t => {
    const token = 'issued-7c41e09ab35d2f68c0'
    const target = await startJsonFixture(t, [], ({ url, headers }) => {
      if (url.pathname === '/exchange')
        return headers['x-forwarded-user'] === 'qa-reviewer' ? [200, { token }] : [401, {}]
      return headers.authorization === `Bearer ${token}` ? [200, { entries: 3 }] : [401, {}]
    })
    const host = await createSeamScanSharedHost()
    const rt = await createSeamScanRuntimeOnHost({ kind: 'shared', host }, { target, personas: {} })
    t.after(() => rt.dispose().finally(() => host.dispose()))
    const script = `
      const { anon } = kovo.users
      const jar = kovo.jar({ bearer: '/token' })
      await kovo.control(() => anon.fetch('/exchange', { method: 'POST' }))
      await kovo.probe(() => jar.fetch('/exchange',
        { method: 'POST', headers: { 'x-forwarded-user': 'qa-reviewer' } }))
      await jar.fetch('/entries')`
    const out = await rt.kernel.runProofScript({ oracle: 'auth_state_machine', script })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    const reader = host.storage.createKisExchangeReader(rt.cell.run.id)
    const sealed = host.storage.listKernelInputSnapshots(rt.cell.run.id).flatMap(row => {
      const read = readKernelInputSnapshot(row.snapshotJson, reader.read)
      assert.ok(read.ok, 'the stored capsule reads back')
      return read.snapshot.scenario?.family === 'terminal' ? [read.snapshot] : []
    })
    reader.dispose()
    assert.ok(sealed.length > 0, 'the round left a replayable capsule')
    for (const s of sealed) {
      assert.equal(s.oracle, 'auth_bypass')
      assert.equal(evaluateSnapshot(s)?.confirmed, false)
      const mints = (s.runGrantCustody?.mintedBearers ?? []).map(b => b.provenance.mintExchangeId)
      assert.deepEqual(mints, [s.claims.probe])
      assert.equal(JSON.stringify(s).includes(token), false, 'the token itself is never persisted')
    }
  })
})

// ---- corpus ----

interface Pin {
  readonly id: string
  readonly call: KisRecordedCallCapsule
  readonly live: KisKernelResult
}
type Rec = Readonly<Record<string, unknown>>
const isRec = (v: unknown): v is Rec => v !== null && typeof v === 'object' && !Array.isArray(v)

/** A pin's arm as the host records one today: its broker identity stamped, a form body on the raw body plane. */
function asRecorded(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(asRecorded)
  if (!isRec(v)) return v
  const out = Object.fromEntries(Object.entries(v).map(([k, x]) => [k, asRecorded(x)]))
  if (typeof v.exchangeId !== 'string' || !Object.hasOwn(v, 'pathAndQuery')) return out
  const identity = v.armIdentity
  const isStamped = isRec(identity) && identity.kind !== 'legacy_pre_w1'
  const principal = typeof v.principalId === 'string' ? v.principalId : null
  return {
    ...out,
    ...(isStamped || identity === null ? {} : { armIdentity: brokerArmIdentityOf(principal) }),
    ...(typeof v.requestJson === 'string' && v.requestBody === undefined
      ? { requestJson: undefined, requestBody: v.requestJson }
      : {}),
  }
}

const PROTOCOL_STATE: ReadonlySet<string> = new Set([
  ...['jwt_oauth_bypass', 'csrf_bypass', 'serial_twin_race', 'mixed_op_race', 'step_up_bypass'],
  ...['authority_twin_mass_assign', 'forced_session_invalidation', 'credential_redemption'],
  'prerequisite_omission',
])
/** A corpus input, judged only once it is picked; `key`: its family, oracle and the code the corpus expects of it. */
interface Case {
  readonly id: string
  readonly key: string
  readonly judge: () => Pin
}
function caseOf(v: Rec): Case | null {
  const { oracle, input, expected } = v
  if (!isRec(input)) return null
  const id = String(v.id)
  const key = `${String(oracle)} ${JSON.stringify(expected)}`
  if (oracle === 'browser_csrf') {
    const csrf = input as unknown as BrowserCsrfInput
    const judge = () => ({
      ...{ id, call: browserCsrfCallOf(csrf) },
      live: browserCsrfResultOf(evaluateBrowserCsrf(csrf)),
    })
    return { id, key, judge }
  }
  if (!PROTOCOL_STATE.has(String(oracle))) return null
  const judge = () => {
    const request = { oracle, input: asRecorded(input) } as ProtocolStateOracleRequest
    const live = protocolStateResultOf(protocolStateOutcomeOf(evaluateProtocolStateOracle(request)))
    return { id, call: protocolStateCallOf(request), live }
  }
  return { id, key, judge }
}
const CORPUS = new URL('./parity/corpus/', import.meta.url)
const cases: Case[] = []
const collect = (v: unknown): void => {
  if (v === null || typeof v !== 'object') return
  const found = isRec(v) ? caseOf(v) : null
  if (found !== null) cases.push(found)
  for (const x of Object.values(v)) collect(x)
}
const NAMED = [...PROTOCOL_STATE, 'browser_csrf'].map(oracle => `"${oracle}"`)
for (const f of readdirSync(CORPUS).sort()) {
  if (!f.endsWith('.json')) continue
  const text = readFileSync(new URL(f, CORPUS), 'utf8')
  if (NAMED.some(name => text.includes(name))) collect(JSON.parse(text))
}

/** What `captureRecordedRound` makes of `pin`, filed under a round of its own. */
function captureOf(pin: Pin) {
  const round = recordedRound(elevation(false))
  const capture = captureRecordedRound(round.core, round.state, {
    ...{ oracle: pin.call.family, input: { oracle: pin.call.family, script: '' } },
    ...{ probeId: 'ex-3', stands: true },
    ...{ call: () => pin.call, result: pin.live },
  })
  const sealed: KernelInputSnapshotV1[] = []
  if (capture.kind === 'codec')
    capture.seal({
      onTenancyCanaryEvaluated: () => undefined,
      onProjectorSettled: s => void sealed.push(s),
      onCausalProofEvaluated: () => undefined,
      onScenarioOracleEvaluated: () => undefined,
    })
  return { capture, sealed, counters: round.counters }
}

describe('a recorded call of protocol_state and browser_csrf', () => {
  /** One input per oracle and expected code: what the codec must carry to tell them apart. */
  const distinct = [...new Map(cases.map(c => [c.key, c])).values()].map(c => c.judge())

  it('the corpus holds a confirming and a rejecting input of both families', () => {
    for (const family of ['protocol_state', 'browser_csrf'])
      for (const confirmed of [true, false])
        assert.ok(
          distinct.some(p => p.call.family === family && p.live.confirmed === confirmed),
          `${family} ${confirmed}`,
        )
  })

  it('carries every input losslessly: the same verdict, code and reason before redaction', () => {
    for (const p of distinct) assert.deepEqual(replayRecordedCall(kernel, p.call), p.live, p.id)
  })

  it('a sealed capsule replays to its live verdict; one redaction would change is never sealed', () => {
    const confirmed = new Set<string>()
    for (const p of distinct) {
      const { capture, sealed, counters } = captureOf(p)
      const isCounted = counters.includes(
        `kis.recorded_call.${p.call.family}_redaction_changed_verdict`,
      )
      assert.equal(isCounted, capture.kind === 'direct', p.id)
      for (const s of sealed) {
        const read = parseKernelInputSnapshot(persisted(s))
        assert.ok(read, p.id)
        assert.equal(evaluateSnapshot(read)?.confirmed, p.live.confirmed, p.id)
        if (p.live.confirmed) confirmed.add(p.call.family)
      }
    }
    assert.deepEqual([...confirmed].sort(), ['browser_csrf', 'protocol_state'])
  })

  const pin = (id: string): Pin => {
    const found = cases.find(c => c.id === id)
    assert.ok(found, id)
    return found.judge()
  }

  it('TP twin: a race token is persisted as its seal alone, and still binds the race to its own state', () => {
    const { sealed } = captureOf(pin('c56-m8-set-once-both-canaries-persisted-twin'))
    assert.equal(sealed.length, 1)
    assert.equal(sealed[0]!.verdict.confirmed, true)
    assert.equal(assertReplays(sealed[0]!).includes('fresh-par-state-token'), false)
  })

  it('FP guard: a refused race that redaction alone would confirm is filed by id', () => {
    const p = pin('r305-c60-8e96-setup-wire-lists-peer-token-fp')
    assert.equal(p.live.confirmed, false)
    const { capture, counters } = captureOf(p)
    assert.deepEqual(capture, { kind: 'direct', probeIds: ['ex-3'] })
    assert.ok(counters.includes('kis.recorded_call.protocol_state_redaction_changed_verdict'))
  })

  it('a capsule missing a recorded arm is refused, never replayed without it', () => {
    for (const p of distinct.filter(d => d.live.confirmed)) {
      const [s] = captureOf(p).sealed
      if (s === undefined) continue
      const whole = JSON.parse(persisted(s)) as { scenario: { input: { arms: unknown[] } } }
      whole.scenario.input.arms.length = 1
      assert.equal(parseKernelInputSnapshot(JSON.stringify(whole)), null, p.id)
    }
  })
})
