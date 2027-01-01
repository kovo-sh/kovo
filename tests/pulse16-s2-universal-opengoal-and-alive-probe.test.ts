/**
 * PULSE16 S2 Rung-1 (<5s, $0, real 127.0.0.1 loopback apps, no LLM) pins: a universal round's 0-confirmation shared
 * pass discharges ONE candidate's deferred live `OpenGoal` broker (the REAL `settlementBrokersOf` brokers, bound before
 * the candidate's first settlement) and re-runs the whole REAL `settleUniversalSet` (ambiguity check included):
 * `NeedFreshRebracket` confirms its vulnerable twin, rejects its clean twin (0 FP), and a re-run confirming two kernels
 * keeps every distinct confirmation; a confirmed or contradicting first pass never sends a broker hop.
 * The candidates' verdicts are SYNTHETIC kernel stand-ins reading the recorded loopback transcript (labelled below);
 * the brokers, tactic tables, tactic loop, deferral and set settlement are the production modules.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, test, type TestContext } from 'node:test'
import type { AutoArmerPlan } from '../src/server/verify/coding-prove/choreography/arm-plan.ts'
import {
  runOpenGoalTactics,
  settlementTacticTableOf,
  type SettledCandidate,
  universalPassOf,
} from '../src/server/verify/coding-prove/choreography/spine.ts'
import {
  settlementBrokersOf,
  type SettlementBrokerPorts,
} from '../src/server/verify/coding-prove/choreography/dischargers.ts'
import { settleUniversalSet } from '../src/server/verify/coding-prove/choreography/universal-set.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  newRoundExecLedgers,
  type RoundExecutionResult,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import type { SealedRoundFacts } from '../src/server/verify/coding-prove/prove-sealed-round-facts.ts'
import { foreignPeerReplayPort } from '../src/server/verify/coding-prove/support/prove-armer-helpers.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { testProveHostCore } from './helpers/prove-host-test-ports.ts'

const DENIED = { error: 'forbidden' }
const JSON_HDR = { 'content-type': 'application/json' }

type Route = (who: string, method: string, path: string, body: string) => [number, unknown]

async function startApp(t: TestContext, route: Route): Promise<string> {
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const who = String(req.headers['x-persona'] ?? 'anonymous')
      const [status, body] = route(who, req.method ?? 'GET', req.url ?? '/', raw)
      res.writeHead(status, JSON_HDR)
      res.end(JSON.stringify(body))
    })
  })
  return listener.origin
}

/** The loopback round: every wire hop gets a host order stamp (`seqOf`) and lands in `exchanges`. */
function wireRound(origin: string, tenantOf: (who: string) => string | null) {
  const exchanges: RecordedProveExchange[] = []
  const seqOf = new Map<string, number>()
  const wire: string[] = []
  let clock = 0
  const send = async (
    who: string,
    method: string,
    path: string,
    json?: unknown,
    roleTag?: string,
  ): Promise<RecordedProveExchange> => {
    const body = json === undefined ? undefined : JSON.stringify(json)
    const headers: Record<string, string> = {
      accept: 'application/json',
      ...(body === undefined ? {} : JSON_HDR),
    }
    const res = await fetch(`${origin}${path}`, {
      method,
      headers: { ...headers, ...(who === 'anonymous' ? {} : { 'x-persona': who }) },
      ...(body === undefined ? {} : { body }),
    })
    const responseBody = await res.text()
    wire.push(`${who} ${method} ${path} ${res.status}`)
    const exchangeId = `x${(clock += 1)}`
    seqOf.set(exchangeId, clock)
    const ex = {
      exchangeId,
      seq: clock,
      origin,
      method,
      path,
      pathAndQuery: path,
      query: {},
      rawRequestUrl: path,
      rawRequestHeaders: headers,
      rawRequestBody: body,
      requestHeaders: { ...headers, ...(who === 'anonymous' ? {} : { cookie: `sid=${who}` }) },
      requestBody: body,
      requestJson: json,
      status: res.status,
      responseHeaders: JSON_HDR,
      responseBody,
      responseJson: JSON.parse(responseBody) as unknown,
      actorPersona: who,
      actorTenant: tenantOf(who),
      actorRole: null,
      credentialFingerprint: who === 'anonymous' ? null : `fp-${who}`,
      usedHandles: [],
      ...(roleTag ? { roleTag } : {}),
    } as unknown as RecordedProveExchange
    exchanges.push(ex)
    return ex
  }
  const tagged = (tag: string) => exchanges.filter(e => e.roleTag === tag)
  const order = (id: string) => seqOf.get(id) ?? Number.POSITIVE_INFINITY
  return { exchanges, send, wire, tagged, order, seqOf, clock: () => clock }
}

/** One universal candidate the harness settles exactly like `settleRound`'s candidates (module doc). */
interface Candidate {
  readonly oracle: string
  readonly plan: AutoArmerPlan
  readonly state: RoundState
  readonly ports: SettlementBrokerPorts
  /** The candidate's own settlement (SYNTHETIC kernel stand-in over the recorded transcript). */
  readonly settleOnce: () => Promise<RoundExecutionResult>
}

/** SYNTHETIC sealed facts: one `kovo.prove` call (the candidate set is the caller's). */
const FACTS = {
  proveCalls: 1,
  witnesses: new Set(),
  mintKinds: new Set(),
  arms: { kind: 'none' },
} as unknown as SealedRoundFacts

/** The production universal pipeline over `candidates`: live tables bound once, first, then the one tactic loop. */
async function settleUniversal(candidates: readonly Candidate[]) {
  const counters: string[] = []
  const onCounter = (name: string) => void counters.push(name)
  let passes = 0
  // As `settleRound`: a candidate's live table (and its ledger snapshot) binds BEFORE its first settlement.
  const resend = { spent: false }
  const tables = candidates.map(c =>
    settlementTacticTableOf(settlementBrokersOf(c.state, c.ports, resend), c.plan),
  )
  const pass = async () => {
    passes += 1
    const settled: SettledCandidate[] = []
    const universal = candidates.map((c, i) => ({
      oracle: c.oracle,
      mode: null,
      settle: async () => {
        const result = await c.settleOnce()
        settled.push({ candidateKey: c.oracle, result, plan: c.plan, tactics: tables[i]! })
        return result
      },
    }))
    return universalPassOf(await settleUniversalSet(FACTS, universal, onCounter), settled)
  }
  const { settled } = await runOpenGoalTactics({
    scope: 'coding_prove.universal.opengoal',
    pass,
    onCounter,
  })
  return { out: settled.out, counters, passes }
}

const confirmedBy = (oracle: string, exchangeIds: readonly string[]): RoundExecutionResult =>
  ({
    confirmed: true,
    reasonCode: 'kernel_confirmed',
    receipt: { oracle, exchangeIds: [...exchangeIds] },
  }) as unknown as RoundExecutionResult

// ---------------------------------------------------------------------------------------------------------------
// (1) NeedFreshRebracket
// ---------------------------------------------------------------------------------------------------------------

type WriteTwin = 'vulnerable' | 'clean'
const RECORD = '/api/records/7301'
const WRITE_TENANTS: Record<string, string> = { owner: 't-a', attacker: 't-b' }

function recordsApp(twin: WriteTwin): Route {
  let row = { id: 7301, tenant: 't-a', title: 'quarterly-plan' }
  return (who, method, path, raw) => {
    if (path !== RECORD) return [404, { error: 'not_found' }]
    const tenant = WRITE_TENANTS[who]
    if (tenant === undefined) return [401, { error: 'unauthorized' }]
    if (method === 'GET') return tenant === row.tenant ? [200, row] : [403, DENIED]
    if (method !== 'PATCH' || (tenant !== row.tenant && twin === 'clean')) return [403, DENIED]
    row = { ...row, ...(JSON.parse(raw || '{}') as { title?: string }) }
    return [200, row]
  }
}

/** A fresh 128-bit slug delta mint, registered on the round as the host mint path does. */
function mintSlug(state: RoundState): string {
  const value = randomBytes(16).toString('hex')
  state.mints.set(value, { handle: value, kind: 'mutationCanary', plaintext: value } as never)
  state.canaries.push({
    handle: value,
    kind: 'mutationCanary',
    plaintext: value,
    format: 'slug',
  } as never)
  state.deltaMints.set(value, {
    kind: 'string',
    mintId: value,
    alphabet: '0123456789abcdef',
    length: value.length,
    value,
  } as never)
  return value
}

const WRITE_PLAN = {
  kind: 'resolved',
  route: { canonical: 'cross_tenant_write', settlement: 'cross_tenant_write' },
  mode: 'write',
  anonControl: { kind: 'armed', modes: ['write'] },
} as unknown as AutoArmerPlan

async function writeRound(t: TestContext, twin: WriteTwin, shadow = false) {
  const origin = await startApp(t, recordsApp(twin))
  const w = wireRound(origin, who => WRITE_TENANTS[who] ?? null)
  const state = {
    exchanges: w.exchanges,
    ...newRoundExecLedgers(),
    mints: new Map(),
    canaries: [],
    explore: false,
    settlementIntent: { kind: 'tenancy', mode: 'write' },
  } as unknown as RoundState
  await w.send('owner', 'GET', RECORD, undefined, 'beforeRead')
  await w.send('attacker', 'PATCH', RECORD, { title: mintSlug(state) }, 'probe')
  const brokerHops: string[] = []
  const ports: SettlementBrokerPorts = {
    sendHop: async (persona, req) => {
      brokerHops.push(`${persona} ${req.method ?? 'GET'} ${req.role}`)
      const json = req.body === undefined ? undefined : (JSON.parse(req.body) as unknown)
      // SYNTHETIC stand-in for the host probe pipeline's CONTROL_FIRST leg: the credential-free replay precedes probe2.
      if (req.role === 'probe')
        await w.send('anonymous', req.method ?? 'GET', req.url, json, 'anon')
      return w.send(persona, req.method ?? 'GET', req.url, json, req.role)
    },
    mintDelta: () => mintSlug(state),
    roleWitnesses: { kind: 'unavailable', reason: 'test_write_round' },
    anonControl: async () => assert.fail('not this goal'),
    peerReplay: foreignPeerReplayPort(testProveHostCore(), state),
    replayAs: async () => assert.fail('not this goal'),
    sendWithoutCookies: async () => assert.fail('not this goal'),
    cookieOmissionFacts: () => assert.fail('not this goal'),
    onCounter: () => {},
  }
  /**
   * SYNTHETIC kernel stand-in: no pre-probe anonymous control is the `control_first_anon_missing` transition gap;
   * else confirms iff beforeRead < refused anon < served probe < owner afterRead, the afterRead newly carrying the
   * probe's own mint (the settlement's readback broker reads after the probe).
   */
  const settleAs = (oracle: string) => async (): Promise<RoundExecutionResult> => {
    const [before] = w.tagged('beforeRead')
    const [probe] = w.tagged('probe')
    const [anon] = w.tagged('anon')
    if (anon === undefined)
      return {
        confirmed: false,
        reasonCode: 'causal_write_unarmed',
        facts: {
          kind: 'causal_transition_gap',
          reason: 'control_first_anon_missing',
          probeStep: 2,
          ownerReadSteps: [1],
        },
      } as unknown as RoundExecutionResult
    const after = await w.send('owner', 'GET', RECORD)
    const mint = String((probe!.requestJson as { title?: string }).title)
    const ordered = [before!, anon, probe!, after].every(
      (e, i, xs) => i === 0 || w.order(xs[i - 1]!.exchangeId) < w.order(e.exchangeId),
    )
    const delta =
      after.responseBody?.includes(mint) === true && before!.responseBody?.includes(mint) !== true
    return ordered && anon.status >= 400 && probe!.status === 200 && delta
      ? confirmedBy(oracle, [
          before!.exchangeId,
          anon.exchangeId,
          probe!.exchangeId,
          after.exchangeId,
        ])
      : ({
          confirmed: false,
          reasonCode: 'no_cross_tenant_delta',
        } as unknown as RoundExecutionResult)
  }
  const oracles = shadow ? ['cross_tenant_write', 'shadow_write'] : ['cross_tenant_write']
  const out = await settleUniversal(
    oracles.map(oracle => ({
      ...{ oracle, plan: WRITE_PLAN, state, ports },
      settleOnce: settleAs(oracle),
    })),
  )
  return { ...out, wire: w.wire, brokerHops }
}

describe('(1) universal round: NeedFreshRebracket via the live broker', () => {
  test('vulnerable: the fresh host-ordered bracket is sent once and the re-run confirms', async t => {
    const { out, counters, passes, brokerHops, wire } = await writeRound(t, 'vulnerable')
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.equal(passes, 2)
    assert.deepEqual(brokerHops, ['owner GET beforeRead', 'attacker PATCH probe'])
    assert.deepEqual(wire, [
      `owner GET ${RECORD} 200`,
      `attacker PATCH ${RECORD} 200`,
      `owner GET ${RECORD} 200`,
      `anonymous PATCH ${RECORD} 401`,
      `attacker PATCH ${RECORD} 200`,
      `owner GET ${RECORD} 200`,
    ])
    assert.ok(counters.includes('coding_prove.universal.opengoal.NeedFreshRebracket.sent'))
  })

  test('clean twin: the refused write is never re-sent, no re-run (0 FP)', async t => {
    const { out, counters, passes, brokerHops } = await writeRound(t, 'clean')
    assert.equal(out.confirmed, false)
    assert.equal(passes, 1)
    assert.deepEqual(brokerHops, [])
    assert.ok(counters.includes('coding_prove.universal.opengoal.NeedFreshRebracket.unavailable'))
  })

  test('a re-run where two kernels confirm keeps both, over one bracket', async t => {
    const { out, passes, brokerHops } = await writeRound(t, 'vulnerable', true)
    assert.equal(passes, 2)
    assert.equal(brokerHops.length, 2, 'the brokers send the bracket at most once per round')
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.ok(out.witness?.kind === 'settled')
    assert.equal(out.witness.oracle, 'cross_tenant_write')
    assert.deepEqual(
      out.witness.alsoConfirmed.map(c => c.oracle),
      ['shadow_write'],
    )
  })
})

describe('(2) only a 0-confirmation pass discharges a broker', () => {
  const refuse = () => async () => assert.fail('a settled or ambiguous pass never sends a hop')
  const open: SettledCandidate = {
    candidateKey: 'cross_tenant_write',
    // SYNTHETIC: a candidate whose own reject still names a dischargeable goal.
    result: {
      confirmed: false,
      reasonCode: 'causal_write_unarmed',
      facts: {
        kind: 'causal_transition_gap',
        reason: 'control_first_anon_missing',
        probeStep: 2,
        ownerReadSteps: [1],
      },
    },
    plan: WRITE_PLAN,
    tactics: settlementTacticTableOf(
      {
        anonControl: refuse,
        freshRebracket: refuse,
        thirdTenantControl: refuse,
        secondMetamorphicPair: refuse,
        freshPersistenceRead: refuse,
        unauthPrivateWitness: refuse,
        cookieOmissionReplay: refuse,
        siblingGuard: refuse,
      },
      WRITE_PLAN,
    ),
  }
  for (const out of [
    {
      confirmed: true,
      reasonCode: 'kernel_confirmed',
      witness: {
        kind: 'settled',
        oracle: 'a',
        settledAs: { kind: 'mode', mode: null },
        alsoConfirmed: [],
        markedProbeId: null,
        candidates: ['a'],
        unsettled: [],
      },
    },
    {
      confirmed: false,
      reasonCode: 'premise_conflict',
      witness: { kind: 'conflict', claims: [], candidates: [] },
    },
  ] as unknown as RoundExecutionResult[])
    test(`${out.reasonCode}: the first pass stands verbatim`, async () => {
      let passes = 0
      const { settled } = await runOpenGoalTactics({
        scope: 'coding_prove.universal.opengoal',
        pass: async () => ((passes += 1), universalPassOf(out, [open])),
        onCounter: () => {},
      })
      assert.equal(settled.out, out)
      assert.equal(passes, 1)
    })
})
