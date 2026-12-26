/**
 * PULSE16 S2 Rung-1 (<5s, $0, real 127.0.0.1 loopback apps, no LLM) pins:
 *   (1) a universal round's 0-confirmation shared pass discharges ONE candidate's deferred live `OpenGoal` broker (the
 *       REAL `settlementBrokersOf` brokers, bound before the candidate's first settlement) and re-runs the whole REAL
 *       `settleUniversalSet` (ambiguity check included): `NeedRoleDominanceWitness` and `NeedFreshRebracket` confirm
 *       their vulnerable twins, reject their clean twins (0 FP), and a re-run confirming two kernels still fails closed
 *       `ambiguous_multi_oracle`; a confirmed or ambiguous first pass never sends a broker hop;
 *   (2) a prove-lane persona with no anchored self read of its own recovers `member_alive_probe` on the same-origin
 *       anchored GET target another authenticated persona's read recorded in the live ledger (no path named anywhere),
 *       sent ONCE as itself under `EXCLUSIVE_PROVE`; the kernel's `differentialSelfIdentity` rejects a twin whose read
 *       carries no custody of the prove-lane persona (fail closed);
 *   (3) `dominanceReplayPeersOf` nominates host-attested ancestor-tenant outranking peers, never a sibling branch, a
 *       descendant, a cyclic hierarchy, or an equal / lower / opaque rank across tenants (0 FP).
 * The candidates' verdicts in (1) are SYNTHETIC kernel stand-ins reading the recorded loopback transcript (labelled
 * below); the brokers, tactic tables, tactic loop, deferral and set settlement are the production modules.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, test, type TestContext } from 'node:test'
import { newRoleWitnessAttempts } from '../src/server/verify/coding-prove/choreography/role-witness-attempts.ts'
import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import { createRoleWitnessPort } from '../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import { LiveRoleDenialLedger } from '../src/server/engine/live-role-denial-ledger.ts'
import { differentialSelfIdentity } from '../src/server/kernel/support/rbac-wire-principal.ts'
import { ensureParentCollectionWitness } from '../src/server/verify/coding-prove/choreography/families/rbac-witnesses.choreography.ts'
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
import { probeMemberAlive } from '../src/server/verify/coding-prove/choreography/families/rbac-witnesses.choreography.ts'
import { type RbacMemberAlivePort } from '../src/server/verify/coding-prove/prove-rbac-replay-peers.ts'
import {
  dominanceReplayPeersOf,
  type ReplayPeerPersona,
} from '../src/server/verify/coding-prove/prove-rbac-replay-peers.ts'
import type { AliveProbeRequest } from '../src/server/verify/coding-prove/prove-rbac-replay-peers.ts'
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
import { custodyStamps } from './helpers/live-denial-sequential.ts'

const TENANT = 'tenant-a'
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
      settle: async () => {
        const result = await c.settleOnce()
        settled.push({ result, plan: c.plan, tactics: tables[i]! })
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
// (1a) NeedRoleDominanceWitness
// ---------------------------------------------------------------------------------------------------------------

type RoleTwin = 'vulnerable' | 'clean' | 'owner_refused'
const REPORT = '/api/reports/rep-42'

/** The owner reads the report collection (refused on `owner_refused`); the member reads one report iff vulnerable. */
const reportsApp =
  (twin: RoleTwin): Route =>
  (who, method, path) => {
    if (method !== 'GET') return [405, DENIED]
    if (path === '/api/reports')
      return who === 'owner' && twin !== 'owner_refused' ? [200, [{ id: 'rep-42' }]] : [403, DENIED]
    if (path === REPORT)
      return who === 'owner' || twin === 'vulnerable' ? [200, { id: 'rep-42' }] : [403, DENIED]
    return [404, { error: 'not_found' }]
  }

const RBAC_PLAN = {
  kind: 'resolved',
  route: { canonical: 'intra_tenant_rbac', settlement: 'intra_tenant_rbac' },
  mode: undefined,
  anonControl: { kind: 'declined', reason: 'kernel_consumes_no_anon_control' },
} as unknown as AutoArmerPlan

async function roleRound(t: TestContext, twin: RoleTwin, shadow = false) {
  const origin = await startApp(t, reportsApp(twin))
  const w = wireRound(origin, who => (who === 'anonymous' ? null : TENANT))
  const ledger = new LiveRoleDenialLedger({ custodyOf: k => [`${k}@example.test`] })
  const record = (ex: RecordedRequestExchange): void =>
    ledger.recordExchange({
      dispatchedAfter: ledger.dispatchOrder(),
      exchangeId: ex.exchangeId,
      origin,
      method: ex.method,
      pathAndQuery: ex.pathAndQuery,
      status: ex.status,
      credKey: ex.persona ?? null,
      tenant: TENANT,
      requestHeaders: { accept: 'application/json' },
      responseHeaders: JSON_HDR,
      responseBody: ex.responseBody ?? '',
      attestedAuthHeaders: ['cookie'],
      ...custodyStamps({
        sessionGeneration: `gen-${ex.persona}`,
        factLogSeq: w.seqOf.get(ex.exchangeId) ?? 0,
      }),
    })
  const roleWitnesses = createRoleWitnessPort(ledger)
  // The settlement's own host-brokered witness reads ride the same loopback wire and are ledgered.
  const memberAlive: Extract<RbacMemberAlivePort, { kind: 'bound' }> = {
    kind: 'bound',
    budgetMs: () => 5_000,
    send: async (req: AliveProbeRequest) => {
      const ex = await w.send(req.credKey, req.method, req.pathAndQuery)
      w.exchanges.splice(w.exchanges.indexOf(ex), 1)
      const rec: RecordedRequestExchange = {
        exchangeId: ex.exchangeId,
        origin,
        method: ex.method,
        pathAndQuery: ex.pathAndQuery,
        persona: req.credKey,
        status: ex.status,
        responseHeaders: JSON_HDR,
        responseBody: ex.responseBody,
        timestampMs: 1,
      }
      record(rec)
      return rec
    },
  }
  await w.send('member', 'GET', REPORT, undefined, 'probe')
  const state = {
    exchanges: w.exchanges,
    choreography: newRoundExecLedgers().choreography,
    explore: false,
  } as unknown as RoundState
  const brokerHops: string[] = []
  const ports: SettlementBrokerPorts = {
    sendHop: async (persona, req) => {
      brokerHops.push(`${persona} ${req.method} ${req.url}`)
      return w.send(persona, req.method ?? 'GET', req.url, undefined, req.role)
    },
    mintDelta: () => assert.fail('a role re-witness never mints'),
    roleWitnesses,
    anonControl: async () => assert.fail('not this goal'),
    peerReplay: foreignPeerReplayPort(testProveHostCore(), state),
    replayAs: async () => assert.fail('not this goal'),
    onCounter: () => {},
  }
  /**
   * SYNTHETIC kernel stand-in: confirms iff a ledgered owner-2xx / member-denial witness of the probe persona was sealed
   * BEFORE the tagged probe and the probe was served; a missing pre-probe witness is the dominance-pair premise gap.
   */
  const judge = (kernel: string) => (): RoundExecutionResult => {
    const [probe] = w.tagged('probe')
    const pair = (
      roleWitnesses.kind === 'bound' ? roleWitnesses.witnesses({ origin, tenant: TENANT }) : []
    ).find(
      x =>
        x.memberExchange.persona === 'member' &&
        w.order(x.memberExchange.exchangeId) < w.order(probe!.exchangeId),
    )
    if (pair === undefined)
      return {
        confirmed: false,
        reasonCode: 'missing_role_restriction_premise',
        facts: {
          kind: 'role_premise_gap',
          probeMethod: 'GET',
          probeIsReadOperation: true,
          probePath: REPORT,
          probePersona: 'member',
          probeServed: true,
          denialWitnessCount: 0,
          unresolved: 'no_witness_for_probe_persona',
          writeDenialWitnesses: 0,
          writeDenialRoutes: [],
          peerPivot: null,
          crossTenantPivot: null,
          aliveProbe: { kind: 'not_probed' },
        },
      } as unknown as RoundExecutionResult
    if (probe!.status !== 200)
      return { confirmed: false, reasonCode: 'probe_denied' } as unknown as RoundExecutionResult
    return confirmedBy(kernel, [
      pair.ownerExchange.exchangeId,
      pair.memberExchange.exchangeId,
      probe!.exchangeId,
    ])
  }
  const rbacJudge = judge('intra_tenant_rbac')
  const attempts = newRoleWitnessAttempts()
  // The real settlement's own witness broker (`ensureParentCollectionWitness`) runs inside it, AFTER the probe.
  const rbac: Candidate = {
    oracle: 'intra_tenant_rbac',
    plan: RBAC_PLAN,
    state,
    ports,
    settleOnce: async () => {
      await ensureParentCollectionWitness({
        probe: w.tagged('probe')[0]!,
        unresolved: 'no_witness_for_probe_persona',
        witnesses: [],
        ownerCredKey: 'owner',
        observedIdsOf: () => new Set(),
        attempts,
        port: memberAlive,
        onCounter: () => {},
      })
      return rbacJudge()
    },
  }
  const shadowJudge = judge('shadow_kernel')
  const second: Candidate = {
    ...rbac,
    oracle: 'shadow_rbac',
    settleOnce: async () => shadowJudge(),
  }
  const out = await settleUniversal(shadow ? [rbac, second] : [rbac])
  return { ...out, wire: w.wire, brokerHops, exchanges: w.exchanges }
}

describe('(1a) universal round: NeedRoleDominanceWitness via the live broker', () => {
  test('vulnerable: 0-confirmation pass -> ONE probe re-send after the witness -> the re-run confirms', async t => {
    const { out, counters, passes, wire, brokerHops, exchanges } = await roleRound(t, 'vulnerable')
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.equal(out.witness?.kind, 'settled')
    assert.equal(passes, 2)
    assert.deepEqual(brokerHops, [`member GET ${REPORT}`])
    assert.deepEqual(wire, [
      `member GET ${REPORT} 200`,
      'owner GET /api/reports 200',
      'member GET /api/reports 403',
      `member GET ${REPORT} 200`,
    ])
    assert.deepEqual(
      exchanges.map(e => e.roleTag ?? '-'),
      ['-', 'probe'],
    )
    assert.ok(counters.includes('coding_prove.universal.opengoal.NeedRoleDominanceWitness.sent'))
    assert.ok(counters.includes('coding_prove.universal.opengoal.rerun.confirmed'))
  })

  test('clean twin: the re-sent probe is refused -> the re-run rejects (0 FP)', async t => {
    const { out, passes, brokerHops } = await roleRound(t, 'clean')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'probe_denied')
    assert.equal(passes, 2)
    assert.equal(brokerHops.length, 1)
  })

  test('clean twin: the owner is refused, no witness lands -> nothing is re-sent, no re-run (0 FP)', async t => {
    const { out, counters, passes, brokerHops } = await roleRound(t, 'owner_refused')
    assert.equal(out.confirmed, false)
    assert.equal(out.witness?.kind, 'unconfirmed')
    assert.equal(passes, 1)
    assert.deepEqual(brokerHops, [])
    assert.ok(
      counters.includes('coding_prove.universal.opengoal.NeedRoleDominanceWitness.unavailable'),
    )
  })

  test('a re-run where two kernels confirm still fails closed ambiguous_multi_oracle', async t => {
    const { out, passes, brokerHops } = await roleRound(t, 'vulnerable', true)
    assert.equal(passes, 2)
    assert.equal(brokerHops.length, 1, 'the brokers re-send the probe at most once per round')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'ambiguous_multi_oracle')
  })
})

// ---------------------------------------------------------------------------------------------------------------
// (1b) NeedFreshRebracket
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

async function writeRound(t: TestContext, twin: WriteTwin) {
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
    onCounter: () => {},
  }
  /**
   * SYNTHETIC kernel stand-in: no pre-probe anonymous control is the `control_first_anon_missing` transition gap;
   * else confirms iff beforeRead < refused anon < served probe < owner afterRead, the afterRead newly carrying the
   * probe's own mint (the settlement's readback broker reads after the probe).
   */
  const settleOnce = async (): Promise<RoundExecutionResult> => {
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
      ? confirmedBy('cross_tenant_write', [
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
  const out = await settleUniversal([
    { oracle: 'cross_tenant_write', plan: WRITE_PLAN, state, ports, settleOnce },
  ])
  return { ...out, wire: w.wire, brokerHops }
}

describe('(1b) universal round: NeedFreshRebracket via the live broker', () => {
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
})

describe('(1c) only a 0-confirmation pass discharges a broker', () => {
  const refuse = () => async () => assert.fail('a settled or ambiguous pass never sends a hop')
  const open: SettledCandidate = {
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
        roleDominanceWitness: refuse,
        thirdTenantControl: refuse,
        secondMetamorphicPair: refuse,
        freshPersistenceRead: refuse,
        unauthPrivateWitness: refuse,
        siblingGuard: refuse,
      },
      WRITE_PLAN,
    ),
  }
  for (const out of [
    {
      confirmed: true,
      reasonCode: 'kernel_confirmed',
      witness: { kind: 'settled', oracle: 'a', candidates: ['a'], unsettled: [] },
    },
    {
      confirmed: false,
      reasonCode: 'ambiguous_multi_oracle',
      witness: { kind: 'ambiguous', confirming: [], candidates: [] },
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

// ---------------------------------------------------------------------------------------------------------------
// (2) Prove-lane member_alive_probe recovery
// ---------------------------------------------------------------------------------------------------------------

describe('(2) prove-lane member_alive_probe on a peer-observed same-origin target', () => {
  /** `self`: the endpoint answers the caller's own account; `fixed`: it always answers the owner's (no custody). */
  async function aliveRound(t: TestContext, twin: 'self' | 'fixed') {
    const SELF = '/api/session/whoami'
    const origin = await startApp(t, (who, method, path) => {
      if (method !== 'GET' || path !== SELF) return [404, { error: 'not_found' }]
      if (who === 'anonymous') return [401, { error: 'unauthorized' }]
      const subject = twin === 'self' ? who : 'owner'
      return [200, { id: `usr-${subject}`, email: `${subject}@example.test` }]
    })
    const custodyOf = (k: string) => [`${k}@example.test`]
    const ledger = new LiveRoleDenialLedger({ custodyOf })
    let n = 0
    // The explore lane: only the owner ever browsed; its custody-anchored id-free self read is ledgered.
    const res = await fetch(`${origin}${SELF}`, { headers: { 'x-persona': 'owner' } })
    ledger.recordExchange({
      dispatchedAfter: ledger.dispatchOrder(),
      exchangeId: 'explore-owner-self',
      origin,
      method: 'GET',
      pathAndQuery: SELF,
      status: res.status,
      credKey: 'owner',
      tenant: TENANT,
      requestHeaders: { accept: 'application/json' },
      responseHeaders: JSON_HDR,
      responseBody: await res.text(),
      attestedAuthHeaders: ['cookie'],
      ...custodyStamps({ sessionGeneration: 'gen-owner', factLogSeq: (n += 1) }),
    })
    const roleWitnesses = createRoleWitnessPort(ledger)
    const sent: AliveProbeRequest[] = []
    const port: RbacMemberAlivePort = {
      kind: 'bound',
      budgetMs: () => 5_000,
      send: async req => {
        sent.push(req)
        const r = await fetch(`${origin}${req.pathAndQuery}`, {
          headers: { 'x-persona': req.credKey },
        })
        return {
          exchangeId: 'prove-alive-1',
          origin,
          method: 'GET',
          pathAndQuery: req.pathAndQuery,
          persona: req.credKey,
          status: r.status,
          responseHeaders: JSON_HDR,
          responseBody: await r.text(),
          timestampMs: 1,
        }
      },
    }
    // `member` is a prove-lane persona: it never sent explore traffic, so the ledger holds no target of its own.
    const alive = await probeMemberAlive(port, roleWitnesses, 'member', origin)
    return { alive, sent, custodyOf, SELF }
  }

  test('recovers on the owner-observed target, sent once as the prove persona; the kernel anchors its custody', async t => {
    const { alive, sent, custodyOf, SELF } = await aliveRound(t, 'self')
    assert.equal(alive.kind, 'alive', JSON.stringify(alive))
    assert.equal(sent.length, 1)
    assert.deepEqual(
      [
        sent[0]!.credKey,
        sent[0]!.method,
        sent[0]!.pathAndQuery,
        sent[0]!.quiesceMode,
        sent[0]!.followRedirects,
      ],
      ['member', 'GET', SELF, 'EXCLUSIVE_PROVE', false],
    )
    if (alive.kind !== 'alive') return
    const sid = differentialSelfIdentity({
      own: JSON.parse(alive.exchange.responseBody ?? 'null'),
      peers: [],
      custody: custodyOf('member'),
      excluded: [],
    })
    assert.equal(sid.kind, 'anchored', JSON.stringify(sid))
  })

  test("twin: the read carries the owner's identity, never the prove persona's -> the kernel rejects custody", async t => {
    const { alive, sent, custodyOf } = await aliveRound(t, 'fixed')
    assert.equal(sent.length, 1)
    assert.equal(alive.kind, 'alive')
    if (alive.kind !== 'alive') return
    const sid = differentialSelfIdentity({
      own: JSON.parse(alive.exchange.responseBody ?? 'null'),
      peers: [],
      custody: custodyOf('member'),
      excluded: [],
    })
    assert.equal(sid.kind, 'unanchored', JSON.stringify(sid))
  })
})

// ---------------------------------------------------------------------------------------------------------------
// (3) Ancestor-tenant replay peers
// ---------------------------------------------------------------------------------------------------------------

describe('(3) dominanceReplayPeersOf: ancestor-tenant outranking peers', () => {
  const P = (
    id: string,
    tenant: string,
    role: string,
    parentTenant?: string,
  ): ReplayPeerPersona => ({
    id,
    tenant,
    role,
    ...(parentTenant ? { parentTenant } : {}),
  })
  const actor = P('member-child', 'child', 'member', 'parent')
  const nominate = (
    personas: readonly ReplayPeerPersona[],
    outranks: (p: string) => boolean = () => false,
  ) =>
    dominanceReplayPeersOf({ personas, actor, tenant: 'child', outranksProbe: outranks }).map(
      p => p.id,
    )

  test('an outranking persona of the parent (and grandparent) tenant is nominated, highest rank first', () => {
    const personas = [
      actor,
      P('admin-parent', 'parent', 'admin', 'root'),
      P('owner-root', 'root', 'owner'),
      P('admin-child', 'child', 'admin', 'parent'),
    ]
    assert.deepEqual(nominate(personas), ['admin-child', 'owner-root', 'admin-parent'])
  })

  test('sibling branch, descendant, equal / lower / opaque rank across tenants are never nominated (0 FP)', () => {
    const personas = [
      actor,
      P('admin-sibling', 'sibling', 'admin', 'parent'),
      P('admin-grandchild', 'grandchild', 'admin', 'child'),
      P('member-parent', 'parent', 'member'),
      P('viewer-parent', 'parent', 'viewer'),
      P('opaque-parent', 'parent', 'zz-custom-tier'),
    ]
    assert.deepEqual(
      nominate(personas, p => p === 'opaque-parent'),
      [],
    )
  })

  test('a cyclic hierarchy is ambiguous and nominates nobody', () => {
    const personas = [
      P('member-child', 'child', 'member', 'parent'),
      P('admin-parent', 'parent', 'admin', 'child'),
    ]
    assert.deepEqual(nominate(personas), [])
  })

  test('the witnessed order admits a declared-rank ancestor peer the ladder does not order', () => {
    const flat = P('member-parent', 'parent', 'member')
    assert.deepEqual(
      nominate([actor, flat], p => p === 'member-parent'),
      ['member-parent'],
    )
    assert.deepEqual(nominate([actor, flat]), [])
  })
})
