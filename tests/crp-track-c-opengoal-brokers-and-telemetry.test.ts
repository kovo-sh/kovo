/**
 * CRP Track C Rung-1 (<5s, $0, no LLM) pins:
 *   (1) the four `OpenGoal` host brokers (`NeedThirdTenantControl`, `NeedPeerOwnTwin`, `NeedSecondMetamorphicPair`,
 *       `NeedFreshPersistenceRead`) each discharge a vulnerable app's open goal and never confirm its clean twin;
 *   (2) a universal round discharges several distinct tactics, each at most once;
 *   (3) a prove that settled nothing is `no_round`, `host_unarmed` or `kernel_open`, never one conflated gap.
 * Every hop of (1) and (2) is real: a 127.0.0.1 app <- `RequestBroker` <- `dispatchExchange` <- the production brokers.
 * The judges are SYNTHETIC claims (labelled per case), each deciding through the kernel's own `evaluateObligationTree`
 * over the sealed round transcript, so every open goal is an UNSAT the kernel evaluator minted.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { proveGapKindOf } from '../src/server/core/coverage/prove-outcome-classifier.ts'
import { parseProveHeader } from '../src/server/engine/coding-swarm/kovo-run-prove-text.ts'
import {
  proveDispositionOf,
  settlesOperation,
} from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import { ProveRejectTally } from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { buildOracleFactGraph } from '../src/server/kernel/oracles/tenancy-visibility.ts'
import {
  all,
  evaluateObligationTree,
  need,
} from '../src/server/kernel/primitives/obligation-core.ts'
import type { ObligationUnsat } from '../src/server/kernel/primitives/obligation-types.ts'
import { sealFactTranscript } from '../src/server/kernel/support/tenancy-wire-primitives.ts'
import type { AutoArmerPlan } from '../src/server/verify/coding-prove/auto-armer/types.ts'
import {
  liveSettlementBrokerPorts,
  settlementBrokersOf,
} from '../src/server/verify/coding-prove/opengoal-settlement-brokers.ts'
import {
  runOpenGoalTactics,
  settlementTacticTableOf,
  type HostTactic,
} from '../src/server/verify/coding-prove/opengoal-tactic-engine.ts'
import { toTenancyExchange } from '../src/server/verify/coding-prove/prove-exchange-views.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { dispatchExchange } from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { roundCredentialCustodyOf } from '../src/server/verify/coding-prove/prove-round-credential-custody.ts'
import type { RoundExecutionResult } from '../src/server/verify/coding-prove/prove-round-state.ts'
import type { SealedRoundFacts } from '../src/server/verify/coding-prove/prove-sealed-round-facts.ts'
import { settleUniversalSet } from '../src/server/verify/coding-prove/route-settlement-dispatch.ts'
import {
  deferredOpenGoalOf,
  settleUniversalWithLiveBrokers,
  type DeferredOpenGoal,
} from '../src/server/verify/coding-prove/universal-opengoal-brokers.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import {
  loopbackBrokerSend,
  loopbackPersonaInfos,
  startJsonFixture,
  type FixtureReply,
  type FixtureRequest,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

// The loopback grant's lab opt-in: the broker admits the round's own writes to its 127.0.0.1 app.
process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const OWNER: LoopbackPersona = {
  handle: 'owner',
  tenant: 'tenant-a',
  role: 'member',
  token: 'sess-owner-4b1f0c77d2',
}
const ATTACKER: LoopbackPersona = {
  handle: 'attacker',
  tenant: 'tenant-b',
  role: 'member',
  token: 'sess-attacker-91ce3a08f5',
}
const PEER: LoopbackPersona = {
  handle: 'peer',
  tenant: 'tenant-c',
  role: 'member',
  token: 'sess-peer-c60d72e9ab',
}
const THREE = [OWNER, ATTACKER, PEER]
const TARGET = '/api/records/7301'
const DENIED: FixtureReply = [403, { error: 'forbidden' }]

const PLAN = {
  kind: 'resolved',
  route: { canonical: 'cross_tenant_read', settlement: 'cross_tenant_read' },
  mode: 'read',
  anonControl: { kind: 'armed', modes: ['read'] },
} as unknown as AutoArmerPlan

/** A real round over a loopback app: the production core, broker transport, fact log and host dispatch. */
async function openRound(
  t: TestContext,
  route: (req: FixtureRequest) => FixtureReply,
  personas: readonly LoopbackPersona[] = THREE,
) {
  const wire: string[] = []
  const origin = await startJsonFixture(t, personas, req => {
    const reply = req.actor === null ? ([401, { error: 'unauthorized' }] as const) : route(req)
    wire.push(`${req.actor ?? 'anonymous'} ${req.method} ${req.url.pathname} ${reply[0]}`)
    return reply
  })
  const log = new HostFactLog()
  const recording = bindRecordedEvidence(log, loopbackBrokerSend(t, origin, personas, log))
  const counters: string[] = []
  const core = buildProveHostCore({
    ...proveHostTestPorts(recording.evidence),
    runId: 'run-crp-track-c',
    targetOrigin: origin,
    personas: loopbackPersonaInfos(personas),
    send: recording.send,
    onCounter: name => void counters.push(name),
  })
  const used = new Set<string>()
  const { state } = openRoundSandbox(
    core,
    1,
    1,
    { args: {} },
    used,
    new Map(),
    [],
    PROOF_ROUND_IO,
    null,
  )
  const send = (who: string, method: string, url: string, role?: string, body?: unknown) =>
    dispatchExchange(core, state, who, {
      method,
      url,
      headers: {
        accept: 'application/json',
        ...(body === undefined ? {} : { 'content-type': 'application/json' }),
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      ...(role === undefined ? {} : { role }),
    })
  const ports = liveSettlementBrokerPorts(core, state, used, 'read')
  const table = () =>
    settlementTacticTableOf({ kind: 'live', brokers: settlementBrokersOf(state, ports) }, PLAN)
  const tagged = (tag: string) => state.exchanges.findLast(e => e.roleTag === tag)
  return { log, state, send, wire, counters, table, tagged }
}
type Round = Awaited<ReturnType<typeof openRound>>

/** The round's transcript through the production tenancy projection, sealed as the kernel seals it. */
const sealed = ({ log, state }: Pick<Round, 'log' | 'state'>) => {
  const projected = state.exchanges.map(e =>
    toTenancyExchange(e, roundCredentialCustodyOf(log.getExchange(e.exchangeId), e)),
  )
  const view = sealFactTranscript([...buildOracleFactGraph(projected).exchangesById.values()])
  return view ?? assert.fail('the loopback transcript seals')
}

/** The kernel evaluator's outcome as a round result; `holds` is the synthetic claim's own status reading. */
const verdictOf = (
  r: { readonly ok: true } | ObligationUnsat<string>,
  holds: boolean,
): RoundExecutionResult =>
  !r.ok
    ? { confirmed: false, reasonCode: r.code, obligationUnsat: r }
    : holds
      ? { confirmed: true, reasonCode: 'kernel_confirmed', receipt: { oracle: 'synthetic' } }
      : { confirmed: false, reasonCode: 'claim_not_held' }

async function settle(round: Round, judge: () => Promise<RoundExecutionResult>) {
  const tactics = round.table()
  let rejudged = 0
  const loop = await runOpenGoalTactics({
    initial: await judge(),
    plan: PLAN,
    tactics,
    rejudge: async () => ((rejudged += 1), judge()),
    onCounter: name => void round.counters.push(name),
  })
  return { ...loop, rejudged }
}

const PEER_CONTRAST = need(
  { kind: 'neg_control', a: 'probe', ctrl: 'ctrl', dimension: 'principal' },
  'third_tenant_not_contrasted',
)
const PEER_TWIN = need(
  { kind: 'same', a: 'ctrl', b: 'twin', axis: ['operation'] },
  'peer_twin_unbound',
)

// ---------------------------------------------------------------------------------------------------------------
// (1) The four brokers
// ---------------------------------------------------------------------------------------------------------------

/** SYNTHETIC claim: the probe is served while another principal than the prober is denied the same request. */
const principalJudge = (round: Round) => async (): Promise<RoundExecutionResult> => {
  const probe = round.tagged('probe')!
  const ctrl =
    round.tagged('control') ?? round.state.exchanges.find(e => e.actorPersona === 'anonymous')!
  const arms = { probe: oracleFactId(probe), ctrl: oracleFactId(ctrl) }
  const r = evaluateObligationTree(PEER_CONTRAST, sealed(round), {
    arms,
    groups: {},
  })
  return verdictOf(r, probe.status === 200 && ctrl.status === 403)
}

async function thirdTenantRound(
  t: TestContext,
  served: readonly string[],
  personas: readonly LoopbackPersona[] = THREE,
) {
  const round = await openRound(
    t,
    ({ actor }) => (served.includes(actor!) ? [200, { id: 7301, title: 'plan' }] : DENIED),
    personas,
  )
  await round.send('owner', 'GET', TARGET, 'beforeRead')
  await round.send('anonymous', 'GET', TARGET)
  await round.send('attacker', 'GET', TARGET, 'probe')
  return { round, out: await settle(round, principalJudge(round)) }
}

describe('(1a) NeedThirdTenantControl', () => {
  test('vulnerable: the third tenant is denied the probe request and the re-judged claim holds', async t => {
    const { round, out } = await thirdTenantRound(t, ['owner', 'attacker'])
    assert.deepEqual(out.end, { kind: 'qed' }, JSON.stringify(out.end))
    assert.deepEqual(out.discharged, ['NeedThirdTenantControl'])
    assert.equal(round.wire.at(-1), `peer GET ${TARGET} 403`)
    assert.equal(round.tagged('control')?.actorPersona, 'peer')
  })

  test('clean twin: a record every tenant may read serves the peer, so nothing confirms (0 FP)', async t => {
    const { out } = await thirdTenantRound(t, ['owner', 'attacker', 'peer'])
    assert.equal(out.result.confirmed, false)
    assert.deepEqual(out.end, {
      kind: 'unavailable',
      tactic: 'NeedThirdTenantControl',
      reason: 'peer_not_denied',
    })
  })

  test('fails closed with no third-tenant persona: no request is sent', async t => {
    const { round, out } = await thirdTenantRound(t, ['owner', 'attacker'], [OWNER, ATTACKER])
    assert.equal(round.wire.length, 3)
    assert.deepEqual(out.end, {
      kind: 'unavailable',
      tactic: 'NeedThirdTenantControl',
      reason: 'no_foreign_tenant_persona',
    })
  })
})

/** The peer creates its own record; it may read it back only when `peerReads` (else its role lacks the operation). */
const peerRecordApp =
  (peerReads: boolean) =>
  ({ actor, method, url }: FixtureRequest): FixtureReply => {
    if (method === 'POST') return [201, {}, { location: '/api/records/9100' }]
    if (url.pathname === '/api/records/9100')
      return actor === 'peer' && peerReads ? [200, { id: 9100 }] : DENIED
    return actor === 'peer' ? DENIED : [200, { id: 7301 }]
  }

/** SYNTHETIC claim: the denied peer is served the same operation on its own object. */
const latestPeerServed = (round: Round) =>
  round.state.exchanges.findLast(e => e.actorPersona === 'peer' && e.status < 300)!
const twinJudge = (round: Round) => async (): Promise<RoundExecutionResult> => {
  const [ctrl, twin] = [round.tagged('control')!, latestPeerServed(round)]
  const arms = { ctrl: oracleFactId(ctrl), twin: oracleFactId(twin) }
  const r = evaluateObligationTree(PEER_TWIN, sealed(round), { arms, groups: {} })
  return verdictOf(r, ctrl.status === 403)
}

describe('(1b) NeedPeerOwnTwin', () => {
  async function twinRound(t: TestContext, peerReads: boolean, creates = true) {
    const round = await openRound(t, peerRecordApp(peerReads))
    if (creates) await round.send('peer', 'POST', '/api/records', undefined, { title: 'mine' })
    await round.send('owner', 'GET', TARGET, 'beforeRead')
    await round.send('attacker', 'GET', TARGET, 'probe')
    await round.send('peer', 'GET', TARGET, 'control')
    return round
  }

  test('vulnerable: the denied peer is served its own created object, an object boundary', async t => {
    const round = await twinRound(t, true)
    const out = await settle(round, twinJudge(round))
    assert.deepEqual(out.end, { kind: 'qed' }, JSON.stringify(out.end))
    assert.deepEqual(out.discharged, ['NeedPeerOwnTwin'])
    assert.equal(round.wire.at(-1), 'peer GET /api/records/9100 200')
  })

  test('clean twin: a peer whose role lacks the operation is no object boundary (0 FP)', async t => {
    const round = await twinRound(t, false)
    const out = await settle(round, twinJudge(round))
    assert.equal(out.result.confirmed, false)
    assert.deepEqual(out.end, {
      kind: 'unavailable',
      tactic: 'NeedPeerOwnTwin',
      reason: 'peer_own_object_not_served',
    })
    assert.equal(out.rejudged, 0)
  })

  test('fails closed when no wire fact names an object of the peer: no request is sent', async t => {
    const round = await twinRound(t, true, false)
    const sent = round.wire.length
    const discharge = round.table().NeedPeerOwnTwin
    if (discharge.kind !== 'broker') assert.fail(discharge.kind)
    const goal = { tactic: 'NeedPeerOwnTwin', code: 'c', rewitness: [] } as const
    assert.deepEqual(await discharge.discharge(goal), {
      kind: 'unavailable',
      reason: 'peer_own_object_unattested',
    })
    assert.equal(round.wire.length, sent)
  })
})

const TWO_PROBES = need(
  { kind: 'count', a: 'open', b: 'close', group: 'probes', dose: 2 },
  'probe_pair_dose_unmet',
)

describe('(1c) NeedSecondMetamorphicPair', () => {
  /** `once`: the attacker's read is served a single time (a consumed one-shot link), never again. */
  async function pairRound(t: TestContext, once: boolean) {
    let reads = 0
    const round = await openRound(t, ({ actor }) => {
      if (actor === 'peer') return DENIED
      if (actor === 'attacker' && (reads += 1) > 1 && once) return DENIED
      return [200, { id: 7301 }]
    })
    const open = await round.send('owner', 'GET', TARGET, 'beforeRead')
    await round.send('peer', 'GET', TARGET, 'control')
    await round.send('attacker', 'GET', TARGET, 'probe')
    /** SYNTHETIC claim: two served probes lie strictly between the owner's opening and closing reads. */
    const judge = async () => {
      const close = await round.send('owner', 'GET', TARGET)
      const probes = round.state.exchanges.filter(e => e.actorPersona === 'attacker')
      const r = evaluateObligationTree(TWO_PROBES, sealed(round), {
        arms: { open: oracleFactId(open), close: oracleFactId(close) },
        groups: { probes: probes.map(oracleFactId) },
      })
      return verdictOf(
        r,
        probes.every(p => p.status === 200),
      )
    }
    return { round, out: await settle(round, judge) }
  }

  test('vulnerable: the control and probe are re-sent once as a fresh pair that reproduces', async t => {
    const { round, out } = await pairRound(t, false)
    assert.deepEqual(out.end, { kind: 'qed' }, JSON.stringify(out.end))
    assert.deepEqual(out.discharged, ['NeedSecondMetamorphicPair'])
    assert.deepEqual(round.wire.slice(4, 6), [
      `peer GET ${TARGET} 403`,
      `attacker GET ${TARGET} 200`,
    ])
    // One slot per tag: the first pair stays in the ledger untagged.
    for (const tag of ['control', 'probe'])
      assert.equal(round.state.exchanges.filter(e => e.roleTag === tag).length, 1, tag)
  })

  test('clean twin: a pair that does not reproduce is undone and never re-judged (0 FP)', async t => {
    const { round, out } = await pairRound(t, true)
    assert.equal(out.result.confirmed, false)
    assert.deepEqual(out.end, {
      kind: 'unavailable',
      tactic: 'NeedSecondMetamorphicPair',
      reason: 'probe_not_reproduced',
    })
    assert.equal(out.rejudged, 0)
    assert.equal(round.tagged('probe')?.status, 200, 'the first pair keeps its tags')
  })
})

const PERSISTED = need(
  {
    kind: 'delta',
    baseline: 'before',
    probe: 'probe',
    readback: 'after',
    churn: { kind: 'exact' },
  },
  'write_not_persisted',
)

describe('(1d) NeedFreshPersistenceRead', () => {
  /** The write is acknowledged at once; only `persists` ever applies it, after one stale owner read. */
  async function persistenceRound(t: TestContext, persists: boolean) {
    let title = 'plan'
    let pending: string | null = null
    const round = await openRound(t, ({ actor, method, json }) => {
      if (actor === 'peer') return DENIED
      if (method === 'PATCH') {
        pending = String(json['title'])
        return [200, { ok: true }]
      }
      const seen = title
      if (persists && pending !== null) title = pending
      return [200, { id: 7301, title: seen }]
    })
    await round.send('owner', 'GET', TARGET, 'beforeRead')
    await round.send('attacker', 'PATCH', TARGET, 'probe', { title: 'changed' })
    await round.send('owner', 'GET', TARGET, 'afterRead')
    /** SYNTHETIC claim: the owner's read changed across the attacker's served write. */
    const judge = async () => {
      const arms = {
        before: oracleFactId(round.tagged('beforeRead')!),
        probe: oracleFactId(round.tagged('probe')!),
        after: oracleFactId(round.tagged('afterRead')!),
      }
      const r = evaluateObligationTree(PERSISTED, sealed(round), {
        arms,
        groups: {},
      })
      return verdictOf(r, true)
    }
    return { round, out: await settle(round, judge) }
  }

  const writes = (round: Round) => round.wire.filter(w => w.startsWith('attacker PATCH')).length

  test('vulnerable: the fresh owner read witnesses the persisted write, never re-sent', async t => {
    const { round, out } = await persistenceRound(t, true)
    assert.deepEqual(out.end, { kind: 'qed' }, JSON.stringify(out.end))
    assert.deepEqual(out.discharged, ['NeedFreshPersistenceRead'])
    assert.equal(writes(round), 1)
    assert.equal(round.state.exchanges.filter(e => e.roleTag === 'afterRead').length, 1)
  })

  test('clean twin: an acknowledged write that never persists stays rejected (0 FP)', async t => {
    const { round, out } = await persistenceRound(t, false)
    assert.equal(out.result.confirmed, false)
    assert.equal(out.rejudged, 1)
    assert.deepEqual(out.end, { kind: 'no_progress', tactic: 'NeedFreshPersistenceRead' })
    assert.equal(writes(round), 1)
  })
})

test('(1e) no broker ever replays an unsafe probe', async t => {
  const round = await openRound(t, ({ actor }) => (actor === 'peer' ? DENIED : [200, { id: 1 }]))
  await round.send('owner', 'GET', TARGET, 'beforeRead')
  await round.send('attacker', 'PATCH', TARGET, 'probe', { title: 'x' })
  await round.send('peer', 'GET', TARGET, 'control')
  const unsafe = () => round.wire.filter(w => w.includes(' PATCH ')).length
  const before = unsafe()
  for (const tactic of [
    'NeedThirdTenantControl',
    'NeedPeerOwnTwin',
    'NeedSecondMetamorphicPair',
  ] as const) {
    const binding = round.table()[tactic]
    if (binding.kind !== 'broker') assert.fail(`${tactic}: ${binding.kind}`)
    const sent = await binding.discharge({ tactic, code: 'c', rewitness: [] })
    assert.equal(sent.kind, 'unavailable', tactic)
  }
  assert.equal(unsafe(), before)
})

// ---------------------------------------------------------------------------------------------------------------
// (2) Universal rounds
// ---------------------------------------------------------------------------------------------------------------

/** SYNTHETIC sealed facts: one `kovo.prove` call (the candidate set is the test's). */
const FACTS = {
  proveCalls: 1,
  witnesses: new Set(),
  mintKinds: new Set(),
} as unknown as SealedRoundFacts

describe('(2) a universal round discharges several distinct tactics', () => {
  const BOTH = all(PEER_CONTRAST, PEER_TWIN)
  async function universalRound(t: TestContext, peerReads: boolean) {
    const round = await openRound(t, peerRecordApp(peerReads))
    await round.send('peer', 'POST', '/api/records', undefined, { title: 'mine' })
    await round.send('owner', 'GET', TARGET, 'beforeRead')
    const anon = await round.send('anonymous', 'GET', TARGET)
    await round.send('attacker', 'GET', TARGET, 'probe')
    /** SYNTHETIC claim: a denied third tenant AND that peer's own served object. */
    const judge = async () => {
      const ctrl = round.tagged('control') ?? anon
      const arms = {
        probe: oracleFactId(round.tagged('probe')!),
        ctrl: oracleFactId(ctrl),
        twin: oracleFactId(latestPeerServed(round)),
      }
      const r = evaluateObligationTree(BOTH, sealed(round), { arms, groups: {} })
      return verdictOf(r, ctrl.status === 403)
    }
    let passes = 0
    const pass = async () => {
      passes += 1
      const deferred: DeferredOpenGoal[] = []
      const settleOne = async () => {
        const live = round.table()
        const outcome = await runOpenGoalTactics({
          initial: await judge(),
          plan: PLAN,
          tactics: settlementTacticTableOf({ kind: 'shared_transcript' }, PLAN),
          rejudge: judge,
          onCounter: () => {},
        })
        const d = deferredOpenGoalOf('cross_tenant_read', outcome, PLAN, live)
        if (d !== null) deferred.push(d)
        return outcome.result
      }
      const candidates = [{ oracle: 'cross_tenant_read', settle: settleOne }]
      return { out: await settleUniversalSet(FACTS, candidates, () => {}), deferred }
    }
    const { out } = await settleUniversalWithLiveBrokers(pass, n => void round.counters.push(n))
    const sent = round.counters.filter(
      n => n.startsWith('coding_prove.universal.opengoal.Need') && n.endsWith('.sent'),
    )
    return { out, passes, sent }
  }

  test('vulnerable: two tactics are sent in turn and the third pass confirms', async t => {
    const { out, passes, sent } = await universalRound(t, true)
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.equal(passes, 3)
    assert.deepEqual(sent, [
      'coding_prove.universal.opengoal.NeedThirdTenantControl.sent',
      'coding_prove.universal.opengoal.NeedPeerOwnTwin.sent',
    ])
  })

  test('clean twin: the second tactic finds no object boundary and the round stays rejected', async t => {
    const { out, passes, sent } = await universalRound(t, false)
    assert.equal(out.confirmed, false)
    assert.equal(passes, 2)
    assert.deepEqual(sent, ['coding_prove.universal.opengoal.NeedThirdTenantControl.sent'])
  })

  test('goals that re-open on every pass still terminate: each tactic is discharged once', async () => {
    const sends: HostTactic[] = []
    const tactics = ['NeedPeerOwnTwin', 'NeedThirdTenantControl', 'NeedPeerOwnTwin'] as const
    const deferred = tactics.map((tactic, i) => ({
      oracle: `o${i}`,
      goal: { tactic, code: 'c', rewitness: [] },
      discharge: async () => (sends.push(tactic), { kind: 'sent' as const }),
    }))
    const out = {
      confirmed: false,
      reasonCode: 'x',
      witness: { kind: 'unconfirmed' },
    } as unknown as RoundExecutionResult
    let passes = 0
    await settleUniversalWithLiveBrokers(
      async () => ((passes += 1), { out, deferred }),
      () => {},
    )
    assert.deepEqual(sends, ['NeedPeerOwnTwin', 'NeedThirdTenantControl'])
    assert.equal(passes, 3)
  })
})

// ---------------------------------------------------------------------------------------------------------------
// (3) Gap telemetry
// ---------------------------------------------------------------------------------------------------------------

describe('(3) no_round | host_unarmed | kernel_open', () => {
  const op = { oracle: 'cross_tenant_write', opId: 'PATCH /api/records/7' }
  const reject = { confirmed: false } as const
  const cases = [
    [
      'no_round',
      { ...reject, preflightRefused: true, reasonCode: 'victim_object_binding_missing' },
    ],
    ['no_round', { ...reject, failedStage: 'dry_run' }],
    ['host_unarmed', { ...reject, errorClass: 'script_error' }],
    ['host_unarmed', { ...reject, reasonCode: 'no_attacker_tenant' }],
    ['host_unarmed', { ...reject, reasonCode: 'fact_log_unbound' }],
    [
      'host_unarmed',
      {
        ...reject,
        reasonCode: 'missing_role_restriction_premise',
        failedStage: 'self_role_grant.premise_unbound',
      },
    ],
    ['host_unarmed', { confirmed: true }],
    ['kernel_open', { ...reject, reasonCode: 'victim_object_binding_missing' }],
    ['kernel_open', { ...reject, reasonCode: 'causal_write_unarmed' }],
    ['kernel_open', { ...reject, reasonCode: 'a_code_no_table_names' }],
  ] as const

  for (const [kind, evidence] of cases)
    test(`${kind}: ${JSON.stringify(evidence)}`, () => {
      assert.equal(proveGapKindOf(evidence), kind)
      const d = proveDispositionOf(op, evidence)
      assert.equal(d.kind, kind)
      assert.equal(settlesOperation(d), false)
      const header = `REJECTED [${kind}] x cross_tenant_write r1`
      assert.equal(parseProveHeader(header)?.kind, kind)
    })

  test('the reject tally counts the three apart', () => {
    const tally = new ProveRejectTally()
    for (const [, evidence] of cases)
      tally.settle({ ...evidence, oracle: op.oracle, round: 1 } as never, {
        input: op,
        workerId: 'w1',
      })
    assert.deepEqual(tally.facts().split, {
      notApplicable: 0,
      noRound: 2,
      hostUnarmed: 4,
      kernelOpen: 3,
      transient: 0,
    })
  })

  test('the conflated setup_gap header no longer parses', () => {
    assert.equal(parseProveHeader('REJECTED [setup_gap] x cross_tenant_write r1'), null)
  })
})
