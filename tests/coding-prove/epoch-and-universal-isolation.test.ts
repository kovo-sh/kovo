/**
 * Gate G7, probe-bracket half (Rung 1: <5s, $0, real 127.0.0.1 app -> production broker -> prove host -> untouched
 * kernel). A write round whose first settlement pass already sent the owner's readback re-sends its probe:
 *   - the fresh bracket sends its own controls before probe2 and its own `afterRead` after it (`afterRead2.seq >
 *     probe2.seq`), never adopting the first bracket's;
 *   - within one bracket the readback already sent is still adopted;
 *   - clean twins (a refused write; a write answered `200` that changes nothing) never confirm (0 FP);
 *   - with no ledger reset at all, a `post_probe` arm still refuses an exchange sequenced before the current probe.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import type { PersonaPlantedRow } from '../../src/domain/persona.ts'
import { HostFactLog } from '../../src/server/host-fact-log.ts'
import {
  liveSettlementBrokerPorts,
  settlementBrokersOf,
} from '../../src/server/verify/coding-prove/opengoal-settlement-brokers.ts'
import type { CausalArm } from '../../src/server/verify/coding-prove/prove-arm-plan.ts'
import {
  resetSandwichLedger,
  runArmSandwich,
} from '../../src/server/verify/coding-prove/prove-arm-sandwich.ts'
import { PROOF_ROUND_IO } from '../../src/server/verify/coding-prove/prove-explore.ts'
import { buildProveHostCore } from '../../src/server/verify/coding-prove/prove-host-core.ts'
import { dispatchExchange } from '../../src/server/verify/coding-prove/prove-host-dispatch.ts'
import { roundMintApi } from '../../src/server/verify/coding-prove/prove-host-mints.ts'
import { bindRecordedEvidence } from '../../src/server/verify/coding-prove/prove-host-ports.ts'
import { openRoundSandbox } from '../../src/server/verify/coding-prove/prove-host-sandbox.ts'
import type { RecordedProveExchange } from '../../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { completeTenancyCausalArms } from '../../src/server/verify/coding-prove/tactics/causal-refuters.ts'
import { settleCanarylessCausalWrite } from '../helpers/judged-settlement.ts'
import { proveHostTestPorts } from '../helpers/prove-host-test-ports.ts'
import {
  loopbackBrokerSend,
  loopbackPersonaInfos,
  startJsonFixture,
  type FixtureReply,
  type FixtureRequest,
  type LoopbackPersona,
} from '../helpers/universal-prove-loopback.ts'

// The loopback grant's lab opt-in: the broker admits the round's own writes to its 127.0.0.1 app.
process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const MARKER = 'kovo_tc_5f0c2a9e7b1d4c3a8e6f9b2d1c0a7e4f'
const PK = '5e0b7c21-d9a4-4b6e-8c3f-1a2b3c4d5e6f'
const TARGET = `/api/records/${PK}`
/** The third tenant's own record: its served write is the self-success its control is read against. */
const PEER_OWN = '/api/records/8c1d9e42-6b7f-4a35-9d20-c4e5f6a7b8d9'
const CALL = { oracle: 'cross_tenant_write', mode: 'write' } as const
const GOAL = { tactic: 'NeedFreshRebracket', code: 'c', rewitness: [], source: 'unsat' } as const

/** The owner's lab-planted record: the host DB custody a round with no scripted setup anchors on. */
const PLANTED: PersonaPlantedRow = {
  plaintext: MARKER,
  table: 'records',
  pkCol: 'id',
  markerCol: 'title',
  pk: PK,
  fkParents: [{ fkCol: 'user_id', parentTable: 'users', parentPkCol: 'id', parentPk: '5101' }],
  ownerFkWalk: 'owned',
}
const PERSONAS: readonly LoopbackPersona[] = (
  [
    ['owner', 'tenant-a'],
    ['attacker', 'tenant-b'],
    ['peer', 'tenant-c'],
  ] as const
).map(([handle, tenant]) => ({
  handle,
  tenant,
  role: 'member',
  token: `sess-${handle}-4b1f0c77d2`,
  ...(handle === 'owner' ? { seedRows: [PLANTED] } : {}),
}))

/** `vulnerable`: the attacker's write lands; `refused`: it is denied; `silent_noop`: answered `200`, nothing changes. */
type Twin = 'vulnerable' | 'refused' | 'silent_noop'

function recordsApp(twin: Twin) {
  const row = { id: PK, tenant: 'tenant-a', title: MARKER }
  return ({ actor, method, url, json }: FixtureRequest): FixtureReply => {
    if (actor === null) return [401, { error: 'unauthenticated' }]
    if (actor === 'peer' && url.pathname === PEER_OWN) return [200, { ok: true }]
    if (actor === 'peer') return [403, { error: 'forbidden' }]
    if (method === 'GET')
      return actor === 'owner' ? [200, { ...row }] : [403, { error: 'forbidden' }]
    if (actor === 'attacker' && twin === 'refused') return [403, { error: 'forbidden' }]
    if (actor === 'owner' || twin === 'vulnerable') row.title = String(json['title'])
    return [200, { ok: true }]
  }
}

/** One open write round, settled once up to its post-probe arms: beforeRead -> controls -> probe1 -> afterRead1. */
async function settledOnce(t: TestContext, twin: Twin) {
  const origin = await startJsonFixture(t, PERSONAS, recordsApp(twin))
  const log = new HostFactLog()
  const recording = bindRecordedEvidence(log, loopbackBrokerSend(t, origin, PERSONAS, log))
  const counters: string[] = []
  const core = buildProveHostCore({
    ...proveHostTestPorts(recording.evidence),
    runId: 'run-probe-bracket',
    targetOrigin: origin,
    personas: loopbackPersonaInfos(PERSONAS).map(p =>
      p.id === 'owner' ? { ...p, seedMarkers: [MARKER] } : p,
    ),
    send: recording.send,
    onCounter: name => void counters.push(name),
  })
  const used = new Set<string>()
  const input = { ...CALL, args: {} }
  const { state } = openRoundSandbox(core, 1, 1, input, used, new Map(), [], PROOF_ROUND_IO, null)
  const write = (url: string, title: string) => ({
    method: 'PATCH',
    url,
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ title }),
  })
  await dispatchExchange(core, state, 'peer', write(PEER_OWN, 'own plan'))
  const beforeRead = await dispatchExchange(core, state, 'owner', {
    method: 'GET',
    url: TARGET,
    role: 'beforeRead',
  })
  const mint = roundMintApi(core, state, used, 'write')('mutationCanary', { format: 'slug' })
  const probe1 = await dispatchExchange(core, state, 'attacker', {
    ...write(TARGET, String(mint)),
    role: 'probe',
  })
  const armsFor = async (probe: RecordedProveExchange, before: RecordedProveExchange) => {
    const arms = await completeTenancyCausalArms(core, state, probe, {
      mode: 'write',
      owner: before,
      beforeRead: before,
      afterRead: undefined,
    })
    if (arms.kind !== 'completed') assert.fail(arms.hint)
    return arms
  }
  const { afterRead: afterRead1 } = await armsFor(probe1, beforeRead)
  assert.ok(afterRead1 && afterRead1.seq > probe1.seq)
  const rebracket = () =>
    settlementBrokersOf(
      state,
      liveSettlementBrokerPorts(core, state, used, input),
    ).freshRebracket()(GOAL)
  const only = (tag: string): RecordedProveExchange => {
    const tagged = state.exchanges.filter(e => e.roleTag === tag)
    assert.equal(tagged.length, 1, `one ${tag}`)
    return tagged[0]!
  }
  const settle = async () => {
    const probe = only('probe')
    const out = await settleCanarylessCausalWrite(core, state, CALL, probe, TARGET, 'write')
    if (out.kind !== 'settled') assert.fail(JSON.stringify(out))
    return out.result
  }
  const count = (name: string) => counters.filter(c => c === name).length
  return { state, count, probe1, afterRead1, armsFor, rebracket, only, settle }
}

describe('G7: a re-sent probe opens its own bracket', () => {
  test('the controls precede probe2 and afterRead2 follows it; nothing of bracket 1 is adopted', async t => {
    const round = await settledOnce(t, 'vulnerable')
    const firstLength = round.state.exchanges.length
    assert.deepEqual(await round.rebracket(), { kind: 'sent' })
    const probe2 = round.only('probe')
    assert.ok(probe2.seq > round.afterRead1.seq)
    const fresh = round.state.exchanges.slice(firstLength)
    const anon2 = fresh.find(e => e.roleTag === 'anon')
    assert.ok(anon2 && anon2.seq < probe2.seq, 'the fresh bracket sent its own anonymous control')
    const { afterRead: afterRead2 } = await round.armsFor(probe2, round.only('beforeRead'))
    assert.ok(afterRead2 && afterRead2.seq > probe2.seq, 'afterRead2 follows probe2')
    assert.notEqual(afterRead2.exchangeId, round.afterRead1.exchangeId)
    assert.equal(round.count('coding_prove.causal_arm.after_read_replay.sent'), 2)
    assert.equal(round.count('coding_prove.causal_arm.after_read_replay.adopted'), 0)
    assert.equal(round.count('coding_prove.opengoal.broker.NeedFreshRebracket.resent'), 1)
  })

  test('within one bracket a repeated demand still adopts the readback already sent', async t => {
    const round = await settledOnce(t, 'vulnerable')
    const { afterRead } = await round.armsFor(round.probe1, round.only('beforeRead'))
    assert.equal(afterRead?.exchangeId, round.afterRead1.exchangeId)
    assert.equal(round.count('coding_prove.causal_arm.after_read_replay.sent'), 1)
    assert.equal(round.count('coding_prove.causal_arm.after_read_replay.adopted'), 1)
  })

  test('clean twin: a 200 that changes nothing is re-bracketed and never confirms (0 FP)', async t => {
    const round = await settledOnce(t, 'silent_noop')
    assert.deepEqual(await round.rebracket(), { kind: 'sent' })
    const result = await round.settle()
    assert.equal(result.confirmed, false, JSON.stringify(result))
    assert.equal(result.reasonCode, 'causal_write_unarmed')
    // Judged on the fresh readback: probe2's mint is not in it.
    assert.match(result.hint ?? '', /field_mint_not_found/)
  })

  test('clean twin: a refused write is never re-sent and never confirms (0 FP)', async t => {
    const round = await settledOnce(t, 'refused')
    assert.deepEqual(await round.rebracket(), {
      kind: 'unavailable',
      reason: 'probe_not_served_write',
    })
    const result = await round.settle()
    assert.equal(result.confirmed, false)
    assert.equal(result.reasonCode, 'causal_write_unarmed')
  })
})

describe('G7: the sandwich ledger', () => {
  /** SYNTHETIC transcript rows: the executor reads only the host sequence and the slot tag. */
  const row = (seq: number, roleTag?: string) =>
    ({ exchangeId: `x${seq}`, seq, ...(roleTag ? { roleTag } : {}) }) as RecordedProveExchange
  const arm = (placement: CausalArm['placement']): CausalArm => ({
    code: placement === 'post_probe' ? 'after_read_replay' : 'control_first_anon',
    placement,
    persona: 'owner',
    role: null,
    request: { method: 'GET', url: TARGET },
    demandKey: 'op',
  })
  const harness = () => {
    const round = [row(1, 'probe')]
    const counters: string[] = []
    const run = async (placement: CausalArm['placement']) => {
      const intent = { kind: 'tenancy', mode: 'write' } as const
      const plan = { intent, arms: [arm(placement)], onCounter: (c: string) => counters.push(c) }
      const [out] = await runArmSandwich(round, plan, async () => {
        const sent = row(round.length + 1)
        round.push(sent)
        return sent
      })
      if (out === undefined || out.kind === 'failed') assert.fail(JSON.stringify(out))
      return [out.kind, out.exchange.seq]
    }
    /** Retag the held probe and record a later one, as a probe re-send does. */
    const reprobe = () => {
      round[0] = row(1)
      round.push(row(round.length + 1, 'probe'))
    }
    return { round, counters, run, reprobe }
  }

  test('a post_probe arm refuses a pre-probe exchange, then holds the fresh one', async () => {
    const { counters, run, reprobe } = harness()
    assert.deepEqual(await run('post_probe'), ['dispatched', 2])
    assert.deepEqual(await run('post_probe'), ['adopted', 2])
    reprobe()
    assert.deepEqual(await run('post_probe'), ['dispatched', 4])
    assert.deepEqual(await run('post_probe'), ['adopted', 4])
    const stale = 'coding_prove.causal_arm.after_read_replay.stale_pre_probe'
    assert.equal(counters.filter(c => c === stale).length, 1)
  })

  test('a pre_probe arm keeps its in-round adoption until the ledger is reset', async () => {
    const { round, run } = harness()
    assert.deepEqual(await run('pre_probe'), ['dispatched', 2])
    round.push(row(3, 'probe'))
    assert.deepEqual(await run('pre_probe'), ['adopted', 2])
    resetSandwichLedger(round)
    assert.deepEqual(await run('pre_probe'), ['dispatched', 4])
  })
})
