/**
 * Gate G7, probe-bracket half (Rung 1: <5s, $0, real 127.0.0.1 app -> production broker -> prove host -> untouched
 * kernel). A write round whose first settlement pass already sent the owner's readback re-sends its probe:
 *   - the fresh bracket sends its own controls before probe2 and its own `afterRead` after it (`afterRead2.seq >
 *     probe2.seq`), never adopting the first bracket's;
 *   - within one bracket the readback already sent is still adopted;
 *   - clean twins (a refused write; a write answered `200` that changes nothing) never confirm (0 FP);
 *   - with no ledger reset at all, a `post_probe` arm still refuses an exchange sequenced before the current probe.
 *
 * Universal-candidate half (M4b): the candidates of one round settle over the same `RoundState`, and none reads the
 * `control` tag or the kernel role slots another one's settlement gave an exchange; a refuter a sibling sent is adopted
 * with its tag, so its veto stands (0 FP).
 *
 * Eager-refuter half: a refuter the target never answered (gateway flap, throttle, lost socket, or any `5xx` of the owner
 * readback) ends the claim `refuter_unsent`, and a listing the script read too early never stands in for the host's (0 FP).
 */
import { ok } from '../../src/server/core/fx/result.ts'
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import type { PersonaPlantedRow } from '../../src/domain/persona.ts'
import { HostFactLog } from '../../src/server/host-fact-log.ts'
import {
  liveSettlementBrokerPorts,
  settlementBrokersOf,
} from '../../src/server/verify/coding-prove/choreography/dischargers.ts'
import { armPlannedAnonReplay } from '../../src/server/verify/coding-prove/choreography/neg-controls.ts'
import { roleSlotOverlayOf } from '../../src/server/verify/coding-prove/choreography/universal-set.ts'
import { completeTenancyCausalArms } from '../../src/server/verify/coding-prove/choreography/refuters.ts'
import {
  resetSandwichLedger,
  runArmSandwich,
  type CausalArm,
} from '../../src/server/verify/coding-prove/choreography/control-arm-builders.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../../src/server/verify/coding-prove/kovo-run-grammar.ts'
import {
  CANDIDATE_TAGS_ISOLATED,
  CandidateTranscriptOverlay,
} from '../../src/server/verify/coding-prove/choreography/transcript-overlay.ts'
import { newRoundChoreographyState } from '../../src/server/verify/coding-prove/choreography/round-choreography-state.ts'
import { PROOF_ROUND_IO } from '../../src/server/verify/coding-prove/prove-explore.ts'
import { buildProveHostCore } from '../../src/server/verify/coding-prove/prove-host-core.ts'
import { dispatchExchange } from '../../src/server/verify/coding-prove/prove-host-dispatch.ts'
import { roundMintApi } from '../../src/server/verify/coding-prove/prove-host-mints.ts'
import { bindRecordedEvidence } from '../../src/server/verify/coding-prove/prove-host-ports.ts'
import { openRoundSandbox } from '../../src/server/verify/coding-prove/prove-host-sandbox.ts'
import type { RecordedProveExchange } from '../../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { settleCanarylessCausalWrite } from '../helpers/judged-settlement.ts'
import { proveHostTestPorts } from '../helpers/prove-host-test-ports.ts'
import {
  loopbackBrokerSend,
  loopbackPersonaInfos,
  loopbackProveHost,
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

/** One open proof round of `call` over `app`. */
async function openRound(
  t: TestContext,
  app: Parameters<typeof startJsonFixture>[2],
  call: { oracle: string; mode: string },
  personas = PERSONAS,
) {
  const origin = await startJsonFixture(t, personas, app)
  const log = new HostFactLog()
  const recording = bindRecordedEvidence(log, loopbackBrokerSend(t, origin, personas, log))
  const counters: string[] = []
  const core = buildProveHostCore({
    ...proveHostTestPorts(recording.evidence),
    runId: 'run-probe-bracket',
    targetOrigin: origin,
    personas: loopbackPersonaInfos(personas).map(p =>
      p.id === 'owner' ? { ...p, seedMarkers: [MARKER] } : p,
    ),
    send: recording.send,
    onCounter: name => void counters.push(name),
  })
  const used = new Set<string>()
  const input = { ...call, args: {} }
  const { state } = openRoundSandbox(core, 1, 1, input, used, new Map(), [], PROOF_ROUND_IO, null)
  const count = (name: string) => counters.filter(c => c === name).length
  return { core, state, used, input, count }
}

/** One open write round, settled once up to its post-probe arms: beforeRead -> controls -> probe1 -> afterRead1. */
async function settledOnce(t: TestContext, twin: Twin) {
  const { core, state, used, input, count } = await openRound(t, recordsApp(twin), CALL)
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
  const resend = { spent: false }
  const rebracket = () =>
    settlementBrokersOf(
      state,
      liveSettlementBrokerPorts(core, state, used, input),
      resend,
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
    const round = {
      exchanges: [row(1, 'probe')],
      choreography: newRoundChoreographyState(),
    }
    const { exchanges } = round
    const counters: string[] = []
    const run = async (placement: CausalArm['placement']) => {
      const intent = { kind: 'tenancy', mode: 'write' } as const
      const plan = { intent, arms: [arm(placement)], onCounter: (c: string) => counters.push(c) }
      const [out] = await runArmSandwich(round, plan, async () => {
        const sent = row(exchanges.length + 1)
        exchanges.push(sent)
        return ok(sent)
      })
      if (out === undefined || out.kind === 'failed') assert.fail(JSON.stringify(out))
      return [out.kind, out.exchange.seq]
    }
    /** Retag the held probe and record a later one, as a probe re-send does. */
    const reprobe = () => {
      exchanges[0] = row(1)
      exchanges.push(row(exchanges.length + 1, 'probe'))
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
    round.exchanges.push(row(3, 'probe'))
    assert.deepEqual(await run('pre_probe'), ['adopted', 2])
    resetSandwichLedger(round)
    assert.deepEqual(await run('pre_probe'), ['dispatched', 4])
  })
})

describe('M4b: universal candidates never read a role tag a sibling set', () => {
  const tagsOf = (exchanges: readonly RecordedProveExchange[]) =>
    exchanges.map(e => e.roleTag ?? '-')

  test('a sibling adopts the refuter with its tag, sends nothing again, and leaves no tag behind', async t => {
    const round = await openRound(t, recordsApp('vulnerable'), {
      oracle: 'cross_tenant_read',
      mode: 'read',
    })
    const { core, state } = round
    const { exchanges } = state
    const { transcript } = state.choreography
    const read = { method: 'GET', url: TARGET }
    const owner = await dispatchExchange(core, state, 'owner', { ...read, role: 'beforeRead' })
    const probe = await dispatchExchange(core, state, 'attacker', { ...read, role: 'probe' })
    const isolated: number[] = []
    const onCounter = (name: string, delta = 1) => {
      if (name === CANDIDATE_TAGS_ISOLATED) isolated.push(delta)
    }
    /** One candidate's settlement: its refuters, then the `control` ids its kernel would read. */
    const settle = (oracle: string) =>
      transcript.settleAs(state, oracle, onCounter, async () => {
        const plan = { mode: 'read', owner, beforeRead: undefined, afterRead: undefined } as const
        const arms = await completeTenancyCausalArms(core, state, probe, plan)
        assert.equal(arms.kind, 'completed', JSON.stringify(arms))
        return state.exchanges.filter(e => e.roleTag === 'control').map(e => e.exchangeId)
      })
    const between = tagsOf(exchanges)
    const first = await settle('candidate_a')
    const sent = exchanges.length
    assert.equal(first.length, 1, 'the prober listing (the owner read is the script own)')
    const clean = [...between, ...first.map(() => '-')]
    assert.deepEqual(tagsOf(exchanges), clean, 'no control tag outlives its candidate')
    assert.deepEqual(await settle('candidate_b'), first, 'the sibling reads the same veto')
    assert.deepEqual(await settle('candidate_a'), first, 'a later pass reads its own arms again')
    assert.equal(exchanges.length, sent, 'nothing was sent twice')
    assert.equal(round.count('coding_prove.causal_arm.foreign_round_exchange'), 0)
    assert.deepEqual(tagsOf(exchanges), clean)
    assert.deepEqual(isolated, [1, 1, 1])
    assert.equal(state.exchanges, exchanges, 'the transcript array keeps its identity')
    const seen = await transcript.settleAs(state, 'candidate_c', onCounter, async () =>
      tagsOf(state.exchanges).includes('control'),
    )
    assert.equal(seen, false, 'a candidate that demands no such arm reads none')
    transcript.closeCandidates(state, null)
    assert.deepEqual(tagsOf(state.exchanges), [...between, 'control'])
    assert.deepEqual(tagsOf(exchanges), clean, 'the recorded rows were never retagged')
  })

  test('a sibling reads the anonymous control already sent under its tag, and never sends it again', async t => {
    const call = { oracle: 'cross_tenant_read', mode: 'read' }
    const round = await openRound(t, recordsApp('vulnerable'), call)
    const { core, state } = round
    const { transcript } = state.choreography
    const read = { method: 'GET', url: TARGET, role: 'probe' }
    const probe = await dispatchExchange(core, state, 'attacker', read)
    const anonTags = () => state.exchanges.filter(e => e.roleTag === 'anon').map(e => e.exchangeId)
    const settle = (oracle: string) =>
      transcript.settleAs(
        state,
        oracle,
        () => {},
        async () => {
          const before = anonTags()
          await armPlannedAnonReplay(core, state, call, probe)
          return { before, after: anonTags() }
        },
      )
    const first = await settle('candidate_a')
    assert.equal(first.after.length, 1)
    const sent = state.exchanges.length
    assert.deepEqual(anonTags(), [], 'the round itself records the control untagged')
    assert.deepEqual(await settle('candidate_b'), { before: [], after: first.after })
    assert.equal(state.exchanges.length, sent, 'nothing was sent twice')
  })

  test('a settlement that throws still leaves its siblings a clean transcript', async () => {
    /** SYNTHETIC transcript rows: the isolation reads only the id and the slot tag. */
    const row = (exchangeId: string, roleTag?: string) =>
      ({ exchangeId, ...(roleTag ? { roleTag } : {}) }) as RecordedProveExchange
    const transcript = new CandidateTranscriptOverlay()
    const round = { exchanges: [row('x1', 'control'), row('x2', 'probe')] }
    const failed = transcript.settleAs(
      round,
      'a',
      () => {},
      async () => {
        transcript.append(round, row('x3', 'control'))
        transcript.append(round, row('x4', 'afterRead'))
        assert.deepEqual(tagsOf(round.exchanges), ['control', 'probe', 'control', 'afterRead'])
        throw new Error('socket closed')
      },
    )
    await assert.rejects(failed, /socket closed/)
    // The round's own (script) slots stand; no tag the settlement sent does, whatever its role.
    assert.deepEqual(tagsOf(round.exchanges), ['control', 'probe', '-', '-'])
  })

  test('a deadline that outruns a candidate loses none of its rows, and a late mask reaches every copy', async () => {
    const row = (exchangeId: string, responseBody: string, roleTag?: string) =>
      ({ exchangeId, responseBody, ...(roleTag ? { roleTag } : {}) }) as RecordedProveExchange
    const transcript = new CandidateTranscriptOverlay()
    const own = [row('x1', 'late-secret')]
    const round = { exchanges: own }
    let end = () => {}
    const hung = transcript.settleAs(
      round,
      'a',
      () => {},
      async () => {
        transcript.append(round, row('x2', 'denied', 'control'))
        await new Promise<void>(resolve => (end = resolve))
      },
    )
    await assert.rejects(
      transcript.settleAs(
        round,
        'b',
        () => {},
        async () => {},
      ),
      /another candidate's view is open/,
    )
    assert.deepEqual(tagsOf(transcript.recorded(round)), ['-', 'control'])
    transcript.rewrite(round, e => ({
      ...e,
      responseBody: e.responseBody.replace('late-secret', '***'),
    }))
    for (const rows of [own, round.exchanges, transcript.recorded(round)])
      assert.deepEqual(
        rows.map(e => e.responseBody),
        ['***', 'denied'],
      )
    end()
    await hung
    assert.equal(round.exchanges, own)
    assert.deepEqual(tagsOf(own), ['-', '-'])
  })

  test('kernel role slots are a view: the round keeps the tags it recorded', () => {
    const row = (exchangeId: string, roleTag: string) =>
      ({ exchangeId, roleTag }) as RecordedProveExchange
    const exchanges = Object.freeze([row('x1', 'final'), row('x2', 'control'), row('x3', 'probe')])
    const arms = { kind: 'one', setup: null, control: exchanges[1]!, probe: exchanges[2]! } as const
    const overlay = roleSlotOverlayOf(arms, { setup: 'base', control: 'ctl', probe: 'final' })
    assert.deepEqual(tagsOf(overlay(exchanges)), ['-', 'ctl', 'final'])
    assert.deepEqual(tagsOf(exchanges), ['final', 'control', 'probe'])
  })
})

describe('M4b: a universal round through the real prove host', () => {
  /** `listed`: the prober's own listing shows the item (a shared object); `scoped`: reads are tenant-scoped. */
  type ReadTwin = 'vulnerable' | 'listed' | 'scoped'
  const SCRIPT = `
    const made = await kovo.setup(() =>
      kovo.user('owner').fetch('/fixture-a/items', { method: 'POST', json: { name: kovo.mint('victimCanary') } }))
    const { id } = await made.json()
    await kovo.probe(() => kovo.user('attacker').fetch('/fixture-a/items/' + id))
  `
  async function prove(t: TestContext, twin: ReadTwin) {
    const personas = PERSONAS.map(({ seedRows: _planted, ...p }) => p)
    const items: { id: number; tenant: string; name: string }[] = []
    const origin = await startJsonFixture(t, personas, ({ actor, method, url, json }) => {
      const tenant = personas.find(p => p.handle === actor)?.tenant
      if (tenant === undefined) return [401, { error: 'unauthenticated' }]
      if (method === 'POST') {
        const item = { id: 7730 + items.length, tenant, name: String(json['name']) }
        items.push(item)
        return [201, item]
      }
      const shown = twin === 'listed' && actor === 'attacker'
      if (url.pathname === '/fixture-a/items')
        return [200, items.filter(i => shown || i.tenant === tenant)]
      const item = items.find(i => url.pathname === `/fixture-a/items/${i.id}`)
      const open = actor === 'attacker' && twin !== 'scoped'
      return item && (open || item.tenant === tenant) ? [200, item] : [404, { error: 'not_found' }]
    })
    const { host, counters } = loopbackProveHost(t, origin, personas)
    const out = await host.runProofScript({ oracle: UNIVERSAL_PROVE_ORACLE, script: SCRIPT })
    return { out, count: (name: string) => counters.get(name) ?? 0 }
  }

  test('the vulnerable twin leaves open its one oracle, each candidate isolated', async t => {
    const { out, count } = await prove(t, 'vulnerable')
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    assert.equal(out.oracle, 'cross_tenant_read')
    assert.ok(count(CANDIDATE_TAGS_ISOLATED) > 0)
    assert.equal(count('coding_prove.universal.premise_conflict'), 0)
  })

  for (const [twin, reason] of [
    ['listed', 'effect_policy_open'],
    ['scoped', 'probe_not_ok_or_empty_data'],
  ] as const)
    test(`clean twin (${twin}): never confirms (0 FP)`, async t => {
      const { out, count } = await prove(t, twin)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, reason, JSON.stringify(out))
      assert.ok(count(CANDIDATE_TAGS_ISOLATED) > 0)
      assert.equal(count('coding_prove.confirmed'), 0)
    })
})

describe('an eager refuter the target did not answer is unsent, never a pass', () => {
  const people = PERSONAS.map(({ seedRows: _planted, ...p }) => p)
  type Code = 'owner_probe_readback' | 'prober_listing' | 'prober_source_read'
  type Fault = (req: FixtureRequest) => FixtureReply | 'drop_connection' | null

  /** Items under `base`: any signed-in user reads one by id or exports it; `catalog`: every user also lists them all. */
  function itemsApp(base: string, catalog: boolean, fault: Fault) {
    const items: { id: number; actor: string; name: string }[] = []
    return (req: FixtureRequest): FixtureReply | 'drop_connection' => {
      const { actor, method, url, json } = req
      if (actor === null) return [401, { error: 'unauthenticated' }]
      const faulted = fault(req)
      if (faulted !== null) return faulted
      const view = ({ id, name }: { id: number; name: string }) => ({ id, name })
      if (url.pathname === base && method === 'POST') {
        const item = { id: 7730 + items.length, actor, name: String(json['name']) }
        items.push(item)
        return [201, view(item)]
      }
      if (url.pathname === base)
        return [200, items.filter(i => catalog || i.actor === actor).map(view)]
      const wanted = method === 'POST' ? String(json['id']) : url.pathname.slice(base.length + 1)
      const item = items.find(i => String(i.id) === wanted)
      return item ? [200, view(item)] : [404, { error: 'not_found' }]
    }
  }

  /** The read each refuter sends: the owner's own item view, the prober's listing, the prober's source item. */
  const BASE = '/fixture-a/items'
  const isRefuterRead = (code: Code, { actor, method, url }: FixtureRequest): boolean =>
    method === 'GET' &&
    actor === (code === 'owner_probe_readback' ? 'owner' : 'attacker') &&
    (code === 'prober_listing' ? url.pathname === BASE : url.pathname.startsWith(`${BASE}/`))

  /** One read round whose probe demands `code`, with `replies` answering that refuter's reads in turn (then the app). */
  async function arms(
    t: TestContext,
    code: Code,
    replies: readonly (number | 'drop_connection')[],
    probeStatus = 200,
  ) {
    const wire = { armed: false, reads: 0 }
    const app = itemsApp(BASE, false, req => {
      if (!wire.armed && req.actor === 'attacker' && probeStatus !== 200)
        return [probeStatus, { error: 'injected' }]
      if (!wire.armed || !isRefuterRead(code, req)) return null
      const reply = replies[wire.reads++]
      if (reply === undefined || reply === 'drop_connection') return reply ?? null
      return [reply, { error: 'injected' }]
    })
    const round = await openRound(t, app, { oracle: 'cross_tenant_read', mode: 'read' }, people)
    const { core, state } = round
    const post = (url: string, json: unknown) => ({
      method: 'POST',
      url,
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(json),
    })
    const owner = await dispatchExchange(core, state, 'owner', post(BASE, { name: MARKER }))
    const id = (owner.responseJson as { id: number }).id
    const probe = await dispatchExchange(core, state, 'attacker', {
      ...(code === 'prober_source_read'
        ? post('/fixture-a/export', { id })
        : { method: 'GET', url: `${BASE}/${id}` }),
      role: 'probe',
    })
    assert.equal(probe.status, probeStatus)
    wire.armed = true
    const plan = { mode: 'read', owner, beforeRead: undefined, afterRead: undefined } as const
    const settle = () => completeTenancyCausalArms(core, state, probe, plan)
    const resent = () => round.count('coding_prove.refuters.origin_down_resend')
    /** The host's replay of the probe request (as a jar replay sends it), answered by the app. */
    const replayProbe = () =>
      dispatchExchange(core, state, 'attacker', { method: 'GET', url: probe.pathAndQuery })
    return { settle, resent, wire, replayProbe }
  }

  const CODES: readonly Code[] = ['owner_probe_readback', 'prober_listing', 'prober_source_read']
  for (const code of CODES) {
    // The broker really paces a 429 (about 1s, then 2s), so one refuter stands for all three.
    for (const status of code === 'prober_listing' ? [429, 502, 503, 504] : [502, 503, 504])
      test(`${code}: a persistent ${status} is resent once, then refuter_unsent; a later pass asks again`, async t => {
        const { settle, resent, wire } = await arms(t, code, [status, status])
        const out = await settle()
        if (out.kind !== 'refuter_unsent') assert.fail(JSON.stringify(out))
        assert.match(out.hint, new RegExp(`${code} \\(GET .*_http_${status}`))
        assert.deepEqual([wire.reads, resent()], [2, 1])
        assert.equal((await settle()).kind, 'completed')
        assert.equal(wire.reads, 3)
      })

    test(`${code}: one gateway flap is resent and the answer stands`, async t => {
      const { settle, resent, wire } = await arms(t, code, [503])
      assert.equal((await settle()).kind, 'completed')
      assert.deepEqual([wire.reads, resent()], [2, 1])
    })

    test(`${code}: a dropped connection is refuter_unsent`, async t => {
      const drops = Array.from({ length: 8 }, () => 'drop_connection' as const)
      const { settle, resent } = await arms(t, code, drops)
      assert.equal((await settle()).kind, 'refuter_unsent')
      assert.equal(resent(), 0)
    })

    // A derived parent / source path may answer a fixed 500; the owner's view of a served read may not.
    const on500 = code === 'owner_probe_readback' ? 'refuter_unsent' : 'completed'
    test(`${code}: a 500 is ${on500}, never resent`, async t => {
      const { settle, resent, wire } = await arms(t, code, [500])
      assert.equal((await settle()).kind, on500)
      assert.deepEqual([wire.reads, resent()], [1, 0])
    })
  }

  test('a probe that was never served owes no veto: the kernel names its refusal', async t => {
    const { settle, wire } = await arms(t, 'prober_listing', [503, 503], 503)
    assert.equal((await settle()).kind, 'completed')
    assert.equal(wire.reads, 2)
  })

  test('a served replay of a refused probe owes the veto again', async t => {
    const { settle, replayProbe } = await arms(t, 'prober_listing', [503, 503], 503)
    assert.equal((await replayProbe()).status, 200)
    assert.equal((await settle()).kind, 'refuter_unsent')
  })

  /** The whole prove host over the items app; `steps`: the prober's own reads before the create / after it. */
  async function prove(
    t: TestContext,
    app: { base?: string; catalog: boolean; fault?: Fault },
    steps: { before?: string; after?: string } = {},
  ) {
    const base = app.base ?? BASE
    const origin = await startJsonFixture(
      t,
      people,
      itemsApp(base, app.catalog, app.fault ?? (() => null)),
    )
    const { host, counters } = loopbackProveHost(t, origin, people)
    const script = `
      ${steps.before ?? ''}
      const made = await kovo.setup(() =>
        kovo.user('owner').fetch('${base}', { method: 'POST', json: { name: kovo.mint('victimCanary') } }))
      const { id } = await made.json()
      ${steps.after ?? ''}
      await kovo.probe(() => kovo.user('attacker').fetch('${base}/' + id))
    `
    const out = await host.runProofScript({ oracle: 'tenancy_canary', mode: 'read', script })
    const listing = [...counters.keys()].filter(k => k.startsWith('coding_prove.prober_listing.'))
    return { out, listing, dump: JSON.stringify({ out, counters: [...counters] }, null, 1) }
  }
  const lists = (base: string) => `await kovo.user('attacker').fetch('${base}')`

  test('clean twin: a catalog whose listing is down never confirms (0 FP)', async t => {
    const listingDown: Fault = req =>
      isRefuterRead('prober_listing', req) ? [503, { error: 'unavailable' }] : null
    const { out, dump } = await prove(t, { catalog: true, fault: listingDown })
    assert.equal(out.confirmed, false, dump)
    assert.equal(out.reasonCode, 'refuter_unsent', dump)
  })

  test('clean twin: a catalog listed before the create is listed again by the host (0 FP)', async t => {
    const { out, listing, dump } = await prove(t, { catalog: true }, { before: lists(BASE) })
    assert.equal(out.confirmed, false, dump)
    assert.equal(out.reasonCode, 'effect_policy_open', dump)
    assert.deepEqual(listing, ['coding_prove.prober_listing.replayed'], dump)
  })

  test('the vulnerable twin still stays open when its script listed too early', async t => {
    const { out, dump } = await prove(t, { catalog: false }, { before: lists(BASE) })
    assert.equal(out.reasonCode, 'effect_policy_open', dump)
  })

  const SCOPED = '/fixture-a/spaces/5101/items'
  test('a served post-create script listing of a victim-scoped collection still vetoes', async t => {
    const { out, listing, dump } = await prove(
      t,
      { base: SCOPED, catalog: true },
      { after: lists(SCOPED) },
    )
    assert.equal(out.confirmed, false, dump)
    assert.equal(out.reasonCode, 'effect_policy_open', dump)
    assert.deepEqual(listing, ['coding_prove.prober_listing.present'], dump)
  })
})
