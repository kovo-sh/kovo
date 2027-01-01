/**
 * EFP W0 (Rung 1: <5s, $0, pure host state): the candidates of one universal round never share settlement traffic, each
 * keeps its own tactic ledger, sends run read-only -> mutating -> terminal, and a two-round proof keeps exactly the kernel
 * identities both rounds confirmed.
 *
 * SYNTHETIC rows and verdicts throughout: the overlay reads only ids and slot tags, the loop only goals and bindings.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { AutoArmerPlan } from '../../src/server/verify/coding-prove/choreography/arm-plan.ts'
import {
  type ConfirmedClaim,
  principalPremiseOf,
  resolveConfirmedSet,
  resolveRound,
} from '../../src/server/verify/coding-prove/choreography/multi-oracle-resolution.ts'
import {
  type DischargerBinding,
  type DischargerTable,
  runOpenGoalTactics,
  type SettledCandidate,
  type SettlementBrokers,
  settlementTacticTableOf,
  type TacticRefusalCode,
  tacticsInView,
} from '../../src/server/verify/coding-prove/choreography/spine.ts'
import { CandidateTranscriptOverlay } from '../../src/server/verify/coding-prove/choreography/transcript-overlay.ts'
import { retagRecordedExchange } from '../../src/server/verify/coding-prove/prove-recorded-wire-body.ts'
import type { RecordedProveExchange } from '../../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundExecutionResult } from '../../src/server/verify/coding-prove/prove-round-state.ts'

const row = (exchangeId: string, roleTag?: string, responseBody = '') =>
  ({ exchangeId, responseBody, ...(roleTag ? { roleTag } : {}) }) as RecordedProveExchange
const tagsOf = (xs: readonly RecordedProveExchange[]) =>
  xs.map(e => `${e.exchangeId}:${e.roleTag ?? '-'}`)

describe('settlement traffic is isolated per candidate, whatever its role', () => {
  const open = () => {
    const overlay = new CandidateTranscriptOverlay()
    const round = { exchanges: [row('s1', 'beforeRead'), row('s2', 'probe')] }
    const as = <R>(candidate: string, body: () => R | Promise<R>) =>
      overlay.settleAs(
        round,
        candidate,
        () => {},
        async () => body(),
      )
    return { overlay, round, as }
  }
  const SCRIPT = ['s1:beforeRead', 's2:probe']

  for (const role of ['control', 'anon', 'afterRead', 'beforeRead', 'probe', 'setup'])
    test(`a sibling sees a \`${role}\` row as untagged traffic, never as its own arm`, async () => {
      const { overlay, round, as } = open()
      await as('a', () => overlay.append(round, row('h1', role)))
      assert.deepEqual(await as('b', () => tagsOf(round.exchanges)), [...SCRIPT, 'h1:-'])
      assert.deepEqual(await as('a', () => tagsOf(round.exchanges)), [...SCRIPT, `h1:${role}`])
      assert.deepEqual(tagsOf(round.exchanges), [...SCRIPT, 'h1:-'])
      assert.ok(overlay.isSettlementSent('h1'))
      assert.ok(!overlay.isSettlementSent('s2'))
    })

  test('a re-sent probe replaces the script probe for its own candidate alone, across passes', async () => {
    const { overlay, round, as } = open()
    await as('a', () => {
      const probe = round.exchanges[1]!
      overlay.replace(round, probe, retagRecordedExchange(probe))
      overlay.append(round, row('h1', 'probe'))
    })
    assert.deepEqual(await as('b', () => tagsOf(round.exchanges)), [...SCRIPT, 'h1:-'])
    assert.deepEqual(await as('a', () => tagsOf(round.exchanges)), [
      's1:beforeRead',
      's2:-',
      'h1:probe',
    ])
  })

  test('a demanded arm is adopted with its tag; a row no settlement sent is not', async () => {
    const { overlay, round, as } = open()
    const [readback, anon] = [row('h1', 'afterRead'), row('h2', 'anon')]
    await as('a', () => [readback, anon].forEach(e => overlay.append(round, e)))
    const seen = await as('b', () => {
      assert.ok(overlay.adopt(round, readback))
      overlay.adoptSent(round, round.exchanges)
      assert.ok(!overlay.adopt(round, row('other-round', 'afterRead')))
      return tagsOf(round.exchanges)
    })
    assert.deepEqual(seen, [...SCRIPT, 'h1:afterRead', 'h2:anon'])
    assert.deepEqual(await as('c', () => tagsOf(round.exchanges)), [...SCRIPT, 'h1:-', 'h2:-'])
  })

  test('a late secret mask reaches the tagged copy a later pass or a sibling reads', async () => {
    const { overlay, round, as } = open()
    const sent = row('h1', 'afterRead', 'late-secret')
    await as('a', () => overlay.append(round, sent))
    overlay.rewrite(round, e => ({ ...e, responseBody: e.responseBody.replace('late', 'x') }))
    const bodies = () => round.exchanges.map(e => e.responseBody).join()
    assert.equal(await as('a', bodies), ',,x-secret')
    assert.equal(await as('b', () => (overlay.adopt(round, sent), bodies())), ',,x-secret')
  })

  test('the closed round reads as its standing candidate did and never shows two probes', async () => {
    const twice = async (standing: string | null) => {
      const { overlay, round, as } = open()
      for (const [candidate, n] of [
        ['a', 1],
        ['b', 2],
      ] as const)
        await as(candidate, () => {
          const probe = round.exchanges[1]!
          overlay.replace(round, probe, retagRecordedExchange(probe))
          overlay.append(round, row(`p${n}`, 'probe'))
          overlay.append(round, row(`c${n}`, 'control'))
        })
      overlay.closeCandidates(round, standing)
      assert.equal(overlay.recorded(round), round.exchanges)
      return tagsOf(round.exchanges).slice(1)
    }
    assert.deepEqual(await twice('b'), ['s2:-', 'p1:-', 'c1:control', 'p2:probe', 'c2:control'])
    assert.deepEqual(await twice('a'), ['s2:-', 'p1:probe', 'c1:control', 'p2:-', 'c2:control'])
    assert.deepEqual(await twice(null), ['s2:probe', 'p1:-', 'c1:control', 'p2:-', 'c2:control'])
  })
})

describe('the tactic loop: one ledger per candidate, read-only before mutating before terminal', () => {
  const plan = (mode: string) =>
    ({
      kind: 'resolved',
      route: { canonical: 'cross_tenant_write', settlement: 'cross_tenant_write' },
      mode,
      anonControl: { kind: 'armed', modes: [mode] },
    }) as unknown as AutoArmerPlan
  /** A reject whose relayed primitive miss opens `NeedFreshRebracket`. */
  const REBRACKET = {
    confirmed: false,
    reasonCode: 'kernel_reject',
    primitiveMiss: {
      primitive: 'typed_state_delta',
      reason: 'no_delta',
      nextMove: 'redraw_host_entropy',
    },
  } as unknown as RoundExecutionResult
  const DECLINED: DischargerBinding = { kind: 'declined', reason: 'no_host_broker' }
  const table = (NeedFreshRebracket: DischargerBinding): DischargerTable => ({
    NeedAnonControl: DECLINED,
    NeedThirdTenantControl: DECLINED,
    NeedFreshRebracket,
    NeedSecondMetamorphicPair: DECLINED,
    NeedFreshPersistenceRead: DECLINED,
    NeedUnauthPrivateWitness: DECLINED,
    NeedCookieOmissionReplay: DECLINED,
    NeedSiblingGuardWitness: DECLINED,
  })
  /** The loop over candidates that never confirm, each opening the one goal its binding answers. */
  async function run(bindings: Record<string, (send: () => void) => DischargerBinding>) {
    const sends: string[] = []
    const candidates = Object.entries(bindings).map(([candidateKey, bind]): SettledCandidate => ({
      candidateKey,
      result: REBRACKET,
      plan: plan('write'),
      tactics: table(bind(() => void sends.push(candidateKey))),
    }))
    const loop = await runOpenGoalTactics({
      scope: 'coding_prove.universal.opengoal',
      pass: async () => ({ out: REBRACKET, candidates }),
      onCounter: () => {},
    })
    return { sends, end: loop.end, discharged: loop.discharged.length }
  }
  const broker =
    (phase: 'read_only_prep' | 'mutates_target') =>
    (send: () => void): DischargerBinding => ({
      kind: 'broker',
      phase,
      discharge: async () => (send(), { kind: 'sent' }),
    })
  const terminal =
    (miss: TacticRefusalCode | null, isSent = true) =>
    (send: () => void): DischargerBinding => ({
      kind: 'terminal_broker',
      validate: () => miss,
      discharge: async () => {
        send()
        return isSent ? { kind: 'sent' } : { kind: 'unavailable', reason: 'probe_unbound' }
      },
    })

  test("one candidate never spends a sibling's attempt, and the loop still terminates", async () => {
    const out = await run({ a: broker('mutates_target'), b: broker('mutates_target') })
    assert.deepEqual(out, {
      sends: ['a', 'b'],
      end: { kind: 'no_progress', tactic: 'NeedFreshRebracket' },
      discharged: 2,
    })
  })

  test('phases outrank menu order, and menu order holds within a phase', async () => {
    const { sends } = await run({
      disposes: terminal(null),
      writes_1: broker('mutates_target'),
      reads_1: broker('read_only_prep'),
      writes_2: broker('mutates_target'),
      reads_2: broker('read_only_prep'),
    })
    assert.deepEqual(sends, ['reads_1', 'reads_2', 'writes_1', 'writes_2', 'disposes'])
  })

  test('a missing premise is named before the fork is disposed: nothing is sent', async () => {
    const { sends, end } = await run({ a: terminal('probe_unbound') })
    assert.deepEqual(sends, [])
    assert.deepEqual(end, {
      kind: 'unavailable',
      tactic: 'NeedFreshRebracket',
      reason: 'probe_unbound',
    })
  })

  for (const isSent of [true, false])
    test(`no send follows a terminal one that ${isSent ? 'was served' : 'failed'}`, async () => {
      const { sends, end } = await run({ a: terminal(null, isSent), b: terminal(null) })
      assert.deepEqual(sends, ['a'])
      if (!isSent) assert.equal(end.kind === 'unavailable' && end.reason, 'probe_unbound')
    })

  test("the live table: a read plan's anonymous replay only reads, a write plan's may write", () => {
    const never = () => async () => assert.fail('no broker is asked here')
    const brokers: SettlementBrokers = {
      anonControl: never,
      freshRebracket: never,
      thirdTenantControl: never,
      secondMetamorphicPair: never,
      freshPersistenceRead: never,
      unauthPrivateWitness: never,
      cookieOmissionReplay: never,
      siblingGuard: never,
    }
    const phases = (mode: string) => {
      const t = settlementTacticTableOf(brokers, plan(mode))
      return [t.NeedAnonControl, t.NeedThirdTenantControl, t.NeedFreshRebracket].map(b =>
        b.kind === 'broker' ? b.phase : b.kind,
      )
    }
    assert.deepEqual(phases('read'), ['read_only_prep', 'read_only_prep', 'mutates_target'])
    assert.deepEqual(phases('write'), ['mutates_target', 'read_only_prep', 'mutates_target'])
  })

  test("a broker's send is recorded as its own candidate's", async () => {
    const overlay = new CandidateTranscriptOverlay()
    const round = { exchanges: [row('s1', 'probe')] }
    const candidate = (candidateKey: string): SettledCandidate => ({
      candidateKey,
      result: REBRACKET,
      plan: plan('write'),
      tactics: tacticsInView(
        table(broker('mutates_target')(() => overlay.append(round, row(candidateKey, 'control')))),
        send => overlay.settleAs(round, candidateKey, () => {}, send),
      ),
    })
    const candidates = [candidate('a'), candidate('b')]
    await runOpenGoalTactics({
      scope: 'coding_prove.universal.opengoal',
      pass: async () => ({ out: REBRACKET, candidates }),
      onCounter: () => {},
    })
    assert.deepEqual(tagsOf(round.exchanges), ['s1:probe', 'a:-', 'b:-'])
    const seen = await overlay.settleAs(
      round,
      'b',
      () => {},
      async () => tagsOf(round.exchanges),
    )
    assert.deepEqual(seen, ['s1:probe', 'a:-', 'b:control'])
  })
})

describe('K1 ∩ K2 by exact (kernelOracle, mode, citedProbeId)', () => {
  const claim = (kernelOracle: string, over: Partial<ConfirmedClaim> = {}): ConfirmedClaim => ({
    candidate: kernelOracle,
    kernelOracle,
    mode: 'read',
    citedProbeId: 'p1',
    premise: 'unstated',
    ...over,
  })
  const kept = (
    round1: readonly ConfirmedClaim[],
    round2: readonly ConfirmedClaim[],
  ): readonly string[] | string => {
    const out = resolveConfirmedSet(round1, round2)
    return out.kind === 'confirmed' ? out.reproduced.map(r => r.round1.kernelOracle) : out.kind
  }

  test('two wrappers of one kernel verdict are one claim, the first in menu order', () => {
    const [a, b] = [
      claim('tenancy_canary', { candidate: 'cross_tenant_read', premise: 'cross_tenant' }),
      claim('tenancy_canary', { candidate: 'intra_tenant_rbac', premise: 'same_tenant' }),
    ]
    assert.deepEqual(resolveRound([a, b]), { kind: 'confirmed', distinct: [a] })
    // Another wrapper reproducing the same identity in round 2 reproduces the claim.
    assert.deepEqual(resolveConfirmedSet([a], [b]), {
      kind: 'confirmed',
      reproduced: [{ round1: a, round2: b }],
    })
  })

  test('any differing identity field keeps both claims: no oracle subsumes another', () => {
    const base = claim('file_boundary')
    for (const other of [
      claim('path_traversal'),
      claim('file_boundary', { mode: 'write' }),
      claim('file_boundary', { mode: null }),
      claim('file_boundary', { citedProbeId: 'p2' }),
    ]) {
      const out = resolveConfirmedSet([base, other], [other, base])
      assert.ok(out.kind === 'confirmed')
      assert.deepEqual(
        out.reproduced.map(r => r.round1),
        [base, other],
      )
    }
  })

  test('only what both rounds confirmed stands', () => {
    const [a, b, c] = [claim('a'), claim('b'), claim('c')]
    assert.deepEqual(kept([a, b], [c, b]), ['b'])
    assert.deepEqual(kept([a, b], [b, a]), ['a', 'b'])
  })

  test('clean twins: a claim seen in one round only never confirms (0 FP)', () => {
    const [a, b] = [claim('a'), claim('b')]
    assert.equal(kept([a], [b]), 'round2_divergence')
    assert.equal(kept([a], [claim('a', { mode: 'write' })]), 'round2_divergence')
    assert.equal(kept([a], [claim('a', { citedProbeId: 'p2' })]), 'round2_divergence')
    assert.deepEqual(resolveConfirmedSet([], [a]), { kind: 'unconfirmed', round: 1 })
    assert.deepEqual(resolveConfirmedSet([a], []), { kind: 'unconfirmed', round: 2 })
  })

  test('contradicting premises on one probe withhold the set, from either round (0 FP)', () => {
    const cross = claim('a', { premise: 'cross_tenant' })
    const same = claim('b', { premise: 'same_tenant' })
    assert.equal(kept([cross, same], [cross, same]), 'conflict')
    assert.equal(kept([cross, same], [cross]), 'conflict')
    assert.equal(kept([cross], [same, cross]), 'conflict')
    // Neither an unstated premise nor another probe contradicts anything.
    const unstated = claim('c')
    const elsewhere = claim('b', { premise: 'same_tenant', citedProbeId: 'p2' })
    assert.deepEqual(kept([cross, unstated, elsewhere], [cross, unstated, elsewhere]), [
      'a',
      'c',
      'b',
    ])
  })

  test('a premise is stated only by a pairing that fixes the tenants', () => {
    assert.equal(principalPremiseOf('cross_tenant'), 'cross_tenant')
    assert.equal(principalPremiseOf('same_tenant_principals'), 'same_tenant')
    for (const p of ['distinct_principals', 'any', null] as const)
      assert.equal(principalPremiseOf(p), 'unstated')
  })
})
