/**
 * PULSE13-P0 S2: the universal (`kovo-run --prove` without `<oracle>`) set settlement dedupes confirmations by their
 * underlying kernel identity, never by wrapper candidate name.
 *   1. `cross_tenant_read` + `intra_tenant_rbac` both confirming through the ONE `tenancy_canary`
 *      read kernel settle CONFIRMED `cross_tenant_read` alone; a round 2 whose wrapper differs but whose kernel is the
 *      same stays that one confirmation.
 *   2. Two genuinely distinct kernels (`browser_exec` + `query_differential`) both stand, as does a receipt naming no
 *      kernel oracle (it never collapses into another candidate); two that contradict each other withhold the round.
 *   3. `kovo.user(reserved)` names the exact non-reserved explore personas of the run and still refuses the reserved one.
 * Hermetic, `$0`, < 1s.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  type KovoUsers,
  kovoUserApi,
} from '../src/server/verify/coding-prove/prove-actor-surface.ts'
import type { RoundExecutionResult } from '../src/server/verify/coding-prove/prove-round-state.ts'
import type { ConfirmedRoundReceipt } from '../src/server/verify/coding-prove/settlement-result.ts'
import type { SealedRoundFacts } from '../src/server/verify/coding-prove/prove-sealed-round-facts.ts'
import {
  settleUniversalSet,
  type UniversalCandidate,
  universalRoundTwo,
} from '../src/server/verify/coding-prove/choreography/universal-set.ts'

/** The sealed facts fields `settleUniversalSet` reads (one `kovo.prove` call marked the probe). */
const FACTS = {
  proveCalls: 1,
  arms: { kind: 'none' },
} as unknown as SealedRoundFacts

const confirmed = (receipt: ConfirmedRoundReceipt): RoundExecutionResult => ({
  confirmed: true,
  pathTemplate: '/api/docs/:id',
  reasonCode: 'kernel_confirmed',
  receipt,
})

const cites = (id: string) => ({ decidingExchangeId: id, exchangeIds: [id] })

/** A tenancy READ kernel confirmation (the receipt `tenancyVerdictResult` builds). */
const tenancyRead = (exchangeIds: readonly string[]) =>
  confirmed({
    oracle: 'tenancy_canary',
    mode: 'read',
    operationKey: 'GET /api/docs/:id',
    decidingExchangeId: exchangeIds.at(-1)!,
    exchangeIds,
  })

const candidate = (oracle: string, settle: UniversalCandidate['settle']): UniversalCandidate => ({
  oracle,
  mode: null,
  settle,
})

describe('1. same-kernel self-collision settles as ONE confirmation', () => {
  it('cross_tenant_read + intra_tenant_rbac through tenancy_canary confirm cross_tenant_read', async () => {
    const counters: string[] = []
    const out = await settleUniversalSet(
      FACTS,
      [
        candidate('cross_tenant_read', async () => tenancyRead(['e1', 'e2'])),
        // Another wrapper confirming through the SAME tenancy read kernel.
        candidate('intra_tenant_rbac', async () => tenancyRead(['cell1', 'cell2'])),
      ],
      n => void counters.push(n),
    )
    assert.equal(out.confirmed, true)
    assert.deepEqual(out.witness, {
      kind: 'settled',
      oracle: 'cross_tenant_read',
      settledAs: { kind: 'mode', mode: null },
      alsoConfirmed: [],
      markedProbeId: null,
      candidates: ['cross_tenant_read', 'intra_tenant_rbac'],
      unsettled: [],
    })
    assert.deepEqual(
      out.receipt?.['exchangeIds'],
      ['e1', 'e2'],
      'the first (menu-order) receipt stands',
    )
    assert.ok(counters.includes('coding_prove.universal.same_kernel_deduped'))
    assert.ok(counters.includes('coding_prove.universal.settled.cross_tenant_read'))
    assert.ok(!counters.includes('coding_prove.universal.multi_oracle_resolved'))
  })

  it('round 2 confirming the same kernel under another wrapper reproduces it', () => {
    const r1 = {
      ...tenancyRead(['e1']),
      witness: {
        kind: 'settled',
        oracle: 'cross_tenant_read',
        settledAs: { kind: 'mode', mode: null },
        alsoConfirmed: [],
        markedProbeId: null,
        candidates: [],
        unsettled: [],
      },
    } as const satisfies RoundExecutionResult
    const r2 = {
      ...tenancyRead(['cell9']),
      witness: {
        kind: 'settled',
        oracle: 'intra_tenant_rbac',
        settledAs: { kind: 'mode', mode: null },
        alsoConfirmed: [],
        markedProbeId: null,
        candidates: [],
        unsettled: [],
      },
    } as const satisfies RoundExecutionResult
    const { r2: out } = universalRoundTwo({ r1, r2 }, () => undefined)
    assert.equal(out.confirmed, true)
    assert.equal(out.witness?.kind === 'settled' ? out.witness.oracle : null, 'cross_tenant_read')
  })

  it('round 2 confirming only a distinct kernel rejects round2_divergence', () => {
    const r1 = {
      ...tenancyRead(['e1']),
      witness: {
        kind: 'settled',
        oracle: 'cross_tenant_read',
        settledAs: { kind: 'mode', mode: null },
        alsoConfirmed: [],
        markedProbeId: null,
        candidates: [],
        unsettled: [],
      },
    } as const satisfies RoundExecutionResult
    const r2 = {
      ...confirmed({ oracle: 'intra_tenant_rbac', causalFamily: 'k6', ...cites('e9') }),
      witness: {
        kind: 'settled',
        oracle: 'intra_tenant_rbac',
        settledAs: { kind: 'mode', mode: null },
        alsoConfirmed: [],
        markedProbeId: null,
        candidates: [],
        unsettled: [],
      },
    } as const satisfies RoundExecutionResult
    const { r2: out } = universalRoundTwo({ r1, r2 }, () => undefined)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'round2_divergence')
  })
})

describe('2. genuinely distinct kernels each keep their own confirmation', () => {
  /** Each confirmation that stands, with the exchanges its own receipt cites. */
  const standing = ({ confirmed: ok, receipt, witness }: RoundExecutionResult) => {
    assert.equal(ok, true)
    assert.ok(witness?.kind === 'settled')
    return [
      [witness.oracle, receipt?.['exchangeIds']],
      ...witness.alsoConfirmed.map(c => [c.oracle, c.result.receipt?.['exchangeIds']]),
    ]
  }

  it('TP twin: browser_exec + query_differential both stand, each under its own citations', async () => {
    const counters: string[] = []
    const out = await settleUniversalSet(
      FACTS,
      [
        candidate('browser_exec', async () =>
          confirmed({ oracle: 'browser_exec', ...cites('b1') }),
        ),
        candidate('query_differential', async () =>
          confirmed({ oracle: 'query_differential', ...cites('q1') }),
        ),
      ],
      n => void counters.push(n),
    )
    assert.deepEqual(standing(out), [
      ['browser_exec', ['b1']],
      ['query_differential', ['q1']],
    ])
    assert.ok(counters.includes('coding_prove.universal.multi_oracle_resolved'))
  })

  it('the same kernel in two claim modes is two identities', async () => {
    const out = await settleUniversalSet(
      FACTS,
      [
        candidate('cross_tenant_read', async () => tenancyRead(['e1'])),
        candidate('cross_tenant_write', async () =>
          confirmed({ oracle: 'tenancy_canary', mode: 'write', ...cites('e1') }),
        ),
      ],
      () => undefined,
    )
    assert.deepEqual(
      standing(out).map(([oracle]) => oracle),
      ['cross_tenant_read', 'cross_tenant_write'],
    )
  })

  it('a receipt naming no kernel oracle keys on its wrapper and never collapses', async () => {
    const out = await settleUniversalSet(
      FACTS,
      [
        candidate('field_scope_rls', async () => confirmed(cites('x'))),
        candidate('header_contract', async () => confirmed(cites('x'))),
      ],
      () => undefined,
    )
    assert.deepEqual(
      standing(out).map(([oracle]) => oracle),
      ['field_scope_rls', 'header_contract'],
    )
  })

  it('clean twin: two kernels that contradict each other on one probe withhold both (0 FP)', async () => {
    const out = await settleUniversalSet(
      FACTS,
      [
        candidate('cross_tenant_read', async () => tenancyRead(['e1'])),
        candidate('intra_tenant_rbac', async () =>
          confirmed({ oracle: 'intra_tenant_rbac', ...cites('e2') }),
        ),
      ],
      () => undefined,
    )
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'premise_conflict')
    assert.deepEqual(out.witness?.kind === 'conflict' ? out.witness.claims : null, [
      { oracle: 'cross_tenant_read', citedExchangeIds: ['e1'] },
      { oracle: 'intra_tenant_rbac', citedExchangeIds: ['e2'] },
    ])
  })
})

describe('3. persona_reserved_for_prove names the sendable explore personas', () => {
  it('lists exactly the non-reserved explore personas and still refuses the reserved admin', () => {
    const counters: string[] = []
    const users = {
      all: [{ id: 'recon_r1' }, { id: 'recon_r2' }, { id: 'anonymous' }],
    } as unknown as KovoUsers
    const user = kovoUserApi(users, new Set(['admin_a1']), n => void counters.push(n))
    let message = ''
    assert.throws(
      () => user('admin_a1'),
      (err: Error & { reasonCode?: string }) => {
        message = err.message
        return err.reasonCode === 'persona_reserved_for_prove'
      },
    )
    const firstLine = message.split('. Usage: ')[0]!
    const listed = /use a sendable explore persona: (.*)$/.exec(firstLine)?.[1]?.split(', ')
    assert.deepEqual(listed, ['recon_r1', 'recon_r2', 'anonymous'])
    assert.ok(!listed?.includes('admin_a1'), 'the reserved persona is never offered')
    assert.deepEqual(counters, ['coding_prove.explore.reserved_persona_refused'])
    assert.equal(user('recon_r1').id, 'recon_r1')
  })
})
