/**
 * PULSE13-P0 S2: the universal (`kovo-run --prove` without `<oracle>`) set settlement dedupes confirmations by their
 * underlying kernel identity, never by wrapper candidate name.
 *   1. `cross_tenant_read` + `intra_tenant_rbac` (auto-matrix adoption) both confirming through the ONE `tenancy_canary`
 *      read kernel settle CONFIRMED `cross_tenant_read` (never `ambiguous_multi_oracle`); the RBAC auto-matrix sweep is
 *      skipped once the tenancy read kernel already confirmed; a round 2 whose wrapper differs but whose kernel is the
 *      same stays that one confirmation.
 *   2. Two genuinely distinct kernels (`browser_exec` + `query_differential`) still fail closed `ambiguous_multi_oracle`,
 *      as does a receipt naming no kernel oracle (it never collapses into another candidate).
 *   3. `kovo.user(reserved)` names the exact non-reserved explore personas of the run and still refuses the reserved one.
 * Hermetic, `$0`, < 1s.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { settleRbacAutoMatrix } from '../src/server/verify/coding-prove/oracles/intra-tenant-rbac/auto-matrix.obligation.ts'
import {
  type KovoUsers,
  kovoUserApi,
} from '../src/server/verify/coding-prove/prove-actor-surface.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { ProofScriptInput } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type {
  RoundExecutionResult,
  RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import type { SealedRoundFacts } from '../src/server/verify/coding-prove/prove-sealed-round-facts.ts'
import {
  confirmedKernelIdentityOf,
  settleUniversalSet,
  type UniversalCandidate,
  universalRoundTwo,
} from '../src/server/verify/coding-prove/route-settlement-dispatch.ts'

/** The sealed facts fields `settleUniversalSet` reads (one `kovo.prove` call marked the probe). */
const FACTS = { proveCalls: 1 } as unknown as SealedRoundFacts

const confirmed = (receipt: Record<string, unknown>): RoundExecutionResult => ({
  confirmed: true,
  pathTemplate: '/api/docs/:id',
  reasonCode: 'kernel_confirmed',
  receipt,
})

const rejected = (reasonCode: string): RoundExecutionResult => ({
  confirmed: false,
  pathTemplate: '/api/docs/:id',
  failedStage: reasonCode,
  reasonCode,
})

/** A tenancy READ kernel confirmation (the receipt `tenancyVerdictResult` builds). */
const tenancyRead = (exchangeIds: readonly string[]) =>
  confirmed({
    oracle: 'tenancy_canary',
    mode: 'read',
    operationKey: 'GET /api/docs/:id',
    exchangeIds,
  })

const candidate = (oracle: string, settle: UniversalCandidate['settle']): UniversalCandidate => ({
  oracle,
  settle,
})

describe('1. same-kernel self-collision settles as ONE confirmation', () => {
  it('cross_tenant_read + intra_tenant_rbac through tenancy_canary confirm cross_tenant_read', async () => {
    const counters: string[] = []
    const priors: string[][] = []
    const out = await settleUniversalSet(
      FACTS,
      [
        candidate('cross_tenant_read', async prior => {
          priors.push([...prior])
          return tenancyRead(['e1', 'e2'])
        }),
        candidate('intra_tenant_rbac', async prior => {
          priors.push([...prior])
          // The RBAC auto-matrix adopted a same-endpoint cell confirmed by the SAME tenancy read kernel.
          return tenancyRead(['cell1', 'cell2'])
        }),
      ],
      n => void counters.push(n),
    )
    assert.equal(out.confirmed, true)
    assert.notEqual(out.reasonCode, 'ambiguous_multi_oracle')
    assert.deepEqual(out.witness, {
      kind: 'settled',
      oracle: 'cross_tenant_read',
      candidates: ['cross_tenant_read', 'intra_tenant_rbac'],
    })
    assert.deepEqual(
      out.receipt?.['exchangeIds'],
      ['e1', 'e2'],
      'the first (menu-order) receipt stands',
    )
    assert.deepEqual(priors, [[], ['tenancy_canary:read']])
    assert.ok(counters.includes('coding_prove.universal.same_kernel_deduped'))
    assert.ok(counters.includes('coding_prove.universal.settled.cross_tenant_read'))
    assert.ok(!counters.includes('coding_prove.universal.ambiguous_multi_oracle'))
  })

  it('the RBAC auto-matrix sweep is skipped once the tenancy read kernel confirmed (own verdict kept)', async () => {
    const counters: string[] = []
    const core = { onCounter: (n: string) => void counters.push(n) } as unknown as ProveHostCore
    const own = rejected('rbac_no_privilege_delta')
    const out = await settleRbacAutoMatrix(
      core,
      { exchanges: [] } as unknown as RoundState,
      { oracle: 'intra_tenant_rbac', script: '' } as ProofScriptInput,
      new Set(),
      new Set(['tenancy_canary:read']),
      own,
    )
    assert.equal(out, own)
    assert.deepEqual(counters, ['coding_prove.auto_matrix.rbac_skipped_prior_tenancy_confirmation'])
  })

  it('round 2 confirming the same kernel under another wrapper is not ambiguous', () => {
    const r1 = {
      ...tenancyRead(['e1']),
      witness: { kind: 'settled', oracle: 'cross_tenant_read', candidates: [] },
    } as const satisfies RoundExecutionResult
    const r2 = {
      ...tenancyRead(['cell9']),
      witness: { kind: 'settled', oracle: 'intra_tenant_rbac', candidates: ['intra_tenant_rbac'] },
    } as const satisfies RoundExecutionResult
    const out = universalRoundTwo(r1, r2)
    assert.equal(out.confirmed, true)
    assert.equal(out.witness?.kind === 'settled' ? out.witness.oracle : null, 'cross_tenant_read')
  })

  it('round 2 confirming a distinct kernel still rejects ambiguous_multi_oracle', () => {
    const r1 = {
      ...tenancyRead(['e1']),
      witness: { kind: 'settled', oracle: 'cross_tenant_read', candidates: [] },
    } as const satisfies RoundExecutionResult
    const r2 = {
      ...confirmed({ oracle: 'intra_tenant_rbac', causalFamily: 'k6', exchangeIds: ['e9'] }),
      witness: { kind: 'settled', oracle: 'intra_tenant_rbac', candidates: [] },
    } as const satisfies RoundExecutionResult
    assert.equal(universalRoundTwo(r1, r2).reasonCode, 'ambiguous_multi_oracle')
  })
})

describe('2. genuinely distinct kernels still fail closed', () => {
  it('browser_exec + query_differential reject ambiguous_multi_oracle with both citations', async () => {
    const out = await settleUniversalSet(
      FACTS,
      [
        candidate('browser_exec', async () =>
          confirmed({ oracle: 'browser_exec', exchangeIds: ['b1'] }),
        ),
        candidate('query_differential', async () =>
          confirmed({ oracle: 'query_differential', exchangeIds: ['q1'] }),
        ),
      ],
      () => undefined,
    )
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'ambiguous_multi_oracle')
    assert.deepEqual(out.witness?.kind === 'ambiguous' ? out.witness.confirming : null, [
      { oracle: 'browser_exec', citedExchangeIds: ['b1'] },
      { oracle: 'query_differential', citedExchangeIds: ['q1'] },
    ])
  })

  it('the same kernel in two claim modes is two identities (ambiguous)', async () => {
    const out = await settleUniversalSet(
      FACTS,
      [
        candidate('cross_tenant_read', async () => tenancyRead(['e1'])),
        candidate('cross_tenant_write', async () =>
          confirmed({ oracle: 'tenancy_canary', mode: 'write', exchangeIds: ['e1'] }),
        ),
      ],
      () => undefined,
    )
    assert.equal(out.reasonCode, 'ambiguous_multi_oracle')
  })

  it('a receipt naming no kernel oracle keys on its wrapper and never collapses', async () => {
    assert.equal(
      confirmedKernelIdentityOf('field_scope_rls', confirmed({ exchangeIds: ['x'] })),
      'candidate:field_scope_rls',
    )
    const out = await settleUniversalSet(
      FACTS,
      [
        candidate('field_scope_rls', async () => confirmed({ exchangeIds: ['x'] })),
        candidate('header_contract', async () => confirmed({ exchangeIds: ['x'] })),
      ],
      () => undefined,
    )
    assert.equal(out.reasonCode, 'ambiguous_multi_oracle')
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
