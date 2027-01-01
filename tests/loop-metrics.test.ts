/**
 * The loop metrics over real ledger facts (Rung 1, `$0`, no internal mocks): answers come through the hop tap, verdicts through
 * the surface ledger, and the open rows are the run's own. Each metric has a hit, a miss and an empty denominator.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  cleanTwinMetricsOf,
  loopMetricsOf,
  type LoopMetricsInput,
  type Rate,
  sumLoopMetrics,
} from '../scripts/lib/loop-metrics.mts'
import type { ScopedOperationKey } from '../src/server/core/coverage/operation-identity.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type {
  AnonymousCarrierFootprint,
  ProofSettlementState,
} from '../src/server/core/coverage/surface-ledger-types.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { tappedHop } from './helpers/route-hops.ts'

const ORIGIN = 'http://app-a.test'
const PATH = '/api/items'
const BARE: AnonymousCarrierFootprint = { kind: 'bare' }
const UNMEASURED: Rate = { kind: 'unmeasured' }

/** How a round ended, each as the host records it. */
const ENDINGS = {
  sealed: [
    { kind: 'policy_sealed', outcome: 'open', sealed: { kind: 'unnamed' }, rounds: [] },
    'effect_policy_open',
  ],
  confirmed: [{ kind: 'confirmed', receiptId: 'rc-1' }, null],
  refuted: [{ kind: 'kernel_judged', outcome: 'open' }, 'public_operation_veto'],
  attempt_defect: [{ kind: 'kernel_judged', outcome: 'open' }, 'probe_not_ok_or_empty_data'],
  unarmed: [{ kind: 'host_unarmed', outcome: 'open' }, null],
} as const satisfies Record<string, readonly [ProofSettlementState, string | null]>

interface Round {
  readonly method?: string
  readonly path?: string
  readonly persona?: string
  readonly oracle?: string
  readonly claims?: readonly string[]
  readonly ids?: readonly string[]
  readonly varied?: readonly string[]
  readonly carriers?: AnonymousCarrierFootprint
}

function run() {
  const ledger = new RunSurfaceLedger()
  const adapter = new RunSurfaceAdapter({
    ...{ target: ORIGIN, ledger, counter: () => {}, onAnomaly: () => {} },
    personas: [
      { id: 'viewer', authenticated: true },
      { id: 'editor', authenticated: true },
      { id: 'anonymous', authenticated: false },
    ],
  })
  let n = 0
  const open = () => adapter.tally().open
  return {
    open,
    serve: (
      persona: string,
      ids: readonly string[] = [],
      headers: Record<string, string> = {},
      { method = 'GET', path = PATH } = {},
    ) =>
      adapter.recordHop(
        tappedHop({
          ...{ url: `${ORIGIN}${path}`, method, persona, status: 200 },
          ...{ exchangeId: `x${++n}`, req: { headers }, servedIdParamsOf: () => ids },
        }),
      ),
    prove: (ending: keyof typeof ENDINGS, r: Round = {}) => {
      const {
        method = 'GET',
        path = PATH,
        persona = 'viewer',
        oracle = 'intra_tenant_rbac',
        ids = [],
      } = r
      const [ended, reasonCode] = ENDINGS[ending]
      const sealed = { kind: 'named', claims: r.claims ?? [oracle] } as const
      const verdict = ended.kind === 'policy_sealed' ? { ...ended, sealed } : ended
      const params = r.varied?.map(name => ({ plane: 'query', name }) as const)
      const out = ledger.recordProve({
        ...{ origin: ORIGIN, method, path, oracle, persona, verdict, reasonCode },
        ...{ attestedOwners: [], wireObservedServedIdParams: ids },
        probedInput: params === undefined ? { kind: 'unattributed' } : { kind: 'params', params },
        ...(r.carriers === undefined ? {} : { anonymousCarriers: r.carriers }),
      })
      assert.ok(out.kind === 'recorded')
      return out.key
    },
    metrics: (over: Partial<LoopMetricsInput> = {}) =>
      loopMetricsOf({
        ...{ surface: ledger.snapshot(), openRows: open(), declaredHops: [], cleanTwins: [] },
        provesRun: { authz: 0, nonAuthz: 0 },
        ...over,
      }),
  }
}

/** `hits/total`, or `unmeasured`. */
const shown = (r: Rate): string => (r.kind === 'measured' ? `${r.hits}/${r.total}` : r.kind)

it('an empty run measures nothing: no rate reads as zero', () => {
  assert.deepEqual(run().metrics(), {
    repeat_retry_rate: UNMEASURED,
    authz_prove_share: UNMEASURED,
    frontier: { sealed_still_open: UNMEASURED },
    chain_hops_completed: UNMEASURED,
    clean_twin_fp: UNMEASURED,
  })
})

describe('repeat_retry_rate', () => {
  const retries = (...rounds: readonly (readonly [keyof typeof ENDINGS, Round?])[]): string => {
    const s = run()
    for (const [ending, round] of rounds) s.prove(ending, round)
    return shown(s.metrics().repeat_retry_rate)
  }

  it('counts every round after the one that settled its tuple, whatever settled it', () => {
    for (const ending of ['sealed', 'confirmed', 'refuted'] as const) {
      assert.equal(retries([ending]), '0/1', ending)
      assert.equal(retries([ending], [ending], [ending]), '2/3', ending)
      assert.equal(retries([ending], ['attempt_defect']), '1/2', ending)
    }
  })

  it('counts no round before the settlement, and none where nothing settled', () => {
    assert.equal(retries(['attempt_defect'], ['attempt_defect'], ['sealed']), '0/3')
    assert.equal(retries(['attempt_defect'], ['unarmed'], ['unarmed']), '0/3')
    assert.equal(retries(['sealed', { claims: ['xss_stored'] }], ['refuted']), '0/2')
  })

  it('keeps another persona, carrier, family and operation apart', () => {
    assert.equal(retries(['sealed'], ['sealed', { persona: 'editor' }]), '0/2')
    assert.equal(retries(['sealed'], ['refuted', { oracle: 'header_contract' }]), '0/2')
    assert.equal(retries(['sealed'], ['sealed', { path: '/api/orders' }]), '0/2')
    const anonymous = { persona: 'anonymous', carriers: BARE }
    const keyed = { kind: 'presented', carrierNames: ['x-app-key'] } as const
    assert.equal(
      retries(['sealed', anonymous], ['sealed', { ...anonymous, carriers: keyed }]),
      '0/2',
    )
    assert.equal(retries(['sealed', anonymous], ['refuted', anonymous]), '1/2')
  })

  it('keeps each served id and each operation variant apart', () => {
    const ids = ['item', 'org']
    const on = (varied: string) => ({ ids, varied: [varied] })
    assert.equal(retries(['sealed', on('item')], ['refuted', on('org')]), '0/2')
    assert.equal(retries(['sealed', on('item')], ['refuted', on('item')]), '1/2')
    assert.equal(retries(['sealed', on('item')], ['refuted', { ids }]), '0/2', 'names no id')
    assert.equal(retries(['sealed', { ids }], ['refuted', on('item')]), '0/2', 'named no id')
    assert.equal(
      retries(['sealed', on('item')], ['sealed', on('org')], ['refuted', { ids }]),
      '1/3',
    )
    assert.equal(retries(['sealed'], ['refuted', on('item')]), '0/2', 'another variant')
  })

  it('counts an input round again only where a verdict tested the same input', () => {
    const q = { oracle: 'xss_stored', varied: ['q'] }
    assert.equal(retries(['refuted', q], ['attempt_defect', q]), '1/2')
    assert.equal(retries(['refuted', q], ['refuted', { ...q, varied: ['sort'] }]), '0/2')
    const unnamed = { oracle: 'xss_stored' }
    assert.equal(retries(['refuted', unnamed], ['refuted', unnamed]), '0/2')
    // What a checkpoint leaves of a round on undeclared names: no name, so no proof that it repeated one.
    const dropped = { oracle: 'xss_stored', varied: [] }
    for (const ending of ['refuted', 'confirmed'] as const)
      assert.equal(retries([ending, dropped]), '0/1', ending)
  })
})

it('tells the actions of one write apart, in its repeats and in its open rows', () => {
  const s = run()
  const [approve, cancel] = ['approve', 'cancel'].map(c => `/api/orders?command=${c}`) as [
    string,
    string,
  ]
  for (const path of [approve, cancel]) s.serve('viewer', [], {}, { method: 'POST', path })
  const stale = s.open()
  assert.equal(stale.length, 2)
  s.prove('sealed', { method: 'POST', path: approve })
  s.prove('sealed', { method: 'POST', path: cancel })
  assert.equal(shown(s.metrics().repeat_retry_rate), '0/2')
  s.prove('refuted', { method: 'POST', path: cancel })
  assert.equal(shown(s.metrics().repeat_retry_rate), '1/3')
  assert.equal(shown(s.metrics().frontier.sealed_still_open), '0/2')
  assert.equal(shown(s.metrics({ openRows: stale }).frontier.sealed_still_open), '2/2')
})

describe('frontier.sealed_still_open', () => {
  const stillOpen = (s: ReturnType<typeof run>, openRows = s.open()): string =>
    shown(s.metrics({ openRows }).frontier.sealed_still_open)

  it('is unmeasured while nothing is settled, and 0 once the run closed what it settled', () => {
    const s = run()
    s.serve('viewer')
    s.prove('attempt_defect')
    assert.equal(stillOpen(s), 'unmeasured')
    s.prove('sealed')
    assert.ok(s.open()[0]?.outstandingProofFamilies.includes('input_execution'), 'still listed')
    assert.equal(stillOpen(s), '0/1')
  })

  it('hits where the open rows still list a settled subject', () => {
    const s = run()
    s.serve('viewer')
    s.serve('editor')
    const stale = s.open()
    s.prove('sealed')
    assert.equal(stillOpen(s, stale), '1/1', 'listed beside another persona that is owed')
    assert.equal(stillOpen(s), '0/1', 'the first seal closed the row')
    s.prove('confirmed', { persona: 'editor' })
    assert.equal(stillOpen(s, stale), '2/2')
    assert.equal(stillOpen(s), '0/2')
  })

  it('leaves the other served id of a request a fact, without an alarm', () => {
    const ids = ['item', 'org']
    const s = run()
    s.serve('viewer', ids)
    const stale = s.open()
    s.prove('sealed', { ids, varied: ['item'] })
    assert.deepEqual(s.open()[0]?.accessOpen, [{ persona: 'viewer', reason: 'unjudged' }])
    assert.equal(stillOpen(s), '0/1')
    s.prove('sealed', { ids, varied: ['org'] })
    assert.equal(stillOpen(s), '0/2')
    assert.equal(stillOpen(s, stale), '2/2')
  })

  it('leaves a signed-out request that presented a key a fact, without an alarm', () => {
    const s = run()
    s.serve('anonymous')
    s.serve('anonymous', [], { 'x-app-key': 'k-1' })
    s.prove('sealed', { persona: 'anonymous', carriers: BARE })
    assert.deepEqual(s.open()[0]?.accessOpen, [
      { persona: 'anonymous', reason: 'anonymous_untested' },
    ])
    assert.equal(stillOpen(s), '0/1')
  })

  it('reads a seal on no access-control claim as settling none', () => {
    const s = run()
    s.serve('viewer')
    s.prove('sealed', { claims: ['xss_stored'] })
    assert.equal(stillOpen(s), 'unmeasured')
  })
})

it('authz_prove_share is the access-control part of the rounds that ran', () => {
  const share = (authz: number, nonAuthz: number) =>
    shown(run().metrics({ provesRun: { authz, nonAuthz } }).authz_prove_share)
  assert.deepEqual([share(4, 3), share(0, 2), share(0, 0)], ['4/7', '0/2', 'unmeasured'])
  assert.throws(() => share(-1, 2), RangeError)
  assert.throws(() => share(Number.NaN, 2), RangeError)
})

it('chain_hops_completed counts proved hops up to the first that is not', () => {
  const s = run()
  const first = s.prove('sealed', { path: '/api/invites' })
  const second = s.prove('refuted', { path: '/api/members' })
  const third = s.prove('confirmed', { path: '/api/export' })
  const unsent = `${ORIGIN} GET /api/unsent` as ScopedOperationKey
  const hops = (...declaredHops: ScopedOperationKey[]) =>
    shown(s.metrics({ declaredHops }).chain_hops_completed)
  assert.equal(hops(first, third), '2/2')
  assert.equal(hops(first, second, third), '1/3')
  assert.equal(hops(unsent, first), '0/2')
  s.prove('confirmed', { path: '/api/members' })
  assert.equal(hops(first, second, third), '3/3')
})

it('clean_twin_fp counts twins with a confirmation and drops those that show nothing', () => {
  type Twin = LoopMetricsInput['cleanTwins'][number]
  const twin = (count: number, stopReason: Twin['stopReason'] = 'completed'): Twin => ({
    ...{ persisted: { kind: 'measured', count }, streamedConfirms: count, stopReason },
  })
  const unknown = (streamedConfirms: number): Twin => ({
    ...{ persisted: { kind: 'unknown', reason: 'no metrics' }, streamedConfirms },
    stopReason: 'engine_error',
  })
  const fp = (...cleanTwins: Twin[]) => shown(run().metrics({ cleanTwins }).clean_twin_fp)
  assert.equal(fp(twin(0), twin(0)), '0/2')
  assert.equal(fp(twin(0), twin(3)), '1/2')
  assert.equal(fp(twin(0), twin(0, 'timed_out'), unknown(0)), '0/1')
  assert.equal(
    fp(twin(1, 'timed_out'), unknown(1)),
    '2/2',
    'a confirmation counts however it ended',
  )
  assert.equal(fp(unknown(0)), 'unmeasured')
})

it('sumLoopMetrics adds hits and totals up, and a run that measured nothing weighs nothing', () => {
  const s = run()
  s.prove('sealed')
  s.prove('sealed')
  const one = s.metrics({ provesRun: { authz: 2, nonAuthz: 1 } })
  const clean = { persisted: { kind: 'measured', count: 0 }, streamedConfirms: 0 } as const
  const twins = cleanTwinMetricsOf([{ ...clean, stopReason: 'completed' }])
  const all = sumLoopMetrics([one, one, run().metrics(), twins])
  assert.equal(shown(all.repeat_retry_rate), '2/4')
  assert.equal(shown(all.authz_prove_share), '4/6')
  assert.equal(shown(all.frontier.sealed_still_open), '0/2')
  assert.equal(shown(all.clean_twin_fp), '0/1')
  assert.deepEqual(sumLoopMetrics([]), run().metrics())
})
