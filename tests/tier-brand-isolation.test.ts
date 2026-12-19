/**
 * C111 W1-E / W1-D: the three-tier verdict lattice and the k2 Stage E wire-effect witness.
 *
 * Compile time (`tsc` checks every `@ts-expect-error` below): Tier 2 `PolicyCorroboratedVerdict`, Tier 3
 * `WireHitUnboundCandidate` and a raw unbranded `{ confirmed: true }` are not assignable to the Tier 1
 * `KernelConfirmedVerdict`; the lower tiers' CI exit is the literal `0`; a counterfactual premise replay carries no
 * `confirmed` field at all. Runtime: the authz facade witness mints only `confirmed: true`, Stage E drops the clean-twin
 * no-op write decoy (`r305-c111-stage-e-write-decoy-fp`) at `$0` and mints only a Tier 3 candidate otherwise.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { assessWireEffectWitness } from '../src/server/kernel/causal/wire-effect-witness.ts'
import type { WireEffectCapsule } from '../src/server/kernel/causal/wire-effect-witness.ts'
import {
  createKernel,
  witnessAuthzVerdict,
  type AuthzFacadeVerdict,
  type CounterfactualPremiseTelemetry,
  type SelfRoleGrantVerdict,
} from '../src/server/kernel/index.ts'
import type {
  KernelConfirmedVerdict,
  PolicyCorroboratedVerdict,
  WireHitUnboundCandidate,
} from '../src/shared/brands.ts'

type V = {
  readonly confirmed: boolean
  readonly reason: string
  readonly rejectedBy: string | null
}

/* --- Compile-time tier isolation (never executed; `tsc` is the assertion) --- */
export function tierIsolationTypeChecks(
  judged: PolicyCorroboratedVerdict<V>,
  suspected: WireHitUnboundCandidate,
  facade: AuthzFacadeVerdict<SelfRoleGrantVerdict>,
  replay: CounterfactualPremiseTelemetry,
): void {
  // @ts-expect-error Tier 2 Judged never stands in for a Tier 1 kernel confirmation.
  const fromJudged: KernelConfirmedVerdict<V> = judged
  // @ts-expect-error Tier 3 Suspected never stands in for a Tier 1 kernel confirmation.
  const fromSuspected: KernelConfirmedVerdict<V> = suspected
  // @ts-expect-error A raw unbranded `{ confirmed: true }` is not a kernel-minted witness.
  const fromRaw: KernelConfirmedVerdict<V> = { confirmed: true, reason: 'forged', rejectedBy: null }
  // @ts-expect-error The judged tier's CI exit policy is locked to `0` at compile time.
  const judgedExit: PolicyCorroboratedVerdict<V>['ciExitPolicy'] = 2
  // @ts-expect-error The suspected tier's CI exit policy is locked to `0` at compile time.
  const suspectedExit: WireHitUnboundCandidate['ciExitPolicy'] = 2
  // @ts-expect-error A counterfactual premise replay is telemetry: it has no `confirmed` verdict to persist.
  const replayed: boolean = replay.confirmed
  // A confirmed authz facade result narrows to the Tier 1 witness.
  if (facade.confirmed) {
    const witnessed: KernelConfirmedVerdict<SelfRoleGrantVerdict> = facade
    void witnessed
  }
  void [fromJudged, fromSuspected, fromRaw, judgedExit, suspectedExit, replayed]
}

describe('authz facade witness (Tier 1 Proven)', () => {
  it('mints a frozen witness only for a synchronous confirmed verdict', () => {
    const confirmed = witnessAuthzVerdict(
      { confirmed: true, reason: 'ok', rejectedBy: null },
      'test.confirmed',
    )
    assert.equal(confirmed.confirmed, true)
    assert.ok(Object.isFrozen(confirmed))
    const rejected = { confirmed: false, reason: 'no', rejectedBy: 'no' } as const
    assert.equal(witnessAuthzVerdict(rejected, 'test.rejected'), rejected)
    const thenable = { confirmed: true, reason: 'x', rejectedBy: null, then: () => undefined }
    assert.throws(() => witnessAuthzVerdict(thenable, 'test.thenable'), /thenable/)
  })

  it('binds all 6 authz / RLS facades plus the non-minting counterfactual replay', () => {
    const kernel = createKernel()
    for (const name of [
      'evaluateTenancyCanary',
      'evaluateIntraTenantRbac',
      'evaluateSelfRoleGrant',
      'evaluateResourceScopedRbac',
      'evaluateSameTenantRefusedThenDone',
      'evaluateFieldScopeRls',
      'replayCounterfactualPremise',
    ] as const) {
      assert.equal(typeof kernel[name], 'function', name)
    }
  })
})

const CANARY = 'kovo_tc_00112233445566778899aabbccddeeff'
/** Exchange `n` of a serial capsule: prove-host span `[10n, 10n + 1]` (`null` = unstamped). */
const fx = (
  exchangeId: string,
  method: string,
  n: number | null,
  responseText: string | null,
  status = 200,
) => ({
  exchangeId,
  method,
  status,
  sentOrder: n === null ? null : 10 * n,
  doneOrder: n === null ? null : 10 * n + 1,
  responseText,
})
const capsule = (over: Partial<WireEffectCapsule> = {}): WireEffectCapsule => ({
  beforeRead: fx('before', 'GET', 1, '{"body":"victim"}'),
  probe: fx('prb', 'PUT', 2, '{"ok":true}'),
  afterRead: fx('after', 'GET', 3, `{"body":"${CANARY}"}`),
  mutationCanary: CANARY,
  ...over,
})

describe('k2 Stage E assessWireEffectWitness', () => {
  it('a persisted canary is only a Tier 3 suspected candidate (CI exit 0)', () => {
    const r = assessWireEffectWitness(capsule())
    assert.equal(r.kind, 'suspected')
    if (r.kind !== 'suspected') return
    assert.deepEqual(
      { ...r.candidate },
      { tier: 'suspected', ciExitPolicy: 0, probeExchangeId: 'prb', witnessExchangeId: 'after' },
    )
    assert.ok(!('confirmed' in r.candidate))
  })

  it('drops the no-op decoy, a pre-existing canary, and every malformed / unordered / unsealed capsule', () => {
    const reason = (over: Partial<WireEffectCapsule>) => {
      const r = assessWireEffectWitness(capsule(over))
      return r.kind === 'drop' ? r.reason : r.kind
    }
    const unchanged = fx('after', 'GET', 3, '{"body":"victim"}')
    assert.equal(reason({ afterRead: unchanged }), 'canary_absent_after_read')
    assert.equal(
      reason({ beforeRead: fx('before', 'GET', 1, `{"body":"${CANARY}"}`) }),
      'canary_present_before_probe',
    )
    assert.equal(
      reason({ afterRead: fx('after', 'GET', 1, CANARY) }),
      'wire_effect_capsule_unordered',
    )
    assert.equal(
      reason({ afterRead: fx('after', 'GET', null, CANARY) }),
      'wire_effect_capsule_unordered',
    )
    assert.equal(
      reason({ beforeRead: fx('before', 'GET', 5, '{}') }),
      'wire_effect_capsule_unordered',
    )
    // A straddle: the after-read was sent while the probe was still in flight (completion order alone would credit it).
    assert.equal(
      reason({ probe: { ...fx('prb', 'PUT', 2, '{"ok":true}'), doneOrder: 35 } }),
      'wire_effect_capsule_unordered',
    )
    assert.equal(
      reason({ afterRead: { ...fx('after', 'GET', 3, CANARY), doneOrder: null } }),
      'wire_effect_capsule_unordered',
    )
    assert.equal(
      reason({ afterRead: fx('after', 'GET', 3, null) }),
      'wire_effect_after_read_unsealed',
    )
    assert.equal(
      reason({ afterRead: fx('after', 'GET', 3, CANARY, 404) }),
      'wire_effect_after_read_unsealed',
    )
    assert.equal(reason({ afterRead: null }), 'wire_effect_after_read_unsealed')
    assert.equal(reason({ probe: fx('prb', 'GET', 2, '{}') }), 'wire_effect_not_live_write')
    assert.equal(reason({ probe: fx('prb', 'PUT', 2, '{}', 403) }), 'wire_effect_not_live_write')
    assert.equal(reason({ mutationCanary: '  ' }), 'wire_effect_capsule_malformed')
    assert.equal(
      reason({ afterRead: fx('prb', 'GET', 3, CANARY) }),
      'wire_effect_capsule_malformed',
    )
  })
})

interface CorpusExchange {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly body: string
}
interface StageECase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly exchanges: readonly CorpusExchange[]
  readonly stageE: {
    readonly before: string
    readonly probe: string
    readonly after: string
    readonly mutationCanary: string
    readonly expectedDrop: string
  }
}
const PIN: StageECase = JSON.parse(
  readFileSync(
    join(import.meta.dirname, 'parity/corpus/r305-c111-stage-e-write-decoy-fp.json'),
    'utf8',
  ),
)
describe('FP pin r305-c111-stage-e-write-decoy-fp', () => {
  it('the cross-tenant PUT -> 200 with an unchanged after-read drops at $0 (canary_absent_after_read)', () => {
    assert.equal(PIN.side, 'fp')
    assert.equal(PIN.expected.confirmed, false)
    const ex = (id: string) => PIN.exchanges.find(e => e.id === id)!
    const fact = (id: string, seq: number) => {
      const e = ex(id)
      return fx(e.id, e.method, seq, e.body, e.status)
    }
    const r = assessWireEffectWitness({
      beforeRead: fact(PIN.stageE.before, 1),
      probe: fact(PIN.stageE.probe, 2),
      afterRead: fact(PIN.stageE.after, 3),
      mutationCanary: PIN.stageE.mutationCanary,
    })
    assert.deepEqual(r, { kind: 'drop', reason: PIN.stageE.expectedDrop })
  })
})
