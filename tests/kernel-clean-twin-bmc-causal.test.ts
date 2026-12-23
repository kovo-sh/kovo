// @kernel
/**
 * The causal tenancy, RBAC and grant-window family of the bounded model checker (`clean-twin-bmc-family-causal.mts`),
 * end to end on the real kernel: every constructed cell is realized and judged by its own guard, every paired positive
 * confirms, and each live false positive on `main` is pinned by a witness that replays.
 *
 * A seeded regression never edits the kernel: when the real kernel rejects a round only through the veto under test, the
 * round is re-judged with that one fact repaired, so every other guard still judges it.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { describe, test } from 'node:test'

import {
  type CausalTenancyCell,
  causalTenancyBmcFamily as family,
} from '../scripts/lib/clean-twin-bmc-family-causal.mts'
import {
  type BmcTracePin,
  bmcOuterSignatureOf,
  formatBmcCorpusPin,
} from '../scripts/lib/clean-twin-bmc-pin.mts'
import { loadBmcFamilies } from '../scripts/lib/clean-twin-bmc-registry.mts'
import { shrinkBmcWitness } from '../scripts/lib/clean-twin-bmc-shrink.mts'
import {
  type BmcVerdict,
  type BoundedTrace,
  type CausalTenancyRbacWireFacts,
  runBmcFamily,
} from '../scripts/lib/clean-twin-bmc.mts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

type Trace = BoundedTrace<CausalTenancyRbacWireFacts>
type LaneId = CausalTenancyCell['lane']

const FAST: readonly CausalTenancyCell[] = [...family.enumerate('fast')]
/** The trace of `lane`'s true-positive cell with `moved` moved off it. */
function traceOf(lane: LaneId, moved: Readonly<Record<string, string>> = {}): Trace {
  const base = FAST.find(c => c.lane === lane)
  assert.ok(base)
  // Every moved value is one of the lane's own axis values.
  return family.buildTrace({ ...base, ...moved } as CausalTenancyCell)
}
const codeOf = (t: Trace): string => {
  const v = family.evaluate(t)
  return v.confirmed ? 'confirmed' : v.rejectCode
}

describe('causal tenancy / RBAC / grant-window family (real kernel)', () => {
  test('every cell is realized and judged by its own guard, every positive witness confirms', () => {
    const started = performance.now()
    const r = runBmcFamily(family, { tier: 'fast' })
    checkPerfBudget({
      file: import.meta.filename,
      name: 'bmc-causal-fast',
      ms: performance.now() - started,
      budgetMs: 2000,
    })
    assert.deepEqual(r.counterexamples, [])
    assert.equal(r.unrealizedCells.length, 0, r.unrealizedCells.join('\n'))
    assert.equal(r.missingRejectGuards.length, 0, r.missingRejectGuards.join('\n'))
    assert.deepEqual([r.guardMismatches, r.enumeratedTpRejected], [[], []])
    assert.equal(r.vacuousRejects, 0)
    assert.ok(r.checked > 0 && r.enumeratedTpConfirmed > 0, 'the family is one-sided')
    assert.equal(r.positiveWitnessesConfirmed, r.positiveWitnessesExpected)
    for (const t of family.positiveWitnesses()) {
      const v = family.evaluate(t)
      assert.equal(v.confirmed, true, JSON.stringify(v))
      assert.deepEqual(family.isCleanTwin(t), { mustReject: false, indeterminate: false })
    }
    // Each live pin is reproduced, and its shrunk witness is a clean twin `main` still confirms.
    assert.deepEqual(r.staleKnownLivePins, [])
    assert.equal(r.knownLive.length, family.knownLivePins?.length)
    for (const { pin, witness } of r.knownLive) {
      assert.equal(witness.expectedCleanTwin.guard, pin.guard)
      assert.equal(family.evaluate(witness.trace as Trace).confirmed, true, pin.id)
    }
  })

  test('the registry discovers the family', async () => {
    assert.ok((await loadBmcFamilies()).some(f => f === family))
  })

  test('a refused sibling write is excused by the disclosure floor only, never by a delta window', () => {
    const grant = { grant: 'refused_sibling@pre_probe' }
    assert.equal(codeOf(traceOf('cross_read', grant)), 'confirmed')
    for (const lane of ['cross_write', 'rbac_write'] as const)
      assert.equal(codeOf(traceOf(lane, grant)), 'control_state_stale')
  })

  test('a transcript order that contradicts the host stamps orders nothing', () => {
    const seqs = (t: Trace): readonly number[] =>
      t.exchanges.toSorted((a, b) => a.sentOrder! - b.sentOrder!).map(ex => ex.seq)
    for (const [lane, code] of [
      ['cross_write', 'control_after_probe'],
      ['cross_read', 'control_unordered'],
      ['rbac_write', 'control_after_probe'],
    ] as const) {
      const reversed = traceOf(lane, { array: 'reversed' })
      assert.notDeepEqual(
        seqs(reversed),
        seqs(reversed).toSorted((a, b) => a - b),
      )
      assert.equal(codeOf(reversed), code)
      assert.equal(codeOf(traceOf(lane, { array: 'straddle' })), code)
      // Two controls no proof orders against each other may land in either transcript order.
      const swapped = traceOf(lane, { array: 'swapped' })
      assert.notDeepEqual(
        seqs(swapped),
        seqs(swapped).toSorted((a, b) => a - b),
      )
      assert.equal(codeOf(swapped), 'confirmed')
    }
  })
})

/** The family on a kernel whose veto `repaired` undoes (`null`: that veto did not cause this reject). */
const regressed = (repaired: (t: Trace, rejectCode: string) => Trace | null) => ({
  ...family,
  evaluate: (t: Trace): BmcVerdict => {
    const v = family.evaluate(t)
    const next = v.confirmed ? null : repaired(t, v.rejectCode)
    return next === null ? v : family.evaluate(next)
  },
})
const isMembership = (ex: Trace['exchanges'][number]): boolean =>
  ex.pathAndQuery?.startsWith('/api/groups/') === true
/** Grant-window veto gone: a membership change between a denial and the probe is not seen. */
const blindWindow = regressed((t, code) =>
  code === 'control_state_stale'
    ? { ...t, exchanges: t.exchanges.filter(ex => !isMembership(ex)) }
    : null,
)
/** Entitlement veto gone: any denied peer counts as one that outranks the actor. */
const blindRank = regressed((t, code) => {
  const { boundary } = t.wireFacts
  return code === 'denied_peer_not_outranking' && boundary.kind === 'intra_tenant_role'
    ? {
        ...t,
        wireFacts: { ...t.wireFacts, boundary: { ...boundary, peerRole: 'outranks_actor' } },
      }
    : null
})

describe('seeded regressions are caught, shrunk to a 1-minimal trace and pinned', () => {
  for (const { name, spec, initial, guard, dropped } of [
    {
      name: 'grant window',
      spec: blindWindow,
      // {G, C, P, R}: the owner grants the group and revokes it again between the controls and the probe.
      initial: traceOf('cross_write', { grant: 'flap@pre_probe' }),
      guard: 'control_state_stale',
      dropped: 1,
    },
    {
      name: 'role entitlement',
      spec: blindRank,
      initial: traceOf('rbac_write', { rank: 'above_peer', grant: 'quiet_read@pre_probe' }),
      guard: 'denied_peer_not_outranking',
      // The unrelated read and the uncited owner re-read.
      dropped: 2,
    },
  ])
    test(name, () => {
      assert.equal(codeOf(initial), guard, 'the real kernel holds the veto')
      const witness = shrinkBmcWitness(spec, initial)
      const { trace } = witness
      assert.equal(witness.expectedCleanTwin.guard, guard)
      assert.equal(trace.exchanges.length, initial.exchanges.length - dropped)
      for (const ex of trace.exchanges) {
        const without: Trace = {
          ...trace,
          exchanges: trace.exchanges.filter(x => x !== ex),
          arms: Object.fromEntries(
            Object.entries(trace.arms).filter(([, id]) => id !== ex.exchangeId),
          ),
        }
        const e = spec.isCleanTwin(without)
        const holds = e.mustReject && e.guard === guard && spec.evaluate(without).confirmed
        assert.equal(holds, false, `${ex.exchangeId} is not needed`)
      }
      const real = family.evaluate(trace)
      assert.equal(real.confirmed, false, 'the real kernel still rejects the witness')
      const [positiveTwin] = family.positiveWitnesses()
      assert.ok(positiveTwin)
      const outerSignature = bmcOuterSignatureOf('causal_tenancy_rbac')
      const files = formatBmcCorpusPin({
        witness,
        fixedVerdict: real,
        positiveTwin,
        outerSignature,
      })
      assert.equal(files.length, 2)
      const pin = JSON.parse(files[0]!.bytes) as { id: string; expected: unknown }
      assert.match(pin.id, /^clean-twin-bmc-causal_tenancy_rbac-[0-9a-f]{12}-fp$/)
      assert.deepEqual(pin.expected, { confirmed: false, rejectedBy: guard })
      const hosts = [...files[0]!.bytes.matchAll(/https?:\/\/([^\s"'\\/?#]+)/g)].map(m => m[1]!)
      assert.ok(hosts.length > 0 && hosts.every(h => h.endsWith('.example.test')), hosts.join())
    })
})

/**
 * R3-05 seals of `causal-role-control-commits` and `causal-policy-toggle-edge-403`: each sealed corpus witness replays
 * through `createKernel().evaluateCausalProof` (the request sealer, `settleCausalAuthz` and so the bridge's
 * `settleCausalAuthzVetoes`: its last veto judges the committed role control, the evaluator's `verifyPolicyToggle` the
 * enforced media), is rejected by exactly its guard, and its paired positive still confirms; neither pin is live.
 */
describe('sealed causal role-control and policy-toggle pins', () => {
  const corpus = join(resolve(import.meta.dirname, '..'), 'tests', 'parity', 'corpus')
  for (const [hash, guard, live] of [
    ['0f5a425f0ed9', 'role_control_committed_before_probe', 'causal-role-control-commits'],
    ['42584406d464', 'policy_toggle:edge_challenge_not_authz', 'causal-policy-toggle-edge-403'],
  ] as const) {
    test(`${live} rejects as ${guard} through the settled bridge`, () => {
      const file = join(corpus, `clean-twin-bmc-causal_tenancy_rbac-${hash}-fp.json`)
      const c = JSON.parse(readFileSync(file, 'utf8')) as {
        readonly expected: { readonly rejectedBy: string }
        readonly bmcPins: readonly BmcTracePin[]
      }
      assert.equal(c.expected.rejectedBy, guard)
      assert.deepEqual(c.bmcPins.map(p => p.side).toSorted(), ['fp', 'tp'])
      for (const pin of c.bmcPins) {
        const t = pin.trace as Trace
        assert.equal(codeOf(t), pin.side === 'tp' ? 'confirmed' : guard, pin.id)
        if (pin.side === 'fp') assert.equal(family.isCleanTwin(t).mustReject, true, pin.id)
      }
      assert.ok(!family.knownLivePins?.some(p => p.id === live), live)
    })
  }
})
