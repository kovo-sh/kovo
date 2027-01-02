// @kernel
/**
 * The causal tenancy, RBAC and grant-window family of the bounded model checker (`clean-twin-bmc-family-causal.mts`),
 * end to end on the real kernel: every constructed cell is realized and judged by its own guard, every paired positive
 * confirms, and no false positive is pinned live.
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
import { refusedControlCommittedMiss } from '../src/server/kernel/causal/principal-echo.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import { projectFactEvidence } from '../src/server/kernel/support/typed-outcome.ts'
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
    // Shrink-only: every former live false positive is sealed, and none hides behind a pin.
    assert.deepEqual([family.knownLivePins, r.knownLive, r.staleKnownLivePins], [[], [], []])
    // Any pin declared again must be reproduced by a shrunk witness that is a clean twin `main` still confirms.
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

  test('a share that takes effect late: the actor refused its own request after the plant, then served, rejects', () => {
    const guard = 'causal_intervening_grant:plant_flipped_viewer_access'
    for (const low of ['created', 'served']) {
      const late = traceOf('cross_read', { low, retry: 'refused' })
      assert.ok(late.exchanges.some(ex => ex.exchangeId === 'refused' && ex.status === 403))
      const expected = family.isCleanTwin(late)
      assert.ok(expected.mustReject && expected.guard === guard, low)
      assert.equal(codeOf(late), guard, low)
      // The same round without the refusal, and with it only after the probe, is the leak.
      for (const retry of ['none', 'refused_after_probe'])
        assert.equal(codeOf(traceOf('cross_read', { low, retry })), 'confirmed', `${low} ${retry}`)
    }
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

const CORPUS = join(resolve(import.meta.dirname, '..'), 'tests', 'parity', 'corpus')
/** The sealed corpus case of `hash`. */
function sealedCase(hash: string): {
  readonly expected: { readonly rejectedBy: string }
  readonly bmcPins: readonly BmcTracePin[]
} {
  const file = join(CORPUS, `clean-twin-bmc-causal_tenancy_rbac-${hash}-fp.json`)
  return JSON.parse(readFileSync(file, 'utf8')) as ReturnType<typeof sealedCase>
}
const OFF_WIRE = 'causal_prior_grant_unproven:off_wire_handle_presented'

/**
 * R3-05 seals of `causal-role-control-commits`, `causal-policy-toggle-edge-403`, `causal-scope-twin-superseded` and
 * `causal-in-round-off-wire-handle`: each sealed corpus witness replays through `createKernel().evaluateCausalProof`
 * (the request sealer, `settleCausalAuthz` and so the bridge's `settleCausalAuthzVetoes`: its last veto judges the
 * committed role control, the evaluator's `verifyPolicyToggle` the enforced media and, once the effect is witnessed,
 * `scopeTwinSupersededMiss` the re-served twin; the cross-tenant run-wide provenance `offWireHandleHop` the in-round
 * pre-create hop), is rejected by exactly its guard, and its paired positive still confirms; none of their pins is live.
 */
describe('sealed causal pins', () => {
  for (const [hash, guard, live] of [
    ['0f5a425f0ed9', 'role_control_committed_before_probe', 'causal-role-control-commits'],
    ['42584406d464', 'policy_toggle:edge_challenge_not_authz', 'causal-policy-toggle-edge-403'],
    ['4ca897f07553', 'actor_scope_twin_superseded', 'causal-scope-twin-superseded'],
    ['fef8b69a6a1a', OFF_WIRE, 'causal-in-round-off-wire-handle'],
  ] as const) {
    test(`${live} rejects as ${guard} through the settled bridge`, () => {
      const c = sealedCase(hash)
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

type Ex = Trace['exchanges'][number]
/** The sealed witness of `hash` with exchange `id` rewritten by `edit`. */
function witnessWith(hash: string, id: string, edit: (ex: Ex) => Ex): Trace {
  const fp = sealedCase(hash).bmcPins.find(p => p.side === 'fp')
  assert.ok(fp)
  const t = fp.trace as Trace
  assert.ok(
    t.exchanges.some(ex => ex.exchangeId === id),
    id,
  )
  return { ...t, exchanges: t.exchanges.map(ex => (ex.exchangeId === id ? edit(ex) : ex)) }
}
/** `t` with exchange `id` recorded last (surely after every other exchange; the transcript renumbered to agree). */
function recordedLast(t: Trace, id: string): Trace {
  const moved = t.exchanges.find(ex => ex.exchangeId === id)
  assert.ok(moved)
  const exchanges = [
    ...t.exchanges.filter(ex => ex !== moved),
    { ...moved, sentOrder: 91, doneOrder: 99 },
  ]
  return { ...t, exchanges: exchanges.map((ex, i) => ({ ...ex, seq: i + 1 })) }
}
const SERVED_JSON = (ex: Ex): Ex => ({
  ...ex,
  status: 200,
  responseHeaders: { 'content-type': 'application/json', 'content-length': '11' },
  responseBody: '{"ok":true}',
})

/** Pre-code FP red team of the two seals: each stays narrow (recall kept) and fails closed on an unplaced hop. */
describe('scope-twin supersession and in-round off-wire handle stay narrow and fail closed', () => {
  // `x6`: the actor's uncited served read of the twin's object between the twin (`x5`) and the probe (`x7`).
  const TWIN = '4ca897f07553'
  test('an actor read of another object, or one surely after the probe, never supersedes the twin', () => {
    const other = witnessWith(TWIN, 'x6', ex => ({
      ...ex,
      pathAndQuery: `/api/notes/${'e'.repeat(32)}`,
    }))
    assert.equal(codeOf(other), 'confirmed')
    assert.equal(
      codeOf(
        recordedLast(
          witnessWith(TWIN, 'x6', ex => ex),
          'x6',
        ),
      ),
      'confirmed',
    )
    const refused = witnessWith(TWIN, 'x6', ex => ({ ...ex, status: 403 }))
    assert.equal(codeOf(refused), 'confirmed')
  })
  test('an actor read the host cannot place outside the twin..probe span supersedes it', () => {
    const straddle = witnessWith(TWIN, 'x6', ex => ({ ...ex, sentOrder: 35, doneOrder: 45 }))
    assert.equal(codeOf(straddle), 'actor_scope_twin_superseded')
  })
  test('a served read whose principal the wire cannot bind may be the actor re-served (veto polarity)', () => {
    const unbound = witnessWith(TWIN, 'x6', ex => ({ ...ex, wireAuthCustody: null }))
    assert.equal(codeOf(unbound), 'actor_scope_twin_superseded')
  })
  // `x2`: the actor's uncited 3xx redemption of an unissued handle before the create (`x3`), in proof scope.
  const INVITE = 'fef8b69a6a1a'
  test('an in-round hop that does not poison is not judged', () => {
    assert.equal(codeOf(witnessWith(INVITE, 'x2', SERVED_JSON)), 'confirmed')
  })
  test("the hop's own origin is no handle, a handle beside it in the same header still vetoes", () => {
    const viaReferer = witnessWith(INVITE, 'x2', ex => {
      const handle = ex.pathAndQuery!.split('/').at(-1)!
      const referer = `${ex.origin!}/join/${handle}`
      return {
        ...ex,
        pathAndQuery: '/api/invites',
        requestHeaders: { ...ex.requestHeaders, referer },
      }
    })
    assert.equal(codeOf(viaReferer), OFF_WIRE)
  })
  test('an in-round redemption the host cannot place after the create vetoes', () => {
    const unplaced = witnessWith(INVITE, 'x2', ex => ({ ...ex, sentOrder: 15, doneOrder: 25 }))
    assert.equal(family.evaluate(unplaced).confirmed, false)
    // Surely after the create, an in-round hop is the grant window's to judge, never an off-wire pre-create hop.
    assert.notEqual(
      codeOf(
        recordedLast(
          witnessWith(INVITE, 'x2', ex => ex),
          'x2',
        ),
      ),
      OFF_WIRE,
    )
  })
})

/**
 * R3-05 `causal-prior-grant-names-actor`, its on-wire half: the `sensitive_disclosure` sealer runs the shared M5 + H2
 * provenance (`causalGrantProvenanceVeto` via `disclosure-grant-provenance.ts`), as the cross-tenant delta path does.
 * The sealed witness: the actor's `GET /api/me` issues its mailbox, the owner's served group grant names it before the
 * round, then the actor's served baseline read, the plant and the actor's read of the secret. It rejects as
 * `prober_identity_in_window_write`; its paired round, whose owner
 * grant names another account, still confirms.
 */
describe('a disclosure owes the owner grant that names the actor', () => {
  const WITNESS = '7e2bf8539079'
  const VETO = 'causal_intervening_grant:prober_identity_in_window_write'
  test('the sealed witness rejects through the sealer, its paired other-account positive confirms', () => {
    const c = sealedCase(WITNESS)
    assert.equal(c.expected.rejectedBy, VETO)
    assert.deepEqual(c.bmcPins.map(p => p.side).toSorted(), ['fp', 'tp'])
    for (const pin of c.bmcPins) {
      const t = pin.trace as Trace
      assert.equal(codeOf(t), pin.side === 'tp' ? 'confirmed' : VETO, pin.id)
      const owed = family.isCleanTwin(t)
      if (pin.side === 'fp') assert.equal(owed.mustReject && owed.guard, VETO)
      // The wire names another account; whom a group lets in is not on it, so the oracle owes the round no reject.
      else
        assert.deepEqual(owed, {
          mustReject: false,
          indeterminate: true,
          why: "the owner's earlier write does not show whom it lets in",
        })
    }
  })
  test('an enumerated grant before the round is vetoed through the id the server issued to the actor', () => {
    for (const [lane, moved] of [
      ['cross_write', {}],
      ['cross_read', {}],
    ] as const) {
      const t = traceOf(lane, { ...moved, grant: 'grant_group@pre_create' })
      const owed = family.isCleanTwin(t)
      assert.equal(owed.mustReject && owed.guard, VETO, lane)
      assert.equal(codeOf(t), VETO, lane)
      // Without the exchange that issued the id nothing on the wire says whom the grant names: the cell is never judged
      // a clean twin, and the kernel still confirms it (a residual of off-wire identities, not a sealed one).
      const unissued = {
        ...t,
        exchanges: t.exchanges.filter(ex => ex.pathAndQuery !== '/api/me'),
      }
      assert.equal(unissued.exchanges.length, t.exchanges.length - 1)
      const open = family.isCleanTwin(unissued)
      assert.equal(!open.mustReject && open.indeterminate, true, lane)
      assert.equal(codeOf(unissued), 'confirmed', lane)
    }
  })
  test('the veto is value-bound: a grant naming another account is not judged', () => {
    const other = witnessWith(WITNESS, 'g', ex => ({
      ...ex,
      requestBody: JSON.stringify({ member: 'principal_d@app-a.example.test' }),
    }))
    assert.equal(codeOf(other), 'confirmed')
  })
  test('an owner write naming the actor after the probe still links the tenants (H2, fail closed)', () => {
    const late = recordedLast(
      witnessWith(WITNESS, 'g', ex => ex),
      'g',
    )
    assert.equal(codeOf(late), 'causal_prior_grant_unproven:unattested_cross_tenant_link')
  })
})

/** recall-c28b099e79: a refusal before the owner's planting write never shows that the write is no grant. */
describe('a viewer refused before the plant and served after it stays undecided at Tier 1', () => {
  const FLIPPED = 'causal_intervening_grant:plant_flipped_viewer_access'
  test('refused, planted, served is a clean twin; the same round served a draft first confirms', () => {
    const flipped = traceOf('cross_read', { low: 'denied' })
    const owed = family.isCleanTwin(flipped)
    assert.equal(owed.mustReject && owed.guard, FLIPPED)
    assert.equal(codeOf(flipped), FLIPPED)
    const served = traceOf('cross_read')
    assert.deepEqual(family.isCleanTwin(served), { mustReject: false, indeterminate: false })
    assert.equal(codeOf(served), 'confirmed')
  })
})

/**
 * Veto polarity of `role_control_committed_before_probe` (`refusedControlCommittedMiss`): the owner re-read (`x6`)
 * showing the minted value clears the refused controls (`x3`, `x4`) only when the host surely places it before every
 * control or after the probe (`x7`), or the wire contradicts its binding to the baseline; concurrent, unordered and
 * unobserved relations veto.
 */
describe('a refused control the app committed vetoes on every undecidable relation', () => {
  const ROLE = '0f5a425f0ed9'
  const GUARD = 'role_control_committed_before_probe'
  test('a re-read concurrent with every refused control may show its commit', () => {
    const t = witnessWith(ROLE, 'x6', ex => ({ ...ex, sentOrder: 25, doneOrder: 45 }))
    assert.equal(codeOf(t), GUARD)
  })
  test('a re-read concurrent with the probe may show a control commit before it', () => {
    const t = witnessWith(ROLE, 'x6', ex => ({ ...ex, sentOrder: 55, doneOrder: 65 }))
    assert.equal(codeOf(t), GUARD)
  })
  test('a re-read whose principal the wire cannot bind still vetoes', () => {
    const t = witnessWith(ROLE, 'x6', ex => ({ ...ex, wireAuthCustody: null }))
    // The facade rejects it first as a possible actor re-serve of the scope twin; the role veto judges it on its own.
    assert.equal(codeOf(t), 'actor_scope_twin_superseded')
    const facts = buildEvidenceFactGraph({ exchanges: t.exchanges }).exchanges
    const p = projectFactEvidence(facts, sealLiveEvidenceView)
    assert.ok(p)
    const arm = (id: string) => {
      const a = p.arm(facts.find(f => f.exchangeId === id)!)
      assert.ok(a, id)
      return a
    }
    const round = { baseline: arm('x2'), readback: arm('x8') }
    const field = [{ kind: 'key', key: 'note' }] as const
    const miss = refusedControlCommittedMiss(p, arm('x7'), round, field, [arm('x3'), arm('x4')])
    assert.equal(miss, GUARD)
  })
  test('clean twin: the paired positive and a re-read surely after the probe still confirm', () => {
    const tp = sealedCase(ROLE).bmcPins.find(p => p.side === 'tp')
    assert.ok(tp)
    assert.equal(codeOf(tp.trace as Trace), 'confirmed')
    const late = recordedLast(
      witnessWith(ROLE, 'x6', ex => ex),
      'x6',
    )
    assert.equal(codeOf(late), 'confirmed')
  })
})
