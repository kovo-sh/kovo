/**
 * Rung-1 (<5s, $0, no network) pins for the closed `RoundRejectFacts` ADT (PROVE-DX W0-adt):
 *   - the kind list below is exactly the `RoundRejectKind` union (`satisfies` a total record: a missing or extra arm
 *     fails `tsc`), and the leaf sanitizer is exhaustive over every arm (`assertNever` throws on an unknown kind);
 *   - witness kinds never collide with a registered reject code (`ORACLE_REJECT_CODE_REGISTRIES`);
 *   - `RolePremiseGapFacts` stays the backward-compatible `role_premise_gap` arm (same shape, same leaf scrub);
 *   - the `unwitnessed` sentinel is never a `typed_fact` witness (telemetry reports `witness_kind.none`).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { assertNever } from '../src/shared/run-status.ts'
import { ORACLE_REJECT_CODE_REGISTRIES } from '../src/server/verify/leads/reject-codes/registry.ts'
import {
  rejectFactsWithLeaves,
  type RoundRejectKind,
} from '../src/server/verify/coding-prove/prove-reject-facts-types.ts'
import type {
  RolePremiseGapFacts,
  RoundRejectFacts,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { rejectionFactsOf } from '../src/server/verify/coding-prove/prove-rejection-facts.ts'

const KINDS = {
  role_premise_gap: true,
  grant_veto: true,
  object_binding_gap: true,
  role_slot_gap: true,
  protocol_custody_gap: true,
  baseline_readback_unbound: true,
  readback_shape_diff: true,
  control_or_budget_gap: true,
  tenancy_topology_gap: true,
  field_scope_claim_gap: true,
  causal_transition_gap: true,
  mint_free_write_miss: true,
  policy_effect_sealed: true,
  owner_object_mismatch: true,
  mutation_canary_unstored: true,
  causal_read_unarmed: true,
  private_read_custody_gap: true,
  public_veto: true,
  seed_custody_fact: true,
  stored_render_gap: true,
  stored_twin_parity_drift: true,
  false_arm_response: true,
  slot_variance_gap: true,
  clean_twin_fired_gap: true,
  probe_silence: true,
  twin_hydration_unsettled: true,
  math_challenge_gap: true,
  conservation_gap: true,
  unborn_address_gap: true,
  unlisted_hop_reject: true,
  session_cookie_custody_gap: true,
  grant_window_intruder: true,
  canary_echo_exchanges: true,
  phase_attribution_gap: true,
  unwitnessed: true,
} as const satisfies Record<RoundRejectKind, true>
const ALL_ROUND_REJECT_KINDS = Object.keys(KINDS) as RoundRejectKind[]

/** A compile-time exhaustive switch: adding an arm without a case here fails `tsc`. */
function sample(kind: RoundRejectKind): RoundRejectFacts {
  switch (kind) {
    case 'role_premise_gap':
      return roleGap
    case 'grant_veto':
      return {
        kind,
        citationScope: 'run_wide',
        citedExchangeId: 'run:r1:0',
        grantActorIsProbePersona: false,
        sameCredentialFingerprint: false,
        grantTenantIsOwner: true,
        reanchor: { kind: 'none' },
      }
    case 'object_binding_gap':
      return {
        kind,
        skippedOwnerResponseStep: 2,
        anchorRootIds: ['id:number(2):id'],
        locationStaticTail: 'T/edit',
        candidateIds: ['T1'],
        observedIds: ['T2'],
      }
    case 'role_slot_gap':
      return {
        kind,
        origin: 'role_tag',
        missing: ['probe'],
        ambiguous: ['baseline'],
        present: [],
        personaCollisions: ['bob'],
      }
    case 'protocol_custody_gap':
      return {
        kind,
        subOracle: 'csrf_bypass',
        subGap: { gap: 'arm_target_mismatch', role: 'probe', expected: 'T/a', observed: 'T/b' },
      }
    case 'baseline_readback_unbound':
      return { kind, candidateReadSteps: [1], failedPredicate: 'not_before_action' }
    case 'readback_shape_diff':
      return { kind, step: 3, expectedKeys: ['T.k'], observedKeys: [] }
    case 'control_or_budget_gap':
      return { kind, gap: { gap: 'missing_leg', leg: 'anon' } }
    case 'tenancy_topology_gap':
      return {
        kind,
        pivot: { gap: 'same_tenant_not_cross_tenant', oracle: 'intra_tenant_rbac', mode: 'bfla' },
        probePersona: 'bob',
        probeTenant: 't1',
        peers: ['alice'],
      }
    case 'field_scope_claim_gap':
      return {
        kind,
        binarySteps: [2],
        contentType: 'T/pdf',
        baselinePersona: 'alice',
        probePersona: 'bob',
      }
    case 'causal_transition_gap':
      return { kind, reason: 'owner_readback_missing', probeStep: 3, ownerReadSteps: [2] }
    case 'mint_free_write_miss':
      return {
        ...{ kind, lane: 'db_row_diff', reason: 'T-reason', detail: 'T-detail', probeStep: 3 },
        mintFreeMiss: {
          kind: 'kernel_primitive',
          primitive: 'typed_state_delta',
          reason: 'T-code',
        },
      }
    case 'policy_effect_sealed':
      return { kind, effect: 'disclosure', sealedClaims: ['tenancy_canary'], tier1Reach: null }
    case 'owner_object_mismatch':
      return {
        kind,
        proberPersona: 'bob',
        ownerPersona: 'alice',
        probedPath: 'T/items/2',
        ownerReadPath: 'T/items/1',
        proberRereadStep: 4,
      }
    case 'mutation_canary_unstored':
      return { kind, ownerPersona: 'bob', probeStep: 3, ownerReadStep: 4, ownerView: 'unchanged' }
    case 'causal_read_unarmed':
      return {
        kind,
        reason: 'viewer_baseline_missing',
        probeStep: 2,
        plantSteps: [1],
        viewerBaselineStep: null,
      }
    case 'private_read_custody_gap':
      return { kind, ownerResponseSteps: [1], probeStep: 2, adoptedValues: 0 }
    case 'public_veto':
      return { kind, anonControlSteps: [1, 3], anonOkSteps: [3], canaryEchoSteps: [3] }
    case 'seed_custody_fact':
      return {
        kind,
        status: 'unattested_read_seed',
        blockedMarkers: 2,
        missingLeg: 'db_plant_custody',
        remedy: 'create_fresh_object_in_round',
        tier2JudgedEligible: true,
      }
    case 'stored_render_gap':
      return {
        kind,
        missing: ['baseline_read'],
        benignStoreStep: 1,
        challengeStoreStep: 3,
        boundReadSteps: [4],
        unboundReadSteps: [2],
      }
    case 'stored_twin_parity_drift':
      return {
        kind,
        dimension: 'query_shape',
        probe: {
          persona: 'bob',
          page: { origin: 'T-origin', pathTemplate: 'T/items/:id' },
          queryKeys: ['Tab'],
        },
        twin: { persona: 'bob', page: null, queryKeys: null },
      }
    case 'false_arm_response':
      return {
        kind,
        arms: [{ step: 4, exchangeId: 'hx-4', status: 422, outcome: 'refused', body: 'T-body' }],
      }
    case 'slot_variance_gap':
      return {
        kind,
        field: 'T-field',
        controlValue: 'T-control',
        probeValue: 'T-probe',
        controlSeq: 1,
        probeSeq: 2,
        fields: ['T-field'],
      }
    case 'clean_twin_fired_gap':
      return {
        kind,
        controlUrl: 'T-origin/items/1',
        controlSeq: 2,
        afterWrite: true,
        sameRecord: true,
      }
    case 'probe_silence':
      return { kind, renderedMarkupCarriesNonce: true }
    case 'twin_hydration_unsettled':
      return { kind, subCause: 'live_page_closed_silent', elapsedMs: 40 }
    case 'math_challenge_gap':
      return { kind, minted: true, sent: false }
    case 'conservation_gap':
      return { kind, missingSync: true, missingObserve: false, detail: 'T-detail' }
    case 'unborn_address_gap':
      return { kind, probePersona: 'bob', probeMethod: 'GET', probePath: 'T/search' }
    case 'unlisted_hop_reject':
      return {
        kind,
        hops: [
          { exchangeId: 'hx-2', persona: 'bob', method: 'GET', path: 'T/join?c=1', status: 200 },
        ],
        wireEffectSealed: false,
      }
    case 'session_cookie_custody_gap':
      return { kind, probeSignedIn: true, attestedCookies: 0 }
    case 'grant_window_intruder':
      return {
        kind,
        intruders: [{ exchangeId: 'hx-2', persona: 'alice', method: 'POST', path: 'T/records' }],
        nextMove:
          'send the listed request after the probe, or drop it: nothing else may run from plant to probe',
      }
    case 'canary_echo_exchanges':
      return {
        kind,
        echoes: [{ exchangeId: 'hx-3', persona: 'anon', method: 'PUT', path: 'T/records/1' }],
      }
    case 'phase_attribution_gap':
      return { kind, phase: 'probe', refusal: { kind: 'mixed_jar_lineage', jars: ['T-a', 'T-b'] } }
    case 'unwitnessed':
      return { kind }
    default:
      return assertNever(kind, 'round reject kind')
  }
}

const roleGap: RolePremiseGapFacts = {
  kind: 'role_premise_gap',
  probeMethod: 'PATCH',
  probeIsReadOperation: false,
  probePath: '/fixture-a/settings',
  probePersona: 'member',
  probeServed: true,
  denialWitnessCount: 1,
  writeDenialWitnesses: 1,
  writeDenialRoutes: ['DELETE T/keys/{id}'],
  peerPivot: { route: 'T/keys', mode: 'write', peers: ['carol'] },
  crossTenantPivot: null,
  wireEffectSealed: false,
}

const tag = (s: string): string => (s.startsWith('T') ? `<${s}>` : s)

describe('RoundRejectFacts: closed, exhaustive', () => {
  it('the closed union has exactly 35 arms, each sampled by an exhaustive switch', () => {
    assert.equal(ALL_ROUND_REJECT_KINDS.length, 35)
    for (const kind of ALL_ROUND_REJECT_KINDS) assert.equal(sample(kind).kind, kind)
  })

  it('the leaf sanitizer covers every arm and fails closed on an unknown kind', () => {
    for (const kind of ALL_ROUND_REJECT_KINDS) {
      const out = rejectFactsWithLeaves(sample(kind), tag)
      assert.equal(out.kind, kind)
      assert.ok(!JSON.stringify(out).includes('"T'), `${kind}: an unscrubbed target leaf survived`)
    }
    const rogue = { kind: 'rogue' } as unknown as RoundRejectFacts
    assert.throws(() => rejectFactsWithLeaves(rogue, tag), /round reject facts/)
  })
})

describe('RoundRejectKind is disjoint from the reject-code registry', () => {
  it('no witness kind is a registered reject code', () => {
    const codes = new Set(
      ORACLE_REJECT_CODE_REGISTRIES.flatMap(r => [
        ...Object.keys(r.kernel),
        ...Object.keys(r.host),
        ...Object.keys(r.refuted),
      ]),
    )
    assert.ok(codes.size > 0)
    assert.deepEqual(
      ALL_ROUND_REJECT_KINDS.filter(k => codes.has(k)),
      [],
    )
  })
})

describe('role_premise_gap backward compatibility', () => {
  it('keeps its shape and scrubs only its target-derived routes', () => {
    const out = rejectFactsWithLeaves(roleGap, tag)
    assert.deepEqual(out, {
      ...roleGap,
      writeDenialRoutes: ['DELETE T/keys/{id}'],
      peerPivot: { route: '<T/keys>', mode: 'write', peers: ['carol'] },
    })
  })
})

describe('unwitnessed sentinel', () => {
  it('is never a typed_fact witness: telemetry reports witness_kind.none', () => {
    const counters: string[] = []
    const base = {
      rejecting: { exchanges: [], scrub: (t: string) => t },
      contract: {
        unresolvedModes: null,
        roles: [],
        mints: [],
        params: [],
        anonControlRecorded: null,
        chronology: null,
      },
      stateDelta: null,
      visibility: null,
      onCounter: (name: string) => counters.push(name),
    }
    const none = rejectionFactsOf({ ...base, result: { facts: { kind: 'unwitnessed' } } })
    assert.equal(none.witness, null)
    const typed = rejectionFactsOf({ ...base, result: { facts: roleGap } })
    assert.equal(typed.witness?.kind, 'typed_fact')
    assert.deepEqual(
      counters.filter(c => c.startsWith('coding_prove.reject.witness_kind.')),
      ['coding_prove.reject.witness_kind.none', 'coding_prove.reject.witness_kind.typed_fact'],
    )
  })
})
