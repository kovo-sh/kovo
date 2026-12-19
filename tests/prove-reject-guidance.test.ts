/**
 * PROVE-DX W1: `why:` / `fix:` lines are projections of the typed `RoundRejectFacts` (<1s, pure). Each case flips one
 * typed fact and pins that the line follows it; `unwitnessed` and a non-typed witness render nothing, and the plain
 * `kovo-run --prove` verdict carries the lines its rejection facts produce.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  buildProveJsonV2,
  type ProveTextView,
} from '../src/server/engine/coding-swarm/kovo-run-prove-text.ts'
import type { RoundRejectFacts } from '../src/server/verify/coding-prove/prove-reject-facts-types.ts'
import {
  rejectGuidanceOf,
  rejectGuidanceOfWire,
} from '../src/server/verify/coding-prove/prove-reject-guidance.ts'

type FactsOf<K extends RoundRejectFacts['kind']> = Extract<RoundRejectFacts, { kind: K }>

const roleSlot = (over: Partial<FactsOf<'role_slot_gap'>> = {}): RoundRejectFacts => ({
  kind: 'role_slot_gap',
  origin: 'role_tag',
  missing: ['probe'],
  present: ['control'],
  personaCollisions: [],
  ...over,
})

describe('prove-reject-guidance', () => {
  it('role_slot_gap: one SDK v2 fix per open slot (kovo.diff arm or kovo.bind of user.fetch)', () => {
    assert.deepEqual(rejectGuidanceOf(roleSlot()).fix, [
      'kovo.diff({ probe: () => user.fetch(url, init), ... })',
    ])
    assert.deepEqual(rejectGuidanceOf(roleSlot({ missing: ['victimSetup', 'control'] })).fix, [
      'kovo.bind({ victimSetup: await user.fetch(url, init) })',
      'kovo.diff({ control: () => user.fetch(url, init), ... })',
    ])
    const why = rejectGuidanceOf(roleSlot({ personaCollisions: ['alice'] })).why
    assert.deepEqual(why, [
      'open slots [probe] filled [control] via role_tag',
      'persona names as slots [alice]',
    ])
    for (const g of [rejectGuidanceOf(roleSlot())])
      assert.ok(
        g.fix.every(l => !/\{ role\b|kovo\.http\(/.test(l)),
        g.fix.join('\n'),
      )
  })

  it('grant_veto: fix follows the re-anchor and grant-actor facts', () => {
    const veto = (
      reanchor: FactsOf<'grant_veto'>['reanchor'],
      actor: boolean,
    ): RoundRejectFacts => ({
      kind: 'grant_veto',
      citationScope: 'in_window',
      citedExchangeId: 'ex-3',
      grantActorIsProbePersona: actor,
      sameCredentialFingerprint: false,
      grantTenantIsOwner: true,
      reanchor,
    })
    assert.deepEqual(
      rejectGuidanceOf(veto({ kind: 'in_window_grant', exchangeId: 'ex-1' }, false)).fix,
      ['re-anchor on in-window grant ex-1'],
    )
    assert.deepEqual(rejectGuidanceOf(veto({ kind: 'none' }, true)).fix, [
      'probe as a persona that sent no grant',
    ])
    assert.deepEqual(rejectGuidanceOf(veto({ kind: 'none' }, false)).fix, [])
  })

  it('role_premise_gap: peer pivot and denial count drive the fix', () => {
    const base: FactsOf<'role_premise_gap'> = {
      kind: 'role_premise_gap',
      probeMethod: 'POST',
      denialWitnessCount: 2,
      unresolved: null,
      writeDenialWitnesses: 0,
      writeDenialRoutes: [],
      autoGuardUnresolved: null,
      peerPivot: null,
    }
    assert.deepEqual(rejectGuidanceOf(base).fix, [])
    assert.deepEqual(rejectGuidanceOf({ ...base, denialWitnessCount: 0 }).fix, [
      "kovo-run --premise 'POST <path>' --as <probe persona>",
    ])
    const pivot = { route: 'cross_tenant_write', mode: 'write' as const, peers: ['bob'] }
    assert.deepEqual(rejectGuidanceOf({ ...base, peerPivot: pivot }).fix, [
      'kovo-run --prove cross_tenant_write --mode write (equal-rank peers [bob])',
    ])
  })

  it('object_binding_gap / readback_shape_diff / baseline_readback_unbound fixes read their facts', () => {
    const obj: FactsOf<'object_binding_gap'> = {
      kind: 'object_binding_gap',
      skippedOwnerResponseStep: 2,
      anchorRootIds: ['id:uuid:string'],
      locationStaticTail: null,
      candidateIds: ['a1'],
      observedIds: ['b2'],
    }
    assert.deepEqual(rejectGuidanceOf(obj).fix, ['address an id step #2 returned: [a1]'])
    assert.deepEqual(rejectGuidanceOf({ ...obj, skippedOwnerResponseStep: null }).fix, [])
    const shape: RoundRejectFacts = {
      kind: 'readback_shape_diff',
      step: 4,
      expectedKeys: ['id', 'email'],
      observedKeys: ['id'],
    }
    assert.deepEqual(rejectGuidanceOf(shape).fix, ['read a view carrying [email]'])
    const unbound = (candidateReadSteps: readonly number[]) =>
      rejectGuidanceOf({
        kind: 'baseline_readback_unbound',
        candidateReadSteps,
        failedPredicate: 'not_before_action',
      }).fix
    assert.deepEqual(unbound([]), [
      'kovo.bind({ baseline: await user.fetch(readUrl) }) before the action',
    ])
    assert.deepEqual(unbound([1, 3]), [
      "bind as baseline a 2xx GET of the action's route sent before it (not [#1,#3])",
    ])
  })

  it('protocol_custody_gap and control_or_budget_gap switch on their closed sub-gaps', () => {
    const custody = (
      subGap: Extract<FactsOf<'protocol_custody_gap'>, { subOracle: string }>['subGap'],
    ) => rejectGuidanceOf({ kind: 'protocol_custody_gap', subOracle: 'csrf_bypass', subGap })
    assert.deepEqual(custody({ gap: 'mint_missing', kinds: ['mutationCanary'] }).fix, [
      "kovo.mint('mutationCanary')",
    ])
    assert.deepEqual(custody({ gap: 'arm_order', early: 'control', late: 'probe' }).fix, [
      'record control before probe',
    ])
    const leg = (l: 'anon' | 'outsider' | 'control') =>
      rejectGuidanceOf({ kind: 'control_or_budget_gap', gap: { gap: 'missing_leg', leg: l } }).fix
    assert.deepEqual(leg('anon'), ['await kovo.users.anon.fetch(url, init)'])
    assert.deepEqual(leg('control'), ['kovo.diff({ control: () => user.fetch(url, init), ... })'])
  })

  it('causal_transition_gap / private_read_custody_gap fixes read their step facts', () => {
    const unarmed = {
      kind: 'causal_transition_gap',
      reason: 'owner_readback_missing',
      probeStep: 3,
    } as const
    const lone = rejectGuidanceOf({ ...unarmed, ownerReadSteps: [2] })
    assert.deepEqual(lone.why, [
      'causal write unarmed=owner_readback_missing probe=#3 ownerReads=[#2]',
    ])
    assert.deepEqual(lone.fix, ['kovo.diff({ observe: () => owner.fetch(url), control, probe })'])
    assert.deepEqual(rejectGuidanceOf({ ...unarmed, ownerReadSteps: [2, 4] }).fix, [])
    const custody = { kind: 'private_read_custody_gap', probeStep: 2, adoptedValues: 0 } as const
    const owned = rejectGuidanceOf({ ...custody, ownerResponseSteps: [1] })
    assert.deepEqual(owned.why, ['no read custody probe=#2 ownerResponses=[#1] adopted=0'])
    assert.deepEqual(owned.fix, ['probe an id owner step [#1] returned'])
    assert.deepEqual(rejectGuidanceOf({ ...custody, ownerResponseSteps: [] }).fix, [
      'kovo.bind({ beforeRead: await owner.fetch(url) })',
    ])
  })

  it('unwitnessed and non-typed wire witnesses render no guidance', () => {
    assert.deepEqual(rejectGuidanceOf({ kind: 'unwitnessed' }), { why: [], fix: [] })
    const wire = (witness: { kind: string } | null) => ({
      witness,
      contractGaps: [],
      truncation: { truncated: false } as const,
    })
    assert.deepEqual(rejectGuidanceOfWire(undefined), { why: [], fix: [] })
    assert.deepEqual(rejectGuidanceOfWire(wire({ kind: 'contract_slot' })), { why: [], fix: [] })
    const unknown = { kind: 'typed_fact', fact: { kind: 'not_a_family' }, citation: null }
    assert.deepEqual(rejectGuidanceOfWire(wire(unknown)), { why: [], fix: [] })
    const typed = { kind: 'typed_fact', fact: roleSlot(), citation: null }
    assert.deepEqual(rejectGuidanceOfWire(wire(typed)).fix, rejectGuidanceOf(roleSlot()).fix)
  })

  it('the --prove verdict carries the typed-fact why / fix lines', () => {
    const outcome = {
      confirmed: false,
      oracle: 'header_contract',
      round: 1,
      reasonCode: 'missing_settlement_roles',
      failedStage: 'settlement',
      rejectionFacts: {
        witness: { kind: 'typed_fact', fact: roleSlot(), citation: null },
        contractGaps: [],
        truncation: { truncated: false },
      },
    } as unknown as ProofScriptOutcome
    const view: ProveTextView = {
      disposition: {
        kind: 'setup_gap',
        reasonCode: 'missing_settlement_roles',
        operationKey: null,
      },
      outcome,
      mode: 'open_redirect',
      script: '',
      exchanges: [],
      savedSeq: 1,
      errorCard: { kind: 'none' },
      recipe: null,
      repeatCount: null,
    }
    const doc = buildProveJsonV2(view)
    assert.ok(
      doc.why.includes('open slots [probe] filled [control] via role_tag'),
      doc.why.join('\n'),
    )
    assert.deepEqual(doc.fix, ['kovo.diff({ probe: () => user.fetch(url, init), ... })'])
  })
})
