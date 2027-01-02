/**
 * A write the application answered `2xx` reaches the blind reviewer as what it is: accepted, with no change observed. It is
 * never reported as a `state_delta`, every `$0` refusal still stands in front of it, and it convicts only on cited executable
 * source, never on its own answer: a search sent over `POST` is accepted just the same.
 */
import { statedAs } from './helpers/stated-verdict.ts'
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import { selectionClassOf } from '../src/server/verify/leads/lead-admission-control-gap.ts'
import { addsWitness, objectAttemptOf } from '../src/server/verify/leads/lead-object-attempts.ts'
import { projectDefenseCaseFile } from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import type { BriefedCase } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import {
  resumeFirstReview,
  type AnsweredFirstReview,
} from '../src/server/verify/policy-corroboration/first-review.ts'
import {
  readImpactGapOf,
  readImpactOf,
} from '../src/server/verify/policy-corroboration/read-impact.ts'
import { isWitnessedEffect } from '../src/server/verify/policy-corroboration/accepted-write.ts'
import {
  canonicalSealedEffectKeyOf,
  claimsOfLeads,
} from '../src/server/verify/policy-corroboration/sealed-effect-claims.ts'
import type { SpanVerification } from '../src/server/verify/policy-corroboration/span-attestor.ts'
import { writtenRecordOwnerOf } from '../src/server/verify/policy-corroboration/own-record-defect.ts'
import {
  decodeSubmitVerdict,
  submitVerdictRejectionText,
} from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import {
  settleTier2Assessment,
  type Tier2Assessment,
  type VerdictConfidence,
} from '../src/server/verify/policy-corroboration/verdict.ts'
import { reviewedOperationOf } from '../src/server/verify/policy-corroboration/wire-facts.ts'
import { tier2CvssOf } from '../src/server/verify/tier2-cvss-facts.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import {
  admissibleLiveEffectOf,
  thinWireEffectOf,
  type SealedEffectSource,
} from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { selectUnifiedReviewCandidates } from '../src/server/verify/policy-corroboration/unified-intake.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { seriousnessOf } from '../src/server/orchestration/judging-money.ts'
import { cvssV31BaseScore, cvssV31Severity, cvssV31Vector } from '../src/shared/cvss-v31.ts'
import { VULN_TAXONOMY } from '../src/vuln-taxonomy.ts'
import {
  assertNoHighImpact,
  assertWarnsOfNoObservedChange,
  NO_OBSERVED_CHANGE,
} from './helpers/accepted-write-invariants.ts'
import { repoPath } from './helpers/branded-seams.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { NO_SOURCE_FACTS, offerOf, SENSOR_SAW_MUTATION, WIRE_ONLY } from './helpers/review-offer.ts'

const ITEM = '/api/items/7'
const fact = (
  exchangeId: string,
  seq: number,
  who: string | null,
  method: string,
  over: Partial<KisFact> = {},
): KisFact => ({
  ...{ exchangeId, seq, sentOrder: seq * 10, doneOrder: seq * 10 + 1 },
  ...{ origin: 'http://app-a.test', method, path: ITEM, status: 200 },
  requestHeaders: { 'content-type': 'application/json' },
  responseHeaders: { 'content-type': 'application/json' },
  ...{
    actorPersona: who,
    actorTenant: who === null ? null : `t-${who}`,
    isAnonymous: who === null,
  },
  ...over,
})
const answering = (body: unknown): Partial<KisFact> => ({
  ...{ responseBody: JSON.stringify(body), responseJson: body },
})
const write = (over: Partial<KisFact> = {}): KisFact =>
  fact('p', 5, 'bob', 'PATCH', {
    ...{ requestBody: '{"title":"renamed-5b9e"}', ...answering({ ok: true }) },
    ...over,
  })

const capsuleOf = (
  facts: readonly KisFact[],
  over: Partial<KernelInputSnapshotV1> = {},
): KernelInputSnapshotV1 =>
  ({
    ...{ schemaVersion: 1, oracle: 'tenancy_canary', opId: null, outcome: 'rejected' },
    ...{ reasonCode: 'r', failedStage: null, facts, canaries: [], policyPremise: null },
    personas: ['ada', 'bob'].map(handle => ({ handle, tenantRef: `t-${handle}`, role: null })),
    claims: {
      probe: 'p',
      anonControls: [],
      controls: [],
      transcript: facts.map(f => f.exchangeId),
    },
    verdict: { confirmed: false, reasonCode: 'r', rejectedBy: 'r', reason: 'rejected' },
    ...over,
  }) as KernelInputSnapshotV1
const settledOf = (
  snapshot: KernelInputSnapshotV1,
  effects: SealedEffectSource = WIRE_ONLY,
): string => {
  const s = thinWireEffectOf(snapshot, effects)
  switch (s.kind) {
    case 'live_effect':
      return `live_effect: ${s.effect.kind}`
    case 'source_only':
      return `source_only: ${s.witness.kind}`
    case 'refused':
      return `refused: ${s.reason}`
  }
}
const ACCEPTED = 'live_effect: accepted_write'

describe('what an accepted write is', () => {
  test('a 2xx write with no readback is a live effect of its own kind, with the status it got', () => {
    for (const status of [200, 201, 202, 204]) {
      const snapshot = capsuleOf([write({ status })])
      const effect = { kind: 'accepted_write', probeExchangeId: 'p', status }
      const settled = thinWireEffectOf(snapshot, WIRE_ONLY)
      assert.ok(settled.kind === 'live_effect')
      assert.deepEqual(settled.effect, effect)
      assert.deepEqual(admissibleLiveEffectOf(snapshot, snapshot.facts[0]!), effect)
    }
  })

  test('where a sensor saw the change, the change itself is the effect', () => {
    const snapshot = capsuleOf([write()])
    assert.equal(settledOf(snapshot, SENSOR_SAW_MUTATION), 'live_effect: state_delta')
  })

  test('the owner reads the change back: a state delta, and never an accepted write', () => {
    const read = (id: string, seq: number, title: string): KisFact =>
      fact(id, seq, 'ada', 'GET', answering({ id: 7, title }))
    const changed = [read('b', 1, 'old'), write(), read('a', 9, 'renamed-5b9e')]
    assert.equal(settledOf(capsuleOf(changed)), 'live_effect: state_delta')
    const unchanged = [read('b', 1, 'old'), write(), read('a', 9, 'old')]
    assert.equal(settledOf(capsuleOf(unchanged)), ACCEPTED)
  })
})

describe('what stays out', () => {
  test('a read that was answered with nothing', () => {
    for (const answer of [{ responseBody: '' }, answering({}), answering([])]) {
      const probe = fact('p', 5, 'bob', 'GET', answer)
      assert.equal(settledOf(capsuleOf([probe])), 'source_only: served_only')
      assert.equal(admissibleLiveEffectOf(capsuleOf([probe]), probe), null)
    }
    const bare = fact('p', 5, 'bob', 'GET', answering(null))
    assert.equal(settledOf(capsuleOf([bare])), 'refused: wire_read_lacks_counterparty_data')
    assert.equal(admissibleLiveEffectOf(capsuleOf([bare]), bare), null)
  })

  test('a redirect, a refusal and a failure', () => {
    const redirect = (location: string) =>
      write({ status: 302, responseHeaders: { location }, responseBody: '', responseJson: null })
    assert.equal(settledOf(capsuleOf([redirect(`${ITEM}/done`)])), 'source_only: served_only')
    assert.equal(settledOf(capsuleOf([redirect('/login')])), 'refused: probe_not_served')
    for (const status of [400, 403, 404, 409, 500])
      assert.equal(settledOf(capsuleOf([write({ status })])), 'refused: probe_not_served')
  })

  test('a 2xx whose own envelope states a refusal', () => {
    const gql = (body: unknown): KisFact =>
      write({
        ...{ method: 'POST', path: '/graphql', ...answering(body) },
        requestBody: JSON.stringify({ query: 'mutation { renameItem(id: 7) { ok } }' }),
      })
    const denied = { errors: [{ message: 'no', extensions: { code: 'FORBIDDEN' } }], data: null }
    assert.notEqual(settledOf(capsuleOf([gql(denied)])), ACCEPTED)
    assert.equal(settledOf(capsuleOf([gql({ data: { renameItem: { ok: true } } })])), ACCEPTED)
  })

  test('a public object, a polluted round, and the two refusals of a read', () => {
    const anonymous = fact('n', 6, null, 'PATCH', { ...answering({ ok: true }) })
    assert.equal(settledOf(capsuleOf([write(), anonymous])), 'refused: anonymous_public_object')
    const polluted = capsuleOf([write()], {
      reasonCode: 'intervening_role_mutation',
      verdict: {
        ...{ confirmed: false, reasonCode: 'intervening_role_mutation' },
        ...{ rejectedBy: 'intervening_role_mutation', reason: 'rejected' },
      },
    })
    assert.equal(settledOf(polluted), 'refused: intervening_state_pollution')
    const read = fact('p', 5, 'bob', 'GET', answering({ id: 7, title: 'cnry-71f0c2aa' }))
    assert.equal(settledOf(capsuleOf([read])), 'refused: wire_read_lacks_counterparty_data')
    const own = {
      ...{ value: 'cnry-71f0c2aa', purpose: 'victim_seed', ownerPersona: 'bob' },
      ...{ ownerTenant: 't-bob', mintedInExchangeId: null, mintedSeq: null },
    } as const
    assert.equal(settledOf(capsuleOf([read], { canaries: [own] })), 'refused: own_object_disclosed')
  })

  test('a claim that is no access-control question, and one on a sink or another site', () => {
    for (const oracle of ['serial_twin_race', 'compute_expr', 'browser_csrf'])
      assert.equal(settledOf(capsuleOf([write()], { oracle })), 'source_only: served_only', oracle)
  })
})

describe('what the lead and the reviewer are told', () => {
  const lead = {
    ...{ id: 'lead-1', origin: 'http://app-a.test', method: 'PATCH', evidence: {} },
    ...{ pathTemplate: '/api/items/:id', operationKey: 'PATCH /api/items/:id' },
    ...{ vulnClass: 'bola', oracle: 'tenancy_canary', admitClass: 'premise_gap' },
    ...{ rejectCode: 'r', kisSnapshotId: 'kis-1', exchangeIds: [] },
  } as unknown as StoredVerificationLead
  const reviewOf = (...snapshots: readonly KernelInputSnapshotV1[]) =>
    reviewOfLead(lead, ...snapshots)
  const reviewOfLead = (
    on: StoredVerificationLead,
    ...snapshots: readonly KernelInputSnapshotV1[]
  ) => {
    const [entry] = selectUnifiedReviewCandidates(
      {
        leads: [on],
        witnessesOf: () =>
          leadWitnessesOf(snapshots.map((s, i) => leadWitness(on, s, `kis-${i + 1}`))),
        ...{ observedDenialsOf: () => [], settledChoices: new Map(), secrets: [] },
        ...{ effects: WIRE_ONLY, authority: NO_RUN_AUTHORITY, source: NO_SOURCE_FACTS },
      },
      hostDrawOf({ kind: 'seeded', seed: 1 }),
    )
    assert.ok(entry?.kind === 'review', JSON.stringify(entry))
    return entry.case
  }
  const read = (id: string, seq: number, title: string): KisFact =>
    fact(id, seq, 'ada', 'GET', answering({ id: 7, title }))
  const witnessed = capsuleOf([
    read('b', 1, 'old'),
    write({ exchangeId: 'q' }),
    read('a', 9, 'renamed-5b9e'),
  ])
  const WITNESSED = { ...witnessed, claims: { ...witnessed.claims, probe: 'q' } }

  test('the case file says no change was observed, and only on such a write', () => {
    const text = projectDefenseCaseFile(reviewOf(capsuleOf([write()])).doc)
    assertWarnsOfNoObservedChange(text)
    assert.match(text, /: x1 \(probe\) was answered 200;/)
    assert.match(
      text,
      /For high, verify in the handler it called, and cite, the executable code that changes server state/,
    )
    assert.match(text, /a guarded sibling handler shows nothing about this one/)
    const { effect, doc } = reviewOf(WITNESSED)
    assert.equal(effect.kind, 'state_delta')
    assert.doesNotMatch(projectDefenseCaseFile(doc), NO_OBSERVED_CHANGE)
  })

  test('a search sent like a write is never called one: the host says that it does not know', () => {
    for (const probe of [
      write({ method: 'POST', requestBody: '{"q":"plan"}', ...answering({ results: [] }) }),
      write({ method: 'DELETE', requestBody: undefined, status: 204 }),
    ]) {
      const { doc, effect } = reviewOf(capsuleOf([probe]))
      assert.equal(effect.kind, 'accepted_write')
      assertWarnsOfNoObservedChange(projectDefenseCaseFile(doc), probe.method)
    }
  })

  describe('a read-like request on a record whose prior owner was recorded', () => {
    const pathTemplate = '/items/:id/export'
    const operationKey = `POST ${pathTemplate}`
    const exportLead = { ...lead, method: 'POST', pathTemplate, operationKey }
    const [ADA_ID, BOB_ID] = ['u-ada-51', 'u-bob-52']
    const me = (who: string, seq: number, id: string): KisFact =>
      fact(`me-${who}`, seq, who, 'GET', { path: '/me', ...answering({ id, login: who }) })
    /** The record `owner` holds is read by `reader`, then Bob's request on it is answered `200`. */
    const textOf = (reader: string, owner: string, sent: string) => {
      const held = fact('b', 3, reader, 'GET', {
        ...{ path: '/items/7', ...answering({ id: 7, title: 'plan', userId: owner }) },
      })
      const probe = write({ method: 'POST', path: '/items/7/export', requestBody: sent })
      const facts = [me('ada', 1, ADA_ID), me('bob', 2, BOB_ID), held, probe]
      const { doc, effect } = reviewOfLead(exportLead, capsuleOf(facts))
      assert.equal(effect.kind, 'accepted_write')
      assert.ok(doc.preWriteOwner !== 'none')
      return { text: projectDefenseCaseFile(doc), doc, actor: doc.preWriteOwner.actor }
    }

    test("Ada's record, exported by Bob: its owner lines speak of a request, never of a write", () => {
      const { text, actor } = textOf('ada', ADA_ID, '{"format":"csv"}')
      assert.equal(actor, 'is_not_owner')
      assertWarnsOfNoObservedChange(text)
      assert.match(text, /^probed record before this request \(host-recorded, exchange x\d+\): /m)
      assert.match(text, /never from who sent the request or from what the request names\.$/m)
      assert.match(text, /actor is not pre-write owner: before the request, this record named/)
    })

    test("the actor's own record: a reference it did not hold is named, never set", () => {
      const own = textOf('bob', BOB_ID, '{"format":"csv"}')
      assert.equal(own.actor, 'is_owner')
      assertWarnsOfNoObservedChange(own.text)
      assert.match(own.text, /actor is pre-write owner: before the request, this record named/)
      const moving = textOf('bob', BOB_ID, `{"userId":"${ADA_ID}"}`)
      assert.equal(moving.actor, 'is_owner_moving_record')
      assertWarnsOfNoObservedChange(moving.text)
      assert.match(moving.text, /The request names a reference the record did not hold/)
    })

    test('every relation is worded so, and a shown change keeps the wording of a write', () => {
      const { doc } = textOf('ada', ADA_ID, '{"format":"csv"}')
      assert.ok(doc.preWriteOwner !== 'none')
      for (const actor of [
        ...(['is_owner', 'is_owner_refused_read', 'is_owner_moving_record'] as const),
        ...(['may_be_owner', 'is_not_owner', 'unstated'] as const),
      ]) {
        const at = { ...doc, preWriteOwner: { ...doc.preWriteOwner, actor } }
        assertWarnsOfNoObservedChange(projectDefenseCaseFile(at), actor)
        const shown = projectDefenseCaseFile({ ...at, acceptedWrite: 'none' })
        assert.match(shown, /^probed record before this write \(host-recorded/m, actor)
        assert.doesNotMatch(shown, /before (?:this|the) request|The request names/, actor)
      }
    })
  })

  test('a witness that shows the change is argued before one that was only accepted', () => {
    for (const order of [
      [capsuleOf([write()]), WITNESSED],
      [WITNESSED, capsuleOf([write()])],
    ])
      assert.equal(reviewOf(...order).effect.kind, 'state_delta')
  })

  test('a retry that shows the change rides beside an accepted one, never the other way round', () => {
    const attemptOf = (s: KernelInputSnapshotV1) =>
      objectAttemptOf(
        s,
        s.facts.find(f => f.exchangeId === s.claims.probe)!,
        'premise_gap',
      )
    const [accepted, shown] = [attemptOf(capsuleOf([write()])), attemptOf(WITNESSED)]
    assert.deepEqual([accepted.seals, shown.seals], ['accepted', 'witnessed'])
    assert.equal(addsWitness([accepted], shown), true)
    assert.equal(addsWitness([shown], accepted), false)
  })

  test('acceptance alone opens no lead on an attempt that fell short; a shown change does', () => {
    const classOf = (s: KernelInputSnapshotV1): string =>
      selectionClassOf(
        s,
        s.facts.find(f => f.exchangeId === s.claims.probe)!,
        'glue',
        'missing_witness_role',
      )
    assert.equal(classOf(capsuleOf([write()])), 'glue')
    assert.equal(classOf(WITNESSED), 'control_gap')
  })

  test('one exchange is one question, ranked below a shown change', () => {
    const accepted = { kind: 'accepted_write', probeExchangeId: 'p', status: 200 } as const
    const delta = {
      ...({ kind: 'state_delta', probeExchangeId: 'p', plane: 'http_readback' } as const),
      changed: ['title'],
    } as const
    assert.equal(
      canonicalSealedEffectKeyOf(lead, accepted, 'none'),
      canonicalSealedEffectKeyOf(lead, delta, 'none'),
    )
    assert.ok(seriousnessOf({ effect: accepted }) < seriousnessOf({ effect: delta }))
  })
})

describe('what an accepted write may convict on', () => {
  const ANSWER = '{"results":[{"id":7,"title":"Team plan"}]}'
  const search = fact('p', 5, 'bob', 'POST', {
    ...{ path: '/search', requestBody: '{"q":"plan"}' },
    ...answering(JSON.parse(ANSWER)),
  })
  /** The premise production opens the review on, never a hand-built one. */
  const reviewed = (probe: KisFact) => {
    const snapshot = capsuleOf([probe])
    const wire = thinWireEffectOf(snapshot, WIRE_ONLY)
    assert.ok(wire.kind === 'live_effect' && wire.effect.kind === 'accepted_write')
    return { snapshot, wire, effect: wire.effect, operation: reviewedOperationOf(snapshot, wire) }
  }
  const COMMIT = '0'.repeat(40)
  /** A citation resolved at the intake commit, whose executable text is `line`. */
  const cited = (line: string): SpanVerification => {
    const at = { path: 'src/items.js', startLine: 1, endLine: 1 }
    return {
      ...{ kind: 'verified', executableText: line },
      span: {
        ...{ ...at, path: repoPath(at.path), spanId: 's', commitSha: COMMIT, text: line },
        ...{ fileSha256: 'f'.repeat(64), spanSha256: 'a'.repeat(64) },
      },
    }
  }
  const MUTATES = 'await items.update(id, body)'
  const READS = 'return items.filter(i => i.title.includes(q))'
  const GUARDED_SIBLING = 'if (isAdmin(user)) await items.remove(id)'
  /** The line says nothing by itself: the handler's code was not cited. */
  const BARE = '})'

  const settle = (probe: KisFact, line: string, confidence: VerdictConfidence = 'high') => {
    const { wire, operation } = reviewed(probe)
    const premise = { operation, gatedCredential: 'none' } as const
    const parse = decodeSubmitVerdict(
      {
        ...{ reasoning: 'The handler checks no owner.', ...statedAs(confidence) },
        citations: [{ path: 'src/items.js', startLine: 1, endLine: 1 }],
      },
      offerOf(['high', 'medium', 'low', 'open'], premise),
    )
    assert.ok(parse.kind === 'parsed', JSON.stringify(parse))
    return settleTier2Assessment({
      ...{ operation: 'op', packetSha256: 'b'.repeat(64), premise, intakeCommitSha: COMMIT },
      outcome: { kind: 'replied', reply: parse.reply, checks: [cited(line)] },
      ...{ thinWire: wire, preWriteOwner: 'none' },
      probeResponse: { kind: 'full', text: probe.responseBody! },
    })
  }
  const reasonOf = (settled: Tier2Assessment): string =>
    settled.tier === 'judged' ? 'judged' : settled.reason

  test('the wire never settles it, whatever the request says of itself', () => {
    const impactOf = (kind: Parameters<typeof readImpactOf>[1]['kind'], effect: 'read' | 'write') =>
      readImpactOf({ operation: { kind: 'decoded', effect } }, { kind })
    assert.equal(impactOf('accepted_write', 'write'), 'change_evidence_owed')
    assert.equal(impactOf('accepted_write', 'read'), 'change_evidence_owed')
    const unstated = { operation: { kind: 'unstated' } } as const
    assert.equal(readImpactOf(unstated, { kind: 'accepted_write' }), 'change_evidence_owed')
    assert.equal(impactOf('disclosure', 'read'), 'evidence_owed')
    assert.equal(impactOf('disclosure', 'write'), 'settled_by_wire')
    assert.equal(impactOf('state_delta', 'write'), 'settled_by_wire')
  })

  test('TP: a write with no readback settles on the cited code of its handler', () => {
    const { effect, operation } = reviewed(write())
    assert.equal(readImpactOf({ operation }, effect), 'change_evidence_owed')
    const settled = settle(write(), MUTATES)
    assert.ok(settled.tier === 'judged', reasonOf(settled))
    assert.equal(settled.effect.kind, 'accepted_write', 'the assessment never claims a change')
  })

  test('a search sent like a write: the data it answers with is no evidence of a change', () => {
    const { effect, operation } = reviewed(search)
    // The request does not say that it only reads, so the operation alone would owe nothing.
    assert.deepEqual(operation, { kind: 'decoded', effect: 'write' })
    const impact = readImpactOf({ operation }, effect)
    const response = { kind: 'full', text: ANSWER } as const
    for (const checks of [[], [cited(BARE)]]) {
      assert.match(readImpactGapOf(impact, checks, response)!, /only accepted/)
      assert.equal(
        readImpactGapOf('evidence_owed', checks, response),
        null,
        'a read may rest on it',
      )
    }
    assert.equal(reasonOf(settle(search, BARE)), 'read_impact_unquoted')
  })

  /**
   * The host reads no meaning into a cited line, so it cannot tell a line that reads, or a sibling's, from one that changes
   * state: a reviewer that answers `high` on either is not stopped here. The case file tells it not to; the levels below
   * `high` never settle.
   */
  test('a search whose reviewer cites a read or a guarded sibling stays unproven, and no lower level convicts', () => {
    const { effect, operation } = reviewed(search)
    assert.equal(readImpactOf({ operation }, effect), 'change_evidence_owed')
    for (const line of [READS, GUARDED_SIBLING]) {
      for (const level of ['medium', 'low'] as const)
        assert.equal(reasonOf(settle(search, line, level)), 'label_insufficient_evidence')
      assert.equal(reasonOf(settle(search, line, 'open')), 'label_intentionally_open')
    }
  })

  test('it is graded as a request nobody saw change anything', () => {
    for (const probe of [search, write()]) {
      const { snapshot, effect } = reviewed(probe)
      const gradeOf = (method: string, graded: Parameters<typeof tier2CvssOf>[0]['effect']) =>
        tier2CvssOf({
          ...{ vulnClass: 'bola', method, effect: graded, snapshot },
          effectDataClass: 'sensitive',
        })
      const shown = { kind: 'state_delta', probeExchangeId: 'p', plane: 'http_readback' } as const
      const grade = gradeOf(probe.method, effect)
      assert.ok(grade !== null)
      assert.doesNotMatch(grade.vector, /\/I:H/)
      assert.deepEqual(grade, gradeOf('GET', effect))
      const delta = gradeOf(probe.method, { ...shown, changed: ['title'] })
      assert.match(delta!.vector, /\/I:H/, 'the same write, shown to have landed')
    }
  })

  test('no class grades it at high impact, and the score, vector and severity are those of the capped metrics', () => {
    const { snapshot, effect } = reviewed(write())
    const shown = { kind: 'state_delta', probeExchangeId: 'p', plane: 'http_readback' } as const
    const graded = (vulnClass: string, over: Parameters<typeof tier2CvssOf>[0]['effect']) =>
      tier2CvssOf({
        ...{ vulnClass, method: 'PATCH', effect: over, snapshot },
        effectDataClass: 'sensitive',
      })
    const classes = VULN_TAXONOMY.map(({ id }) => id).filter(id => graded(id, effect) !== null)
    for (const id of [
      ...['bola', 'bfla', 'dual_tenant_abac', 'cross_tenant_data_access', 'mass_assignment'],
      ...['missing_authentication', 'auth_bypass', 'temporal_revocation', 'jwt_forgery'],
      ...['cryptographic_scope_replay', 'cross_surface_pivot', 'password_recovery'],
    ])
      assert.ok(classes.includes(id), `${id} is graded`)
    // The names a sealed round stores its lead under, beside the registered classes they settle as.
    const sealed = ['tenancy_canary', 'self_role_grant', 'exported_artifact_read', 'protocol_state']
    for (const vulnClass of [...classes, ...sealed]) {
      assertNoHighImpact({ vulnClass, method: 'PATCH', effect, snapshot })
      const grade = graded(vulnClass, effect)!
      assert.equal(grade.score, cvssV31BaseScore(grade.components), vulnClass)
      assert.equal(grade.vector, cvssV31Vector(grade.components), vulnClass)
      assert.equal(grade.severity, cvssV31Severity(grade.score), vulnClass)
    }
    // TP twin: the same write, shown to have landed, keeps its class's full impact.
    for (const vulnClass of ['auth_bypass', 'jwt_forgery', 'cryptographic_scope_replay']) {
      const landed = graded(vulnClass, { ...shown, changed: ['title'] })!
      assert.match(landed.vector, /\/C:H\/I:H/, vulnClass)
      assert.ok(landed.score > graded(vulnClass, effect)!.score, vulnClass)
    }
  })

  test("a retry on the actor's own record claims no change, and owes its defect class all the same", () => {
    const OWNED = { actor: 'is_owner', references: [{ name: 'user', value: 'u-1' }] } as const
    const { effect } = reviewed(write())
    const shown = { kind: 'state_delta', probeExchangeId: 'p', plane: 'http_readback' } as const
    const rejectionOn = (on: Parameters<typeof writtenRecordOwnerOf>[1]): string => {
      const offer = {
        ...offerOf(['high', 'medium', 'low', 'open']),
        writtenRecordOwner: writtenRecordOwnerOf(OWNED, on),
      }
      const citations = [{ path: 'src/items.js', startLine: 1, endLine: 1 }]
      const parse = decodeSubmitVerdict(
        { reasoning: 'The handler checks no owner.', ...statedAs('high'), citations },
        offer,
      )
      assert.ok(parse.kind === 'malformed' && parse.reason === 'own_record_defect_unstated')
      return submitVerdictRejectionText(parse, offer)
    }
    const accepted = rejectionOn(effect)
    assert.match(accepted, /this request was addressed to the actor's own record/)
    assert.doesNotMatch(accepted, /host recorded|changed/)
    const landed = rejectionOn({ ...shown, changed: ['title'] })
    assert.match(landed, /the host recorded that this write changed the actor's own record/)
  })

  test('the claims a review carries name classes alone, never a change', () => {
    const claim = { vulnClass: 'bola', oracle: 'tenancy_canary' }
    const other = { vulnClass: 'bola', oracle: 'field_scope_rls' }
    const { effect } = reviewed(write())
    assert.equal(isWitnessedEffect(effect), false)
    assert.deepEqual(claimsOfLeads([claim, other, claim]), [other, claim])
  })
})

describe('an answer given on another effect than the final facts show', () => {
  const ACCEPTED_THEN = { kind: 'accepted_write', probeExchangeId: 'p', status: 200 } as const
  const SHOWN_NOW = {
    ...({ kind: 'state_delta', probeExchangeId: 'p', plane: 'http_readback' } as const),
    changed: ['title'],
  } as const
  const caseOn = (effect: BriefedCase['effect']): BriefedCase =>
    ({
      ...{ effect, question: { kind: 'unspecified' }, shownDenials: [], shownIdentityKeys: [] },
    }) as unknown as BriefedCase
  const ACQUITTED = {
    review: {
      kind: 'assessed',
      verdict: { tier: 'abstain', reason: 'label_intentionally_open' },
      ...{ reply: null, retrievedExchangeIds: null, inspected: [] },
    },
  } as unknown as AnsweredFirstReview
  const CONVICTED = {
    review: {
      ...{ kind: 'assessed', verdict: { tier: 'judged' } },
      ...{ reply: null, retrievedExchangeIds: null, inspected: [] },
    },
  } as unknown as AnsweredFirstReview
  const GAINED = {
    ...{ kind: 'authority_gain', probeExchangeId: 'p', change: 'read_opened' },
  } as unknown as BriefedCase['effect']
  const resumed = (
    now: BriefedCase['effect'],
    then: BriefedCase['effect'],
    answer = ACQUITTED,
  ): string => {
    // An acquittal, and an answer argued again, are settled without the pass and its tally.
    const unused = undefined as never
    return resumeFirstReview(unused, caseOn(now), caseOn(then), answer, unused).kind
  }

  test('a conviction on an authority gain is argued again once only an accepted write is left of it', () => {
    for (const answer of [CONVICTED, ACQUITTED]) {
      assert.equal(resumed(ACCEPTED_THEN, GAINED, answer), 'argue_again')
      assert.equal(resumed(ACCEPTED_THEN, SHOWN_NOW, answer), 'argue_again')
      assert.equal(resumed(GAINED, ACCEPTED_THEN, answer), 'argue_again')
    }
    assert.equal(resumed(GAINED, GAINED), 'stands')
  })

  test('an acquittal of an accepted write is argued again once the wire shows its effect', () => {
    assert.equal(resumed(SHOWN_NOW, ACCEPTED_THEN), 'argue_again')
  })

  test('on the same evidence it stands', () => {
    assert.equal(resumed(ACCEPTED_THEN, ACCEPTED_THEN), 'stands')
    assert.equal(resumed(SHOWN_NOW, SHOWN_NOW), 'stands')
  })
})
