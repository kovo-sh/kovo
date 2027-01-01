/**
 * TA3 W3 (<5s, `$0`): the span-claim check reads the case with the names the reviewer cited it by, and the wire reading
 * guide states one data-scope rule.
 *   1. `spanClaimProbeOf` keeps the case file's `actor`, `counterparty` and each step's `exchangeId`: neutral tokens
 *      only, never a persona handle, tenant ref, role, host exchange id or secret;
 *   2. the rules that overturn a deliberate-open, conceded or baseless conviction are still asked of every wire review,
 *      and a report of one still decodes to `contradicted`. The model's own obedience is a live property not measured
 *      here; `pulse9-tier2-fp-p0-branch-gates` pins that a `contradicted` check is never judged;
 *   3. a data scope inside one schema needs no role, and `config_tenant` never shows which one a persona belongs to.
 * Synthetic records API only.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  defenseAttorneySystemPromptOf,
  defenseCaseDocOf,
  projectDefenseCaseFile,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import {
  decodeSpanClaimReport,
  spanClaimProbeOf,
  SPAN_CLAIM_SYSTEM_PROMPT,
  spanClaimPromptOf,
} from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { WIRE_READING_GUIDE } from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'

const SECRET = 'operator-held-value-77'
const ACTOR = { handle: 'mallory_handle', role: 'clerk_role', tenantRef: 'tenant-ref-b' }
const OWNER = { handle: 'olive_handle', role: 'chief_role', tenantRef: 'tenant-ref-a' }
const RECORD = '/api/records/5'

const flat = (text: string): string => text.replace(/\s+/g, ' ')

const read = (exchangeId: string, seq: number, who: typeof ACTOR): KisFact => ({
  ...{ exchangeId, seq, origin: 'http://app-a.test', method: 'GET', path: RECORD, status: 200 },
  ...{
    requestHeaders: {},
    actorPersona: who.handle,
    actorTenant: who.tenantRef,
    actorRole: who.role,
  },
  responseBody: JSON.stringify({ id: 5, memo: SECRET }),
})

/** The owner's read of a record (the anchor), then the actor's read of it (the probe). */
const capsuleOf = (anchor: string | null): KernelInputSnapshotV1 => ({
  ...{ schemaVersion: 1, oracle: 'access_control', opId: null, outcome: 'rejected' },
  ...{ reasonCode: null, failedStage: null },
  facts: [read('host-xid-owner', 0, OWNER), read('host-xid-actor', 1, ACTOR)],
  personas: [OWNER, ACTOR],
  claims: {
    probe: 'host-xid-actor',
    ...(anchor === null ? {} : { anchor }),
    ...{ anonControls: [], controls: [], transcript: null },
  },
  ...{ canaries: [], policyPremise: null },
  verdict: { confirmed: false, reasonCode: null, rejectedBy: null, reason: 'r' },
})

function shownOf(anchor: string | null) {
  const doc = defenseCaseDocOf({
    lead: { method: 'GET', pathTemplate: '/api/records/:id' },
    snapshot: capsuleOf(anchor),
    secrets: [{ value: SECRET, placeholder: '[REDACTED:operator]' }],
    draw: hostDrawOf({ kind: 'seeded', seed: 5 }),
    observedDenials: [],
  })
  const probe = spanClaimProbeOf(doc)
  assert.ok(probe !== null)
  return { doc, probe, caseFile: projectDefenseCaseFile(doc) }
}

describe('1. the check reads the case by the names the reviewer cited', () => {
  test('actor, counterparty and every exchangeId are the case document own', () => {
    const { doc, probe, caseFile } = shownOf('host-xid-owner')
    assert.deepEqual(probe.actor, doc.actor)
    assert.deepEqual(probe.actor, probe.party)
    assert.deepEqual(probe.counterparty, doc.counterparty)
    assert.notDeepEqual(probe.counterparty, probe.actor)
    assert.deepEqual(
      probe.timeline.map(s => [s.step, s.exchangeId, s.slot]),
      [
        [1, 'x1', 'setup'],
        [2, 'x2', 'probe'],
      ],
    )
    assert.deepEqual(probe.timeline[0]!.party, probe.counterparty)
    for (const { exchangeId } of probe.timeline)
      assert.ok(caseFile.includes(exchangeId), `the reviewer was shown ${exchangeId}`)
  })

  test('a case with no other party says so', () => {
    assert.equal(shownOf(null).probe.counterparty, 'none')
  })

  test('only neutral tokens reach the check', () => {
    const { probe } = shownOf('host-xid-owner')
    for (const shown of [probe.actor, probe.counterparty]) {
      assert.ok(shown !== 'none')
      assert.deepEqual(Object.keys(shown).sort(), ['persona', 'tenant'])
      assert.match(shown.persona, /^P\d+$/)
      assert.match(shown.tenant, /^T\d+$/)
    }
    const message = spanClaimPromptOf(
      {
        review: { kind: 'sealed_effect', probe },
        violationCase: 'x2 serves the record of the counterparty.',
        steelmanDefense: 'The record may be shared.',
        platformGlobalAuthority: 'none',
        executedBranchData: 'tenant_private_or_state_change',
        executedBranchPolicy: 'restricted_or_bypassed',
        restrictionBasis: 'same_entity_read_restricted',
        requirementBasis: 'executable_production_code',
        effectDataClass: 'metadata',
        readImpact: 'settled_by_wire',
        citedSpans: [],
      },
      'standard',
    ).user
    assert.ok(message.includes('"exchangeId": "x2"'))
    for (const raw of [...Object.values(ACTOR), ...Object.values(OWNER), 'host-xid', SECRET])
      assert.ok(!message.includes(raw), raw)
  })

  test('the prompt says how to read the three fields', () => {
    const prompt = flat(SPAN_CLAIM_SYSTEM_PROMPT)
    assert.ok(prompt.includes("each step's exchangeId, slot, party"))
    assert.ok(
      prompt.includes('actor is the party that sent the probe, counterparty the other party'),
    )
    assert.ok(prompt.includes('means the timeline step with that exchangeId'))
  })
})

describe('2. the overturning rules stand', () => {
  test('deliberate-open, conceded and baseless convictions are still contradicted', () => {
    const prompt = flat(SPAN_CLAIM_SYSTEM_PROMPT)
    for (const rule of [
      'executedBranchPolicy is restricted_or_bypassed yet the cited executed-branch lines explicitly override, reset or ' +
        'widen an inherited / parent scope by design, or the steelmanDefense concedes the executed branch is a ' +
        'deliberate open override',
      'when restrictionBasis is same_entity_read_restricted yet every cited restriction guards a different entity or ' +
        'only writes, or the operation is a create and no cited restriction is a create rule for that entity or container;',
      'when restrictionBasis is same_entity_same_operation_restricted yet',
      'every cited restriction guards a different entity, only reads, a write that covers more fields or actions than ' +
        'the unguarded_path lines change',
      'when restrictionBasis is cross_principal_auth_material (no guarded sibling is needed: the cited restriction lines ' +
        'that accept the datum as live authentication or authorization authority establish the check) yet no cited ' +
        'restriction line accepts it as such',
      'or that an active grant on the path both authorizes managing that target in scope and holds or dominates the ' +
        'target principal and any granted tier;',
      'when restrictionBasis is self_privilege_elevation (no guarded sibling is needed: cited restriction lines enforcing ' +
        'the written role or privilege binding as higher authorization authority establish the check) yet the PROBE is a ' +
        "read, no cited restriction line enforces that binding above the actor's current tier, or the CITED SPANS or PROBE show " +
        'only own-account credential maintenance,',
      'Leave to call the operation is no such concession when violationCase rests on a field, state, or higher privilege ' +
        'tier that a cited restriction line withholds from or enforces above this actor; leave to set that field, state, ' +
        'or tier is.',
      'when requirementBasis is executable_production_code yet no cited span holds executable code that establishes ' +
        'the check',
      'Only its factual concession that a real guard, filter, configuration, deliberate open override, or active runtime ' +
        'grant (such as caller ownership, self-scoping, visibility/ACL or share grant) applies to the executed branch or ' +
        'this exchange — or that the cited restriction does not apply to this operation or is satisfied by that grant — ' +
        'contradicts the violation.',
    ])
      assert.ok(prompt.includes(rule), rule)
  })

  test('a reported contradiction overturns, whatever verdict stands beside it', () => {
    const contradictions = [
      { claim: 'restricted', opposingQuote: 'open: true', line: 'src/a.js:1' },
    ]
    const decoded = (verdict: string) =>
      decodeSpanClaimReport(JSON.stringify({ contradictions, verdict }), () => ['{ open: true }'])
        .kind
    assert.equal(decoded('contradicted'), 'contradicted')
    assert.equal(decoded('consistent'), 'contradicted')
  })
})

describe('3. one data-scope rule for every wire review', () => {
  const RULES = [
    'A restriction by tenant, by a data scope inside one schema (organization, office, branch, department or team), by ' +
      'ownership or by authentication needs no role.',
    'config_tenant is the tenant the test harness configured for a persona.',
    'config_tenant alone never shows which data scope a persona belongs to.',
    'A claim with no recorded exchange has no actor to establish.',
    // The role rule beside it is as strict as before.
    'rank or tier the wire does not establish for the actor of a recorded exchange, answer INSUFFICIENT_EVIDENCE.',
  ]

  test('the guide states it, and the wire reviewer reads the guide', () => {
    for (const rule of RULES) assert.ok(flat(WIRE_READING_GUIDE).includes(rule), rule)
    assert.ok(defenseAttorneySystemPromptOf().includes(WIRE_READING_GUIDE))
  })
})
