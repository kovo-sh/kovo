/**
 * WAVE-BL8 S2: the Tier-2 verdict standard is stated ONCE (the attorney system prompt), the `submit_verdict` tool keeps
 * a compact description, all three structured ADT gates still reject self-contradicting convictions, and the case file
 * keeps a lower-ranked same-tenant peer's refusal as a raw host fact (never rank-suppressed).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { bothRoles, offerOf } from './helpers/review-offer.ts'
import type { BrokerExchangeOriginLike } from '../src/server/core/dedup/origin-policy.ts'
import { observedDenialIndexOf } from '../src/server/orchestration/judged-observed-denials.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import {
  defenseAttorneySystemPromptOf,
  defenseCaseDocOf,
  projectDefenseCaseFile,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import {
  decodeSubmitVerdict,
  submitVerdictTool,
} from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import type { LabelPermutation } from '../src/server/verify/policy-corroboration/verdict.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { strippedSnapshotRow } from './helpers/review-lead-premise-fixture.ts'
import { wireSummariesOf } from './helpers/run-wire-summaries.ts'

const OFFERED: LabelPermutation = [
  'INTENTIONALLY_OPEN_OR_UNSPECIFIED',
  'EXPLICIT_RESTRICTION_VIOLATED',
  'INSUFFICIENT_EVIDENCE',
]
const flat = (s: string): string => s.replace(/\s+/g, ' ')

test('the submit_verdict description no longer restates the system-prompt essay', () => {
  const prompt = flat(defenseAttorneySystemPromptOf())
  const tool = flat(submitVerdictTool(offerOf(OFFERED)).description)
  // Each standard clause lives in the prompt exactly once and never in the tool description.
  for (const clause of [
    'Each of (a), (b) and (c) also requires impact on the branch this exchange actually executed',
    "A tenant-scoped role (an organization or tenant role such as an editor, manager or staff membership) grants authority only within the actor's own tenant",
    'an inline branch in the handler itself: when it checks a platform-global admin/superuser flag',
    'A record-visibility / audience gate is an active runtime grant',
    'A create operation that accepts a target container ID',
    'cite BOTH the unguarded handler AND the guarding/filtering sibling or shared policy',
  ]) {
    assert.equal(prompt.split(clause).length - 1, 1, `prompt states once: ${clause}`)
    assert.ok(!tool.includes(clause), `tool description must not restate: ${clause}`)
  }
  // No 12-word window of the prompt reappears verbatim in the tool description.
  const words = prompt.split(' ')
  for (let i = 0; i + 12 <= words.length; i += 1) {
    const window = words.slice(i, i + 12).join(' ')
    assert.ok(!tool.includes(window), `tool description duplicates prompt prose: "${window}"`)
  }
  // The tool still names its own argument order, the decoder's contradicting pairs, and the citation format.
  assert.match(tool, /violationCase[^]*steelmanDefense[^]*label/)
  for (const pair of [
    'checked_and_held',
    'public_lookup_or_form_defaults',
    'explicitly_open_branch',
  ])
    assert.ok(tool.includes(pair), `tool names ${pair}`)
  assert.ok(tool.includes('never pair with EXPLICIT_RESTRICTION_VIOLATED'))
  assert.ok(tool.includes('relative to /repos') && tool.includes('1-based inclusive line range'))
})

test('all three structured ADT gates still reject a self-contradicting conviction', () => {
  const conviction = {
    violationCase:
      'A same-entity sibling refuses this actor; this branch serves the entity unguarded.',
    steelmanDefense: 'The branch may be intended open, but no grant matches this exchange.',
    platformGlobalAuthority: 'none',
    executedBranchData: 'tenant_private_or_state_change',
    executedBranchPolicy: 'restricted_or_bypassed',
    restrictionBasis: 'same_entity_read_restricted',
    requirementBasis: 'executable_production_code',
    label: 'EXPLICIT_RESTRICTION_VIOLATED',
    citations: bothRoles({ path: 'src/records.js', startLine: 3, endLine: 9 }),
  }
  assert.equal(decodeSubmitVerdict(conviction, offerOf(OFFERED)).kind, 'parsed')
  for (const [patch, kind, reason] of [
    [
      { platformGlobalAuthority: 'checked_and_held' },
      'fact_rejected',
      'restriction_contradicts_platform_global_authority',
    ],
    [
      { executedBranchData: 'public_lookup_or_form_defaults' },
      'fact_rejected',
      'restriction_contradicts_executed_branch_data',
    ],
    [
      { executedBranchPolicy: 'explicitly_open_branch' },
      'fact_rejected',
      'restriction_contradicts_executed_branch_policy',
    ],
  ] as const) {
    const r = decodeSubmitVerdict({ ...conviction, ...patch }, offerOf(OFFERED))
    assert.equal(r.kind, kind, JSON.stringify(patch))
    assert.equal('reason' in r ? r.reason : null, reason)
    // The same facts with the open label are a valid verdict: the gate rejects only the contradiction.
    const open = decodeSubmitVerdict(
      { ...conviction, ...patch, label: 'INTENTIONALLY_OPEN_OR_UNSPECIFIED' },
      offerOf(OFFERED),
    )
    assert.equal(open.kind, 'parsed', `open label + ${JSON.stringify(patch)}`)
  }
})

test('the case file keeps a lower-ranked same-tenant refusal as a raw host fact; another tenant stays out', () => {
  const origin = 'https://app-a.test'
  const routes = [{ origin, method: 'GET', pathTemplate: '/api/docs/{docId}' }]
  const personas = new Map([
    ['member_a', { privilege: 'member' as const, tenantRef: 'tenant-a' }],
    ['viewer_a', { privilege: 'viewer' as const, tenantRef: 'tenant-a' }],
    ['member_b', { privilege: 'member' as const, tenantRef: 'tenant-b' }],
  ])
  const row = (
    pathAndQuery: string,
    personaHandle: string,
    status: number,
  ): BrokerExchangeOriginLike => ({
    origin,
    method: 'GET',
    pathAndQuery,
    personaHandle,
    status,
  })
  // The refusals name the probed object (`org-a`, the probe's `{id}`): an unrelated-object refusal is left out of a
  // case file whose own operation recorded no authenticated 401/403 (`t2-fp-seal-cross-route-unrelated-denial`).
  const lead = {
    origin,
    method: 'POST',
    pathTemplate: '/api/orgs/{id}/api-keys/rotate',
  } as StoredVerificationLead
  const rows = [
    row('/api/docs/org-a', 'viewer_a', 403),
    row('/api/docs/org-a', 'member_b', 403),
    row('/api/docs/org-a', 'member_a', 200),
  ]
  const facts = observedDenialIndexOf({ rows: wireSummariesOf(rows), routes, personas })(lead)
  assert.equal(facts.length, 2, 'both refusals are indexed run-wide')
  const base = JSON.parse(strippedSnapshotRow().snapshotJson) as KernelInputSnapshotV1
  const doc = defenseCaseDocOf({
    lead,
    snapshot: base,
    secrets: [],
    draw: hostDrawOf({ kind: 'seeded', seed: 5 }),
    observedDenials: facts,
    personaLabelOf: () => null,
  })
  const actor = doc.actor === 'none' ? assert.fail('persona actor') : doc.actor
  assert.deepEqual(
    doc.observedDenials.map(d => [
      d.refused.party.unverifiedConfigRole,
      d.refused.party.tenant === actor.tenant,
    ]),
    [['viewer', true]],
    'the lower-ranked same-tenant refusal is preserved; the other-tenant refusal never is',
  )
  assert.match(
    projectDefenseCaseFile(doc),
    /^ {4}refused: persona=P\d+ tenant=T\d+ unverified_config_role=viewer unverified_config_rank=\d+ /m,
    'the refused party line carries its own role and rank for the attorney to weigh',
  )
})
