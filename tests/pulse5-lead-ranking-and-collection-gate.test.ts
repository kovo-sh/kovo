/**
 * Rung-1 (<5s, `$0`, no network / LLM / container) pins for PULSE5 stream 2:
 *   1. the pre-close selector keeps ONE lead per operation but preserves a distinct-object rejected witness (same
 *      operation, another probed path) as an alternate; a replayed copy of a kept object stays `duplicate_operation`;
 *   2. the Judged pass ranks a witness whose probed object the probe actor was observed refused on a sibling route
 *      (host broker facts) #1 at `$0` and argues ONLY that one witness (never a second draw on the same endpoint,
 *      even after `abstain.label_intentionally_open`);
 *   3. `completeRbacCausalArms` (through the RBAC settlement) replays an unpaired same-actor `403` parent-collection
 *      read as the outranking same-tenant owner: owner `200` pairs a `collection_read_gate` witness the UNTOUCHED
 *      kernel confirms; an owner `403` pairs nothing and the kernel rejects (0 FP).
 */
import { UNRECORDED_REVIEW } from '../src/server/observability/post-loop-review.ts'
import { SCRIPTED_SPAN_CLAIMS } from '../scripts/lib/scripted-span-claims.mts'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { stageAppRepo } from './fixtures/c111-open-by-design/g4-corpus.mts'
import { bothRoles, WIRE_ONLY, NO_SOURCE_FACTS } from './helpers/review-offer.ts'
import { LEGACY_ALTERNATE_WITNESSES_KEY } from '../src/lead.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import {
  runTier2JudgedPass,
  type AttorneyBrief,
  type AttorneyInvocation,
} from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import type { ObservedDenialFact } from '../src/server/verify/policy-corroboration/case-file.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { strippedSnapshotRow } from './helpers/review-lead-premise-fixture.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'

// ---------------------------------------------------------------------------------------------------------------
// 1 + 2: distinct-object witnesses and their ranked, intentionally-open-only fallback
// ---------------------------------------------------------------------------------------------------------------

const PUBLIC_OBJECT = '7301'
const RESTRICTED_OBJECT = '7302'

/** The premise-stripped rejected capsule, its probe and the refused peer retargeted onto `object`. */
function capsuleOn(object: string): KernelInputSnapshotV1 {
  const snap = JSON.parse(strippedSnapshotRow().snapshotJson) as KernelInputSnapshotV1
  return {
    ...snap,
    facts: snap.facts.map(f =>
      f.exchangeId === snap.claims.probe || f.exchangeId === 'peer_rotate'
        ? { ...f, path: `/api/orgs/${object}/api-keys/rotate` }
        : f,
    ),
  }
}

const PUBLIC_ROW = { id: 'kis-public', snapshot: capsuleOn(PUBLIC_OBJECT) }
const RESTRICTED_ROW = { id: 'kis-restricted', snapshot: capsuleOn(RESTRICTED_OBJECT) }

describe('distinct-object lead witnesses', () => {
  it('one lead per operation; a distinct probed object rides along as an alternate, a replayed copy does not', () => {
    const { leads, drops } = selectWireLeads({
      rows: [PUBLIC_ROW, RESTRICTED_ROW, { ...PUBLIC_ROW, id: 'kis-public#replayed' }],
      confirmed: [],
    })
    assert.equal(leads.length, 1)
    assert.equal(leads[0]!.kisSnapshotId, 'kis-public')
    assert.deepEqual(
      leads[0]!.alternateWitnesses.map(w => w.kisSnapshotId),
      ['kis-restricted'],
    )
    assert.equal(drops.get('duplicate_operation'), 1)
  })
})

const storedLead: StoredVerificationLead = {
  id: 'lead-1',
  runId: 'run-1',
  origin: 'http://127.0.0.1:4410',
  method: 'POST',
  pathTemplate: '/api/orgs/{id}/api-keys/rotate',
  operationKey: 'POST /api/orgs/{id}/api-keys/rotate',
  vulnClass: 'intra_tenant_rbac',
  oracle: 'intra_tenant_rbac',
  rejectCode: 'missing_role_restriction_premise',
  admitClass: 'premise_gap',
  missingFact: null,
  witnessKind: 'wire_probe_2xx',
  kisSnapshotId: PUBLIC_ROW.id,
  exchangeIds: ['prb'],
  evidence: { [LEGACY_ALTERNATE_WITNESSES_KEY]: [RESTRICTED_ROW.id] },
  attemptCount: 1,
  supersededByFindingId: null,
  operatorDisposition: 'open',
  operatorNote: null,
  createdAt: 0,
  updatedAt: 0,
}

/** The probe actor refused the restricted object on a sibling route another persona was served. */
const SIBLING_DENIAL: ObservedDenialFact = {
  kind: 'object_denial',
  method: 'GET',
  routeTemplate: '/api/orgs/{id}/members',
  refused: {
    persona: { handle: 'member_a', tenantRef: 'tenant-a' },
    path: `/api/orgs/${RESTRICTED_OBJECT}/members`,
    status: 403,
    universe: { kind: 'unattested' },
  },
  served: {
    persona: { handle: 'owner_a', tenantRef: 'tenant-a' },
    path: `/api/orgs/${RESTRICTED_OBJECT}/members`,
    status: 200,
    universe: { kind: 'unattested' },
  },
}

const SCRATCH = mkdtempSync(join(tmpdir(), 'kovo-pulse5-'))
after(() => rmSync(SCRATCH, { recursive: true, force: true }))
/** A real committed source: an acquittal has to cite a line that resolves in it. */
let staged: ReturnType<typeof stageAppRepo> | null = null
const stagedRepo = () => (staged ??= stageAppRepo('workspace-express', SCRATCH))
const PERMITTING = { path: 'src/authz.js', startLine: 1, endLine: 1 }

const label = (brief: AttorneyBrief, which: 'open' | 'violated'): AttorneyInvocation => ({
  kind: 'submitted',
  args: {
    violationCase: 'The member rotated the keys of an organization it cannot read.',
    steelmanDefense: 'Key rotation may be open to every member by design.',
    platformGlobalAuthority: 'none',
    executedBranchData: 'tenant_private_or_state_change',
    executedBranchPolicy: 'restricted_or_bypassed',
    restrictionBasis: 'same_entity_read_restricted',
    requirementBasis: 'executable_production_code',
    label: which === 'open' ? 'INTENTIONALLY_OPEN_OR_UNSPECIFIED' : 'EXPLICIT_RESTRICTION_VIOLATED',
    ...(which === 'open' && brief.conflictingDenials.length > 0
      ? {
          addressedDenials: brief.conflictingDenials.map(({ ref }) => ({
            denial: ref,
            permittedBecause: 'Rotation is open to every member; only the member list is not.',
          })),
        }
      : {}),
    citations: bothRoles(
      which === 'open' ? PERMITTING : { path: 'src/keys.js', startLine: 1, endLine: 1 },
    ),
  },
})

/** Run the pass over the one lead; `reply(n)` answers the n-th argued brief. */
async function pass(
  reply: (n: number, brief: AttorneyBrief) => AttorneyInvocation,
  denials: readonly ObservedDenialFact[],
) {
  const argued: string[] = []
  const snapshots = new Map([
    [PUBLIC_ROW.id, PUBLIC_ROW.snapshot],
    [RESTRICTED_ROW.id, RESTRICTED_ROW.snapshot],
  ])
  const summary = await runTier2JudgedPass({
    timeline: UNRECORDED_REVIEW,
    onAbstain: () => undefined,
    source: NO_SOURCE_FACTS,
    authority: NO_RUN_AUTHORITY,
    effects: WIRE_ONLY,
    lanes: 4,
    onProviderStrain: () => () => undefined,
    repo: await stagedRepo(),
    leads: [storedLead],
    snapshotOf: (_, w) => (w.kind === 'sealed' ? (snapshots.get(w.kisSnapshotId) ?? null) : null),
    settledChoices: new Map(),
    observedDenialsOf: () => denials,
    record: () => undefined,
    attorney: {
      spanClaims: SCRIPTED_SPAN_CLAIMS,
      argue: async brief => {
        argued.push(
          brief.caseFile.includes(`/api/orgs/${RESTRICTED_OBJECT}/api-keys`)
            ? 'restricted'
            : 'public',
        )
        return reply(argued.length, brief)
      },
    },
    liveness: LEXICAL_SPAN_LIVENESS,
    random: { kind: 'seeded', seed: 7 },
    secrets: [],
    signal: new AbortController().signal,
  })
  return { argued, summary }
}

describe('ranked alternate witnesses in the Judged pass', () => {
  it('the sibling-denied witness ranks #1 at $0; attempt order without a denial', async () => {
    const denied = await pass(
      (_, b) => ({ kind: 'no_verdict', detail: `stub ${b.leadId}` }),
      [SIBLING_DENIAL],
    )
    assert.deepEqual(denied.argued, ['restricted'])
    const plain = await pass((_, b) => ({ kind: 'no_verdict', detail: `stub ${b.leadId}` }), [])
    assert.deepEqual(plain.argued, ['public'])
  })

  it('never re-argues an endpoint on an alternate witness (one draw per lead, whatever the label)', async () => {
    const open = await pass((_, b) => label(b, 'open'), [SIBLING_DENIAL])
    assert.deepEqual(open.argued, ['restricted'])
    assert.deepEqual(open.summary.outcomes, { 'abstain.label_intentionally_open': 1 })
    const openPlain = await pass((_, b) => label(b, 'open'), [])
    assert.deepEqual(openPlain.argued, ['public'])

    const malformed = await pass(
      () => ({ kind: 'submitted', args: { label: 42 } }),
      [SIBLING_DENIAL],
    )
    assert.deepEqual(malformed.argued, ['restricted'])
    assert.deepEqual(malformed.summary.outcomes, { 'abstain.malformed_reply': 1 })

    // A violated label whose citation never verifies settles (abstain.span_unverified / judged): one draw.
    const violated = await pass((_, b) => label(b, 'violated'), [SIBLING_DENIAL])
    assert.deepEqual(violated.argued, ['restricted'])
  })
})

// ---------------------------------------------------------------------------------------------------------------
// 3: collection_read_gate owner replay
// ---------------------------------------------------------------------------------------------------------------
