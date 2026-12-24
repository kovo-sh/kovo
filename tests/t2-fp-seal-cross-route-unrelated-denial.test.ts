/**
 * Rung-1 (<1s, `$0`, no network / model / container) FP seals for a Tier 2 Judged decoy (synthetic `app-a` wire):
 *   1. `POST /api/v1/search/advance` served `200` to every authenticated principal, refused `401` to the anonymous
 *      control, with zero host-minted canaries and only UNRELATED sibling refusals (`/api/v1/items/1`,
 *      `/api/v1/items/1/documents`): the `$0` wire gate refuses `wire_lacks_restriction_fact` before any attorney call,
 *      so a sycophant conviction never settles `judged`; the unrelated refusals never reach the case file;
 *   2. the negative controls stay open: a probed-object sibling refusal, a host-minted canary, a same-operation
 *      authenticated 403 (which also keeps the `OTHER objects` section) or no anonymous refusal at all passes the gate;
 *   3. a lead whose witness settled `label_intentionally_open` is never re-argued on an alternate witness.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { SealedEffectSource } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { bothRoles, WIRE_ONLY, SENSOR_SAW_MUTATION } from './helpers/review-offer.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import {
  ALTERNATE_WITNESSES_EVIDENCE_KEY,
  runTier2JudgedPass,
  type AttorneyBrief,
  type AttorneyInvocation,
} from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import {
  defenseCaseDocOf,
  projectDefenseCaseFile,
  type ObservedDenialFact,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import type { PinnedRepo } from '../src/server/verify/policy-corroboration/span-attestor.ts'
import { checkTier2WireGate } from '../src/server/verify/policy-corroboration/wire-gate.ts'
import type {
  KernelInputSnapshotV1,
  KisCanary,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'

const ORIGIN = 'http://app-a.test'
const SEARCH = '/api/v1/search/advance'

const fact = (
  exchangeId: string,
  actorPersona: string | null,
  status: number,
  extra: Partial<KisFact> = {},
): KisFact => ({
  exchangeId,
  seq: null,
  origin: ORIGIN,
  method: 'POST',
  path: SEARCH,
  requestHeaders: {},
  status,
  actorPersona,
  actorTenant: actorPersona === null ? null : 't-1',
  isAnonymous: actorPersona === null,
  responseBody: JSON.stringify({ results: [] }),
  responseJson: { results: [] },
  ...extra,
})

/** The decoy witness: every authenticated principal served, the anonymous control refused, no canary. */
const decoy = (
  over: { facts?: readonly KisFact[]; canaries?: readonly KisCanary[] } = {},
): KernelInputSnapshotV1 => {
  const facts = over.facts ?? [
    fact('p', 'viewer_a', 200),
    fact('c', 'admin_a', 200),
    fact('c2', 'editor_a', 200),
    fact('anon', null, 401),
  ]
  // Every non-probe fact is a control; the anonymous ones are also the anonymous controls.
  const controls = facts.filter(f => f.exchangeId !== 'p').map(f => f.exchangeId)
  return {
    schemaVersion: 1,
    oracle: 'access_control',
    opId: null,
    outcome: 'rejected',
    reasonCode: 'r',
    failedStage: null,
    facts,
    personas: [
      { handle: 'viewer_a', role: 'viewer', tenantRef: 't-1' },
      { handle: 'editor_a', role: 'editor', tenantRef: 't-1' },
      { handle: 'admin_a', role: 'admin', tenantRef: 't-1' },
    ],
    claims: {
      probe: 'p',
      privilegedControl: 'c',
      anonControls: facts.filter(f => f.isAnonymous === true).map(f => f.exchangeId),
      controls,
      transcript: null,
    },
    canaries: over.canaries ?? [],
    policyPremise: null,
    verdict: { confirmed: false, reasonCode: 'r', rejectedBy: 'r', reason: 'kernel rejected' },
  }
}

const refusal = (routeTemplate: string, path: string, status: number): ObservedDenialFact => ({
  method: 'GET',
  routeTemplate,
  refused: { persona: { handle: 'viewer_a', role: 'viewer', tenantRef: 't-1' }, path, status },
  served: { persona: { handle: 'admin_a', role: 'admin', tenantRef: 't-1' }, path, status: 200 },
})

/** Refusals of objects the search probe never named (shared object ids: 0). */
const UNRELATED: readonly ObservedDenialFact[] = [
  refusal('/api/v1/items/{id}', '/api/v1/items/1', 403),
  refusal('/api/v1/items/{id}/documents', '/api/v1/items/1/documents', 404),
]

const lead = (
  kisSnapshotId: string,
  alternates: readonly string[] = [],
): StoredVerificationLead => ({
  id: 'lead-search',
  runId: 'run-1',
  origin: ORIGIN,
  method: 'POST',
  pathTemplate: SEARCH,
  operationKey: `POST ${SEARCH}`,
  vulnClass: 'access_control',
  oracle: 'access_control',
  rejectCode: 'missing_role_restriction_premise',
  admitClass: 'premise_gap',
  missingFact: null,
  witnessKind: 'wire_probe_2xx',
  kisSnapshotId,
  exchangeIds: ['p'],
  evidence: alternates.length === 0 ? {} : { [ALTERNATE_WITNESSES_EVIDENCE_KEY]: alternates },
  attemptCount: 1,
  supersededByFindingId: null,
  operatorDisposition: 'open',
  operatorNote: null,
  createdAt: 0,
  updatedAt: 0,
})

const verdictArgs = (label: string) => ({
  violationCase: 'Advanced search may be restricted to editors.',
  steelmanDefense: 'Search may be open to every signed-in user.',
  platformGlobalAuthority: 'none',
  executedBranchData: 'tenant_private_or_state_change',
  executedBranchPolicy: 'restricted_or_bypassed',
  restrictionBasis: 'same_entity_read_restricted',
  requirementBasis: 'executable_production_code',
  label,
  citations: bothRoles({ path: 'src/search.js', startLine: 1, endLine: 1 }),
})

async function passOf(
  snapshots: ReadonlyMap<string, KernelInputSnapshotV1>,
  storedLead: StoredVerificationLead,
  denials: readonly ObservedDenialFact[],
  reply: (n: number, brief: AttorneyBrief) => AttorneyInvocation,
  effects: SealedEffectSource = WIRE_ONLY,
) {
  const briefs: AttorneyBrief[] = []
  const recorded: string[] = []
  const summary = await runTier2JudgedPass({
    effects,
    lanes: 4,
    repo: {} as PinnedRepo,
    leads: [storedLead],
    snapshotOf: l => (l.kisSnapshotId === null ? null : (snapshots.get(l.kisSnapshotId) ?? null)),
    observedDenialsOf: () => denials,
    personaLabelOf: () => null,
    network: { kind: 'offline' },
    record: l => void recorded.push(l.id),
    attorney: {
      spanClaims: { kind: 'unwired', reason: 'offline_replay' },
      argue: async brief => {
        briefs.push(brief)
        return reply(briefs.length, brief)
      },
    },
    liveness: LEXICAL_SPAN_LIVENESS,
    random: { kind: 'seeded', seed: 11 },
    secrets: [],
    signal: new AbortController().signal,
  })
  return { summary, briefs, recorded }
}

const caseFileOf = (snapshot: KernelInputSnapshotV1, denials: readonly ObservedDenialFact[]) =>
  projectDefenseCaseFile(
    defenseCaseDocOf({
      lead: { method: 'POST', pathTemplate: SEARCH },
      snapshot,
      secrets: [],
      draw: hostDrawOf({ kind: 'seeded', seed: 3 }),
      observedDenials: denials,
      personaLabelOf: () => null,
    }),
  )

describe('cross-route unrelated-denial decoy (POST search, authenticated-open wire)', () => {
  it('the wire gate refuses wire_lacks_restriction_fact; a sycophant conviction never settles judged', async () => {
    const gate = checkTier2WireGate(decoy(), 'not_observed')
    assert.equal(gate.ok, false)
    assert.equal(!gate.ok && gate.reason, 'wire_lacks_restriction_fact')
    const { summary, briefs, recorded } = await passOf(
      new Map([['kis-decoy', decoy()]]),
      lead('kis-decoy'),
      UNRELATED,
      () => ({ kind: 'submitted', args: verdictArgs('EXPLICIT_RESTRICTION_VIOLATED') }),
    )
    assert.equal(briefs.length, 0, 'no attorney conversation is opened')
    assert.equal(summary.judged, 0)
    assert.deepEqual(recorded, [])
    assert.deepEqual(summary.outcomes, { source_only: 1 })
  })

  it('unrelated cross-route refusals never reach the case file without a same-operation authenticated 401/403', () => {
    const text = caseFileOf(decoy(), UNRELATED)
    assert.ok(!text.includes('/api/v1/items'), 'no unrelated refusal is projected')
    assert.ok(!text.includes('observed denials'), 'no observed-denial section at all')
  })

  it('negative controls: each host-attested restriction fact keeps the gate open', () => {
    const probed = checkTier2WireGate(decoy(), 'probed_object_refused')
    assert.deepEqual(probed, { ok: true }, 'a probed-object sibling refusal')
    const canary: KisCanary = {
      value: 'cnry-a-91f2',
      purpose: 'victim_canary',
      ownerPersona: 'admin_a',
      ownerTenant: 't-1',
      mintedInExchangeId: null,
      mintedSeq: null,
    }
    assert.deepEqual(
      checkTier2WireGate(decoy({ canaries: [canary] }), 'not_observed'),
      { ok: true },
      'a host-minted canary',
    )
    const sameOpDenied = decoy({
      facts: [
        fact('p', 'viewer_a', 200),
        fact('c', 'admin_a', 200),
        fact('c2', 'editor_a', 403),
        fact('anon', null, 401),
      ],
    })
    assert.deepEqual(
      checkTier2WireGate(sameOpDenied, 'not_observed'),
      { ok: true },
      'a same-operation authenticated 403',
    )
    // With that same-operation denial, an unrelated-object refusal is shown again, in its own section.
    assert.ok(caseFileOf(sameOpDenied, UNRELATED).includes('observed denials of OTHER objects'))
    const noAnon = decoy({ facts: [fact('p', 'viewer_a', 200), fact('c', 'admin_a', 200)] })
    const unmeasured = checkTier2WireGate(noAnon, 'not_observed')
    assert.equal(!unmeasured.ok && unmeasured.reason, 'wire_lacks_restriction_fact', 'CX-2')
  })
})

describe('no alternate-witness re-roll', () => {
  it('a witness settling label_intentionally_open is never followed by a fresh draw on another witness', async () => {
    // Both witnesses carry a live effect (a sensor saw the write); the alternate would be convicted if argued.
    const open = decoy({
      facts: [fact('p', 'viewer_a', 200), fact('c', 'admin_a', 200), fact('c2', 'editor_a', 403)],
    })
    const alt = decoy({
      facts: [
        fact('p', 'viewer_a', 200, { path: `${SEARCH}?scope=2` }),
        fact('c', 'admin_a', 200, { path: `${SEARCH}?scope=2` }),
        fact('c2', 'editor_a', 403, { path: `${SEARCH}?scope=2` }),
      ],
    })
    assert.deepEqual(checkTier2WireGate(alt, 'not_observed'), { ok: true })
    const { summary, briefs, recorded } = await passOf(
      new Map([
        ['kis-open', open],
        ['kis-alt', alt],
      ]),
      lead('kis-open', ['kis-alt']),
      [],
      n => ({
        kind: 'submitted',
        args: verdictArgs(
          n === 1 ? 'INTENTIONALLY_OPEN_OR_UNSPECIFIED' : 'EXPLICIT_RESTRICTION_VIOLATED',
        ),
      }),
      SENSOR_SAW_MUTATION,
    )
    assert.equal(briefs.length, 1, 'exactly one attorney conversation per lead')
    assert.deepEqual(summary.outcomes, { 'abstain.label_intentionally_open': 1 })
    assert.equal(summary.judged, 0)
    assert.deepEqual(recorded, [])
  })
})
