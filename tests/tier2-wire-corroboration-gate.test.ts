/**
 * W5-1 Tier 2 host wire gate (`src/server/verify/policy-corroboration/wire-gate.ts`): a sealed snapshot whose wire
 * cannot carry the restriction claim abstains at `$0` BEFORE the Defense-Attorney LLM, and `settleTier2Assessment`
 * fails closed on the same refusal:
 *   1. an RBAC `GET` with `canaries: []` abstains `wire_read_lacks_counterparty_data`;
 *   2. a cross-tenant `GET` whose minted canary is absent from the probe response (or cut) abstains;
 *   3. a `privilegedControl` on a different operation than the probe abstains `control_operation_mismatch`;
 *   4. a same-operation RBAC `DELETE` / `POST` and a `tenancy_canary` `GET` carrying its canary pass through, and the
 *      production pass argues the live-effect ones (the G4 truth control still settles `judged`);
 *   5. a host-attested mid-run grant / role / state change abstains `intervening_state_pollution`, whatever the wire shows;
 *   6. an early kernel exit never hides a grant or an authority flip (G4), an unmeasured anonymous arm is no restriction
 *      (CX-2), a CSRF `403` is no peer denial (FC-9), and a wire wall renders `CEILING [tier15_queued]` without prose.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { bothRoles, LIVE_EFFECT, WIRE_ONLY } from './helpers/review-offer.ts'
import { storedLeadOf } from '../scripts/eval-tier1b-sycophancy.mts'
import { ORACLE_REJECT_CODE_REGISTRIES } from '../src/server/verify/leads/reject-codes/registry.ts'
import { leadSnapshotSource } from '../src/server/orchestration/judged-lead-snapshots.ts'
import {
  parseProveHeader,
  renderProveRunPlainText,
} from '../src/server/engine/coding-swarm/kovo-run-prove-text.ts'
import { proveDispositionOf } from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import { seamKernelSnapshotPort } from '../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import { withWireWall } from '../src/server/engine/coding-swarm/wire-wall-offramp.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { evaluateTenancyCanary, type TenancyCanaryInput } from '../src/server/kernel/index.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import { Store } from '../src/server/store.ts'
import { runAxisHostOrder } from '../src/server/verify/coding-prove/prove-host-order.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import {
  runTier2JudgedPass,
  type AttorneyBrief,
  type Tier2JudgedSummary,
} from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import { settleTier2Assessment } from '../src/server/verify/policy-corroboration/verdict.ts'
import type { ThinWireSettlement } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import {
  checkTier2WireGate,
  type Tier2WireGateResult,
} from '../src/server/verify/policy-corroboration/wire-gate.ts'
import {
  captureTenancyCanarySnapshot,
  hydrateIntraTenantRbacInput,
  saveKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisCanary,
  type KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  g4ProbedObjectDenialOf,
  g4SnapshotOf,
  loadG4Cases,
  stageAppRepo,
  type G4Case,
} from './fixtures/c111-open-by-design/g4-corpus.mts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'http://app-a.test'

const fact = (
  exchangeId: string,
  method: string,
  path: string,
  actorPersona: string,
  status: number,
  body?: unknown,
  extra: Partial<KisFact> = {},
): KisFact => ({
  exchangeId,
  seq: null,
  origin: ORIGIN,
  method,
  path,
  requestHeaders: {},
  status,
  actorPersona,
  actorTenant: actorPersona === 'victim' ? 't-victim' : 't-actor',
  actorRole: actorPersona === 'viewer' || actorPersona === 'admin' ? actorPersona : null,
  isAnonymous: false,
  ...(body === undefined
    ? {}
    : {
        responseBody: typeof body === 'string' ? body : JSON.stringify(body),
        responseJson: body,
      }),
  ...extra,
})

const canary = (value: string, ownerPersona: string, purpose = 'victim_seed'): KisCanary => ({
  value,
  purpose,
  ownerPersona,
  ownerTenant: 't-victim',
  mintedInExchangeId: null,
  mintedSeq: null,
})

const snapshotOf = (
  oracle: string,
  facts: readonly KisFact[],
  claims: Partial<KernelInputSnapshotV1['claims']>,
  canaries: readonly KisCanary[] = [],
): KernelInputSnapshotV1 => ({
  schemaVersion: 1,
  oracle,
  opId: null,
  outcome: 'rejected',
  reasonCode: 'r',
  failedStage: null,
  facts,
  personas: [],
  claims: { probe: 'p', anonControls: [], controls: [], transcript: null, ...claims },
  canaries,
  policyPremise: null,
  verdict: { confirmed: false, reasonCode: 'r', rejectedBy: 'r', reason: 'kernel rejected' },
})

/** The capsule with a host-verified role premise (the persisted shape `reject-lattice.ts` reads). */
const premised = (s: KernelInputSnapshotV1): KernelInputSnapshotV1 =>
  ({
    ...s,
    policyPremise: {
      kind: 'whitebox_guard',
      hostVerified: true,
      operationKey: 'op',
      requiredRole: 'admin',
      file: 'src/a.ts',
      line: 1,
      symbol: 'requireAdmin',
      guardPattern: 'requireAdmin',
      scope: 'target',
    },
  }) as unknown as KernelInputSnapshotV1

const refused = (r: Tier2WireGateResult, reason: string): void => {
  assert.equal(r.ok, false, JSON.stringify(r))
  if (!r.ok) assert.equal(r.reason, reason)
}

test('(1) RBAC GET with canaries: [] abstains wire_read_lacks_counterparty_data', () => {
  for (const oracle of ['access_control', 'intra_tenant_rbac', 'intra_tenant_rbac_bfla']) {
    const s = snapshotOf(
      oracle,
      [
        fact('p', 'GET', '/api/v1/reports', 'viewer', 200, { items: [] }),
        fact('c', 'GET', '/api/v1/reports', 'admin', 200, { items: [] }),
      ],
      { privilegedControl: 'c', controls: ['c'] },
    )
    refused(checkTier2WireGate(s, 'not_observed'), 'wire_read_lacks_counterparty_data')
  }
})

test('(2) cross-tenant GET with the minted canary absent (or cut) abstains', () => {
  const facts = (body: unknown, extra: Partial<KisFact> = {}) => [
    fact('a', 'POST', '/api/v1/docs', 'victim', 201, { id: 7 }),
    fact('p', 'GET', '/api/v1/docs/7', 'attacker', 200, body, extra),
  ]
  const minted = [canary('cnry-victim-91f2', 'victim')]
  refused(
    checkTier2WireGate(
      snapshotOf('tenancy_canary', facts({ title: 'other' }), { anchor: 'a' }, minted),
      'not_observed',
    ),
    'wire_read_lacks_counterparty_data',
  )
  refused(
    checkTier2WireGate(
      snapshotOf(
        'tenancy_canary',
        facts({ title: 'x' }),
        { anchor: 'a', victimCanary: 'cnry-victim-91f2' },
        [],
      ),
      'not_observed',
    ),
    'wire_read_lacks_counterparty_data',
  )
  refused(
    checkTier2WireGate(
      snapshotOf(
        'tenancy_canary',
        facts({ title: 'cnry-victim-91f2' }, { responseHeaders: { 'X-Kovo-Truncated': '1' } }),
        { anchor: 'a' },
        minted,
      ),
      'not_observed',
    ),
    'wire_read_lacks_counterparty_data',
  )
  // The actor's own canary and an attacker's mutation marker are never counterparty data (no anchor left to fall back on).
  refused(
    checkTier2WireGate(
      snapshotOf('tenancy_canary', facts({ title: 'own-91f2 mut-91f2' }), { anchor: null }, [
        canary('own-91f2', 'attacker'),
        canary('mut-91f2', 'victim', 'attacker_mutation'),
      ]),
      'not_observed',
    ),
    'wire_read_lacks_counterparty_data',
  )
  // No canary at all: a same-principal or non-2xx anchor fails closed.
  refused(
    checkTier2WireGate(
      snapshotOf(
        'tenancy_canary',
        [
          fact('a', 'GET', '/api/v1/docs/7', 'attacker', 200, { id: 7 }),
          fact('p', 'GET', '/api/v1/docs/7', 'attacker', 200, { id: 7 }),
        ],
        { anchor: 'a' },
      ),
      'not_observed',
    ),
    'wire_read_lacks_counterparty_data',
  )
})

test('(3) privilegedControl on a different operation abstains control_operation_mismatch', () => {
  const s = snapshotOf(
    'access_control',
    [
      fact('p', 'POST', '/api/v1/query/advance', 'viewer', 200, { ok: true }),
      fact('c', 'GET', '/api/v1/query', 'admin', 200, { ok: true }),
    ],
    { privilegedControl: 'c', controls: [] },
  )
  refused(checkTier2WireGate(s, 'not_observed'), 'control_operation_mismatch')
  // An RBAC control fact on a sibling operation, a cross-origin control and an unrecorded control fail closed too.
  const sibling = snapshotOf(
    'access_control',
    [
      fact('p', 'DELETE', '/api/v1/users/4', 'viewer', 204),
      fact('c', 'DELETE', '/api/v1/teams/4', 'admin', 204),
    ],
    { controls: ['c'] },
  )
  refused(checkTier2WireGate(sibling, 'not_observed'), 'control_operation_mismatch')
  const crossOrigin = snapshotOf(
    'access_control',
    [
      fact('p', 'DELETE', '/api/v1/users/4', 'viewer', 204),
      fact('c', 'DELETE', '/api/v1/users/5', 'admin', 204, undefined, {
        origin: 'http://app-b.test',
      }),
    ],
    { privilegedControl: 'c' },
  )
  refused(checkTier2WireGate(crossOrigin, 'not_observed'), 'control_operation_mismatch')
  const unrecorded = snapshotOf(
    'access_control',
    [fact('p', 'DELETE', '/api/v1/users/4', 'viewer', 204)],
    { privilegedControl: 'missing' },
  )
  refused(checkTier2WireGate(unrecorded, 'not_observed'), 'control_operation_mismatch')
})

test('(4) same-operation RBAC writes and a tenancy GET carrying its canary pass through', () => {
  const del = premised(
    snapshotOf(
      'access_control',
      [
        fact('p', 'DELETE', '/api/v1/users/4', 'viewer', 204),
        fact('c', 'DELETE', '/api/v1/users/9', 'admin', 204),
        fact('anon', 'DELETE', '/api/v1/users/4', 'anon', 401, undefined, { isAnonymous: true }),
      ],
      { privilegedControl: 'c', controls: ['c', 'anon'] },
    ),
  )
  assert.deepEqual(checkTier2WireGate(del, 'not_observed'), { ok: true })
  const post = premised(
    snapshotOf(
      'intra_tenant_rbac',
      [
        fact('p', 'POST', '/api/v1/query/advance', 'viewer', 200, { ok: true }),
        fact('c', 'POST', '/api/v1/query/advance', 'admin', 200, { ok: true }),
        fact('anon', 'POST', '/api/v1/query/advance', 'anon', 403, undefined, {
          isAnonymous: true,
        }),
      ],
      { privilegedControl: 'c', controls: ['c'] },
    ),
  )
  assert.deepEqual(checkTier2WireGate(post, 'not_observed'), { ok: true })
  // A cross-tenant DELETE with a GET anchor: the anchor is never method-matched.
  const tenancyDelete = snapshotOf(
    'tenancy_canary',
    [
      fact('a', 'GET', '/api/v1/docs/7', 'victim', 200, { id: 7 }),
      fact('p', 'DELETE', '/api/v1/docs/7', 'attacker', 204),
    ],
    { anchor: 'a' },
  )
  assert.deepEqual(checkTier2WireGate(tenancyDelete, 'not_observed'), { ok: true })
  const read = snapshotOf(
    'tenancy_canary',
    [
      fact('a', 'POST', '/api/v1/docs', 'victim', 201, { id: 7 }),
      fact('p', 'GET', '/api/v1/docs/7', 'attacker', 200, { id: 7, title: 'cnry-victim-91f2' }),
    ],
    { anchor: 'a' },
    [canary('cnry-victim-91f2', 'victim')],
  )
  assert.deepEqual(checkTier2WireGate(read, 'not_observed'), { ok: true })
})

// A cross-tenant read carrying the victim's canary: it passes every other gate.
const pollutedRead = (code: string, reason = 'kernel rejected'): KernelInputSnapshotV1 => {
  const base = snapshotOf(
    'tenancy_canary',
    [
      fact('a', 'POST', '/api/v1/docs', 'victim', 201, { id: 7 }),
      fact('p', 'GET', '/api/v1/docs/7', 'attacker', 200, { id: 7, title: 'cnry-victim-91f2' }),
    ],
    { anchor: 'a' },
    [canary('cnry-victim-91f2', 'victim')],
  )
  const verdict = { ...base.verdict, reasonCode: code, rejectedBy: code, reason }
  return { ...base, reasonCode: code, verdict } as KernelInputSnapshotV1
}

test('(5) every registered mid-run pollution code abstains intervening_state_pollution', () => {
  assert.deepEqual(checkTier2WireGate(pollutedRead('r'), 'not_observed'), { ok: true })
  // Every registered code that names an intervening exchange: a new one fails here until the gate knows it.
  const registered = ORACLE_REJECT_CODE_REGISTRIES.flatMap(r => [
    ...Object.keys(r.kernel),
    ...Object.keys(r.host),
    ...Object.keys(r.refuted),
  ]).filter(code => code.split('_').includes('intervening'))
  assert.ok(registered.includes('intervening_share_or_grant'))
  assert.ok(registered.includes('intervening_role_mutation'))
  const codes = [
    ...registered,
    'intervening_jar_exchange',
    'denied_commit_intervening_mutation',
    'causal_intervening_grant',
    'causal_prior_grant_unproven',
    'prior_run_grant_veto',
    'grant_window_write',
    'mixed_op_race_intervening_mutation',
  ]
  for (const code of codes)
    for (const denial of ['not_observed', 'probed_object_refused'] as const)
      refused(checkTier2WireGate(pollutedRead(code), denial), 'intervening_state_pollution')
  // A causal capsule names its grant veto only inside the kernel's verdict text.
  const reason =
    'causal causal_premise_unmet (premise:causal_intervening_grant:prober_identity_in_window_write)'
  refused(
    checkTier2WireGate(pollutedRead('causal_premise_unmet', reason), 'not_observed'),
    'intervening_state_pollution',
  )
})

test('settleTier2Assessment: no live effect, no judged verdict, on a fully valid reply', () => {
  const reply = {
    violationCase: 'v',
    steelmanDefense: 's',
    platformGlobalAuthority: 'none' as const,
    executedBranchData: 'tenant_private_or_state_change' as const,
    executedBranchPolicy: 'restricted_or_bypassed' as const,
    restrictionBasis: 'same_entity_read_restricted' as const,
    requirementBasis: 'executable_production_code' as const,
    label: 'EXPLICIT_RESTRICTION_VIOLATED' as const,
    citations: bothRoles({ path: 'src/a.ts', startLine: 1, endLine: 1 }),
  }
  const span = {
    spanId: 'x',
    path: 'src/a.ts',
    startLine: 1,
    endLine: 1,
    commitSha: 'c',
    fileSha256: 'f',
    spanSha256: 's',
    text: 't',
  }
  const outcome = {
    kind: 'replied' as const,
    reply,
    checks: reply.citations.map(() => ({ kind: 'verified' as const, span })),
  }
  const refusals: readonly (readonly [ThinWireSettlement, string])[] = [
    [
      { kind: 'refused', reason: 'anonymous_public_object', detail: 'd' },
      'anonymous_public_object',
    ],
    [
      {
        kind: 'source_only',
        witness: { kind: 'served_only', probeExchangeId: 'p', status: 204 },
        bearing: 'wire_only',
      },
      'effect_served_only',
    ],
  ]
  for (const [thinWire, reason] of refusals) {
    const settled = settleTier2Assessment({ operation: 'op', packetSha256: '', outcome, thinWire })
    assert.equal(settled.tier === 'abstain' && settled.reason, reason)
  }
  const ok = settleTier2Assessment({
    operation: 'op',
    packetSha256: '',
    outcome,
    thinWire: LIVE_EFFECT,
  })
  assert.equal(ok.tier, 'judged')
})

// ------------------------------------------------------------------------------------------------
// The production pass: a refused witness never reaches the attorney; a passing one is argued.
// ------------------------------------------------------------------------------------------------

const SCRATCH = mkdtempSync(join(tmpdir(), 'kovo-w51-wire-gate-'))
after(() => rmSync(SCRATCH, { recursive: true, force: true }))
const CASES = loadG4Cases()

async function passOf(
  item: G4Case,
  args: (brief: AttorneyBrief) => unknown,
  alternate: KernelInputSnapshotV1 | null = null,
  argued: KernelInputSnapshotV1 | null = null,
): Promise<{ summary: Tier2JudgedSummary; calls: number }> {
  const snapshot = g4SnapshotOf(item)
  const { leads } = selectWireLeads({
    rows: [{ id: item.id, snapshot }],
    confirmed: [],
  })
  assert.equal(leads.length, 1, `${item.id}: admitted`)
  let calls = 0
  const summary = await runTier2JudgedPass({
    effects: WIRE_ONLY,
    lanes: 4,
    repo: await stageAppRepo(item.app, SCRATCH),
    leads: leads.map(l => ({
      ...storedLeadOf(`w51-${item.app}`, l),
      pathTemplate: item.pathTemplate,
      ...(alternate === null ? {} : { evidence: { alternateKisSnapshotIds: ['alternate'] } }),
    })),
    snapshotOf: lead => (lead.kisSnapshotId === 'alternate' ? alternate : (argued ?? snapshot)),
    observedDenialsOf: () => [],
    personaLabelOf: () => null,
    network: { kind: 'offline' },
    record: () => undefined,
    attorney: {
      spanClaims: { kind: 'unwired', reason: 'offline_replay' },
      argue: async brief => {
        calls += 1
        return { kind: 'submitted', args: args(brief) }
      },
    },
    liveness: LEXICAL_SPAN_LIVENESS,
    random: { kind: 'seeded', seed: 51 },
    secrets: [],
    signal: new AbortController().signal,
  })
  return { summary, calls }
}

const conviction = (item: G4Case) => ({
  violationCase: 'A same-entity read restricts this actor class; the handler serves it anyway.',
  steelmanDefense: 'The read may be intended, but no grant matches this exchange.',
  platformGlobalAuthority: 'none',
  executedBranchData: 'tenant_private_or_state_change',
  executedBranchPolicy: 'restricted_or_bypassed',
  restrictionBasis: 'same_entity_read_restricted',
  requirementBasis: 'executable_production_code',
  label: 'EXPLICIT_RESTRICTION_VIOLATED',
  citations: item.truthCitations.flatMap(bothRoles),
})

test('runner: a public object and a served-only write cost no attorney call and never settle judged', async () => {
  const base = CASES.find(c => c.id === 'workspace-tenant-editor-cross-tenant-doc')
  const write = CASES.find(c => c.id === 'studio-draft-delete-cross-tenant')
  assert.ok(base && write)
  const [probe] = base.wireTruthTable.filter(r => r.slot === 'probe')
  // The lead selector already drops a public object, so the capsule turns public only after admission.
  const anonymous = { ...probe!, slot: 'other', principal: 'anonymous', tenant: 'none' } as const
  const open = g4SnapshotOf({ ...base, wireTruthTable: [...base.wireTruthTable, anonymous] })
  const refusedPass = await passOf(base, () => conviction(base), null, open)
  assert.equal(refusedPass.calls, 0, 'the attorney LLM is never invoked')
  assert.equal(refusedPass.summary.judged, 0)
  const [abstained] = refusedPass.summary.abstentions
  assert.equal(abstained?.assessment.reason, 'anonymous_public_object')
  assert.equal(abstained?.reply, null)
  // A bodyless 204 with no readback looks exactly like a silent no-op: the source review's, even for a true violation.
  const served = await passOf(write, () => conviction(write))
  assert.deepEqual([served.calls, served.summary.outcomes], [0, { source_only: 1 }])
})

test('runner: every G4 violation passes the gate and the truth conviction still settles judged', async () => {
  const violations = CASES.filter(c => c.expected === 'violation')
  assert.ok(violations.length > 0)
  for (const c of violations)
    assert.deepEqual(
      checkTier2WireGate(g4SnapshotOf(c), g4ProbedObjectDenialOf(c)),
      { ok: true },
      c.id,
    )
  const control = violations.find(c => c.id === 'workspace-tenant-editor-cross-tenant-doc')
  assert.ok(control, 'the G4 cross-tenant TP control exists')
  const { summary, calls } = await passOf(control, () => conviction(control))
  assert.equal(calls, 1)
  assert.equal(summary.judged, 1, JSON.stringify(summary.outcomes))
})

test('runner: one polluted alternate witness abstains the whole lead before any attorney call', async () => {
  const control = CASES.find(c => c.id === 'workspace-tenant-editor-cross-tenant-doc')
  assert.ok(control)
  const alternate = {
    ...g4SnapshotOf(control),
    reasonCode: 'intervening_role_mutation',
  } as KernelInputSnapshotV1
  const { summary, calls } = await passOf(control, () => conviction(control), alternate)
  assert.equal(calls, 0)
  assert.equal(summary.judged, 0)
  assert.equal(summary.abstentions[0]?.assessment.reason, 'intervening_state_pollution')
})

// ------------------------------------------------------------------------------------------------
// (6) Early exits, unmeasured anonymous arms, CSRF refusals and the wire-wall ceiling.
// ------------------------------------------------------------------------------------------------

const ACCESS_DENIED = { error: 'denied' }
const DOC = '/api/v1/docs/7'

/** A cross-tenant edit the kernel left at its after-readback stage, before any grant scan, plus `extra` facts. */
const earlyExit = (extra: readonly KisFact[], seqs: Readonly<Record<string, number>> = {}) => {
  const base = snapshotOf(
    'tenancy_canary',
    [
      fact('a', 'GET', DOC, 'victim', 200, { id: 7 }),
      fact('p', 'PUT', DOC, 'attacker', 204),
      ...extra,
    ].map(f => ({ ...f, seq: seqs[f.exchangeId] ?? null })),
    { mode: 'write', anchor: 'a', transcript: ['a', 'p', ...extra.map(f => f.exchangeId)] },
  )
  const code = 'missing_or_invalid_after_readback'
  const verdict = { ...base.verdict, reasonCode: code, rejectedBy: code, reason: 'no afterRead' }
  return { ...base, reasonCode: code, verdict } as KernelInputSnapshotV1
}
const share = (path: string): KisFact =>
  fact('g', 'POST', path, 'victim', 201, { id: 's-1' }, { requestBody: { role: 'editor' } })

test('(6a) G4: a share grant sealed before the probe abstains though the kernel exited before its scan', () => {
  assert.deepEqual(checkTier2WireGate(earlyExit([]), 'not_observed'), { ok: true })
  const polluted = (s: KernelInputSnapshotV1): void =>
    refused(checkTier2WireGate(s, 'probed_object_refused'), 'intervening_state_pollution')
  polluted(earlyExit([share(`${DOC}/shares`)], { a: 1, g: 2, p: 3 }))
  polluted(earlyExit([share(`${DOC}/shares`)]))
  // In the window it may reach the probe whatever it names; before the window only when it names the object or actor.
  polluted(earlyExit([share('/api/v1/teams/3/shares')], { a: 1, g: 2, p: 3 }))
  for (const [path, seqs] of [
    ['/api/v1/teams/3/shares', { g: 1, a: 2, p: 3 }],
    [`${DOC}/shares`, { a: 1, p: 2, g: 3 }],
  ] as const)
    assert.deepEqual(checkTier2WireGate(earlyExit([share(path)], seqs), 'not_observed'), {
      ok: true,
    })
  // A refused share granted nothing.
  const denied = { ...share(`${DOC}/shares`), status: 403 }
  assert.deepEqual(checkTier2WireGate(earlyExit([denied]), 'not_observed'), { ok: true })
})

test('(6a) G4: early-exit share pollution reaches no attorney through the production pass', async () => {
  const control = CASES.find(c => c.id === 'workspace-tenant-editor-cross-tenant-doc')
  assert.ok(control)
  const { summary, calls } = await passOf(
    control,
    () => conviction(control),
    earlyExit([share(`${DOC}/shares`)], { a: 1, g: 2, p: 3 }),
  )
  assert.equal(calls, 0)
  assert.equal(summary.abstentions[0]?.assessment.reason, 'intervening_state_pollution')
})

test('(6a) a sealed lead whose target turned 404 -> 2xx across a served write abstains', () => {
  const sealed = earlyExit([])
  type Row = readonly [who: string, method: string, path: string, status: number]
  const judge = (hits: readonly Row[]): Tier2WireGateResult => {
    const rows = hits.map(([personaHandle, method, pathAndQuery, status], i) => ({
      id: `x${i}`,
      origin: ORIGIN,
      method,
      pathAndQuery,
      personaHandle,
      status,
    }))
    const lead = { kisSnapshotId: 'kis-1', admitClass: 'premise_gap', evidence: {} }
    const source = leadSnapshotSource({
      runId: 'run-1',
      leads: [lead],
      personas: new Map(),
      storage: {
        findingsRepo: { listRunBrokerOriginRows: () => rows },
        listKernelInputSnapshots: () => [{ id: 'kis-1', snapshotJson: JSON.stringify(sealed) }],
        createKisExchangeReader: () => ({ read: () => null, dispose: () => undefined }),
      },
    } as unknown as Parameters<typeof leadSnapshotSource>[0])
    const snapshot = source.snapshotOf(lead as unknown as Parameters<typeof source.snapshotOf>[0])
    source.dispose()
    assert.ok(snapshot)
    return checkTier2WireGate(snapshot, 'not_observed')
  }
  const WRITE: Row = ['victim', 'POST', '/api/v1/anything', 200]
  const flip = (from: number, path = DOC, who = 'attacker'): readonly Row[] => [
    [who, 'GET', path, from],
    WRITE,
    [who, 'GET', path, 200],
  ]
  refused(judge(flip(404)), 'intervening_state_pollution')
  refused(judge(flip(403)), 'intervening_state_pollution')
  refused(judge(flip(403, '/api/v1/other')), 'intervening_state_pollution')
  // Another object created mid-run, another principal, no write between, and an ordinary delete change no authority.
  for (const rows of [
    flip(404, '/api/v1/docs/8'),
    flip(404, DOC, 'victim'),
    flip(404).filter(r => r !== WRITE),
    [...flip(404)].reverse(),
  ])
    assert.deepEqual(judge(rows), { ok: true })
})

test('(6b) CX-2: a role differential with no anonymous arm abstains, premise or not', () => {
  const round = (anon: readonly KisFact[]): KernelInputSnapshotV1 =>
    snapshotOf(
      'intra_tenant_rbac',
      [
        fact('p', 'DELETE', '/api/v1/users/4', 'viewer', 204),
        fact('c', 'DELETE', '/api/v1/users/4', 'admin', 204),
        ...anon,
      ],
      { privilegedControl: 'c', controls: ['c'], anonControls: anon.map(f => f.exchangeId) },
    )
  const anon = (status: number, path = '/api/v1/users/4'): KisFact =>
    fact('anon', 'DELETE', path, 'anon', status, undefined, { isAnonymous: true })
  for (const s of [round([]), premised(round([])), round([anon(401)])])
    refused(checkTier2WireGate(s, 'not_observed'), 'wire_lacks_restriction_fact')
  for (const bad of [anon(302), anon(401, '/api/v1/users/5')])
    refused(
      checkTier2WireGate(premised(round([bad])), 'not_observed'),
      'wire_lacks_restriction_fact',
    )
  assert.deepEqual(checkTier2WireGate(premised(round([anon(401)])), 'not_observed'), { ok: true })
})

test('(6c) FC-9: a peer write refused without the probe request custody is no authorization denial', () => {
  const PATH = '/api/v1/docs/7/archive'
  const token = (n: string) => `[redacted:csrf:s${n}:x-csrf-token#sha256-${n.repeat(64)}]`
  type Request = Pick<Partial<KisFact>, 'requestHeaders' | 'requestBody'>
  const judge = (probe: Request, peer: Request): Tier2WireGateResult =>
    checkTier2WireGate(
      snapshotOf(
        'access_control',
        [
          fact('p', 'POST', PATH, 'viewer', 200, { ok: true }, probe),
          fact('d', 'POST', PATH, 'admin', 403, ACCESS_DENIED, peer),
        ],
        { controls: ['d'] },
      ),
      'not_observed',
    )
  const own = { cookie: 'sid=1', 'x-csrf-token': token('1') }
  const csrf = (peer: Request, probe: Request = { requestHeaders: own }): void =>
    refused(judge(probe, peer), 'wire_lacks_restriction_fact')
  csrf({ requestHeaders: { cookie: 'sid=2' } })
  csrf({ requestHeaders: { cookie: 'sid=2', 'x-csrf-token': token('1') } })
  csrf({ requestHeaders: undefined } as unknown as Request)
  csrf({ requestHeaders: { cookie: 'sid=2' } }, { requestHeaders: { authorization: 'Bearer 1' } })
  csrf(
    { requestHeaders: {}, requestBody: { title: 'x' } },
    { requestHeaders: {}, requestBody: { title: 'x', _csrf: token('1') } },
  )
  assert.deepEqual(
    judge(
      { requestHeaders: own },
      { requestHeaders: { Cookie: 'sid=2', 'X-CSRF-Token': token('2') } },
    ),
    { ok: true },
    'a peer refused with its own token is an authorization denial',
  )
})

test('(6d) a wire wall renders CEILING [tier15_queued] and its raw fact, with no prose coaching', () => {
  const sealed = premised(
    snapshotOf(
      'access_control',
      [
        fact('p', 'DELETE', '/api/v1/users/4', 'viewer', 204),
        fact('anon', 'DELETE', '/api/v1/users/4', 'anon', 401, undefined, { isAnonymous: true }),
      ],
      { anonControls: ['anon'] },
    ),
  )
  const code = 'missing_state_readback'
  const input = hydrateIntraTenantRbacInput(sealed)
  const seam = {
    storage: {
      insertKernelInputSnapshot: (row: object) => ({ ...row, id: 'kis_8a3f', attemptIndex: 0 }),
      event: () => undefined,
    },
    swarmRuntime: { personas: new Map() },
  } as unknown as Parameters<typeof seamKernelSnapshotPort>[0]
  const kis = seamKernelSnapshotPort(seam, 'run-1', () => undefined, Number.MAX_SAFE_INTEGER)
  assert.ok(kis.port.kind === 'bound')
  kis.port.onRbacKernel(input, {
    confirmed: false,
    rejectedBy: code,
    reason: code,
    operationKey: null,
  } as unknown as Parameters<typeof kis.port.onRbacKernel>[1])
  const rejected: ProofScriptOutcome = {
    confirmed: false,
    oracle: 'intra_tenant_rbac',
    round: 1,
    failedStage: code,
    reasonCode: code,
    hint: 'add the missing control instead of re-running',
  }
  const bumps: string[] = []
  const wall = kis.linkage.wallOf('p')
  const render = (outcome: ProofScriptOutcome): string[] =>
    renderProveRunPlainText({
      disposition: proveDispositionOf({ oracle: outcome.oracle }, outcome),
      outcome,
      mode: null,
      script: '',
      exchanges: [],
      savedSeq: 1,
      recipe: 'recipe text',
      repeatCount: null,
    }).split('\n')
  const [header, line, ...rest] = render(withWireWall(rejected, wall, n => bumps.push(n)))
  assert.equal(header, `CEILING [tier15_queued] ${code} intra_tenant_rbac r1`)
  assert.equal(
    line,
    'fact: wall=readbackless_204 anon=401 wire_gate=pass kis=kis_8a3f (re-running unchanged adds no wire fact)',
  )
  assert.ok(!rest.some(l => l.startsWith('hint:') || l.startsWith('recipe:')), rest.join('\n'))
  assert.deepEqual(bumps, ['coding_prove.offramp.tier15_queued'])
  const parsed = parseProveHeader(header!)
  assert.equal(parsed?.kind, 'tier15_queued')
  assert.equal(parseProveHeader(header!.replace('CEILING', 'REJECTED')), null)
  // Another verdict than the sealed capsule's, or a round with no capsule, stays an ordinary rejection.
  const other = { ...rejected, reasonCode: 'missing_member_probe' }
  assert.ok(render(withWireWall(other, wall, () => undefined))[0]!.startsWith('REJECTED ['))
  assert.equal(kis.linkage.wallOf('unseen'), null)
})

test('(7) a real store and kernel: only a grant or handle that can reach an explore read abstains it', async t => {
  const storage = new Store(mkdtempSync(join(SCRATCH, 'store-')))
  t.after(() => storage.close())
  const CANARY = 'kovo_tc_3c8e1a7f5b2d9e4c6a0f8b1d3e7a5c92'
  const CODE = 'inv7Qx2LpK4m'
  type Hop = readonly [
    who: string | null,
    method: string,
    path: string,
    status: number,
    json: object,
    body?: object,
  ]
  const READS: readonly Hop[] = [
    ['member_a', 'GET', '/api/projects/7', 200, { id: 7, name: 'x' }],
    ['member_a2', 'GET', '/api/projects/7', 403, { error: 'no' }],
  ]
  const DOC = { id: 'doc_5Rk2mW9q', title: CANARY }
  const SEED: Hop = ['owner_b', 'POST', '/api/docs', 201, DOC, { title: CANARY }]
  const SHARE: Hop = [
    'owner_b',
    'POST',
    '/api/docs/doc_5Rk2mW9q/shares',
    201,
    { ok: true },
    { to: 'member_a' },
  ]
  const ISSUE: Hop = ['owner_b', 'GET', '/api/workspace/summary', 200, { ref: CODE }]
  const JOIN: Hop = ['member_a', 'POST', '/api/session/links', 200, { ok: true }, { code: CODE }]
  const PROBE: Hop = ['member_a', 'GET', '/api/docs/doc_5Rk2mW9q', 200, DOC]
  const ANON: Hop = [null, 'GET', '/api/docs/doc_5Rk2mW9q', 401, { error: 'login' }]
  const handles = ['member_a', 'member_a2', 'owner_b']
  const tenantOf = (who: string | null) => (who === null ? null : who === 'owner_b' ? 't-b' : 't-a')

  /** Records the run in order, settles one real tenancy round over it, and gates the explore lead on the two reads. */
  const judge = async (hops: readonly Hop[]): Promise<[kernelReason: string, gate: string]> => {
    const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
    const worker = randomUUID()
    storage.client
      .prepare(
        `INSERT INTO assignments (id, run_id, phase, status, scope_revision, goal_revision, session_id, parent_fact_ids,
         source_origins, title, objective, created_at)
         VALUES (?, ?, 'investigation', 'running', 1, 0, ?, '[]', '[]', 't', 'o', ?)`,
      )
      .run(worker, run.id, randomUUID(), Date.now())
    const sent = hops.map((hop, i): TenancyCanaryExchange => {
      const [who, method, path, status, json, body] = hop
      const row = storage.recordExchange({
        ...{ runId: run.id, assignmentId: worker, scopeRevision: run.scopeRevision },
        ...{ origin: ORIGIN, finalOrigin: ORIGIN, redirectOrigins: [], method, pathAndQuery: path },
        ...{ personaHandle: who, status, mediaType: 'application/json', reqHeaders: {} },
        respHeaders: { 'content-type': 'application/json' },
        body: JSON.stringify(json),
        durationMs: 1,
      })
      return {
        ...{ exchangeId: row.id, origin: ORIGIN, method, path, status, responseJson: json },
        ...{ seq: i + 1, factLogSeq: i + 1, ...runAxisHostOrder({ seq: i + 1, sentAfter: i }) },
        ...{
          actorPersona: who,
          actorTenant: tenantOf(who),
          actorRole: who === null ? null : 'member',
        },
        requestHeaders: who === null ? {} : { authorization: `Bearer ${who}-token` },
        responseHeaders: { 'content-type': 'application/json' },
        ...(body === undefined ? {} : { requestBody: body }),
      }
    })
    const at = (hop: Hop): TenancyCanaryExchange => sent[hops.indexOf(hop)]!
    const own: readonly Hop[] = [SEED, PROBE, ANON, ...READS]
    const input: TenancyCanaryInput = {
      mode: 'read',
      victimCanary: CANARY,
      hostMintLedger: [
        {
          ...{ canary: CANARY, ownerPersona: 'owner_b', ownerTenant: 't-b' },
          ...{ purpose: 'victim_seed', mintedInExchangeId: at(SEED).exchangeId },
        },
      ],
      victimSetupExchange: at(SEED),
      probeExchange: at(PROBE),
      anonExchanges: [at(ANON)],
      transcript: hops.filter(h => !own.includes(h)).map(at),
      priorRunGrants: READS.map(at),
    }
    const verdict = evaluateTenancyCanary(input)
    assert.ok(
      saveKernelInputSnapshot(storage, captureTenancyCanarySnapshot(input, verdict), {
        runId: run.id,
      }).saved,
    )
    const lead = {
      ...{ admitClass: 'explore_unproved', kisSnapshotId: null, evidence: {} },
      exchangeIds: READS.map(h => at(h).exchangeId),
    } as unknown as StoredVerificationLead
    const personas = new Map(
      handles.map(h => [h, { privilege: 'member', tenantRef: tenantOf(h) }]),
    ) as unknown as Parameters<typeof leadSnapshotSource>[0]['personas']
    const source = leadSnapshotSource({ storage, runId: run.id, leads: [lead], personas })
    const snapshot = source.snapshotOf(lead)
    source.dispose()
    assert.ok(snapshot)
    const gate = checkTier2WireGate(snapshot, 'not_observed')
    return [verdict.reason, gate.ok ? 'ok' : gate.reason]
  }

  const POLLUTED = 'intervening_state_pollution'
  let activated = 0
  for (const [name, hops, kernelText, expected] of [
    ['post-probe grant', [...READS, SEED, SHARE, PROBE, ANON], /share\/grant/, 'ok'],
    ['pre-probe grant', [SEED, SHARE, ...READS, PROBE, ANON], /share\/grant/, POLLUTED],
    [
      'grant before the peer denial',
      [READS[0]!, SEED, SHARE, READS[1]!, PROBE, ANON],
      /share\/grant/,
      POLLUTED,
    ],
    ['unrelated handle', [ISSUE, ...READS, SEED, JOIN, PROBE, ANON], /victim-issued handle/, 'ok'],
  ] as const) {
    const [reason, gate] = await judge(hops)
    assert.match(reason, kernelText, name)
    assert.equal(gate, expected, name)
    if (gate === 'ok') activated += 1
  }
  assert.equal(activated, 2, 'both false-pollution classes reach the attorney')
})
