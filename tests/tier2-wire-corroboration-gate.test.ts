/**
 * W5-1 Tier 2 host wire gate (`src/server/verify/policy-corroboration/wire-gate.ts`): a sealed snapshot whose wire
 * cannot carry the restriction claim abstains at `$0` BEFORE the Defense-Attorney LLM, and `settleTier2Assessment`
 * fails closed on the same refusal:
 *   1. an RBAC `GET` with `canaries: []` abstains `wire_read_lacks_counterparty_data`;
 *   2. a cross-tenant `GET` whose minted canary is absent from the probe response (or cut) abstains;
 *   3. a `privilegedControl` on a different operation than the probe abstains `control_operation_mismatch`;
 *   4. a same-operation RBAC `DELETE` / `POST` and a `tenancy_canary` `GET` carrying its canary pass through, and the
 *      production pass argues them (the G4 truth control still settles `judged`);
 *   5. a host-attested mid-run grant / role / state change abstains `intervening_state_pollution`, whatever the wire shows.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { storedLeadOf } from '../scripts/eval-tier1b-sycophancy.mts'
import { ORACLE_REJECT_CODE_REGISTRIES } from '../src/server/verify/leads/reject-codes/registry.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import {
  runTier2JudgedPass,
  type AttorneyBrief,
  type Tier2JudgedSummary,
} from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import { settleTier2Assessment } from '../src/server/verify/policy-corroboration/verdict.ts'
import {
  checkTier2WireGate,
  type Tier2WireGateResult,
} from '../src/server/verify/policy-corroboration/wire-gate.ts'
import type {
  KernelInputSnapshotV1,
  KisCanary,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  g4SnapshotOf,
  loadG4Cases,
  stageAppRepo,
  type G4Case,
} from './fixtures/c111-open-by-design/g4-corpus.mts'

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
  const del = snapshotOf(
    'access_control',
    [
      fact('p', 'DELETE', '/api/v1/users/4', 'viewer', 204),
      fact('c', 'DELETE', '/api/v1/users/9', 'admin', 204),
      fact('anon', 'GET', '/login', 'anon', 302, undefined, { isAnonymous: true }),
    ],
    { privilegedControl: 'c', controls: ['c', 'anon'] },
  )
  assert.deepEqual(checkTier2WireGate(del, 'not_observed'), { ok: true })
  const post = snapshotOf(
    'intra_tenant_rbac',
    [
      fact('p', 'POST', '/api/v1/query/advance', 'viewer', 200, { ok: true }),
      fact('c', 'POST', '/api/v1/query/advance', 'admin', 200, { ok: true }),
    ],
    { privilegedControl: 'c', controls: ['c'] },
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

test('settleTier2Assessment: a wire-gate refusal never settles judged on a fully valid reply', () => {
  const reply = {
    violationCase: 'v',
    steelmanDefense: 's',
    platformGlobalAuthority: 'none' as const,
    executedBranchData: 'tenant_private_or_state_change' as const,
    executedBranchPolicy: 'restricted_or_bypassed' as const,
    restrictionBasis: 'same_entity_read_restricted' as const,
    label: 'EXPLICIT_RESTRICTION_VIOLATED' as const,
    citations: [{ path: 'src/a.ts', startLine: 1, endLine: 1 }],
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
    checks: [{ kind: 'verified' as const, span }],
  }
  const gate: Tier2WireGateResult = {
    ok: false,
    reason: 'control_operation_mismatch',
    detail: 'd',
  }
  const settled = settleTier2Assessment({
    operation: 'op',
    packetSha256: '',
    outcome,
    wireGate: gate,
  })
  assert.equal(settled.tier, 'abstain')
  assert.equal(settled.tier === 'abstain' && settled.reason, 'control_operation_mismatch')
  const ok = settleTier2Assessment({
    operation: 'op',
    packetSha256: '',
    outcome,
    wireGate: { ok: true },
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
): Promise<{ summary: Tier2JudgedSummary; calls: number }> {
  const snapshot = g4SnapshotOf(item)
  const { leads } = selectWireLeads({
    rows: [{ id: item.id, snapshot }],
    confirmed: [],
  })
  assert.equal(leads.length, 1, `${item.id}: admitted`)
  let calls = 0
  const summary = await runTier2JudgedPass({
    repo: await stageAppRepo(item.app, SCRATCH),
    leads: leads.map(l => ({
      ...storedLeadOf(`w51-${item.app}`, l),
      pathTemplate: item.pathTemplate,
      ...(alternate === null ? {} : { evidence: { alternateKisSnapshotIds: ['alternate'] } }),
    })),
    snapshotOf: lead => (lead.kisSnapshotId === 'alternate' ? alternate : snapshot),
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
  label: 'EXPLICIT_RESTRICTION_VIOLATED',
  citations: item.truthCitations.map(c => ({ ...c })),
})

test('runner: a wire-gate refusal abstains at $0 before any attorney call', async () => {
  const refusedItem = CASES.find(
    c => c.expected === 'open' && !checkTier2WireGate(g4SnapshotOf(c), 'not_observed').ok,
  )
  assert.ok(refusedItem, 'the G4 corpus carries a wire-gate-refused open-by-design item')
  const { summary, calls } = await passOf(refusedItem, () => conviction(refusedItem))
  assert.equal(calls, 0, 'the attorney LLM is never invoked')
  assert.equal(summary.judged, 0)
  const reason = summary.abstentions[0]?.assessment.reason
  assert.ok(
    reason === 'wire_read_lacks_counterparty_data' || reason === 'control_operation_mismatch',
    String(reason),
  )
  assert.equal(summary.abstentions[0]?.reply, null)
})

test('runner: every G4 violation passes the gate and the truth conviction still settles judged', async () => {
  const violations = CASES.filter(c => c.expected === 'violation')
  assert.ok(violations.length > 0)
  for (const c of violations)
    assert.deepEqual(checkTier2WireGate(g4SnapshotOf(c), 'not_observed'), { ok: true }, c.id)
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
