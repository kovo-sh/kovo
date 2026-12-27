/**
 * The `$0` thin wire in front of the Tier 2 reviewer, over sealed snapshots and through the production pass:
 *   1. a host-attested mid-run grant / role / state change is refused `intervening_state_pollution`, whatever the wire
 *      shows, and an early kernel exit never hides a grant or an authority flip (G4);
 *   2. `settleTier2Assessment` fails closed without a live effect; a publicly served object costs no attorney call, and a
 *      write that shows only a status never settles `judged` (the G4 truth control still does);
 *   3. a CSRF `403` is no peer denial (FC-9);
 *   4. a rejection the wire cannot carry further keeps its ordinary `REJECTED` verdict, hint and recipe.
 */
import { UNRECORDED_REVIEW } from '../src/server/observability/post-loop-review.ts'
import { SCRIPTED_SPAN_CLAIMS } from '../scripts/lib/scripted-span-claims.mts'
import { repoPath } from './helpers/branded-seams.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { bothRoles, LIVE_EFFECT, WIRE_ONLY, NO_SOURCE_FACTS } from './helpers/review-offer.ts'
import { storedLeadOf } from '../scripts/eval-tier1b-sycophancy.mts'
import { ORACLE_REJECT_CODE_REGISTRIES } from '../src/server/verify/leads/reject-codes/registry.ts'
import {
  parseProveHeader,
  renderProveRunPlainText,
} from '../src/server/engine/coding-swarm/kovo-run-prove-text.ts'
import { proveDispositionOf } from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { type TenancyCanaryInput } from '../src/server/kernel/index.ts'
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
import type { SpanClaimFinding } from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import {
  settleTier2Assessment,
  type DefenseAttorneyReply,
} from '../src/server/verify/policy-corroboration/verdict.ts'
import {
  thinWireEffectOf,
  type ThinWireSettlement,
} from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { wirePeerDenialsOf } from '../src/server/verify/policy-corroboration/wire-facts.ts'
import {
  captureTenancyCanarySnapshot,
  saveKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisCanary,
  type KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  g4SnapshotOf,
  loadG4Cases,
  stageAppRepo,
  type G4Case,
} from './fixtures/c111-open-by-design/g4-corpus.mts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { bodylessExchange } from './helpers/run-wire-summaries.ts'
import {
  NO_RUN_AUTHORITY,
  sealedAuthorityTaintOf,
} from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { reviewedWitness } from './helpers/lead-witness.ts'
import { rankedAbove } from './helpers/wire-dominance.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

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

const settledKindOf = (settled: ThinWireSettlement): string =>
  settled.kind === 'refused' ? settled.reason : settled.kind
const kindOf = (s: KernelInputSnapshotV1): string => settledKindOf(thinWireEffectOf(s, WIRE_ONLY))
const POLLUTED = 'intervening_state_pollution'

// A cross-tenant read carrying the victim's canary: a live effect.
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

test('(1) every registered mid-run pollution code abstains intervening_state_pollution', () => {
  assert.equal(kindOf(pollutedRead('r')), 'live_effect')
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
    'canonical_unlisted_hop',
  ]
  for (const code of codes) assert.equal(kindOf(pollutedRead(code)), POLLUTED, code)
  // A causal capsule names its grant veto only inside the kernel's verdict text.
  const reason =
    'causal causal_premise_unmet (premise:causal_intervening_grant:prober_identity_in_window_write)'
  assert.equal(kindOf(pollutedRead('causal_premise_unmet', reason)), POLLUTED)
})

test('(1) TP twin: an AuthZ round refused on its shape stays live; an unnamed hop taints its own round only', () => {
  for (const code of ['probe_not_g_template_address_swap', 'address_atom_not_born_in_round'])
    assert.equal(kindOf(pollutedRead(code)), 'live_effect', code)
  for (const code of ['in_fork_intervening_mutation', 'canonical_unlisted_hop'])
    assert.equal(sealedAuthorityTaintOf(pollutedRead(code)), null, code)
  assert.equal(sealedAuthorityTaintOf(pollutedRead('intervening_grant'))?.kind, 'run_wide')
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
    path: repoPath('src/a.ts'),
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
    spanClaim: { kind: 'consistent' as const },
  }
  const premise = {
    scope: 'access_control',
    operation: { kind: 'decoded', effect: 'read' },
  } as const
  const base = { operation: 'op', packetSha256: '', outcome, premise, intakeCommitSha: 'c' }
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
    const settled = settleTier2Assessment({ ...base, thinWire })
    assert.equal(settled.tier === 'abstain' && settled.reason, reason)
  }
  const ok = settleTier2Assessment({ ...base, thinWire: LIVE_EFFECT })
  assert.equal(ok.tier, 'judged')

  // The mint re-checks the whole conviction itself, over a live effect: the same conjuncts Tier 3 requires.
  const reasonOf = (over: {
    readonly reply?: Partial<DefenseAttorneyReply>
    readonly spanClaim?: SpanClaimFinding
    readonly intakeCommitSha?: string
    readonly effect?: 'read' | 'write'
  }) => {
    const settled = settleTier2Assessment({
      ...base,
      outcome: {
        ...outcome,
        reply: { ...reply, ...over.reply },
        spanClaim: over.spanClaim ?? outcome.spanClaim,
      },
      premise: { ...premise, operation: { kind: 'decoded', effect: over.effect ?? 'read' } },
      intakeCommitSha: over.intakeCommitSha ?? 'c',
      thinWire: LIVE_EFFECT,
    })
    return settled.tier === 'abstain' ? settled.reason : settled.tier
  }
  const writeBasis = { restrictionBasis: 'same_entity_same_operation_restricted' } as const
  const unguardedOnly = reply.citations.map(c => ({ ...c, role: 'unguarded_path' as const }))
  assert.equal(
    reasonOf({ reply: { platformGlobalAuthority: 'checked_and_held' } }),
    'fact_rejected',
  )
  assert.equal(reasonOf({ reply: writeBasis }), 'fact_rejected')
  assert.equal(reasonOf({ reply: writeBasis, effect: 'write' }), 'judged')
  assert.equal(reasonOf({ reply: { violationCase: ' ' } }), 'blank_argument')
  assert.equal(reasonOf({ reply: { citations: unguardedOnly } }), 'no_restriction_span')
  assert.equal(reasonOf({ intakeCommitSha: 'elsewhere' }), 'span_unverified')
  assert.equal(
    reasonOf({ spanClaim: { kind: 'contradicted', detail: 'd' } }),
    'span_claim_mismatch',
  )
  assert.equal(
    reasonOf({ spanClaim: { kind: 'unverifiable', detail: 'd' } }),
    'span_claim_check_failed',
  )
  assert.equal(
    reasonOf({ reply: { label: 'INTENTIONALLY_OPEN_OR_UNSPECIFIED' } }),
    'label_intentionally_open',
  )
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
    timeline: UNRECORDED_REVIEW,
    onAbstain: () => undefined,
    source: NO_SOURCE_FACTS,
    authority: NO_RUN_AUTHORITY,
    effects: WIRE_ONLY,
    lanes: 4,
    repo: await stageAppRepo(item.app, SCRATCH),
    leads: leads.map(l => ({
      ...storedLeadOf(`w51-${item.app}`, l),
      pathTemplate: item.pathTemplate,
      ...(alternate === null ? {} : { evidence: { alternateKisSnapshotIds: ['alternate'] } }),
    })),
    snapshotOf: (_, w) =>
      w.kind === 'sealed' && w.kisSnapshotId === 'alternate' ? alternate : (argued ?? snapshot),
    observedDenialsOf: () => [],
    record: () => undefined,
    attorney: {
      spanClaims: SCRIPTED_SPAN_CLAIMS,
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

test('runner: a public object costs no attorney call, and a served-only write never settles judged', async () => {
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
  // A bodyless 204 with no readback looks exactly like a silent no-op: source-reviewed, even for a true violation, and
  // without the span-claim check nothing backs that review.
  const served = await passOf(write, () => conviction(write))
  assert.deepEqual(
    [served.calls, served.summary.outcomes],
    [1, { 'source_abstain.span_claim_check_failed': 1 }],
  )
})

test('runner: the thin wire refuses no G4 violation, and the truth conviction still settles judged', async () => {
  const violations = CASES.filter(c => c.expected === 'violation')
  assert.ok(violations.length > 0)
  for (const c of violations)
    assert.ok(['live_effect', 'source_only'].includes(kindOf(g4SnapshotOf(c))), c.id)
  const control = violations.find(c => c.id === 'workspace-tenant-editor-cross-tenant-doc')
  assert.ok(control, 'the G4 cross-tenant TP control exists')
  const { summary, calls } = await passOf(control, () => conviction(control))
  assert.equal(calls, 1)
  assert.equal(summary.judged, 1, JSON.stringify(summary.outcomes))
})

test('runner: one polluted alternate witness keeps the whole lead out of Tier 2: source review only', async () => {
  const control = CASES.find(c => c.id === 'workspace-tenant-editor-cross-tenant-doc')
  assert.ok(control)
  const alternate = {
    ...g4SnapshotOf(control),
    reasonCode: 'intervening_role_mutation',
  } as KernelInputSnapshotV1
  const { summary, calls } = await passOf(control, () => conviction(control), alternate)
  assert.deepEqual(
    [calls, summary.judged, summary.outcomes],
    [1, 0, { 'source_abstain.span_claim_check_failed': 1 }],
  )
})

// ------------------------------------------------------------------------------------------------
// Early exits, CSRF refusals and the rejection text.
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
  assert.equal(kindOf(earlyExit([])), 'source_only')
  const polluted = (s: KernelInputSnapshotV1): void => assert.equal(kindOf(s), POLLUTED)
  polluted(earlyExit([share(`${DOC}/shares`)], { a: 1, g: 2, p: 3 }))
  polluted(earlyExit([share(`${DOC}/shares`)]))
  // In the window it may reach the probe whatever it names; before the window only when it names the object or actor.
  polluted(earlyExit([share('/api/v1/teams/3/shares')], { a: 1, g: 2, p: 3 }))
  for (const [path, seqs] of [
    ['/api/v1/teams/3/shares', { g: 1, a: 2, p: 3 }],
    [`${DOC}/shares`, { a: 1, p: 2, g: 3 }],
  ] as const)
    assert.equal(kindOf(earlyExit([share(path)], seqs)), 'source_only')
  // A refused share granted nothing.
  const denied = { ...share(`${DOC}/shares`), status: 403 }
  assert.equal(kindOf(earlyExit([denied])), 'source_only')
})

test('(6a) G4: early-exit share pollution reaches only a source review through the production pass', async () => {
  const control = CASES.find(c => c.id === 'workspace-tenant-editor-cross-tenant-doc')
  assert.ok(control)
  const { summary, calls } = await passOf(
    control,
    () => conviction(control),
    earlyExit([share(`${DOC}/shares`)], { a: 1, g: 2, p: 3 }),
  )
  assert.deepEqual(
    [calls, summary.judged, summary.outcomes],
    [1, 0, { 'source_abstain.span_claim_check_failed': 1 }],
  )
})

test('(6a) a sealed lead whose target turned 404 -> 2xx across a served write abstains', () => {
  const sealed = earlyExit([])
  type Row = readonly [who: string, method: string, path: string, status: number]
  const judge = (hits: readonly Row[]): string => {
    const rows = hits.map(([personaHandle, method, pathAndQuery, status], i) => ({
      id: `x${i}`,
      origin: ORIGIN,
      method,
      pathAndQuery,
      personaHandle,
      status,
    }))
    const storage = {
      findingsRepo: { listRunBrokerOriginRows: () => rows },
      getExchange: bodylessExchange,
      listKernelInputSnapshots: () => [{ id: 'kis-1', snapshotJson: JSON.stringify(sealed) }],
      createKisExchangeReader: () => ({ read: () => null, dispose: () => undefined }),
    }
    return settledKindOf(
      reviewedWitness(storage, 'run-1', { kisSnapshotId: 'kis-1', admitClass: 'premise_gap' }).wire,
    )
  }
  const WRITE: Row = ['victim', 'POST', '/api/v1/anything', 200]
  const flip = (from: number, path = DOC, who = 'attacker'): readonly Row[] => [
    [who, 'GET', path, from],
    WRITE,
    [who, 'GET', path, 200],
  ]
  assert.equal(judge(flip(404)), POLLUTED)
  assert.equal(judge(flip(403)), POLLUTED)
  // A policy line moves for the whole resource, never for an unrelated route of the same persona.
  assert.equal(judge(flip(403, '/api/v1/docs/8')), POLLUTED)
  assert.equal(judge(flip(403, '/api/v1/other')), 'source_only')
  // Another object created mid-run, another principal, no write between, and an ordinary delete change no authority.
  for (const rows of [
    flip(404, '/api/v1/docs/8'),
    flip(404, DOC, 'victim'),
    flip(404).filter(r => r !== WRITE),
    [...flip(404)].reverse(),
  ])
    assert.equal(judge(rows), 'source_only')
})

test('(6c) FC-9: a peer write refused without the probe request custody is no authorization denial', () => {
  const PATH = '/api/v1/docs/7/archive'
  const token = (n: string) => `[redacted:csrf:s${n}:x-csrf-token#sha256-${n.repeat(64)}]`
  type Request = Pick<Partial<KisFact>, 'requestHeaders' | 'requestBody'>
  const denies = (probe: Request, peer: Request): boolean => {
    const p = fact('p', 'POST', PATH, 'viewer', 200, { ok: true }, probe)
    const d = fact('d', 'POST', PATH, 'admin', 403, ACCESS_DENIED, peer)
    return (
      wirePeerDenialsOf(
        snapshotOf('access_control', [p, d, ...rankedAbove(d, p)], { controls: ['d'] }),
        p,
      ).length > 0
    )
  }
  const own = { cookie: 'sid=1', 'x-csrf-token': token('1') }
  const csrf = (peer: Request, probe: Request = { requestHeaders: own }): void =>
    assert.equal(denies(probe, peer), false)
  csrf({ requestHeaders: { cookie: 'sid=2' } })
  csrf({ requestHeaders: { cookie: 'sid=2', 'x-csrf-token': token('1') } })
  csrf({ requestHeaders: undefined } as unknown as Request)
  csrf({ requestHeaders: { cookie: 'sid=2' } }, { requestHeaders: { authorization: 'Bearer 1' } })
  csrf(
    { requestHeaders: {}, requestBody: { title: 'x' } },
    { requestHeaders: {}, requestBody: { title: 'x', _csrf: token('1') } },
  )
  assert.equal(
    denies(
      { requestHeaders: own },
      { requestHeaders: { Cookie: 'sid=2', 'X-CSRF-Token': token('2') } },
    ),
    true,
    'a peer refused with its own token is an authorization denial',
  )
})

test('a readback-less RBAC write rejection keeps its ordinary verdict, hint and recipe', () => {
  const code = 'missing_state_readback'
  const outcome: ProofScriptOutcome = {
    confirmed: false,
    oracle: 'intra_tenant_rbac',
    round: 1,
    failedStage: code,
    reasonCode: code,
    hint: 'read the object back as its owner',
  }
  const text = renderProveRunPlainText({
    disposition: proveDispositionOf({ oracle: outcome.oracle }, outcome),
    outcome,
    mode: null,
    script: '',
    exchanges: [],
    savedSeq: 1,
    recipe: 'recipe text',
    repeatCount: null,
  })
  const lines = text.split('\n')
  assert.match(lines[0]!, /^REJECTED \[\w+\] missing_state_readback intra_tenant_rbac r1$/)
  assert.ok(lines.includes('hint: read the object back as its owner'), text)
  assert.ok(lines.includes('recipe: recipe text'), text)
  assert.equal(parseProveHeader(`CEILING [tier15_queued] ${code} intra_tenant_rbac r1`), null)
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
  /** The run's own reads that rank `member_a2` above `member_a`; no prove round saw them. */
  const RANKING: readonly Hop[] = [
    ['member_a2', 'GET', '/api/audit', 200, { entries: 3 }],
    ['member_a', 'GET', '/api/audit', 403, { error: 'no' }],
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
  const judge = async (round: readonly Hop[]): Promise<[kernelReason: string, gate: string]> => {
    const hops = [...RANKING, ...round]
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
    const own: readonly Hop[] = [SEED, PROBE, ANON, ...READS, ...RANKING]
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
    const verdict = judgeRecordedTenancy(input)
    assert.ok(
      saveKernelInputSnapshot(storage, captureTenancyCanarySnapshot(input, verdict), {
        runId: run.id,
      }).saved,
    )
    const lead = {
      ...{ admitClass: 'explore_unproved', kisSnapshotId: null, evidence: {} },
      exchangeIds: READS.map(h => at(h).exchangeId),
    } as unknown as StoredVerificationLead
    const personas = new Map(handles.map(h => [h, { privilege: 'member', tenantRef: tenantOf(h) }]))
    return [verdict.reason, settledKindOf(reviewedWitness(storage, run.id, lead, personas).wire)]
  }

  let activated = 0
  for (const [name, hops, kernelText, expected] of [
    ['post-probe grant', [...READS, SEED, SHARE, PROBE, ANON], /share\/grant/, 'live_effect'],
    ['pre-probe grant', [SEED, SHARE, ...READS, PROBE, ANON], /share\/grant/, POLLUTED],
    [
      'grant before the peer denial',
      [READS[0]!, SEED, SHARE, READS[1]!, PROBE, ANON],
      /share\/grant/,
      POLLUTED,
    ],
    [
      'unrelated handle',
      [ISSUE, ...READS, SEED, JOIN, PROBE, ANON],
      /victim-issued handle/,
      'live_effect',
    ],
  ] as const) {
    const [reason, gate] = await judge(hops)
    assert.match(reason, kernelText, name)
    assert.equal(gate, expected, name)
    if (gate === 'live_effect') activated += 1
  }
  assert.equal(activated, 2, 'both false-pollution classes reach the attorney')
})
