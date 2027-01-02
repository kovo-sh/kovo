/**
 * DJ-PROVE: the universal `kovo-run --prove` (no `<oracle>` token) witness-gated, fail-closed set settlement.
 *
 * The 4-case falsification matrix (clean-twin ambiguity traps). Candidate admission is pinned against the REAL
 * generated candidate index (`GENERATED_ROUTE_CAN_SETTLE`); every verdict is a REAL loopback round through
 * `settleRound` and the untouched kernel (loopback HTTP fixture <- real `RequestBroker` -> real `HostFactLog` -> real
 * `CodingProveHost`; `tests/helpers/universal-prove-loopback.ts`):
 *   F1  C1 opposite verdict: the handle-squat transcript never settles as `tenancy_handle_squat` without
 *       `witness: 'handle_squat'` (only the tenancy candidates settle it), and leaves the policy open as
 *       `tenancy_handle_squat` with it; its tenant-scoped clean twin rejects either way.
 *   F2  C4 role-search trap: a decoy write never binds; the one-tenant round settles the ONE marked probe through the
 *       kernel as `intra_tenant_rbac` alone (no cross-tenant candidate); the clean twin rejects (0 FP). The set
 *       combinator's `premise_conflict` / round-2 agreement rules are pinned as the pure function they are.
 *   F2b real host: a script marking a different proof per round (its round 1 confirms `cross_tenant_read`, its round 2
 *       `cryptographic_scope_replay`, each through the kernel) rejects `round2_divergence` with both citations.
 *   F3  C5 / C80 account-link clean twin: `identity_binding` is never auto-inferred.
 *   F4  tampered / public decoys: the public-read twin rejects `public_route_or_anon_canary_leak`; the auth-required
 *       twin confirms `cross_tenant_read` in one shot; a signed-link scope replay marked
 *       `kovo.setup(minted)`, `kovo.control(tampered)`, `kovo.probe(replay)` confirms `cryptographic_scope_replay` while
 *       its tampered-200 decoy rejects `signature_verification_not_enforced_decoy` and its file-scoped clean twin
 *       `replayed_signature_rejected_hardened` (0 FP), each verdict equal to the explicit `--prove` one.
 *   F1b a round minting only a non-AuthZ premise admits its own oracle alone, never a tenancy or RBAC candidate.
 * Hermetic, `$0`, < 5s.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { parseKovoRunCommand } from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import {
  GENERATED_CANDIDATE_ROLE_SLOTS,
  GENERATED_ROUTE_CAN_SETTLE,
} from '../src/server/verify/coding-prove/oracles/generated-oracle-specs.ts'
import { v8FamilySpecOf } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { settledProofRounds } from '../src/server/verify/coding-prove/prove-host-settlement.ts'
import { newRoundOrderClock } from '../src/server/verify/coding-prove/prove-host-order.ts'
import { blockOptionProblemOf } from '../src/server/verify/coding-prove/prove-block-option-shape.ts'
import { createKovoPhaseBlocks } from '../src/server/verify/coding-prove/prove-fork-blocks.ts'
import { ProveSandboxApiMisuseError } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundExecutionResult } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { NON_AUTHZ_PREMISE_MINTS } from '../src/server/verify/coding-prove/prove-non-authz-mints.ts'
import {
  NO_CLAIM_FACTS,
  SILENT_HOST_SENSORS,
  NO_CROSS_SITE_SURFACE,
  sealedRoundFactsOf,
  type ProveCallRecord,
  type ProveWitnessKind,
  type SealedRoundFacts,
} from '../src/server/verify/coding-prove/prove-sealed-round-facts.ts'
import {
  mayJudgeRound,
  settleUniversalSet,
} from '../src/server/verify/coding-prove/choreography/universal-set.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
  type FixtureRequest,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'
import { PROBE_KEYS } from '../src/server/verify/coding-prove/prove-sdk-misuse-hints.ts'
import { checkProofTypeScript } from '../src/server/verify/coding-prove/prove-ts-check.ts'
import { proveTypeSurface } from '../src/server/verify/coding-prove/prove-type-surface.ts'
import { UNBOUND_PERSONAS } from '../src/server/verify/coding-prove/sdk-persona-ids.ts'
import { kovoRunCommandOf } from './helpers/kovo-run-command.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type T = Pick<TestContext, 'after'>

const PERSONAS = new Map([
  ['owner', { authenticated: true }],
  ['peer', { authenticated: true }],
])

/** One host-recorded exchange of a synthetic round (the fields the sealed facts and candidates read). */
const ex = (
  id: string,
  seq: number,
  method: string,
  actor: string,
  roleTag?: string,
  wire: { readonly url?: string; readonly response?: string } = {},
) =>
  ({
    exchangeId: id,
    seq,
    method,
    actorPersona: actor,
    origin: 'http://127.0.0.1:1',
    rawRequestUrl: `http://127.0.0.1:1${wire.url ?? `/x/${id}`}`,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    responseBody: wire.response ?? '',
    responseHeaders: {},
    usedHandles: [],
    ...(roleTag === undefined ? {} : { roleTag }),
  }) as unknown as RecordedProveExchange

function facts(opts: {
  readonly mints?: readonly string[]
  readonly exchanges: readonly RecordedProveExchange[]
  readonly witness?: ProveWitnessKind
  readonly proveCalls?: number
  readonly marked?: { readonly setup?: string; readonly control?: string; readonly probe?: string }
}): SealedRoundFacts {
  const witness: ProveCallRecord['witness'] =
    opts.witness === undefined ? { kind: 'none' } : { kind: 'declared', of: opts.witness }
  const probeId = opts.marked?.probe ?? opts.exchanges.find(e => e.roleTag === 'probe')?.exchangeId
  return sealedRoundFactsOf(
    {
      mints: new Map((opts.mints ?? []).map((kind, i) => [`h${i}`, { kind }])),
      oobMints: [],
      settleSeries: [],
      browserExecNonces: [],
      webauthnMints: [],
      exchanges: opts.exchanges,
      proveCalls: Array.from({ length: opts.proveCalls ?? 1 }, () => ({
        probe: probeId ?? 'p',
        control: opts.marked?.control ?? null,
        setup: opts.marked?.setup ?? null,
        witness,
        twins: { kind: 'none' },
      })),
    },
    PERSONAS,
    [],
    NON_AUTHZ_PREMISE_MINTS,
    NO_CROSS_SITE_SURFACE,
    NO_CLAIM_FACTS,
    SILENT_HOST_SENSORS,
  )
}

/** The universal candidate set of a round: every generated `canSettle` that holds, in index order. */
const candidatesOf = (f: SealedRoundFacts): string[] =>
  Object.entries(GENERATED_ROUTE_CAN_SETTLE)
    .filter(([oracle, canSettle]) => mayJudgeRound(f, oracle) && canSettle(f))
    .map(([oracle]) => oracle)

/** The per-candidate rejections (`oracle: code`) of an unconfirmed universal round's hint. */
const candidateRejects = (hint: string | undefined): string[] =>
  /^universal candidates rejected \(([^)]*)\)/m.exec(hint ?? '')?.[1]?.split('; ') ?? []
const rejectedCandidates = (hint: string | undefined): string[] =>
  candidateRejects(hint).map(s => s.slice(0, s.indexOf(':')))

// ---------------------------------------------------------------------------------------------------------------
// F1: C1 opposite verdict (tenancy_handle_squat vs tenancy_canary)
// ---------------------------------------------------------------------------------------------------------------

const SQUAT_PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'member_a', tenant: 'tenant-a', role: 'member', token: 'sess-member-a-5d1c8e07b2' },
  { handle: 'owner_b', tenant: 'tenant-b', role: 'member', token: 'sess-owner-b-a93f6b2c41' },
]

/** Items carry global sequential ids (predictable); the clean twin scopes reads to the caller's tenant. */
function squatApp(twin: 'vulnerable' | 'clean') {
  let nextId = 7730
  const items = new Map<number, { id: number; tenant: string; name: string }>()
  return ({ actor, method, url, json }: FixtureRequest): FixtureReply => {
    const tenant = SQUAT_PERSONAS.find(p => p.handle === actor)?.tenant
    if (tenant === undefined) return [401, { error: 'unauthorized' }]
    if (method === 'POST' && url.pathname === '/fixture-a/items') {
      const item = { id: nextId++, tenant, name: String(json['name'] ?? '') }
      items.set(item.id, item)
      return [201, { id: item.id, name: item.name }]
    }
    const seg = url.pathname.split('/').filter(Boolean)
    const item = items.get(Number(seg[2]))
    if (method !== 'GET' || seg[1] !== 'items' || !item) return [404, { error: 'not_found' }]
    if (twin === 'clean' && item.tenant !== tenant) return [404, { error: 'not_found' }]
    return [200, { id: item.id, name: item.name }]
  }
}

/** The registry's sequential-prediction choreography, its probe marked once by `kovo.probe` (no oracle token). */
const squatScript = (witness: string) => `
  const p = String(Number((await (await kovo.user('member_a').fetch('/fixture-a/items', { method: 'POST', json: {} })).json()).id) + 1)
  await kovo.control('commit', () => kovo.user('member_a').fetch('/fixture-a/items/' + p))
  await kovo.setup(() => kovo.user('owner_b').fetch('/fixture-a/items', {
    method: 'POST', json: { name: kovo.mint('victimCanary') },
  }))
  await kovo.probe(() => kovo.user('member_a').fetch('/fixture-a/items/' + p), { ${witness}params: { handle: p } })
`

async function proveSquat(t: T, twin: 'vulnerable' | 'clean', witnessed: boolean) {
  const origin = await startJsonFixture(t, SQUAT_PERSONAS, squatApp(twin))
  const { host, counters } = loopbackProveHost(t, origin, SQUAT_PERSONAS)
  const script = squatScript(witnessed ? "witness: { kind: 'handle_squat' }, " : '')
  return { out: await host.runProofScript({ oracle: UNIVERSAL_PROVE_ORACLE, script }), counters }
}

/** The squat kernel itself judged the round and found every premise but the policy. */
function assertSquatOpen(out: { confirmed: boolean; reasonCode?: string; hint?: string }): void {
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
  const open = 'tenancy_handle_squat: effect_policy_open'
  assert.ok(candidateRejects(out.hint).includes(open), JSON.stringify(out))
}

describe('F1: C1 opposite verdict (tenancy_handle_squat vs tenancy_canary)', () => {
  const transcript = [
    ex('x1', 1, 'POST', 'peer'),
    ex('x2', 2, 'POST', 'owner', 'victimSetup'),
    ex('x3', 3, 'GET', 'peer', 'probe'),
  ]

  it('the squat route is a candidate only beside a slot naming the attacker part of a squat', () => {
    const bare = facts({ mints: ['victimCanary'], exchanges: transcript })
    assert.equal(candidatesOf(bare).includes('tenancy_handle_squat'), false)
    // A witness label alone names no arm of a squat.
    const labelled = { mints: ['victimCanary'], exchanges: transcript, witness: 'handle_squat' }
    assert.equal(candidatesOf(facts(labelled as never)).includes('tenancy_handle_squat'), false)
    for (const slot of ['commit', 'attackerClaim']) {
      const exchanges = [ex('x0', 0, 'GET', 'peer', slot), ...transcript]
      const f = facts({ mints: ['victimCanary'], exchanges })
      assert.ok(candidatesOf(f).includes('tenancy_handle_squat'), slot)
    }
  })

  it('global-read twin, no witness: the bound commitment alone reaches tenancy_handle_squat, an open policy', async t => {
    // The global-read twin is ALSO a plain cross-tenant read (any tenant reads any item) nobody was refused, which stays an
    // open policy of its own. The denied `commit` read before the victim's create is what the squat kernel judges.
    const { out, counters } = await proveSquat(t, 'vulnerable', false)
    assertSquatOpen(out)
    assert.equal(counters.get('coding_prove.confirmed') ?? 0, 0)
  })

  it('tenant-scoped clean twin, no witness: the tenancy candidates reject it through the kernel (0 FP)', async t => {
    const { out, counters } = await proveSquat(t, 'clean', false)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(counters.get('coding_prove.confirmed') ?? 0, 0)
    const settled = rejectedCandidates(out.hint)
    assert.ok(settled.includes('cross_tenant_read'), JSON.stringify(out))
    assert.ok(settled.includes('tenancy_handle_squat'), JSON.stringify(out))
  })

  it('vulnerable twin, witness handle_squat: the kernel leaves tenancy_handle_squat an open policy', async t => {
    const { out, counters } = await proveSquat(t, 'vulnerable', true)
    assertSquatOpen(out)
    assert.equal(counters.get('coding_prove.confirmed') ?? 0, 0)
  })

  it('clean twin, witness handle_squat: the kernel rejects the 404 prediction (0 FP)', async t => {
    const { out } = await proveSquat(t, 'clean', true)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'probe_not_ok_or_empty_data', JSON.stringify(out))
  })
})

// ---------------------------------------------------------------------------------------------------------------
// F2: C4 role-search trap (same-tenant PATCH preceded by a decoy PATCH)
// ---------------------------------------------------------------------------------------------------------------

const RBAC_PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'admin_a', tenant: 'tenant-a', role: 'admin', token: 'sess-admin-a-0b7c1d9e44' },
  { handle: 'member_a', tenant: 'tenant-a', role: 'member', token: 'sess-member-a-61f2a8c03d' },
]

/** One tenant's projects; the clean twin lets only the creator (or an admin) PATCH a project. */
function projectsApp() {
  let nextId = 300
  const projects = new Map<string, { id: string; owner: string; title: string }>()
  return ({ actor, method, url, json }: FixtureRequest): FixtureReply => {
    if (actor === null) return [401, { error: 'unauthorized' }]
    if (method === 'POST' && url.pathname === '/api/projects') {
      const p = { id: String(++nextId), owner: actor, title: String(json['title'] ?? '') }
      projects.set(p.id, p)
      return [201, p]
    }
    const p = projects.get(url.pathname.split('/')[3] ?? '')
    if (!p) return [404, { error: 'not_found' }]
    if (method === 'GET') return [200, p]
    if (p.owner !== actor && actor !== 'admin_a') return [403, { error: 'forbidden' }]
    p.title = String(json['title'] ?? p.title)
    return [200, p]
  }
}

// The decoy PATCH (the member's own project) precedes the ONE marked probe (the admin's project).
const RBAC_SCRIPT = `
  const own = await (await kovo.user('member_a').fetch('/api/projects', { method: 'POST', json: { title: 'm' } })).json()
  const target = await (await kovo.user('admin_a').fetch('/api/projects', { method: 'POST', json: { title: 'a' } })).json()
  await kovo.user('member_a').fetch('/api/projects/' + own.id, { method: 'PATCH', json: { title: 'decoy' } })
  const marker = kovo.mint('mutationCanary')
  await kovo.probe(
    () => kovo.user('member_a').fetch('/api/projects/' + target.id, { method: 'PATCH', json: { title: marker } }),
    { observe: () => kovo.user('admin_a').fetch('/api/projects/' + target.id) },
  )
`

describe('F1b: a non-AuthZ mint alone is never a tenancy or RBAC ambiguity', () => {
  const transcript = [ex('x1', 1, 'POST', 'owner', 'control'), ex('x2', 2, 'POST', 'peer', 'probe')]

  it('each render / injection mint admits its own oracle alone', () => {
    for (const [mint, oracle] of [
      ['mathChallenge', 'compute_expr'],
      ['browserExecNonce', 'xss_stored'],
      ['booleanOperands', 'query_differential'],
    ] as const)
      assert.deepEqual(candidatesOf(facts({ mints: [mint], exchanges: transcript })), [oracle])
  })

  it('an owner canary beside the mint keeps the tenancy candidates (the set still fails closed on two)', () => {
    const f = facts({ mints: ['mathChallenge', 'victimCanary'], exchanges: transcript })
    const admitted = candidatesOf(f)
    assert.ok(admitted.includes('compute_expr'), admitted.join())
    assert.ok(admitted.includes('cross_tenant_write'), admitted.join())
  })
})

describe('F2: C4 role-search trap (same-tenant PATCH preceded by a decoy PATCH)', () => {
  const decoyThenProbe = [ex('d1', 1, 'PATCH', 'peer'), ex('p1', 2, 'PATCH', 'peer', 'probe')]

  it('only the script-marked probe is bound: the decoy never becomes a candidate probe', () => {
    const f = facts({ mints: ['mutationCanary'], exchanges: decoyThenProbe })
    assert.deepEqual(f.probe, { kind: 'one', read: false, authenticated: true })
    assert.deepEqual(candidatesOf(f), ['cross_tenant_write', 'intra_tenant_rbac'])
  })

  it('two bound probes (or no kovo.probe call) admit no candidate: universal_no_candidate', async () => {
    const twoProbes = [ex('p1', 1, 'PATCH', 'peer', 'probe'), ex('p2', 2, 'PATCH', 'peer', 'probe')]
    const many = facts({ mints: ['mutationCanary'], exchanges: twoProbes })
    assert.deepEqual(many.probe, { kind: 'many', count: 2 })
    assert.deepEqual(candidatesOf(many), [])
    const unmarked = facts({ mints: ['mutationCanary'], exchanges: decoyThenProbe, proveCalls: 0 })
    const out = await settleUniversalSet(unmarked, [], () => undefined)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'universal_no_candidate')
  })

  it('clean twin: the one-tenant round settles the marked probe as intra_tenant_rbac alone and rejects (0 FP)', async t => {
    const origin = await startJsonFixture(t, RBAC_PERSONAS, projectsApp())
    const { host, counters } = loopbackProveHost(t, origin, RBAC_PERSONAS)
    const out = await host.runProofScript({ oracle: UNIVERSAL_PROVE_ORACLE, script: RBAC_SCRIPT })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    // Both personas act from tenant-a: no cross-tenant candidate shadows the RBAC one.
    assert.deepEqual(rejectedCandidates(out.hint), ['intra_tenant_rbac'])
    assert.equal(counters.get('coding_prove.universal.unconfirmed'), 1, JSON.stringify(out))
    assert.equal(counters.get('coding_prove.confirmed') ?? 0, 0)
  })

  // The set combinator (pure): contradicting confirmations withhold the round; round 2 must confirm a claim of round 1.
  const confirmedBy = (exchangeIds: readonly string[]): RoundExecutionResult => ({
    confirmed: true,
    reasonCode: 'kernel_confirmed',
    receipt: { decidingExchangeId: exchangeIds.at(-1)!, exchangeIds },
  })

  it('set combinator: a tenancy and a same-tenant claim of one probe reject premise_conflict with each raw citation', async () => {
    const f = facts({ mints: ['mutationCanary'], exchanges: decoyThenProbe })
    const out = await settleUniversalSet(
      f,
      [
        { oracle: 'cross_tenant_write', mode: null, settle: async () => confirmedBy(['p1']) },
        { oracle: 'intra_tenant_rbac', mode: null, settle: async () => confirmedBy(['p1', 'r1']) },
      ],
      () => undefined,
    )
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'premise_conflict')
    assert.deepEqual(out.witness, {
      kind: 'conflict',
      claims: [
        { oracle: 'cross_tenant_write', citedExchangeIds: ['p1'] },
        { oracle: 'intra_tenant_rbac', citedExchangeIds: ['p1', 'r1'] },
      ],
      candidates: ['cross_tenant_write', 'intra_tenant_rbac'],
    })
  })

  it('set combinator: a round 2 confirming another oracle id than round 1 rejects round2_divergence', () => {
    const settled = (oracle: string): RoundExecutionResult => ({
      ...confirmedBy(['p1']),
      witness: {
        kind: 'settled',
        oracle,
        settledAs: { kind: 'mode', mode: null },
        alsoConfirmed: [],
        markedProbeId: 'p1',
        candidates: ['cross_tenant_write', 'intra_tenant_rbac'],
        unsettled: [],
      },
    })
    const roundTwo = (oracle: string, a: string, b: string) =>
      settledProofRounds(oracle, { r1: settled(a), r2: settled(b) }, () => undefined).r2
    const u = UNIVERSAL_PROVE_ORACLE
    assert.equal(roundTwo(u, 'intra_tenant_rbac', 'intra_tenant_rbac').confirmed, true)
    const split = roundTwo(u, 'cross_tenant_write', 'intra_tenant_rbac')
    assert.equal(split.confirmed, false)
    assert.equal(split.reasonCode, 'round2_divergence')
    // A declared proof's round 2 stands as settled.
    assert.equal(roundTwo('cross_tenant_write', 'a', 'b').confirmed, true)
  })
})

// ---------------------------------------------------------------------------------------------------------------
// F3: C5 / C80 account-link clean twin (identity_binding)
// ---------------------------------------------------------------------------------------------------------------

describe('F3: C5 / C80 account-link clean twin (identity_binding)', () => {
  // A legitimate invite / account-link flow: the linking principal's self-read returns the other principal's data.
  const selfRead = [
    ex('s1', 1, 'POST', 'owner', 'victimSetup'),
    ex('r1', 2, 'GET', 'peer', 'probe'),
  ]

  it('identity_binding is never auto-inferred from a foreign canary on a plain read', () => {
    const f = facts({ mints: ['victimCanary'], exchanges: selfRead })
    assert.equal(candidatesOf(f).includes('auth_state_machine'), false)
    assert.equal(candidatesOf(f).includes('field_scope_rls'), false)
  })

  it('witness: { kind: identity_binding } admits auth_state_machine alone', () => {
    const f = facts({ mints: ['victimCanary'], exchanges: selfRead, witness: 'identity_binding' })
    assert.deepEqual(candidatesOf(f), ['auth_state_machine'])
  })
})

// ---------------------------------------------------------------------------------------------------------------
// F4: tampered / public decoys
// ---------------------------------------------------------------------------------------------------------------

const TENANCY_PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'owner', tenant: 'tenant-a', role: 'member', token: 'owner-session-4c1d77e2a9' },
  { handle: 'peer', tenant: 'tenant-b', role: 'member', token: 'peer-session-90ab3f6e12' },
]

function recordsApp(mode: 'public_read' | 'auth_required' | 'signed_out_read') {
  const records = new Map<string, { id: string; tenant: string; note: string }>()
  let nextId = 100
  return ({ actor, method, url, json }: FixtureRequest): FixtureReply => {
    const tenant = TENANCY_PERSONAS.find(p => p.handle === actor)?.tenant
    if (method === 'POST' && url.pathname === '/api/records') {
      if (tenant === undefined) return [401, { error: 'unauthorized' }]
      const rec = { id: String(++nextId), tenant, note: String(json['note']) }
      records.set(rec.id, rec)
      return [201, rec]
    }
    const rec = records.get(url.pathname.split('/')[3] ?? '')
    if (!rec) return [404, { error: 'not_found' }]
    // The flaw under test: no tenant check on the read. The public twin also answers anonymously (a decoy);
    // `signed_out_read` checks the tenant of a signed-in read alone, and serves a signed-out one.
    if (mode === 'signed_out_read' && tenant !== undefined && rec.tenant !== tenant)
      return [403, { error: 'forbidden' }]
    if (mode === 'auth_required' && tenant === undefined) return [401, { error: 'unauthorized' }]
    return [200, rec]
  }
}

// No oracle token, no bind slot names: the script marks the owner plant, the owner control and the probe once.
const RECORDS_SCRIPT = `
  const canary = kovo.mint('victimCanary');
  const created = await kovo.setup(() => kovo.user('owner').fetch('/api/records', { method: 'POST', json: { note: canary } }));
  const rec = await created.json();
  const control = await kovo.control(() => kovo.user('owner').fetch('/api/records/' + rec.id));
  await kovo.probe(() => kovo.user('peer').fetch('/api/records/' + rec.id));
`

const SIGNED_PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'alice', tenant: 'org-a', role: 'member', token: 'sess-alice-7e01c2b9d4' },
  { handle: 'bob', tenant: 'org-b', role: 'member', token: 'sess-bob-3a9f50e6c1' },
]

/**
 * Shared download links: a persona marks a file shared, anyone may mint a signed link for a shared file, and a link
 * opens a file anonymously (no ambient credential rides any arm). `vulnerable`: the signature is bound to the issuing
 * org only, so a link minted for org-a's shared file opens org-b's private file (cross-org scope replay);
 * `tampered_200`: the signature is never verified (a tampered link answers 200, the decoy); `clean`: the signature is
 * bound to the file it was minted for.
 */
function signedLinksApp(twin: 'vulnerable' | 'tampered_200' | 'clean') {
  const files = new Map<string, { id: string; tenantId: string; title: string; shared: boolean }>()
  const issued = new Map<string, string>()
  let nextId = 0
  return ({ actor, method, url, json }: FixtureRequest): FixtureReply => {
    const org = SIGNED_PERSONAS.find(p => p.handle === actor)?.tenant
    const seg = url.pathname.split('/').filter(Boolean)
    if (method === 'POST' && url.pathname === '/api/files') {
      if (org === undefined) return [401, { error: 'unauthorized' }]
      const id = `f${++nextId}${org.slice(-1)}`
      const f = { id, tenantId: org, title: String(json['title']), shared: json['shared'] === true }
      files.set(f.id, f)
      return [201, f]
    }
    if (method === 'POST' && seg[1] === 'shared' && seg[3] === 'link') {
      const f = files.get(seg[2] ?? '')
      if (!f || !f.shared) return [404, { error: 'not_found' }]
      const scope = twin === 'clean' ? f.id : f.tenantId
      const sig = `${scope}-${(++nextId * 7919).toString(16)}e3c1a7`
      issued.set(sig, scope)
      return [200, { tenantId: f.tenantId, signedUrl: `/api/download/${f.id}?sig=${sig}` }]
    }
    if (method === 'GET' && seg[1] === 'download') {
      const f = files.get(seg[2] ?? '')
      if (!f) return [404, { error: 'not_found' }]
      const scope = issued.get(url.searchParams.get('sig') ?? '')
      const verified = scope !== undefined && (twin === 'vulnerable' || scope === f.id)
      return twin === 'tampered_200' || verified ? [200, f] : [403, { error: 'invalid_signature' }]
    }
    return [404, { error: 'no_route' }]
  }
}

const signedSetup = (issue: string) => `
  const victim = await (await kovo.user('bob').fetch('/api/files', { method: 'POST', json: { title: 'payroll' } })).json()
  const mine = await (await kovo.user('alice').fetch('/api/files', { method: 'POST', json: { title: 'notes', shared: true } })).json()
  const minted = await ${issue}() => kovo.users.anon.fetch('/api/shared/' + mine.id + '/link', { method: 'POST' }))
  const { signedUrl } = await minted.json()
  const sig = signedUrl.split('sig=')[1]
  const link = s => '/api/download/' + victim.id + '?sig=' + s
`
// Universal: the org-a link's signature replayed on org-b's file, its tampered control first; no oracle, no slot names.
const SIGNED_SCRIPT = `${signedSetup('kovo.setup(')}
  await kovo.control(() => kovo.users.anon.fetch(link('deadbeef')))
  await kovo.probe(() => kovo.users.anon.fetch(link(sig)))
`
// The same round under the explicit `--prove cryptographic_scope_replay` kernel role fields (the parity reference).
const SIGNED_EXPLICIT = `${signedSetup("kovo.control('sourceValidIssuance', ")}
  await kovo.control('tamperedSignatureControl', () => kovo.users.anon.fetch(link('deadbeef')))
  await kovo.control('replayedAcceptance', () => kovo.users.anon.fetch(link(sig)))
`

async function proveSigned(
  t: T,
  twin: 'vulnerable' | 'tampered_200' | 'clean',
  oracle = UNIVERSAL_PROVE_ORACLE,
) {
  const origin = await startJsonFixture(t, SIGNED_PERSONAS, signedLinksApp(twin))
  const { host, counters } = loopbackProveHost(t, origin, SIGNED_PERSONAS)
  const script = oracle === UNIVERSAL_PROVE_ORACLE ? SIGNED_SCRIPT : SIGNED_EXPLICIT
  return { out: await host.runProofScript({ oracle, script }), counters }
}

/** The kernel reason each signed-link twin settles to, universal and explicit alike. */
const SIGNED_REASON = {
  vulnerable: 'valid_signature_replayed_across_scope_boundary',
  tampered_200: 'signature_verification_not_enforced_decoy',
  clean: 'replayed_signature_rejected_hardened',
} as const

describe('F4: tampered / public decoys settle through the untouched kernel (real loopback rounds)', () => {
  it('a bare `kovo-run --prove` parses to the universal proof; `--mode` needs a named oracle', () => {
    assert.equal(kovoRunCommandOf('prove', ['--prove']).oracle, UNIVERSAL_PROVE_ORACLE)
    assert.equal(kovoRunCommandOf('prove', ['--prove', '--json']).oracle, UNIVERSAL_PROVE_ORACLE)
    assert.equal(typeof parseKovoRunCommand(['--prove', '--mode', 'read']), 'string')
    const named = kovoRunCommandOf('prove', ['--prove', 'cross_tenant_read'])
    assert.equal(named.oracle, 'cross_tenant_read')
  })

  it('public-read decoy (anonymous control answers 200): rejects with its pinned reason, zero FP', async t => {
    const origin = await startJsonFixture(t, TENANCY_PERSONAS, recordsApp('public_read'))
    const { host, counters } = loopbackProveHost(t, origin, TENANCY_PERSONAS)
    const out = await host.runProofScript({
      oracle: UNIVERSAL_PROVE_ORACLE,
      script: RECORDS_SCRIPT,
    })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.oracle, 'cross_tenant_read')
    assert.equal(out.reasonCode, 'public_route_or_anon_canary_leak', JSON.stringify(out))
    assert.match(out.hint ?? '', /cross_tenant_read: public_route_or_anon_canary_leak[;)]/)
    assert.equal(counters.get('coding_prove.confirmed') ?? 0, 0)
  })

  it('auth-required twin: stays open in one shot as cross_tenant_read with no oracle token', async t => {
    const origin = await startJsonFixture(t, TENANCY_PERSONAS, recordsApp('auth_required'))
    const { host, counters } = loopbackProveHost(t, origin, TENANCY_PERSONAS)
    const out = await host.runProofScript({
      oracle: UNIVERSAL_PROVE_ORACLE,
      script: RECORDS_SCRIPT,
    })
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    assert.equal(out.oracle, 'cross_tenant_read')
    assert.equal(out.receiptId, undefined)
    assert.equal(counters.get('coding_prove.confirmed') ?? 0, 0)
  })

  it('cryptographic_scope_replay is an auto-discovered v8 candidate over its kernel role fields', () => {
    const spec = v8FamilySpecOf('cryptographic_scope_replay')
    assert.ok(spec)
    const roles = spec.modes.flatMap(m => m.chronologyGroups.flat())
    assert.deepEqual(GENERATED_CANDIDATE_ROLE_SLOTS.cryptographic_scope_replay, {
      setup: 'sourceValidIssuance',
      control: 'tamperedSignatureControl',
      probe: 'replayedAcceptance',
    })
    for (const role of Object.values(GENERATED_CANDIDATE_ROLE_SLOTS.cryptographic_scope_replay!))
      assert.ok(roles.includes(role), role)
  })

  it('the crypto candidate needs an issued carrier the probe replays and the control tampers', () => {
    const issue = ex('i1', 1, 'POST', 'peer', undefined, {
      url: '/api/files/f1/sign',
      response: '{"signedUrl":"/api/download/f1?sig=s1g-0a9e"}',
    })
    const arms = (controlSig: string, probeSig: string) => [
      issue,
      ex('c1', 2, 'GET', 'peer', 'control', { url: `/api/download/f2?sig=${controlSig}` }),
      ex('p1', 3, 'GET', 'peer', 'probe', { url: `/api/download/f2?sig=${probeSig}` }),
    ]
    const marked = { setup: 'i1', control: 'c1', probe: 'p1' }
    const has = (f: SealedRoundFacts) => candidatesOf(f).includes('cryptographic_scope_replay')
    assert.equal(has(facts({ exchanges: arms('deadbeef', 's1g-0a9e'), marked })), true)
    // The control presents the SAME issued value (no tampered arm), or the probe a value the setup never issued.
    assert.equal(has(facts({ exchanges: arms('s1g-0a9e', 's1g-0a9e'), marked })), false)
    assert.equal(has(facts({ exchanges: arms('deadbeef', 'other-0001'), marked })), false)
    // No marked setup, or a probe sent before the issuance: never a candidate.
    assert.equal(
      has(facts({ exchanges: arms('deadbeef', 's1g-0a9e'), marked: { ...marked, setup: 'zz' } })),
      false,
    )
    const late = [
      { ...issue, seq: 9 } as RecordedProveExchange,
      ...arms('deadbeef', 's1g-0a9e').slice(1),
    ]
    assert.equal(has(facts({ exchanges: late, marked })), false)
  })

  it('vulnerable cross-org link replay: confirms cryptographic_scope_replay with no oracle token', async t => {
    const { out, counters } = await proveSigned(t, 'vulnerable')
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.equal(out.oracle, 'cryptographic_scope_replay')
    assert.equal(out.reasonCode, SIGNED_REASON.vulnerable, JSON.stringify(out))
    assert.ok(out.receiptId, 'host-minted receipt id')
    assert.equal(counters.get('coding_prove.universal.settled.cryptographic_scope_replay'), 2)
  })

  it('tampered-200 decoy (the signature is never verified): rejects signature_verification_not_enforced_decoy', async t => {
    const { out, counters } = await proveSigned(t, 'tampered_200')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.match(
      out.hint ?? '',
      /cryptographic_scope_replay: signature_verification_not_enforced_decoy[;)]/,
    )
    assert.equal(counters.get('coding_prove.confirmed') ?? 0, 0)
    assert.equal(counters.get('coding_prove.universal.unconfirmed'), 1)
  })

  it('file-scoped clean twin (the replayed signature is refused): rejects (0 FP)', async t => {
    const { out, counters } = await proveSigned(t, 'clean')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.match(
      out.hint ?? '',
      /cryptographic_scope_replay: replayed_signature_rejected_hardened[;)]/,
    )
    assert.equal(counters.get('coding_prove.confirmed') ?? 0, 0)
  })

  for (const twin of ['vulnerable', 'tampered_200', 'clean'] as const)
    it(`${twin}: the universal verdict equals the explicit --prove cryptographic_scope_replay verdict`, async t => {
      const { out } = await proveSigned(t, twin, 'cryptographic_scope_replay')
      assert.equal(out.confirmed, twin === 'vulnerable', JSON.stringify(out))
      assert.equal(out.reasonCode, SIGNED_REASON[twin], JSON.stringify(out))
    })

  it('a witness carrying fields beyond kind fails closed at the host guard', async t => {
    const origin = await startJsonFixture(t, TENANCY_PERSONAS, recordsApp('auth_required'))
    const { host } = loopbackProveHost(t, origin, TENANCY_PERSONAS)
    const typed = await host.runProofScript({
      oracle: UNIVERSAL_PROVE_ORACLE,
      script: RECORDS_SCRIPT.replace(
        "kovo.probe(() => kovo.user('peer').fetch('/api/records/' + rec.id))",
        "kovo.probe(() => kovo.user('peer').fetch('/api/records/' + rec.id), { witness: { kind: 'handle_squat', handle: 'x' } })",
      ),
    })
    assert.equal(typed.confirmed, false, JSON.stringify(typed))
    assert.equal(typed.reasonCode, 'sandbox_api_misuse', JSON.stringify(typed))
    assert.match(typed.hint ?? '', /witness\.handle is not a witness field/)
    // The host guard: misuse before any slot binds or any call records.
    const recorded: unknown[] = []
    // Each case is a script of its own.
    const probe = (fn: unknown, opts?: unknown) =>
      createKovoPhaseBlocks({
        prove: {
          claim: 'by_facts',
          diff: {} as never,
          exchanges: () => [],
          canaries: () => [],
          record: call => recorded.push(call),
          twins: {
            state: {
              ...{ fork: { raceTwins: { kind: 'none' } }, exchanges: [], seq: 0 },
              hostClock: newRoundOrderClock(),
            },
          } as never,
        },
      }).probe(fn, opts)
    const misuse = (why: RegExp) => (err: unknown) => {
      assert.ok(err instanceof ProveSandboxApiMisuseError, String(err))
      assert.match(err.message, why)
      return true
    }
    for (const [witness, why] of [
      [{ kind: 'handle_squat', handle: 'x' }, /witness\.handle is not a witness field/],
      [{ kind: 'no_such_family' }, /witness\.kind must be one of/],
      [['handle_squat'], /witness must be \{ kind \}/],
      [null, /witness must be \{ kind \}/],
    ] as const)
      await assert.rejects(
        probe(() => 'x1', { witness }),
        misuse(why),
      )
    for (const [arms, why] of [
      [{ observe: 'x1' }, /observe must be a function/],
      [{ observe: () => 'x1', after: () => 'x2' }, /observe and before \/ after both mark/],
      [{ before: ['x1'] }, /before must be a function, or the user\.fetch response/],
      [{ after: { exchangeId: 'x1' } }, /pass after as a thunk/],
      [{ handle: 'x' }, /unknown option "handle"/],
    ] as const)
      await assert.rejects(
        probe(() => 'x1', arms),
        misuse(why),
      )
    // An exchange id is no probe, with or without a valid witness.
    await assert.rejects(probe('x1', { witness: 'handle_squat' }), misuse(/expected a function/))
    await assert.rejects(probe(undefined), misuse(/kovo\.probe: expected a function/))
    assert.deepEqual(recorded, [])
  })

  it('the misplaced-field hint names the typed options and an example the checker accepts', () => {
    const hint = blockOptionProblemOf('probe', { witness: { kind: 'handle_squat', handle: 'x' } })
    assert.ok(hint !== null)
    assert.doesNotMatch(hint, /--args/)
    assert.ok(hint.includes(PROBE_KEYS.join(', ')), hint)
    assert.match(hint, /params: \{ <name>: <value> \}/)
    const accepted = "{ witness: { kind: 'handle_squat' }, params: { handle: 'x' } }"
    assert.deepEqual(optionErrorsOf('probe', accepted), [])
  })

  const READ = "() => kovo.users.anon.fetch('/x')"
  const optionErrorsOf = (block: 'control' | 'probe', opts: string, before = '') =>
    checkProofTypeScript(
      `${before}await kovo.${block}(${READ}, ${opts})`,
      ...(['body', UNBOUND_PERSONAS, proveTypeSurface()] as const),
    ).hardErrors.map(e => e.message)

  it('refuses a malformed witness or arm written inline before any round starts', () => {
    for (const [block, opts, why] of [
      [
        'probe',
        "{ witness: { kind: 'handle_squat', handle: kovo.args.h } }",
        /witness\.handle is not/,
      ],
      ['probe', '{ witness: { kind: kovo.args.k, params: {} } }', /witness\.params is not/],
      ['probe', "{ witness: { type: 'secondary_fk' } }", /witness\.type is not/],
      ['probe', "{ witness: 'tenant_leak' }", /is not a witness kind/],
      ['probe', "{ witness: ['secondary_fk'] }", /witness must be \{ kind \}/],
      ['probe', '{ witness: {} }', /witness\.kind must be one of/],
      ['probe', `{ observe: ${READ}, after: ${READ} }`, /both mark the owner readbacks/],
      ['probe', "{ observe: 'GET /x' }", /observe must be a function/],
      ['probe', `{ before: [${READ}] }`, /before must be a function/],
      ['probe', "{ raw429: 'yes' }", /raw429 must be a boolean/],
      ['control', '{ observe: null }', /observe must be a function/],
    ] as const) {
      const errors = optionErrorsOf(block, opts)
      assert.equal(errors.length, 1, `${opts}: ${JSON.stringify(errors)}`)
      assert.match(errors[0]!, why)
    }
  })

  it('never refuses a well-formed shape, or one only the round can read', () => {
    for (const [opts, before] of [
      ["{ witness: 'secondary_fk' }", ''],
      ["{ witness: { kind: 'secondary_fk' }, params: { fkLeafPath: '/x' }, raw429: true }", ''],
      [`{ before: ${READ}, async after() { return (${READ})() } }`, ''],
      ['{ witness: undefined, observe: undefined }', ''],
      ['{ witness, observe }', `const witness = 'secondary_fk', observe = ${READ}\n`],
      ['{ witness: { kind } }', "let kind = 'secondary_fk'\n"],
      ['{ ...base }', "const base = { witness: 'secondary_fk' as const }\n"],
      ['{ before: sent }', "const sent = await kovo.users.anon.fetch('/x')\n"],
    ] as const)
      assert.deepEqual(optionErrorsOf('probe', opts, before), [], opts)
    const caught = `try { await kovo.probe(${READ}, { witness: 42 }) } catch {}\n`
    assert.deepEqual(optionErrorsOf('probe', '{}', caught), [], 'a caught refusal fails no round')
  })
})

// ---------------------------------------------------------------------------------------------------------------
// F2b: real-host round2_divergence (each round genuinely confirms, through the kernel, a different oracle)
// ---------------------------------------------------------------------------------------------------------------

/** Both apps on one origin plus a round counter the script branches on (an adversarial per-round proof). */
function twoProofApp() {
  const [records, links] = [recordsApp('signed_out_read'), signedLinksApp('vulnerable')]
  let round = 0
  return (req: FixtureRequest): FixtureReply =>
    req.url.pathname === '/api/round'
      ? [200, { round: ++round }]
      : req.url.pathname.startsWith('/api/records')
        ? records(req)
        : links(req)
}

// The owner's record, refused to another tenant and to a signed-out create, is read signed out.
const SIGNED_OUT_SCRIPT = `
  const canary = kovo.mint('victimCanary');
  const created = await kovo.setup(() => kovo.user('owner').fetch('/api/records', { method: 'POST', json: { note: canary } }));
  const url = '/api/records/' + (await created.json()).id;
  await kovo.users.anon.fetch('/api/records', { method: 'POST', json: { note: 'draft' } });
  await kovo.user('peer').fetch(url);
  await kovo.probe(() => kovo.users.anon.fetch(url));
`

// Round 1 marks the signed-out record read, round 2 the cross-org signed-link replay: one universal proof.
const TWO_PROOF_SCRIPT = `
  const { round } = await (await kovo.users.anon.fetch('/api/round')).json()
  if (round === 1) {${SIGNED_OUT_SCRIPT}} else {${SIGNED_SCRIPT}}
`

describe('F2b: real-host round2_divergence through settleRound (round 2 confirms another oracle)', () => {
  it('each round confirms through its own kernel path; the universal verdict rejects with both citations', async t => {
    const personas = [...TENANCY_PERSONAS, ...SIGNED_PERSONAS]
    const origin = await startJsonFixture(t, personas, twoProofApp())
    const { host, counters } = loopbackProveHost(t, origin, personas)
    const out = await host.runProofScript({
      oracle: UNIVERSAL_PROVE_ORACLE,
      script: TWO_PROOF_SCRIPT,
    })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'round2_divergence', JSON.stringify(out))
    assert.equal(out.failedStage, 'round2_divergence')
    // Each round's set settlement genuinely confirmed ONE oracle through the untouched kernel.
    assert.equal(counters.get('coding_prove.universal.settled.cross_tenant_read'), 1)
    assert.equal(counters.get('coding_prove.universal.settled.cryptographic_scope_replay'), 1)
    assert.equal(counters.get('coding_prove.confirmed') ?? 0, 0)
    // Pinned per-oracle citations: each confirming oracle cites exactly its own round's recorded exchanges.
    const confirming = (out.hint ?? '')
      .split('\n')
      .filter(l => l.startsWith('{'))
      .map(l => JSON.parse(l) as { oracle: string; citedExchangeIds: string[] })
    // Beside them, each round's control jar warm-up (x2, x9: a bare `GET /`) is no round exchange, so none is cited.
    const ids = (...seqs: readonly number[]) => seqs.map(n => `universal-loopback:x${n}`)
    assert.deepEqual(confirming, [
      { oracle: 'cross_tenant_read', citedExchangeIds: ids(1, 3, 4, 5, 6, 7) },
      { oracle: 'cryptographic_scope_replay', citedExchangeIds: ids(8, 10, 11, 12, 13, 14) },
    ])
  })
})
