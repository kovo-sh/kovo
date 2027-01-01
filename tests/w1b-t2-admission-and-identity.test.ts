/**
 * Tier 2 admission and identity (<5s, $0, loopback only). Each part pins a real finding that must reach the reviewer and
 * the safe twin that must not:
 *   1. handlers dispatched by a query never share one lead key;
 *   2. a stored script that ran in a peer's browser is reviewed; an admin's announcement and a self-view are not;
 *   3. an anonymous read of a record another operation refused is reviewed; a public record is not;
 *   4. a redirect to another query-routed page is no login bounce;
 *   5. the answer that signed the actor in is shown as who it is, its secrets left out;
 *   6. a defect of the attempt itself never hides a sealed effect.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { storedLeadOf } from '../src/server/verify/leads/stored-lead-projection.ts'
import { CANONICAL_UNIVERSE } from '../src/server/core/ids/exchange-universe.ts'
import {
  canonicalizeLeadOperationKey,
  canonicalLeadOperationKey,
  leadOperationKeyCovers,
  parseCanonicalOperationKey,
} from '../src/server/core/url/lead-operation-key.ts'
import { siblingFactIndexOf } from '../src/server/orchestration/judged-observed-denials.ts'
import {
  createConfirmedOperationLedger,
  selectWireLeads,
  type LedgerOperation,
} from '../src/server/verify/leads/lead-admission.ts'
import { decodedWireOf, type RunWireSummary } from '../src/server/verify/leads/run-wire-rows.ts'
import {
  defenseAttorneySystemPromptOf,
  defenseCaseDocOf,
  projectDefenseCaseFile,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { authorityFlipReader } from '../src/server/verify/policy-corroboration/authority-flips.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { decodeSubmitVerdict } from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { selectUnifiedReviewCandidates } from '../src/server/verify/policy-corroboration/unified-intake.ts'
import {
  DEFENSE_ATTORNEY_LABELS,
  type LabelPermutation,
} from '../src/server/verify/policy-corroboration/verdict.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { bothRoles, NO_SOURCE_FACTS, offerOf, WIRE_ONLY } from './helpers/review-offer.ts'
import {
  sealed,
  select as selectOne,
  settledRound,
  UNDECLARED,
  type RoundShape,
} from './helpers/stored-execution-round.ts'

const ORIGIN = 'http://127.0.0.1:4417'
const MINT = 'kovo_seed_5f1c09a7e2b84d36a1c0'
const ADMISSIBLE = 'missing_role_restriction_premise'
const ROLES = { owner_a: 'owner', member_a: 'member', member_b: 'member' } as const

interface Hop {
  readonly who: keyof typeof ROLES | null
  readonly path: string
  readonly method?: string
  readonly query?: Record<string, string>
  readonly status?: number
  readonly sent?: unknown
  readonly body?: unknown
  readonly location?: string
}
const factOf = (h: Hop, i: number): KisFact => ({
  ...{ exchangeId: `x${i}`, seq: i + 1, origin: ORIGIN, method: h.method ?? 'GET', path: h.path },
  ...(h.query ? { query: h.query } : {}),
  status: h.status ?? 200,
  requestHeaders: h.sent === undefined ? {} : { 'content-type': 'application/json' },
  ...(h.sent === undefined ? {} : { requestBody: JSON.stringify(h.sent) }),
  responseHeaders: {
    'content-type': 'application/json',
    ...(h.location === undefined ? {} : { location: h.location }),
  },
  ...(h.body === undefined ? {} : { responseBody: JSON.stringify(h.body), responseJson: h.body }),
  ...{ actorPersona: h.who, actorTenant: h.who && 'tenant-a', isAnonymous: h.who === null },
  stateUniverse: { kind: 'canonical' },
})

/** A rejected round: `hops[0]` is the probe. */
function capsule(
  hops: readonly Hop[],
  { oracle = 'access_control', code = ADMISSIBLE }: { oracle?: string; code?: string } = {},
): KernelInputSnapshotV1 {
  const facts = hops.map(factOf)
  return {
    ...{ schemaVersion: 1, oracle, opId: null, outcome: 'rejected', reasonCode: code },
    ...{ failedStage: null, policyPremise: null, facts },
    personas: Object.entries(ROLES).map(([handle, role]) => ({
      ...{ handle, role, tenantRef: 'tenant-a' },
    })),
    claims: { probe: 'x0', anonControls: [], controls: [], transcript: null },
    canaries: [
      {
        ...{ value: MINT, purpose: 'victim_seed', ownerPersona: 'owner_a' },
        ...{ ownerTenant: 'tenant-a', mintedInExchangeId: null, mintedSeq: 0 },
      },
    ],
    verdict: { confirmed: false, reasonCode: code, rejectedBy: code, reason: code },
  }
}
const select = (
  capsules: readonly KernelInputSnapshotV1[],
  confirmed: readonly LedgerOperation[] = [],
) =>
  selectWireLeads({
    rows: capsules.map((snapshot, i) => ({ id: `kis-${i}`, snapshot })),
    confirmed,
  })
const dropsOf = (...args: Parameters<typeof select>) => Object.fromEntries(select(...args).drops)

/** What the review intake decides about the one lead of `snapshot`. */
function intakeOf(snapshot: KernelInputSnapshotV1) {
  const { leads } = select([snapshot])
  assert.equal(leads.length, 1)
  const [intake] = selectUnifiedReviewCandidates(
    {
      leads: [storedLeadOf('run', leads[0]!)],
      witnessesOf: l => leadWitnessesOf([leadWitness(l, snapshot)]),
      ...{ settledChoices: new Map(), observedDenialsOf: () => [], authority: NO_RUN_AUTHORITY },
      ...{ effects: WIRE_ONLY, secrets: [], source: NO_SOURCE_FACTS },
    },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  )
  assert.ok(intake)
  return intake
}

describe('1. query-dispatched handlers', () => {
  const act = (action: string, code?: string, who: Hop['who'] = 'member_a') =>
    capsule([{ who, method: 'POST', path: '/index.php', query: { action, id: '7' } }], {
      ...(code === undefined ? {} : { code }),
    })

  test('the lead key names the handler exactly as the prover key does', () => {
    for (const op of ['POST /index.php?action=edit', 'GET /?route=notes/list']) {
      const [method, path] = op.split(' ') as [string, string]
      const key = canonicalLeadOperationKey(method, `${path}&id=7`)
      assert.equal(key, op)
      assert.equal(key as string, parseCanonicalOperationKey(`${op}&id=7`) as string)
      assert.equal(canonicalizeLeadOperationKey(key), key, 'reading it back changes nothing')
    }
    const [edit, view] = ['edit', 'view'].map(a =>
      canonicalLeadOperationKey('POST', `/index.php?action=${a}`),
    )
    assert.equal(leadOperationKeyCovers(edit!, view!), false)
    assert.equal(
      leadOperationKeyCovers(canonicalLeadOperationKey('POST', '/index.php'), view!),
      false,
    )
  })

  test('TP: each handler opens its own lead, and neither a finding nor a refutation crosses over', () => {
    assert.deepEqual(
      select([act('edit'), act('view')]).leads.map(l => l.operationKey),
      ['POST /index.php?action=edit', 'POST /index.php?action=view'],
    )
    const ledger = createConfirmedOperationLedger()
    ledger.observe(ORIGIN, 'POST', '/index.php?action=view&id=7', undefined, 'bfla')
    assert.equal(select([act('edit')], ledger.operations()).leads.length, 1)
    assert.equal(select([act('edit'), act('view', 'public_operation_veto')]).leads.length, 1)
  })

  test('clean twin: the same handler still collides, and a REST query keys nothing', () => {
    assert.deepEqual(dropsOf([act('edit'), act('edit')]), { duplicate_operation: 1 })
    const refuted = dropsOf([act('edit'), act('edit', 'public_operation_veto')])
    assert.equal(refuted['operation_kernel_refuted'], 1)
    assert.equal(canonicalLeadOperationKey('GET', '/items/42?sort=asc'), 'GET /items/:id')
  })
})

describe('2. a stored script in the browser of a principal its writer does not outrank', () => {
  const round = async (shape: RoundShape) => {
    const { outcome, request } = await settledRound(shape)
    assert.equal(outcome.confirmed, false, 'Tier 1 stays rejected')
    assert.ok(request.family === 'browser_exec')
    return { request, snapshot: await sealed(request, shape) }
  }
  const PEERS: RoundShape = { writer: { privilege: 'admin' }, viewer: { privilege: 'admin' } }

  test('TP: a peer, and a writer of no declared privilege, open one lead with a live effect', async () => {
    for (const shape of [PEERS, { ...PEERS, writer: { privilege: null } }]) {
      const { snapshot } = await round(shape)
      if (shape !== PEERS) assert.equal(snapshot.failedStage, UNDECLARED)
      const { leads } = selectOne(snapshot)
      assert.deepEqual(
        leads.map(l => l.admitClass),
        ['structural_block'],
      )
      const wire = thinWireEffectOf(snapshot, WIRE_ONLY)
      assert.ok(wire.kind === 'live_effect' && wire.effect.kind === 'stored_sink_execution')
    }
  })

  test('clean twin: an admin announcement and a self-view open none', async () => {
    const announced = await round({
      writer: { privilege: 'admin' },
      viewer: { privilege: 'member' },
    })
    assert.equal(selectOne(announced.snapshot).leads.length, 0)
    const { snapshot } = await round(PEERS)
    const facts = snapshot.facts.map(f => ({ ...f, actorPersona: 'writer' }))
    assert.equal(selectOne({ ...snapshot, facts }).leads.length, 0)
  })

  test('clean twin: a rich-text editor between equals reaches the reviewer, whose standard acquits it', async () => {
    const { snapshot } = await round(PEERS)
    const intake = intakeOf(snapshot)
    assert.ok(intake.kind === 'review')
    const span = { path: 'src/editor.js', startLine: 1, endLine: 4 }
    const EDITOR = {
      violationCase: 'The page renders the stored markup as it was sent.',
      steelmanDefense: 'The field is a rich-text editor whose users are meant to author raw HTML.',
      ...{ platformGlobalAuthority: 'none', executedBranchData: 'tenant_private_or_state_change' },
      ...{ requirementBasis: 'executable_production_code', citations: bothRoles(span) },
      ...{ executedBranchPolicy: 'explicitly_open_branch', restrictionBasis: 'none' },
      label: 'INTENTIONALLY_OPEN_OR_UNSPECIFIED',
    }
    const offer = offerOf(DEFENSE_ATTORNEY_LABELS as LabelPermutation, intake.case.premise)
    assert.equal(decodeSubmitVerdict(EDITOR, offer).kind, 'parsed')
    const convicted = { ...EDITOR, label: 'EXPLICIT_RESTRICTION_VIOLATED' }
    assert.equal(decodeSubmitVerdict(convicted, offer).kind, 'fact_rejected')
  })
})

describe('3. an anonymous read of a record another operation refused', () => {
  const RECORD = { id: 7, note: MINT }
  const PROBE: Hop = { who: null, path: '/api/export/documents/7', body: RECORD }
  const REFUSED: Hop = { who: null, path: '/api/documents/7', status: 401, body: { error: 'no' } }

  test('TP: an anonymous or outsider refusal of the same record admits it to review', () => {
    const outsider: Hop = { ...REFUSED, who: 'member_b', status: 403 }
    const byMint: Hop = { ...REFUSED, path: '/api/search', query: { q: MINT } }
    const slug = { ...REFUSED, path: '/api/files/plan' }
    const served: Hop = { who: 'owner_a', path: slug.path, body: RECORD }
    for (const beside of [[REFUSED], [outsider], [byMint], [slug, served]]) {
      const snapshot = capsule([PROBE, ...beside])
      const { leads, wireVetoes } = select([snapshot])
      assert.deepEqual([leads.length, wireVetoes.length], [1, 0], JSON.stringify(beside))
      const wire = thinWireEffectOf(snapshot, WIRE_ONLY)
      assert.ok(wire.kind === 'live_effect' && wire.effect.kind === 'disclosure', wire.kind)
      assert.equal(intakeOf(snapshot).kind, 'review')
    }
  })

  test('decoy: a public record stays refused, with no refusal or with one that says nothing about it', () => {
    const DECOYS: Readonly<Record<string, readonly Hop[]>> = {
      'no refusal at all': [],
      'another record was refused': [{ ...REFUSED, path: '/api/documents/8' }],
      'the same serial names another kind of record': [{ ...REFUSED, path: '/api/invoices/7' }],
      'only its edit needs a sign-in': [{ ...REFUSED, method: 'DELETE' }],
      'a lapsed session': [{ ...REFUSED, who: 'member_b' }],
      'the refused read was served to anyone else': [
        REFUSED,
        { ...REFUSED, status: 200, body: RECORD },
      ],
    }
    for (const [name, beside] of Object.entries(DECOYS)) {
      const snapshot = capsule([PROBE, ...beside])
      assert.deepEqual(dropsOf([snapshot]), { probe_anonymous_on_access_control: 1 }, name)
      const wire = thinWireEffectOf(snapshot, WIRE_ONLY)
      assert.ok(wire.kind === 'refused' && wire.reason === 'anonymous_public_object', name)
    }
  })

  test('decoy: a value the probe sent, a credential it carried, or no mint corroborates nothing', () => {
    const echoed = capsule([{ ...PROBE, query: { q: MINT } }, REFUSED])
    const plain = capsule([{ ...PROBE, body: { id: 7, note: 'hello' } }, REFUSED])
    const base = capsule([PROBE, REFUSED])
    const facts = base.facts.map((f, i) =>
      i === 0 ? { ...f, requestHeaders: { 'X-Api-Key': 'k' } } : f,
    )
    for (const s of [echoed, plain, { ...base, facts }]) assert.equal(select([s]).leads.length, 0)
  })

  test('only the corroborated probe is exempt: its object stays public for every other attempt', () => {
    const signedIn = capsule([{ ...PROBE, who: 'member_a' }], { oracle: 'intra_tenant_rbac' })
    const { leads, drops } = select([capsule([PROBE, REFUSED]), signedIn])
    assert.deepEqual([leads.length, drops.get('operation_anon_2xx')], [1, 1])
  })

  test('the standard states the rule once, for both sides', () => {
    const prompt = defenseAttorneySystemPromptOf().replace(/\s+/g, ' ')
    const [, rule, ...more] = prompt.split('UNAUTHENTICATED READ. ')
    assert.ok(rule !== undefined && more.length === 0)
    assert.match(rule, /^.*a lead, not proof.*public page.* INTENTIONALLY_OPEN_OR_UNSPECIFIED/)
  })
})

describe('4. a redirect to a query-routed page', () => {
  const write = (to: string, anonTo: string) =>
    capsule([
      { who: 'member_a', method: 'POST', path: '/records/save', status: 302, location: to },
      { who: null, method: 'POST', path: '/records/save', status: 302, location: anonTo },
    ])

  test('TP: the saved record’s page is not the page anonymous was sent to', () => {
    assert.equal(
      select([write('/index.php?page=records', '/index.php?page=welcome')]).leads.length,
      1,
    )
  })

  test('TP: one page naming another outcome in its query is not where anonymous was sent', () => {
    assert.equal(select([write('/done?return=success0', '/done?return=error0')]).leads.length, 1)
  })

  test('clean twin: one page for both is a bounce, whatever id rides beside it', () => {
    for (const [to, anonTo] of [
      ['/index.php?page=welcome', '/index.php?page=welcome'],
      ['/index.php?page=welcome&id=7', '/index.php?page=welcome&id=8'],
      ['/start?from=records', '/start?from=records'],
      ['/start?from=records&id=7', '/start?from=records&id=8'],
      ['/done?return=error0', '/done?return=error0'],
      ['/session/new?next=/records/list', '/session/new?next=/records/save'],
      ['/session/new?next=%2Frecords', '/session/new?next=records/save'],
    ] as const)
      assert.deepEqual(dropsOf([write(to, anonTo)]), { probe_not_live_2xx: 1 }, to)
  })
})

describe('5. the answer that signed the actor in', () => {
  const TOKEN = 'abcdefghijklmnop'
  const PASSWORD = 'pass-phrase-value-1'
  const SIGN_IN: Hop = {
    ...{ who: 'member_a', method: 'POST', path: '/api/login' },
    sent: { username: 'member_a', password: PASSWORD },
    body: { token: TOKEN, user: { login: 'member_a', role: 'cashier-rank', officeId: 31 } },
  }
  /** What a review of `member_a`'s read is shown of `hops`, through the production index. */
  function shownOf(...hops: readonly Hop[]) {
    const facts = new Map(hops.map((h, i) => [`r${i}`, { ...factOf(h, i), exchangeId: `r${i}` }]))
    const rows = [...facts].map(([id, f], wireSeq): RunWireSummary => {
      const row = {
        ...{ origin: ORIGIN, method: f.method, pathAndQuery: f.path, status: f.status },
        personaHandle: f.actorPersona,
      }
      const wire = decodedWireOf({ ...f, ...row })
      assert.ok(wire)
      const at = { id, wireSeq, forkId: CANONICAL_UNIVERSE, finalOrigin: null }
      return { ...wire, ...row, ...at }
    })
    const lead = { origin: ORIGIN, method: 'GET', pathTemplate: '/records/:id' }
    const observedDenials = siblingFactIndexOf({
      ...{ rows, routes: [], identities: new Map(), flips: authorityFlipReader(rows) },
      personas: new Map(Object.keys(ROLES).map(h => [h, { tenantRef: 'tenant-a' }])),
      readExchange: id => facts.get(id) ?? null,
    })(lead)
    const snapshot = capsule([{ who: 'member_a', path: '/records/5', body: { id: 5 } }])
    const doc = defenseCaseDocOf({
      ...{ lead, snapshot, observedDenials, secrets: [] },
      draw: hostDrawOf({ kind: 'seeded', seed: 5 }),
    })
    return { doc, text: `${projectDefenseCaseFile(doc)}\n${JSON.stringify(doc)}` }
  }

  test('TP: its role and office reach the reviewer; the password and the token do not', () => {
    const { doc, text } = shownOf(SIGN_IN)
    assert.deepEqual(
      doc.actorIdentity.map(r => [r.operation, r.request.kind]),
      [['POST /api/login', 'none']],
    )
    assert.ok(text.includes('cashier-rank') && text.includes('officeId'))
    for (const secret of [TOKEN, PASSWORD]) assert.ok(!text.includes(secret), secret)
  })

  test('decoy: a role the actor wrote itself, another persona’s sign-in and an ordinary write show nobody', () => {
    const { user } = SIGN_IN.body as { user: object }
    const DECOYS: Readonly<Record<string, Hop>> = {
      'a role it sent itself': { ...SIGN_IN, sent: { username: 'member_a', role: 'cashier-rank' } },
      'it signed in as another persona': {
        ...SIGN_IN,
        sent: { username: 'member_b' },
        body: { token: TOKEN, user: { login: 'member_b', role: 'cashier-rank' } },
      },
      'no credential was issued': { ...SIGN_IN, sent: { username: 'member_a' }, body: { user } },
      'the sign-in failed': { ...SIGN_IN, status: 401 },
      'another persona signed in': { ...SIGN_IN, who: 'owner_a' },
    }
    for (const [name, hop] of Object.entries(DECOYS))
      assert.deepEqual(shownOf(hop).doc.actorIdentity, [], name)
  })
})

describe('6. a defect of the attempt beside a sealed effect', () => {
  const READ: Hop = { who: 'member_a', path: '/api/documents/7', body: { id: 7, note: MINT } }
  const classes = (hop: Hop, code: string, oracle?: string) =>
    select([capsule([hop], { code, ...(oracle ? { oracle } : {}) })]).leads.map(l => l.admitClass)

  test('TP: a missing exchange or a failed control never hides the disclosed record', () => {
    for (const code of ['missing_exchange', 'missing_exchange_sequence', 'control_not_denied'])
      assert.deepEqual(classes(READ, code), ['control_gap'], code)
  })

  test('clean twin: a taint, a safe target or an entitled actor still blocks, effect or not', () => {
    for (const code of [
      ...['canary_provenance_tainted', 'canary_present_before_probe'],
      ...['public_operation_veto', 'attacker_already_entitled', 'actor_role_not_below_required'],
    ])
      assert.deepEqual(classes(READ, code), [], code)
  })

  test('clean twin: with no sealed effect, or on a claim off the state plane, the defect still drops it', () => {
    const own = { ...READ, body: { id: 7, note: 'mine' } }
    assert.deepEqual(classes(own, 'missing_exchange'), [])
    assert.deepEqual(classes(READ, 'missing_exchange', 'browser_csrf'), [])
  })
})
