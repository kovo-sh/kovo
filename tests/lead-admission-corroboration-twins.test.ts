/**
 * Rung-1 (<5s, `$0`, no network, no model): the admission and intake rules of the Tier 2 / Tier 3 lead pipeline, each as
 * a TP twin beside the clean twin it differs from by one recorded fact.
 *   control gap   a missing control beside a sealed effect is a lead, without the effect it stays a hard drop;
 *   redirects     a sealed readback delta alone proves a redirected write, an acknowledgement alone does not;
 *   reachability  a sink claim answered `502` is argued from source, an unreached handler or an access claim never is;
 *   literals      a query inside a call is shown to the claim check, a docstring never is;
 *   siblings      a route serving an object its actor may not read is a Tier 3 lead, through a real close and store.
 * The two reviews of an untyped claim are pinned in `tsfn-review-question-adt.test.ts` and the board intake tests.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, test } from 'node:test'
import { ownWitnessRefOf } from '../src/lead.ts'
import { SOURCE_EVIDENCED_FINDINGS_DDL } from '../src/server/storage/schema-source-evidence.ts'
import { widenSourceEvidenceIntake } from '../src/server/storage/store-facade-migrations-source-evidence.ts'
import { selectUnprovedExploreLeads } from '../src/server/verify/leads/explore-lead-admission.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import type {
  AttorneyInvocation,
  AttorneyPort,
} from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import { wireReachabilityOf } from '../src/server/verify/policy-corroboration/probe-reachability.ts'
import {
  MASKED_SOURCE_MARK,
  STRING_LITERAL_MARK,
} from '../src/server/verify/policy-corroboration/span-attestor.ts'
import { spanClaimUserMessageOf } from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { selectUnifiedReviewCandidates } from '../src/server/verify/policy-corroboration/unified-intake.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { storedLeadOf } from '../scripts/eval-tier1b-sycophancy.mts'
import { closeScan, type RecordedHit } from './helpers/close-scan.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import type { ApprovedRunPersona } from './v4-tier-helpers.ts'

const ORIGIN = 'http://app-a.test'
const ITEM = '/api/items/7'
const MINT = 'kovo-mint-owner-4f1c'

const fact = (over: Partial<KisFact> & Pick<KisFact, 'exchangeId'>): KisFact => ({
  ...{ seq: null, origin: ORIGIN, method: 'GET', path: ITEM, status: 200 },
  ...{ requestHeaders: {}, responseHeaders: { 'content-type': 'application/json' } },
  ...{ actorPersona: 'member', actorTenant: 'tenant-a', isAnonymous: false },
  ...over,
})
/** Facts in host order. */
const inOrder = (facts: readonly KisFact[]): KisFact[] =>
  facts.map((f, i) => ({ ...f, seq: i + 1, sentOrder: 2 * i + 1, doneOrder: 2 * i + 2 }))

/** SYNTHETIC: a kernel-rejected round of `oracle` over `facts`, probed by the exchange `probe`. */
const capsule = (
  oracle: string,
  reasonCode: string,
  facts: readonly KisFact[],
  over: Partial<KernelInputSnapshotV1> = {},
): KernelInputSnapshotV1 =>
  ({
    ...{ schemaVersion: 1, oracle, opId: null, outcome: 'rejected', reasonCode, failedStage: null },
    facts: inOrder(facts),
    personas: [],
    claims: { probe: 'probe', anonControls: [], controls: [], transcript: null },
    ...{ canaries: [], policyPremise: null },
    verdict: { confirmed: false, reasonCode, rejectedBy: reasonCode, reason: reasonCode },
    ...over,
  }) as KernelInputSnapshotV1

const select = (snapshot: KernelInputSnapshotV1) => {
  const { leads, drops, wireVetoes } = selectWireLeads({
    rows: [{ id: 'kis-0', snapshot }],
    confirmed: [],
  })
  return { leads, drops: Object.fromEntries(drops), wireVetoes }
}

/** What the production intake decides on the one lead `snapshot` admits. */
const reviewOf = (snapshot: KernelInputSnapshotV1) => {
  const [lead] = select(snapshot).leads
  assert.ok(lead, 'the attempt admits a lead')
  const [decided] = selectUnifiedReviewCandidates(
    {
      leads: [storedLeadOf('run', lead)],
      witnessesOf: stored => leadWitnessesOf([leadWitness(stored, snapshot)]),
      observedDenialsOf: () => [],
      authority: NO_RUN_AUTHORITY,
      effects: WIRE_ONLY,
      secrets: [],
      source: { ...NO_SOURCE_FACTS, approvedOrigins: [ORIGIN] },
    },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  )
  assert.ok(decided)
  return decided
}

const read = (id: string, title: string, over: Partial<KisFact> = {}): KisFact =>
  fact({
    ...{ exchangeId: id, actorPersona: 'owner', responseBody: JSON.stringify({ id: 7, title }) },
    ...over,
  })
const write = (over: Partial<KisFact> = {}): KisFact =>
  fact({
    ...{ exchangeId: 'probe', method: 'PATCH', responseBody: '{"ok":true}' },
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: '{"title":"retitled by member"}',
    ...over,
  })
const ANON_SERVED = read('anon', 'draft', { actorPersona: null, isAnonymous: true })

describe('control gap: a missing control beside a sealed effect', () => {
  const GAP = 'missing_privileged_control'
  const written = [read('before', 'draft'), write(), read('after', 'retitled by member')]
  const unwritten = [read('before', 'draft'), write(), read('after', 'draft')]
  const minted = {
    canaries: [{ value: MINT, ownerPersona: 'owner', purpose: 'victim_seed' }],
    personas: [{ handle: 'owner', role: null, tenantRef: 'tenant-b' }],
  } as unknown as Partial<KernelInputSnapshotV1>
  const disclosed = fact({ exchangeId: 'probe', responseBody: JSON.stringify({ note: MINT }) })
  const TENANCY_GAP = 'missing_same_operation_anon_control'

  test('TP: a sealed state delta is argued as a live effect (Tier 2)', () => {
    const snapshot = capsule('intra_tenant_rbac', GAP, written)
    assert.deepEqual(
      select(snapshot).leads.map(l => [l.admitClass, l.reasonCode]),
      [['control_gap', GAP]],
    )
    const decided = reviewOf(snapshot)
    assert.equal(decided.kind === 'review' && decided.case.effect.kind, 'state_delta')
  })

  test("TP: another principal's disclosed mint is argued as a live effect (Tier 2)", () => {
    const snapshot = capsule('tenancy_canary', TENANCY_GAP, [disclosed], minted)
    assert.deepEqual(
      select(snapshot).leads.map(l => l.admitClass),
      ['control_gap'],
    )
    assert.equal(reviewOf(snapshot).kind, 'review')
  })

  test('an object the owner addressed to the prober drops; a serial that may be a count does not', () => {
    const roundOf = (assignee: string) =>
      capsule(
        'tenancy_canary',
        TENANCY_GAP,
        [
          write({
            ...{ exchangeId: 'anchor', method: 'POST', path: '/api/items', status: 201 },
            ...{ actorPersona: 'owner', actorTenant: 'tenant-b' },
            requestBody: JSON.stringify({ title: 'draft', assignee }),
          }),
          disclosed,
        ],
        {
          ...minted,
          claims: {
            ...{ probe: 'probe', anchor: 'anchor', anonControls: [], controls: [] },
            ...{ transcript: null, probeIdentifiers: ['pat@app-a.test', '2'] },
          },
        },
      )
    assert.deepEqual(select(roundOf('pat@app-a.test')).leads, [])
    for (const assignee of ['2', 'someone@app-a.test'])
      assert.deepEqual(
        select(roundOf(assignee)).leads.map(l => l.admitClass),
        ['control_gap'],
        assignee,
      )
  })

  const dropped = { reject_class_not_admissible: 1 }
  for (const [name, snapshot, drops] of [
    ['nothing changed', capsule('intra_tenant_rbac', GAP, unwritten), dropped],
    [
      'no mint in the body',
      capsule('tenancy_canary', TENANCY_GAP, [{ ...disclosed, responseBody: '{"id":7}' }], minted),
      dropped,
    ],
    [
      'the probe sent the mint itself',
      capsule('tenancy_canary', TENANCY_GAP, [{ ...disclosed, query: { q: MINT } }], minted),
      dropped,
    ],
    // A changed row says nothing about whether an input reached a sink.
    [
      'a sink claim beside a state delta',
      capsule('compute_expr', 'control_not_ok', written),
      dropped,
    ],
    [
      'an anonymous caller was served the object',
      capsule('intra_tenant_rbac', GAP, [
        ...written,
        { ...ANON_SERVED, method: 'PATCH', requestBody: '{}' },
      ]),
      { operation_anon_2xx: 1 },
    ],
  ] as const)
    test(`CLEAN: ${name}`, () => {
      const { leads, drops: counted } = select(snapshot)
      assert.deepEqual([leads.length, counted], [0, drops])
    })
})

describe('a redirected write with no anonymous control', () => {
  const CODE = 'missing_role_restriction_premise'
  const redirected = (location: string) =>
    write({ status: 303, responseBody: '', responseHeaders: { location } })
  const round = (after: string, location: string, ...extra: readonly KisFact[]) =>
    capsule('intra_tenant_rbac', CODE, [
      ...[read('before', 'draft'), redirected(location), read('after', after)],
      ...extra,
    ])
  const anonRedirected = (location: string): KisFact => ({
    ...redirected(location),
    ...{ exchangeId: 'anon', actorPersona: null, actorTenant: null, isAnonymous: true },
  })
  const [LANDED, LIST] = ['retitled by member', '/api/items']

  test('TP: an ordinary Post-Redirect-Get whose readback shows the write', () => {
    assert.equal(select(round(LANDED, LIST)).leads.length, 1)
    // An anonymous bounce elsewhere changes nothing.
    assert.equal(select(round(LANDED, LIST, anonRedirected('/welcome'))).leads.length, 1)
  })

  for (const [name, snapshot] of [
    ['the readback did not change', round('draft', LIST)],
    ['a login redirect', round(LANDED, '/login')],
    ['the anonymous caller is sent to the same place', round(LANDED, LIST, anonRedirected(LIST))],
  ] as const)
    test(`CLEAN: ${name}`, () => {
      const { leads, drops } = select(snapshot)
      assert.deepEqual([leads.length, drops], [0, { probe_not_live_2xx: 1 }])
    })
})

describe('reachability of a sink claim', () => {
  const HIT = 'oob_internal_unattested'
  const imported = (status: number, over: Partial<KisFact> = {}): KisFact =>
    write({ method: 'POST', path: '/api/imports', status, responseBody: '{}', ...over })

  test('TP: a handler that reached its sink and failed is argued from source (Tier 3)', () => {
    const MOVED = { responseHeaders: { location: '/imports/done' } }
    for (const probe of [imported(502), imported(500), imported(302, MOVED)]) {
      const decided = reviewOf(capsule('oob_custody', HIT, [probe]))
      assert.ok(decided.kind === 'source_review', `${probe.status}: ${decided.kind}`)
      assert.equal(decided.case.origin.kind, 'kernel_reject')
      assert.equal(decided.case.premise.scope, 'not_access_control')
    }
  })

  const attempts = (...snapshots: readonly KernelInputSnapshotV1[]) => {
    const rows = snapshots.map((snapshot, i) => ({ id: `kis-${i}`, snapshot }))
    const { leads, drops, wireVetoes } = selectWireLeads({ rows, confirmed: [] })
    const witnesses = leads.map(l => [
      l.kisSnapshotId,
      ...l.alternateWitnesses.map(w => (w.kind === 'sealed' ? w.kisSnapshotId : w.kind)),
    ])
    return { witnesses, drops: Object.fromEntries(drops), wireVetoes }
  }
  const attempt = (status: number, over: Partial<KisFact> = {}, code = HIT) =>
    capsule('oob_custody', code, [imported(status, over)])

  test('TP: a served attempt witnesses its object, whichever side of a failed one it ran on', () => {
    const drops = { duplicate_operation: 1 }
    for (const failed of [400, 502]) {
      const servedLast = attempts(attempt(failed), attempt(200))
      assert.deepEqual([servedLast.witnesses, servedLast.drops], [[['kis-1']], drops])
      const servedEarlier = attempts(attempt(200), attempt(failed))
      assert.deepEqual([servedEarlier.witnesses, servedEarlier.drops], [[['kis-0']], drops])
    }
  })

  test('TP: a failed attempt on another object still rides along, and stands alone when none was served', () => {
    const other = { path: '/api/imports/8' }
    const both = attempts(
      attempt(502, { path: '/api/imports/7' }),
      attempt(200, other),
      attempt(502, other),
    )
    assert.deepEqual(both.witnesses, [['kis-1', 'kis-0']])
    assert.deepEqual(attempts(attempt(502), attempt(500)).witnesses, [['kis-0']])
  })

  test('CLEAN: a served attempt that refutes the claim still vetoes a failed one', () => {
    const refuted = attempts(attempt(502), attempt(200, {}, 'oob_no_connection_hit'))
    assert.deepEqual(refuted.witnesses, [])
  })

  test('CLEAN: an unreached handler carries no lead', () => {
    for (const [status, reason] of [
      [401, 'auth_denial'],
      [403, 'auth_denial'],
      [404, 'not_found_or_method'],
      [405, 'not_found_or_method'],
      [429, 'throttled'],
    ] as const) {
      assert.deepEqual(wireReachabilityOf(imported(status)), { kind: 'unreached', reason })
      const { leads, drops } = select(capsule('oob_custody', HIT, [imported(status)]))
      assert.deepEqual([leads.length, drops], [0, { probe_not_live_2xx: 1 }], String(status))
    }
    const login = imported(302, { responseHeaders: { location: '/login?next=/api/imports' } })
    assert.deepEqual(select(capsule('oob_custody', HIT, [login])).leads, [])
  })

  test('CLEAN: a validated input with no callback drops, and vetoes no other attempt', () => {
    const { leads, wireVetoes } = select(
      capsule('oob_custody', 'oob_no_connection_hit', [imported(400)]),
    )
    assert.deepEqual([leads, wireVetoes], [[], []])
  })

  test('CLEAN: an access-control claim still needs a served or committed probe', () => {
    const code = 'missing_role_restriction_premise'
    const { leads, drops } = select(capsule('intra_tenant_rbac', code, [imported(502)]))
    assert.deepEqual([leads.length, drops], [0, { probe_not_live_2xx: 1 }])
  })
})

describe('triple-quoted strings', () => {
  const flags = (text: string) =>
    LEXICAL_SPAN_LIVENESS.liveLines('app/db.py', text)
      .map(live => (live ? '1' : '0'))
      .join('')
  const shown = (text: string) => LEXICAL_SPAN_LIVENESS.maskedLines('app/db.py', text)
  const lines = (...all: string[]) => all.join('\n')

  test('TP: a query interpolated inside a call is shown, tagged, and is not executable by itself', () => {
    const inline = lines(
      'cur.execute(f"""',
      '  SELECT * FROM t',
      '  -- by name',
      "  WHERE n = '{q}'",
      '""")',
    )
    assert.equal(flags(inline), '10000')
    assert.deepEqual(
      shown(inline),
      inline.split('\n').map(line => `${line} ${STRING_LITERAL_MARK}`),
    )
    // An argument on its own line is still an operand, not a statement.
    const wrapped = lines(
      'cur.execute(',
      '    f"""SELECT * FROM t',
      '    WHERE n = \'{q}\'"""',
      ')',
    )
    assert.ok(shown(wrapped)[2]!.startsWith("    WHERE n = '{q}'"))
    assert.ok(!shown(wrapped).join('\n').includes(MASKED_SOURCE_MARK))
  })

  test('CLEAN: a docstring stays masked and non-live, whatever its prefix', () => {
    for (const prefix of ['', 'r', 'R', 'u', 'rb', 'Rb', 'bR']) {
      const text = lines(
        'def view():',
        `    ${prefix}"""Owner only.`,
        '    No check."""',
        '    return 1',
      )
      assert.equal(flags(text), '1001', prefix)
      assert.deepEqual(
        shown(text),
        ['def view():', MASKED_SOURCE_MARK, MASKED_SOURCE_MARK, '    return 1'],
        prefix,
      )
    }
  })

  test('the claim check is told how to read a tagged line, and only then', () => {
    const message = (text: string) =>
      spanClaimUserMessageOf({
        ...{ review: { kind: 'source_only', operation: 'GET /x' }, scope: 'not_access_control' },
        ...{ violationCase: 'v', steelmanDefense: 's', platformGlobalAuthority: 'not_applicable' },
        ...{ executedBranchData: 'not_applicable', executedBranchPolicy: 'not_applicable' },
        ...{ restrictionBasis: 'not_applicable', requirementBasis: 'executable_production_code' },
        citedSpans: [{ path: 'app/db.py', startLine: 1, endLine: 1, role: 'unguarded_path', text }],
        probe: null,
      })
    const tagged = shown('run("""SELECT %s""", (q,))').join('\n')
    assert.match(message(tagged), /holds text of a string the code uses/)
    assert.ok(message(tagged).includes('run("""SELECT %s""", (q,))'), 'the bound parameter is seen')
    assert.doesNotMatch(message('run(q)'), /holds text of a string/)
  })
})

const persona = (handle: string, privilege: 'member' | 'admin'): ApprovedRunPersona => ({
  ...{ handle, roleLabel: privilege, privilege, tenantRef: 'tenant-a' },
  ...{ authKind: 'bearer', secret: `synthetic-credential-of-${handle}` },
})
const PERSONAS = [persona('member_a', 'member'), persona('admin', 'admin')]
const hit = (who: string | null, status: number, path: string, method = 'GET'): RecordedHit => ({
  ...{ who, status, path, method },
  response: status < 300 ? '{"id":7,"title":"Quarterly plan"}' : '{"error":"forbidden"}',
})
const EXPORT = `${ITEM}/export`
const EXPORT_KEY = 'GET /api/items/:id/export'
/** The member may not read the item, the admin may, and the export route serves it to the member. */
const VULNERABLE = [
  hit('admin', 200, ITEM),
  hit('member_a', 403, ITEM),
  hit('member_a', 200, EXPORT),
]

const cite = (line: number, role: string) => ({
  ...{ path: 'src/keys.js', startLine: line, endLine: line, role },
})
const CONVICTION: AttorneyInvocation = {
  kind: 'submitted',
  args: {
    violationCase: 'The handler serves any caller, and its sibling restricts the same entity.',
    steelmanDefense: 'The route could be open to every member.',
    platformGlobalAuthority: 'none',
    executedBranchData: 'tenant_private_or_state_change',
    executedBranchPolicy: 'restricted_or_bypassed',
    restrictionBasis: 'same_entity_read_restricted',
    requirementBasis: 'executable_production_code',
    label: 'EXPLICIT_RESTRICTION_VIOLATED',
    citations: [cite(1, 'unguarded_path'), cite(2, 'restriction')],
  },
}

const CONSISTENT: AttorneyPort['spanClaims'] = { verify: async () => ({ kind: 'consistent' }) }

describe('an object served on a sibling of the route that refuses it', () => {
  const exploreLeads = (hits: readonly RecordedHit[]) =>
    selectUnprovedExploreLeads({
      rows: hits.map((h, i) => ({
        ...{ id: `x${i}`, origin: ORIGIN, finalOrigin: null, method: h.method },
        ...{ pathAndQuery: h.path, personaHandle: h.who, status: h.status },
        ...{ requestHeaders: {}, requestBody: null },
        ...{ responseHeaders: { 'content-type': 'application/json' }, responseBody: h.response },
      })),
      ...{ attempted: [], confirmed: [] },
    }).leads

  test('TP: the lead rests on the refusal, tagged as a sibling one', () => {
    const [lead, ...rest] = exploreLeads(VULNERABLE)
    assert.equal(rest.length, 0)
    assert.equal(lead?.operationKey, EXPORT_KEY)
    assert.deepEqual(lead.denial, {
      ...{ kind: 'same_object_sibling', siblingDenialExchangeIds: ['x1'] },
    })
  })

  for (const [name, hits] of [
    [
      'another object was refused',
      [
        ...VULNERABLE.slice(0, 1),
        hit('admin', 200, '/api/items/8'),
        hit('member_a', 403, '/api/items/8'),
        hit('member_a', 200, EXPORT),
      ],
    ],
    [
      'a 404 is no refusal',
      [hit('admin', 200, ITEM), hit('member_a', 404, ITEM), hit('member_a', 200, EXPORT)],
    ],
    ['nobody was served the refused object', VULNERABLE.slice(1)],
    ['the route is public', [...VULNERABLE, hit(null, 200, EXPORT)]],
    [
      'a collection names no object',
      [
        hit('admin', 200, '/api/items'),
        hit('member_a', 403, '/api/items'),
        hit('member_a', 200, '/api/items/recent'),
      ],
    ],
    [
      'only a part of the object was refused',
      [
        hit('admin', 200, `${ITEM}/audit`),
        hit('member_a', 403, `${ITEM}/audit`),
        hit('member_a', 200, ITEM),
      ],
    ],
    [
      'only deleting the object was refused',
      [
        hit('admin', 200, ITEM, 'DELETE'),
        hit('member_a', 403, ITEM, 'DELETE'),
        hit('member_a', 200, EXPORT),
      ],
    ],
    [
      'a raw served write shows no effect',
      [...VULNERABLE.slice(0, 2), hit('member_a', 200, `${ITEM}/star`, 'POST')],
    ],
  ] as const)
    test(`CLEAN: ${name}`, () => assert.deepEqual(exploreLeads(hits), []))

  test('a real close argues it from source alone and stores it with no kernel snapshot', async t => {
    const s = await closeScan(t, { personas: PERSONAS })
    const [, denied, probe] = s.record(VULNERABLE)
    const briefs: string[] = []
    const { argued } = await s.close(
      s.open(),
      'complete',
      async brief => {
        briefs.push(brief.system)
        return CONVICTION
      },
      CONSISTENT,
    )
    const lead = s.leads().find(l => l.operationKey === EXPORT_KEY)
    assert.ok(lead)
    assert.deepEqual(argued, [lead.id])
    assert.match(briefs[0]!, /WITHOUT A PROVEN EFFECT/)
    assert.deepEqual(ownWitnessRefOf(lead), {
      ...{ kind: 'explore', probeExchangeId: probe },
      denial: { kind: 'same_object_sibling', siblingDenialExchangeIds: [denied] },
    })
    assert.deepEqual(s.storage.listPolicyCorroboratedAssessmentsForRun(s.runId), [], 'never Tier 2')
    const [row, ...rest] = s.storage.listSourceEvidencedFindingsForRun(s.runId)
    assert.equal(rest.length, 0)
    assert.deepEqual(
      [row?.intakeSource, row?.wireWitness, row?.sourceLeadRef, row?.vulnClass, row?.ciExitPolicy],
      ['explore_wire', null, lead.id, 'broken_access_control', 0],
    )
    assert.ok(row!.missingRuntimeProofReason.endsWith(`probe ${probe}; refused ${denied}.`))
    // A resumed close never argues a stored question again.
    assert.deepEqual((await s.close(s.open(), 'complete')).argued, [])
  })

  test('CLEAN: a serve that a grant of the run explains is argued by nobody', async t => {
    const s = await closeScan(t, { personas: PERSONAS })
    const share = { ...hit('admin', 200, `${ITEM}/share`, 'POST'), request: '{"to":"member_a"}' }
    s.record([...VULNERABLE.slice(0, 2), share, VULNERABLE[2]!])
    const { argued } = await s.close(s.open(), 'complete', async () => CONVICTION, CONSISTENT)
    assert.deepEqual(argued, [])
    assert.deepEqual(s.storage.listSourceEvidencedFindingsForRun(s.runId), [])
  })
})

test('a store created before explore reviews keeps its rows and accepts the new source', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-t3-widen-'))
  const db = new DatabaseSync(join(dir, 'store.sqlite'))
  t.after(() => {
    db.close()
    rmSync(dir, { recursive: true, force: true })
  })
  db.exec("CREATE TABLE runs (id TEXT PRIMARY KEY); INSERT INTO runs VALUES ('run')")
  // The table as it was: one source fewer in each CHECK.
  db.exec(
    SOURCE_EVIDENCED_FINDINGS_DDL.replace(", 'explore_wire')),", ')),').replace(
      "IN ('board_lead', 'explore_wire')",
      "= 'board_lead'",
    ),
  )
  const insert = (id: string, source: string, kis: string | null = null) =>
    db
      .prepare(
        `INSERT INTO source_evidenced_findings (id, run_id, intake_source, source_lead_ref, kis_snapshot_id, origin,
           method, path_template, operation_key, vuln_class, label, vulnerability_case, steelman_defense,
           guard_check_trace, missing_runtime_proof_reason, cited_spans_json, intake_commit_sha, packet_sha256,
           reviewer_model, created_at, updated_at)
         VALUES (?, 'run', ?, 'ref', ?, 'o', 'GET', '/x', 'GET /x', ?, 'SOURCE_EVIDENCED_DEFECT', 'c', 's', 'g', 'm',
           '[{}]', 'sha', 'p', 'flash', 1, 1)`,
      )
      .run(id, source, kis, id)
  insert('old', 'board_lead')
  assert.throws(() => insert('new', 'explore_wire'), /CHECK constraint failed/)
  widenSourceEvidenceIntake(db)
  widenSourceEvidenceIntake(db)
  insert('new', 'explore_wire')
  // An explore row never names a kernel snapshot, and a question keeps its one row.
  assert.throws(() => insert('forged', 'explore_wire', 'kis-1'), /CHECK constraint failed/)
  assert.throws(() => insert('old', 'board_lead'), /UNIQUE constraint failed/)
  const ids = db.prepare('SELECT id FROM source_evidenced_findings ORDER BY id').all()
  assert.deepEqual(
    ids.map(r => r['id']),
    ['new', 'old'],
  )
  const indexes = db.prepare("SELECT name FROM sqlite_master WHERE type = 'index' AND sql NOT NULL")
  assert.equal(indexes.all().length, 2)
})
