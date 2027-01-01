/**
 * Rung-1 (<5s, `$0`): what one Tier 2 lead and one Tier 2 conviction are about.
 *   EFFECT  one sealed effect buys one review and one conviction, which carries every claim made on it as a set, also when
 *           a second claim is sealed after the first close convicted it;
 *   PARAM   two actions of one path whose sealed objects ride different query parameters are two stored leads, while a
 *           display parameter (`?sort=`) never keys one, and what a later attempt seals never renames a stored one;
 *   EVENT   a lead write that puts another sealed effect in an occupied slot says so.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  canonicalizeLeadOperationKey,
  canonicalLeadOperationKey,
  leadOperationKeyCovers,
  objectBoundOperationKey,
  withoutObjectSelector,
} from '../src/server/core/url/lead-operation-key.ts'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { LEAD_EFFECT_REPLACED_EVENT } from '../src/server/storage/repos/verification-leads.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import {
  leadKeyReaderOf,
  type ObjectSelection,
} from '../src/server/verify/leads/sealed-object-selector.ts'
import type { AttorneyInvocation } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { ACQUITS, closeScan, probedBy, stripped } from './helpers/close-scan.ts'
import { kx, ORIGIN, ROTATE } from './helpers/review-lead-premise-fixture.ts'

type Scan = Awaited<ReturnType<typeof closeScan>>

const under = (oracle: string, s: KernelInputSnapshotV1): KernelInputSnapshotV1 => ({
  ...s,
  oracle,
})

assert.ok(ACQUITS.kind === 'submitted')
/** A reviewer reply the host records: the served handler is unguarded and its sibling restricts the same entity. */
const CONVICTS: AttorneyInvocation = {
  kind: 'submitted',
  args: {
    ...(ACQUITS.args as Record<string, unknown>),
    violationCase: 'A member rotates keys that only an owner may list.',
    steelmanDefense: 'Rotation may be open to every member.',
    platformGlobalAuthority: 'none',
    executedBranchData: 'tenant_private_or_state_change',
    executedBranchPolicy: 'restricted_or_bypassed',
    restrictionBasis: 'same_entity_read_restricted',
    requirementBasis: 'executable_production_code',
    label: 'EXPLICIT_RESTRICTION_VIOLATED',
    citations: [
      { path: 'src/keys.js', startLine: 1, endLine: 1, role: 'unguarded_path' },
      { path: 'src/keys.js', startLine: 2, endLine: 2, role: 'restriction' },
    ],
  },
}

const detailsOf = (s: Scan, kind: string): Record<string, unknown>[] =>
  s.storage.eventsAfter(s.runId, 0).flatMap(e => (e.kind === kind ? [e.detail] : []))
const convictionsOf = (s: Scan) => s.storage.listPolicyCorroboratedAssessmentsForRun(s.runId)
const convict = (s: Scan) => s.close(s.open(), 'complete', async () => CONVICTS)
/** The same, with the run paused as its review ends, so a resume closes it again. */
const convictPaused = (s: Scan) => s.closePaused(s.open(), async () => CONVICTS)

const CLAIMS = ['access_control', 'field_scope_rls'].map(name => ({
  vulnClass: name,
  oracle: name,
}))

describe('EFFECT: one sealed effect, one conviction', () => {
  test('two classes on one effect buy one review, whose conviction carries both', async t => {
    const s = await closeScan(t)
    s.seal(stripped())
    s.seal(under('field_scope_rls', stripped()))
    const { argued } = await convict(s)
    assert.equal(s.leads().length, 2, 'both claims stay stored')
    assert.equal(argued.length, 1)
    assert.equal(convictionsOf(s).length, 1)
    assert.deepEqual(
      detailsOf(s, TIER2_JUDGED_EVENT.leadJudged).map(d => d['claims']),
      [CLAIMS],
    )
  })

  test('a claim sealed after the conviction buys no second one', async t => {
    const s = await closeScan(t)
    s.seal(under('field_scope_rls', stripped()))
    assert.equal((await convictPaused(s)).argued.length, 1)
    s.seal(stripped())
    assert.deepEqual((await convict(s)).argued, [])
    assert.equal(s.leads().length, 2)
    assert.equal(convictionsOf(s).length, 1)
  })

  test('TP twin: another effect on the operation keeps its own conviction', async t => {
    const s = await closeScan(t)
    s.seal(stripped())
    s.seal(under('field_scope_rls', probedBy(stripped(), 'viewer_a')))
    assert.equal((await convict(s)).argued.length, 2)
    assert.equal(convictionsOf(s).length, 2)
    assert.deepEqual(
      detailsOf(s, TIER2_JUDGED_EVENT.leadJudged)
        .map(d => d['claims'])
        .toSorted((a, b) => (JSON.stringify(a) < JSON.stringify(b) ? -1 : 1)),
      CLAIMS.map(claim => [claim]),
    )
  })
})

const DOC_ID = '7f3c1e52-9a4b-4d0e-8c61-2b5f0a9d1e34'
const FILE_ID = 'c81d4e2e-bcf2-41e6-a9b7-0242ac130003'
const PAGE = '/api/orgs/org-a/open'

/**
 * The open-policy attempt on `PAGE`, its probe sent with `query`. The owner's sealed create answers with `issued`; `null`
 * seals no create.
 */
function attempt(
  probeId: string,
  query: Readonly<Record<string, string>>,
  issued: string | null,
): KernelInputSnapshotV1 {
  const base = stripped()
  const answer = { id: issued, state: 'open', version: 1 }
  const anchor = kx('own', 0, 'POST', '/api/orgs/org-a/things', 'owner_a', 201, answer)
  return {
    ...base,
    facts: [
      ...(issued === null ? [] : [{ ...base.facts[0]!, ...anchor }]),
      ...base.facts.map(f => {
        const moved = f.path === ROTATE ? { ...f, path: PAGE, query } : f
        return f.exchangeId === base.claims.probe ? { ...moved, exchangeId: probeId } : moved
      }),
    ] as KernelInputSnapshotV1['facts'],
    claims: { ...base.claims, probe: probeId, ...(issued === null ? {} : { anchor: 'own' }) },
  }
}
const leadsOf = (...attempts: readonly KernelInputSnapshotV1[]) =>
  selectWireLeads({
    rows: attempts.map((snapshot, i) => ({ id: `kis-${i}`, snapshot })),
    confirmed: [],
  }).leads
const keysOf = (...attempts: readonly KernelInputSnapshotV1[]): string[] =>
  leadsOf(...attempts).map(l => l.operationKey)

const PLAIN = `POST ${PAGE}`
const byDoc = attempt('p-doc', { doc_id: DOC_ID, sort: 'name' }, DOC_ID)
const byFile = attempt('p-file', { file_id: FILE_ID }, FILE_ID)

describe('PARAM: the sealed object selector is part of the operation', () => {
  test('two selectors on one path are two stored leads, and a finding on the path settles both', async t => {
    const s = await closeScan(t)
    s.seal(byDoc)
    s.seal(byFile)
    await s.close(s.open(), 'complete')
    const rows = s.leads()
    assert.deepEqual(rows.map(l => l.operationKey).toSorted(), [
      `${PLAIN}?doc_id=:id`,
      `${PLAIN}?file_id=:id`,
    ])
    assert.deepEqual(rows.map(l => l.exchangeIds[0]).toSorted(), ['p-doc', 'p-file'])
    assert.deepEqual(detailsOf(s, LEAD_EFFECT_REPLACED_EVENT), [])
    assert.equal(
      s.storage.supersedeVerificationLeadByOperation(s.runId, ORIGIN, PLAIN, 'f_1', () => true),
      2,
    )
  })

  test('CLEAN: display parameters, words, counters and unattested ids name no selector', () => {
    const queries: readonly Readonly<Record<string, string>>[] = [
      { sort: 'name' },
      { state: 'open' },
      { page: '1' },
      { doc_id: FILE_ID },
      { doc_id: DOC_ID, copy_of: DOC_ID },
    ]
    for (const query of queries)
      assert.deepEqual(keysOf(attempt('p', query, DOC_ID)), [PLAIN], JSON.stringify(query))
    assert.deepEqual(keysOf(attempt('p', { doc_id: DOC_ID }, null)), [PLAIN])
    const sorted = ['name', 'date'].map((sort, i) => attempt(`p${i}`, { sort }, DOC_ID))
    assert.deepEqual(keysOf(...sorted), [PLAIN])
  })

  test('one action stays one lead however much each of its rounds sealed', () => {
    const unsealed = attempt('p-2', { doc_id: FILE_ID }, null)
    assert.deepEqual(keysOf(byDoc, unsealed), [`${PLAIN}?doc_id=:id`])
    // The lead was stored under the plain key before the selector was sealed, so it keeps that key.
    assert.deepEqual(keysOf(unsealed, byDoc), [PLAIN])
  })

  test('a later attempt never renames an earlier one, whatever order they are sealed in', () => {
    const selections: readonly ObjectSelection[] = [
      { sent: new Set(['doc_id']), sealed: null },
      { sent: new Set(['doc_id', 'file_id']), sealed: null },
      { sent: new Set(['doc_id', 'sort']), sealed: 'doc_id' },
      { sent: new Set(['file_id']), sealed: 'file_id' },
      { sent: new Set(['sort']), sealed: null },
    ]
    const op = `${ORIGIN} ${PLAIN}`
    const operationKey = canonicalLeadOperationKey('POST', PAGE)
    const ordersOf = <T>(items: readonly T[]): readonly (readonly T[])[] =>
      items.length === 0
        ? [[]]
        : items.flatMap(first =>
            ordersOf(items.filter(i => i !== first)).map(rest => [first, ...rest]),
          )
    for (const order of ordersOf(selections)) {
      const attempts = order.map(selection => ({ op, operationKey, selection }))
      const settled = attempts.map(leadKeyReaderOf(attempts))
      attempts.forEach((_, i) => {
        const soFar = attempts.slice(0, i + 1)
        assert.deepEqual(soFar.map(leadKeyReaderOf(soFar)), settled.slice(0, i + 1))
      })
      const sealed = settled.filter((_, i) => order[i]!.sealed !== null)
      assert.equal(new Set(sealed).size, 2, 'two sealed selectors stay two leads')
    }
  })

  test('a selector sealed in a later close keeps the stored lead, its conviction and its triage', async t => {
    const s = await closeScan(t)
    s.seal(attempt('p-first', { doc_id: FILE_ID }, null))
    const { argued } = await convictPaused(s)
    const [lead] = s.leads()
    assert.ok(lead !== undefined)
    assert.deepEqual(argued, [lead.id])

    s.seal(byDoc)
    const again = await convictPaused(s)
    assert.deepEqual(again.argued, [], 'the convicted effect is not paid for twice')
    assert.equal(again.settled?.['retracted'], 0)
    assert.deepEqual(
      s.leads().map(l => l.id),
      [lead.id],
    )
    assert.deepEqual(
      convictionsOf(s).map(c => [c.leadId, c.standing.kind]),
      [[lead.id, 'standing']],
    )

    // TP twin: an action bound through another parameter is still a lead and a conviction of its own.
    s.seal(byFile)
    assert.equal((await convict(s)).argued.length, 1)
    assert.deepEqual(
      s
        .leads()
        .map(l => l.operationKey)
        .toSorted(),
      [PLAIN, `${PLAIN}?file_id=:id`],
    )
    assert.deepEqual(
      convictionsOf(s).map(c => c.standing.kind),
      ['standing', 'standing'],
    )
  })

  test('a lead the operator dismissed stays dismissed once its selector is sealed', async t => {
    const s = await closeScan(t)
    s.seal(attempt('p-first', { doc_id: FILE_ID }, null))
    await s.closePaused(s.open())
    const [lead] = s.leads()
    assert.ok(lead !== undefined)
    s.storage.setVerificationLeadDisposition(s.runId, lead.id, 'dismissed')
    s.seal(byDoc)
    assert.deepEqual((await convict(s)).argued, [])
    assert.deepEqual(
      s.leads().map(l => [l.id, l.operatorDisposition]),
      [[lead.id, 'dismissed']],
    )
  })

  test('the key reads back as it was minted, and only its own selector or the plain key covers it', () => {
    const rest = canonicalLeadOperationKey('GET', '/open?sort=name')
    const page = canonicalLeadOperationKey('POST', '/index.php?action=edit&id=7')
    const [doc, file] = [
      objectBoundOperationKey(rest, 'doc_id'),
      objectBoundOperationKey(rest, 'file_id'),
    ]
    const edit = objectBoundOperationKey(page, 'id')
    assert.deepEqual(
      [rest, doc, edit],
      ['GET /open', 'GET /open?doc_id=:id', 'POST /index.php?action=edit&id=:id'],
    )
    for (const [key, plain] of [
      [doc, rest],
      [edit, page],
    ] as const) {
      assert.equal(canonicalizeLeadOperationKey(key), key)
      assert.equal(withoutObjectSelector(key), plain)
      assert.ok(leadOperationKeyCovers(plain, key) && leadOperationKeyCovers(key, plain))
    }
    assert.equal(leadOperationKeyCovers(doc, file), false)
    assert.equal(objectBoundOperationKey(rest, null), rest)
  })
})

describe('EVENT: a replaced effect is never silent', () => {
  test('another probe in the slot leaves one event; a replay and a kept witness say what they are', async t => {
    const s = await closeScan(t)
    const input = {
      ...{ runId: s.runId, origin: ORIGIN, method: 'POST', pathTemplate: ROTATE },
      ...{ operationKey: `POST ${ROTATE}`, vulnClass: 'bola', oracle: 'tenancy_canary' },
    }
    const write = (probe: string, evidence: Readonly<Record<string, unknown>> = {}) =>
      s.storage.upsertVerificationLead({
        ...input,
        ...{ exchangeIds: [probe, 'beside'], kisSnapshotId: `kis-${probe}`, evidence },
      })
    const { id } = write('ex1')
    write('ex1')
    assert.deepEqual(detailsOf(s, LEAD_EFFECT_REPLACED_EVENT), [])
    assert.equal(write('ex2').id, id)
    const witness = {
      kind: 'sealed',
      admitClass: 'premise_gap',
      rejectCode: 'r',
      missingFact: null,
    }
    write('ex3', {
      witnessRefs: ['kis-ex3', 'kis-ex2'].map(kisSnapshotId => ({ ...witness, kisSnapshotId })),
    })
    assert.deepEqual(
      detailsOf(s, LEAD_EFFECT_REPLACED_EVENT).map(d => [
        d['leadId'],
        d['replacedProbeExchangeId'],
        d['probeExchangeId'],
        d['isStillWitness'],
      ]),
      [
        [id, 'ex1', 'ex2', false],
        [id, 'ex2', 'ex3', true],
      ],
    )
  })
})
