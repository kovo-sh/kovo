/**
 * Rung-1 (no Docker, no network, no model): a finding closes a lead only on the operation it proved, and the stored row,
 * the selection of the same session and the selection of a resumed run give one answer. Real run session, sink, store and
 * selector; only the reviewer is scripted.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { canonicalLeadOperationKey } from '../src/server/core/url/lead-operation-key.ts'
import { priorConfirmedOperationsOf } from '../src/server/orchestration/run-session-leads.ts'
import {
  selectWireLeads,
  type LedgerOperation,
  type SealedKisRow,
} from '../src/server/verify/leads/lead-admission.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { closeScan, onPath, stripped } from './helpers/close-scan.ts'
import { committedFinding } from './helpers/committed-finding.ts'
import { ORIGIN, ROTATE } from './helpers/review-lead-premise-fixture.ts'

type Method = 'GET' | 'POST'
type Target = readonly [method: Method, pathAndQuery: string]

interface Case {
  readonly name: string
  readonly finding: Target
  readonly lead: Target
  /** The templates the endpoint inventory holds before the finding is confirmed. */
  readonly inventory?: readonly string[]
  readonly answer: 'open' | 'closed'
}

const EDIT = '/index.php?action=edit'

const CASES: readonly Case[] = [
  {
    name: 'action: a lead without one does not say which it ran',
    ...{ finding: ['POST', EDIT], lead: ['POST', '/index.php'] },
    ...{ inventory: ['/index.php'], answer: 'open' },
  },
  {
    name: 'action: a finding without one proved no named action',
    ...{ finding: ['POST', '/index.php'], lead: ['POST', EDIT] },
    ...{ inventory: ['/index.php'], answer: 'open' },
  },
  {
    name: 'action: another one',
    ...{ finding: ['POST', EDIT], lead: ['POST', '/index.php?action=view'] },
    ...{ inventory: ['/index.php'], answer: 'open' },
  },
  {
    name: 'action: none on either side',
    ...{ finding: ['POST', '/index.php'], lead: ['POST', '/index.php'] },
    ...{ inventory: ['/index.php'], answer: 'closed' },
  },
  {
    name: 'action: the same one on another object',
    ...{ finding: ['POST', `${EDIT}&id=7`], lead: ['POST', `${EDIT}&id=8`] },
    ...{ inventory: ['/index.php'], answer: 'closed' },
  },
  {
    name: 'action: the object is named by the finding alone',
    ...{ finding: ['POST', `${EDIT}&id=7`], lead: ['POST', EDIT] },
    ...{ inventory: ['/index.php'], answer: 'closed' },
  },
  {
    name: 'action: the option of a plain path is none',
    ...{ finding: ['GET', '/items/9'], lead: ['GET', '/items/7?sort=asc'] },
    ...{ inventory: ['/items/:id'], answer: 'closed' },
  },
  {
    name: 'letter case: two spellings, the inventory has the one of the lead',
    ...{ finding: ['POST', '/api/Keys/rotate'], lead: ['POST', '/api/keys/rotate'] },
    ...{ inventory: ['/api/keys/rotate'], answer: 'open' },
  },
  {
    name: 'letter case: two spellings, the inventory has the one of the finding',
    ...{ finding: ['POST', '/api/Keys/rotate'], lead: ['POST', '/api/keys/rotate'] },
    ...{ inventory: ['/api/Keys/rotate'], answer: 'open' },
  },
  {
    name: 'letter case: one spelling, the inventory has another',
    ...{ finding: ['POST', '/api/Keys/rotate'], lead: ['POST', '/api/Keys/rotate'] },
    ...{ inventory: ['/api/keys/rotate'], answer: 'closed' },
  },
  {
    name: 'path parameter: another route of the object',
    ...{ finding: ['POST', '/orgs/42/members'], lead: ['POST', '/orgs/43/billing'] },
    ...{ inventory: ['/orgs/:orgId/members', '/orgs/:orgId/billing'], answer: 'open' },
  },
  {
    name: 'path parameter: another object of the route',
    ...{ finding: ['POST', '/orgs/42/members'], lead: ['POST', '/orgs/43/members'] },
    ...{ inventory: ['/orgs/:orgId/members'], answer: 'closed' },
  },
  {
    name: 'word beside an id: another method',
    ...{ finding: ['GET', '/reports/42/render'], lead: ['POST', '/reports/undefined/render'] },
    ...{ inventory: ['/reports/:id/render'], answer: 'open' },
  },
  {
    name: 'word beside an id: another number of segments',
    ...{ finding: ['POST', '/reports/42/render'], lead: ['POST', '/reports/undefined'] },
    ...{ inventory: ['/reports/:id/render'], answer: 'open' },
  },
  {
    name: 'word beside an id: the lead has the word',
    ...{ finding: ['POST', '/reports/42/render'], lead: ['POST', '/reports/undefined/render'] },
    ...{ inventory: ['/reports/:id/render'], answer: 'closed' },
  },
  {
    name: 'word beside an id: the finding has the word',
    ...{ finding: ['POST', '/reports/undefined/render'], lead: ['POST', '/reports/42/render'] },
    ...{ inventory: ['/reports/:id/render'], answer: 'closed' },
  },
  {
    name: 'nothing in the inventory: the finding adds its own row',
    ...{ finding: ['POST', '/orgs/42/members'], lead: ['POST', '/orgs/43/members'] },
    answer: 'closed',
  },
]

/** The rejected role attempt, sent to `target`. */
function attemptOn([method, pathAndQuery]: Target): KernelInputSnapshotV1 {
  const [path = '', search = ''] = pathAndQuery.split('?')
  const query = Object.fromEntries(new URLSearchParams(search))
  const moved = onPath(stripped(), path)
  return {
    ...moved,
    facts: moved.facts.map((f, i) =>
      stripped().facts[i]!.path === ROTATE ? { ...f, method, query } : f,
    ),
  }
}

/** Session 1 saves a lead on each of `leads`; session 2 confirms `finding` and closes. */
async function scan(
  t: TestContext,
  finding: Target,
  leads: readonly Target[],
  inventory: readonly string[] = [],
) {
  const s = await closeScan(t)
  const rows: readonly SealedKisRow[] = leads.map(lead => {
    const snapshot = attemptOn(lead)
    return { id: s.seal(snapshot), snapshot }
  })
  await s.close(s.open(), 'budget_paused')
  const stored = rows.map(row => s.leads().find(l => l.kisSnapshotId === row.id)!)
  assert.ok(
    stored.every(l => l !== undefined && l.supersededByFindingId === null),
    'each lead is saved open',
  )
  const { scopeRevision } = s.storage.run(s.runId)
  const [method, path] = finding
  for (const pathTemplate of inventory)
    s.storage.upsertEndpoint({
      ...{ runId: s.runId, scopeRevision, origin: ORIGIN, method, pathTemplate },
      source: 'surface_probe',
    })

  const session = s.open()
  const { findingId } = session.findingSink.confirm(
    committedFinding({ method, path, exchangeIds: ['elsewhere'] }),
  )
  const admits = (confirmed: readonly LedgerOperation[]) => {
    const admitted = new Set(selectWireLeads({ rows, confirmed }).leads.map(l => l.kisSnapshotId))
    return rows.map(row => (admitted.has(row.id) ? 'open' : 'closed'))
  }
  const byId = new Map(s.leads().map(l => [l.id, l.supersededByFindingId]))
  const answers = {
    row: stored.map(l => {
      const by = byId.get(l.id)
      assert.ok(by === null || by === findingId)
      return by === null ? 'open' : 'closed'
    }),
    live: admits(session.confirmedOperations.operations()),
    resumed: admits(priorConfirmedOperationsOf(s.storage, s.runId)),
  }
  const { argued } = await s.close(session, 'complete')
  return { answers, argued: stored.map(l => argued.includes(l.id)) }
}

describe('a finding closes a lead by one rule, wherever it is asked', () => {
  for (const { name, finding, lead, inventory, answer } of CASES)
    test(`${answer}: ${name}`, async t => {
      const { answers, argued } = await scan(t, finding, [lead], inventory)
      assert.deepEqual(answers, { row: [answer], live: [answer], resumed: [answer] })
      assert.deepEqual(argued, [answer === 'open'], 'only an open lead is argued at the close')
    })
})

test('a resumed run takes what the finding proved, never the wider lead it replaced', async t => {
  const { answers, argued } = await scan(
    t,
    ['POST', '/reports/undefined/render'],
    [
      ['POST', '/reports/42/render'],
      ['POST', '/reports/export/render'],
    ],
    ['/reports/:id/render'],
  )
  const each = ['closed', 'open']
  assert.deepEqual(answers, { row: each, live: each, resumed: each })
  assert.deepEqual(argued, [false, true])
})

test('a resumed run keeps the protocol operation the receipt lacks, from the lead the finding replaced', async t => {
  const s = await closeScan(t)
  const opId = 'gql:mutation:rotateKey'
  const on = canonicalLeadOperationKey('POST', '/graphql', opId)
  const saved = s.storage.upsertVerificationLead({
    ...{ runId: s.runId, origin: ORIGIN, method: 'POST', pathTemplate: '/graphql' },
    ...{ operationKey: on, vulnClass: 'bfla', oracle: 'bfla' },
  })
  const session = s.open()
  const { findingId } = session.findingSink.confirm(
    committedFinding({ path: '/graphql', opId, exchangeIds: ['elsewhere'], vulnClass: 'bfla' }),
  )
  assert.deepEqual(
    s.leads().map(l => [l.id, l.supersededByFindingId]),
    [[saved.id, findingId]],
  )
  const keys = priorConfirmedOperationsOf(s.storage, s.runId).map(o => o.operationKey)
  assert.deepEqual(keys, ['POST /graphql', on])
})
