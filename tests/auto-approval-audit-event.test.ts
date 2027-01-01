/**
 * Automatic Tier-3 decisions: the host's own risk floor of a request, and the run event that records who decided what. The
 * event is the whole record: nothing is written to the retired approval tables. Real store, no network.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { buildApprovalRequestFacts } from '../src/server/boundary/transport/approval-judge.ts'
import { classifyRequestMutation } from '../src/server/boundary/transport/request-admission.ts'
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { realRunStore } from './helpers/real-run-store.ts'

const ORIGIN = requireCanonicalOrigin('http://127.0.0.1:4010')
const SECRET = 'auditSecretValue0815'

test('buildApprovalRequestFacts carries the mutation classification and the host risk floor', () => {
  const body = JSON.stringify({ query: 'mutation { updateProfile(name: "qa") { id } }' })
  const headers = { 'content-type': 'application/json' }
  const request = { origin: ORIGIN, method: 'POST', pathAndQuery: '/graphql', headers }
  const graphql = buildApprovalRequestFacts({
    ...request,
    personaHandle: 'alice',
    bodyPreview: body,
    mutationKind: classifyRequestMutation({ ...request, body }).kind,
  })
  assert.equal(graphql.mutationKind, 'graphql_mutation_or_unverified')
  assert.equal(graphql.hostFloor, 'medium')
  const benign = buildApprovalRequestFacts({
    ...{ origin: ORIGIN, method: 'POST', pathAndQuery: '/api/comments', personaHandle: 'alice' },
    ...{ bodyPreview: '{"text":"benign"}', mutationKind: 'http_mutation' },
  })
  assert.equal(benign.hostFloor, 'low')
})

for (const decision of ['approved', 'denied'] as const)
  test(`an automatic decision (${decision}) is one run event, with its secrets redacted`, t => {
    const { store, events } = realRunStore(fn => t.after(fn), { runs: [{ id: 'run-a' }] })
    const run = store.run('run-a')
    const worker = store.makeWorker(run, 'investigation', run.candidates[0], 'Worker', 'Write')
    const route = `/api/items/${'long-name/'.repeat(12)}last`
    const longPath = `${route}?token=${SECRET}`
    store.recordAutoApprovalDecision(run, worker, {
      ...{ origin: ORIGIN, method: 'post', pathAndQuery: longPath, personaHandle: 'alice' },
      ...{ decision, decidedBy: 'auto-review:local-lab', riskLevel: 'medium' },
      rationale: `Sent with ${SECRET}`,
      policyNote: 'Lab address',
      secrets: [{ value: SECRET, placeholder: '[token]' }],
    })
    const kind = decision === 'approved' ? 'approval.auto_approved' : 'approval.auto_denied'
    const [recorded, ...others] = events(kind)
    assert.ok(recorded)
    assert.deepEqual(others, [])
    const { pathAndQuery, rationale, ...detail } = recorded.detail
    assert.deepEqual(detail, {
      ...{ assignmentId: worker.id, scopeRevision: run.scopeRevision, origin: ORIGIN },
      ...{ method: 'POST', personaHandle: 'alice', decidedBy: 'auto-review:local-lab' },
      ...{ riskLevel: 'medium', policyNote: 'Lab address' },
    })
    assert.ok(String(pathAndQuery).startsWith(`${route}?`), 'the whole path')
    const [listed] = store.runDetail('run-a').approvals
    assert.deepEqual([listed?.status, listed?.pathAndQuery], [decision, pathAndQuery])
    assert.ok(!`${String(pathAndQuery)}${String(rationale)}`.includes(SECRET))
    for (const table of ['approval_requests', 'approval_leases'])
      assert.equal(
        store.client.prepare(`SELECT count(*) AS n FROM ${table}`).get()?.['n'],
        0,
        table,
      )
  })
