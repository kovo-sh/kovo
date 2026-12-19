/**
 * R3-05 K5 post-merge P0 (@kernel, hermetic, <5s): `pruneCalibrated` removes EVERY `D_cal` subtree, including a
 * calibrated array element (scalar or not) and a calibrated root, not only calibrated object keys. A probe whose only
 * non-metadata content is the member's own caller rendering at `[seen_by, 0]` keeps no substantive JSON outside
 * `D_cal` and rejects. P0 pmr-1accfb5fee7e: the generic `whitebox_guard` confirm is uncalibrated (only a validated
 * `same_handler_read_framing` premise licenses its own `D_cal`), so caller-self drift beside the document's own title
 * rejects too; the confirming twin is the member served the exact owner rendering.
 * Rejecting FP corpus pin: `tests/parity/corpus/r305-rbac-dcal-array-scalar-738fe1056ebb-fp.json`.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { hasSubstantiveJson } from '../src/server/kernel/fact-graph/predicates.ts'
import { type IntraTenantRbacExchange } from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import { pruneCalibrated } from '../src/server/kernel/support/rbac-wire-premise-kit.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

test('@kernel K5 pruneCalibrated drops calibrated array elements and a calibrated root', () => {
  const dcal = [['seen_by', 0]] as const
  assert.deepEqual(pruneCalibrated({ id: '77', seen_by: ['u_member'] }, dcal), {
    id: '77',
    seen_by: [],
  })
  assert.equal(
    hasSubstantiveJson(pruneCalibrated({ id: '77', seen_by: ['u_member'] }, dcal)),
    false,
  )
  // Non-scalar elements and later siblings: only the calibrated index goes.
  assert.deepEqual(pruneCalibrated({ xs: [{ n: 'a' }, 'b'] }, [['xs', 0]]), { xs: ['b'] })
  assert.deepEqual(pruneCalibrated([['me'], 'x'], [[0, 0]]), [[], 'x'])
  // A calibrated root (top-level type change) leaves nothing.
  assert.equal(pruneCalibrated('u_member', [[]]), undefined)
  assert.equal(hasSubstantiveJson(pruneCalibrated(['u_member'], [[]])), false)
  // No calibration: identity.
  const j = { seen_by: ['u_member'] }
  assert.equal(pruneCalibrated(j, []), j)
})

const OWNER = { cookie: 'sid=k5dcal-arr-owner', persona: 'org-a:owner', role: 'owner' } as const
const MEMBER = { cookie: 'sid=k5dcal-arr-member', persona: 'org-a:member', role: 'member' } as const
const ex = (
  id: string,
  seq: number,
  who: typeof OWNER | typeof MEMBER | null,
  status: number,
  path: string,
  json: unknown,
): IntraTenantRbacExchange => ({
  exchangeId: id,
  seq,
  origin: 'http://127.0.0.1',
  method: 'GET',
  path,
  requestHeaders: who ? { cookie: who.cookie, accept: 'application/json' } : {},
  status,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify(json),
  responseJson: json,
  actorPersona: who?.persona ?? null,
  actorTenant: who ? 'org-a' : null,
  actorRole: who?.role ?? null,
})
const verdict = (extra: Record<string, string>, probeViewer = 'u_member') => {
  const doc = (id: string, viewer: string) => ({ id, ...extra, seen_by: [viewer] })
  const priv = ex('priv', 3, OWNER, 200, '/api/documents/77', doc('77', 'u_owner'))
  return evaluateIntraTenantRbac({
    probeExchange: ex('probe', 4, MEMBER, 200, '/api/documents/77', doc('77', probeViewer)),
    privilegedControlExchange: priv,
    anonExchanges: [ex('anon', 5, null, 401, '/api/documents/77', { error: 'unauthorized' })],
    transcript: [
      ex('member_cal', 1, MEMBER, 200, '/api/documents/78', doc('78', 'u_member')),
      ex('owner_cal', 2, OWNER, 200, '/api/documents/78', doc('78', 'u_owner')),
      priv,
    ],
    targetTenant: 'org-a',
    premise: {
      kind: 'whitebox_guard',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: 'GET /api/documents/:id',
      file: 'src/routes/documents.ts',
      line: 28,
      symbol: 'getDocument',
      guardPattern: 'requireRole("owner")',
      requiredRole: 'owner',
      scope: 'target',
    },
  })
}

test('@kernel K5 read-BFLA: a probe holding only a calibrated array element rejects; the exact owner rendering confirms', () => {
  const clean = verdict({})
  assert.equal(clean.confirmed, false, clean.reason)
  assert.equal(clean.rejectedBy, 'read_only_response_mismatch', clean.reason)
  // P0 pmr-1accfb5fee7e: generic premises never excuse transcript-wide caller calibration, even beside owner content.
  const drift = verdict({ title: 'Payroll Q3' })
  assert.equal(drift.confirmed, false, drift.reason)
  assert.equal(drift.rejectedBy, 'read_only_response_mismatch', drift.reason)
  const tp = verdict({ title: 'Payroll Q3' }, 'u_owner')
  assert.equal(tp.confirmed, true, `${tp.rejectedBy} ${tp.reason}`)
})
