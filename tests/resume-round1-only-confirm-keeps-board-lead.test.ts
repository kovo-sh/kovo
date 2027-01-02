/**
 * Rung-1 (<5s, no Docker, no network, no LLM): on resume only a COMMITTED Tier 1 finding settles its operation.
 *
 * Capsules are sealed per kernel evaluation. A proof whose round 1 confirmed and whose round 2 did not (or never ran)
 * leaves a `confirmed` capsule and no finding, so its operation is still an open question on resume. The clean twin commits
 * the finding through the run's own `FindingSink`, and the resumed session holds its operation as proved.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import { canonicalLeadOperationKey } from '../src/server/core/url/lead-operation-key.ts'
import { confirmationCovers } from '../src/server/verify/leads/confirmed-operation.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { closeScan, onPath, REVOKE, stripped } from './helpers/close-scan.ts'
import { committedFinding } from './helpers/committed-finding.ts'
import { ROTATE } from './helpers/review-lead-premise-fixture.ts'
import { sealedClaim } from './helpers/sealed-claim.ts'

type Scan = Awaited<ReturnType<typeof closeScan>>
const ORACLE = 'intra_tenant_rbac'

/** One sealed round the kernel confirmed on `path`; its probe exchange is `probe`. */
const confirmedRound = (path: string, probe: string): KernelInputSnapshotV1 => {
  const s = onPath(stripped(), path)
  return {
    ...s,
    outcome: 'confirmed',
    facts: s.facts.map(f => (f.exchangeId === s.claims.probe ? { ...f, exchangeId: probe } : f)),
    claims: { ...s.claims, probe },
  } as KernelInputSnapshotV1
}

/** Session 1 runs `first`, pauses; returns which of the two operations the resumed session holds as proved. */
async function resumedProved(
  t: TestContext,
  first: (s: Scan, session: ReturnType<Scan['open']>) => void,
): Promise<readonly string[]> {
  const s = await closeScan(t)
  const session = s.open()
  first(s, session)
  assert.deepEqual((await s.close(session, 'budget_paused')).argued, [])
  assert.deepEqual(s.leads(), [], 'a confirmed capsule opens no lead')
  const proved = s.open().confirmedOperations.operations()
  return [ROTATE, REVOKE].filter(path =>
    proved.some(c =>
      confirmationCovers(
        c,
        { origin: c.origin, operationKey: canonicalLeadOperationKey('POST', path) },
        sealedClaim(ORACLE),
      ),
    ),
  )
}

test('TP: a round-1-only confirm commits no finding, so its operation stays open on resume', async t => {
  const proved = await resumedProved(t, s => {
    s.seal(confirmedRound(ROTATE, 'r1'))
  })
  assert.deepEqual(proved, [])
})

test('clean twin: the operation of a committed two-round finding is held as proved on resume', async t => {
  const proved = await resumedProved(t, (s, session) => {
    s.seal(confirmedRound(ROTATE, 'r1'))
    s.seal(confirmedRound(ROTATE, 'r2'))
    session.findingSink.confirm(committedFinding({ path: ROTATE, exchangeIds: ['r1', 'r2'] }))
  })
  assert.deepEqual(proved, [ROTATE])
})

test('TP: a finding on one operation settles no other operation a single round confirmed', async t => {
  const proved = await resumedProved(t, (s, session) => {
    s.seal(confirmedRound(ROTATE, 'r1'))
    session.findingSink.confirm(committedFinding({ path: ROTATE, exchangeIds: ['r1'] }))
    s.seal(confirmedRound(REVOKE, 'other'))
  })
  assert.deepEqual(proved, [ROTATE])
})
