/**
 * Rung-1 (<5s, no Docker, no network, no LLM): at the pre-close only a COMMITTED Tier 1 finding covers its operation.
 *
 * Capsules are sealed per kernel evaluation. A proof whose round 1 confirmed and whose round 2 was left an
 * open policy commits no finding, so the round-2 rejection is still a review lead. The clean twin commits the finding through
 * the run's own `FindingSink`, and its operation opens no lead; an object round 2 proved public opens none either.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { closeScan, onPath, provenPublic, REVOKE, stripped } from './helpers/close-scan.ts'
import { committedFinding } from './helpers/committed-finding.ts'
import { confirmedOf, ROTATE } from './helpers/review-lead-premise-fixture.ts'

type Scan = Awaited<ReturnType<typeof closeScan>>

/** One sealed round on `path` whose probe exchange is `probe`, left an open policy unless `confirmed`. */
const round = (
  path: string,
  probe: string,
  outcome: KernelInputSnapshotV1['outcome'],
): KernelInputSnapshotV1 => {
  const s = onPath(stripped(), path)
  const renamed = (id: string) => (id === s.claims.probe ? probe : id)
  return {
    ...(outcome === 'confirmed' ? confirmedOf(s) : s),
    facts: s.facts.map(f => ({ ...f, exchangeId: renamed(f.exchangeId) })),
    claims: { ...s.claims, probe, transcript: s.claims.transcript?.map(renamed) ?? null },
  } as KernelInputSnapshotV1
}

/** One session runs `work` and closes complete: the operations of its open leads, and how many of them were argued. */
async function closed(
  t: TestContext,
  work: (s: Scan, session: ReturnType<Scan['open']>) => void,
): Promise<{ readonly leads: readonly string[]; readonly argued: number }> {
  const s = await closeScan(t)
  const session = s.open()
  work(s, session)
  const { argued } = await s.close(session, 'complete')
  return { leads: s.leads().map(l => l.operationKey), argued: argued.length }
}

test('TP: round 1 confirmed, round 2 was an open policy, no finding: the wire lead is argued', async t => {
  const got = await closed(t, s => {
    s.seal(round(ROTATE, 'r1', 'confirmed'))
    s.seal(round(ROTATE, 'r2', 'rejected'))
  })
  assert.deepEqual(got, { leads: [`POST ${ROTATE}`], argued: 1 })
})

test('clean twin: a committed finding covers its operation, never a sibling one round confirmed', async t => {
  const got = await closed(t, (s, session) => {
    s.seal(round(ROTATE, 'r1', 'confirmed'))
    s.seal(round(ROTATE, 'r2', 'confirmed'))
    s.seal(round(ROTATE, 'late', 'rejected'))
    session.findingSink.confirm(committedFinding({ path: ROTATE, exchangeIds: ['r1', 'r2'] }))
    s.seal(round(REVOKE, 'other-1', 'confirmed'))
    s.seal(round(REVOKE, 'other-2', 'rejected'))
  })
  assert.deepEqual(got, { leads: [`POST ${REVOKE}`], argued: 1 })
})

test('clean twin: a round 2 that recorded an anonymous serve of the object opens no lead', async t => {
  const got = await closed(t, s => {
    s.seal(round(ROTATE, 'r1', 'confirmed'))
    s.seal(provenPublic(round(ROTATE, 'r2', 'rejected')))
  })
  assert.deepEqual(got, { leads: [], argued: 0 })
})
