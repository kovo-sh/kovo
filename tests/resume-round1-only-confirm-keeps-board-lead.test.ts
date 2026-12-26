/**
 * Rung-1 (<5s, no Docker, no network, no LLM): on resume only a COMMITTED Tier 1 finding settles its operation.
 *
 * Capsules are sealed per kernel evaluation. A proof whose round 1 confirmed and whose round 2 did not (or never ran)
 * leaves a `confirmed` capsule and no finding, so a board lead on its operation is still an open question: the resumed
 * close argues it. The clean twin commits the finding through the run's own `FindingSink`, and is not argued again.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import { bindSwarmLeadPersistence } from '../src/server/engine/live-adapters.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { closeScan, onPath, REVOKE, stripped } from './helpers/close-scan.ts'
import { committedFinding } from './helpers/committed-finding.ts'
import { ROTATE } from './helpers/review-lead-premise-fixture.ts'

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

const postLead = (s: Scan, path: string): void =>
  bindSwarmLeadPersistence(
    s.storage,
    s.storage.run(s.runId),
    [],
  )({
    ...{ source: 'board_lead', workerId: 'w1', mode: 'root', area: 'src', targetArea: null },
    ...{ boardSeq: 1, attachedFrom: null },
    ...{
      route: `POST ${path}`,
      origin: null,
      routePath: path,
      oracle: ORACLE,
      text: 'No role check.',
    },
  })

/** Session 1 runs `first`, pauses; the resumed session closes complete. Returns the paths it argued. */
async function resumedArgued(
  t: TestContext,
  first: (s: Scan, session: ReturnType<Scan['open']>) => void,
): Promise<(string | null | undefined)[]> {
  const s = await closeScan(t)
  const session = s.open()
  first(s, session)
  assert.deepEqual((await s.close(session, 'budget_paused')).argued, [])
  assert.deepEqual(s.leads(), [], 'no wire lead: only the board post can be argued')
  const { argued } = await s.close(s.open(), 'complete')
  const posts = new Map(s.storage.listBoardLeads(s.runId).map(p => [p.id, p.routePath]))
  return argued.map(id => posts.get(id))
}

test('TP: a round-1-only confirm commits no finding, so its board lead is argued on resume', async t => {
  const argued = await resumedArgued(t, s => {
    s.seal(confirmedRound(ROTATE, 'r1'))
    postLead(s, ROTATE)
  })
  assert.deepEqual(argued, [ROTATE])
})

test('clean twin: the operation of a committed two-round finding is not argued again', async t => {
  const argued = await resumedArgued(t, (s, session) => {
    s.seal(confirmedRound(ROTATE, 'r1'))
    s.seal(confirmedRound(ROTATE, 'r2'))
    session.findingSink.confirm(committedFinding({ path: ROTATE, exchangeIds: ['r1', 'r2'] }))
    postLead(s, ROTATE)
  })
  assert.deepEqual(argued, [])
})

test('TP: a finding on one operation settles no other operation a single round confirmed', async t => {
  const argued = await resumedArgued(t, (s, session) => {
    s.seal(confirmedRound(ROTATE, 'r1'))
    session.findingSink.confirm(committedFinding({ path: ROTATE, exchangeIds: ['r1'] }))
    s.seal(confirmedRound(REVOKE, 'other'))
    postLead(s, ROTATE)
    postLead(s, REVOKE)
  })
  assert.deepEqual(argued, [REVOKE])
})
