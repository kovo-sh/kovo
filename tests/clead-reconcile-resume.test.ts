/**
 * Rung-1 (<5s, no Docker, no network, no LLM): the run close reconciles `verification_leads` with its own selection and
 * hands exactly those rows to the post-loop review.
 *
 * Every close is the real `closeRunSession` over a composed run session, the real `Store`, sealed capsules and a git
 * intake; only the attorney (the external model edge) is scripted.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { test } from 'node:test'
import {
  LEGACY_ALTERNATE_WITNESSES_KEY,
  storedWitnessSnapshotIds,
  WITNESS_REFS_EVIDENCE_KEY,
} from '../src/lead.ts'
import { canonicalLeadOperationKey } from '../src/server/core/url/lead-operation-key.ts'
import { storedFindingIdOf } from '../src/server/core/ids/finding-id.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  ACQUITS,
  closeScan,
  onPath,
  probedBy,
  provenPublic,
  REVOKE,
  stripped,
} from './helpers/close-scan.ts'
import { committedFinding } from './helpers/committed-finding.ts'
import { confirmedOf, ORIGIN, ROTATE } from './helpers/review-lead-premise-fixture.ts'

test('a budget pause persists leads unreviewed; the resumed close retracts the one proven public', async t => {
  const s = await closeScan(t)
  s.seal(stripped())
  s.seal(onPath(stripped(), REVOKE))
  const paused = await s.close(s.open(), 'budget_paused')
  assert.deepEqual(paused.argued, [], 'a budget pause has no Phase 2')
  const [decoy, kept] = [ROTATE, REVOKE].map(path =>
    s.leads().find(l => l.operationKey === `POST ${path}`)!,
  )
  assert.ok(decoy && kept)

  s.seal(provenPublic(stripped()))
  const resumed = await s.close(s.open(), 'complete')
  assert.deepEqual(resumed.argued, [kept.id], 'TP twin: the other lead is argued under its own id')
  assert.equal(resumed.settled?.['retracted'], 1)
  assert.deepEqual(
    s.leads().map(l => l.id),
    [kept.id],
  )
})

test('operator triage survives a close: dismissed is never argued, reverify_requested keeps its id', async t => {
  const s = await closeScan(t)
  s.seal(stripped())
  s.seal(onPath(stripped(), REVOKE))
  await s.close(s.open(), 'budget_paused')
  const [rotate, revoke] = [ROTATE, REVOKE].map(
    path => s.leads().find(l => l.operationKey === `POST ${path}`)!.id,
  )
  s.storage.setVerificationLeadDisposition(s.runId, rotate!, 'reverify_requested')
  s.storage.setVerificationLeadDisposition(s.runId, revoke!, 'dismissed')
  assert.deepEqual((await s.close(s.open(), 'budget_paused')).argued, [])
  const acquitAsPaused = async () => {
    s.pause()
    return ACQUITS
  }
  const acquitted = await s.close(s.open(), 'complete', acquitAsPaused)
  assert.deepEqual(acquitted.argued, [rotate])
  const again = await s.close(s.open(), 'complete', acquitAsPaused)
  assert.deepEqual(again.argued, [rotate], 'a re-verify request bypasses the cached acquittal')
  // Newer evidence refutes the re-verify request: the operator's row stays, and is not argued.
  s.seal(provenPublic(stripped()))
  assert.deepEqual((await s.close(s.open(), 'complete')).argued, [])
  assert.deepEqual(
    new Map(s.leads().map(l => [l.id, l.operatorDisposition])),
    new Map([
      [rotate, 'reverify_requested'],
      [revoke, 'dismissed'],
    ]),
  )
})

test('an alternate witness a later session adds is persisted with its own provenance', async t => {
  const s = await closeScan(t)
  const own = s.seal(stripped())
  await s.close(s.open(), 'budget_paused')
  const [first] = s.leads()
  const alternate = s.seal(probedBy(stripped(), 'editor_a'))
  await s.close(s.open(), 'budget_paused')
  const [second] = s.leads()
  assert.equal(second!.id, first!.id)
  assert.equal(second!.attemptCount, 2)
  assert.deepEqual(storedWitnessSnapshotIds(second!.evidence), [own, alternate])
  const refs = second!.evidence[WITNESS_REFS_EVIDENCE_KEY] as Record<string, unknown>[]
  for (const ref of refs)
    assert.deepEqual([ref['kind'], ref['admitClass']], ['sealed', first!.admitClass])
  await s.close(s.open(), 'budget_paused')
  assert.deepEqual(s.leads(), [second], 'an unchanged close writes nothing')
})

test('only a session standing on the run settles its leads', async t => {
  const stopped = async (deadline: 'ahead' | 'passed') => {
    const s = await closeScan(t)
    s.seal(stripped())
    const session = s.open(deadline)
    s.storage.command({ requestId: randomUUID(), runId: s.runId, action: 'stop' })
    const { argued, settled } = await s.close(session, null)
    return { argued: argued.length, settled: settled !== null }
  }
  assert.deepEqual(await stopped('passed'), { argued: 1, settled: true })
  assert.deepEqual(await stopped('ahead'), { argued: 0, settled: true })
})

test('a run stopped before its deadline keeps its leads; a paused or replaced session settles none', async t => {
  const after = async (...actions: ('pause' | 'resume' | 'stop')[]) => {
    const s = await closeScan(t)
    s.seal(stripped())
    const session = s.open('ahead')
    for (const action of actions)
      s.storage.command({ requestId: randomUUID(), runId: s.runId, action })
    const { argued, settled } = await s.close(session, null)
    return { argued: argued.length, settled: settled !== null, leads: s.leads().length }
  }
  const nothing = { argued: 0, settled: false, leads: 0 }
  assert.deepEqual(await after('stop'), { argued: 0, settled: true, leads: 1 })
  assert.deepEqual(await after('pause'), nothing, 'a resume settles them')
  assert.deepEqual(await after('pause', 'resume'), nothing, 'the newer session owns the run')
  assert.deepEqual(await after('pause', 'resume', 'stop'), nothing, 'the newer session was stopped')
})

test('an early stop argues nothing when the deadline passes while the close reads the evidence', async t => {
  const s = await closeScan(t)
  s.seal(stripped())
  s.seal(onPath(stripped(), REVOKE))
  const session = s.open('ahead')
  s.storage.command({ requestId: randomUUID(), runId: s.runId, action: 'stop' })
  // Each look at the clock is 200 ms later, so the reading lets the event loop turn after its first capsule.
  let elapsed = performance.now()
  t.mock.method(performance, 'now', () => (elapsed += 200))
  let settledBefore: number | null = null
  setImmediate(() => {
    settledBefore = s.leads().length
    t.mock.method(Date, 'now', () => session.deadlineMs + 1)
  })
  const { argued, settled } = await s.close(session, null)
  assert.equal(settledBefore, 0, 'the deadline passed before the leads were settled')
  assert.deepEqual([argued, settled !== null, s.leads().length], [[], true, 2])
})

test('an unreadable capsule argues nothing and erases nothing', async t => {
  const s = await closeScan(t)
  s.seal(stripped())
  await s.close(s.open(), 'budget_paused')
  const before = s.leads()
  assert.equal(before.length, 1)
  const broken = s.seal(onPath(stripped(), REVOKE))
  s.storage.client
    .prepare('UPDATE kernel_input_snapshots SET snapshot_json = ? WHERE id = ?')
    .run('{not json', broken)
  const { argued, settled } = await s.close(s.open(), 'complete')
  assert.deepEqual([argued, settled?.['unreadableSnapshots'], settled?.['retracted']], [[], 1, 0])
  assert.deepEqual(s.leads(), before)
})

test('a resumed session hydrates committed findings: their capsules lend the opId', async t => {
  const s = await closeScan(t)
  assert.deepEqual(s.open().confirmedOperations.operations(), [])
  const gql = stripped()
  const opId = 'gql:mutation:rotateKey'
  const query = 'mutation rotateKey { rotateKey { id } }'
  s.seal({
    ...confirmedOf(gql),
    opId,
    facts: gql.facts.map(f =>
      f.path === ROTATE
        ? { ...f, path: '/graphql', requestBody: { query, operationName: 'rotateKey' } }
        : f,
    ),
  } as KernelInputSnapshotV1)
  // A confirmed round no finding cites: its operation stays open.
  const uncommitted = onPath(stripped(), REVOKE)
  s.seal({
    ...confirmedOf(uncommitted),
    facts: uncommitted.facts.map(f => ({ ...f, exchangeId: `lone-${f.exchangeId}` })),
    claims: { ...uncommitted.claims, probe: `lone-${uncommitted.claims.probe}` },
  } as KernelInputSnapshotV1)
  s.open().findingSink.confirm(
    committedFinding({ path: '/graphql', opId, exchangeIds: [gql.claims.probe!] }),
  )
  const superseded = s.storage.upsertVerificationLead({
    ...{ runId: s.runId, origin: ORIGIN, method: 'GET', pathTemplate: '/api/files/:id' },
    ...{ operationKey: 'GET /api/files/:id', vulnClass: 'bola', oracle: 'bola' },
  })
  const { runId, method, pathTemplate } = superseded
  const proved = canonicalLeadOperationKey(method, pathTemplate)
  const settled = s.storage.supersedeVerificationLeadByOperation(
    ...([runId, ORIGIN, proved, storedFindingIdOf({ id: 'finding-1' }), () => true] as const),
  )
  assert.equal(settled, 1)
  const session = s.open()
  const operations = session.confirmedOperations.operations()
  assert.deepEqual(
    operations.map(o => [o.operationKey, o.vulnClass]),
    [
      [`POST /graphql#${opId}`, 'intra_tenant_rbac_bfla'],
      ['GET /api/files/:id', 'bola'],
    ],
    'a capsule no finding cites confirms nothing',
  )
  assert.equal(session.graph.trace.get('seam.lead.confirmed_observed'), 2)
})

test('an acquittal is durable while a sibling still argues, and is recorded once', async t => {
  const s = await closeScan(t)
  s.seal(stripped())
  s.seal(onPath(stripped(), REVOKE))
  let durableMidPass = 0
  let calls = 0
  const { argued } = await s.close(s.open(), 'complete', async (_brief, signal) => {
    calls += 1
    if (calls === 1) return ACQUITS
    while (s.abstained().length === 0 && !signal.aborted)
      await new Promise(resolve => setImmediate(resolve))
    durableMidPass = s.abstained().filter(e => e.detail['acquittalKey'] !== null).length
    s.pause()
    return { kind: 'no_verdict', detail: 'scripted fault' }
  })
  assert.equal(argued.length, 2)
  assert.equal(durableMidPass, 1)
  assert.deepEqual(new Set(s.abstained().map(e => e.detail['leadId'])), new Set(argued))
  assert.equal(s.abstained().length, 2)
  // The resumed close argues only the case that was never acquitted.
  assert.deepEqual((await s.close(s.open(), 'complete')).argued, [argued[1]])
})

test('witness evidence decodes typed and legacy rows, and refuses a malformed one', () => {
  const ref = {
    ...{ kind: 'sealed', kisSnapshotId: 'k1', admitClass: 'premise_gap' },
    ...{ rejectCode: 'missing_victim_canary', missingFact: null },
  }
  const typed = (refs: unknown) => storedWitnessSnapshotIds({ [WITNESS_REFS_EVIDENCE_KEY]: refs })
  assert.deepEqual(typed([ref, { ...ref, kisSnapshotId: 'k2' }]), ['k1', 'k2'])
  assert.deepEqual(typed([{ kind: 'explore', probeExchangeId: 'x', denialExchangeIds: [] }]), [])
  assert.equal(typed([ref, { ...ref, admitClass: 'refuted' }]), null)
  assert.deepEqual(storedWitnessSnapshotIds({ [LEGACY_ALTERNATE_WITNESSES_KEY]: ['k2'] }), ['k2'])
  assert.deepEqual(storedWitnessSnapshotIds({}), [])
  assert.equal(storedWitnessSnapshotIds({ [LEGACY_ALTERNATE_WITNESSES_KEY]: [7] }), null)
})
