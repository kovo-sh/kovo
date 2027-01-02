/**
 * Rung 1 (hermetic, `$0`): the streaming Tier 2 review reads what the run recorded since its last reading, never the whole
 * run again, and sees exactly what a whole reading sees.
 *   1. after every step of a scan (attempts, writes, forks, a flip, a pruned row, an unreadable capsule) the evidence read
 *      over one history equals a fresh `readRunEvidence`, down to what each open lead is reviewed on;
 *   2. no capsule and no exchange is read twice, by the evidence or by the real coordinator, and a reading that threw is
 *      taken up where it stopped;
 *   3. an evidence with no history of its own keeps nothing past `release`;
 *   4. a fact sealed into many capsules is one object, so it is parsed once across capsules and passes, while the same
 *      exchange under another persona or header, or on another universe, stays a fact of its own;
 *   5. settling one operation at a time picks the leads, and builds the briefs, of one call over all of them;
 *   6. a pass lets the event loop turn: what is sealed meanwhile gets the next pass, and a stop, a confirmation or a spent
 *      budget between two steps opens no further review.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import {
  createRunEvidenceHistory,
  readRunEvidence,
  type RunEvidence,
  type RunEvidenceStore,
} from '../src/server/orchestration/run-evidence.ts'
import { reviewChoicesByOperation } from '../src/server/orchestration/review-choices-by-operation.ts'
import {
  acquittedKeysOf,
  convictedKeysOf,
  judgedRoutesOf,
  observedDenialsReaderOf,
  reviewChoicesOf,
  sealedEffectsOf,
} from '../src/server/orchestration/run-session-judged.ts'
import { reconcileOpenLeads } from '../src/server/orchestration/run-session-leads.ts'
import type { RunSession } from '../src/server/orchestration/run-session.ts'
import {
  createStreamingTier2Coordinator,
  TIER2_STREAM_FAULT_EVENT,
} from '../src/server/orchestration/streaming-tier2-coordinator.ts'
import { perFact } from '../src/server/verify/policy-corroboration/per-fact-memo.ts'
import { prepare } from '../src/server/verify/policy-corroboration/prepared-pass.ts'
import { responseLeavesOf } from '../src/server/verify/policy-corroboration/wire-facts.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  closeScan,
  onPath,
  probedBy,
  provenPublic,
  REVOKE,
  stripped,
  type RecordedHit,
} from './helpers/close-scan.ts'
import { committedFinding } from './helpers/committed-finding.ts'
import { backendOf, scripted, type Scan } from './helpers/post-loop-close.ts'
import {
  kx,
  LIST,
  ORIGIN,
  PERSONAS,
  rejectedAs,
  ROTATE,
} from './helpers/review-lead-premise-fixture.ts'

const EDGES = { backend: backendOf(() => ''), profiles: [] }
const HEAD_SHA = 'a'.repeat(40)
const INVITE = '/api/orgs/org-a/invites/send'
const ROUTES = [LIST, `${LIST}/{keyId}`, ROTATE, REVOKE, INVITE].flatMap(path =>
  ['GET', 'POST'].map(method => {
    const pathTemplate = path.replace('org-a', '{orgId}')
    return { method, pathTemplate, origin: ORIGIN, routeKey: `${method} ${pathTemplate}` }
  }),
)

const hit = (
  who: string | null,
  method: string,
  path: string,
  status: number,
  over: Partial<RecordedHit> = {},
): RecordedHit => ({
  ...{ who, method, path, status },
  response: status === 200 ? '{"id":"k1","label":"nightly"}' : '{"error":"forbidden"}',
  ...over,
})

async function openScan(t: TestContext) {
  const s = await closeScan(t)
  const session = Object.assign(s.open('ahead', undefined, EDGES), {
    ...{ routes: ROUTES, personas: PERSONAS },
  })
  return { s, session }
}

/** The run's own store behind its evidence port, noting what is asked of it; `readBody` may stand in a failing disk. */
function observed(
  { storage }: Scan,
  readBody: (read: () => string | null) => string | null = read => read(),
) {
  const seen = { capsules: [] as string[], exchanges: [] as string[] }
  const port: RunEvidenceStore = {
    findingsRepo: storage.findingsRepo,
    readBlob: (...args) => storage.readBlob(...args),
    listKernelInputSnapshots: (...args) => {
      const listed = storage.listKernelInputSnapshots(...args)
      seen.capsules.push(...listed.map(r => r.id))
      return listed
    },
    getExchange: (runId, id) => {
      seen.exchanges.push(id)
      return storage.getExchange(runId, id)
    },
    createKisExchangeReader: runId => {
      const reader = storage.createKisExchangeReader(runId)
      return { ...reader, read: sha256 => readBody(() => reader.read(sha256)) }
    },
  }
  return { port, seen }
}

/** Everything a reading decides on, and what each open lead is reviewed on. */
function readingOf(session: RunSession, s: Scan, evidence: RunEvidence) {
  const capsuleIds = s.storage.listKernelInputSnapshots(s.runId).map(r => r.id)
  const wire = evidence.wire()
  const snapshots = capsuleIds.map(kisSnapshotId => evidence.snapshotOf({ kisSnapshotId }))
  const exchanges = wire.map(r => evidence.readExchange(r.id))
  const open = reconcileOpenLeads(session.graph, session.run, evidence)
  const routes = judgedRoutesOf(session)
  const observedDenialsOf = observedDenialsReaderOf(session, evidence, routes)
  const { leads, duplicates, settledChoices } = reviewChoicesOf(
    session,
    { evidence, routes, observedDenialsOf },
    open,
    HEAD_SHA,
  )
  return {
    ...{ sealed: evidence.sealed(), wire, snapshots, exchanges, open, leads, duplicates },
    // Per exchange: the flips its own universe saw, and every flip at once.
    flips: exchanges.flatMap(f => (f === null ? [] : [evidence.authority.flips([f])])),
    pooledFlips: exchanges.flatMap(f =>
      f === null ? [] : [evidence.authority.flips([{ ...f, exchangeId: '' }])],
    ),
    denials: open.map(observedDenialsOf),
    choices: [...settledChoices.values()],
    forkScoped: evidence.forkScoped(),
  }
}

describe('1. a reading over the history equals a whole one', () => {
  test('after every step of a scan', async t => {
    const { s, session } = await openScan(t)
    const history = createRunEvidenceHistory([])
    const read = (over?: () => typeof history) => {
      const evidence = readRunEvidence(
        session.graph,
        s.runId,
        session.confirmedOperations,
        () => [],
        ...(over === undefined ? [] : [over]),
      )
      try {
        return readingOf(session, s, evidence)
      } finally {
        evidence.release()
      }
    }
    const agree = (step: string) => {
      const incremental = read(() => history)
      assert.deepEqual(incremental, read(), step)
      return incremental
    }

    const empty = agree('nothing recorded')
    assert.deepEqual([empty.wire.length, empty.open.length], [0, 0])

    s.record([hit('member_a', 'GET', LIST, 403), hit('owner_a', 'GET', LIST, 200)])
    s.seal(stripped())
    const first = agree('a first attempt')
    assert.equal(first.leads.length, 1)
    assert.ok(first.denials[0]!.length > 0, 'the lead is shown a sibling denial')

    s.record([hit('owner_a', 'POST', REVOKE, 200, { forkId: 'fork-1', request: '{"id":"k1"}' })])
    s.record([hit('viewer_a', 'GET', `${LIST}/7`, 403, { forkId: null })])
    s.seal(onPath(stripped(), REVOKE))
    assert.equal(agree('another operation, a fork and an unattested row').open.length, 2)

    s.seal(probedBy(stripped(), 'viewer_a'))
    s.seal(rejectedAs(onPath(stripped(), INVITE), 'intervening_mutation'))
    agree('an alternate witness and a polluted attempt in one step')

    // The early refusal was read long before the write and the serve that flip it.
    s.record([hit('owner_a', 'PATCH', LIST, 200), hit('member_a', 'GET', LIST, 200)])
    const flipped = agree('an authority flip across two steps')
    assert.ok(flipped.flips.some(f => f.kind === 'flipped'))

    s.seal(provenPublic(stripped()))
    const refuted = agree('a later attempt refutes an earlier one')
    const operationsOf = (r: typeof refuted) => r.open.map(l => l.operationKey)
    assert.ok(operationsOf(flipped).includes(`POST ${ROTATE}`))
    assert.ok(!operationsOf(refuted).includes(`POST ${ROTATE}`))

    s.storage.client.prepare('DELETE FROM broker_exchanges WHERE id = ?').run(refuted.wire[1]!.id)
    const pruned = agree('retention pruned a row already read')
    assert.equal(pruned.wire.length, refuted.wire.length - 1)

    s.record([hit('editor_a', 'GET', LIST, 200)])
    agree('a row after the pruned one')

    s.storage.insertKernelInputSnapshot({
      ...{ runId: s.runId, oracle: 'access_control', opId: null, outcome: 'rejected' },
      ...{ reasonCode: null, snapshotJson: '{not json', exchanges: [] },
    })
    const unreadable = agree('an unreadable capsule')
    assert.deepEqual([unreadable.sealed.unreadable, unreadable.open.length], [1, 0])
    s.seal(onPath(stripped(), REVOKE))
    assert.equal(agree('it still fails every later selection closed').sealed.unreadable, 1)
  })
})

describe('2. nothing is read twice', () => {
  test('attempt N reads its own capsule and its own rows alone', async t => {
    const { s, session } = await openScan(t)
    const { trace } = session.graph
    const history = createRunEvidenceHistory([])
    for (let n = 1; n <= 5; n += 1) {
      const ids = s.record([
        hit('member_a', 'GET', `${LIST}/${n}`, 200),
        hit('viewer_a', 'GET', LIST, 403),
      ])
      const capsule = s.seal(onPath(stripped(), `/api/orgs/org-a/keys-${n}/rotate`))
      const { port, seen } = observed(s)
      const evidence = readRunEvidence(
        { storage: port, trace },
        s.runId,
        session.confirmedOperations,
        () => [],
        () => history,
      )
      assert.equal(evidence.sealed().evaluated, n)
      assert.equal(evidence.wire().length, 2 * n)
      evidence.release()
      assert.deepEqual(seen, { capsules: [capsule], exchanges: ids })
    }
  })

  test('the coordinator holds one history for the whole scan', async t => {
    const { s, session } = await openScan(t)
    let asked = 0
    const stream = createStreamingTier2Coordinator(
      session,
      scripted(async () => {
        asked += 1
        return { kind: 'no_verdict', detail: 'scripted abstain' }
      }),
    )
    t.after(() => stream.dispose())
    stream.start()
    const paths = [ROTATE, REVOKE, INVITE]
    for (const [i, path] of paths.entries()) {
      s.record([hit('member_a', 'GET', LIST, 403), hit('owner_a', 'GET', LIST, 200)])
      s.seal(onPath(stripped(), path))
      const deadline = performance.now() + 10_000
      while (asked <= i) {
        assert.ok(performance.now() < deadline, `never reviewed: ${path}`)
        await new Promise(resolve => setTimeout(resolve, 5))
      }
    }
    const counts = session.graph.trace.snapshot() as Record<string, number>
    assert.equal(counts['seam.evidence.capsules_decoded'], paths.length)
    assert.equal(counts['seam.lead.wire_rows_decoded'], 2 * paths.length)
    assert.ok(counts['seam.evidence.index_built']! >= paths.length)
    assert.deepEqual(
      s.storage.eventsAfter(s.runId, 0).filter(e => e.kind === TIER2_STREAM_FAULT_EVENT),
      [],
    )
  })

  test('a store fault mid-reading loses and repeats no capsule', async t => {
    const { s, session } = await openScan(t)
    s.seal(stripped())
    s.seal(onPath(stripped(), REVOKE))
    const history = createRunEvidenceHistory([])
    const read = (over?: () => typeof history) =>
      readRunEvidence(session.graph, s.runId, session.confirmedOperations, () => [], over)
    let isDown = true
    const { port } = observed(s, body => {
      if (isDown && history.tally.read === 1) throw new Error('disk I/O error')
      return body()
    })
    const faulted = readRunEvidence(
      { storage: port, trace: session.graph.trace },
      s.runId,
      session.confirmedOperations,
      () => [],
      () => history,
    )
    assert.throws(() => faulted.sealed(), /disk I\/O error/)
    faulted.release()
    isDown = false
    assert.equal(history.tally.read, 1)
    assert.deepEqual(read(() => history).sealed(), read().sealed())
  })
})

test('3. an evidence with no history of its own keeps nothing past release', async t => {
  const { s, session } = await openScan(t)
  s.record([hit('member_a', 'GET', LIST, 200)])
  s.seal(stripped())
  const { port, seen } = observed(s)
  const { trace } = session.graph
  const evidence = readRunEvidence({ storage: port, trace }, s.runId, session.confirmedOperations)
  const before = [evidence.sealed(), evidence.wire()]
  evidence.release()
  assert.deepEqual([evidence.sealed(), evidence.wire()], before)
  assert.deepEqual([seen.capsules.length, seen.exchanges.length], [2, 2], 'read whole again')
  evidence.release()
})

/** `s` beside an earlier write of the run (`claims.priorRunGrants`), as every later capsule carries it. */
const besideGrant = (
  s: KernelInputSnapshotV1,
  over: Partial<KisFact> = {},
): KernelInputSnapshotV1 => ({
  ...s,
  facts: [
    ...s.facts,
    { ...kx('grant-1', 0, 'POST', '/api/notes', 'viewer_a', 200, { note: 'n' }), ...over },
  ] as KernelInputSnapshotV1['facts'],
  claims: { ...s.claims, priorRunGrants: ['grant-1'] },
})

describe('4. one object per distinct fact', () => {
  test('a repeated fact is parsed once across capsules and passes; a differing one is not conflated', async t => {
    const { s, session } = await openScan(t)
    const history = createRunEvidenceHistory([])
    const parsed: KisFact[] = []
    const parse = perFact(f => parsed.push(f))
    const pass = (ids: readonly string[]) => {
      const evidence = readRunEvidence(
        session.graph,
        s.runId,
        session.confirmedOperations,
        () => [],
        () => history,
      )
      try {
        const open = reconcileOpenLeads(session.graph, session.run, evidence)
        const capsules = ids.map(kisSnapshotId => evidence.snapshotOf({ kisSnapshotId })!)
        for (const { facts } of capsules) facts.forEach(parse)
        const grants = capsules.map(c => c.facts.find(f => f.exchangeId === 'grant-1')!)
        return { open, grants }
      } finally {
        evidence.release()
      }
    }
    const ids = [ROTATE, REVOKE].map(path => s.seal(besideGrant(onPath(stripped(), path))))
    const first = pass(ids)
    assert.equal(first.open.length, 2, 'both leads wait')
    assert.equal(first.grants[0], first.grants[1])
    const leaves = responseLeavesOf(first.grants[0]!)
    const parsedOnce = parsed.length

    const second = pass(ids)
    assert.equal(second.grants[0], first.grants[0])
    assert.equal(responseLeavesOf(second.grants[0]!), leaves)
    assert.equal(parsed.length, parsedOnce, 'the second pass parses nothing')

    ids.push(
      s.seal(besideGrant(onPath(stripped(), INVITE))),
      s.seal(besideGrant(onPath(stripped(), INVITE), { actorPersona: 'editor_a' })),
      s.seal(besideGrant(onPath(stripped(), INVITE), { requestHeaders: { 'x-persona': 'other' } })),
    )
    const { grants } = pass(ids)
    assert.equal(grants[2], grants[0])
    assert.deepEqual(
      grants.map(g => g.actorPersona),
      ['viewer_a', 'viewer_a', 'viewer_a', 'editor_a', 'viewer_a'],
    )
    assert.equal(new Set(grants).size, 3)
    assert.notDeepEqual(grants[4]!.requestHeaders, grants[0]!.requestHeaders)
    assert.equal(parsed.filter(f => f.exchangeId === 'grant-1').length, 3)
    assert.equal(new Set(parsed).size, parsed.length)
  })

  test('a fact names the universe its broker row states now', async t => {
    const { s, session } = await openScan(t)
    const history = createRunEvidenceHistory([])
    const [id] = s.record([hit('owner_a', 'GET', LIST, 200)])
    const read = () => {
      const evidence = readRunEvidence(
        session.graph,
        s.runId,
        session.confirmedOperations,
        () => [],
        () => history,
      )
      try {
        return evidence.readExchange(id!)
      } finally {
        evidence.release()
      }
    }
    const live = read()
    assert.ok(live)
    assert.equal(read(), live)
    // What a reading knows of a row is its summary: a row whose universe moved is summarized anew.
    s.storage.client.prepare('UPDATE broker_exchanges SET fork_id = ? WHERE id = ?').run('f1', id!)
    history.wire = new Map()
    const forked = read()
    assert.ok(forked)
    assert.notDeepEqual(forked.stateUniverse, live.stateUniverse)
    assert.deepEqual({ ...forked, stateUniverse: live.stateUniverse }, live)
  })
})

test('5. settling by operation equals settling all at once, down to the briefs', async t => {
  const { s, session } = await openScan(t)
  s.record([hit('member_a', 'GET', LIST, 403), hit('owner_a', 'GET', LIST, 200)])
  // The same probe exchange under a second oracle folds; the operations interleave.
  for (const oracle of ['access_control', 'intra_tenant_rbac'])
    for (const path of [ROTATE, REVOKE, INVITE])
      s.seal({ ...besideGrant(onPath(stripped(), path)), oracle })
  s.seal(probedBy(stripped(), 'viewer_a'))
  const evidence = readRunEvidence(session.graph, s.runId, session.confirmedOperations)
  t.after(() => evidence.release())
  const open = reconcileOpenLeads(session.graph, session.run, evidence)
  const routes = judgedRoutesOf(session)
  const observedDenialsOf = observedDenialsReaderOf(session, evidence, routes)
  const facts = { evidence, routes, observedDenialsOf }
  const whole = reviewChoicesOf(session, facts, open, HEAD_SHA)
  assert.ok(whole.duplicates.length > 0, 'some leads fold')
  assert.ok(whole.leads.length > 1)

  const steps = reviewChoicesByOperation(session, facts, open, HEAD_SHA, (_lead, error) => {
    throw error
  })
  let turns = 0
  let step = steps.next()
  for (; step.done !== true; step = steps.next()) turns += 1
  const split = step.value
  assert.equal(turns, new Set(open.map(l => l.operationKey)).size, 'one turn per operation')
  assert.deepEqual(split.leads, whole.leads)
  assert.deepEqual(split.settledChoices, whole.settledChoices)

  const briefsOf = ({ leads, settledChoices }: typeof split) =>
    prepare(
      {
        ...{ repo: { intakeHeadSha: HEAD_SHA } as never, leads, settledChoices, observedDenialsOf },
        snapshotOf: (_lead, witness) => evidence.snapshotOf(witness),
        source: {
          boardLeads: [],
          acquitted: acquittedKeysOf(session),
          convicted: convictedKeysOf(session),
          routes,
        },
        effects: sealedEffectsOf(session),
        authority: evidence.authority,
        secrets: session.secrets,
      },
      () => 0, // a constant draw, so the order of the draws cannot tell the two apart
    ).briefed.map(({ leadId, brief }) => ({ leadId, brief }))
  const briefs = briefsOf(whole)
  assert.equal(briefs.length, whole.leads.length)
  assert.deepEqual(
    split.leads.flatMap(lead => briefsOf({ ...split, leads: [lead] })),
    briefs,
  )
})

describe('6. a pass lets the event loop turn', () => {
  /** A scan whose coordinator calls `during` once, in the middle of a pass: when `counter` first counts. */
  async function interrupted(
    t: TestContext,
    counter: string,
    during: (on: Awaited<ReturnType<typeof openScan>> & { stop: () => void }) => void,
  ) {
    const opened = await openScan(t)
    const { s, session } = opened
    const { trace } = session.graph
    const count = trace.count.bind(trace)
    let isDone = false
    trace.count = (name, by) => {
      count(name, by)
      if (name !== counter || isDone) return
      isDone = true
      during({ ...opened, stop: () => void stream.dispose() })
    }
    const asked: string[] = []
    const stream = createStreamingTier2Coordinator(
      session,
      scripted(async ({ leadId }) => {
        asked.push(s.leads().find(l => l.id === leadId)!.pathTemplate)
        return { kind: 'no_verdict', detail: 'scripted abstain' }
      }),
    )
    for (const path of [ROTATE, REVOKE]) s.seal(onPath(stripped(), path))
    stream.start()
    const counted = (name: string) => (trace.snapshot() as Record<string, number>)[name] ?? 0
    const until = async (what: string, ready: () => boolean) => {
      const deadline = performance.now() + 10_000
      while (!ready()) {
        assert.ok(performance.now() < deadline, `never happened: ${what}`)
        await new Promise(resolve => setTimeout(resolve, 5))
      }
    }
    /** Well past the turns the rest of the pass would take, then the stream's own end. */
    const settle = async () => {
      await until('the interruption', () => isDone)
      for (let turn = 0; turn < 200; turn += 1) await new Promise(r => setImmediate(r))
      await stream.dispose()
      assert.deepEqual(
        s.storage.eventsAfter(s.runId, 0).filter(e => e.kind === TIER2_STREAM_FAULT_EVENT),
        [],
      )
    }
    return { ...opened, asked, counted, until, settle }
  }

  test('an attempt sealed mid-pass is left to a follow-up pass', async t => {
    const decoded = 'seam.evidence.capsules_decoded'
    const run = await interrupted(t, decoded, ({ s }) => s.seal(onPath(stripped(), INVITE)))
    await run.until('all three are reviewed', () => run.asked.length === 3)
    await run.settle()
    assert.ok(run.asked[2]!.endsWith('/invites/send'), 'the pass under way never saw it')
    assert.equal(run.counted(decoded), 3)
    assert.equal(run.counted('seam.evidence.index_built'), 2, 'one pass, then one more')
  })

  test('a stop while the evidence is read opens nothing', async t => {
    const run = await interrupted(t, 'seam.evidence.capsules_decoded', ({ stop }) => stop())
    await run.settle()
    assert.deepEqual(run.asked, [])
    assert.deepEqual(run.s.leads(), [])
    assert.equal(run.counted('seam.evidence.capsules_decoded'), 1, 'it ends at the step it is in')
  })

  const OPENED = 'policy.review.streamed.opened'
  test('TP twin: uninterrupted, both leads are reviewed', async t => {
    const run = await interrupted(t, OPENED, () => undefined)
    await run.until('both are reviewed', () => run.asked.length === 2)
    await run.settle()
    assert.equal(run.counted(OPENED), 2)
  })
  test('a stop between two reviews opens no second one', async t => {
    const run = await interrupted(t, OPENED, ({ stop }) => stop())
    await run.settle()
    assert.equal(run.counted(OPENED), 1)
  })
  test('a confirmation between two reviews leaves the confirmed operation out', async t => {
    const run = await interrupted(t, OPENED, ({ session }) => {
      for (const path of [ROTATE, REVOKE])
        session.findingSink.confirm(committedFinding({ path, exchangeIds: ['elsewhere'] }))
    })
    await run.settle()
    assert.equal(run.counted(OPENED), 1)
  })
  test('a budget spent between two reviews opens no second one', async t => {
    const run = await interrupted(t, OPENED, ({ s }) => {
      s.storage.client.prepare('UPDATE runs SET spent_usd = budget_usd WHERE id = ?').run(s.runId)
    })
    await run.settle()
    assert.equal(run.counted(OPENED), 1)
  })
})
