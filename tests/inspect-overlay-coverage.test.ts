/**
 * `GET /api/inspect/runs/:runId/overlay-coverage` of `kovo inspect serve`: overlay expected targets matched over the WHOLE
 * run DB (every exchange, lead and rejected kernel-input snapshot), through the real server over a real SQLite file.
 * Hits and overlay-labelled findings are attributed to the worker that recorded them, swarm sub-workers included.
 * The run picker at `GET /` is covered over a fixture UI build. Both leave SQLite SHA-256-identical, no `-wal` / `-shm`.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import { loadInspectOverlay, type InspectOverlay } from '../scripts/lib/inspect-overlay.ts'
import { resolveInspectScratch, startInspectServer } from '../scripts/lib/inspect-serve.ts'
import { Store } from '../src/server/store.ts'
import {
  primaryWorkerOf,
  sourceAnchorBasename,
  targetMatchesExchange,
  textNamesFile,
} from '../src/shared/inspect-view.ts'
import {
  dataDirEntries,
  seedInspectDataDir,
  sqliteDigests,
  writeInspectUiBuild,
  type InspectUiDataDir,
} from './helpers/inspect-ui-fixture.ts'

const ORIGIN = 'https://app-a.inspect-ui.example'
const OTHER = 'https://app-b.inspect-ui.example'
const NOISE = 620

interface Seeded extends InspectUiDataDir {
  readonly workerId: string
  readonly leadId: string
}

/** The matching exchanges are the OLDEST rows; `NOISE` newer ones push them out of the UI's newest-500 window. */
function seed(t: { after(fn: () => void): void }): Seeded {
  const f = seedInspectDataDir(t)
  const store = new Store(f.dataDir)
  try {
    const db = store.client
    const workerId = db.prepare('SELECT id FROM assignments WHERE run_id = ?').get(f.runId)!
      .id as string
    const insert =
      db.prepare(`INSERT INTO broker_exchanges (id, run_id, assignment_id, scope_revision, origin,
      final_origin, redirect_origins, method, path_and_query, persona_handle, status, media_type, req_headers,
      resp_headers, body_preview, body_artifact_id, body_sha256, duration_ms, created_at)
      VALUES (?, ?, ?, 0, ?, ?, '[]', ?, ?, ?, ?, 'application/json', '{}', '{}', '', NULL, 'aa', 1, ?)`)
    let at = 1000
    const exchange = (
      id: string,
      method: string,
      path: string,
      persona: string | null,
      status: number,
      origin = ORIGIN,
    ) => insert.run(id, f.runId, workerId, origin, origin, method, path, persona, status, at++)
    exchange('ex-owner', 'GET', '/api/notes/n1', 'alice', 200)
    exchange('ex-owner-again', 'GET', '/api/notes/n1?expand=1', 'alice', 200)
    exchange('ex-peer', 'GET', '/api/notes/n2', 'mallory', 403)
    exchange('ex-anon', 'GET', '/api/notes/n2', null, 403)
    exchange('ex-other-origin', 'GET', '/api/notes/n3', 'alice', 500, OTHER)
    exchange('ex-deeper', 'GET', '/api/notes/n1/comments', 'alice', 201)
    exchange('ex-other-method', 'POST', '/api/notes/n1', 'alice', 202)
    for (let i = 0; i < NOISE; i++) exchange(`noise-${i}`, 'GET', `/noise/${i}`, 'alice', 200)
    const leadId = store.upsertVerificationLead({
      runId: f.runId,
      origin: ORIGIN,
      method: 'DELETE',
      pathTemplate: '/api/notes/:id',
      operationKey: 'DELETE /api/notes/{noteId}',
      vulnClass: 'bola',
      oracle: 'tenancy_canary',
    }).id
    const snapshot =
      db.prepare(`INSERT INTO kernel_input_snapshots (id, run_id, attempt_index, oracle, op_id, outcome,
      snapshot_json, created_at) VALUES (?, ?, ?, 'tenancy_canary', ?, ?, '{}', '2026-01-01')`)
    const rows: [string | null, string][] = [
      ['DELETE /api/notes/n1', 'rejected'],
      ['DELETE /api/notes/n1', 'rejected'],
      ['DELETE /api/notes/n2', 'rejected'],
      ['DELETE /api/notes/n2', 'confirmed'],
      ['DELETE /api/boards/b1', 'rejected'],
      ['POST /graphql#gql:mutation:dropNote', 'rejected'],
      [null, 'rejected'],
    ]
    rows.forEach(([op, outcome], i) => snapshot.run(randomUUID(), f.runId, i, op, outcome))
    return { ...f, workerId, leadId }
  } finally {
    store.close()
  }
}

async function serve(
  t: { after(fn: () => Promise<void>): void },
  f: InspectUiDataDir,
  overlay: InspectOverlay,
  uiBuildDir = join(f.dir, 'no-build'),
): Promise<string> {
  const server = await startInspectServer({
    dataDir: f.dataDir,
    host: '127.0.0.1',
    port: 0,
    overlay,
    scratch: resolveInspectScratch(f.dataDir, undefined),
    uiBuildDir,
  })
  t.after(() => server.close())
  return server.url
}

const overlayOf = (f: InspectUiDataDir, expectedTargets: unknown[]): InspectOverlay => {
  const path = join(f.dir, 'overlay.json')
  writeFileSync(
    path,
    JSON.stringify({ schemaVersion: 1, label: 'Label <b>&</b>', expectedTargets }),
  )
  return loadInspectOverlay(path)
}

test('overlay-coverage matches every exchange, lead and rejected snapshot of the run DB', async t => {
  const f = seed(t)
  const digests = sqliteDigests(f.dataDir)
  const entries = dataDirEntries(f.dataDir)
  const url = await serve(
    t,
    f,
    overlayOf(f, [
      { method: 'GET', pathAndQuery: '/api/notes/:noteId', origin: `${ORIGIN}/`, note: 'reads' },
      { method: 'GET', pathAndQuery: '/api/notes/n1?expand=1' },
      { method: 'DELETE', pathAndQuery: '/api/notes/:id' },
      { method: 'DELETE', pathAndQuery: '/api/notes/n1', origin: OTHER },
      { method: 'POST', pathAndQuery: '/graphql' },
      { method: 'PATCH', pathAndQuery: '/api/notes/:id' },
    ]),
  )
  const res = await fetch(`${url}/api/inspect/runs/${f.runId}/overlay-coverage`)
  assert.equal(res.status, 200)
  const { result } = await res.json()
  assert.equal(result.kind, 'coverage')
  assert.deepEqual(result.vulnerabilities, [], 'a route-only overlay expects no vulnerability')
  assert.equal(result.unattributedRejects, 1, 'the snapshot without an op_id is reported, not lost')
  const [reads, query, deletes, otherOrigin, graphql, missed] = result.targets
  assert.deepEqual(reads, {
    target: {
      method: 'GET',
      pathAndQuery: '/api/notes/:noteId',
      origin: `${ORIGIN}/`,
      note: 'reads',
    },
    hits: 4,
    statuses: [200, 403],
    personas: ['alice', 'mallory', null],
    sampleExchangeIds: ['ex-owner', 'ex-peer', 'ex-anon'],
    leadIds: [],
    rejects: { count: 0, operations: [] },
  })
  assert.deepEqual([query.hits, query.sampleExchangeIds], [1, ['ex-owner-again']])
  assert.equal(deletes.hits, 0)
  assert.deepEqual(deletes.leadIds, [f.leadId])
  assert.deepEqual(deletes.rejects, {
    count: 3,
    operations: [
      { opId: 'DELETE /api/notes/n1', count: 2 },
      { opId: 'DELETE /api/notes/n2', count: 1 },
    ],
  })
  assert.deepEqual(otherOrigin.leadIds, [], 'a lead on another origin does not match')
  assert.equal(otherOrigin.rejects.count, 2)
  assert.equal(graphql.rejects.count, 1, 'a multiplexed operation counts on its transport path')
  assert.deepEqual([missed.hits, missed.leadIds, missed.rejects.count], [0, [], 0])

  // Each reported operation is a ready `why` filter.
  const op = encodeURIComponent(deletes.rejects.operations[0].opId)
  const why = await (await fetch(`${url}/api/inspect/runs/${f.runId}/why?op=${op}`)).json()
  assert.equal(why.result.matchedRows, 2)

  assert.equal((await fetch(`${url}/api/inspect/runs/nope/overlay-coverage`)).status, 404)
  const param = await fetch(`${url}/api/inspect/runs/${f.runId}/overlay-coverage?limit=1`)
  assert.equal(param.status, 400)
  assert.deepEqual(sqliteDigests(f.dataDir), digests, 'SQLite SHA-256 unchanged, no -wal / -shm')
  assert.deepEqual(dataDirEntries(f.dataDir), entries)
})

/** A second worker, `::w:` sub-worker traffic newer than the noise, and findings citing exchanges and evidence. */
function seedWorkerFindings(f: Seeded): string {
  const store = new Store(f.dataDir)
  try {
    const db = store.client
    const run = store.run(f.runId)
    const second = store.makeWorker(run, 'investigation', run.candidates[0], 'second', 'test').id
    // Sub-worker ids are broker identities without an assignment row of their own.
    db.exec('PRAGMA foreign_keys = OFF')
    const insertX =
      db.prepare(`INSERT INTO broker_exchanges (id, run_id, assignment_id, scope_revision, origin,
      final_origin, redirect_origins, method, path_and_query, persona_handle, status, media_type, req_headers,
      resp_headers, body_preview, body_artifact_id, body_sha256, duration_ms, created_at)
      VALUES (?, ?, ?, 0, ?, ?, '[]', ?, ?, 'alice', 200, 'application/json', '{}', '{}', '', NULL, 'aa', 1, 9000)`)
    const exchange = (id: string, worker: string, method: string, path: string) =>
      insertX.run(id, f.runId, worker, ORIGIN, ORIGIN, method, path)
    exchange('sub-w1', `${second}::w:w1`, 'GET', '/api/notes/n8')
    exchange('sub-w2', `${second}::w:w2`, 'GET', '/api/notes/n9')
    exchange('sub-put', `${second}::w:w2`, 'PUT', '/api/boards/b1')
    db.prepare(`INSERT INTO evidence (id, run_id, assignment_id, scope_revision, goal_revision, title, kind, created_at)
      VALUES ('ev-second', ?, ?, 0, ?, 'e', 'note', 1)`).run(f.runId, second, run.goalRevision)
    const insertF =
      db.prepare(`INSERT INTO findings (id, run_id, asset_id, goal_revision, check_id, case_id,
      finding_kind, source_origins, superseded_by_finding_id, finding)
      VALUES (?, ?, 'asset', ?, 'chain', ?, 'multi_step_chain', '[]', ?, ?)`)
    const finding = (
      id: string,
      cites: { exchangeIds?: string[]; evidenceIds?: string[] },
      supersededBy: string | null = null,
      goalRevision = run.goalRevision,
    ) =>
      insertF.run(
        id,
        f.runId,
        goalRevision,
        id,
        supersededBy,
        JSON.stringify({ id, status: 'static_verified', evidenceIds: [], ...cites }),
      )
    finding('f-tp-shared', { exchangeIds: ['ex-owner', 'sub-w1', 'sub-w2'] })
    finding('f-fp', { exchangeIds: ['sub-w2'] })
    finding('f-review', { evidenceIds: ['ev-second'] })
    finding('f-unlabeled', { exchangeIds: ['ex-owner'] })
    finding('f-uncited', {})
    finding('f-superseded', { exchangeIds: ['ex-owner'] }, 'f-tp-shared')
    finding('f-old-goal', { exchangeIds: ['ex-owner'] }, null, run.goalRevision + 1)
    return second
  } finally {
    store.close()
  }
}

test('overlay-coverage attributes targets and labelled findings to each worker, sub-workers folded in', async t => {
  const f = seed(t)
  const second = seedWorkerFindings(f)
  const digests = sqliteDigests(f.dataDir)
  const reads = { method: 'GET', pathAndQuery: '/api/notes/:id', origin: ORIGIN, note: 'reads' }
  const boards = { method: 'PUT', pathAndQuery: '/api/boards/:id' }
  const path = join(f.dir, 'labels.json')
  writeFileSync(
    path,
    JSON.stringify({
      schemaVersion: 1,
      expectedTargets: [reads, { method: 'PATCH', pathAndQuery: '/api/never' }, boards],
      findingLabels: {
        'f-tp-shared': { verdict: 'true_positive' },
        'f-fp': { verdict: 'false_positive' },
        'f-review': { verdict: 'needs_review' },
        'f-superseded': { verdict: 'false_positive' },
      },
    }),
  )
  const url = await serve(t, f, loadInspectOverlay(path))
  const { result } = await (
    await fetch(`${url}/api/inspect/runs/${f.runId}/overlay-coverage`)
  ).json()
  assert.deepEqual(result.workers, {
    // The 4 hits are older than 620 newer exchanges.
    [f.workerId]: {
      reachedTargets: [{ targetIndex: 0, target: reads, hits: 4 }],
      vulnerabilities: [],
      findings: { truePositive: 1, falsePositive: 0, needsReview: 0, unlabeled: 1 },
    },
    [second]: {
      reachedTargets: [
        { targetIndex: 0, target: reads, hits: 2 },
        { targetIndex: 2, target: { ...boards, origin: null, note: null }, hits: 1 },
      ],
      vulnerabilities: [],
      findings: { truePositive: 1, falsePositive: 1, needsReview: 1, unlabeled: 0 },
    },
  })
  assert.equal(result.targets[0].hits, 6, 'worker hits add up to the run total')
  assert.deepEqual(sqliteDigests(f.dataDir), digests, 'SQLite SHA-256 unchanged, no -wal / -shm')
})

/** One session turn: a multi-line `bash` call and its result. */
function seedSession(f: Seeded, command: string, result: string): void {
  mkdirSync(join(f.dataDir, 'agent-sessions'), { recursive: true })
  const db = new DatabaseSync(join(f.dataDir, 'agent-sessions', `${f.sessionId}.sqlite`))
  db.exec('CREATE TABLE entries (id TEXT PRIMARY KEY, commit_seq INTEGER, record TEXT)')
  const model = [
    {
      role: 'assistant',
      content: [{ type: 'toolCall', id: 'call-1', name: 'bash', arguments: { command } }],
    },
    { role: 'toolResult', toolCallId: 'call-1', content: [{ type: 'text', text: result }] },
  ]
  db.prepare('INSERT INTO entries VALUES (?, 1, ?)').run('e1', JSON.stringify({ model }))
  db.close()
}

test('expected vulnerabilities: every stage, and full independent coverage of a shared route', async t => {
  const f = seed(t)
  const second = seedWorkerFindings(f)
  seedSession(f, 'cd src\nnotes.ts', 'opened tags.ts and footnotes.ts')
  const session = join(f.dataDir, 'agent-sessions')
  const digests = [sqliteDigests(f.dataDir), sqliteDigests(session)]
  const reads = { method: 'GET', pathAndQuery: '/api/notes/:id', origin: ORIGIN }
  const readN1 = { method: 'GET', pathAndQuery: '/api/notes/n1' }
  const deletes = { method: 'DELETE', pathAndQuery: '/api/notes/:id' }
  const boards = { method: 'PUT', pathAndQuery: '/api/boards/:id' }
  const never = { method: 'PATCH', pathAndQuery: '/api/never' }
  const vuln = (id: string, routes: unknown[], extra: object = {}) => ({
    id,
    title: `Title ${id}`,
    routes,
    ...extra,
  })
  const path = join(f.dir, 'vulns.json')
  writeFileSync(
    path,
    JSON.stringify({
      schemaVersion: 1,
      expectedVulnerabilities: [
        vuln('by-id', [reads, readN1], { severity: 'high', matchedFindingIds: ['f-tp-shared'] }),
        vuln('same-route', [reads], { sourceAnchors: ['src/notes.ts:42'] }),
        vuln('by-label', [boards], { matchedFindingIds: ['f-old-goal'] }),
        vuln('rejected', [deletes, readN1]),
        vuln('source', [never], { sourceAnchors: ['src/lib/tags.ts#L3', 'src/unread.ts'] }),
        vuln('missed', [never], { sourceAnchors: ['lib/notes.tsx'] }),
        vuln('labelled-fp', [never], { matchedFindingIds: ['f-fp', 'f-superseded'] }),
      ],
      findingLabels: {
        'f-tp-shared': { verdict: 'true_positive' },
        'f-fp': { verdict: 'false_positive' },
      },
    }),
  )
  const url = await serve(t, f, loadInspectOverlay(path))
  const read = async () =>
    (await (await fetch(`${url}/api/inspect/runs/${f.runId}/overlay-coverage`)).json()).result
  const result = await read()
  assert.deepEqual(result.targets, [])
  const vulns = Object.fromEntries(
    result.vulnerabilities.map((v: { vulnerability: { id: string } }) => [v.vulnerability.id, v]),
  )
  assert.deepEqual(
    result.vulnerabilities.map((v: { stage: string }) => v.stage),
    ['confirmed', 'wire_hit', 'wire_hit', 'proof_rejected', 'source_read', 'missed', 'missed'],
  )
  // Same route: both count all 6 exchanges; the finding matched to `by-id` does not also confirm its neighbour.
  assert.deepEqual([vulns['by-id'].hits, vulns['same-route'].hits], [6, 6])
  assert.deepEqual(vulns['by-id'].statuses, [200, 403])
  assert.deepEqual(vulns['by-id'].personas, ['alice', 'mallory', null])
  assert.deepEqual(vulns['by-id'].sampleExchangeIds, ['ex-owner', 'ex-peer', 'ex-anon'])
  assert.deepEqual(
    vulns['by-id'].routes.map((r: { hits: number }) => r.hits),
    [6, 2],
    'a row on two routes counts once for the vulnerability',
  )
  assert.deepEqual(vulns['by-id'].confirmedFindingIds, ['f-tp-shared'])
  assert.deepEqual(vulns['same-route'].confirmedFindingIds, [])
  assert.deepEqual(vulns['by-label'].absentFindingIds, ['f-old-goal'], 'not a current finding')
  assert.deepEqual(vulns['labelled-fp'].absentFindingIds, ['f-superseded'])
  assert.deepEqual([vulns.rejected.rejects.count, vulns.rejected.leadIds], [3, [f.leadId]])
  assert.equal(vulns.rejected.hits, 2, 'a rejected proof outranks its wire hits')
  assert.deepEqual(vulns.source.sourceReads, [
    { anchor: 'src/lib/tags.ts#L3', workerId: f.workerId, turn: 1, toolCallId: 'call-1' },
  ])
  assert.equal(vulns['same-route'].sourceReads.length, 1, 'read in a multi-line command')

  const perWorker = (id: string) =>
    result.workers[id].vulnerabilities.map((v: Record<string, unknown>) => [v.id, v.stage, v.hits])
  assert.deepEqual(perWorker(f.workerId), [
    ['by-id', 'confirmed', 4],
    ['same-route', 'wire_hit', 4],
    ['rejected', 'wire_hit', 2],
    ['source', 'source_read', 0],
  ])
  assert.deepEqual(perWorker(second), [
    ['by-id', 'confirmed', 2],
    ['same-route', 'wire_hit', 2],
    ['by-label', 'wire_hit', 1],
  ])
  assert.deepEqual([sqliteDigests(f.dataDir), sqliteDigests(session)], digests)
})

test('a true-positive label confirms every vulnerability on the route the finding cites', async t => {
  const f = seed(t)
  seedWorkerFindings(f)
  const path = join(f.dir, 'labels-only.json')
  const routes = [{ method: 'GET', pathAndQuery: '/api/notes/:id' }]
  writeFileSync(
    path,
    JSON.stringify({
      schemaVersion: 1,
      expectedVulnerabilities: [
        { id: 'a', title: 'a', routes },
        { id: 'b', title: 'b', routes },
        { id: 'c', title: 'c', routes: [{ method: 'PUT', pathAndQuery: '/api/boards/b1' }] },
      ],
      findingLabels: { 'f-tp-shared': { verdict: 'true_positive' } },
    }),
  )
  const url = await serve(t, f, loadInspectOverlay(path))
  const { result } = await (
    await fetch(`${url}/api/inspect/runs/${f.runId}/overlay-coverage`)
  ).json()
  assert.deepEqual(
    result.vulnerabilities.map((v: { stage: string }) => v.stage),
    ['confirmed', 'confirmed', 'wire_hit'],
  )
})

test('the overlay schema refuses malformed expected vulnerabilities', t => {
  const f = seedInspectDataDir(t)
  const path = join(f.dir, 'bad.json')
  const load = (overlay: object) => {
    writeFileSync(path, JSON.stringify({ schemaVersion: 1, ...overlay }))
    return loadInspectOverlay(path)
  }
  const ok = { id: 'v', title: 't', routes: [{ method: 'GET', pathAndQuery: '/a' }] }
  const loaded = load({ expectedVulnerabilities: [ok] })
  assert.ok(loaded.kind === 'annotation')
  assert.deepEqual(loaded.annotation.expectedTargets, [])
  const refused: object[] = [
    {},
    { expectedVulnerabilities: [ok, ok] },
    { expectedVulnerabilities: [{ ...ok, routes: [] }] },
    { expectedVulnerabilities: [{ ...ok, severity: 'severe' }] },
    { expectedVulnerabilities: [{ ...ok, sourceAnchors: ['src/'] }] },
    { expectedVulnerabilities: [{ ...ok, stage: 'confirmed' }] },
  ]
  for (const overlay of refused)
    assert.throws(() => load(overlay), /not an AnnotationOverlayV1/, JSON.stringify(overlay))
})

test('overlay-coverage answers { kind: none } without an overlay', async t => {
  const f = seedInspectDataDir(t)
  const url = await serve(t, f, { kind: 'none' })
  const res = await fetch(`${url}/api/inspect/runs/${f.runId}/overlay-coverage`)
  assert.equal(res.status, 200)
  assert.deepEqual(await res.json(), { result: { kind: 'none' }, overlay: { kind: 'none' } })
})

test('GET / lists every run with its autopsy link, escaped, without touching SQLite', async t => {
  const f = seed(t)
  const store = new Store(f.dataDir)
  store.client
    .prepare("UPDATE runs SET goal = '<img src=x>', spent_usd = 1.25, turns_used = 7 WHERE id = ?")
    .run(f.runId)
  store.close()
  const digests = sqliteDigests(f.dataDir)
  const url = await serve(t, f, overlayOf(f, []), writeInspectUiBuild(f.dir))
  const res = await fetch(`${url}/`)
  assert.equal(res.status, 200)
  assert.match(res.headers.get('content-type') ?? '', /^text\/html/)
  assert.match(res.headers.get('content-security-policy') ?? '', /default-src 'none'/)
  const html = await res.text()
  assert.ok(html.includes(`href="/runs/${f.runId}?sel=session:${f.workerId}">Open Autopsy View<`))
  assert.ok(html.includes(`href="/runs/${f.runId}">&lt;img src=x&gt;<`), html)
  assert.ok(html.includes('Overlay: Label &lt;b&gt;&amp;&lt;/b&gt;'))
  for (const cell of ['$1.2500', '>7<', '>0 / 6<']) assert.ok(html.includes(cell), cell)
  assert.equal((await fetch(`${url}/`, { method: 'POST' })).status, 405)
  assert.deepEqual(sqliteDigests(f.dataDir), digests)
})

test('shared rules: primary worker, and :param / query / origin target matching', () => {
  const worker = (id: string, turnsUsed: number) => ({ id, turnsUsed })
  assert.equal(primaryWorkerOf([]), null)
  assert.equal(primaryWorkerOf([worker('a', 2), worker('b', 9), worker('c', 9)])?.id, 'b')
  const hit = (pathAndQuery: string, path: string, origin: string | null = null) =>
    targetMatchesExchange(
      { method: 'GET', pathAndQuery, origin },
      { method: 'GET', origin: ORIGIN, pathAndQuery: path },
    )
  assert.equal(hit('/a/:id/b', '/a/1/b?x=1'), true)
  assert.equal(hit('/a/:id', '/a/'), false, 'a parameter never matches an empty segment')
  assert.equal(hit('/a/:id', '/a/1/b'), false)
  assert.equal(hit('/a?x=1', '/a?x=2'), false)
  assert.equal(hit('/a/1', '/a/:id'), false, 'only the target is a template')
  assert.equal(hit('/a', '/a', OTHER), false)
  assert.equal(sourceAnchorBasename('app/[id]/route.ts:10-20'), 'route.ts')
  assert.equal(sourceAnchorBasename('src/a.ts#L1'), 'a.ts')
  for (const text of ['cat src/a.ts', 'see a.ts.', '"a.ts":1', 'xa.ts then a.ts'])
    assert.equal(textNamesFile(text, 'a.ts'), true, text)
  for (const text of ['ba.ts', 'a.tsx', 'a.ts.bak', 'x.a.ts', '-a.ts', ''])
    assert.equal(textNamesFile(text, 'a.ts'), false, text)
})
