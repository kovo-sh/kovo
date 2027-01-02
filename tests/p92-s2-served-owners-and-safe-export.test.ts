/**
 * P92-S2 (Rung 1, `$0`, no internal mocks):
 *   - `kovo-board open` and the Root's `[host facts]` lines print one projection of a row: whose object a read served, the
 *     open writes beside it, and that read's pairs on each write of the same path;
 *   - a queued export started with a safe method (`GET /export`) gets its owner arms from the host ledger, through the real
 *     prove host, live egress and the untouched kernel. Its clean twins never confirm;
 *   - so does a synchronous `POST` export whose own response names the file, with no job poll.
 */
import { NO_PROVES, NO_PROVES_LINE } from './helpers/root-surface-host.ts'
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, it, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { renderFrontierItem } from '../src/server/engine/coding-swarm/board-frontier.ts'
import {
  FRESH_OPEN_WORK,
  renderRootOpenWork,
  rootOpenWorkOf,
} from '../src/server/engine/coding-swarm/root-open-work-lines.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import {
  foreignCanaryHitsOf,
  ownedPlantedCanariesOf,
} from '../src/server/verify/coding-prove/prove-explore-foreign-canary.ts'
import { ledgerArmsOf } from '../src/server/verify/coding-prove/prove-exported-artifact-ledger-arms.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { exportedArtifactLiveHost } from './helpers/exported-artifact-live-host.ts'

const APP = 'https://app-a.test'
const SEED = 'planted-seed-92s2'
const PERSONAS = [
  { id: 'ada', role: 'member', tenant: 'tenant-a', authenticated: true, seedMarkers: [SEED] },
  { id: 'bob', role: 'member', tenant: 'tenant-b', authenticated: true },
]

function surface(t: TestContext) {
  const plane = mkdtempSync(join(tmpdir(), 'kovo-p92-s2-'))
  t.after(() => rmSync(plane, { recursive: true, force: true }))
  const ledger = new RunSurfaceLedger()
  const adapter = new RunSurfaceAdapter({
    ...{ target: APP, ledger, personas: PERSONAS },
    ...{ counter: () => {}, onAnomaly: () => {} },
  })
  let n = 0
  const parts = (op: string) => {
    const [method = '', path = ''] = op.split(' ')
    return { method, path }
  }
  return {
    source: (...ops: string[]) =>
      adapter.declareSource(
        ops.map(parts).map(({ method, path }) => ({ method, pathTemplate: path })),
      ),
    /** One explored exchange; the production matcher reads its canary hits off `body`. */
    explore: (op: string, persona: string, status: number, body = '') => {
      const { method, path } = parts(op)
      const exchangeId = `x${++n}`
      const actorTenant = PERSONAS.find(p => p.id === persona)?.tenant ?? null
      const foreignCanaryHits = foreignCanaryHitsOf(
        {
          ...{ actorPersona: persona, actorTenant, pathAndQuery: path },
          ...{ responseBody: body, requestBody: '' },
        },
        body,
        ownedPlantedCanariesOf(PERSONAS),
      )
      adapter.foldExplore({
        ...{ plane, workerId: 'w1', roundId: exchangeId, personaCount: PERSONAS.length },
        exchanges: [
          {
            ...{ method, path, persona, status, exchangeId, foreignCanaryHits },
            ...{ bodyDigest: exchangeId, bytes: body.length, previewBytes: body },
          },
        ],
      } as unknown as Parameters<RunSurfaceAdapter['foldExplore']>[0])
    },
    /** `bob`'s access-control round on the read, settled. */
    settleRead: (op: string) =>
      ledger.recordProve({
        ...{ origin: APP, ...parts(op), oracle: 'cross_tenant_read', persona: 'bob' },
        ...{ attestedOwners: ['ada'], wireObservedServedIdParams: [] },
        verdict: { kind: 'kernel_judged', outcome: 'enforced_control' },
        reasonCode: 'public_operation_veto',
      }),
    /** The owner cells `kovo-board open` prints on `op`. */
    board: (op: string): string[] => {
      const row = adapter
        .frontier()
        .map(i => renderFrontierItem(i, { kind: 'open' }).split('\t'))
        .find(cells => cells[1] === `${op} @${APP}`)
      assert.ok(row !== undefined, op)
      return row.filter(c => /^(?:servedOwners|siblingReadOwners|siblingWrites)=/.test(c))
    },
    root: () => rootOpenWorkOf(adapter.tally(), [], [], NO_PROVES),
  }
}

const READ = 'GET /notes/:id'
const PAIR = 'siblingReadOwners=(bob,ada)'

describe('one projection of the owners served on a path', () => {
  it("TP: the Root and the board carry a read's owner pair to every write of its path", t => {
    const s = surface(t)
    s.source('DELETE /notes/:id', 'PATCH /notes/:id', 'PUT /notes/:id')
    s.explore('GET /notes/7', 'bob', 200, SEED)
    s.explore('PATCH /notes/7', 'bob', 403)
    s.explore('PUT /notes/7', 'bob', 200)
    const read = s.board(READ)
    assert.deepEqual(read, [
      'servedOwners=(bob,ada)',
      'siblingWrites=DELETE /notes/:id[none],PATCH /notes/:id[bob:403],PUT /notes/:id[bob:200]',
    ])
    for (const method of ['DELETE', 'PATCH'])
      assert.deepEqual(s.board(`${method} /notes/:id`), [PAIR], method)
    const { unproved_served_claims: served, unsent_mutating_ops: unsent } = s.root()
    for (const cell of read)
      assert.ok(served.get(READ)?.includes(` ${cell}`), String(served.get(READ)))
    assert.ok(
      served.get('PUT /notes/:id')?.includes(` ${PAIR}`),
      String(served.get('PUT /notes/:id')),
    )
    assert.deepEqual([...unsent], [['DELETE /notes/:id', `(sibling_acted=bob) ${PAIR}`]])
  })

  it('TP: the pair stays on the write after the read is settled, and is stated once', t => {
    const s = surface(t)
    s.source('DELETE /notes/:id')
    s.explore('GET /notes/7', 'bob', 200)
    const plain = s.root()
    s.explore('GET /notes/8', 'bob', 200, SEED)
    const shown = s.root()
    assert.match(
      renderRootOpenWork(shown, plain),
      /unsent_mutating_ops=1 \+\[DELETE \/notes\/:id \(sibling_acted=bob\) siblingReadOwners=\(bob,ada\)\]/,
    )
    assert.equal(renderRootOpenWork(s.root(), shown), `\n${NO_PROVES_LINE}`)
    s.settleRead('GET /notes/7')
    assert.deepEqual(s.board('DELETE /notes/:id'), [PAIR])
  })

  it('clean twin: no pair without an attested served read on that very path', t => {
    const s = surface(t)
    s.source('DELETE /notes/:id', 'DELETE /notes/:id/tags', 'DELETE /teams/:id', 'PUT /drafts/:id')
    s.explore('GET /notes/7', 'bob', 200) // nobody's canary
    s.explore('GET /notes/7', 'ada', 200, SEED) // her own object
    s.explore('GET /teams/7', 'bob', 403, SEED) // refused
    s.explore('GET /labels/7', 'bob', 200, SEED) // another path
    s.explore('POST /drafts/7', 'bob', 200, SEED) // a write's answer, not a read's
    for (const op of ['/notes/:id', '/notes/:id/tags', '/teams/:id'])
      assert.deepEqual(s.board(`DELETE ${op}`), [], op)
    assert.deepEqual(s.board('PUT /drafts/:id'), [])
    assert.deepEqual(s.board(READ), [])
    assert.doesNotMatch(renderRootOpenWork(s.root(), FRESH_OPEN_WORK), /siblingReadOwners/)
  })
})

type Who = 'owner' | 'outsider'
const TENANT: Readonly<Record<Who, string>> = { owner: 'tenant-a', outsider: 'tenant-b' }

/** One record whose export `GET` queues and whose export `POST` answers with the file's URL; the landed file is served to anyone, or to its owner alone. */
function exportApp(isFileChecked: boolean) {
  const secretOf: Record<Who, string> = {
    owner: `p92_owner_${randomBytes(12).toString('hex')}`,
    outsider: `p92_outsider_${randomBytes(12).toString('hex')}`,
  }
  const jobs = new Map<string, { polls: number; csv: string }>()
  let [notes, file] = ['', '']
  const json = (status: number, body: unknown) => [status, JSON.stringify(body), 'json'] as const
  const route = (who: Who | null, method: string, path: string, body: string) => {
    if (path === '/api/records/42/export.csv' && file !== '' && (!isFileChecked || who === 'owner'))
      return [200, file, 'csv'] as const
    if (who === null) return json(401, { error: 'login' })
    if (who === 'outsider') return json(404, { error: 'none' })
    if (path === '/api/records/42') {
      if (method === 'PUT') notes = String((JSON.parse(body) as { notes: string }).notes)
      return json(200, { id: '42', notes })
    }
    if (path === '/api/records/42/export' && method === 'GET') {
      const job = `/api/jobs/${randomBytes(12).toString('hex')}`
      jobs.set(job, { polls: 0, csv: `id,notes\n42,${notes}\n` })
      return json(202, { job })
    }
    if (path === '/api/records/42/export' && method === 'POST') {
      file = `id,notes\n42,${notes}\n`
      return json(201, { file: '/api/records/42/export.csv' })
    }
    const job = jobs.get(path)
    if (job === undefined) return json(path === '/api/me' ? 200 : 404, { who })
    job.polls += 1
    if (job.polls < 3) return json(200, { state: 'queued' })
    file = job.csv
    return json(200, { state: 'done', file: '/api/records/42/export.csv' })
  }
  const handler = (req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const token = req.headers.authorization?.replace('Bearer ', '')
      const who = (Object.keys(TENANT) as Who[]).find(w => secretOf[w] === token) ?? null
      const body = Buffer.concat(chunks).toString('utf8')
      const [status, out, type] = route(who, req.method ?? 'GET', req.url ?? '/', body)
      res.writeHead(status, { 'content-type': type === 'csv' ? 'text/csv' : 'application/json' })
      res.end(out)
    })
  }
  return { handler, secretOf }
}

const PLAIN = `let done
for (let i = 0; i < 3; i++) done = await owner.fetch(job)`
const SETTLE = `const s = await kovo.settle(() => owner.fetch(job), {
  windowMs: 5000,
  until: async res => (await res.json()).state === 'done',
})
const done = s.reads.at(-1).value`

const QUEUED = `const { job } = await (await owner.fetch(rec + '/export')).json()`
/** A synchronous export: the `POST`'s own answer names the file, and nothing is polled. */
const SYNC = `const done = await owner.fetch(rec + '/export', { method: 'POST' })`

/** The universal round: only the plant and the probe are marked. `exported`: the export, up to the answer `done`. */
async function prove(t: TestContext, isFileChecked: boolean, exported: string) {
  const { handler, secretOf } = exportApp(isFileChecked)
  const { origin } = await listenDisposable(t, handler)
  const { host, counters, close } = exportedArtifactLiveHost(origin, TENANT, secretOf)
  t.after(close)
  const out = await host.runProofScript({
    oracle: UNIVERSAL_PROVE_ORACLE,
    script: `const owner = kovo.user('owner')
const rec = '/api/records/42'
const notes = kovo.mint('mutationCanary', { format: 'slug' })
await kovo.setup(() => owner.fetch(rec, { method: 'PUT', json: { notes } }))
await owner.fetch(rec)
${exported}
const { file } = await done.json()
await owner.fetch(rec)
await kovo.probe(() => kovo.users.anon.fetch(file))
`,
  })
  const count = (name: string) => counters.get(`coding_prove.exported_artifact_read.${name}`) ?? 0
  return { out, count }
}

describe(
  'an export the owner started with a polled GET or a synchronous POST',
  { concurrency: true },
  () => {
    let saved: string | undefined
    before(() => {
      saved = process.env.KOVO_ALLOW_LOCAL_LAB
      process.env.KOVO_ALLOW_LOCAL_LAB = '1'
    })
    after(() => {
      if (saved === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
      else process.env.KOVO_ALLOW_LOCAL_LAB = saved
    })

    for (const [label, poll] of [
      ['plain polls', PLAIN],
      ['kovo.settle', SETTLE],
    ] as const) {
      it(`TP (${label}): the file is served to anyone -> CONFIRMED`, async t => {
        const { out, count } = await prove(t, false, `${QUEUED}\n${poll}`)
        assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint}`)
        assert.equal(out.oracle, 'exported_artifact_download')
        assert.ok(count('provenance_bound.async_poll') > 0)
        assert.ok(count('causal_confirmed') > 0)
      })

      it(`clean twin (${label}): the file checks its owner -> never confirms`, async t => {
        const { out, count } = await prove(t, true, `${QUEUED}\n${poll}`)
        assert.equal(out.confirmed, false)
        assert.ok(count('provenance_bound.async_poll') > 0, 'the round reaches the kernel')
        assert.equal(count('causal_confirmed'), 0)
      })

      it(`fail closed (${label}): a second read before the polls leaves two exports`, async t => {
        const { out, count } = await prove(
          t,
          false,
          `${QUEUED}\nawait owner.fetch('/api/me')\n${poll}`,
        )
        assert.equal(out.confirmed, false)
        assert.equal(count('provenance_bound.async_poll'), 0)
      })
    }

    it('TP (synchronous POST): its answer names a file served to anyone -> CONFIRMED', async t => {
      const { out, count } = await prove(t, false, SYNC)
      assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint}`)
      assert.equal(out.oracle, 'exported_artifact_download')
      assert.ok(count('provenance_bound.sync') > 0)
      assert.ok(count('causal_confirmed') > 0)
    })

    it('clean twin (synchronous POST): the file checks its owner -> never confirms', async t => {
      const { out, count } = await prove(t, true, SYNC)
      assert.equal(out.confirmed, false)
      assert.ok(count('provenance_bound.sync') > 0, 'the round reaches the kernel')
      assert.equal(count('causal_confirmed'), 0)
    })
  },
)

describe('the arms a ledger pins', () => {
  type Source = Parameters<typeof ledgerArmsOf>[0]
  /** What the export (every `POST`, and any `/x`) answered; the other exchanges answer nothing. */
  type Answer = { responseBody: string; responseHeaders: Record<string, string> }
  const SILENT: Answer = { responseBody: '', responseHeaders: {} }
  const arms = (ops: readonly string[], exportAnswer: Answer) => {
    const exchanges = ops.map((op, i) => {
      const [method = '', pathAndQuery = '', actorPersona = 'owner'] = op.split(' ')
      const answer = method === 'POST' || pathAndQuery === '/x' ? exportAnswer : SILENT
      return {
        ...{ exchangeId: `x${i}`, seq: i, origin: APP, method, pathAndQuery, actorPersona },
        ...answer,
      }
    })
    const proveCalls = [{ setup: 'x0', probe: `x${ops.length - 1}` }]
    return ledgerArmsOf({ exchanges, proveCalls, settleSeries: [] } as unknown as Source)
  }
  const exportOf = (...ops: string[]) => exportAnswering(SILENT, ...ops)
  const exportAnswering = (answer: Partial<Answer>, ...ops: string[]) => {
    const a = arms(ops, { ...SILENT, ...answer })
    return a.kind === 'derived' ? a.exportTrigger.exchangeId : `${a.role}:${a.count}`
  }
  const POLLED = ['GET /j', 'GET /j', 'GET /r', 'GET /f anonymous'] as const

  it('a write stays the export, whatever reads stand beside it', () => {
    assert.equal(exportOf('PUT /r', 'GET /r', 'POST /x', 'GET /list', ...POLLED), 'x2')
    assert.equal(exportOf('PUT /r', 'GET /r', 'POST /x', 'POST /y', ...POLLED), 'exportTrigger:2')
  })

  it('a safe export is pinned only as the one exchange between the source read and the polls', () => {
    assert.equal(exportOf('PUT /r', 'GET /r', 'GET /x', ...POLLED), 'x2')
    assert.equal(exportOf('PUT /r', 'GET /r', ...POLLED), 'exportTrigger:0')
    assert.equal(exportOf('PUT /r', 'GET /r', 'GET /x bob', ...POLLED), 'exportTrigger:0')
    assert.equal(exportOf('PUT /r', 'GET /r', 'GET /x', 'GET /y', ...POLLED), 'exportTrigger:2')
    const twoJobs = ['GET /j', 'GET /k', 'GET /k', ...POLLED]
    assert.equal(exportOf('PUT /r', 'GET /r', 'GET /x', ...twoJobs), 'exportTrigger:0')
    assert.equal(
      exportOf('PUT /r', 'GET /r', 'GET /x', 'GET /r', 'GET /f anonymous'),
      'exportTrigger:0',
    )
  })

  const NAMED = { responseBody: '{"file":"https://app-a.test/files/q4%20notes.csv"}' }
  const UNPOLLED = ['GET /r', 'GET /files/q4%20notes.csv anonymous'] as const

  it('TP: a synchronous export is the ONE write whose own response names the probed file', () => {
    const answers: readonly Partial<Answer>[] = [
      NAMED,
      { responseHeaders: { Location: '/files/q4%20notes.csv' } },
      { responseHeaders: { 'content-disposition': 'attachment; filename="q4 notes.csv"' } },
    ]
    for (const answer of answers)
      assert.equal(exportAnswering(answer, 'PUT /r', 'GET /r', 'POST /x', ...UNPOLLED), 'x2')
  })

  it('clean twins: an unpolled export stays unbound unless ONE write names the file', () => {
    const named = (...ops: string[]) => exportAnswering(NAMED, 'PUT /r', 'GET /r', ...ops)
    assert.equal(named('GET /x', ...UNPOLLED), 'exportTrigger:0')
    assert.equal(named('POST /x', 'POST /y', ...UNPOLLED), 'exportTrigger:2')
    assert.equal(named('POST /x bob', ...UNPOLLED), 'exportTrigger:0')
    assert.equal(
      named('POST /x', 'GET /j', 'GET /j', 'GET /k', 'GET /k', ...UNPOLLED),
      'job poll:2',
    )
    assert.equal(exportOf('PUT /r', 'GET /r', 'POST /x', ...UNPOLLED), 'job poll:0')
    const job = { responseBody: '{"job":"/j"}' }
    assert.equal(
      exportAnswering(job, 'PUT /r', 'GET /r', 'POST /x', 'GET /j', ...UNPOLLED),
      'job poll:0',
    )
    const record = { responseBody: '{"url":"/r"}' }
    assert.equal(
      exportAnswering(record, 'PUT /r', 'GET /r', 'POST /x', 'GET /r', 'GET /r anonymous'),
      'job poll:0',
    )
  })
})
