/**
 * A power cut while the stored files of a run that ends are forced to the disk. Each force is a moment at which the power may go:
 * the folder is copied as the disk then may have it, and the next start runs on the copy. A file whose bytes were not forced is
 * empty there; one whose folder was not forced is gone. The start has to say what is lost. The work is not stopped by a throw here: a disk that refuses does not stop an end, so that is another
 * case (`server-files-after-power-cut-stop.test.ts` has it).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import fs, { cpSync, readdirSync, rmSync, truncateSync } from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import { dirname, join } from 'node:path'
import { after, before, describe, test, type TestContext } from 'node:test'
import { STORED_ANSWERS_LOST_EVENT } from '../src/server/storage/repos/lost-answers.ts'
import { reports } from '../src/server/storage/schema.ts'
import { Store } from '../src/server/store.ts'
import { placeRun } from './helpers/place-run.ts'
import { storeScratchDir } from './helpers/store-scratch-root.ts'
import { openPrimedStore } from './helpers/store-template.ts'

const APP = 'https://app-a.example.test'
const ANSWERS = 3

interface Cut {
  readonly dir: string
  readonly at: string
  /** Files of the run that the copy has not, or has empty. */
  readonly lost: readonly string[]
}
interface After {
  readonly at: string
  readonly isOver: boolean
  readonly lostAnswers: number
  readonly lostProofs: number
  /** How many answers the log of the run names as lost. */
  readonly saidInLog: number
  /** All that the log of the run says since this start. */
  readonly log: string
  readonly gaps: string
  readonly unsettled: number
}

let scratch = ''
before(() => void (scratch = storeScratchDir('kovo-crash-end-')))
after(() => rmSync(scratch, { recursive: true, force: true }))

const filesIn = (dir: string): string[] =>
  readdirSync(dir, { recursive: true, withFileTypes: true })
    .filter(entry => entry.isFile())
    .map(entry => join(entry.parentPath, entry.name))

/** A running scan with stored answers and one saved proof. */
function scan(storage: Store): string {
  const { id: projectId } = storage.createProject({
    ...{ requestId: randomUUID(), name: 'App A', seeds: [APP] },
  })
  const { id: runId } = storage.createRun({
    ...{ requestId: randomUUID(), projectId, goal: 'Look for broken access rules.' },
  } as Parameters<Store['createRun']>[0])
  placeRun(storage, runId, { status: 'running', phase: 'investigation' })
  const worker = storage.makeWorker(storage.run(runId), 'investigation', undefined, 'W', 'Look.')
  for (let i = 0; i < ANSWERS; i++)
    storage.recordExchange({
      ...{ runId, assignmentId: worker.id, scopeRevision: 0, method: 'GET', status: 200 },
      ...{ origin: APP, finalOrigin: APP, redirectOrigins: [], pathAndQuery: `/api/items/${i}` },
      ...{ reqHeaders: {}, respHeaders: {}, mediaType: 'application/json', durationMs: 1 },
      ...{ body: `{"id":${i}}`, extent: 'whole', personaHandle: 'user-a' },
    })
  storage.addArtifact(storage.run(runId), worker, 'replay', 'Proof', '{"proof":1}', 'v9-verify:a')
  storage.flushNow()
  return runId
}

/** Ends a run with `end`, and copies the folder before every force and once after the end. */
async function cutsOf(
  t: TestContext,
  end: (storage: Store, runId: string) => Promise<void> | void,
): Promise<{ runId: string; cuts: Cut[] }> {
  const home = join(scratch, t.name.replaceAll(/\W+/g, '-'))
  const dir = join(home, 'data')
  const storage = openPrimedStore(dir, { autoRecover: false })
  const artifacts = join(dir, 'artifacts')
  const cuts: Cut[] = []
  // Watched from the first write of the scan on: a proof is forced as it is written, an answer is not.
  const forced = new Set<string>()
  let isEnding = false
  const paths = new Map<number, string>()
  const hasName = (file: string): boolean => {
    for (let folder = dirname(file); folder !== dir; folder = dirname(folder))
      if (!forced.has(folder)) return false
    return true
  }
  const cut = (at: string): void => {
    if (!isEnding) return
    const copy = join(home, `cut-${cuts.length}`)
    const lost = filesIn(artifacts).filter(file => !forced.has(file) || !hasName(file))
    cpSync(dir, copy, { recursive: true })
    for (const file of lost) {
      const copied = copy + file.slice(dir.length)
      if (forced.has(file)) rmSync(copied)
      else truncateSync(copied, 0)
    }
    const step = at.slice(home.length + 1).replaceAll(runId, '<run>')
    const named = step.replaceAll(/blob-[0-9a-f]{64}|[0-9a-f-]{36}/g, '<id>')
    cuts.push({ dir: copy, at: `${cuts.length} ${named}`, lost })
  }
  const { openSync, fsyncSync } = fs
  const { open } = fs.promises
  const mocks = [
    t.mock.method(fs, 'openSync', (...args: Parameters<typeof openSync>) => {
      const fd = openSync(...args)
      paths.set(fd, String(args[0]))
      return fd
    }),
    t.mock.method(fs, 'fsyncSync', (fd: number) => {
      const path = paths.get(fd) ?? ''
      if (!path.startsWith(dir)) return fsyncSync(fd)
      cut(path)
      forced.add(path)
    }),
    t.mock.method(fs.promises, 'open', async (...args: Parameters<typeof open>) => {
      const handle = await open(...args)
      const path = String(args[0])
      handle.sync = async () => {
        cut(path)
        forced.add(path)
      }
      return handle
    }),
  ]
  syncBuiltinESMExports()
  let runId = ''
  try {
    runId = scan(storage)
    for (const file of filesIn(artifacts).filter(file => !file.includes('/blobs/')))
      assert.ok(forced.has(file), 'the bytes of a proof are forced as it is written')
    isEnding = true
    await end(storage, runId)
  } finally {
    for (const mock of mocks) mock.mock.restore()
    syncBuiltinESMExports()
  }
  cut(join(home, 'the end'))
  storage.close()
  return { runId, cuts }
}

/** The next start on what a cut left: a run that is over is settled, as each wake does; one that is not goes on. */
async function startAfter({ dir, at, lost }: Cut, runId: string): Promise<After> {
  const lostAnswers = lost.filter(file => file.includes('/blobs/')).length
  const storage = new Store(dir)
  try {
    const before = storage.eventsAfter(runId, 0).at(-1)?.id ?? 0
    const { lostAnswers: left } = storage
    const isOver = ['stopped', 'complete'].includes(storage.run(runId).status)
    for (const id of left.unsettledEnds()) await left.settleEnd(id)
    if (!isOver) await left.lookBeforeGoingOn(runId)
    const log = storage.eventsAfter(runId, before)
    const said = log.filter(({ kind }) => kind === STORED_ANSWERS_LOST_EVENT)
    return {
      ...{ at, isOver, lostAnswers, lostProofs: lostProofs(storage, runId) },
      saidInLog: said.reduce((n, { detail }) => n + Number(detail.answers), 0),
      log: log.map(({ message }) => message).join('\n'),
      gaps: storage.db.select().from(reports).all().at(-1)?.body.gaps.join('\n') ?? '',
      unsettled: left.unsettledEnds().length,
    }
  } finally {
    storage.close()
  }
}

/** Saved proofs that the page cannot open any more. */
function lostProofs(storage: Store, runId: string): number {
  const rows = storage.client
    .prepare(`SELECT id FROM evidence WHERE run_id = ? AND kind = 'replay'`)
    .all(runId) as { id: string }[]
  return rows.filter(({ id }) => {
    try {
      storage.artifact(runId, id)
      return false
    } catch (error) {
      assert.match(String(error), /Artifact not found/)
      return true
    }
  }).length
}

const ENDS = {
  'the stop button': async (storage: Store, runId: string) => {
    storage.lostAnswers.endBeforeForcing(runId, () =>
      storage.command({ action: 'stop', runId, requestId: randomUUID() }),
    )
    await storage.lostAnswers.settleEnd(runId)
  },
  'its own end': (storage: Store, runId: string) => {
    storage.transaction(() => {
      storage.setStatus(storage.run(runId), 'complete')
      storage.writeReport(storage.run(runId), false)
    })
  },
} as const

for (const [how, end] of Object.entries(ENDS))
  describe(`a power cut while a run ends by ${how}`, () => {
    let stops: After[] = []

    test(`${how}: a start after every cut settles the run`, async t => {
      const { runId, cuts } = await cutsOf(t, end)
      for (const cut of cuts) stops.push(await startAfter(cut, runId))
      t.diagnostic(
        `${stops.length - 1} cuts, ${stops.filter(s => s.lostAnswers > 0).length} lose answers, ` +
          `${stops.filter(s => s.isOver).length} with the run over`,
      )
      assert.ok(
        stops.some(s => s.lostAnswers > 0),
        'some cut loses answers',
      )
      assert.ok(stops.every(s => s.unsettled === 0))
      const last = stops.at(-1)!
      assert.deepEqual([last.isOver, last.lostAnswers, last.lostProofs], [true, 0, 0])
    })

    test('the log says how many stored answers are lost, and the report names it as a gap', () => {
      for (const { at, isOver, lostAnswers, saidInLog, gaps } of stops) {
        assert.equal(saidInLog, lostAnswers, `cut before ${at}`)
        if (isOver) assert.equal(/gone or damaged/.test(gaps), lostAnswers > 0, `cut before ${at}`)
      }
    })

    test('the log or the report says that a saved proof is lost', () => {
      const silent = stops.filter(s => s.lostProofs > 0 && !/proof/i.test(s.gaps + s.log))
      const names = silent.map(({ at }) => at).join('\n')
      assert.equal(silent.length, 0, `nothing is said after a cut before:\n${names}`)
    })
  })
